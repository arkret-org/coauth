//! Real gate, verification and PostgreSQL issuance against an HTTP stand-in for
//! the registered origin. Only the issuer gets the Station's accepted DID key.
use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::handlers::test_utils::{RequestBuilderExt as _, ResponseExt as _, TestState, setup};

const STATION: &str = "did:web:station.example";
const CHANNEL: &str = "completion-test-registered-channel";
const ISSUE: &str = "/_arkret/gate/account/recovery-completion-grants/issue";

// Test vectors from recovery_commit_kat.py, including the candidate and holder.
fn kat_key(start: u8) -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| start + i as u8))
}

async fn accept_station(state: &TestState) {
    use crate::services::did_binding::{
        accept_authority_resolution, high_risk_freshness, shared_verified_did_binding_store,
        test_resolution,
    };
    use crate::services::did_resolver::DidResolutionSource;

    let key = kat_key(33).verifying_key().to_bytes();
    let method = format!("{STATION}#service-1");
    let mut resolution = test_resolution(
        STATION,
        DidResolutionSource::DidWeb,
        None,
        None,
        json!({"resolver":"did:web"}),
    );
    resolution.document = serde_json::from_value(json!({
        "id": STATION,
        "verificationMethod": [{"id":method,"type":"Multikey","controller":STATION,
            "publicKeyMultibase":arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key)}],
        "assertionMethod":[method]
    }))
    .unwrap();
    let mut repo = state.repository().await.unwrap();
    accept_authority_resolution(
        &state.url_builder,
        &state.arkret_config,
        &mut repo,
        shared_verified_did_binding_store().as_ref(),
        &resolution,
        STATION,
        arkret_identity::DidBindingPurpose::Service,
        high_risk_freshness(),
        arkret_canonical::normalize_timestamp_canonical(Timestamp::now()),
    )
    .await
    .unwrap();
    repo.save().await.unwrap();
}

async fn bound_handoff(
    state: &TestState,
    user: &coauth_data::User,
    request: &RecoveryCompletionGrantRequestBody,
    tag: u64,
) -> String {
    let mut repo = state.repository().await.unwrap();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(tag);
    let clock = &coauth_data::SystemClock::default();
    let expires_at = clock.now() + SignedDuration::from_mins(5);
    let browser = repo
        .browser_session()
        .add(&mut rng, clock, user, None)
        .await
        .unwrap();
    let coauth_data::AccountHandoffCreation::Bound { grant, .. } = repo
        .account_handoff()
        .create_with_lease(handoff_input(
            request,
            user.id,
            browser.id,
            clock.now(),
            expires_at,
            tag,
        ))
        .await
        .unwrap()
    else {
        panic!("expected an already bound principal")
    };
    repo.save().await.unwrap();
    grant.account_handoff_grant
}

fn issue(request: &RecoveryCompletionGrantRequestBody, token: &str) -> hyper::Request<String> {
    issue_as(request, token, &kat_key(65))
}

fn issue_as(
    request: &RecoveryCompletionGrantRequestBody,
    token: &str,
    holder: &SigningKey,
) -> hyper::Request<String> {
    let url = format!("https://example.com{ISSUE}");
    let proof = DpopProofRequest::new("POST", &url)
        .access_token(token)
        .canonical_request_digest(request.canonical_request_digest().unwrap());
    let signed = build_dpop_proof(&proof, holder).unwrap();
    hyper::Request::post(ISSUE)
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", signed.proof_jwt)
        .json(request)
}

fn sign_candidate(request: &mut RecoveryCompletionGrantRequestBody) {
    let proof = &mut request.accepted_device_possession_proof;
    let signature = kat_key(1).sign(&proof.canonical_signing_bytes().unwrap());
    proof.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
            .unwrap();
    request.validate_structural().unwrap();
}

// All three requests have a valid candidate signature and matching HTTP DPoP.
// A self-consistent body cannot select another subject, audience or handoff.
async fn assert_rejected_before_origin(
    state: &TestState,
    server: &MockServer,
    request: &RecoveryCompletionGrantRequestBody,
    token: &str,
) {
    let mut subject = request.clone();
    subject.accepted_device_possession_proof.account_subject = request.receipt_digest.clone();
    let mut handoff = request.clone();
    handoff
        .accepted_device_possession_proof
        .account_handoff_grant_digest = request.receipt_digest.clone();
    let mut audience = request.clone();
    let other = arkret_identifiers::DidCoreId::new("ak:did_core:web:another.example").unwrap();
    audience.initial_session.audience_id = other.clone();
    audience.accepted_device_possession_proof.audience_id = other;
    let intent = RecoveryCompletionGrantRequestBody::session_intent_digest(
        &audience.transaction_id,
        &audience.receipt_digest,
        &audience.initial_session,
    )
    .unwrap();
    audience
        .accepted_device_possession_proof
        .session_intent_digest = intent;
    for mut invalid in [subject, handoff, audience] {
        sign_candidate(&mut invalid);
        state
            .request(issue(&invalid, token))
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

async fn origin(
    server: &MockServer,
    tx: &arkret_identifiers::TransactionId,
    response: ResponseTemplate,
) {
    Mock::given(method("GET"))
        .and(path(format!("/_arkret/self/security-transactions/{tx}")))
        .and(header("authorization", format!("Bearer {CHANNEL}")))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

async fn device_gate(
    server: &MockServer,
    completion: arkret_wire::RecoveryCompletionAttestation,
    revoked: bool,
) {
    Mock::given(method("POST"))
        .and(path("/_coland/account-authority/current-device/check"))
        .and(header("authorization", format!("Bearer {CHANNEL}")))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let now = arkret_canonical::normalize_timestamp_canonical(Timestamp::now());
            let mut response = json!({
                "account_id":body["account_id"], "device_id":body["device_id"],
                "action_class":body["action_class"], "intent_digest":body["intent_digest"],
                "decision":if revoked {"revoked"} else {"allow"},
                "linearization_seq":1, "linearized_at":now, "expires_at":now + SignedDuration::from_secs(30),
            });
            if !body["accepted_device_possession_proof"].is_null() {
                let proof: arkret_wire::AcceptedDevicePossessionProof = serde_json::from_value(body["accepted_device_possession_proof"].clone()).unwrap();
                response["accepted_device_possession_proof_digest"] = json!(proof.proof_digest().unwrap());
            }
            if !revoked {
                response["delegation_depth"] = json!(0);
                response["authorization_event_id"] = json!(completion.device_authorization_event_ref.event_id);
                response["device_generation_ref"] = json!(completion.new_device_generation);
                response["accepted_commit_id"] = json!(completion.device_authorization_event_ref.commit_id);
            }
            ResponseTemplate::new(200).set_body_json(response)
        }).expect(if revoked { 1u64 } else { 2u64 }).mount(server).await;
}

#[tokio::test]
async fn frozen_receipt_digest_survives_missing_completion_then_exact_replay_checks_current_device()
{
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let server = MockServer::start().await;
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let issuer = fixture_issuer();
    let config = &mut state.arkret_config;
    config.runtime_owning_station_identity =
        coauth_config::RuntimeOwningStationIdentity::fixture(STATION);
    let station = &mut config.stations[0];
    station.trust_domain = Some("ak:trust_domain:station.example".into());
    station.endpoint = server.uri().parse().unwrap();
    station.internal_authority_shared_secret =
        Some(coauth_config::ClientSecret::Value(CHANNEL.into()));
    config.owning_station = Some(station.name.clone());
    crate::services::station_trust::shared().insert_for_test(&station.endpoint, issuer.as_str());
    accept_station(&state).await;

    let (mut request, completion) = fixture();
    let proof = &mut request.accepted_device_possession_proof;
    let mut repo = state.repository().await.unwrap();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(120);
    let clock = &coauth_data::SystemClock::default();
    let user = repo
        .user()
        .add(&mut rng, clock, "mounted-completion".into())
        .await
        .unwrap();
    proof.account_subject =
        crate::services::account_handoff::account_subject(&issuer, user.id).unwrap();
    let mut binding = coauth_storage_postgres::test_utils::verified_principal_binding_input(
        STATION,
        issuer.as_str(),
        proof.account_id.principal_id.to_string(),
        coauth_storage_postgres::test_utils::principal_binding_test_material("mounted").1,
    );
    let arkret_wire::StreamRef::Realm { realm_id } = &completion.reanchor_event_ref.stream_ref
    else {
        panic!("expected a PCR")
    };
    binding.principal_control_realm_id = realm_id.clone();
    // The accepted identity is the candidate's DID. No client DID history,
    // resolver output or completion attestation travels in the gate request.
    let (did, _) = proof.verification_method.as_str().split_once('#').unwrap();
    binding.verified_did = arkret_identifiers::Did::new(did).unwrap();
    binding.binding_receipt.did = binding.verified_did.clone();
    binding.binding_receipt.account_subject = proof.account_subject.clone();
    binding.binding_receipt_digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&binding.binding_receipt).unwrap(),
    )
    .unwrap();
    repo.principal_did()
        .add_verified(&mut rng, clock, &user, binding)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let token = bound_handoff(&state, &user, &request, 501).await;
    let proof = &mut request.accepted_device_possession_proof;
    proof.account_handoff_grant_digest =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(token.as_bytes())).unwrap();
    proof.issued_at = arkret_canonical::normalize_timestamp_canonical(clock.now());
    proof.expires_at = proof.issued_at + SignedDuration::from_mins(5);
    sign_candidate(&mut request);
    assert_rejected_before_origin(&state, &server, &request, &token).await;
    assert_eq!(
        request.receipt_digest,
        fixture_receipt().receipt_digest().unwrap()
    );
    let original = recovery_kat()["expected_outcome"].clone();
    let mut tampered = original.clone();
    tampered["completion_attestation"]["signature_proof"]["signature"] =
        json!(request.accepted_device_possession_proof.signature);
    for (response, status) in [
        (ResponseTemplate::new(404), StatusCode::CONFLICT),
        (
            ResponseTemplate::new(200).set_body_json(tampered),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        origin(&server, &request.transaction_id, response).await;
        let rejected = state.request(issue(&request, &token)).await;
        rejected.assert_status(status);
        let snapshot = issuer_and_handoff_snapshot(&pool).await;
        for table in ["grants", "operations", "completions"] {
            assert!(snapshot[table].as_array().unwrap().is_empty());
        }
        server.verify().await;
        server.reset().await;
    }

    origin(
        &server,
        &request.transaction_id,
        ResponseTemplate::new(200).set_body_json(original),
    )
    .await;
    device_gate(&server, completion.clone(), false).await;
    let first = state.request(issue(&request, &token)).await;
    first.assert_status(StatusCode::OK);
    let mut persisted = state.repository().await.unwrap();
    let CompletionAttempt::Accepted(record) =
        inspect_completion_attempt(&mut persisted, &request, &issuer, clock)
            .await
            .unwrap()
    else {
        panic!("issuer did not commit completion")
    };
    persisted.cancel().await.unwrap();
    assert_eq!(record.terminal_receipt_digest, request.receipt_digest);
    assert_eq!(record.reanchor_ref, completion.reanchor_event_ref);
    assert_eq!(
        record.device_authorization_ref,
        completion.device_authorization_event_ref
    );
    assert!(record.canonical_request == arkret_canonical::canonical_json_bytes(&request).unwrap());
    assert!(record.canonical_outcome == first.body().as_bytes());
    let accepted = issuer_and_handoff_snapshot(&pool).await;
    // Drop the first response and reauthenticate in another browser session.
    // The holder remains bound to exactly the same frozen request.
    let second = bound_handoff(&state, &user, &request, 502).await;
    let wrong_holder = state
        .request(issue_as(&request, &second, &kat_key(1)))
        .await;
    wrong_holder.assert_status(StatusCode::UNAUTHORIZED);
    let replay = state.request(issue(&request, &second)).await;
    replay.assert_status(StatusCode::OK);
    assert!(first.body() == replay.body());
    server.verify().await;
    server.reset().await;
    device_gate(&server, completion, true).await;
    let denied = state.request(issue(&request, &second)).await;
    denied.assert_status(StatusCode::CONFLICT);
    server.verify().await;
    let after = issuer_and_handoff_snapshot(&pool).await;
    for table in ["grants", "operations", "completions"] {
        assert_eq!(accepted[table].as_array().unwrap().len(), 1);
        assert!(after[table] == accepted[table]);
    }
}
