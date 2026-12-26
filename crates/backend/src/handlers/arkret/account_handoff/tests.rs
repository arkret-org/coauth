use coauth_data::Ulid;
mod identity_creation;
use coauth_data::{AuthorizationCode, Pkce, SystemClock};
use coauth_iana::jose::JsonWebSignatureAlg;
use coauth_iana::oauth::{OAuthClientAuthenticationMethod, PkceCodeChallengeMethod};
use coauth_jose::jwa::AsymmetricSigningKey;
use coauth_jose::jwk::{JsonWebKeyPublicParameters, PublicJsonWebKey};
use coauth_jose::jwt::{JsonWebSignatureHeader, Jwt};
use coauth_oauth_types::pkce::CodeChallengeMethodExt as _;
use coauth_oauth_types::requests::{GrantType, ResponseMode};
use coauth_oauth_types::scope::{OPENID, Scope};
use diesel_async::RunQueryDsl as _;
use ed25519_dalek::SigningKey;

use super::*;
use crate::handlers::test_utils::{
    RequestBuilderExt as _, ResponseExt as _, TEST_STATION_AUDIENCE, TestState, setup,
    unique_test_nonce,
};

const HANDOFF_PATH: &str = "/_arkret/gate/account/authentication-handoffs";

#[test]
fn account_subject_uses_the_registered_domain_prefixed_digest() {
    let authority =
        arkret_identifiers::DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();

    let subject = account_subject(&authority, Ulid::from(0_u128)).unwrap();

    // The issuer-local key is the canonical ULID text, including leading zeros.
    assert_eq!(
        subject.as_str(),
        "sha256:65e561f134284bbe38c945cd6940bad5885ef7a5b260dfdb39e3b5be666396ec"
    );
}

/// Seeded local-issuer state for one account-handoff exchange: a public
/// OIDC client, a user with a browser session, an `openid` OAuth session,
/// and a fulfilled authorization grant ready to be consumed.
struct LocalHandoffSeed {
    client_id: String,
    authorization_code: String,
    code_verifier: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    authorization_grant_id: Ulid,
}

async fn seed_local_handoff(state: &TestState, label: &str) -> LocalHandoffSeed {
    seed_local_handoff_for_user(state, label, None).await
}

async fn seed_local_handoff_for_user(
    state: &TestState,
    label: &str,
    existing_handle: Option<&str>,
) -> LocalHandoffSeed {
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let clock = SystemClock::default();
    let redirect_uri: url::Url = "https://client.example/callback".parse().unwrap();
    let client = repo
        .oauth_client()
        .add(
            &mut rng,
            &clock,
            vec![redirect_uri.clone()],
            None,
            None,
            None,
            vec![GrantType::AuthorizationCode],
            Some(format!("{label} client")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(OAuthClientAuthenticationMethod::None),
            None,
            None,
        )
        .await
        .unwrap();
    let user = if let Some(handle) = existing_handle {
        repo.user().find_by_handle(handle).await.unwrap().unwrap()
    } else {
        repo.user()
            .add(&mut rng, &clock, label.to_owned())
            .await
            .unwrap()
    };
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &clock, &user, None)
        .await
        .unwrap();
    let scope = Scope::from_iter([OPENID]);
    let session = repo
        .oauth_session()
        .add_from_browser_session(&mut rng, &clock, &client, &browser_session, scope.clone())
        .await
        .unwrap();
    // PKCE verifiers must be 43-128 unreserved characters. Pad to a fixed
    // width that clears the lower bound for every label this helper is
    // called with: letting the label length decide made the shortest one
    // ("localok", 41 characters) fail `TooShort` while the others passed.
    let code_verifier = format!("{label}-verifier-{:0<64}", "");
    let code_challenge = PkceCodeChallengeMethod::S256
        .compute_challenge(&code_verifier)
        .unwrap()
        .into_owned();
    let authorization_code = format!("{label}-authorization-code");
    let grant = repo
        .oauth_authorization_grant()
        .add(
            &mut rng,
            &clock,
            &client,
            redirect_uri,
            scope,
            Some(AuthorizationCode {
                code: authorization_code.clone(),
                pkce: Some(Pkce {
                    challenge_method: PkceCodeChallengeMethod::S256,
                    challenge: code_challenge,
                }),
            }),
            Some(format!("{label}-state-transaction")),
            Some(format!("{label}-nonce-transaction")),
            ResponseMode::Query,
            false,
            None,
            Some("en".to_owned()),
        )
        .await
        .unwrap();
    let grant = repo
        .oauth_authorization_grant()
        .fulfill(&clock, &session, grant)
        .await
        .unwrap();
    repo.save().await.unwrap();

    LocalHandoffSeed {
        client_id: client.client_id,
        authorization_code,
        code_verifier,
        redirect_uri: "https://client.example/callback".to_owned(),
        state: format!("{label}-state-transaction"),
        nonce: format!("{label}-nonce-transaction"),
        authorization_grant_id: grant.id,
    }
}

fn dpop_proof(
    signing: &SigningKey,
    jti: String,
    canonical_request_digest: Option<arkret_identifiers::Hash>,
) -> String {
    let verifying = signing.verifying_key();
    let public = PublicJsonWebKey::new(JsonWebKeyPublicParameters::from(&verifying));
    let header: JsonWebSignatureHeader = serde_json::from_value(serde_json::json!({
        "alg": JsonWebSignatureAlg::Ed25519,
        "typ": "dpop+jwt",
        "jwk": public,
    }))
    .expect("DPoP header");
    let signer = AsymmetricSigningKey::ed25519(signing.clone());
    let claims = arkret_signatures::dpop::VerifiedDpopClaims {
        jti,
        htm: "POST".to_owned(),
        htu: format!("https://example.com{HANDOFF_PATH}"),
        iat: arkret_canonical::Timestamp::now().as_second(),
        ath: None,
        canonical_request_digest,
        nonce: None,
    };
    Jwt::sign(header, claims, &signer)
        .expect("DPoP sign")
        .into_string()
}

fn test_request_id(tag: u64) -> arkret_identifiers::RequestId {
    arkret_identifiers::RequestId::new(format!("ak:request:00000000-0000-7000-8000-{tag:012x}"))
        .unwrap()
}

fn local_handoff_request(
    state: &TestState,
    seed: &LocalHandoffSeed,
    signing: &SigningKey,
    request_id: arkret_identifiers::RequestId,
    jti: String,
    audience: &str,
    code_verifier: Option<&str>,
    state_value: Option<&str>,
) -> hyper::Request<String> {
    let body = AccountHandoffRequestBody {
        request_id,
        proof_kind: arkret_models_identity::AccountHandoffAuthenticationProofKind::OidcCodeExchange,
        challenge: seed.nonce.clone(),
        audience_id: arkret_identifiers::DidCoreId::new(audience).unwrap(),
        issuer_uri: state.url_builder.oidc_issuer().to_string(),
        client_id: seed.client_id.clone(),
        redirect_uri: seed.redirect_uri.clone(),
        state: state_value.unwrap_or(&seed.state).to_owned(),
        nonce: seed.nonce.clone(),
        authorization_code: seed.authorization_code.clone(),
        code_verifier: code_verifier.unwrap_or(&seed.code_verifier).to_owned(),
    };
    hyper::Request::post(HANDOFF_PATH)
        .header(
            "dpop",
            dpop_proof(signing, jti, Some(body.canonical_request_digest().unwrap())),
        )
        .json(body)
}

/// A `TestState` wired with the single configured Station the
/// audience resolution requires, or `None` when no test database is
/// available.
async fn local_handoff_state()
-> Option<(TestState, coauth_storage_postgres::test_utils::TestDatabase)> {
    let database = coauth_storage_postgres::test_utils::setup_test_pool().await?;
    let state = TestState::from_pool_with_station(database.clone())
        .await
        .unwrap();
    Some((state, database))
}

async fn grant_stage_label(state: &TestState, grant_id: Ulid) -> String {
    let mut repo = state.repository().await.unwrap();
    let grant = repo
        .oauth_authorization_grant()
        .lookup(grant_id)
        .await
        .unwrap()
        .expect("authorization grant should exist");
    repo.cancel().await.unwrap();
    match grant.stage {
        coauth_data::AuthorizationGrantStage::Pending => "pending".to_owned(),
        coauth_data::AuthorizationGrantStage::Fulfilled { .. } => "fulfilled".to_owned(),
        coauth_data::AuthorizationGrantStage::Exchanged { .. } => "exchanged".to_owned(),
        coauth_data::AuthorizationGrantStage::Cancelled { .. } => "cancelled".to_owned(),
    }
}

async fn table_count(state: &TestState, table: &str) -> i64 {
    #[derive(diesel::QueryableByName)]
    struct CountRow {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query(format!("SELECT COUNT(*) AS count FROM {table}"))
        .get_result::<CountRow>(&mut conn)
        .await
        .unwrap()
        .count
}

fn realm_authority_handoff_request_body() -> AccountHandoffRequestBody {
    AccountHandoffRequestBody {
        request_id: arkret_identifiers::RequestId::new(
            "ak:request:018f4f17-71d8-7cc0-8b47-9d67c94d8f42",
        )
        .unwrap(),
        proof_kind: arkret_models_identity::AccountHandoffAuthenticationProofKind::OidcCodeExchange,
        challenge: "private-challenge".to_owned(),
        audience_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:principal.example")
            .unwrap(),
        issuer_uri: "https://issuer.example".to_owned(),
        client_id: "arkret-client".to_owned(),
        redirect_uri: "https://client.example/callback".to_owned(),
        state: "private-state".to_owned(),
        nonce: "private-nonce".to_owned(),
        authorization_code: "private-authorization-code".to_owned(),
        code_verifier: "private-code-verifier".to_owned(),
    }
}

#[test]
fn durable_handoff_intent_hashes_one_shot_secrets() {
    let body = realm_authority_handoff_request_body();
    let bytes = redacted_handoff_intent(&body, &"I".repeat(43)).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    for secret in [
        "private-challenge",
        "private-state",
        "private-nonce",
        "private-authorization-code",
        "private-code-verifier",
    ] {
        assert!(!text.contains(secret));
    }
    assert!(text.contains("https://issuer.example"));
    assert!(text.contains("arkret-client"));
    assert!(text.contains("sha256:"));
}

#[test]
fn changing_one_shot_code_changes_the_durable_intent() {
    let first = realm_authority_handoff_request_body();
    let mut second = first.clone();
    second.authorization_code = "different-authorization-code".to_owned();
    assert_ne!(
        redacted_handoff_intent(&first, &"I".repeat(43)).unwrap(),
        redacted_handoff_intent(&second, &"I".repeat(43)).unwrap()
    );
}

#[test]
fn account_handle_uses_public_dns_hostname() {
    let handle = canonical_account_handle("Alice", "auth.example.com", None).unwrap();
    assert_eq!(handle.canonical(), "alice:auth.example.com");
}

#[test]
fn account_handle_uses_explicit_trust_domain_for_loopback_deployment() {
    let handle =
        canonical_account_handle("Alice", "localhost", Some("ak:trust_domain:local.host")).unwrap();
    assert_eq!(handle.canonical(), "alice:local.host");
}

#[test]
fn account_handle_rejects_invalid_public_and_trust_domains() {
    assert!(canonical_account_handle("Alice", "localhost", None).is_err());
    assert!(
        canonical_account_handle(
            "Alice",
            "localhost",
            Some("ak:trust_domain:not_a_handle_domain"),
        )
        .is_err()
    );
}

/// Local-issuer handoff creation succeeds with an HTTP client that
/// rejects every request, proving the flow performs zero issuer
/// self-calls (discovery / token / userinfo) and mints no intermediate
/// OAuth tokens.
#[tokio::test]
async fn local_handoff_succeeds_without_any_outbound_http() {
    setup();
    let Some((mut state, _database)) = local_handoff_state().await else {
        return;
    };
    state.http_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all("http://127.0.0.1:9").unwrap())
        .build()
        .unwrap();
    let seed = seed_local_handoff(&state, "localok").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());

    let response = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            format!("local-ok-jti-{}", unique_test_nonce()),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;

    response.assert_status(StatusCode::OK);
    let outcome: serde_json::Value = response.json();
    assert_eq!(
        outcome["request_id"].as_str(),
        Some(request_id.as_str()),
        "outcome should echo the request id: {outcome}"
    );
    assert!(
        outcome["account_handoff_grant"].as_str().is_some(),
        "outcome should carry the handoff grant: {outcome}"
    );

    // The authorization code was consumed, but no intermediate OAuth
    // tokens were generated, and the attempt was committed exactly once.
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "exchanged"
    );
    assert_eq!(table_count(&state, "oauth_access_tokens").await, 0);
    assert_eq!(table_count(&state, "oauth_refresh_tokens").await, 0);
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        1
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
    assert_eq!(table_count(&state, "identity_creation_leases").await, 1);
}

#[tokio::test]
async fn local_handoff_requires_canonical_digest_before_reservation() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localdigest").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    for digest in [None, Some(sha256_hash(b"wrong").unwrap())] {
        let jti = format!("local-digest-{}", unique_test_nonce());
        let mut request = local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            None,
            None,
        );
        request
            .headers_mut()
            .insert("dpop", dpop_proof(&signing, jti, digest).parse().unwrap());
        let response = state.request(request).await;
        response.assert_status(StatusCode::UNAUTHORIZED);
        let problem: arkret_wire::problem_details::Problem = response.json();
        assert_eq!(problem.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
        assert_eq!(problem.extensions["reason_code"], "proof_invalid");
    }
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        0
    );
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "fulfilled"
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 0);
}

#[tokio::test]
async fn concurrent_identical_handoffs_issue_one_grant() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localparallel").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let request = || {
        local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            format!("local-parallel-{}", unique_test_nonce()),
            TEST_STATION_AUDIENCE,
            None,
            None,
        )
    };
    let (first, second) = tokio::join!(state.request(request()), state.request(request()));
    first.assert_status(StatusCode::OK);
    second.assert_status(StatusCode::OK);
    assert_eq!(first.body(), second.body());
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
}

/// An exact retry of a committed request replays the stored canonical
/// outcome byte for byte, without re-consuming anything.
#[tokio::test]
async fn local_handoff_exact_replay_returns_identical_outcome() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localreplay").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let jti = format!("local-replay-jti-{}", unique_test_nonce());

    let first = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    first.assert_status(StatusCode::OK);

    let duplicate = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    duplicate.assert_status(StatusCode::UNAUTHORIZED);
    let problem: arkret_wire::problem_details::Problem = duplicate.json();
    assert_eq!(problem.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
    assert_eq!(
        problem.extensions.get("reason_code"),
        Some(&serde_json::json!(arkret_wire::ReasonCode::PROOF_INVALID))
    );
    let other = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    state
        .request(local_handoff_request(
            &state,
            &seed,
            &other,
            request_id.clone(),
            format!("{jti}-other"),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await
        .assert_status(StatusCode::CONFLICT);
    let second = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            format!("{jti}-retry"),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    second.assert_status(StatusCode::OK);

    assert_eq!(
        first.body(),
        second.body(),
        "exact replay must return the byte-identical canonical outcome"
    );
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        1
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);

    {
        let mut conn = state.repository_factory.pool().get().await.unwrap();
        let revoked = diesel::sql_query(
            "UPDATE account_handoff_grants SET revoked_at = clock_timestamp() WHERE request_id = $1",
        )
        .bind::<diesel::sql_types::Uuid, _>(request_id.uuid())
        .execute(&mut conn)
        .await
        .unwrap();
        assert_eq!(revoked, 1);
    }
    let revoked = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id,
            format!("{jti}-revoked"),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    revoked.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
}

/// A failure after the attempt reservation (here: PKCE verifier
/// mismatch) rolls the whole transaction back: the authorization code
/// stays consumable, no attempt/handoff/lease row is left behind, and the
/// same request id can be retried successfully.
#[tokio::test]
async fn local_handoff_mid_failure_leaves_no_durable_trace() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localfail").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let jti = format!("local-fail-jti-{}", unique_test_nonce());

    let failed = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            Some("wrong-verifier-wrong-verifier-wrong-verifie"),
            None,
        ))
        .await;
    failed.assert_status(StatusCode::UNAUTHORIZED);
    let envelope: arkret_wire::problem_details::Problem = failed.json();
    assert_eq!(envelope.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
    assert_eq!(
        envelope.extensions["reason_code"],
        arkret_wire::ReasonCode::PROOF_INVALID
    );

    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "fulfilled",
        "the authorization code must stay unconsumed after a failed attempt"
    );
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        0
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 0);
    assert_eq!(table_count(&state, "identity_creation_leases").await, 0);

    // A rejected PKCE exchange rolls back business effects, but it does not
    // permit a second use of the same HTTP proof identifier.
    state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    // The same request id is not fenced: a corrected retry with a fresh JTI succeeds.
    let retried = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id,
            format!("{jti}-retry"),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    retried.assert_status(StatusCode::OK);
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "exchanged"
    );
}

/// Two concurrent handoffs over the same authorization code (different
/// request ids and DPoP JTIs) serialize on the grant row lock: exactly
/// one wins, and the loser gets the same `proof_invalid` envelope the old
/// self-call path produced for an already-exchanged code.
#[tokio::test]
async fn local_handoff_concurrent_code_consumption_has_single_winner() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localrace").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());

    let first = state.request(local_handoff_request(
        &state,
        &seed,
        &signing,
        test_request_id(unique_test_nonce()),
        format!("local-race-jti-a-{}", unique_test_nonce()),
        TEST_STATION_AUDIENCE,
        None,
        None,
    ));
    let second = state.request(local_handoff_request(
        &state,
        &seed,
        &signing,
        test_request_id(unique_test_nonce()),
        format!("local-race-jti-b-{}", unique_test_nonce()),
        TEST_STATION_AUDIENCE,
        None,
        None,
    ));
    let (first, second) = tokio::join!(first, second);

    let statuses = [first.status(), second.status()];
    let ok_count = statuses
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    let rejected = [first, second]
        .into_iter()
        .filter(|response| response.status() == StatusCode::UNAUTHORIZED)
        .count();
    assert_eq!(ok_count, 1, "exactly one handoff must win: {statuses:?}");
    assert_eq!(
        rejected, 1,
        "the loser must be rejected with the proof_invalid envelope: {statuses:?}"
    );
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "exchanged"
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
    assert_eq!(table_count(&state, "identity_creation_leases").await, 1);
}

/// Error parity with the removed self-call path: binding failures surface
/// as 401 `proof_invalid`, and an unconfigured audience as 400
/// `audience_mismatch`.
#[tokio::test]
async fn local_handoff_binding_failures_match_self_call_baseline() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "localbind").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());

    // Unknown authorization code.
    let unknown_code_seed = LocalHandoffSeed {
        authorization_code: "never-issued-code".to_owned(),
        ..seed_clone(&seed)
    };
    let response = state
        .request(local_handoff_request(
            &state,
            &unknown_code_seed,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("local-bind-jti-a-{}", unique_test_nonce()),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    let envelope: arkret_wire::problem_details::Problem = response.json();
    assert_eq!(envelope.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
    assert_eq!(
        envelope.extensions["reason_code"],
        arkret_wire::ReasonCode::PROOF_INVALID
    );

    // Callback state mismatch.
    let response = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("local-bind-jti-b-{}", unique_test_nonce()),
            TEST_STATION_AUDIENCE,
            None,
            Some("attacker-supplied-state"),
        ))
        .await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    let envelope: arkret_wire::problem_details::Problem = response.json();
    assert_eq!(envelope.code(), arkret_wire::ErrorCode::SIGNATURE_INVALID);
    assert_eq!(
        envelope.extensions["reason_code"],
        arkret_wire::ReasonCode::PROOF_INVALID
    );

    // Unconfigured audience.
    let response = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("local-bind-jti-c-{}", unique_test_nonce()),
            "ak:did_core:webvh:zUnconfiguredAudience",
            None,
            None,
        ))
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let envelope: arkret_wire::problem_details::Problem = response.json();
    assert_eq!(
        envelope.diagnostic_code(),
        arkret_wire::ReasonCode::AUDIENCE_MISMATCH
    );

    // Every rejection rolled back: the code is still consumable.
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "fulfilled"
    );
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        0
    );
}

fn federated_handoff_request(
    state: &TestState,
    seed: &LocalHandoffSeed,
    signing: &SigningKey,
    request_id: arkret_identifiers::RequestId,
    jti: String,
) -> hyper::Request<String> {
    let local = local_handoff_request(
        state,
        seed,
        signing,
        request_id,
        jti.clone(),
        TEST_STATION_AUDIENCE,
        None,
        None,
    );
    let mut body: AccountHandoffRequestBody = serde_json::from_str(local.body()).unwrap();
    body.issuer_uri = "https://upstream.example.invalid/".to_owned();
    hyper::Request::post(HANDOFF_PATH)
        .header(
            "dpop",
            dpop_proof(signing, jti, Some(body.canonical_request_digest().unwrap())),
        )
        .json(body)
}

#[tokio::test]
async fn local_handoff_conflicting_intent_preserves_exact_outcome() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "intentconflict").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let jti = format!("intent-conflict-{}", unique_test_nonce());
    let first = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    first.assert_status(StatusCode::OK);
    let changed = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            format!("{jti}-changed"),
            TEST_STATION_AUDIENCE,
            Some("different-verifier-different-verifier-different"),
            None,
        ))
        .await;
    changed.assert_status(StatusCode::CONFLICT);
    let problem: arkret_wire::problem_details::Problem = changed.json();
    assert_eq!(problem.code(), arkret_wire::ErrorCode::DUPLICATE_CONFLICT);
    let replay = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            request_id,
            format!("{jti}-retry"),
            TEST_STATION_AUDIENCE,
            None,
            None,
        ))
        .await;
    replay.assert_status(StatusCode::OK);
    assert_eq!(first.body(), replay.body());
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
    assert_eq!(table_count(&state, "identity_creation_leases").await, 1);
}

#[tokio::test]
async fn federated_handoff_exchange_failure_keeps_durable_fence() {
    setup();
    let Some((mut state, _database)) = local_handoff_state().await else {
        return;
    };
    state.http_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all("http://127.0.0.1:9").unwrap())
        .build()
        .unwrap();
    let seed = seed_local_handoff(&state, "federatedfail").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let jti = format!("federated-fail-{}", unique_test_nonce());
    let first = state
        .request(federated_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            jti.clone(),
        ))
        .await;
    assert_ne!(first.status(), StatusCode::OK);
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        1
    );
    assert_eq!(table_count(&state, "account_handoff_grants").await, 0);
    let retry = state
        .request(federated_handoff_request(
            &state,
            &seed,
            &signing,
            request_id,
            format!("{jti}-retry"),
        ))
        .await;
    retry.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    let problem: arkret_wire::problem_details::Problem = retry.json();
    assert_eq!(
        problem.diagnostic_code(),
        arkret_wire::ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE
    );
    assert_eq!(
        table_count(&state, "account_handoff_creation_attempts").await,
        1
    );
    assert_eq!(table_count(&state, "identity_creation_leases").await, 0);
    assert_eq!(
        grant_stage_label(&state, seed.authorization_grant_id).await,
        "fulfilled"
    );
}

/// Simulate process loss after the durable authorization checkpoint.
/// A new HTTP request must finish without contacting the upstream issuer.
#[tokio::test]
async fn federated_handoff_authorized_checkpoint_resumes_and_replays() {
    use coauth_data::{AccountHandoffCreationAttemptCommit, AccountHandoffCreationAttemptReserve};
    use coauth_jose::jwk::Thumbprint as _;
    setup();
    let Some((mut state, _database)) = local_handoff_state().await else {
        return;
    };
    state.http_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all("http://127.0.0.1:9").unwrap())
        .build()
        .unwrap();
    let seed = seed_local_handoff(&state, "checkpointresume").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let request_id = test_request_id(unique_test_nonce());
    let jti = format!("checkpoint-resume-{}", unique_test_nonce());
    let request =
        federated_handoff_request(&state, &seed, &signing, request_id.clone(), jti.clone());
    let body: AccountHandoffRequestBody = serde_json::from_str(request.body()).unwrap();
    let holder_jkt =
        PublicJsonWebKey::new(JsonWebKeyPublicParameters::from(&signing.verifying_key()))
            .thumbprint_sha256_base64();
    let intent = redacted_handoff_intent(&body, &holder_jkt).unwrap();
    let intent_digest = sha256_hash(&intent).unwrap();
    let now = arkret_canonical::Timestamp::now();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .find_by_handle("checkpointresume")
        .await
        .unwrap()
        .unwrap();
    let reservation = repo
        .account_handoff()
        .reserve_creation_attempt(NewAccountHandoffCreationAttempt {
            request_id: request_id.clone(),
            request_digest: body.canonical_request_digest().unwrap(),
            canonical_intent_digest: intent_digest.clone(),
            canonical_intent: intent,
            holder_jkt,
            issuer: body.issuer_uri.clone(),
            client_id: body.client_id.clone(),
            authorization_code_digest: sha256_hash(body.authorization_code.as_bytes()).unwrap(),
            dpop_jti_digest: sha256_hash(jti.as_bytes()).unwrap(),
            retained_until: now + HANDOFF_ATTEMPT_RETENTION,
            now,
        })
        .await
        .unwrap();
    assert!(matches!(
        reservation,
        AccountHandoffCreationAttemptReserve::Reserved(_)
    ));
    let checkpoint = AccountHandoffAuthorizationCheckpoint {
        local_account_id: user.id.to_string(),
        browser_session_id: None,
        audience_id: body.audience_id.clone(),
        account_handle: "checkpointresume:example.com".to_owned(),
        preferred_locale: None,
    };
    assert!(
        repo.dpop_replay()
            .consume_jti(dpop_replay_record(&jti, now))
            .await
            .unwrap()
    );
    let authorized = repo
        .account_handoff()
        .checkpoint_creation_authorization(&request_id, &intent_digest, &checkpoint, now)
        .await
        .unwrap();
    assert!(matches!(
        authorized,
        AccountHandoffCreationAttemptCommit::Committed(_)
    ));
    repo.save().await.unwrap();
    // Drop the original repository and rebuild each request's HTTP service.
    let resumed = state
        .request(federated_handoff_request(
            &state,
            &seed,
            &signing,
            request_id.clone(),
            format!("{jti}-resume"),
        ))
        .await;
    resumed.assert_status(StatusCode::OK);
    let replay = state
        .request(federated_handoff_request(
            &state,
            &seed,
            &signing,
            request_id,
            format!("{jti}-retry"),
        ))
        .await;
    replay.assert_status(StatusCode::OK);
    assert_eq!(resumed.body(), replay.body());
    let outcome: arkret_models_identity::AccountHandoffResponseBody = resumed.json();
    outcome.validate().unwrap();
    assert_eq!(table_count(&state, "account_handoff_grants").await, 1);
    assert_eq!(table_count(&state, "identity_creation_leases").await, 1);
    assert_eq!(table_count(&state, "oauth_access_tokens").await, 0);
}

fn seed_clone(seed: &LocalHandoffSeed) -> LocalHandoffSeed {
    LocalHandoffSeed {
        client_id: seed.client_id.clone(),
        authorization_code: seed.authorization_code.clone(),
        code_verifier: seed.code_verifier.clone(),
        redirect_uri: seed.redirect_uri.clone(),
        state: seed.state.clone(),
        nonce: seed.nonce.clone(),
        authorization_grant_id: seed.authorization_grant_id,
    }
}
