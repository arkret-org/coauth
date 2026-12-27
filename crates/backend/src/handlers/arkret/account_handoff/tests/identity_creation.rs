use arkret_models_identity::{
    AccountHandoffBinding, AccountHandoffResponseBody, CanonicalSessionPublicJwk,
    IdentityBindingPurpose, IdentityCreationControlProofKind, IdentityCreationLease,
    IdentityCreationRegistration, InitialSessionGrantIntent, PCR_GENESIS_UNIT_KINDS,
    PrincipalRegistrationAnchor, ResolutionCommitment, UnsignedIdentityCreationControlProof,
    UnsignedIdentityCreationControlProofBody, W3cDidDocument,
};
use arkret_models_kernel::account_operations::AccountRegisterRequestBody;
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    device_authorize_payload_digest,
};
use arkret_models_kernel::events_payloads::realm::{
    FoundingDeviceDescriptor, FoundingDeviceHpkeKeyAlgorithm, FoundingDeviceKeyAlgorithm,
    FoundingDeviceKeyPurpose, RealmCreatePayload, RealmGenesis, RealmPurpose,
};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use ed25519_dalek::Signer as _;
use rand_core::{OsRng, RngCore as _};
use sha2::Digest as _;

use super::*;

struct LocalIdentityCreationFixture {
    identity_creation_lease_handle: String,
    lease_fence: u64,
    principal_registration_anchor: PrincipalRegistrationAnchor,
    pcr_genesis_unit: arkret_wire::PcrGenesisUnit,
    initial_session: InitialSessionGrantIntent,
    root_seed: [u8; 32],
}

fn build_local_identity_creation_fixture(
    handoff_request_id: &arkret_wire::RequestId,
    lease: &IdentityCreationLease,
    session_public_key_jwk: &str,
    trust_domain: &str,
) -> LocalIdentityCreationFixture {
    let device_id_str = "ak:device:0196419b-0000-7000-8000-000000000009";
    let initial_session = InitialSessionGrantIntent {
        device_id: device_id_str.parse().unwrap(),
        session_public_key: CanonicalSessionPublicJwk::new(session_public_key_jwk).unwrap(),
        audience_id: REGISTRATION_STATION_ID.parse().unwrap(),
    };
    initial_session.validate().unwrap();
    let endpoint = url::Url::parse("https://principal.example").unwrap();
    let created_at = arkret_canonical::Timestamp::now()
        .replace_nanosecond(0)
        .unwrap_or_else(arkret_canonical::Timestamp::now);

    let mut entropy = [0_u8; 64];
    OsRng.fill_bytes(&mut entropy);
    let key_material =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&entropy, 0).unwrap();
    let draft = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            principal_endpoint: &endpoint,
            local_id: &handoff_request_id
                .as_str()
                .trim_start_matches("ak:request:")
                .to_ascii_lowercase(),
            also_known_as: &[],
            version_created_at: created_at,
            root_seed: &key_material.root_seed,
            next_root_public_key_multibase: &key_material.next_root_public_key_multikey,
            witness_policy: None,
        },
    )
    .unwrap();
    let principal = arkret_wire::Did::new(draft.did.clone()).unwrap();
    let principal_id = arkret_identifiers::project_did_to_core_id(&principal).unwrap();
    let station_id: arkret_wire::DidCoreId = REGISTRATION_STATION_ID.parse().unwrap();

    let did_document = draft.log_entry.get("state").cloned().unwrap();
    let normalized_did_document: W3cDidDocument = serde_json::from_value(did_document).unwrap();
    let principal_registration_anchor = PrincipalRegistrationAnchor::WebvhRegistration {
        registration_did_operation: Box::new(draft.webvh_operation.clone()),
        log_entries: vec![serde_json::from_value(draft.log_entry.clone()).unwrap()],
        witness_records: Vec::new(),
        normalized_did_document: normalized_did_document.try_into().unwrap(),
    };
    arkret_identity::validate_principal_registration_anchor(&principal_registration_anchor)
        .unwrap();

    let device_hpke = arkret_crypto::hpke::generate_x25519_keypair().unwrap();
    let mut hpke_multicodec = vec![0xec_u8, 0x01];
    hpke_multicodec.extend_from_slice(device_hpke.public_key());
    let hpke_key = arkret_wire::NonEmptyString::new(arkret_canonical::encode_multibase_base58btc(
        hpke_multicodec,
    ))
    .unwrap();

    let device_key = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let device_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &device_key.verifying_key().to_bytes(),
    );
    let device_public_key_did =
        arkret_wire::DidKey::new(format!("did:key:{device_multibase}")).unwrap();
    let algorithms = vec![
        arkret_wire::NonEmptyString::new("ak.hpke_x25519_aead_chacha20poly1305.v1".to_owned())
            .unwrap(),
    ];

    let mut cert = arkret_test_kit::endpoint_auth::generation_cert_with_hpke(
        arkret_wire::AccountId::new(principal_id.clone(), station_id.clone()),
        initial_session.device_id.clone(),
        arkret_wire::DidUrl::new(format!("did:key:{0}#{0}", draft.root_public_key_multibase))
            .unwrap(),
        key_material.root_seed,
        device_key.to_bytes(),
        created_at,
        device_hpke.public_key().as_slice().try_into().unwrap(),
    )
    .unwrap();
    cert.anchor_algorithms = algorithms.iter().map(|a| a.as_str().to_owned()).collect();
    let policy = arkret_test_kit::endpoint_auth::bind_founding_policy(
        &mut cert,
        &principal,
        trust_domain.parse().unwrap(),
        device_key.to_bytes(),
        key_material.root_seed,
    )
    .unwrap();
    cert.anchor_device_pop_signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            device_key
                .sign(
                    &arkret_signatures::endpoint_auth::generation_anchor_pop_input(&cert).unwrap(),
                )
                .to_bytes(),
        ))
        .unwrap();
    let signature = SigningKey::from_bytes(&key_material.root_seed)
        .sign(&arkret_signatures::endpoint_auth::generation_certificate_input(&cert).unwrap());
    cert.authority_proof.signatures = vec![
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
            .unwrap(),
    ];
    let authorize_payload = DeviceAuthorizePayload {
        account_generation_certificate: Some(cert),
        endpoint_capability_certificate: None,
        pairing_proof_context: None,
        pairing_challenge_transcript_digest: None,
        device_id: initial_session.device_id.clone(),
        device_public_key_did: device_public_key_did.clone(),
        hpke_key: hpke_key.clone(),
        algorithms: algorithms.clone(),
        device_key_algorithm: arkret_wire::NonEmptyString::new("Ed25519".to_owned()).unwrap(),
        authorized_by: DeviceOrPrincipalRef::Principal(principal_id.clone()),
        authorized_device_generation: 1,
        scopes: None,
        not_before: created_at,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::RegistrationAnchor,
        device_signature: None,
        recovery_session_id: None,
    };

    let authorize_payload_value = serde_json::to_value(&authorize_payload).unwrap();
    let descriptor = FoundingDeviceDescriptor {
        descriptor_version: 1,
        device_id: initial_session.device_id.clone(),
        device_public_key_did,
        device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
        device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
        hpke_key,
        hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
        algorithms,
        founding_authorize_payload_digest: device_authorize_payload_digest(
            &authorize_payload_value,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap(),
    };

    let genesis = RealmGenesis::new(
        RealmPurpose::PrincipalControl,
        arkret_wire::GenesisSalt::generate().unwrap(),
        trust_domain.parse().unwrap(),
        arkret_wire::SecurityClass::HighAssurance,
        station_id.clone(),
        arkret_wire::JoinRule::Closed,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Secret,
        Some(descriptor),
        Some(ResolutionCommitment {
            did: principal.clone(),
            method_history_head: arkret_canonical::canonical_sha256(&draft.log_entry).unwrap(),
            version_id: draft.version_id.clone(),
        }),
    )
    .unwrap();
    let actor_id =
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(principal_id, station_id));
    let raw_create = arkret_wire::test_support::raw_event_for_actor_at(
        arkret_wire::EventKind::RealmCreate.as_str(),
        arkret_wire::ScopeRef::RealmGenesis,
        actor_id.clone(),
        serde_json::to_value(RealmCreatePayload::new(genesis)).unwrap(),
        created_at,
    )
    .unwrap();
    let mut create = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        raw_create,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let root_signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        key_material.root_seed,
        arkret_wire::Did::new(format!("did:key:{}", draft.root_public_key_multibase)).unwrap(),
        arkret_wire::DidUrl::new(draft.root_verification_method).unwrap(),
    );
    arkret_signatures::sign_event(
        &mut create,
        &root_signer,
        arkret_signatures::SignEventOptions::new().with_created_at(created_at),
    )
    .unwrap();

    let raw_authorize = arkret_wire::test_support::raw_event_for_actor_at(
        arkret_wire::EventKind::DeviceAuthorize.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: create.require_realm_id().unwrap(),
        },
        actor_id,
        authorize_payload_value,
        created_at,
    )
    .unwrap();
    let mut authorize = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        raw_authorize,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let device_signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        device_key.to_bytes(),
        arkret_wire::Did::new(format!("did:key:{device_multibase}")).unwrap(),
        arkret_wire::DidUrl::new(format!("{principal}#{device_id_str}")).unwrap(),
    );
    arkret_signatures::sign_event(
        &mut authorize,
        &device_signer,
        arkret_signatures::SignEventOptions::new().with_created_at(created_at),
    )
    .unwrap();

    let initial = arkret_test_kit::pcr_genesis::sign_initial_policy(
        authorize.event(),
        policy,
        &device_signer,
    )
    .unwrap();
    let pcr_genesis_unit =
        arkret_wire::PcrGenesisUnit::new(create.into_event(), authorize.into_event(), initial)
            .unwrap();
    LocalIdentityCreationFixture {
        identity_creation_lease_handle: lease.identity_creation_lease_handle.clone(),
        lease_fence: lease.fence,
        principal_registration_anchor,
        pcr_genesis_unit,
        initial_session,
        root_seed: key_material.root_seed,
    }
}

fn build_identity_creation_register_request(
    fixture: &LocalIdentityCreationFixture,
    account_subject: &arkret_wire::Hash,
    origin: &str,
    trust_domain: &str,
) -> Result<AccountRegisterRequestBody, String> {
    let creation_events = fixture.pcr_genesis_unit.clone();
    let initial_session = fixture.initial_session.clone();
    let principal_registration_anchor = &fixture.principal_registration_anchor;
    let validated =
        arkret_identity::validate_principal_registration_anchor(principal_registration_anchor)
            .map_err(|error| error.to_string())?;
    let did_operation = match principal_registration_anchor {
        PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation,
            ..
        } => registration_did_operation.as_ref(),
    };
    let registration_did_evidence_draft =
        arkret_signatures::webvh::sign_registration_did_evidence_draft(
            did_operation,
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            &fixture.root_seed,
        )
        .map_err(|error| error.to_string())?;
    let unsigned_control_proof =
        UnsignedIdentityCreationControlProof::new(UnsignedIdentityCreationControlProofBody {
            proof_kind: IdentityCreationControlProofKind::DidWebvhInceptionUpdateKey,
            purpose: IdentityBindingPurpose::AccountBindingAndPcrGenesis,
            account_subject: account_subject.clone(),
            principal_id: validated.principal_id.clone(),
            did: validated.did.clone(),
            registration_anchor_digest: validated.registration_anchor_digest,
            did_version_id: validated.did_version_id,
            control_key_digest: validated.control_key_digest,
            pcr_realm_id: creation_events.create().require_realm_id().unwrap(),
            realm_create_payload_digest: arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&creation_events.create().payload).unwrap(),
            )
            .unwrap(),
            founding_authorize_payload_digest: arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&creation_events.founding_authorize().payload)
                    .unwrap(),
            )
            .unwrap(),
            initial_session_request_digest: initial_session.canonical_request_digest().unwrap(),
            genesis_unit_kinds: PCR_GENESIS_UNIT_KINDS,
            identity_creation_lease_handle: fixture.identity_creation_lease_handle.clone(),
            lease_fence: fixture.lease_fence,
            dpop_jkt: initial_session
                .session_public_key
                .thumbprint_sha256()
                .map_err(|error| error.to_string())?,
            audience_id: initial_session.audience_id.clone(),
            origin: arkret_wire::WebOrigin::new(origin).map_err(|error| error.to_string())?,
            trust_domain: arkret_wire::TrustDomainId::new(trust_domain.to_owned())
                .map_err(|error| error.to_string())?,
            verification_key_multibase: validated.root_public_key_multibase,
            signature_algorithm: arkret_wire::DetachedSignatureAlgorithm::Ed25519,
        })
        .map_err(|error| error.to_string())?;
    let control_proof = arkret_signatures::webvh::sign_identity_creation_control_proof(
        unsigned_control_proof,
        &fixture.root_seed,
    )
    .map_err(|error| error.to_string())?;
    let request = AccountRegisterRequestBody {
        display_name: None,
        identity_creation: IdentityCreationRegistration {
            identity_creation_lease_handle: fixture.identity_creation_lease_handle.clone(),
            lease_fence: fixture.lease_fence,
            principal_registration_anchor: principal_registration_anchor.clone(),
            registration_did_evidence_draft,
            control_proof,
            pcr_genesis_unit: creation_events,
            initial_session,
        },
        policy_evidence: None,
    };
    request.validate().map_err(|error| error.to_string())?;
    Ok(request)
}

const REGISTER_PATH: &str = "/_arkret/gate/account/register";
const REGISTRATION_STATION_DID: &str = "did:web:example.com";
const REGISTRATION_STATION_ID: &str = "ak:did_core:web:example.com";

fn authenticated_request(
    path: &str,
    token: &str,
    signing: &SigningKey,
    body: &impl serde::Serialize,
) -> hyper::Request<String> {
    let public = PublicJsonWebKey::new(JsonWebKeyPublicParameters::from(&signing.verifying_key()));
    let header: JsonWebSignatureHeader = serde_json::from_value(serde_json::json!({
        "alg": JsonWebSignatureAlg::Ed25519, "typ": "dpop+jwt", "jwk": public,
    }))
    .unwrap();
    let claims = arkret_signatures::dpop::VerifiedDpopClaims {
        canonical_request_digest: None,
        jti: format!("identity-http-{}", unique_test_nonce()),
        htm: "POST".to_owned(),
        htu: format!("https://example.com{path}"),
        iat: arkret_canonical::Timestamp::now().as_second(),
        ath: Some(Base64UrlUnpadded::encode_string(&sha2::Sha256::digest(
            token.as_bytes(),
        ))),
        nonce: None,
    };
    let proof = Jwt::sign(
        header,
        claims,
        &AsymmetricSigningKey::ed25519(signing.clone()),
    )
    .unwrap()
    .into_string();
    hyper::Request::post(path)
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", proof)
        .json(body)
}

fn pcr_outcome(
    request: &arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput,
) -> arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody {
    use arkret_wire::{
        Base64UrlString, DetachedObjectSignature, DetachedSignatureContext, DidUrl, StreamCommit,
        StreamCommitAuthorityRef, StreamCommitId, StreamRef,
    };
    let descriptor: arkret_models_kernel::events_payloads::realm::FoundingDeviceDescriptor =
        serde_json::from_value(
            request
                .genesis_unit
                .create()
                .payload
                .get("object")
                .and_then(|object| object.get("founding_device_descriptor"))
                .unwrap()
                .clone(),
        )
        .unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let commit_id = StreamCommitId::from_digest([2; 32]);
    let signature = |suffix: char| DetachedObjectSignature {
        verification_method: DidUrl::new(format!("{REGISTRATION_STATION_DID}#station-signing"))
            .unwrap(),
        created_at: now,
        signature: Base64UrlString::new(suffix.to_string()).unwrap(),
    };
    let mut create_commit = StreamCommit {
        commit_id: commit_id.clone(),
        stream_ref: StreamRef::Realm {
            realm_id: request.pcr_realm_id.clone(),
        },
        stream_position: 0,
        previous_commit_ref: None,
        event_ref: request.genesis_unit.create().event_id.clone(),
        governance_generation: 0,
        producer_signer_fact_digest: None,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(
            request.genesis_unit.create().event_id.clone(),
        ),
        committed_at: now,
        signature: signature('a'),
    };
    // Native PCR registration has no ordinary Human fact; seal its exact original bytes.
    let seal = |mut commit: StreamCommit| {
        let identity =
            arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"])
                .unwrap();
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity).unwrap(),
        ));
        let unsigned =
            arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
        let key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&[23; 32]);
        commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            commit.signature.verification_method.clone(),
            now,
            &key,
        )
        .unwrap();
        commit.validate_content_address().unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        commit
    };
    create_commit = seal(create_commit);
    let mut authorize_commit = StreamCommit {
        commit_id: StreamCommitId::from_digest([3; 32]),
        stream_ref: create_commit.stream_ref.clone(),
        stream_position: 1,
        previous_commit_ref: Some(create_commit.commit_id.clone()),
        event_ref: request.genesis_unit.founding_authorize().event_id.clone(),
        governance_generation: 0,
        producer_signer_fact_digest: None,
        authority_ref: create_commit.authority_ref.clone(),
        committed_at: now,
        signature: signature('b'),
    };
    authorize_commit = seal(authorize_commit);
    let policy_commit = seal(StreamCommit {
        stream_position: 2,
        previous_commit_ref: Some(authorize_commit.commit_id.clone()),
        event_ref: request.genesis_unit.initial_policy().event_id.clone(),
        ..authorize_commit.clone()
    });
    let outcome = arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody {
        principal_id: request.principal_id.clone(),
        pcr_realm_id: request.pcr_realm_id.clone(),
        accepted_device_id: descriptor.device_id,
        resolution: arkret_models_identity::PrincipalResolutionProjection {
            did: request.did.clone(),
            method_history_head: request
                .registration_did_evidence
                .method_history_head
                .clone(),
            version_id: request.registration_did_evidence.version_id.clone(),
            resolution_event_ref: request.genesis_unit.create().event_id.to_string(),
            updated_at: request.genesis_unit.create().created_at,
        },
        commits: [create_commit, authorize_commit, policy_commit],
    };
    outcome.validate_against(request).unwrap();
    outcome
}

async fn accept_current_registration_station(state: &TestState) {
    use crate::services::did_binding::{
        accept_authority_resolution, controller_freshness, shared_verified_did_binding_store,
        test_resolution,
    };
    use crate::services::did_resolver::DidResolutionSource;
    let public_key = SigningKey::from_bytes(&[23; 32]).verifying_key().to_bytes();
    let method = format!("{REGISTRATION_STATION_DID}#station-signing");
    let mut resolution = test_resolution(
        REGISTRATION_STATION_DID,
        DidResolutionSource::DidWeb,
        None,
        None,
        serde_json::json!({"resolver":"did:web"}),
    );
    resolution.document = serde_json::from_value(serde_json::json!({
        "id": REGISTRATION_STATION_DID,
        "verificationMethod": [{"id":method,"type":"Multikey","controller":REGISTRATION_STATION_DID,"publicKeyMultibase":arkret_canonical::ed25519_pubkey_to_did_key_multibase(&public_key)}],
        "assertionMethod":[method]
    })).unwrap();
    let mut repo = state.repository().await.unwrap();
    accept_authority_resolution(
        &state.url_builder,
        &state.arkret_config,
        &mut repo,
        shared_verified_did_binding_store().as_ref(),
        &resolution,
        REGISTRATION_STATION_DID,
        arkret_identity::DidBindingPurpose::Controller,
        controller_freshness(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )
    .await
    .unwrap();
    repo.save().await.unwrap();
}

/// The owning Station's private current-device response.
fn registration_device_gate_outcome(
    request: &serde_json::Value,
    authorization_event_id: &arkret_wire::EventId,
) -> serde_json::Value {
    let linearized_at = request["requested_at"]
        .as_str()
        .expect("requested_at")
        .parse::<arkret_canonical::Timestamp>()
        .unwrap();
    serde_json::json!({
        "account_id": request["account_id"].clone(),
        "device_id": request["device_id"].clone(),
        "authorization_event_id": authorization_event_id,
        "device_generation_ref": 1,
        "action_class": request["action_class"].clone(),
        "intent_digest": request["intent_digest"].clone(),
        "decision":"allow","delegation_depth":0,
        "linearization_seq": 1,
        "linearized_at": linearized_at,
        "expires_at": linearized_at + jiff::SignedDuration::from_secs(30),
        "accepted_commit_id": "ak:stream_commit:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
    })
}

#[tokio::test]
async fn identity_registration_http_recovery_keeps_exact_proof_and_does_not_repeat_accepted_effects()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    setup();
    let Some((mut state, _database)) = local_handoff_state().await else {
        return;
    };
    let peer = MockServer::start().await;
    state.arkret_config.stations[0].endpoint = peer.uri().parse().unwrap();
    crate::services::station_trust::shared().insert_for_test(
        &state.arkret_config.stations[0].endpoint,
        REGISTRATION_STATION_ID,
    );
    // The device-revocation gate runs on the registered deployment-internal
    // authenticated channel (`service-http-binding.md` §2.2.3); without the
    // configured channel credential the call fails closed instead of falling
    // back to an unauthenticated request.
    state.arkret_config.stations[0].internal_authority_shared_secret =
        Some("registration-internal-channel".to_owned().into());
    state.arkret_config.deployment_profile = coauth_config::DeploymentProfileConfig::PersonalNode;
    state.station_admin =
        std::sync::Arc::new(crate::services::principal_facade::DbConnectorAdmin::new(
            state.site_config.server_name.clone(),
            Box::new(state.repository_factory.clone()),
            state.arkret_config.clone(),
            state.http_client.clone(),
        ));
    let seed = seed_local_handoff(&state, "registerhttp").await;
    let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let response = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("register-handoff-{}", unique_test_nonce()),
            REGISTRATION_STATION_ID,
            None,
            None,
        ))
        .await;
    response.assert_status(StatusCode::OK);
    let handoff: AccountHandoffResponseBody = response.json();
    let AccountHandoffBinding::IdentityCreationActive {
        identity_creation_lease: lease,
    } = &handoff.binding
    else {
        panic!("initial lease absent")
    };
    let public_jwk = serde_json::json!({"crv":"Ed25519", "kty":"OKP", "x":Base64UrlUnpadded::encode_string(&signing.verifying_key().to_bytes())}).to_string();
    let trust_domain = trust_domain_for(&state.url_builder, &state.arkret_config);
    let fixture = build_local_identity_creation_fixture(
        &handoff.request_id,
        lease,
        &public_jwk,
        &trust_domain,
    );
    let origin = state.url_builder.http_base().origin().ascii_serialization();
    let request_body = build_identity_creation_register_request(
        &fixture,
        &handoff.account_subject,
        &origin,
        &trust_domain,
    )
    .unwrap();
    let body = serde_json::to_value(&request_body).unwrap();
    assert_eq!(
        body["identity_creation"]["control_proof"]["account_subject"],
        serde_json::to_value(&handoff.account_subject).unwrap()
    );
    // Model a live lease whose remaining lifetime exceeds the new bearer
    // budget. Reauthentication must leave the exact signed lease id unchanged.
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query(
        "UPDATE identity_creation_leases SET expires_at = expires_at + interval '1 hour'",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    let fresh_authentication =
        seed_local_handoff_for_user(&state, "registeragain", Some("registerhttp")).await;
    let response = state
        .request(local_handoff_request(
            &state,
            &fresh_authentication,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("register-reauthenticated-{}", unique_test_nonce()),
            REGISTRATION_STATION_ID,
            None,
            None,
        ))
        .await;
    response.assert_status(StatusCode::OK);
    let reauthenticated: AccountHandoffResponseBody = response.json();
    let AccountHandoffBinding::IdentityCreationActive {
        identity_creation_lease: renewed_lease,
    } = &reauthenticated.binding
    else {
        panic!("same-holder reauthentication lost its lease")
    };
    assert_eq!(
        renewed_lease.identity_creation_lease_handle,
        lease.identity_creation_lease_handle
    );
    assert_eq!(renewed_lease.fence, lease.fence);
    assert_eq!(reauthenticated.account_subject, handoff.account_subject);
    assert_ne!(
        reauthenticated.account_handoff_grant,
        handoff.account_handoff_grant
    );
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 0);
    // Submit the untouched original body under the new bearer.
    let lease = renewed_lease;
    let hosting_calls = Arc::new(AtomicUsize::new(0));
    let hosting_bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let accepted_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let hosting_calls_for_mock = hosting_calls.clone();
    let hosting_bodies_for_mock = hosting_bodies.clone();
    Mock::given(method("POST"))
        .and(path(arkret_deployment_contracts::webvh::WEBVH_ADMIT_PATH))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer registration-internal-channel",
        ))
        .and(|request: &wiremock::Request| !request.headers.contains_key("signature-input"))
        .respond_with(move |request: &wiremock::Request| {
            hosting_bodies_for_mock
                .lock()
                .unwrap()
                .push(request.body.clone());
            if hosting_calls_for_mock.fetch_add(1, Ordering::SeqCst) < 2 {
                return ResponseTemplate::new(503);
            }
            let admission: arkret_deployment_contracts::webvh::WebvhAdmitRequest =
                request.body_json().unwrap();
            assert_eq!(
                admission.account_authority_id.as_str(),
                REGISTRATION_STATION_ID
            );
            arkret_identity::validate_principal_registration_anchor(&admission.anchor).unwrap();
            ResponseTemplate::new(200).set_body_json(
                arkret_deployment_contracts::webvh::WebvhReceipt {
                    status: arkret_models_identity::IdentityCreationOperationStatus::Accepted,
                    anchor: admission.anchor,
                    accepted_at,
                },
            )
        })
        .expect(3)
        .mount(&peer)
        .await;
    let anchor = request_body
        .identity_creation
        .principal_registration_anchor
        .clone();
    let reads = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path(arkret_deployment_contracts::webvh::WEBVH_READ_PATH))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer registration-internal-channel",
        ))
        .and(wiremock::matchers::body_json(
            arkret_deployment_contracts::webvh::WebvhReadRequest {
                account_authority_id: REGISTRATION_STATION_ID.parse().unwrap(),
                did: anchor.did().clone(),
            },
        ))
        .respond_with(move |_: &wiremock::Request| {
            let accepted_at = if reads.fetch_add(1, Ordering::SeqCst) == 1 {
                accepted_at + jiff::SignedDuration::from_secs(1)
            } else {
                accepted_at
            };
            ResponseTemplate::new(200).set_body_json(
                arkret_deployment_contracts::webvh::WebvhReceipt {
                    status: arkret_models_identity::IdentityCreationOperationStatus::Duplicate,
                    anchor: anchor.clone(),
                    accepted_at,
                },
            )
        })
        .expect(3..)
        .mount(&peer)
        .await;
    let pcr_calls = Arc::new(AtomicUsize::new(0));
    let pcr_bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let pcr_calls_for_mock = pcr_calls.clone();
    let pcr_bodies_for_mock = pcr_bodies.clone();
    Mock::given(method("POST"))
        .and(path("/_coland/account-authority/principal-genesis/admit"))
        .respond_with(move |request: &wiremock::Request| {
            pcr_bodies_for_mock
                .lock()
                .unwrap()
                .push(request.body.clone());
            let call = pcr_calls_for_mock.fetch_add(1, Ordering::SeqCst);
            if call < 2 {
                return ResponseTemplate::new(503);
            }
            let body = request.body_json().unwrap();
            let mut outcome = pcr_outcome(&body);
            if call == 2 || call == 3 {
                outcome.commits[call - 2].signature.signature =
                    outcome.commits[3 - call].signature.signature.clone();
            }
            ResponseTemplate::new(200).set_body_json(outcome)
        })
        .expect(5)
        .mount(&peer)
        .await;
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query("UPDATE identity_creation_leases SET fence = fence + 1")
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let rejected = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    rejected.assert_status(StatusCode::CONFLICT);
    let problem: serde_json::Value = rejected.json();
    assert_eq!(problem["reason_code"], "identity_creation_lease_fenced");
    assert!(peer.received_requests().await.unwrap().is_empty());
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query(
        "UPDATE identity_creation_leases SET fence = fence - 1, expires_at = clock_timestamp()",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    let rejected = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    rejected.assert_status(StatusCode::CONFLICT);
    let problem: serde_json::Value = rejected.json();
    assert_eq!(problem["reason_code"], "identity_creation_lease_fenced");
    assert!(peer.received_requests().await.unwrap().is_empty());
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query("UPDATE identity_creation_leases SET expires_at = $1")
        .bind::<diesel::sql_types::Timestamptz, _>(lease.expires_at)
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let mut altered = body.clone();
    altered["identity_creation"]["control_proof"]["lease_fence"] =
        serde_json::json!(lease.fence + 1);
    let refusal = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &altered,
        ))
        .await;
    refusal.assert_status(StatusCode::UNAUTHORIZED);
    let problem: serde_json::Value = refusal.json();
    assert_eq!(problem["reason_code"], "proof_invalid");
    assert!(peer.received_requests().await.unwrap().is_empty());
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 0);
    // The first hosting call accepts the exact dispatch in the remote world,
    // but its response is lost. Coauth must retain a durable request fence,
    // remain resumable, and resend byte-identical operation bytes.
    let uncertain = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    uncertain.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query("UPDATE identity_creation_leases SET expires_at = clock_timestamp()")
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let mut different = body.clone();
    different["display_name"] = serde_json::json!("Changed");
    let conflict = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &different,
        ))
        .await;
    conflict.assert_status(StatusCode::CONFLICT);
    let problem: arkret_wire::Problem = conflict.json();
    assert_eq!(problem.code(), "duplicate_conflict");
    // The exact hosting replay succeeds, then the PCR receiver accepts while
    // its response is lost. The durable phase remains did_published and the
    // next attempt must replay the same PCR request without republishing DID.
    let pcr_uncertain = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    assert!(!pcr_uncertain.status().is_success());
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct Phase {
        #[diesel(sql_type = diesel::sql_types::Text)]
        state: String,
    }
    let phase = diesel::sql_query("SELECT state FROM identity_creation_leases")
        .get_result::<Phase>(&mut conn)
        .await
        .unwrap();
    assert_eq!(phase.state, "did_published");
    drop(conn);
    // A changed first-acceptance time on readback must stop recovery before PCR.
    let attempts = AtomicUsize::load(&pcr_calls, Ordering::SeqCst);
    let changed_time = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    changed_time.assert_status(StatusCode::CONFLICT);
    let problem: arkret_wire::Problem = changed_time.json();
    assert_eq!(problem.code(), "failed_precondition");
    assert_eq!(AtomicUsize::load(&pcr_calls, Ordering::SeqCst), attempts);
    // Deliberately leave the subsequent account projection unavailable. Both
    // native identity effects must remain committed and never be reminted.
    let unavailable_projection = Mock::given(method("POST"))
        .and(path(arkret_deployment_contracts::ACCOUNT_PROJECTION_PATH))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer registration-internal-channel",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(2)
        .mount_as_scoped(&peer)
        .await;
    accept_current_registration_station(&state).await;
    for _ in 0..2 {
        let invalid = state
            .request(authenticated_request(
                REGISTER_PATH,
                &reauthenticated.account_handoff_grant,
                &signing,
                &body,
            ))
            .await;
        invalid.assert_status(StatusCode::UNAUTHORIZED);
        let problem: serde_json::Value = invalid.json();
        assert_eq!(problem["reason_code"], "proof_invalid");
        assert_eq!(table_count(&state, "oauth_session_grants").await, 0);
    }
    let first = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    assert!(
        !first.status().is_success(),
        "fault after PCR acceptance must be observable"
    );
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    let phase = diesel::sql_query("SELECT state FROM identity_creation_leases")
        .get_result::<Phase>(&mut conn)
        .await
        .unwrap();
    assert!(
        matches!(phase.state.as_str(), "pcr_accepted" | "account_bound"),
        "registration did not reach the injected post-PCR fault: {} / {}",
        phase.state,
        first.body()
    );
    drop(conn);
    // The client retains its confirmed Recovery Key and exact original proof.
    let second = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    assert!(!second.status().is_success());
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);

    // Restore the standard downstream dependencies after the durable PCR fault.
    drop(unavailable_projection);
    let register: arkret_models_kernel::account_operations::AccountRegisterRequestBody =
        serde_json::from_value(body.clone()).unwrap();
    let authorization_event_id = register
        .identity_creation
        .pcr_genesis_unit
        .founding_authorize()
        .event_id
        .clone();
    let projection_principal = register
        .identity_creation
        .control_proof
        .principal_id
        .clone();
    Mock::given(method("POST"))
        .and(path(arkret_deployment_contracts::ACCOUNT_PROJECTION_PATH))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer registration-internal-channel",
        ))
        .and(move |request: &wiremock::Request| {
            let projection: arkret_deployment_contracts::AccountProjectionRequestBody =
                request.body_json().unwrap();
            projection.principal_id == projection_principal
                && projection.primary_localpart == "registerhttp"
        })
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&peer)
        .await;
    Mock::given(method("POST"))
        .and(path("/_coland/account-authority/current-device/check"))
        .respond_with(move |request: &wiremock::Request| {
            let check: serde_json::Value = request.body_json().unwrap();
            ResponseTemplate::new(200).set_body_json(registration_device_gate_outcome(
                &check,
                &authorization_event_id,
            ))
        })
        .expect(1)
        .mount(&peer)
        .await;
    let completed = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    completed.assert_status(StatusCode::OK);
    let requests_at_completion = peer.received_requests().await.unwrap().len();
    let outcome: arkret_models_kernel::account_operations::AccountRegisterResponseBody =
        completed.json();
    outcome.validate_against_request(&register).unwrap();
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct InitialGrantRecord {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        operation_id: uuid::Uuid,
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        registration: serde_json::Value,
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        reserved_grant_id: uuid::Uuid,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        reserved_credential_digest: Vec<u8>,
        #[diesel(sql_type = diesel::sql_types::Text)]
        reserved_session_grant: String,
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        grant_not_before: arkret_canonical::Timestamp,
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        grant_expires_at: arkret_canonical::Timestamp,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        canonical_outcome: Vec<u8>,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        canonical_metadata: Vec<u8>,
    }
    let initial_record = diesel::sql_query(
        "SELECT o.id as operation_id,(SELECT register_outcome FROM identity_creation_leases) as registration,o.reserved_grant_id, o.reserved_credential_digest, \
         o.reserved_session_grant, o.grant_not_before, o.grant_expires_at, \
         o.canonical_outcome, g.canonical_metadata \
         FROM oauth_session_grant_operations o \
         JOIN oauth_session_grants g ON g.issuance_operation_id = o.id",
    )
    .get_result::<InitialGrantRecord>(&mut conn)
    .await
    .unwrap();
    let metadata: arkret_models_identity::SessionGrantMetadata =
        serde_json::from_slice(&initial_record.canonical_metadata).unwrap();
    metadata.validate().unwrap();
    assert_eq!(
        metadata.id.uuid(),
        initial_record.reserved_grant_id,
        "the HTTP outcome must use the allocator's original record ID"
    );
    assert_eq!(metadata.id, outcome.issued_session.session_grant_id);
    assert_eq!(metadata.issuer_id, outcome.issued_session.issuer_id);
    assert_eq!(metadata.account_id, outcome.issued_session.account_id);
    assert!(initial_record.reserved_session_grant.starts_with("sg1:"));
    assert!(initial_record.canonical_outcome.starts_with(b"sg1:"));
    assert!(
        initial_record.registration["sealed"]
            .as_str()
            .is_some_and(|v| v.starts_with("sg1:"))
    );
    assert!(initial_record.registration.get("issued_session").is_none());
    assert_eq!(metadata.session_anchor_at, metadata.not_before);
    let mut reader = state.repository().await.unwrap();
    let retained = reader
        .oauth_session_grant()
        .lock_operation(Ulid::from(initial_record.operation_id))
        .await
        .unwrap();
    reader.cancel().await.unwrap();
    assert!(
        retained.reserved_session_grant.as_ref() == Some(&outcome.issued_session.session_grant),
        "the HTTP outcome must use the allocator's original opaque credential"
    );
    assert!(
        initial_record.reserved_credential_digest
            == arkret_canonical::sha256_bytes(
                outcome.issued_session.session_grant.as_str().as_bytes()
            ),
        "the reserved credential fence must bind the actual returned credential"
    );
    assert_eq!(metadata.not_before, initial_record.grant_not_before);
    assert_eq!(metadata.expires_at, initial_record.grant_expires_at);
    assert_eq!(metadata.expires_at, outcome.issued_session.expires_at);
    for timestamp in [
        initial_record.grant_not_before,
        initial_record.grant_expires_at,
    ] {
        assert_eq!(timestamp.subsec_nanosecond() % 1_000_000, 0);
    }
    // Check the canonical wire strings as well as parsed timestamp equality.
    let metadata_json: serde_json::Value =
        serde_json::from_slice(&initial_record.canonical_metadata).unwrap();
    let response_json: serde_json::Value = completed.json();
    assert_eq!(
        metadata_json["not_before"],
        serde_json::Value::String(arkret_canonical::format_timestamp_canonical(
            initial_record.grant_not_before
        ))
    );
    assert_eq!(
        metadata_json["expires_at"],
        serde_json::Value::String(arkret_canonical::format_timestamp_canonical(
            initial_record.grant_expires_at
        ))
    );
    assert_eq!(
        response_json["issued_session"]["expires_at"],
        metadata_json["expires_at"]
    );
    assert!(
        retained.canonical_outcome.as_deref()
            == Some(
                arkret_canonical::canonical_json_bytes(&outcome)
                    .unwrap()
                    .as_slice()
            ),
        "the retained outcome must be the exact canonical returned response"
    );
    let phase = diesel::sql_query("SELECT state FROM identity_creation_leases")
        .get_result::<Phase>(&mut conn)
        .await
        .unwrap();
    assert_eq!(phase.state, "completed");
    // A recorded outcome survives later expiry of the internal reservation and live lease.
    diesel::sql_query(
        "UPDATE identity_creation_leases SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    assert!(arkret_canonical::Timestamp::now() < reauthenticated.expires_at);
    for _ in 0..2 {
        let replay = state
            .request(authenticated_request(
                REGISTER_PATH,
                &reauthenticated.account_handoff_grant,
                &signing,
                &body,
            ))
            .await;
        replay.assert_status(StatusCode::OK);
        assert_eq!(replay.body(), completed.body());
    }
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);
    let conflict = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &different,
        ))
        .await;
    conflict.assert_status(StatusCode::CONFLICT);
    let problem: arkret_wire::Problem = conflict.json();
    assert_eq!(problem.code(), "duplicate_conflict");
    let wrong_key = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let wrong_holder = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &wrong_key,
            &body,
        ))
        .await;
    wrong_holder.assert_status(StatusCode::UNAUTHORIZED);
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query("UPDATE account_handoff_grants SET expires_at=clock_timestamp() WHERE consumed_at IS NOT NULL")
        .execute(&mut conn).await.unwrap();
    drop(conn);
    let expired = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    expired.assert_status(StatusCode::UNAUTHORIZED);
    assert_eq!(table_count(&state, "oauth_session_grants").await, 1);
    // Scoped rather than `drop`ped: the guards must not be part of this async
    // block's state across the `await` below.
    {
        let hosting_bodies = hosting_bodies.lock().unwrap();
        assert_eq!(hosting_bodies.len(), 3);
        assert_eq!(hosting_bodies[0], hosting_bodies[1]);
        assert_eq!(hosting_bodies[1], hosting_bodies[2]);
    }
    {
        let pcr_bodies = pcr_bodies.lock().unwrap();
        assert_eq!(pcr_bodies.len(), 5);
        assert!(pcr_bodies.iter().all(|body| body == &pcr_bodies[0]));
    }
    assert_eq!(
        peer.received_requests().await.unwrap().len(),
        requests_at_completion,
        "replaying a completed registration must not call the Station"
    );
    peer.verify().await;
}
