use arkret_models_collaboration::account_operations::AccountRegisterRequestBody;
use arkret_models_collaboration::events_payloads::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    FoundingDeviceDescriptor, FoundingDeviceHpkeKeyAlgorithm, FoundingDeviceKeyAlgorithm,
    FoundingDeviceKeyPurpose, RealmCreatePayload, RealmGenesis, RealmPurpose, SignatureMaterial,
    device_authorize_payload_digest,
};
use arkret_models_identity::{
    AccountHandoffBinding, AccountHandoffResponseBody, CanonicalSessionPublicJwk, DidDocument,
    IdentityBindingChallengeRequestBody, IdentityBindingChallengeResponseBody,
    IdentityBindingPurpose, IdentityCreationControlProofKind, IdentityCreationLease,
    IdentityCreationRegistration, InitialSessionGrantIntent, PCR_GENESIS_UNIT_KINDS,
    PrincipalRegistrationAnchor, ResolutionCommitment, UnsignedIdentityCreationControlProof,
    UnsignedIdentityCreationControlProofBody,
};
use chrono::Timelike as _;
use rand_core::RngCore as _;
use sha2::Digest as _;

use super::*;

struct LocalIdentityCreationFixture {
    challenge_request: IdentityBindingChallengeRequestBody,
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
    let created_at = chrono::Utc::now()
        .with_nanosecond(0)
        .unwrap_or_else(chrono::Utc::now);

    let mut entropy = [0_u8; 64];
    OsRng.fill_bytes(&mut entropy);
    let key_material =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&entropy, 0).unwrap();
    let draft = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            provider_endpoint: &endpoint,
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
    let normalized_did_document: DidDocument = serde_json::from_value(did_document).unwrap();
    let principal_registration_anchor = PrincipalRegistrationAnchor::WebvhRegistration {
        registration_did_operation: Box::new(draft.submit_body.clone()),
        log_entries: vec![serde_json::from_value(draft.log_entry.clone()).unwrap()],
        witness_records: Vec::new(),
        normalized_did_document,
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

    let device_key = SigningKey::generate(&mut OsRng);
    let device_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &device_key.verifying_key().to_bytes(),
    );
    let device_public_key_did =
        arkret_wire::NonEmptyString::new(format!("did:key:{device_multibase}")).unwrap();
    let algorithms = vec![
        arkret_wire::NonEmptyString::new("ak.hpke_x25519_aead_chacha20poly1305.v1".to_owned())
            .unwrap(),
    ];

    let mut authorize_payload = DeviceAuthorizePayload {
        pairing_challenge_transcript_digest: None,
        device_id: initial_session.device_id.clone(),
        device_public_key_did: device_public_key_did.clone(),
        hpke_key: hpke_key.clone(),
        algorithms: algorithms.clone(),
        device_key_algorithm: arkret_wire::NonEmptyString::new("Ed25519".to_owned()).unwrap(),
        authorized_by: DeviceOrPrincipalRef::Principal(principal_id.clone()),
        authorized_generation_ref: 1,
        scopes: None,
        not_before: created_at,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::RegistrationAnchor,
        device_signature: SignatureMaterial::NonEmptyString(
            arkret_wire::NonEmptyString::new("pending".to_owned()).unwrap(),
        ),
        recovery_session_id: None,
        applet_id: None,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
    };
    let possession_sig = device_key
        .sign(
            &authorize_payload
                .device_possession_signature_input(&arkret_wire::AccountId::new(
                    principal_id.clone(),
                    station_id.clone(),
                ))
                .unwrap(),
        )
        .to_bytes();
    authorize_payload.device_signature = SignatureMaterial::NonEmptyString(
        arkret_wire::NonEmptyString::new(Base64UrlUnpadded::encode_string(&possession_sig))
            .unwrap(),
    );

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
            realm_id: create.realm_id.clone(),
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

    let pcr_genesis_unit =
        arkret_wire::PcrGenesisUnit::new(create.into_event(), authorize.into_event()).unwrap();
    let challenge_request = IdentityBindingChallengeRequestBody {
        request_id: arkret_wire::RequestId::new(arkret_identifiers::new_prefixed_uuid7(
            "ak:request:",
        ))
        .unwrap(),
        identity_creation_lease_id: lease.identity_creation_lease_id.clone(),
        lease_fence: lease.fence,
        did: principal,
        principal_registration_anchor,
        pcr_realm_id: pcr_genesis_unit.create().realm_id.clone(),
        realm_create_payload_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&pcr_genesis_unit.create().payload).unwrap(),
        )
        .unwrap(),
        founding_authorize_payload_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&pcr_genesis_unit.founding_authorize().payload)
                .unwrap(),
        )
        .unwrap(),
        initial_session_request_digest: initial_session.canonical_request_digest().unwrap(),
    };
    challenge_request.canonical_request_digest().unwrap();

    LocalIdentityCreationFixture {
        challenge_request,
        pcr_genesis_unit,
        initial_session,
        root_seed: key_material.root_seed,
    }
}

fn build_identity_creation_register_request(
    fixture: &LocalIdentityCreationFixture,
    challenge: &IdentityBindingChallengeResponseBody,
    account_subject: &arkret_wire::Hash,
    origin: &str,
    trust_domain: &str,
) -> Result<AccountRegisterRequestBody, String> {
    let frozen_request = &fixture.challenge_request;
    let creation_events = fixture.pcr_genesis_unit.clone();
    let initial_session = fixture.initial_session.clone();
    let principal_registration_anchor = &frozen_request.principal_registration_anchor;
    let validated =
        arkret_identity::validate_principal_registration_anchor(principal_registration_anchor)
            .map_err(|error| error.to_string())?;
    let did_operation = match principal_registration_anchor {
        PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation,
            ..
        } => registration_did_operation.as_ref(),
    };
    if challenge.request_id != frozen_request.request_id
        || challenge.purpose != IdentityBindingPurpose::AccountBindingAndPcrGenesis
        || challenge.challenge_id.is_empty()
        || challenge.challenge.len() < 22
        || challenge.expires_at <= challenge.issued_at
        || challenge.expires_at - challenge.issued_at > chrono::Duration::seconds(300)
        || frozen_request.pcr_realm_id != creation_events.create().realm_id
    {
        return Err("identity-binding challenge does not match frozen context".to_owned());
    }
    let registration_did_evidence_draft =
        arkret_signatures::webvh::sign_registration_did_evidence_draft(
            did_operation,
            challenge.issued_at,
            &fixture.root_seed,
        )
        .map_err(|error| error.to_string())?;
    let unsigned_control_proof =
        UnsignedIdentityCreationControlProof::new(UnsignedIdentityCreationControlProofBody {
            proof_kind: IdentityCreationControlProofKind::DidWebvhInceptionUpdateKey,
            challenge_id: challenge.challenge_id.clone(),
            challenge: challenge.challenge.clone(),
            purpose: challenge.purpose,
            account_subject: account_subject.clone(),
            principal_id: validated.principal_id.clone(),
            did: validated.did.clone(),
            registration_anchor_digest: validated.registration_anchor_digest,
            did_version_id: validated.did_version_id,
            control_key_digest: validated.control_key_digest,
            pcr_realm_id: frozen_request.pcr_realm_id.clone(),
            realm_create_payload_digest: frozen_request.realm_create_payload_digest.clone(),
            founding_authorize_payload_digest: frozen_request
                .founding_authorize_payload_digest
                .clone(),
            initial_session_request_digest: frozen_request.initial_session_request_digest.clone(),
            genesis_unit_kinds: PCR_GENESIS_UNIT_KINDS,
            identity_creation_lease_id: frozen_request.identity_creation_lease_id.clone(),
            lease_fence: frozen_request.lease_fence,
            dpop_jkt: initial_session
                .session_public_key
                .thumbprint_sha256()
                .map_err(|error| error.to_string())?,
            audience_id: initial_session.audience_id.clone(),
            origin: arkret_wire::WebOrigin::new(origin).map_err(|error| error.to_string())?,
            trust_domain: arkret_wire::TrustDomainId::new(trust_domain.to_owned())
                .map_err(|error| error.to_string())?,
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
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
        published_identity: None,
        principal_id: validated.principal_id,
        did: validated.did.clone(),
        display_name: None,
        proof: None,
        identity_creation: Some(IdentityCreationRegistration {
            identity_creation_lease_id: frozen_request.identity_creation_lease_id.clone(),
            lease_fence: frozen_request.lease_fence,
            did: validated.did,
            principal_registration_anchor: principal_registration_anchor.clone(),
            registration_did_evidence_draft,
            control_proof,
            pcr_genesis_unit: creation_events,
            initial_session,
        }),
        policy_evidence: None,
    };
    request.validate().map_err(|error| error.to_string())?;
    Ok(request)
}

const CHALLENGE_PATH: &str = "/_arkret/gate/account/identity-binding-challenges";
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
        jti: format!("identity-http-{}", unique_test_nonce()),
        htm: "POST".to_owned(),
        htu: format!("https://example.com{path}"),
        iat: chrono::Utc::now().timestamp(),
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
    request: &arkret_models_collaboration::principal_operations::PcrGenesisAdmissionInput,
) -> arkret_models_collaboration::principal_operations::PcrGenesisAdmissionResponseBody {
    use arkret_wire::{
        Base64UrlString, CommitStreamRef, DetachedObjectSignature, DetachedSignatureAlgorithm,
        DetachedSignatureContext, DidUrl, Hash, RealmCommit, RealmCommitAuthorityRef,
        RealmCommitId,
    };
    let descriptor: arkret_models_collaboration::events_payloads::realm::FoundingDeviceDescriptor =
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
    let now = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let commit_id = RealmCommitId::from_digest([2; 32]);
    let signature = |suffix: char| DetachedObjectSignature {
        context: DetachedSignatureContext::RealmCommit,
        signature_algorithm: DetachedSignatureAlgorithm::Ed25519,
        verification_method: DidUrl::new(format!("{REGISTRATION_STATION_DID}#notary")).unwrap(),
        signed_digest: Hash::new(format!("sha256:{}", suffix.to_string().repeat(64))).unwrap(),
        created_at: now,
        signature: Base64UrlString::new(suffix.to_string()).unwrap(),
    };
    let mut create_commit = RealmCommit {
        commit_id: commit_id.clone(),
        realm_id: request.pcr_realm_id.clone(),
        stream_ref: CommitStreamRef::Realm {
            realm_id: request.pcr_realm_id.clone(),
        },
        stream_position: 0,
        previous_commit_ref: None,
        event_ref: request.genesis_unit.create().event_id.clone(),
        governance_generation: 0,
        producer_signer_fact_digest: None,
        authority_ref: RealmCommitAuthorityRef::GenesisOrChangeEvent(
            request.genesis_unit.create().event_id.clone(),
        ),
        committed_at: now,
        signature: signature('a'),
    };
    // Native PCR registration has no ordinary Human fact; seal its exact original bytes.
    let seal = |mut commit: RealmCommit| {
        let identity =
            arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"])
                .unwrap();
        commit.commit_id = RealmCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity).unwrap(),
        ));
        let unsigned =
            arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
        let key = crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&[23; 32]);
        commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmCommit,
            commit.signature.verification_method.clone(),
            now,
            &key,
        )
        .unwrap();
        commit.validate_content_address().unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &unsigned,
            DetachedSignatureContext::RealmCommit,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        commit
    };
    create_commit = seal(create_commit);
    let mut authorize_commit = RealmCommit {
        commit_id: RealmCommitId::from_digest([3; 32]),
        realm_id: request.pcr_realm_id.clone(),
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
    let outcome =
        arkret_models_collaboration::principal_operations::PcrGenesisAdmissionResponseBody {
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
                updated_at: request.registration_did_evidence.accepted_at,
            },
            commits: [create_commit, authorize_commit],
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
    let method = format!("{REGISTRATION_STATION_DID}#notary");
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
        arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now()),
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
    let linearized_at = chrono::DateTime::parse_from_rfc3339(
        request["requested_at"].as_str().expect("requested_at"),
    )
    .unwrap()
    .with_timezone(&chrono::Utc);
    serde_json::json!({
        "account_id": request["account_id"].clone(),
        "device_id": request["device_id"].clone(),
        "authorization_event_id": authorization_event_id,
        "device_generation_ref": 1,
        "action_class": request["action_class"].clone(),
        "intent_digest": request["intent_digest"].clone(),
        "decision": "allow",
        "linearization_seq": 1,
        "linearized_at": linearized_at,
        "expires_at": linearized_at + Duration::seconds(30),
        "accepted_commit_id": "ak:realm_commit:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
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
    let signing = SigningKey::generate(&mut OsRng);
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
    let challenge = state
        .request(authenticated_request(
            CHALLENGE_PATH,
            &handoff.account_handoff_grant,
            &signing,
            &fixture.challenge_request,
        ))
        .await;
    challenge.assert_status(StatusCode::OK);
    let challenge: IdentityBindingChallengeResponseBody = challenge.json();
    let wire_challenge = serde_json::to_value(&challenge).unwrap();
    assert_eq!(wire_challenge.as_object().unwrap().len(), 6);
    assert!(wire_challenge.get("account_subject").is_none());
    assert!(wire_challenge.get("log_head_digest").is_none());
    let origin = state.url_builder.http_base().origin().ascii_serialization();
    let request_body = build_identity_creation_register_request(
        &fixture,
        &challenge,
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
    assert!(
        body["identity_creation"]["control_proof"]
            .get("log_head_digest")
            .is_none()
    );
    let mut wrong_challenge = challenge.clone();
    wrong_challenge.request_id = arkret_wire::RequestId::new_v7_at(1_800_000_000_000);
    assert!(
        build_identity_creation_register_request(
            &fixture,
            &wrong_challenge,
            &handoff.account_subject,
            &origin,
            &trust_domain,
        )
        .is_err()
    );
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
        renewed_lease.identity_creation_lease_id,
        lease.identity_creation_lease_id
    );
    assert_eq!(renewed_lease.fence, lease.fence);
    assert_eq!(reauthenticated.account_subject, handoff.account_subject);
    assert_ne!(
        reauthenticated.account_handoff_grant,
        handoff.account_handoff_grant
    );
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);
    // Only current authentication changed. Keep the original challenge and proof bytes.
    let registry_calls = Arc::new(AtomicUsize::new(0));
    let registry_bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let accepted_at = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let registry_calls_for_mock = registry_calls.clone();
    let registry_bodies_for_mock = registry_bodies.clone();
    Mock::given(method("POST"))
        .and(path("/_arkret/root/identity/submit-did-operation"))
        .respond_with(move |request: &wiremock::Request| {
            registry_bodies_for_mock
                .lock()
                .unwrap()
                .push(request.body.clone());
            if registry_calls_for_mock.fetch_add(1, Ordering::SeqCst) < 2 {
                return ResponseTemplate::new(503);
            }
            let operation: arkret_models_identity::DidOperationSubmitRequestBody =
                request.body_json().unwrap();
            let validated =
                arkret_signatures::webvh::validate_principal_inception_operation(&operation)
                    .unwrap();
            ResponseTemplate::new(200).set_body_json(
                arkret_models_identity::DidOperationSubmitResponseBody {
                    status: arkret_models_identity::DidOperationSubmitStatus::Accepted,
                    did: operation.did.clone(),
                    accepted_at,
                    sequence: Some(1),
                    operation_ref: format!(
                        "{}?versionId={}",
                        operation.did, validated.did_version_id
                    ),
                    receipts: Vec::new(),
                },
            )
        })
        .expect(3)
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
            if pcr_calls_for_mock.fetch_add(1, Ordering::SeqCst) < 2 {
                return ResponseTemplate::new(503);
            }
            let body = request.body_json().unwrap();
            ResponseTemplate::new(200).set_body_json(pcr_outcome(&body))
        })
        .expect(3)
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
    assert!(peer.received_requests().await.unwrap().is_empty());
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    diesel::sql_query("UPDATE identity_creation_leases SET expires_at = $1")
        .bind::<diesel::sql_types::Timestamptz, _>(lease.expires_at)
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::sql_query(
        "UPDATE identity_binding_challenges SET expires_at = issued_at + interval '1 microsecond'",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    let expired_first_attempt = state
        .request(authenticated_request(
            REGISTER_PATH,
            &reauthenticated.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    expired_first_attempt.assert_status(StatusCode::CONFLICT);
    assert!(peer.received_requests().await.unwrap().is_empty());
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    let recovery_expires_at = arkret_canonical::normalize_timestamp_canonical(
        chrono::Utc::now() + chrono::Duration::seconds(3),
    );
    diesel::sql_query("UPDATE identity_binding_challenges SET expires_at = $1")
        .bind::<diesel::sql_types::Timestamptz, _>(recovery_expires_at)
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let mut recovery_challenge = challenge.clone();
    recovery_challenge.expires_at = recovery_expires_at;
    let body = serde_json::to_value(
        build_identity_creation_register_request(
            &fixture,
            &recovery_challenge,
            &handoff.account_subject,
            &origin,
            &trust_domain,
        )
        .unwrap(),
    )
    .unwrap();
    // The first registry call accepts the exact dispatch in the remote world,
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
    if let Ok(wait) =
        (recovery_expires_at - chrono::Utc::now() + chrono::Duration::milliseconds(100)).to_std()
    {
        tokio::time::sleep(wait).await;
    }
    // The exact registry replay succeeds, then the PCR receiver accepts while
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
    accept_current_registration_station(&state).await;
    let register: arkret_models_collaboration::account_operations::AccountRegisterRequestBody =
        serde_json::from_value(body.clone()).unwrap();
    let authorization_event_id = register
        .identity_creation
        .as_ref()
        .unwrap()
        .pcr_genesis_unit
        .founding_authorize()
        .event_id
        .clone();
    let projection_principal = register.principal_id.clone();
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
        })
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&peer)
        .await;
    let localparts_path = arkret_deployment_contracts::account_localparts_endpoint(
        peer.uri().parse().unwrap(),
        &register.principal_id,
    )
    .unwrap()
    .path()
    .to_owned();
    Mock::given(method("POST"))
        .and(path(localparts_path))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer registration-internal-channel",
        ))
        .and(wiremock::matchers::body_json(
            serde_json::json!({"localpart":"registerhttp", "is_primary":true}),
        ))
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
    let outcome: arkret_models_collaboration::account_operations::AccountRegisterResponseBody =
        completed.json();
    outcome.validate_against_request(&register).unwrap();
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct InitialGrantRecord {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        reserved_grant_id: uuid::Uuid,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        reserved_credential_digest: Vec<u8>,
        #[diesel(sql_type = diesel::sql_types::Text)]
        reserved_session_grant: String,
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        grant_not_before: chrono::DateTime<chrono::Utc>,
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        grant_expires_at: chrono::DateTime<chrono::Utc>,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        canonical_outcome: Vec<u8>,
        #[diesel(sql_type = diesel::sql_types::Binary)]
        canonical_metadata: Vec<u8>,
    }
    let initial_record = diesel::sql_query(
        "SELECT o.reserved_grant_id, o.reserved_credential_digest, \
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
    assert!(
        initial_record.reserved_session_grant == outcome.issued_session.session_grant.as_str(),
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
        assert_eq!(timestamp.timestamp_subsec_nanos() % 1_000_000, 0);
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
        initial_record.canonical_outcome
            == arkret_canonical::canonical_json_bytes(&outcome).unwrap(),
        "the retained outcome must be the exact canonical returned response"
    );
    let phase = diesel::sql_query("SELECT state FROM identity_creation_leases")
        .get_result::<Phase>(&mut conn)
        .await
        .unwrap();
    assert_eq!(phase.state, "completed");
    // A recorded outcome survives later expiry of the proof and live lease.
    diesel::sql_query(
        "UPDATE identity_creation_leases SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    diesel::sql_query("UPDATE identity_binding_challenges SET issued_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second'").execute(&mut conn).await.unwrap();
    drop(conn);
    let original_proof_expiry = register
        .identity_creation
        .as_ref()
        .unwrap()
        .control_proof
        .expires_at;
    let replay_after = original_proof_expiry + Duration::seconds(1);
    let delay = (replay_after - chrono::Utc::now())
        .to_std()
        .unwrap_or_default();
    eprintln!(
        "Completed registration; waiting until original signed proof expires at {original_proof_expiry}"
    );
    tokio::time::sleep(delay).await;
    assert!(chrono::Utc::now() > original_proof_expiry);
    assert!(chrono::Utc::now() < reauthenticated.expires_at);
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
    assert_eq!(table_count(&state, "oauth_session_grants").await, 1);
    // Scoped rather than `drop`ped: the guards must not be part of this async
    // block's state across the `await` below.
    {
        let registry_bodies = registry_bodies.lock().unwrap();
        assert_eq!(registry_bodies.len(), 3);
        assert_eq!(registry_bodies[0], registry_bodies[1]);
        assert_eq!(registry_bodies[1], registry_bodies[2]);
    }
    {
        let pcr_bodies = pcr_bodies.lock().unwrap();
        assert_eq!(pcr_bodies.len(), 3);
        assert_eq!(pcr_bodies[0], pcr_bodies[1]);
        assert_eq!(pcr_bodies[1], pcr_bodies[2]);
    }
    assert_eq!(
        peer.received_requests().await.unwrap().len(),
        requests_at_completion,
        "replaying a completed registration must not call the Station"
    );
    peer.verify().await;
}

#[tokio::test]
async fn identity_challenge_http_uses_live_authority_without_renewal_and_replays_lost_response() {
    setup();
    let Some((state, _database)) = local_handoff_state().await else {
        return;
    };
    let seed = seed_local_handoff(&state, "challengehttp").await;
    let signing = SigningKey::generate(&mut OsRng);
    let response = state
        .request(local_handoff_request(
            &state,
            &seed,
            &signing,
            test_request_id(unique_test_nonce()),
            format!("challenge-handoff-{}", unique_test_nonce()),
            TEST_STATION_AUDIENCE,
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
    let endpoint: url::Url = "https://station.example".parse().unwrap();
    let next = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &SigningKey::from_bytes(&[22; 32]).verifying_key().to_bytes(),
    );
    let inception = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            provider_endpoint: &endpoint,
            principal_endpoint: &endpoint,
            local_id: "challengehttp",
            also_known_as: &[],
            version_created_at: arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now()),
            root_seed: &[21; 32],
            next_root_public_key_multibase: &next,
            witness_policy: None,
        },
    )
    .unwrap();
    let digest = arkret_identifiers::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let principal_registration_anchor =
        arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation: Box::new(inception.submit_body.clone()),
            log_entries: vec![serde_json::from_value(inception.log_entry.clone()).unwrap()],
            witness_records: Vec::new(),
            normalized_did_document: serde_json::from_value(inception.log_entry["state"].clone())
                .unwrap(),
        };
    let body = IdentityBindingChallengeRequestBody {
        request_id: test_request_id(unique_test_nonce()),
        identity_creation_lease_id: lease.identity_creation_lease_id.clone(),
        lease_fence: lease.fence,
        did: inception.submit_body.did.clone(),
        principal_registration_anchor,
        pcr_realm_id: coauth_storage_postgres::test_utils::principal_control_realm_id(),
        realm_create_payload_digest: digest.clone(),
        founding_authorize_payload_digest: digest.clone(),
        initial_session_request_digest: digest,
    };
    let mut conn = state.repository_factory.pool().get().await.unwrap();
    // The challenge proof can outlive both credentials without extending either.
    diesel::sql_query("UPDATE identity_creation_leases SET expires_at = date_trunc('second', clock_timestamp()) + interval '20 seconds'")
        .execute(&mut conn).await.unwrap();
    diesel::sql_query("UPDATE account_handoff_grants SET expires_at = date_trunc('second', clock_timestamp()) + interval '30 seconds'")
        .execute(&mut conn).await.unwrap();
    drop(conn);
    let first = state
        .request(authenticated_request(
            CHALLENGE_PATH,
            &handoff.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    first.assert_status(StatusCode::OK);
    let challenge: IdentityBindingChallengeResponseBody = first.json();
    assert_eq!(
        (challenge.expires_at - challenge.issued_at).num_seconds(),
        300
    );
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);
    // Ignore the first outcome and retransmit the actual signed HTTP request body.
    let replay = state
        .request(authenticated_request(
            CHALLENGE_PATH,
            &handoff.account_handoff_grant,
            &signing,
            &body,
        ))
        .await;
    replay.assert_status(StatusCode::OK);
    assert_eq!(first.body(), replay.body());
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);
    assert_eq!(
        table_count(&state, "identity_creation_rate_limit_events").await,
        2
    );
    let mut second = body.clone();
    second.request_id = test_request_id(unique_test_nonce());
    let limited = state
        .request(authenticated_request(
            CHALLENGE_PATH,
            &handoff.account_handoff_grant,
            &signing,
            &second,
        ))
        .await;
    limited.assert_status(StatusCode::TOO_MANY_REQUESTS);
    let problem: arkret_wire::problem_details::Problem = limited.json();
    assert_eq!(problem.code(), arkret_wire::ErrorCode::RATE_LIMITED);
    assert!(
        problem
            .extensions
            .get("retry_after_ms")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|v| v > 0 && v <= 60_000)
    );
    assert!(limited.headers().get("retry-after").is_some());
    assert_eq!(table_count(&state, "identity_binding_challenges").await, 1);
    for (mutation, reason) in [
        (
            "consumed_at = clock_timestamp()",
            arkret_wire::ReasonCode::IDENTITY_CREATION_CHALLENGE_ALREADY_CONSUMED,
        ),
        (
            "consumed_at = NULL, issued_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second'",
            arkret_wire::ReasonCode::IDENTITY_CREATION_CHALLENGE_EXPIRED,
        ),
    ] {
        let mut conn = state.repository_factory.pool().get().await.unwrap();
        diesel::sql_query(format!("UPDATE identity_binding_challenges SET {mutation}"))
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
        let terminal = state
            .request(authenticated_request(
                CHALLENGE_PATH,
                &handoff.account_handoff_grant,
                &signing,
                &body,
            ))
            .await;
        terminal.assert_status(StatusCode::CONFLICT);
        let problem: arkret_wire::problem_details::Problem = terminal.json();
        assert_eq!(problem.code(), arkret_wire::ErrorCode::FAILED_PRECONDITION);
        assert_eq!(
            problem
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str),
            Some(reason)
        );
    }
}
