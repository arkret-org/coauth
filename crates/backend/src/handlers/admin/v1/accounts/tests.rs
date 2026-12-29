#![cfg(test)]

use coauth_data::personal::session::PersonalSessionOwner;
use coauth_data::{Clock, RepositoryAccess};
use coauth_principal::ConnectorAdmin;
use hyper::{Request, StatusCode};
use ulid::Ulid;

use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

#[tokio::test]
async fn test_list_and_get_accounts() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let mut state = TestState::from_pool(pool.clone()).await.unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();

    let response = state
        .request(
            Request::get("/_coauth/admin/accounts")
                .bearer(&token)
                .empty(),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    // The admin token owns an account of its own, so the listing carries
    // both it and `alice`.
    assert_eq!(body["meta"]["count"], 2);
    let entry = body["data"]
        .as_array()
        .expect("account listing")
        .iter()
        .find(|entry| entry["id"] == user.id.to_string())
        .expect("the created account is listed")
        .clone();
    let body = serde_json::json!({ "data": [entry] });
    assert_eq!(body["data"][0]["type"], "account");
    assert_eq!(body["data"][0]["id"], user.id.to_string());
    assert_eq!(body["data"][0]["attributes"]["handle"], "alice");
    assert_eq!(body["data"][0]["attributes"]["status"], "active");
    assert_eq!(
        body["data"][0]["attributes"]["primary_principal_id"],
        serde_json::Value::Null
    );
    assert_eq!(
        body["data"][0]["attributes"]["principal_ids"],
        serde_json::json!([])
    );

    let response = state
        .request(
            Request::get(format!("/_coauth/admin/accounts/{}", user.id))
                .bearer(&token)
                .empty(),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["type"], "account");
    assert_eq!(body["data"]["id"], user.id.to_string());
    assert_eq!(body["data"]["attributes"]["handle"], "alice");
    assert_eq!(body["data"]["attributes"]["status"], "active");
}

#[tokio::test]
async fn test_lock_account_and_refuse_unapproved_disable() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    // Locking and disabling are account-status transitions, so they need a
    // configured publication destination and an accepted principal binding
    // for the target account.
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();
    state.seed_principal_binding(&user, "lockdisable").await;

    let response = state
        .request(
            Request::post(format!("/_coauth/admin/accounts/{}/lock", user.id))
                .bearer(&token)
                .empty(),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["data"]["attributes"]["status"], "locked");
    assert!(body["data"]["attributes"]["locked_at"].is_string());
    assert_eq!(
        body["data"]["attributes"]["deactivated_at"],
        serde_json::Value::Null
    );

    // `disable` is a high-risk action: unlike `lock` it is only reachable
    // through an approved risk-action proposal, so the direct endpoint
    // refuses a bare call.
    let response = state
        .request(
            Request::post(format!("/_coauth/admin/accounts/{}/disable", user.id))
                .bearer(&token)
                .empty(),
        )
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json();
    assert!(
        body["errors"][0]["title"]
            .as_str()
            .unwrap()
            .contains("requires an approved risk_action_proposal_id"),
        "{body}"
    );
}

#[tokio::test]
async fn test_risk_action_execute_requires_approval_and_locks_account() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    // Executing a risk action resolves the acting admin's principal DID and
    // publishes the resulting account-status transition, so both need a
    // configured Station and an accepted binding.
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();
    state.seed_principal_binding(&user, "riskexectarget").await;
    // The proposal endpoint already resolves the acting admin's principal
    // DID, so the admin binding has to exist before the first request.
    let proposer_token = state.token_with_scope("urn:coauth:admin").await;
    let _proposer = native_admin_for_token(&mut state, &proposer_token, "riskexecproposer").await;
    let admin = native_admin_for_token(&mut state, &token, "riskexec").await;
    let admin_did = admin.principal_id.clone();

    let response = state
        .request(
            Request::post(format!("/_coauth/admin/accounts/{}/risk-action", user.id))
                .bearer(&proposer_token)
                .json(serde_json::json!({
                    "action": "lock",
                    "reason": "suspicious recovery activity",
                    "ticket": "INC-2.1",
                })),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    let proposal_id = body["proposal_id"].as_str().unwrap().to_owned();
    assert_eq!(body["approval_mode"], "durable_proposal_required");
    let approval_note = "approved for controlled executor";
    let approval_proof_jws = sign_risk_action_approval_proof(
        &admin,
        &proposal_id,
        user.id,
        "lock",
        Some("INC-2.1"),
        approval_note,
        &admin_did,
    );

    let proposal_ulid = proposal_id.parse::<ulid::Ulid>().unwrap();
    let mut check = state.repository().await.unwrap();
    let persisted = check
        .risk_action_proposals()
        .get(proposal_ulid)
        .await
        .unwrap()
        .unwrap();
    check.cancel().await.unwrap();
    assert_eq!(persisted.account_id, user.id);
    assert_eq!(persisted.action, "lock");
    assert_eq!(persisted.state.as_str(), "draft");

    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/execute",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "lock",
                "ticket": "INC-2.1",
                "execution_note": "attempt before approval",
            })),
        )
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);

    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/approve",
                user.id, proposal_id
            ))
            .bearer(&proposer_token)
            .json(serde_json::json!({
                "action": "lock",
                "ticket": "INC-2.1",
                "approval_note": approval_note,
                "approval_proof_jws": approval_proof_jws,
            })),
        )
        .await;
    response.assert_status(StatusCode::FORBIDDEN);
    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/approve",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "lock",
                "ticket": "INC-2.1",
                "approval_note": approval_note,
                "approval_proof_jws": approval_proof_jws,
            })),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["approval_state"], "approved");
    let mut check = state.repository().await.unwrap();
    let persisted = check
        .risk_action_proposals()
        .get(proposal_ulid)
        .await
        .unwrap()
        .unwrap();
    check.cancel().await.unwrap();
    assert_eq!(persisted.state.as_str(), "approved");
    assert_eq!(persisted.approval_proofs.len(), 1);

    // A later failure in the caller transaction must leave the approved
    // proposal usable by the real HTTP execution below.
    let mut rollback = state.repository().await.unwrap();
    rollback
        .risk_action_proposals()
        .mark_executed(proposal_ulid, state.clock.now())
        .await
        .unwrap();
    rollback.cancel().await.unwrap();
    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/execute",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "lock",
                "ticket": "INC-2.1",
                "execution_note": "execute approved lock",
            })),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["execution_state"], "mutation_recorded");
    assert_eq!(body["mutation_kind"], "account_locked");
    assert_eq!(body["account"]["data"]["attributes"]["status"], "locked");
    assert!(body["account"]["data"]["attributes"]["locked_at"].is_string());

    let mut check = state.repository().await.unwrap();
    let persisted = check
        .risk_action_proposals()
        .get(proposal_ulid)
        .await
        .unwrap()
        .unwrap();
    check.cancel().await.unwrap();
    assert_eq!(persisted.state.as_str(), "executed");
    assert!(persisted.executed_at.is_some());

    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/execute",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "lock",
                "ticket": "INC-2.1",
                "execution_note": "replay approved lock",
            })),
        )
        .await;
    response.assert_status(StatusCode::CONFLICT);

    let response = state
        .request(
            Request::get(format!(
                "/_coauth/admin/accounts/{}/risk-action/current",
                user.id
            ))
            .bearer(&token)
            .empty(),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(
        body["data"]["attributes"]["lifecycle_state"],
        "mutation_recorded"
    );

    let mut repo = state.repository().await.unwrap();
    let updated = repo.user().lookup(user.id).await.unwrap().unwrap();
    repo.cancel().await.unwrap();
    assert!(updated.locked_at.is_some());
}

#[tokio::test]
async fn test_risk_action_approve_rejects_forged_approved_by_threshold_bypass() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    // The proposal workflow resolves the acting admin's principal DID
    // through the accepted-binding projection.
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();
    state
        .seed_principal_binding(&user, "riskapprovetarget")
        .await;
    let proposer_token = state.token_with_scope("urn:coauth:admin").await;
    let _proposer =
        native_admin_for_token(&mut state, &proposer_token, "riskapproveproposer").await;
    let admin = native_admin_for_token(&mut state, &token, "riskapprove").await;
    let admin_did = admin.principal_id.clone();

    let response = state
        .request(
            Request::post(format!("/_coauth/admin/accounts/{}/risk-action", user.id))
                .bearer(&proposer_token)
                .json(serde_json::json!({
                    "action": "disable",
                    "reason": "confirmed account takeover",
                    "ticket": "INC-SEC-COA-1",
                })),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    let proposal_id = body["proposal_id"].as_str().unwrap().to_owned();
    let proposal_ulid = proposal_id.parse::<ulid::Ulid>().unwrap();
    let approval_note = "first real admin approval";
    let approval_proof_jws = sign_risk_action_approval_proof(
        &admin,
        &proposal_id,
        user.id,
        "disable",
        Some("INC-SEC-COA-1"),
        approval_note,
        &admin_did,
    );

    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/approve",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "disable",
                "ticket": "INC-SEC-COA-1",
                "approval_note": approval_note,
                "approval_proof_jws": approval_proof_jws,
            })),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    assert_eq!(body["approval_state"], "draft");
    let authenticated_admin_id = body["approved_by"].as_str().unwrap().to_owned();

    let mut check = state.repository().await.unwrap();
    let persisted = check
        .risk_action_proposals()
        .get(proposal_ulid)
        .await
        .unwrap()
        .unwrap();
    check.cancel().await.unwrap();
    assert_eq!(persisted.required_approvals, 2);
    assert_eq!(persisted.state.as_str(), "draft");
    assert_eq!(persisted.approval_proofs.len(), 1);
    assert_eq!(
        persisted.approval_proofs[0].admin_id.as_str(),
        authenticated_admin_id
    );

    for forged_approved_by in [
        "ak:did_core:web:forged-admin-one.example",
        "ak:did_core:web:forged-admin-two.example",
    ] {
        let response = state
            .request(
                Request::post(format!(
                    "/_coauth/admin/accounts/{}/risk-action/{}/approve",
                    user.id, proposal_id
                ))
                .bearer(&token)
                .json(serde_json::json!({
                    "action": "disable",
                    "ticket": "INC-SEC-COA-1",
                    "approved_by": forged_approved_by,
                    "approval_note": "attempt forged threshold bypass",
                    "approval_proof_jws": "protected..signature",
                })),
            )
            .await;
        response.assert_status(StatusCode::BAD_REQUEST);

        let mut check = state.repository().await.unwrap();
        let persisted = check
            .risk_action_proposals()
            .get(proposal_ulid)
            .await
            .unwrap()
            .unwrap();
        check.cancel().await.unwrap();
        assert_eq!(persisted.state.as_str(), "draft");
        assert_eq!(persisted.approval_proofs.len(), 1);
        assert_eq!(
            persisted.approval_proofs[0].admin_id.as_str(),
            authenticated_admin_id
        );
    }

    let response = state
        .request(
            Request::post(format!(
                "/_coauth/admin/accounts/{}/risk-action/{}/execute",
                user.id, proposal_id
            ))
            .bearer(&token)
            .json(serde_json::json!({
                "action": "disable",
                "ticket": "INC-SEC-COA-1",
                "execution_note": "attempt before real N-of-M approval",
            })),
        )
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_account_dids_list_uses_accepted_binding_projection() {
    setup();
    let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    // The inventory projects accepted principal bindings only, so the
    // account needs one against a configured Station audience.
    let mut state = TestState::from_pool_with_station(pool.clone())
        .await
        .unwrap();
    let token = state.token_with_scope("urn:coauth:admin").await;

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &*state.clock, "alice".to_owned())
        .await
        .unwrap();
    repo.save().await.unwrap();
    let bound_principal_id = state.seed_principal_binding(&user, "didinventory").await;
    let missing = state
        .request(Request::get("/_coauth/admin/accounts").empty())
        .await;
    missing.assert_status(StatusCode::UNAUTHORIZED);
    assert_eq!(missing.headers()["www-authenticate"], "Bearer");

    let response = state
        .request(
            Request::post(format!("/_coauth/admin/accounts/{}/dids", user.id))
                .bearer(&token)
                .json(serde_json::json!({
                    "did": "did:web:other.example",
                    "kind": "primary",
                    "control_proof": {},
                    "make_primary": true,
                })),
        )
        .await;
    assert!(matches!(
        response.status(),
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
    ));

    let response = state
        .request(
            Request::get(format!("/_coauth/admin/accounts/{}/dids", user.id))
                .bearer(&token)
                .empty(),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let body: serde_json::Value = response.json();
    let did = body["data"][0]["did"].as_str().unwrap().to_owned();
    // `data[].did` is the complete DID; `seed_principal_binding` returns
    // the stable core id it projects to. Comparing the two directly was
    // comparing a DID against a `ak:did_core:` core id.
    assert_eq!(
        arkret_identifiers::project_did_to_core_id(
            &arkret_identifiers::Did::new(did.clone()).unwrap()
        )
        .unwrap()
        .as_str(),
        bound_principal_id
    );
    assert_eq!(body["data"][0]["state"], "active");
    assert_eq!(body["data"][0]["active"], true);
    assert_eq!(body["meta"]["supports_write_operations"], true);
    assert_eq!(body["data"][0]["did"], did);
    let url = format!("/_coauth/admin/accounts/{}/dids/{did}", user.id);
    let mut repo = state.repository().await.unwrap();
    let session = repo
        .browser_session()
        .add(&mut rng, &*state.clock, &user, None)
        .await
        .unwrap();
    let grant = state
        .seed_device_grant(
            &mut repo,
            &session,
            "ak:device:0196419b-0000-7000-8000-000000000007",
        )
        .await;
    repo.save().await.unwrap();
    let response = state
        .request(
            Request::delete(&url)
                .bearer(&token)
                .json(serde_json::json!({"revoke_related_sessions":true})),
        )
        .await;
    response.assert_status(StatusCode::OK);
    let mut repo = state.repository().await.unwrap();
    assert!(
        repo.oauth_session_grant()
            .lookup(grant.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        repo.principal_did()
            .get_by_principal_id(&bound_principal_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.browser_session()
            .lookup(session.id)
            .await
            .unwrap()
            .unwrap()
            .finished_at
            .is_some()
    );
    repo.cancel().await.unwrap();
    state
        .request(Request::delete(&url).bearer(&token).empty())
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

struct NativeAdminFixture {
    principal_id: String,
    root_seed: [u8; 32],
    control_method: String,
}

/// The fixture transports one complete SDK-verified principal history;
/// other resolutions still use the original Station issuer resolver.
struct NativeAdminResolver {
    base: crate::services::did_resolver::DidResolverServiceHandle,
    resolution: crate::services::did_resolver::DidResolution,
}

#[async_trait::async_trait]
impl crate::services::did_resolver::DidResolverService for NativeAdminResolver {
    fn service_id(&self, config: &coauth_config::ArkretConfig) -> arkret_identifiers::DidCoreId {
        self.base.service_id(config)
    }
    fn issuer_did(&self, config: &coauth_config::ArkretConfig) -> arkret_identifiers::Did {
        self.base.issuer_did(config)
    }
    fn resolver_egress_policy(&self) -> &crate::services::did_resolver::ResolverEgressPolicy {
        self.base.resolver_egress_policy()
    }
    async fn primary_did_for_user(
        &self,
        repo: &mut coauth_data::BoxRepository,
        station_id: &arkret_identifiers::DidCoreId,
        user: &coauth_data::User,
    ) -> Result<arkret_identifiers::Did, crate::services::session_grant::SessionGrantError> {
        self.base.primary_did_for_user(repo, station_id, user).await
    }
    async fn resolve_did_document(
        &self,
        http: &reqwest::Client,
        url: &coauth_data::UrlBuilder,
        config: &coauth_config::ArkretConfig,
        keyring: &coauth_keyring::Keyring,
        repo: &mut coauth_data::BoxRepository,
        did: &str,
    ) -> Result<
        crate::services::did_resolver::DidResolution,
        crate::services::did_resolver::DidResolveError,
    > {
        if did == self.resolution.document.id.as_str() {
            return Ok(self.resolution.clone());
        }
        self.base
            .resolve_did_document(http, url, config, keyring, repo, did)
            .await
    }
    async fn resolve_did_binding_evidence(
        &self,
        http: &reqwest::Client,
        url: &coauth_data::UrlBuilder,
        config: &coauth_config::ArkretConfig,
        keyring: &coauth_keyring::Keyring,
        repo: &mut coauth_data::BoxRepository,
        did: &str,
    ) -> Result<
        crate::services::did_resolver::DidResolution,
        crate::services::did_resolver::DidResolveError,
    > {
        if did == self.resolution.document.id.as_str() {
            return Ok(self.resolution.clone());
        }
        self.base
            .resolve_did_binding_evidence(http, url, config, keyring, repo, did)
            .await
    }
}

async fn native_admin_for_token(
    state: &mut TestState,
    token: &str,
    label: &str,
) -> NativeAdminFixture {
    use coauth_data::user::PrincipalDidRepository as _;

    let mut repo = state.repository().await.unwrap();
    let access = repo
        .personal_access_token()
        .find_by_token(token)
        .await
        .unwrap()
        .unwrap();
    let session = repo
        .personal_session()
        .lookup(access.session_id)
        .await
        .unwrap()
        .unwrap();
    let PersonalSessionOwner::User(user_id) = session.owner else {
        panic!("admin test token should be user-owned");
    };
    let user = repo.user().lookup(user_id).await.unwrap().unwrap();
    repo.cancel().await.unwrap();

    let root_seed = [93; 32];
    let anchor = coauth_storage_postgres::test_utils::principal_registration_anchor_fixture(
        &format!("{label}-{}", user.id),
        root_seed,
    );
    let arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
        log_entries,
        witness_records,
        normalized_did_document,
        ..
    } = &anchor;
    let entries: Vec<serde_json::Value> = log_entries
        .iter()
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect();
    let witnesses: Vec<serde_json::Value> = witness_records
        .iter()
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect();
    let document = normalized_did_document.to_w3c().unwrap();
    let did = document.id.clone();
    let verified =
        arkret_identity::verify_did_webvh_v1_log_and_witness_records(&did, &entries, &witnesses)
            .unwrap();
    let public_key =
        arkret_canonical::decode_ed25519_multibase(&verified.log.active_update_keys[0]).unwrap();
    assert_eq!(
        public_key,
        crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes(&root_seed)
            .verifying_key()
            .to_bytes()
    );
    let control_key_digest = arkret_wire::Hash::new(format!(
        "sha256:{}",
        arkret_canonical::sha256_hex(public_key)
    ))
    .unwrap();
    let key_log_head = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(entries.last().unwrap()).unwrap(),
    )
    .unwrap();
    let principal_id = arkret_identifiers::project_did_to_core_id(&did).unwrap();
    let version_id = verified.log.head_version_id;
    let authority = crate::services::station_trust::owning_station_did_for(&state.arkret_config);
    let (_, audience) = state
        .station_admin
        .as_ref()
        .account_status_destination()
        .unwrap();
    let mut receipt = coauth_storage_postgres::test_utils::account_binding_receipt(
        authority.as_str(),
        did.clone(),
        &version_id,
        key_log_head.clone(),
    );
    receipt.account_subject = crate::handlers::arkret::account_subject(&audience, user.id).unwrap();
    receipt.control_key_digest = control_key_digest.clone();
    receipt.registration_anchor_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&anchor).unwrap()).unwrap();
    receipt.issued_at = state.clock.now();
    receipt.validate_shape().unwrap();
    let input = coauth_data::user::VerifiedPrincipalDidBindingInput {
        audience_id: audience.clone(),
        principal_id: principal_id.clone(),
        key_log_head: key_log_head.clone(),
        verified_did: did.clone(),
        verified_version_id: version_id.clone(),
        binding_receipt_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&receipt).unwrap(),
        )
        .unwrap(),
        binding_receipt: receipt,
        accepted_id: audience.clone(),
        binding_revision: 1,
        account_id: coauth_storage_postgres::test_utils::account_id(
            principal_id.as_str(),
            audience.as_str(),
        ),
        principal_control_realm_id: coauth_storage_postgres::test_utils::principal_control_realm_id(
        ),
    };
    let resolution = crate::services::did_resolver::DidResolution {
        document: serde_json::from_value(verified.log.head_state).unwrap(),
        source: crate::services::did_resolver::DidResolutionSource::DidWebvh,
        verified_local_binding: false,
        key_log_head: Some(key_log_head),
        closed_method_evidence: Some(crate::services::did_resolver::WebvhBindingPins {
            version_id: arkret_wire::NonEmptyString::new(version_id).unwrap(),
            control_key_digest,
        }),
    };
    state.did_resolver_service_override = Some(std::sync::Arc::new(NativeAdminResolver {
        base: state.did_resolver_service_override.clone().unwrap(),
        resolution,
    }));
    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let binding = repo
        .principal_did()
        .add_verified(&mut rng, state.clock.as_ref(), &user, input)
        .await
        .unwrap();
    crate::services::account_status_publication::author_and_enqueue_transition(
        &mut repo,
        &mut rng,
        state.clock.as_ref(),
        state.station_admin.as_ref(),
        &state.keyring,
        crate::services::station_trust::owning_station_id_for(&state.arkret_config).as_str(),
        &user,
        &binding,
        arkret_models_kernel::objects::account_status::AccountStatus::Active,
        None,
        state.clock.now(),
        &state.account_status_issuer_context(),
    )
    .await
    .unwrap();
    repo.save().await.unwrap();
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&public_key);
    NativeAdminFixture {
        principal_id: principal_id.to_string(),
        root_seed,
        control_method: format!("did:key:{multibase}#{multibase}"),
    }
}

fn sign_risk_action_approval_proof(
    admin: &NativeAdminFixture,
    proposal_id: &str,
    account_id: Ulid,
    action: &str,
    ticket: Option<&str>,
    approval_note: &str,
    approved_by: &str,
) -> String {
    let payload = super::risk_action::risk_action_approval_transcript_bytes(
        proposal_id,
        account_id,
        action,
        ticket,
        approval_note,
        approved_by,
    )
    .unwrap();
    crate::arkret_key_bridge::sdk_detached_jws_for_test(
        &admin.root_seed,
        &admin.control_method,
        &payload,
    )
}
