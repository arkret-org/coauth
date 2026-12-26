use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

#[test]
fn authenticated_content_source_keeps_empty_grant_refs_and_exact_intent_binding() {
    use arkret_deployment_contracts::agent_session_authority::{
        AgentSessionAuthorityRequest, AgentSessionAuthorityView,
    };
    let request: AgentSessionAuthorityRequest = serde_json::from_value(serde_json::json!({
            "agent_account_id":{"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"},
            "controller_account_id":{"principal_id":"ak:did_core:web:controller.example","station_id":"ak:did_core:web:station.example"},
            "agent_key_authorization_ref":"ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "verification_method":"did:web:agent.example#runtime-1",
            "intent_digest":format!("sha256:{}", "a".repeat(64)),
            "requested_scope":["ak.event.read"],
            "approval_evidence_refs":[],
            "resource_scope":{"realm_ids":["ak:realm:ATH75ame6bMfYpXtcoLOVb7FKmgpWVniZZqVBz1dUdQa"],"strand_ids":[],"track_names":[]}
        })).unwrap();
    let outcome = AgentSessionAuthorityView {
        budget_result: arkret_deployment_contracts::agent_session_authority::AgentIssuanceBudgetResult::NotApplicable,
        approval_required: false,
        binding: request.clone(),
        granted_scope: request.requested_scope.clone(),
        realm_ids: request.resource_scope.realm_ids.clone(),
        strand_ids: Vec::new(),
        allowed_tracks: Vec::new(),
        allowed_data_labels: Vec::new(),
        allowed_endpoints: Vec::new(),
        capability_grant_refs: Vec::new(),
        policy_refs: Vec::new(),
    };
    let scope = qualify_station_content_scope(outcome.clone(), &request).unwrap();
    assert_eq!(scope.granted_scope, request.requested_scope);
    assert_eq!(scope.capability_grant_refs.len(), 0);
    assert_eq!(scope.policy_refs.len(), 0);
    use arkret_deployment_contracts::agent_session_authority::AgentIssuanceBudgetResult as Budget;
    let checked_at = arkret_canonical::Timestamp::now();
    let mut exact = request.clone();
    exact.issuance_budget = Some(AgentIssuanceBudget {
        grant_id: arkret_identifiers::SessionGrantId::new(
            "ak:session_grant:0196419b-0000-7000-8000-000000000001",
        )
        .unwrap(),
        audience_id: request.agent_account_id.station_id.clone(),
        started_at: checked_at,
        checked_at,
        expires_at: checked_at + jiff::SignedDuration::from_secs(60),
    });
    let mut bounded = outcome.clone();
    bounded.binding = exact.clone();
    let recompute_at = checked_at + jiff::SignedDuration::from_secs(1);
    bounded.budget_result = Budget::Bounded { recompute_at };
    let window = qualify_station_content_scope(bounded.clone(), &exact)
        .unwrap()
        .issuer_window;
    assert_eq!(window, Some((checked_at, recompute_at)));
    assert!(!bounded.admits_issuance_at(&exact, recompute_at));
    bounded.budget_result = Budget::MissingEvidence;
    assert!(qualify_station_content_scope(bounded, &exact).is_err());
    let mut wrong = outcome.clone();
    wrong.binding.intent_digest =
        arkret_identifiers::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    assert!(qualify_station_content_scope(wrong, &request).is_err());
    let mut wrong = outcome.clone();
    wrong.granted_scope.push("ak.message.create".to_owned());
    assert!(qualify_station_content_scope(wrong, &request).is_err());
    let mut wrong = outcome.clone();
    wrong.allowed_tracks.push("discussion".to_owned());
    assert!(qualify_station_content_scope(wrong, &request).is_err());
    let mut wrong = outcome.clone();
    wrong.realm_ids.clear();
    assert!(qualify_station_content_scope(wrong, &request).is_err());
    let mut wrong = outcome;
    wrong.granted_scope.push("ak.event.read".to_owned());
    assert!(qualify_station_content_scope(wrong, &request).is_err());
}

#[test]
fn issued_agent_scope_details_are_consumed_without_losing_ceilings() {
    use arkret_models_kernel::session_grants::SessionGrantValidationMetadata;
    let authorization_ref = "ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let scope = EffectiveAgentSessionScope {
        issuer_window: None,
        granted_scope: vec!["ak.self.committed_event.read.scan.v1".to_owned()],
        realm_ids: vec!["ak:realm:ATH75ame6bMfYpXtcoLOVb7FKmgpWVniZZqVBz1dUdQa".to_owned()],
        strand_ids: Vec::new(),
        allowed_tracks: vec!["discussion".to_owned()],
        allowed_data_labels: vec!["private".to_owned()],
        allowed_endpoints: vec!["https://service.example/_arkret".to_owned()],
        capability_grant_refs: vec!["capability-grant".to_owned()],
        policy_refs: vec!["policy".to_owned()],
    };
    let details = materialize_agent_scope_details(
        "ak:did_core:web:controller.example",
        authorization_ref,
        &scope,
        &[],
    )
    .unwrap();
    let grant = serde_json::json!({
        "id": "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
        "issuer_id": "ak:did_core:web:account-authority.example",
        "account_id": {"principal_id":"ak:did_core:web:agent.example", "station_id":"ak:did_core:web:service.example"},
        "audience_id":"ak:did_core:web:service.example",
        "scopes":scope.granted_scope,
        "session_anchor_at":"2026-10-12T12:00:00.000Z",
        "not_before":"2026-10-12T12:00:00.000Z",
        "expires_at":"2026-10-12T12:04:00.000Z",
        "session_chain_handle":"native-agent-scope-test",
        "revocation_ref":"org.arkret.coauth.session_grant:1",
        "session_public_key":r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        "cnf_jkt":arkret_models_identity::CanonicalSessionPublicJwk::new(r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#).unwrap().thumbprint_sha256().unwrap(),
        "credential_class":"standard",
        "holder_binding":{"kind":"agent_runtime","agent_id":"ak:did_core:web:agent.example", "agent_key_authorization_event_id":authorization_ref,"verification_method":"did:web:agent.example#runtime"},
        "scope_details":details,
    });
    let consumed: SessionGrantValidationMetadata = serde_json::from_value(grant.clone()).unwrap();
    assert_eq!(serde_json::to_value(consumed).unwrap(), grant);
    assert_eq!(
        grant["scope_details"]["resources"]["realm_ids"],
        serde_json::json!(scope.realm_ids)
    );
    assert_eq!(
        grant["scope_details"]["constraints"]["allowed_data_labels"],
        serde_json::json!(scope.allowed_data_labels)
    );
}

async fn lifecycle_config(status: &str) -> (MockServer, ArkretConfig) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(arkret_deployment_contracts::agent_runtime_key::AGENT_RUNTIME_KEY_PATH))
        .and(header("authorization", "Bearer local-channel"))
        .and(body_partial_json(serde_json::json!({
            "authorization_event_id": "ak:event:AQilOsNi6WF7kBMfOVLw4LjFp75pXSq5WJ0WMmJw3kgK",
            "account_authority_id": "ak:did_core:web:coland.test",
            "agent_account_id": arkret_wire::AccountId::new("ak:did_core:web:agent.example".parse().unwrap(), "ak:did_core:web:coland.test".parse().unwrap())
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(test_runtime_key_snapshot(status, "ak:did_core:web:coland.test")),
        )
        .mount(&server)
        .await;
    let mut config = ArkretConfig {
        runtime_owning_station_identity: coauth_config::RuntimeOwningStationIdentity::fixture(
            "did:web:coland.test",
        ),
        trust_domain: Some("ak:trust_domain:authority.test".to_owned()),
        ..Default::default()
    };
    config.stations.push(coauth_config::StationConfig {
        name: "coland-test".to_owned(),
        endpoint: server.uri().parse().unwrap(),
        internal_authority_shared_secret: Some("local-channel".to_owned().into()),
        trust_domain: Some("ak:trust_domain:coland.test".to_owned()),
    });
    crate::services::station_trust::shared()
        .insert_for_test(&config.stations[0].endpoint, "ak:did_core:web:coland.test");
    (server, config)
}

#[tokio::test]
async fn authoritative_lifecycle_fail_closed() {
    let client = reqwest::Client::new();
    let event =
        arkret_identifiers::EventId::new("ak:event:AQilOsNi6WF7kBMfOVLw4LjFp75pXSq5WJ0WMmJw3kgK")
            .unwrap();
    for status in ["active", "paused"] {
        let (_server, config) = lifecycle_config(status).await;
        let view = fetch_authoritative_agent_view(
            &client,
            &config,
            "ak:did_core:web:agent.example",
            &event,
        )
        .await
        .unwrap();
        assert_eq!(
            require_live_instance(&view, event.as_str(), arkret_canonical::Timestamp::now()),
            Err(AgentAuthRejection::ProofInvalid)
        );
    }
    let (server, mut config) = lifecycle_config("active").await;
    config.runtime_owning_station_identity =
        coauth_config::RuntimeOwningStationIdentity::fixture("did:web:other.test");
    assert_eq!(
        fetch_authoritative_agent_view(&client, &config, "ak:did_core:web:agent.example", &event,)
            .await
            .unwrap_err(),
        AgentAuthRejection::PolicyUnavailable
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    assert_eq!(
        fetch_authoritative_agent_view(
            &client,
            &ArkretConfig::default(),
            "ak:did_core:web:agent.example",
            &event
        )
        .await
        .unwrap_err(),
        AgentAuthRejection::PolicyUnavailable
    );
}

#[test]
fn issuer_history_denials_and_exclusive_effective_cutoff() {
    use arkret_deployment_contracts::agent_runtime_key::RuntimeKeyStatus as Status;
    use arkret_models_collaboration::agent_operations::AgentLifecycleState;
    let mut view: arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot =
        serde_json::from_value(test_runtime_key_snapshot(
            "active",
            "ak:did_core:web:coland.test",
        ))
        .unwrap();
    let now = arkret_canonical::Timestamp::now();
    let row = view.evaluated_authorization.as_mut().unwrap();
    let event = row.authorization_event_id.clone();
    row.accepted_at = Some(now - jiff::SignedDuration::from_secs(1));
    row.effective_expires_at = Some(now);
    for (status, expected) in [
        (Status::Revoked, AgentAuthRejection::AgentKeyRevoked),
        (
            Status::GenerationFenced,
            AgentAuthRejection::AgentKeyGenerationFenced,
        ),
        (Status::Superseded, AgentAuthRejection::AgentKeyUnauthorized),
        (
            Status::Expired,
            AgentAuthRejection::AgentKeyAuthorizationExpired,
        ),
        (
            Status::Current,
            AgentAuthRejection::AgentKeyAuthorizationExpired,
        ),
    ] {
        view.evaluated_authorization.as_mut().unwrap().status = status;
        assert_eq!(
            require_live_instance(&view, event.as_str(), now),
            Err(expected)
        );
    }
    assert!(
        require_live_instance(
            &view,
            event.as_str(),
            now - jiff::SignedDuration::from_secs(1)
        )
        .is_ok()
    );
    view.lifecycle = AgentLifecycleState::Paused;
    assert_eq!(
        require_live_instance(&view, event.as_str(), now),
        Err(AgentAuthRejection::AgentPaused)
    );
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn canonical_agent_key_scope() -> String {
    let actions = [
        "ak.event.read",
        "ak.message.create",
        "ak.reaction.add",
        "ak.self.device_messages.command.ack.v1",
        "ak.self.device_messages.read.list.v1",
        "ak.self.events.command.submit.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.committed_event.resource.get.v1",
        "ak.self.committed_event.stream.subscribe.v1",
        "ak.self.keys.keypackage_claim.read.resolve.v1",
        "ak.self.keys.keypackage_disposal.read.resolve.v1",
        "ak.self.keys.keypackages.command.consume.v1",
        "ak.self.keys.keypackages.command.revoke.v1",
        "ak.self.keys.keypackages.command.upload.v1",
        "ak.self.signal.command.send.v1",
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    serde_json::json!({"actions": actions, "resources": []}).to_string()
}

fn capability_scope(actions: &[&str]) -> AgentSessionCapabilityScope {
    AgentSessionCapabilityScope {
        actions: set(actions),
        grant_refs: set(&["ak:grant:capability"]),
        ..AgentSessionCapabilityScope::default()
    }
}

fn policy_scope(actions: Option<&[&str]>) -> AgentSessionRealmPolicy {
    AgentSessionRealmPolicy {
        actions: actions.map(set),
        policy_refs: set(&["policy:2026-06-19"]),
        ..AgentSessionRealmPolicy::default()
    }
}

#[test]
fn canonical_data_labels_materialize_only_the_capability_policy_intersection() {
    let mut capability = capability_scope(&["ak.message.create"]);
    capability.realm_ids = Some(set(&["realm-a"]));
    capability.allowed_data_labels = Some(set(&["public", "confidential"]));
    let data = serde_json::json!({
        "allowed_actions":["ak.message.create"],
        "allowed_realm_ids":["realm-a"],
        "constraints":{"allowed_data_labels":["public", "restricted"]}
    });
    let policy =
        AgentSessionRealmPolicy::from_policy_data(&data).expect("canonical policy label ceiling");
    let request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let effective = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &request,
        &capability,
        Some(&policy),
        Some(&data),
        "did:example:agent",
    )
    .expect("only the common data label is issuable");
    assert_eq!(effective.allowed_data_labels, vec!["public"]);
    let constraints = materialize_agent_session_constraints(&effective).unwrap();
    assert_eq!(
        constraints["allowed_data_labels"],
        serde_json::json!(["public"])
    );
    assert!(constraints.get("allowed_data_classes").is_none());
    assert!(constraints.get("allowed_strand_ids").is_none());
}

#[test]
fn canonical_data_labels_reject_disjoint_or_missing_authority_ceilings() {
    assert_eq!(
        materialize_optional_constraint(Some(&set(&["public"])), Some(&set(&["restricted"])))
            .unwrap_err(),
        AgentAuthRejection::PolicyViolation
    );
    assert_eq!(
        materialize_optional_constraint(Some(&set(&["public"])), None).unwrap_err(),
        AgentAuthRejection::PolicyUnavailable
    );
    assert_eq!(
        materialize_optional_constraint(None, Some(&set(&["public"]))).unwrap_err(),
        AgentAuthRejection::CapabilityDenied
    );
}

#[test]
fn canonical_data_labels_keep_the_exact_strand_constraint_in_the_issuer_materializer() {
    let scope = EffectiveAgentSessionScope {
        issuer_window: None,
        granted_scope: vec![],
        realm_ids: vec!["realm-a".to_owned()],
        strand_ids: vec!["strand-a".to_owned()],
        allowed_tracks: vec!["messages".to_owned()],
        allowed_data_labels: vec!["public".to_owned()],
        allowed_endpoints: vec!["ak.self.events.command.submit.v1".to_owned()],
        capability_grant_refs: vec![],
        policy_refs: vec![],
    };
    assert_eq!(
        materialize_agent_session_constraints(&scope).unwrap(),
        serde_json::json!({
            "allowed_tracks":["messages"], "allowed_data_labels":["public"],
            "allowed_endpoints":["ak.self.events.command.submit.v1"],
            "allowed_strand_ids":["strand-a"]
        })
    );
}

fn agent_key_authorization(now: arkret_canonical::Timestamp) -> CurrentAgentAuthorization {
    CurrentAgentAuthorization {
        authorized_event_id: "ak:event:AQoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK".to_owned(),
        agent_id: "ak:did_core:web:agent.example".to_owned(),
        key_id: "runtime-key-1".to_owned(),
        verification_method: "did:web:agent.example#runtime-key-1".to_owned(),
        public_key: serde_json::json!({
            "id": "did:web:agent.example#runtime-key-1",
            "type": "Multikey",
            "controller": "did:web:agent.example",
            "publicKeyMultibase": "z6MksG8zH7ZkUVGqdnqQWUV7s6jVMrptHToH6aQahJ2HWaW1",
        }),
        accountable_principal_id: arkret_identifiers::DidCoreId::new(
            "ak:did_core:web:controller.example",
        )
        .unwrap(),
        audience: vec!["https://arkret.example/_arkret".to_owned()],
        expires_at: Some(now + jiff::SignedDuration::from_mins(15)),
    }
}

#[test]
fn authorization_binding_accepts_active_matching_key() {
    let now = arkret_canonical::Timestamp::now();
    let authorization = agent_key_authorization(now);

    validate_agent_key_authorization_binding(
        &authorization,
        now,
        "ak:did_core:web:agent.example",
        "did:web:agent.example#runtime-key-1",
        "https://arkret.example/_arkret",
    )
    .expect("active matching authorization should pass");
}

#[test]
fn authorization_binding_rejects_expired_authorization() {
    let now = arkret_canonical::Timestamp::now();
    let mut authorization = agent_key_authorization(now);
    authorization.expires_at = Some(now);

    let err = validate_agent_key_authorization_binding(
        &authorization,
        now,
        "ak:did_core:web:agent.example",
        "did:web:agent.example#runtime-key-1",
        "https://arkret.example/_arkret",
    )
    .expect_err("expired agent key authorization must fail closed");

    assert_eq!(err, AgentAuthRejection::AgentKeyAuthorizationExpired);
}

#[test]
fn authorization_binding_accepts_non_expiring_authorization() {
    let now = arkret_canonical::Timestamp::now();
    let mut authorization =
        agent_key_authorization(now - jiff::SignedDuration::from_hours((365) * 24));
    authorization.expires_at = None;

    validate_agent_key_authorization_binding(
        &authorization,
        now,
        "ak:did_core:web:agent.example",
        "did:web:agent.example#runtime-key-1",
        "https://arkret.example/_arkret",
    )
    .expect("absent expires_at means the authorization never expires by time");
}

#[test]
fn authorization_binding_rejects_wrong_audience() {
    let now = arkret_canonical::Timestamp::now();
    let authorization = agent_key_authorization(now);

    let err = validate_agent_key_authorization_binding(
        &authorization,
        now,
        "ak:did_core:web:agent.example",
        "did:web:agent.example#runtime-key-1",
        "https://evil.example/_arkret",
    )
    .expect_err("authorization audience must bind the target service");

    assert_eq!(err, AgentAuthRejection::ProofInvalid);
}

#[test]
fn authorization_binding_rejects_mismatched_verification_method() {
    let now = arkret_canonical::Timestamp::now();
    let authorization = agent_key_authorization(now);

    let err = validate_agent_key_authorization_binding(
        &authorization,
        now,
        "ak:did_core:web:agent.example",
        "did:web:agent.example#other-key",
        "https://arkret.example/_arkret",
    )
    .expect_err("authorization must bind the exact runtime verification method");

    assert_eq!(err, AgentAuthRejection::VerificationMethodPrincipalMismatch);
}

#[test]
fn canonical_agent_key_scope_dedupes_and_allows_runtime_scope() {
    let scope = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        &[
            " ak.self.events.command.submit.v1 ".to_owned(),
            "ak.message.create".to_owned(),
            "ak.self.events.command.submit.v1".to_owned(),
            "ak.self.signal.command.send.v1".to_owned(),
            "ak.reaction.add".to_owned(),
            "ak.self.keys.keypackages.command.revoke.v1".to_owned(),
            "ak.self.keys.keypackages.command.upload.v1".to_owned(),
            "ak.self.keys.keypackages.command.consume.v1".to_owned(),
            "ak.self.keys.keypackage_claim.read.resolve.v1".to_owned(),
            "ak.self.keys.keypackage_disposal.read.resolve.v1".to_owned(),
            "ak.self.device_messages.read.list.v1".to_owned(),
            "ak.self.device_messages.command.ack.v1".to_owned(),
        ],
    )
    .expect("canonical runtime scope should be accepted");

    assert_eq!(
        scope,
        vec![
            "ak.message.create".to_owned(),
            "ak.reaction.add".to_owned(),
            "ak.self.device_messages.command.ack.v1".to_owned(),
            "ak.self.device_messages.read.list.v1".to_owned(),
            "ak.self.events.command.submit.v1".to_owned(),
            "ak.self.keys.keypackage_claim.read.resolve.v1".to_owned(),
            "ak.self.keys.keypackage_disposal.read.resolve.v1".to_owned(),
            "ak.self.keys.keypackages.command.consume.v1".to_owned(),
            "ak.self.keys.keypackages.command.revoke.v1".to_owned(),
            "ak.self.keys.keypackages.command.upload.v1".to_owned(),
            "ak.self.signal.command.send.v1".to_owned(),
        ]
    );
}

#[test]
fn secure_messaging_service_scope_needs_no_realm_content_grant() {
    let requested_scope = [
        "ak.self.device_messages.command.ack.v1",
        "ak.self.device_messages.read.list.v1",
        "ak.self.keys.keypackage_claim.read.resolve.v1",
        "ak.self.keys.keypackage_disposal.read.resolve.v1",
        "ak.self.keys.keypackages.command.consume.v1",
        "ak.self.keys.keypackages.command.revoke.v1",
        "ak.self.keys.keypackages.command.upload.v1",
    ]
    .map(str::to_owned);

    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &requested_scope,
        &AgentScopeRequestInput::default(),
        &AgentSessionCapabilityScope::default(),
        None,
        None,
        "did:example:agent",
    )
    .expect("MLS and to-device operations are service-surface scope");

    assert_eq!(effective_scope.granted_scope, requested_scope);
    assert_eq!(effective_scope.capability_grant_refs.len(), 0);
}

#[test]
fn spec_agent_key_scope_object_limits_requested_actions() {
    let agent_key_scope = serde_json::json!({
        "actions": [
            "ak.self.committed_event.stream.subscribe.v1",
            "ak.event.read"
        ],
        "resources": []
    })
    .to_string();

    let scope = intersect_requested_scope_with_agent_key_scope(
        &agent_key_scope,
        &[
            "ak.self.committed_event.stream.subscribe.v1".to_owned(),
            "ak.event.read".to_owned(),
        ],
    )
    .expect("spec agent_key_scope object should act as the runtime ceiling");
    assert_eq!(
        scope,
        vec![
            "ak.event.read".to_owned(),
            "ak.self.committed_event.stream.subscribe.v1".to_owned(),
        ]
    );

    let err = intersect_requested_scope_with_agent_key_scope(
        &agent_key_scope,
        &["ak.self.events.command.submit.v1".to_owned()],
    )
    .expect_err("actions outside the signed agent_key_scope must reject");
    assert_eq!(err, AgentAuthRejection::CapabilityDenied);
}

#[test]
fn canonical_agent_key_scope_rejects_unlisted_admin_surface() {
    let err = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        &["ak.agent.deactivate".to_owned()],
    )
    .expect_err("key scope must not mint an unlisted control-plane action");

    assert_eq!(err, AgentAuthRejection::CapabilityDenied);
}

#[test]
fn canonical_agent_key_scope_rejects_unlisted_account_surface() {
    let err = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        &["ak.self.account.read.viewer.v1".to_owned()],
    )
    .expect_err("key scope must not mint an unlisted account-surface action");

    assert_eq!(err, AgentAuthRejection::CapabilityDenied);
}

#[test]
fn canonical_agent_key_scope_rejects_unknown_content_action() {
    let err = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        &["ak.message.not_registered".to_owned()],
    )
    .expect_err("unknown content actions must fail closed");

    assert_eq!(err, AgentAuthRejection::ProofInvalid);
}

#[test]
fn unregistered_events_subscribe_scope_rejects_fail_closed() {
    // The registered stream action is `ak.self.committed_event.stream.subscribe.v1`
    // (capabilities.md §5.5). `ak.self.events.subscribe` is not in the
    // closed set, and §5.0 requires verbatim `actions[]` matching with no
    // subsumption, so the canonical key scope must fail closed on it.
    let unregistered_scope = format!("ak.self.events.{}", "subscribe");
    let err = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        std::slice::from_ref(&unregistered_scope),
    )
    .expect_err("an unregistered service token must fail closed");

    assert_eq!(err, AgentAuthRejection::ProofInvalid);
}

#[test]
fn schema_external_agent_key_scope_rejects_fail_closed() {
    let err = intersect_requested_scope_with_agent_key_scope(
        "delegated-root",
        &["ak.self.committed_event.read.scan.v1".to_owned()],
    )
    .expect_err("schema-external key scope must fail closed");

    assert_eq!(err, AgentAuthRejection::ProofInvalid);
}

#[test]
fn empty_requested_scope_rejects_after_normalization() {
    let err = intersect_requested_scope_with_agent_key_scope(
        &canonical_agent_key_scope(),
        &[" ".to_owned(), String::new()],
    )
    .expect_err("empty scope must fail closed");

    assert_eq!(err, AgentAuthRejection::ProofInvalid);
}

#[test]
fn session_scope_is_requested_key_grant_policy_intersection() {
    let mut capability_scope = capability_scope(&["ak.message.create", "ak.reaction.add"]);
    capability_scope.realm_ids = Some(set(&["realm-a", "realm-b"]));
    capability_scope.allowed_tracks = Some(set(&["main", "ops"]));

    let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
    policy_scope.realm_ids = Some(set(&["realm-b", "realm-c"]));
    policy_scope.allowed_tracks = Some(set(&["main"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned(), "realm-b".to_owned()],
        track_names: vec!["main".to_owned(), "ops".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned(), "ak.reaction.add".to_owned()],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect("session scope should be narrowed to the four-way intersection");

    assert_eq!(effective_scope.granted_scope, vec!["ak.message.create"]);
    assert_eq!(effective_scope.realm_ids, vec!["realm-b"]);
    assert_eq!(effective_scope.allowed_tracks, vec!["main"]);
    assert_eq!(
        effective_scope.capability_grant_refs,
        vec!["ak:grant:capability"]
    );
    assert_eq!(effective_scope.policy_refs, vec!["policy:2026-06-19"]);
}

#[test]
fn stream_service_scope_is_not_filtered_by_content_grants() {
    let mut capability_scope = capability_scope(&["ak.event.read"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));

    let mut policy_scope = policy_scope(None);
    policy_scope.realm_ids = Some(set(&["realm-a"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &[
            "ak.self.committed_event.stream.subscribe.v1".to_owned(),
            "ak.event.read".to_owned(),
        ],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect("stream service scope and read content grant should both survive");

    assert_eq!(
        effective_scope.granted_scope,
        vec![
            "ak.event.read".to_owned(),
            "ak.self.committed_event.stream.subscribe.v1".to_owned()
        ]
    );
}

#[test]
fn stream_service_scope_survives_without_read_content_grant() {
    let mut capability_scope = capability_scope(&["ak.reaction.add"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));

    let mut policy_scope = policy_scope(None);
    policy_scope.realm_ids = Some(set(&["realm-a"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &[
            "ak.self.committed_event.stream.subscribe.v1".to_owned(),
            "ak.event.read".to_owned(),
        ],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect("service-surface access must not depend on content read grants");

    assert_eq!(
        effective_scope.granted_scope,
        vec!["ak.self.committed_event.stream.subscribe.v1"]
    );
}

#[test]
fn submit_service_scope_survives_without_message_create_content_grant() {
    let mut capability_scope = capability_scope(&["ak.event.read"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));

    let mut policy_scope = policy_scope(None);
    policy_scope.realm_ids = Some(set(&["realm-a"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &[
            "ak.self.events.command.submit.v1".to_owned(),
            "ak.message.create".to_owned(),
        ],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect("submit service scope should survive without message.create content grant");

    assert_eq!(
        effective_scope.granted_scope,
        vec!["ak.self.events.command.submit.v1"]
    );
}

#[test]
fn agent_membership_discovery_requires_its_own_key_scope_without_content_grants() {
    let operation = arkret_wire::ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1;
    let requested = vec![operation.to_owned()];
    let key = serde_json::json!({"actions": requested,"resources":[{"kind":"operation","operation":operation}]}).to_string();
    let issue = |key: &str| {
        intersect_agent_session_scope(
            key,
            &requested,
            &AgentScopeRequestInput::default(),
            &AgentSessionCapabilityScope::default(),
            None,
            None,
            "did:example:agent",
        )
    };
    let grant = issue(&key).unwrap();
    assert_eq!(grant.granted_scope, requested);
    assert!(grant.realm_ids.is_empty() && grant.strand_ids.is_empty());
    assert!(issue(&canonical_agent_key_scope()).is_err());
}

#[test]
fn account_global_service_scope_does_not_require_realm_policy() {
    let effective_scope = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &[
            "ak.self.committed_event.stream.subscribe.v1".to_owned(),
            "ak.event.read".to_owned(),
        ],
        &AgentScopeRequestInput::default(),
        &AgentSessionCapabilityScope::default(),
        None,
        None,
        "did:example:agent",
    )
    .expect("account-global service access must precede Realm content grants");

    assert_eq!(
        effective_scope.granted_scope,
        vec!["ak.self.committed_event.stream.subscribe.v1"]
    );
    assert_eq!(effective_scope.realm_ids.len(), 0);
    assert_eq!(effective_scope.policy_refs.len(), 0);
}

#[test]
fn content_only_scope_without_capability_grant_rejects_fail_closed() {
    let capability_scope = capability_scope(&["ak.event.read"]);
    let scope_request = AgentScopeRequestInput::default();
    let policy_data = serde_json::json!({});

    let err = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &scope_request,
        &capability_scope,
        None,
        Some(&policy_data),
        "did:example:agent",
    )
    .expect_err("content action without matching capability grant must fail closed");

    assert_eq!(err, AgentAuthRejection::CapabilityDenied);
}

#[test]
fn resource_scope_without_capability_selector_rejects_fail_closed() {
    let capability_scope = capability_scope(&["ak.message.create"]);
    let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
    policy_scope.realm_ids = Some(set(&["realm-a"]));
    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let err = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect_err("resource-level grant selectors must be enforced in coauth");

    assert_eq!(err, AgentAuthRejection::CapabilityDenied);
}

#[test]
fn resource_scope_without_realm_policy_rejects_fail_closed() {
    let mut capability_scope = capability_scope(&["ak.message.create"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));
    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };

    let err = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &scope_request,
        &capability_scope,
        None,
        None,
        "did:example:agent",
    )
    .expect_err("Realm policy must be present for resource-scoped sessions");

    assert_eq!(err, AgentAuthRejection::PolicyUnavailable);
}

#[test]
fn realm_policy_deny_action_rejects_effective_scope() {
    let mut capability_scope = capability_scope(&["ak.message.create"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));

    let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
    policy_scope.realm_ids = Some(set(&["realm-a"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({
        "realms": {
            "realm-a": {
                "deny_actions": ["ak.message.create"]
            }
        }
    });

    let err = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect_err("Realm policy denial must remove the action fail-closed");

    assert_eq!(err, AgentAuthRejection::PolicyViolation);
}

#[test]
fn requested_track_without_policy_coverage_rejects_fail_closed() {
    let mut capability_scope = capability_scope(&["ak.message.create"]);
    capability_scope.realm_ids = Some(set(&["realm-a"]));
    capability_scope.allowed_tracks = Some(set(&["main"]));

    let mut policy_scope = policy_scope(Some(&["ak.message.create"]));
    policy_scope.realm_ids = Some(set(&["realm-a"]));
    policy_scope.allowed_tracks = Some(set(&["ops"]));

    let scope_request = AgentScopeRequestInput {
        realm_ids: vec!["realm-a".to_owned()],
        track_names: vec!["main".to_owned()],
        ..AgentScopeRequestInput::default()
    };
    let policy_data = serde_json::json!({});

    let err = intersect_agent_session_scope(
        &canonical_agent_key_scope(),
        &["ak.message.create".to_owned()],
        &scope_request,
        &capability_scope,
        Some(&policy_scope),
        Some(&policy_data),
        "did:example:agent",
    )
    .expect_err("requested track must survive grant and policy intersection");

    assert_eq!(err, AgentAuthRejection::PolicyViolation);
}

#[test]
fn session_request_digest_ignores_signature_but_binds_scope() {
    let mut body = arkret_models_kernel::session_grants::AgentSessionGrantRequestBody {
        agent_account_id: arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
            DidCoreId::new("ak:did_core:web:coland.example").unwrap(),
        ),
        requested_scope: vec!["ak.message.create".to_owned()],
        approval_evidence_refs: None,
        agent_key_authorization_ref: arkret_identifiers::EventId::new(
            "ak:event:AQoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoK",
        )
        .unwrap(),
        agent_scope_request:
            arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
                realm_ids: vec![
                    arkret_identifiers::RealmId::new(
                        "ak:realm:AR5_BcY29XYrMbX0Y8Qiz4KDnt-NvwrXmij2C3-4UD2c",
                    )
                    .unwrap(),
                ],
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
        proof: arkret_models_kernel::session_grants::AgentSessionGrantProof {
            holder_jkt: arkret_canonical::base64url_encode([2u8; 32]),
            issuer_id: arkret_wire::DidCoreId::new("ak:did_core:web:coland.example").unwrap(),
            operation: arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
                .into(),
            http_method: "POST".into(),
            canonical_target_uri: "https://coland.example/_arkret/gate/account/session-grants"
                .into(),
            proof_kind:
                arkret_models_kernel::session_grants::AgentSessionGrantProofKind::AgentKeyProof,
            challenge: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
            request_canonical_digest: arkret_identifiers::Hash::new(format!(
                "sha256:{}",
                "0".repeat(64)
            ))
            .unwrap(),
            audience_id: arkret_identifiers::DidCoreId::new("ak:did_core:web:coland.example")
                .unwrap(),
            issued_at: "2026-09-09T00:00:00.000Z".parse().unwrap(),
            expires_at: "2026-09-09T00:05:00.000Z".parse().unwrap(),
            signature: "A".repeat(86),
            verification_method: arkret_wire::DidUrl::new("did:web:agent.example#runtime-key-1")
                .unwrap(),
        },
    };
    let digest = canonical_session_grant_request_digest_without_signature(&body)
        .expect("request digest should compute");
    body.proof.request_canonical_digest = arkret_identifiers::Hash::new(digest.clone()).unwrap();

    let mut signature_changed = body.clone();
    signature_changed.proof.signature = "Q".repeat(86);
    assert_eq!(
        canonical_session_grant_request_digest_without_signature(&signature_changed).unwrap(),
        digest
    );

    let mut scope_changed = body.clone();
    scope_changed
        .requested_scope
        .push("ak.reaction.add".to_owned());
    assert_ne!(
        canonical_session_grant_request_digest_without_signature(&scope_changed).unwrap(),
        digest
    );
}

#[test]
fn agent_refresh_digest_binds_prior_grant_authorization_audience_and_runtime_key() {
    fn digest(
        prior_session_grant: &arkret_identifiers::SessionGrantSecret,
        principal_id: &str,
        authorization_byte: u8,
        audience: &str,
        verification_method: &str,
    ) -> arkret_identifiers::Hash {
        agent_session_refresh_request_digest(
            prior_session_grant,
            &arkret_wire::AccountId::new(
                DidCoreId::new(principal_id.to_owned()).unwrap(),
                DidCoreId::new(audience.to_owned()).unwrap(),
            ),
            &arkret_identifiers::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [authorization_byte; 32],
            ),
            &DidCoreId::new(audience.to_owned()).unwrap(),
            &arkret_wire::DidUrl::new(verification_method.to_owned()).unwrap(),
        )
        .unwrap()
    }

    let base = digest(
        &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
        "ak:did_core:web:agent.example",
        1,
        "ak:did_core:web:service.example",
        "did:web:agent.example#runtime-key-1",
    );
    assert!(base.as_str().starts_with("sha256:"));

    for changed in [
        digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([12; 32]),
            "ak:did_core:web:agent.example",
            1,
            "ak:did_core:web:service.example",
            "did:web:agent.example#runtime-key-1",
        ),
        digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
            "ak:did_core:web:other-agent.example",
            1,
            "ak:did_core:web:service.example",
            "did:web:agent.example#runtime-key-1",
        ),
        digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
            "ak:did_core:web:agent.example",
            2,
            "ak:did_core:web:service.example",
            "did:web:agent.example#runtime-key-1",
        ),
        digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
            "ak:did_core:web:agent.example",
            1,
            "ak:did_core:web:other-service.example",
            "did:web:agent.example#runtime-key-1",
        ),
        digest(
            &arkret_identifiers::SessionGrantSecret::from_bytes([11; 32]),
            "ak:did_core:web:agent.example",
            1,
            "ak:did_core:web:service.example",
            "did:web:agent.example#runtime-key-2",
        ),
    ] {
        assert_ne!(changed, base);
    }
}

#[test]
fn issuer_history_and_retained_refresh_key_require_the_original_signature() {
    use arkret_deployment_contracts::agent_runtime_key::RuntimeKeyStatus;
    use arkret_models_kernel::session_grant_bodies::{
        AgentSessionGrantRefreshRequestBody, AgentSessionRefreshProof,
        AgentSessionRefreshProofContext,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    let mut view: arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot =
        serde_json::from_value(test_runtime_key_snapshot(
            "paused",
            "ak:did_core:web:coland.test",
        ))
        .unwrap();
    let key = SigningKey::from_bytes(&[71; 32]);
    let method = arkret_wire::DidUrl::new("did:web:agent.example#old").unwrap();
    let public = serde_json::json!({
        "algorithm":"Ed25519", "kty":"OKP", "verification_method":method,
        "key":arkret_canonical::base64url_encode(key.verifying_key().to_bytes()),
    });
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let row = view.evaluated_authorization.as_mut().unwrap();
    let event = row.authorization_event_id.clone();
    row.status = RuntimeKeyStatus::Superseded;
    row.public_key = Some(serde_json::from_value(public.clone()).unwrap());
    row.verification_method = Some(method.clone());
    row.accepted_at = Some(now - jiff::SignedDuration::from_secs(2));
    row.effective_expires_at = Some(now - jiff::SignedDuration::from_secs(1));
    let account = &view.agent_account_id;
    let secret = arkret_identifiers::SessionGrantSecret::from_bytes([7; 32]);
    let mut proof = AgentSessionRefreshProof {
        context: AgentSessionRefreshProofContext::V1,
        request_canonical_digest: agent_session_refresh_request_digest(
            &secret,
            account,
            &event,
            &account.station_id,
            &method,
        )
        .unwrap(),
        audience_id: account.station_id.clone(),
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(45),
        verification_method: method.clone(),
        signature: arkret_wire::Base64UrlString::new("A".repeat(86)).unwrap(),
    };
    let message = proof.canonical_signing_bytes().unwrap();
    let signature = arkret_canonical::base64url_encode(key.sign(&message).to_bytes());
    proof.signature = arkret_wire::Base64UrlString::new(signature.clone()).unwrap();
    verify_evaluated_proof(&view, account, &event, &method, &message, &signature).unwrap();
    assert_eq!(
        verify_evaluated_proof(&view, account, &event, &method, b"changed", &signature),
        Err(AgentAuthRejection::ProofInvalid)
    );
    let checkpoint = serde_json::json!({"runtime_public_key":public,"agent_key_authorization_ref":event,"verification_method":method});
    let mut request = AgentSessionGrantRefreshRequestBody {
        agent_account_id: account.clone(),
        agent_key_authorization_ref: event,
        agent_session_refresh_proof: proof,
    };
    request.validate(&secret).unwrap();
    verify_retained_refresh_key(Some(&checkpoint), &request).unwrap();
    assert_eq!(
        verify_retained_refresh_key(None, &request),
        Err(AgentAuthRejection::ProofInvalid)
    );
    request.agent_session_refresh_proof.expires_at += jiff::SignedDuration::from_secs(1);
    assert_eq!(
        verify_retained_refresh_key(Some(&checkpoint), &request),
        Err(AgentAuthRejection::ProofInvalid)
    );
}
