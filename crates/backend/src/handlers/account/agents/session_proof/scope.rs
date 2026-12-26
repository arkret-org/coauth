use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct AgentSessionCapabilityScope {
    pub(super) actions: BTreeSet<String>,
    pub(super) realm_ids: Option<BTreeSet<String>>,
    pub(super) strand_ids: Option<BTreeSet<String>>,
    pub(super) allowed_tracks: Option<BTreeSet<String>>,
    pub(super) allowed_data_labels: Option<BTreeSet<String>>,
    pub(super) allowed_endpoints: Option<BTreeSet<String>>,
    pub(super) grant_refs: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct AgentSessionRealmPolicy {
    pub(super) actions: Option<BTreeSet<String>>,
    pub(super) realm_ids: Option<BTreeSet<String>>,
    pub(super) strand_ids: Option<BTreeSet<String>>,
    pub(super) allowed_tracks: Option<BTreeSet<String>>,
    pub(super) allowed_data_labels: Option<BTreeSet<String>>,
    pub(super) allowed_endpoints: Option<BTreeSet<String>>,
    pub(super) policy_refs: BTreeSet<String>,
}

impl AgentSessionRealmPolicy {
    pub(super) fn from_policy_data(data: &Value) -> Option<Self> {
        let mut policy = Self::default();
        let mut found_projection = false;
        visit_agent_scope_projection_objects(data, &mut |projection| {
            if merge_policy_projection(projection, &mut policy) {
                found_projection = true;
            }
        });
        if found_projection { Some(policy) } else { None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EffectiveAgentSessionScope {
    pub(super) issuer_window: Option<(arkret_canonical::Timestamp, arkret_canonical::Timestamp)>,
    pub(super) granted_scope: Vec<String>,
    pub(super) realm_ids: Vec<String>,
    pub(super) strand_ids: Vec<String>,
    pub(super) allowed_tracks: Vec<String>,
    pub(super) allowed_data_labels: Vec<String>,
    pub(super) allowed_endpoints: Vec<String>,
    pub(super) capability_grant_refs: Vec<String>,
    pub(super) policy_refs: Vec<String>,
}

pub(super) fn materialize_agent_session_constraints(
    scope: &EffectiveAgentSessionScope,
) -> Result<Value, AgentAuthRejection> {
    let mut constraints = serde_json::json!({
        "allowed_tracks": scope.allowed_tracks,
        "allowed_data_labels": scope.allowed_data_labels,
        "allowed_endpoints": scope.allowed_endpoints,
    });
    if !scope.strand_ids.is_empty() {
        constraints["allowed_strand_ids"] = serde_json::to_value(&scope.strand_ids)
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    }
    Ok(constraints)
}

pub(super) fn materialize_agent_scope_details(
    controller_principal_id: &str,
    authorization_ref: &str,
    effective_scope: &EffectiveAgentSessionScope,
    participations: &[arkret_models_kernel::governance::agent_participation::AgentParticipationView],
) -> Result<serde_json::Map<String, Value>, AgentAuthRejection> {
    let constraints = materialize_agent_session_constraints(effective_scope)?;

    let mut scope_details = serde_json::Map::from_iter([
        (
            "controller_principal_id".to_owned(),
            serde_json::json!(controller_principal_id),
        ),
        // Issuing key authorization, retained so introspection can fail the
        // grant closed at use time once the key is revoked (pause /
        // deactivate / superseded_by_repairing) instead of letting the token
        // live out its natural TTL (key-management §3.6.1).
        (
            "agent_key_authorization_event_id".to_owned(),
            serde_json::json!(authorization_ref),
        ),
        (
            "realm_ids".to_owned(),
            serde_json::json!(&effective_scope.realm_ids),
        ),
        (
            "strand_ids".to_owned(),
            serde_json::json!(&effective_scope.strand_ids),
        ),
        (
            "resources".to_owned(),
            serde_json::json!({
                "realm_ids": &effective_scope.realm_ids,
                "strand_ids": &effective_scope.strand_ids,
            }),
        ),
        ("constraints".to_owned(), constraints),
        (
            "capability_grant_ids".to_owned(),
            serde_json::json!(&effective_scope.capability_grant_refs),
        ),
        (
            "policy_refs".to_owned(),
            serde_json::json!(&effective_scope.policy_refs),
        ),
    ]);
    if !participations.is_empty() {
        scope_details.insert(
            "participations".to_owned(),
            serde_json::to_value(participations).map_err(|_| AgentAuthRejection::ProofInvalid)?,
        );
    }

    Ok(scope_details)
}

/// The owning Station supplies source qualification; local provider policy
/// storage is never a replica of Realm membership, grants or governance.
pub(super) async fn station_content_authority(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    requested_scope: &[String],
    resource_scope: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
    intent_digest: arkret_identifiers::Hash,
    approval_evidence_refs: &[arkret_identifiers::EventId],
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<
    (
        arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityRequest,
        arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityView,
    ),
    AgentAuthRejection,
> {
    use arkret_deployment_contracts::agent_session_authority::{
        AGENT_SESSION_AUTHORITY_PATH, AgentSessionAuthorityRequest, AgentSessionAuthorityView,
    };

    use crate::services::peer_protocol_client::InternalAuthorityChannel;
    let source = view
        .current_key_authorization
        .as_deref()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?
        .reducer_input()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let payload =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            source,
        )
        .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    let agent = source
        .actor_id
        .as_account_id()
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let controller = source
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or(AgentAuthRejection::ProofInvalid)?;
    let request = AgentSessionAuthorityRequest {
        agent_account_id: agent.clone(),
        controller_account_id: controller.clone(),
        agent_key_authorization_ref: source.event_id.clone(),
        verification_method: payload.public_key.verification_method,
        intent_digest,
        issuance_budget,
        requested_scope: requested_scope.to_vec(),
        resource_scope,
        approval_evidence_refs: approval_evidence_refs.to_vec(),
    };
    let station = config
        .owning_station()
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    let station_id = crate::services::station_trust::effective_audience_shared(station)
        .ok_or(AgentAuthRejection::PolicyUnavailable)?;
    if station_id != agent.station_id || station_id != controller.station_id {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    let channel = InternalAuthorityChannel::new(
        &station.endpoint,
        http,
        station.internal_authority_shared_secret(),
        station_id,
    )
    .map_err(|_| AgentAuthRejection::PolicyUnavailable)?;
    let outcome: AgentSessionAuthorityView = channel
        .post_private_json(
            "private_agent_session_authority",
            AGENT_SESSION_AUTHORITY_PATH,
            &request,
            None,
        )
        .await
        .map_err(|error| {
            tracing::warn!(%error,"owning Station Agent content source read failed");
            AgentAuthRejection::PolicyUnavailable
        })?;
    Ok((request, outcome))
}

pub(super) async fn station_content_scope(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    requested_scope: &[String],
    resource_scope: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
    intent_digest: arkret_identifiers::Hash,
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let (request, outcome) = station_content_authority(
        http,
        config,
        view,
        requested_scope,
        resource_scope,
        intent_digest,
        &[],
        issuance_budget,
    )
    .await?;
    qualify_station_content_scope(outcome, &request)
}

pub(super) fn qualify_station_content_scope(
    outcome: arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityView,
    request: &arkret_deployment_contracts::agent_session_authority::AgentSessionAuthorityRequest,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let requested_scope = &request.requested_scope;
    if outcome.approval_required
        || !outcome.matches_request(request)
        || outcome
            .granted_scope
            .iter()
            .any(|action| !requested_scope.contains(action))
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    if outcome.granted_scope.is_empty() {
        return Err(AgentAuthRejection::CapabilityDenied);
    }
    if outcome.granted_scope.iter().collect::<BTreeSet<_>>().len() != outcome.granted_scope.len() {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    if outcome.strand_ids != request.resource_scope.strand_ids
        || outcome.realm_ids != request.resource_scope.realm_ids
        || outcome.allowed_tracks
            != request
                .resource_scope
                .track_names
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        || !outcome.allowed_data_labels.is_empty()
        || !outcome.allowed_endpoints.is_empty()
    {
        return Err(AgentAuthRejection::PolicyUnavailable);
    }
    // Reduce the authenticated exact response to an issuer interval only
    // after binding its key, scope, authority and ledger reservation.
    let issuer_window = request
        .issuance_budget
        .as_ref()
        .map(|budget| {
            if !outcome.admits_issuance_at(request, budget.checked_at) {
                return Err(AgentAuthRejection::PolicyUnavailable);
            }
            use arkret_deployment_contracts::agent_session_authority::AgentIssuanceBudgetResult;
            let end = match outcome.budget_result {
                AgentIssuanceBudgetResult::Bounded { recompute_at } => {
                    recompute_at.min(budget.expires_at)
                }
                AgentIssuanceBudgetResult::NotApplicable => budget.expires_at,
                AgentIssuanceBudgetResult::MissingEvidence => {
                    return Err(AgentAuthRejection::PolicyUnavailable);
                }
            };
            Ok((budget.checked_at, end))
        })
        .transpose()?;
    Ok(EffectiveAgentSessionScope {
        issuer_window,
        granted_scope: outcome.granted_scope,
        realm_ids: outcome.realm_ids.iter().map(ToString::to_string).collect(),
        strand_ids: outcome.strand_ids.iter().map(ToString::to_string).collect(),
        allowed_tracks: outcome.allowed_tracks,
        allowed_data_labels: outcome.allowed_data_labels,
        allowed_endpoints: outcome.allowed_endpoints,
        capability_grant_refs: outcome
            .capability_grant_refs
            .iter()
            .map(ToString::to_string)
            .collect(),
        policy_refs: outcome.policy_refs,
    })
}

pub(crate) async fn revalidate_content_session_scope(
    http: &reqwest::Client,
    config: &ArkretConfig,
    view: &arkret_deployment_contracts::agent_runtime_key::AgentRuntimeKeySnapshot,
    scopes: &[String],
    details: &serde_json::Map<String, Value>,
    intent_digest: arkret_identifiers::Hash,
    issuance_budget: Option<AgentIssuanceBudget>,
) -> Result<Option<(arkret_canonical::Timestamp, arkret_canonical::Timestamp)>, AgentAuthRejection>
{
    let resources:arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope=
        serde_json::from_value(serde_json::json!({
            "realm_ids":details.get("realm_ids").ok_or(AgentAuthRejection::ProofInvalid)?,
            "strand_ids":details.get("strand_ids").ok_or(AgentAuthRejection::ProofInvalid)?,
            "track_names":details.get("constraints").and_then(|value|value.get("allowed_tracks")).ok_or(AgentAuthRejection::ProofInvalid)?,
        })).map_err(|_|AgentAuthRejection::ProofInvalid)?;
    if resources.realm_ids.is_empty() && resources.strand_ids.is_empty() {
        return if scopes
            .iter()
            .all(|scope| service_surface_scope_token(scope))
        {
            Ok(None)
        } else {
            Err(AgentAuthRejection::CapabilityDenied)
        };
    }
    let current = station_content_scope(
        http,
        config,
        view,
        scopes,
        resources,
        intent_digest,
        issuance_budget,
    )
    .await?;
    if current.granted_scope.iter().collect::<BTreeSet<_>>()
        != scopes.iter().collect::<BTreeSet<_>>()
    {
        return Err(AgentAuthRejection::CapabilityDenied);
    }
    // Retain the predecessor's exact claims; current supply is only a gate.
    Ok(current.issuer_window)
}

pub(super) fn intersect_agent_session_scope(
    agent_key_scope: &str,
    requested_scope: &[String],
    scope_request: &AgentScopeRequestInput,
    capability_scope: &AgentSessionCapabilityScope,
    realm_policy: Option<&AgentSessionRealmPolicy>,
    policy_data: Option<&Value>,
    agent_id: &str,
) -> Result<EffectiveAgentSessionScope, AgentAuthRejection> {
    let key_scope =
        intersect_requested_scope_with_agent_key_scope(agent_key_scope, requested_scope)?;
    let mut denied_content_scope = false;
    let mut granted_scope = Vec::new();
    for token in key_scope {
        if service_surface_scope_token(&token) {
            granted_scope.push(token);
        } else if content_capability_scope_token(&token)? {
            if capability_scope.actions.contains(&token) {
                granted_scope.push(token);
            } else {
                denied_content_scope = true;
            }
        } else {
            return Err(AgentAuthRejection::ProofInvalid);
        }
    }
    if granted_scope.is_empty() {
        return if denied_content_scope {
            Err(AgentAuthRejection::CapabilityDenied)
        } else {
            Err(AgentAuthRejection::ProofInvalid)
        };
    }

    if let Some(policy) = realm_policy
        && let Some(policy_actions) = policy.actions.as_ref()
    {
        granted_scope.retain(|token| policy_actions.contains(token));
        if granted_scope.is_empty() {
            return Err(AgentAuthRejection::PolicyViolation);
        }
    }

    let content_resource_scoped = granted_scope
        .iter()
        .any(|token| !service_surface_scope_token(token) && realm_resource_scope_token(token));
    // Account-global agent service endpoints (for example the self event
    // stream) do not become Realm-scoped merely because their operation name
    // contains `events`. Content actions and explicit resource selectors must
    // still fail closed through the Realm capability/policy intersection.
    let resource_scoped =
        content_resource_scoped || scope_request_has_resource_selectors(scope_request);

    let (
        realm_ids,
        strand_ids,
        allowed_tracks,
        allowed_data_labels,
        allowed_endpoints,
        policy_refs,
    ) = if resource_scoped {
        let policy = realm_policy.ok_or(AgentAuthRejection::PolicyUnavailable)?;
        let (realm_ids, strand_ids, allowed_tracks, allowed_data_labels, allowed_endpoints) =
            if content_resource_scoped {
                let realm_ids = materialize_optional_selector(
                    &scope_request.realm_ids,
                    capability_scope.realm_ids.as_ref(),
                    policy.realm_ids.as_ref(),
                )?;
                let strand_ids = materialize_optional_selector(
                    &scope_request.strand_ids,
                    capability_scope.strand_ids.as_ref(),
                    policy.strand_ids.as_ref(),
                )?;
                if realm_ids.is_empty() && strand_ids.is_empty() {
                    return Err(missing_resource_selector_rejection(
                        capability_scope,
                        policy,
                    ));
                }
                (
                    realm_ids,
                    strand_ids,
                    materialize_optional_selector(
                        &scope_request.track_names,
                        capability_scope.allowed_tracks.as_ref(),
                        policy.allowed_tracks.as_ref(),
                    )?,
                    materialize_optional_constraint(
                        capability_scope.allowed_data_labels.as_ref(),
                        policy.allowed_data_labels.as_ref(),
                    )?,
                    materialize_optional_constraint(
                        capability_scope.allowed_endpoints.as_ref(),
                        policy.allowed_endpoints.as_ref(),
                    )?,
                )
            } else {
                (
                    materialize_service_selector(
                        &scope_request.realm_ids,
                        policy.realm_ids.as_ref(),
                    )?,
                    materialize_service_selector(
                        &scope_request.strand_ids,
                        policy.strand_ids.as_ref(),
                    )?,
                    materialize_service_selector(
                        &scope_request.track_names,
                        policy.allowed_tracks.as_ref(),
                    )?,
                    policy
                        .allowed_data_labels
                        .as_ref()
                        .map_or_default(|values| values.iter().cloned().collect()),
                    policy
                        .allowed_endpoints
                        .as_ref()
                        .map_or_default(|values| values.iter().cloned().collect()),
                )
            };

        let policy_data = policy_data.ok_or(AgentAuthRejection::PolicyUnavailable)?;
        granted_scope.retain(|token| {
            realm_policy_allows_session_scope(policy_data, agent_id, token, &realm_ids)
        });
        if granted_scope.is_empty() {
            return Err(AgentAuthRejection::PolicyViolation);
        }

        (
            realm_ids,
            strand_ids,
            allowed_tracks,
            allowed_data_labels,
            allowed_endpoints,
            policy.policy_refs.iter().cloned().collect(),
        )
    } else {
        if let Some(policy_data) = policy_data {
            granted_scope.retain(|token| {
                realm_policy_allows_session_scope(policy_data, agent_id, token, &[])
            });
            if granted_scope.is_empty() {
                return Err(AgentAuthRejection::PolicyViolation);
            }
        }
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            realm_policy.map_or_default(|policy| policy.policy_refs.iter().cloned().collect()),
        )
    };

    Ok(EffectiveAgentSessionScope {
        issuer_window: None,
        granted_scope,
        realm_ids,
        strand_ids,
        allowed_tracks,
        allowed_data_labels,
        allowed_endpoints,
        capability_grant_refs: capability_scope.grant_refs.iter().cloned().collect(),
        policy_refs,
    })
}

pub(super) fn intersect_requested_scope_with_agent_key_scope(
    agent_key_scope: &str,
    requested_scope: &[String],
) -> Result<Vec<String>, AgentAuthRejection> {
    let normalized = normalize_requested_scope(requested_scope);
    if normalized.is_empty() {
        return Err(AgentAuthRejection::ProofInvalid);
    }

    let authorized_actions = parse_agent_key_scope_actions(agent_key_scope)?;
    for token in &normalized {
        if !registered_agent_session_scope_token(token)? {
            return Err(AgentAuthRejection::ProofInvalid);
        }
        if !authorized_actions.contains(token) {
            return Err(AgentAuthRejection::CapabilityDenied);
        }
    }

    Ok(normalized)
}

pub(super) fn parse_agent_key_scope_actions(
    agent_key_scope: &str,
) -> Result<BTreeSet<String>, AgentAuthRejection> {
    let scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_str(agent_key_scope.trim())
            .map_err(|_| AgentAuthRejection::ProofInvalid)?;
    if scope.actions.is_empty() {
        return Err(AgentAuthRejection::ProofInvalid);
    }
    let mut normalized = BTreeSet::new();
    for action in scope.actions {
        let action = action.trim();
        if action.is_empty() {
            return Err(AgentAuthRejection::ProofInvalid);
        }
        normalized.insert(action.to_owned());
    }
    Ok(normalized)
}

pub(super) fn registered_agent_session_scope_token(
    token: &str,
) -> Result<bool, AgentAuthRejection> {
    Ok(arkret_wire::ServiceOperationId::from_wire(token).is_some()
        || arkret_schema::capability_action(token).is_some())
}

pub(super) fn normalize_requested_scope(scope: &[String]) -> Vec<String> {
    scope
        .iter()
        .map(|token| token.trim())
        .filter(|token| !token.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub(super) fn normalize_string_set(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn service_surface_scope_token(token: &str) -> bool {
    arkret_wire::ServiceOperationId::from_wire(token).is_some()
        || arkret_schema::capability_action(token)
            .is_some_and(|descriptor| descriptor.category == "service")
}

pub(super) fn content_capability_scope_token(token: &str) -> Result<bool, AgentAuthRejection> {
    Ok(arkret_schema::capability_action(token)
        .is_some_and(|descriptor| descriptor.category != "service"))
}

pub(super) fn realm_resource_scope_token(token: &str) -> bool {
    arkret_schema::capability_action(token)
        .is_some_and(|descriptor| descriptor.event_mapping_kind != "non_event_surface")
}

pub(super) fn scope_request_has_resource_selectors(scope_request: &AgentScopeRequestInput) -> bool {
    !scope_request.realm_ids.is_empty()
        || !scope_request.strand_ids.is_empty()
        || !scope_request.track_names.is_empty()
}

pub(super) fn materialize_optional_selector(
    requested: &[String],
    capability_values: Option<&BTreeSet<String>>,
    policy_values: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    let requested = normalize_string_set(requested);
    if requested.is_empty() && capability_values.is_none() && policy_values.is_none() {
        return Ok(Vec::new());
    }

    let capability_values = capability_values.ok_or(AgentAuthRejection::CapabilityDenied)?;
    let policy_values = policy_values.ok_or(AgentAuthRejection::PolicyUnavailable)?;

    let capability_intersection = if requested.is_empty() {
        capability_values.clone()
    } else {
        requested
            .intersection(capability_values)
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    if capability_intersection.is_empty() {
        return Err(AgentAuthRejection::CapabilityDenied);
    }

    let policy_intersection = capability_intersection
        .intersection(policy_values)
        .cloned()
        .collect::<BTreeSet<_>>();
    if policy_intersection.is_empty() {
        return Err(AgentAuthRejection::PolicyViolation);
    }

    Ok(policy_intersection.into_iter().collect())
}

pub(super) fn materialize_service_selector(
    requested: &[String],
    policy: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    let requested = normalize_string_set(requested);
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let Some(policy) = policy else {
        return Err(AgentAuthRejection::PolicyUnavailable);
    };
    let selected = requested.intersection(policy).cloned().collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(AgentAuthRejection::PolicyViolation);
    }
    Ok(selected)
}

pub(super) fn materialize_optional_constraint(
    capability_values: Option<&BTreeSet<String>>,
    policy_values: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, AgentAuthRejection> {
    match (capability_values, policy_values) {
        (Some(capability_values), Some(policy_values)) => {
            let intersection = capability_values
                .intersection(policy_values)
                .cloned()
                .collect::<BTreeSet<_>>();
            if intersection.is_empty() {
                return Err(AgentAuthRejection::PolicyViolation);
            }
            Ok(intersection.into_iter().collect())
        }
        (Some(_), None) => Err(AgentAuthRejection::PolicyUnavailable),
        (None, Some(_)) => Err(AgentAuthRejection::CapabilityDenied),
        (None, None) => Ok(Vec::new()),
    }
}

pub(super) fn missing_resource_selector_rejection(
    capability_scope: &AgentSessionCapabilityScope,
    policy: &AgentSessionRealmPolicy,
) -> AgentAuthRejection {
    let capability_has_selector = capability_scope
        .realm_ids
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || capability_scope
            .strand_ids
            .as_ref()
            .is_some_and(|values| !values.is_empty());
    let policy_has_selector = policy
        .realm_ids
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || policy
            .strand_ids
            .as_ref()
            .is_some_and(|values| !values.is_empty());

    if !capability_has_selector {
        AgentAuthRejection::CapabilityDenied
    } else if !policy_has_selector {
        AgentAuthRejection::PolicyUnavailable
    } else {
        AgentAuthRejection::PolicyViolation
    }
}

pub(super) fn realm_policy_allows_session_scope(
    policy_data: &Value,
    agent_id: &str,
    action: &str,
    realm_ids: &[String],
) -> bool {
    if policy_scope_rejects_session_scope(policy_data, agent_id, action) {
        return false;
    }

    if let Some(default_scope) = policy_data
        .get("realms")
        .and_then(|realms| realms.get("default"))
        && policy_scope_rejects_session_scope(default_scope, agent_id, action)
    {
        return false;
    }

    for realm_id in realm_ids {
        if let Some(realm_scope) = policy_data
            .get("realms")
            .and_then(|realms| realms.get(realm_id.as_str()))
            && policy_scope_rejects_session_scope(realm_scope, agent_id, action)
        {
            return false;
        }
    }

    true
}

pub(super) fn policy_scope_rejects_session_scope(
    scope: &Value,
    agent_id: &str,
    action: &str,
) -> bool {
    value_contains_str(scope.get("deny_actors"), agent_id)
        || value_contains_str(scope.get("deny_actions"), action)
        || value_contains_str(scope.get("require_review_actions"), action)
}

pub(super) fn value_contains_str(value: Option<&Value>, needle: &str) -> bool {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|value| value == needle)),
        Some(Value::String(value)) => value == needle,
        _ => false,
    }
}

pub(super) fn merge_policy_projection(
    projection: &Value,
    policy: &mut AgentSessionRealmPolicy,
) -> bool {
    let mut found = false;
    found |= merge_optional_set(
        &mut policy.actions,
        read_string_set(
            projection,
            &["allowed_actions", "actions", "granted_scope", "scope"],
        ),
    );
    found |= merge_optional_set(
        &mut policy.realm_ids,
        read_string_set(projection, &["allowed_realm_ids", "realm_ids"]),
    );
    found |= merge_optional_set(
        &mut policy.strand_ids,
        read_string_set(projection, &["allowed_strand_ids", "strand_ids"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_tracks,
        read_string_set(projection, &["allowed_tracks"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_data_labels,
        read_string_set(projection, &["allowed_data_labels"]),
    );
    found |= merge_optional_set(
        &mut policy.allowed_endpoints,
        read_string_set(projection, &["allowed_endpoints"]),
    );
    if let Some(constraints) = projection.get("constraints") {
        found |= merge_optional_set(
            &mut policy.strand_ids,
            read_string_set(constraints, &["allowed_strand_ids", "strand_ids"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_tracks,
            read_string_set(constraints, &["allowed_tracks"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_data_labels,
            read_string_set(constraints, &["allowed_data_labels"]),
        );
        found |= merge_optional_set(
            &mut policy.allowed_endpoints,
            read_string_set(constraints, &["allowed_endpoints"]),
        );
    }
    if let Some(refs) = read_string_set(
        projection,
        &["policy_refs", "policy_revisions", "policy_tags"],
    ) {
        policy.policy_refs.extend(refs);
        found = true;
    }
    found
}

pub(super) fn merge_optional_set(
    target: &mut Option<BTreeSet<String>>,
    values: Option<BTreeSet<String>>,
) -> bool {
    if let Some(values) = values {
        target.get_or_insert_with(BTreeSet::new).extend(values);
        true
    } else {
        false
    }
}

pub(super) fn read_string_set(value: &Value, keys: &[&str]) -> Option<BTreeSet<String>> {
    let mut found = false;
    let mut values = BTreeSet::new();
    for key in keys {
        if let Some(raw_value) = value.get(*key) {
            found = true;
            values.extend(value_as_string_set(raw_value));
        }
    }
    found.then_some(values)
}

pub(super) fn value_as_string_set(value: &Value) -> BTreeSet<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        Value::String(value) => {
            let value = value.trim();
            if value.is_empty() {
                BTreeSet::new()
            } else {
                BTreeSet::from([value.to_owned()])
            }
        }
        _ => BTreeSet::new(),
    }
}

pub(super) fn visit_agent_scope_projection_objects<F>(value: &Value, visit: &mut F)
where
    F: FnMut(&Value),
{
    match value {
        Value::Object(object) => {
            visit(value);
            for key in [
                "agent_session_scope",
                "agent_session_policy",
                "agent_runtime",
                "session_scope",
                "scope",
                "grant",
                "capability_grant",
                "capability_grants",
            ] {
                if let Some(child) = object.get(key) {
                    visit_agent_scope_projection_objects(child, visit);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                visit_agent_scope_projection_objects(item, visit);
            }
        }
        _ => {}
    }
}
