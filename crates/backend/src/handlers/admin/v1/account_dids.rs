//! Account DID binding administration endpoints.

use arkret_identifiers::Did;
use coauth_admin_types::{
    AdminAccountDidBinding as AccountDidBinding,
    AdminAccountDidBindingsMeta as AccountDidBindingsMeta,
    AdminAccountDidBindingsOutcome as AccountDidBindingsOutcome, DidBindingKind,
    DidBindingResolverDescriptor, DidBindingResolverMode, DidBindingState,
    DidBindingVerificationStatus,
};
use coauth_config::ArkretConfig;
use coauth_data::audit::{
    AdminOperation, AdminOperationFilter, AdminOperationLog, NewAdminOperationLog,
};
use coauth_data::{BoxRepository, RepositoryAccess, User};
use salvo::prelude::*;
use serde::Deserialize;

use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::parameters::extract_ulid_param;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::services::did_resolver::DidResolverService;
use crate::{AppError, JsonResult};

const DID_BINDING_ADDED_OPERATION: &str = "account_did_binding_added";
const DID_BINDING_REVOKED_OPERATION: &str = "account_did_binding_revoked";

#[derive(Default, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
#[serde(rename = "RemoveAccountDidBindingRequestBody")]
pub struct RemoveAccountDidBindingRequestBody {
    /// Operator-supplied reason for revoking the binding.
    reason: Option<String>,

    /// Optional approval proof for destructive or high-risk removals.
    approval_proof: Option<String>,

    /// Timestamp covered by `approval_proof`.
    #[serde(default)]
    approval_approved_at: Option<arkret_canonical::Timestamp>,

    /// One-time nonce covered by `approval_proof` to prevent replay.
    #[serde(default)]
    approval_nonce: Option<String>,

    /// Whether active sessions tied to the DID should be revoked as follow-up.
    revoke_related_sessions: Option<bool>,

    /// Solved CAPTCHA token. Verified when the deployment has a CAPTCHA
    /// provider configured (`site.captcha`). Optional and ignored when
    /// no provider is configured.
    #[serde(default)]
    captcha_token: Option<String>,
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.account_dids.list", skip_all)]
pub async fn list_account_dids(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountDidBindingsOutcome> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let id = extract_ulid_param(req)?;
    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let events = did_binding_event_logs(&mut repo, id).await?;
    let data =
        binding_records_for_user(&mut repo, &user, &arkret_config, did_resolver.as_ref()).await?;
    let data = apply_did_binding_events(
        data,
        &events,
        &resolver_descriptor(&arkret_config, did_resolver.as_ref()),
    );
    repo.cancel().await?;

    Ok(Json(AccountDidBindingsOutcome {
        data,
        meta: did_bindings_meta(&arkret_config, did_resolver.as_ref()),
    }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.account_dids.remove", skip_all)]
pub async fn remove_account_did(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountDidBindingsOutcome> {
    let body: RemoveAccountDidBindingRequestBody = req.parse_json().await.unwrap_or_default();
    let id = extract_ulid_param(req)?;
    let did = req
        .param::<String>("did")
        .ok_or_else(|| AppError::bad_request("missing did"))?;
    enforce_did_binding_rate_limit(req, depot, id).await?;
    enforce_captcha(req, depot, body.captcha_token.as_deref()).await?;
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let user = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let events = did_binding_event_logs(&mut repo, id).await?;
    let resolver = resolver_descriptor(&arkret_config, did_resolver.as_ref());
    let data =
        binding_records_for_user(&mut repo, &user, &arkret_config, did_resolver.as_ref()).await?;
    let mut data = apply_did_binding_events(data, &events, &resolver);
    let Some(binding) = data.iter_mut().find(|binding| binding.did == did) else {
        repo.cancel().await?;
        return Err(AppError::not_found("account DID binding not found"));
    };
    if binding.state == DidBindingState::Revoked {
        repo.cancel().await?;
        return Err(AppError::conflict("account DID binding is already revoked"));
    }
    let Some(admin_user) = admin_user.as_ref() else {
        repo.cancel().await?;
        return Err(AppError::forbidden(
            "account DID binding removal requires a user-bound admin token",
        ));
    };
    // High-risk: a supplied approval_proof MUST be a real detached JWS
    // bound to the admin DID over the canonical revocation transcript,
    // rather than recorded as a bare `approval_proof_present` boolean.
    let reason = body.reason.as_deref().unwrap_or_default();
    let approval_verification_method =
        crate::handlers::admin::v1::revocation_approval::verify_revocation_approval_proof(
            depot,
            &mut repo,
            &*clock,
            admin_user,
            "account_did_binding.revoke",
            &did,
            Some(&user.id.to_string()),
            reason,
            body.approval_proof.as_deref(),
            body.approval_approved_at,
            body.approval_nonce.as_deref(),
        )
        .await?;
    let revoked_at = clock.now();
    let mut rng = crate::handlers::account::make_rng();
    repo.principal_did()
        .remove_for_user_and_core(&user, &did)
        .await?;
    // Removing this local DID binding does not author an Arkret
    // accountability event or change a Realm's accepted grant state.
    repo.audit()
        .add_admin_operation(
            &mut rng,
            &clock,
            NewAdminOperationLog::new(
                admin_user.id,
                AdminOperation::Other(DID_BINDING_REVOKED_OPERATION.to_owned()),
                "account",
                serde_json::json!({
                    "transition_kind": "did_binding_revoked",
                    "did": did,
                    "kind": did_binding_kind_wire(binding.kind),
                    "previous_state": did_binding_state_wire(binding.state),
                    "next_state": "revoked",
                    "reason": body.reason,
                    "approval_proof_present": body.approval_proof.as_ref().is_some_and(|value| !value.trim().is_empty()),
                    "approval_verification_method": approval_verification_method,
                    "revoke_related_sessions": body.revoke_related_sessions.unwrap_or(false),
                    "revoked_by": admin_user.id,
                    "revoked_by_handle": admin_user.localpart,
                }),
            )
            .with_resource_id(user.id),
        )
        .await?;
    repo.save().await?;

    binding.state = DidBindingState::Revoked;
    binding.active = false;
    binding.primary = false;
    binding.verification_status = DidBindingVerificationStatus::Rejected;
    binding.revoked_at = Some(revoked_at);

    Ok(Json(AccountDidBindingsOutcome {
        data,
        meta: did_bindings_meta(&arkret_config, did_resolver.as_ref()),
    }))
}

/// Verify the supplied CAPTCHA token, if the deployment has a CAPTCHA
/// provider configured. Returns `400` on failure so the admin / client
/// surface gets a clear signal rather than the generic 501 the
/// downstream stub returns. No-op when no provider is configured (the
/// helper itself short-circuits).
async fn enforce_captcha(
    req: &Request,
    depot: &Depot,
    captcha_token: Option<&str>,
) -> Result<(), AppError> {
    let site_config = depot.site_config().map_err(AppError::internal)?;
    if site_config.captcha.is_none() && captcha_token.is_none() {
        return Ok(());
    }
    let url_builder = depot.url_builder().map_err(AppError::internal)?;
    let http_client = depot.http_client().map_err(AppError::internal)?;
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);

    crate::services::captcha::verify_token(
        activity_tracker.ip(),
        &http_client,
        url_builder.public_hostname(),
        site_config.captcha.as_ref(),
        captcha_token,
    )
    .await
    .map_err(|error| {
        tracing::warn!(error = %error, "CAPTCHA verification failed on DID-binding admin write");
        AppError::bad_request(format!("captcha_failed: {error}"))
    })
}

/// Apply the DID-binding rate limit (per source IP and per target
/// account) before any expensive work runs. Surfaces a 429 with the
/// configured limiter's reason, and degrades to "no limiter
/// configured" by allowing the request.
async fn enforce_did_binding_rate_limit(
    req: &Request,
    depot: &Depot,
    account_id: ulid::Ulid,
) -> Result<(), AppError> {
    let limiter = match depot.limiter() {
        Ok(limiter) => limiter,
        Err(_) => return Ok(()),
    };
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);
    let requester = activity_tracker.ip().map_or(
        crate::handlers::RequesterFingerprint::EMPTY,
        crate::handlers::RequesterFingerprint::new,
    );

    limiter
        .check_did_binding(requester, account_id)
        .await
        .map_err(|error| AppError::too_many_requests(error.to_string()))
}

pub(crate) async fn primary_did_for_user(
    repo: &mut BoxRepository,
    user: &User,
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> Result<Option<Did>, AppError> {
    let station_id = crate::services::station_trust::owning_station_id_for(arkret_config);
    match did_resolver
        .primary_did_for_user(repo, &station_id, user)
        .await
    {
        Ok(did) => Ok(Some(did)),
        Err(crate::services::session_grant::SessionGrantError::PrincipalUnknown) => Ok(None),
        Err(error) => Err(AppError::bad_request(format!(
            "principal_id_policy: {error}"
        ))),
    }
}

async fn binding_records_for_user(
    repo: &mut BoxRepository,
    user: &User,
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> Result<Vec<AccountDidBinding>, AppError> {
    let Some(primary_did) = primary_did_for_user(repo, user, arkret_config, did_resolver).await?
    else {
        return Ok(Vec::new());
    };
    let created_at = Some(user.created_at);
    let last_verified_at = Some(user.updated_at);
    let revoked_at = user.deactivated_at;
    let active = revoked_at.is_none();
    let state = if active {
        DidBindingState::Active
    } else {
        DidBindingState::Revoked
    };
    let verification_status = if active {
        DidBindingVerificationStatus::Verified
    } else {
        DidBindingVerificationStatus::Rejected
    };
    let resolver = resolver_descriptor(arkret_config, did_resolver);

    Ok(vec![AccountDidBinding {
        id: format!("acctdid-{}", binding_slug(&user.id.to_string())),
        account_id: user.id.to_string(),
        did: primary_did.to_string(),
        kind: DidBindingKind::Primary,
        state,
        primary: true,
        active,
        verification_status,
        resolver,
        created_at,
        last_verified_at,
        last_resolver_receipt_id: Some(format!(
            "resolver-preview-{}",
            binding_slug(&user.id.to_string())
        )),
        revoked_at,
    }])
}

async fn did_binding_event_logs(
    repo: &mut BoxRepository,
    account_id: ulid::Ulid,
) -> Result<Vec<AdminOperationLog>, AppError> {
    let logs = repo
        .audit()
        .list_admin_operations(
            AdminOperationFilter::new()
                .for_resource_type("account")
                .for_resource(account_id)
                .with_limit(200),
        )
        .await?;
    Ok(logs
        .into_iter()
        .filter(|log| is_did_binding_event_log(log, account_id))
        .collect())
}

fn is_did_binding_event_log(log: &AdminOperationLog, account_id: ulid::Ulid) -> bool {
    log.resource_type == "account"
        && log.resource_id == Some(account_id)
        && matches!(
            &log.operation,
            AdminOperation::Other(operation)
                if operation == DID_BINDING_ADDED_OPERATION
                    || operation == DID_BINDING_REVOKED_OPERATION
        )
        && did_binding_detail_string(&log.details, "did").is_some()
}

fn apply_did_binding_events(
    mut bindings: Vec<AccountDidBinding>,
    events: &[AdminOperationLog],
    resolver: &DidBindingResolverDescriptor,
) -> Vec<AccountDidBinding> {
    let mut events = events.to_vec();
    events.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));

    for event in events {
        match &event.operation {
            AdminOperation::Other(operation) if operation == DID_BINDING_ADDED_OPERATION => {
                upsert_added_did_binding(&mut bindings, &event, resolver);
            }
            AdminOperation::Other(operation) if operation == DID_BINDING_REVOKED_OPERATION => {
                apply_did_binding_revocation(&mut bindings, &event);
            }
            _ => {}
        }
    }

    bindings
}

fn upsert_added_did_binding(
    bindings: &mut Vec<AccountDidBinding>,
    log: &AdminOperationLog,
    resolver: &DidBindingResolverDescriptor,
) {
    let Some(did) = did_binding_detail_string(&log.details, "did") else {
        return;
    };
    let kind = did_binding_detail_string(&log.details, "kind")
        .and_then(|kind| DidBindingKind::from_wire(&kind))
        .unwrap_or(DidBindingKind::Pairwise);
    let primary = log
        .details
        .get("make_primary")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || kind == DidBindingKind::Primary;
    if primary {
        for binding in bindings.iter_mut() {
            binding.primary = false;
        }
    }
    let binding = AccountDidBinding {
        id: did_binding_detail_string(&log.details, "binding_id")
            .unwrap_or_else(|| format!("acctdid-{}", binding_slug(&did))),
        account_id: log.resource_id.map_or_default(|id| id.to_string()),
        did: did.clone(),
        kind,
        state: DidBindingState::Active,
        primary,
        active: true,
        verification_status: DidBindingVerificationStatus::Verified,
        resolver: resolver.clone(),
        created_at: Some(log.created_at),
        last_verified_at: Some(log.created_at),
        last_resolver_receipt_id: did_binding_detail_string(
            &log.details,
            "last_resolver_receipt_id",
        )
        .or_else(|| Some(format!("audit-{}", log.id))),
        revoked_at: None,
    };
    match bindings.iter_mut().find(|binding| binding.did == did) {
        Some(existing) => *existing = binding,
        None => bindings.push(binding),
    }
}

fn apply_did_binding_revocation(bindings: &mut [AccountDidBinding], log: &AdminOperationLog) {
    let Some(did) = did_binding_detail_string(&log.details, "did") else {
        return;
    };
    if let Some(binding) = bindings.iter_mut().find(|binding| binding.did == did) {
        binding.state = DidBindingState::Revoked;
        binding.active = false;
        binding.primary = false;
        binding.verification_status = DidBindingVerificationStatus::Rejected;
        binding.revoked_at = Some(log.created_at);
    }
}

fn did_binding_detail_string(details: &serde_json::Value, field: &str) -> Option<String> {
    details
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .filter(|value| !value.trim().is_empty())
}

fn did_binding_kind_wire(kind: DidBindingKind) -> &'static str {
    match kind {
        DidBindingKind::Primary => "primary",
        DidBindingKind::Recovery => "recovery",
        DidBindingKind::Pairwise => "pairwise",
    }
}

fn did_binding_state_wire(state: DidBindingState) -> &'static str {
    match state {
        DidBindingState::PendingProof => "pending_proof",
        DidBindingState::Active => "active",
        DidBindingState::Revoked => "revoked",
        DidBindingState::Rejected => "rejected",
    }
}

fn did_bindings_meta(
    arkret_config: &ArkretConfig,
    did_resolver: &dyn DidResolverService,
) -> AccountDidBindingsMeta {
    AccountDidBindingsMeta {
        resolver: resolver_descriptor(arkret_config, did_resolver),
        supported_verification_methods: Vec::new(),
        supports_write_operations: true,
    }
}

fn resolver_descriptor(
    _arkret_config: &ArkretConfig,
    _did_resolver: &dyn DidResolverService,
) -> DidBindingResolverDescriptor {
    DidBindingResolverDescriptor {
        mode: DidBindingResolverMode::LocalBindings,
        proof_required_for_pairwise: true,
    }
}

fn binding_slug(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}
