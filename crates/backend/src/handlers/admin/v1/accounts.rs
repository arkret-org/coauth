//! Arkret account administration endpoints.
//!
//! This is the ONLY admin resource tree over the users table: the former
//! MAS-inherited `/_coauth/admin/users/*` tree was folded in here
//! (create / by-username / batch-invite / profile patch / set-password),
//! and its unaccountable immediate `risk-action` endpoint was replaced by
//! the propose -> approve -> execute workflow in [`risk_action`].

pub mod create;
pub mod risk_action;
pub mod security;
pub mod update;

#[cfg(test)]
mod api_tests;

use arkret_identifiers::project_did_to_core_id;
use coauth_admin_types::{
    AdminAccountAttributes, AdminAccountClaimRecord as AccountClaimRecord,
    AdminAccountClaimsOutcome as AccountClaimsOutcome, AdminAccountStatus as AccountStatus,
    AdminBridgeDescribe,
};
use coauth_data::account_claims::{
    AccountClaimFilter, AccountClaimRecord as StoredAccountClaimRecord,
};
use coauth_data::user::UserFilter;
use coauth_data::{AdminUserPatch, RepositoryAccess};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::handlers::admin::audit_helper::AdminAuditSigning;
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::model::Resource;
use crate::handlers::admin::parameters::{IncludeCount, extract_pagination, extract_ulid_param};
use crate::handlers::admin::response::{
    PaginatedOutcome, SingleOutcome, paginated_response_for_count_only, paginated_response_for_page,
};
use crate::handlers::admin::v1::account_dids::primary_did_for_user;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::{AppError, JsonResult};

// `AdminBridgeDescribeResponse` and the nested `AdminBridgeRiskAction*Example`
// triple live in `coauth_admin_types::bridge_admin`. The describe endpoint
// below returns the shared `AdminBridgeDescribe` directly so the codmin admin
// SPA decodes the same typed shape, keeping the structured
// `action` / `reason` / `ticket` / `approved_by` / `approval_note` /
// `execution_note` fields it renders.

/// Backend wrapper that owns the resource ID + JSON:API attributes. The
/// attributes block is the shared `AdminAccountAttributes` from
/// `coauth-admin-types` so any field rename / reorder shows up as a
/// rustc error in both the backend and `codmin` client at the same time.
///
/// The `id` is `#[serde(skip)]` because it lives on the JSON:API
/// envelope (`data.id`), not in the `attributes` block. The
/// `#[serde(flatten)]` makes the on-wire shape exactly match what the
/// shared crate documents — `Serialize` of `AccountRecord` produces the
/// same `username` / `status` / `created_at` / ... keys at the top
/// level of the attributes object.
#[derive(Serialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AccountRecord {
    #[serde(skip)]
    id: Ulid,

    #[serde(flatten)]
    attributes: AdminAccountAttributes,
}

impl AccountRecord {
    /// Build an `AccountRecord` from a freshly-fetched `User` row and its
    /// persisted principal binding.
    pub(crate) async fn from_user(
        user: coauth_data::User,
        depot: &Depot,
    ) -> Result<Self, AppError> {
        let arkret_config = depot.arkret_config()?;
        let did_resolver = depot.did_resolver_service()?;
        let mut repo = depot.repo().await?;
        let status = admin_account_status(user.status);
        let primary_principal_id =
            primary_did_for_user(&mut repo, &user, &arkret_config, did_resolver.as_ref())
                .await?
                .map(|did| {
                    project_did_to_core_id(&did).map_err(|error| {
                        AppError::internal(std::io::Error::other(format!(
                            "stored primary DID cannot project to a principal id: {error}"
                        )))
                    })
                })
                .transpose()?;
        let principal_ids = primary_principal_id.iter().cloned().collect();
        repo.cancel().await?;

        Ok(Self {
            id: user.id,
            attributes: AdminAccountAttributes {
                handle: user.localpart,
                status,
                created_at: Some(user.created_at),
                updated_at: Some(user.updated_at),
                locked_at: user.locked_at,
                deactivated_at: user.deactivated_at,
                admin: user.can_request_admin,
                display_name: user.display_name,
                avatar_url: user.avatar_url,
                preferred_locale: user.preferred_locale.map(|locale| locale.code().to_owned()),
                primary_principal_id,
                principal_ids,
            },
        })
    }
}

impl Resource for AccountRecord {
    const KIND: &'static str = "account";
    const PATH: &'static str = "/_coauth/admin/accounts";

    fn id(&self) -> String {
        self.id.to_string()
    }
}

#[derive(Deserialize, Clone, Copy)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
enum AccountFilterStatus {
    Active,
    SoftLoggedOut,
    Locked,
    Suspended,
    Deactivated,
    ErasurePending,
}

impl std::fmt::Display for AccountFilterStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::SoftLoggedOut => f.write_str("soft_logged_out"),
            Self::Locked => f.write_str("locked"),
            Self::Suspended => f.write_str("suspended"),
            Self::Deactivated => f.write_str("deactivated"),
            Self::ErasurePending => f.write_str("erasure_pending"),
        }
    }
}

#[derive(Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "AccountFilter")]
pub struct AccountFilterParams {
    /// Retrieve accounts with or without the admin flag set.
    #[serde(rename = "filter[admin]")]
    admin: Option<bool>,

    /// Retrieve accounts where the username contains the given string.
    #[serde(rename = "filter[search]")]
    search: Option<String>,

    /// Retrieve accounts by lifecycle state.
    #[serde(rename = "filter[status]")]
    status: Option<AccountFilterStatus>,
}

impl std::fmt::Display for AccountFilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut sep = '?';

        if let Some(admin) = self.admin {
            write!(f, "{sep}filter[admin]={admin}")?;
            sep = '&';
        }
        if let Some(search) = &self.search {
            write!(f, "{sep}filter[search]={search}")?;
            sep = '&';
        }
        if let Some(status) = self.status {
            write!(f, "{sep}filter[status]={status}")?;
        }

        Ok(())
    }
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.list", skip_all)]
pub async fn list_accounts(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedOutcome<AccountRecord>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let (pagination, include_count) = extract_pagination(req)?;
    let parameters: AccountFilterParams = req
        .parse_queries()
        .map_err(|error| AppError::bad_request(format!("Invalid filter parameters: {error}")))?;

    let base = format!("{path}{parameters}", path = AccountRecord::PATH);
    let base = include_count.add_to_base(&base);
    let mut filter = UserFilter::default();

    filter = match parameters.admin {
        Some(true) => filter.can_request_admin_only(),
        Some(false) => filter.cannot_request_admin_only(),
        None => filter,
    };
    filter = match parameters.search.as_deref() {
        Some(search) => filter.matching_search(search),
        None => filter,
    };
    filter = match parameters.status {
        Some(AccountFilterStatus::Active) => filter.active_only(),
        Some(AccountFilterStatus::SoftLoggedOut) => filter.soft_logged_out_only(),
        Some(AccountFilterStatus::Locked) => filter.locked_only(),
        Some(AccountFilterStatus::Suspended) => filter.suspended_only(),
        Some(AccountFilterStatus::Deactivated) => filter.deactivated_only(),
        Some(AccountFilterStatus::ErasurePending) => filter.erasure_pending_only(),
        None => filter,
    };

    let response = match include_count {
        IncludeCount::True => {
            let page = repo.user().list(filter, pagination).await?;
            let count = repo.user().count(filter).await?;
            let page = map_page_async(page, depot).await?;
            paginated_response_for_page(page, pagination, Some(count), &base)
        }
        IncludeCount::False => {
            let page = repo.user().list(filter, pagination).await?;
            let page = map_page_async(page, depot).await?;
            paginated_response_for_page(page, pagination, None, &base)
        }
        IncludeCount::Only => {
            let count = repo.user().count(filter).await?;
            paginated_response_for_count_only(count, &base)
        }
    };

    Ok(Json(response))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.admin_bridge_describe", skip_all)]
pub async fn admin_bridge_describe(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AdminBridgeDescribe> {
    // SEC-ADMIN-NOAUTH: this endpoint discloses bridge capabilities, so it
    // MUST be gated behind the same admin authorization as every other
    // admin handler. `extract_call_context` validates the bearer token,
    // its session, expiry, and the `urn:coauth:admin` /
    // `urn:arkret:admin:*` scope. We drop the repository transaction
    // immediately since this handler does no DB work.
    let crate::handlers::admin::call_context::CallContext { repo, .. } =
        extract_call_context(req, depot).await?;
    repo.cancel().await?;

    Ok(Json(coauth_admin_types::admin_bridge_describe()))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.by_username", skip_all)]
pub async fn get_account_by_username(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let username: String = req
        .param::<String>("username")
        .ok_or_else(|| AppError::not_found(r#"Account with username "unknown" not found"#))?;

    let self_path = format!("/_coauth/admin/accounts/by-username/{username}");
    let account = repo
        .user()
        .find_by_handle(&username)
        .await?
        .ok_or_else(|| {
            AppError::not_found(format!("Account with username {username:?} not found"))
        })?;

    Ok(Json(SingleOutcome::new(
        AccountRecord::from_user(account, depot).await?,
        self_path,
    )))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.get", skip_all)]
pub async fn get_account(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = call_context;
    let id = extract_ulid_param(req)?;

    let account = repo
        .user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;

    Ok(Json(SingleOutcome::new_canonical(
        AccountRecord::from_user(account, depot).await?,
    )))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.claims", skip_all)]
pub async fn list_account_claims(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<AccountClaimsOutcome> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo, clock, ..
    } = call_context;
    let id = extract_ulid_param(req)?;
    repo.user()
        .lookup(id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("Account ID {id} not found")))?;
    let now = clock.now();
    repo.cancel().await?;

    let claim_service = depot.account_claims_service()?;
    let data = claim_service
        .list(AccountClaimFilter::for_account(id), now)
        .await
        .map_err(AppError::internal)?
        .into_iter()
        .map(account_claim_record_from_service)
        .collect();

    Ok(Json(AccountClaimsOutcome { data }))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.lock", skip_all)]
pub async fn lock_account(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    patch_account(
        req,
        depot,
        AdminUserPatch {
            status: Some(arkret_models_kernel::objects::account_status::AccountStatus::Locked),
            locked: Some(true),
            ..AdminUserPatch::default()
        },
        false,
        "lock",
    )
    .await
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.disable", skip_all)]
pub async fn disable_account(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    patch_account(
        req,
        depot,
        AdminUserPatch {
            status: Some(arkret_models_kernel::objects::account_status::AccountStatus::Deactivated),
            deactivated: Some(true),
            ..AdminUserPatch::default()
        },
        false,
        "disable",
    )
    .await
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.erase", skip_all)]
pub async fn erase_account(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    patch_account(
        req,
        depot,
        AdminUserPatch {
            status: Some(
                arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending,
            ),
            deactivated: Some(true),
            ..AdminUserPatch::default()
        },
        true,
        "erase",
    )
    .await
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.reset_recovery", skip_all)]
pub async fn reset_recovery(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    patch_account(
        req,
        depot,
        AdminUserPatch {
            status: Some(arkret_models_kernel::objects::account_status::AccountStatus::Locked),
            locked: Some(true),
            ..AdminUserPatch::default()
        },
        false,
        "reset_recovery",
    )
    .await
}

async fn patch_account(
    req: &mut Request,
    depot: &Depot,
    patch: AdminUserPatch,
    principal_erase: bool,
    action_label: &str,
) -> JsonResult<SingleOutcome<AccountRecord>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = call_context;
    let arkret_config = depot.arkret_config()?;
    let id = extract_ulid_param(req)?;
    let station = depot.station()?;
    let keyring = depot.keyring()?;
    let service_id = crate::services::station_trust::owning_station_id_for(&arkret_config);
    let service_did = crate::services::station_trust::owning_station_did_for(&arkret_config);
    let issuer_context =
        crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(depot)?;
    let audit_signing = AdminAuditSigning {
        issuer_context: &issuer_context,
        keyring: &keyring,
        service_id: &service_id,
        service_did: &service_did,
        fail_closed: arkret_config.audit_signature_fail_closed,
    };
    let mut rng = crate::handlers::account::make_rng();

    // AKP-0007 P2B.5: high-risk patches (disable / erase / reset_recovery)
    // MUST be preceded by an N-of-M approved RiskActionProposal. The
    // proposal id is bound to the request via the `risk_action_proposal_id`
    // query / header parameter; the propose / approve workflow lives in
    // `admin/v1/accounts/risk_action.rs` and persists each approval as an
    // `ApprovalProof` row inside the proposal's `approval_proofs` JSONB
    // column.
    //
    // REL-03: the proposal MUST be consumed (`mark_executed`) *before* the
    // mutation runs, not after. `mark_executed` transitions the proposal
    // `approved -> executed`; a second concurrent request observes the
    // proposal already `executed` and is rejected with
    // `AlreadyExecuted`, so the high-risk mutation cannot be double-applied
    // off a single approved proposal. (Previously the consume happened
    // after the mutation, leaving a TOCTOU window where two requests both
    // mutated before either marked the proposal executed.)
    let approved_proposal = if coauth_data::risk_action_proposals::is_high_risk_action(action_label)
    {
        let proposal_id_raw = req
            .query::<String>("risk_action_proposal_id")
            .or_else(|| req.header::<String>("x-coauth-risk-action-proposal-id"))
            .ok_or_else(|| {
                AppError::bad_request(format!(
                    "high-risk action '{action_label}' requires an approved \
                     risk_action_proposal_id (query parameter or \
                     x-coauth-risk-action-proposal-id header)"
                ))
            })?;
        let proposal_ulid = Ulid::from_string(proposal_id_raw.trim())
            .map_err(|err| AppError::bad_request(format!("invalid proposal_id: {err}")))?;
        let proposals = depot.risk_action_proposals_service()?;
        let existing = proposals
            .get(proposal_ulid)
            .await
            .map_err(|err| {
                AppError::new(
                    salvo::http::StatusCode::INTERNAL_SERVER_ERROR,
                    format!("risk_action lookup: {err}"),
                )
            })?
            .ok_or_else(|| AppError::not_found("risk_action proposal not found"))?;
        if existing.account_id != id {
            return Err(AppError::bad_request(
                "risk_action proposal targets a different account",
            ));
        }
        if existing.action != action_label {
            return Err(AppError::bad_request(format!(
                "risk_action proposal action {:?} does not match endpoint action {action_label:?}",
                existing.action
            )));
        }
        if existing.state != coauth_data::risk_action_proposals::ProposalState::Approved {
            return Err(AppError::bad_request(format!(
                "risk_action proposal state {:?} is not 'approved'; need at \
                 least {} signed admin approvals before execution",
                existing.state.as_str(),
                existing.required_approvals
            )));
        }
        Some(proposal_ulid)
    } else {
        None
    };

    // REL-03: consume the approved proposal *before* applying the
    // mutation. This claims execution rights (`approved -> executed`); a
    // concurrent request racing on the same proposal sees `AlreadyExecuted`
    // and is rejected, so the mutation runs at most once per proposal.
    if let Some(proposal_ulid) = approved_proposal {
        let proposals = depot.risk_action_proposals_service()?;
        let _ = proposals
            .mark_executed(proposal_ulid, clock.now())
            .await
            .map_err(|err| {
                AppError::new(
                    salvo::http::StatusCode::INTERNAL_SERVER_ERROR,
                    format!("risk_action mark_executed: {err}"),
                )
            })?;
    }

    let account = crate::services::user_admin::patch_user(
        &mut repo,
        &mut rng,
        &*clock,
        station.as_ref(),
        admin_user.as_ref(),
        id,
        patch,
        principal_erase,
        Some(audit_signing),
    )
    .await
    .map_err(map_service_error)?;

    repo.save().await?;

    Ok(Json(SingleOutcome::new_canonical(
        AccountRecord::from_user(account, depot).await?,
    )))
}

/// Map a `Page<User>` into a `Page<AccountRecord>` honouring the now-async
/// `AccountRecord::from_user`. The synchronous `Page::map` helper can't
/// drive an async closure, so we walk the edges by hand.
async fn map_page_async(
    page: coauth_data::Page<coauth_data::User>,
    depot: &Depot,
) -> Result<coauth_data::Page<AccountRecord>, AppError> {
    let coauth_data::Page {
        has_next_page,
        has_previous_page,
        edges,
    } = page;
    let mut mapped_edges = Vec::with_capacity(edges.len());
    for edge in edges {
        let cursor = edge.cursor;
        let node = AccountRecord::from_user(edge.node, depot).await?;
        mapped_edges.push(coauth_data::pagination::Edge { cursor, node });
    }
    Ok(coauth_data::Page {
        has_next_page,
        has_previous_page,
        edges: mapped_edges,
    })
}

// The exhaustive `UserAdminServiceError` -> `AppError` mapper lives in
// `update.rs` next to the PATCH endpoint; the lifecycle mutation endpoints
// above share it.
use update::map_service_error;

fn admin_account_status(
    status: arkret_models_kernel::objects::account_status::AccountStatus,
) -> AccountStatus {
    match status {
        arkret_models_kernel::objects::account_status::AccountStatus::Active => {
            AccountStatus::Active
        }
        arkret_models_kernel::objects::account_status::AccountStatus::SoftLoggedOut => {
            AccountStatus::SoftLoggedOut
        }
        arkret_models_kernel::objects::account_status::AccountStatus::Locked => {
            AccountStatus::Locked
        }
        arkret_models_kernel::objects::account_status::AccountStatus::Suspended => {
            AccountStatus::Suspended
        }
        arkret_models_kernel::objects::account_status::AccountStatus::Deactivated => {
            AccountStatus::Deactivated
        }
        arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending => {
            AccountStatus::ErasurePending
        }
    }
}

fn account_claim_record_from_service(record: StoredAccountClaimRecord) -> AccountClaimRecord {
    let value = account_claim_value(&record.payload);
    let state = record.status.as_str().to_owned();

    AccountClaimRecord {
        id: record.id.to_string(),
        account_id: record.account_id.map(|id| id.to_string()),
        claim_kind: record.claim_kind,
        value,
        state,
        source: "coauth_claim_repository".to_owned(),
        subject: record.subject,
        issuer: record.issuer,
        verifier_did: record.verifier_did,
        represented_organization: record.represented_organization,
        payload: record.payload,
        issued_at: Some(record.issued_at),
        expires_at: record.expires_at,
        revoked_at: record.revoked_at,
        revoked_reason: record.revoked_reason,
    }
}

fn account_claim_value(payload: &serde_json::Value) -> Option<String> {
    payload
        .get("value")
        .or_else(|| payload.get("claim_value"))
        .and_then(|value| match value {
            serde_json::Value::String(value) => Some(value.clone()),
            serde_json::Value::Null => None,
            value => Some(value.to_string()),
        })
}

#[cfg(test)]
mod tests;
