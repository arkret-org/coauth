// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::str::FromStr as _;

use arkret_canonical::{Timestamp, format_timestamp_canonical};
use coauth_data::TokenType;
use coauth_data::personal::PersonalSessionFilter;
use coauth_data::personal::session::PersonalSessionOwner;
use coauth_oauth_types::scope::{Scope, ScopeToken};
use jiff::SignedDuration;
use salvo::prelude::*;
use serde::Deserialize;
use tracing::error;
use ulid::Ulid;

use crate::handlers::admin::audit_helper::GovernanceOperation;
use crate::handlers::admin::call_context::{CallerSession, extract_call_context};
use crate::handlers::admin::model::{PersonalSession, Resource, to_personal_session};
use crate::handlers::admin::parameters::{IncludeCount, extract_pagination, extract_ulid_param};
use crate::handlers::admin::response::{
    PaginatedOutcome, SingleOutcome, paginated_response_for_count_only, paginated_response_for_page,
};
use crate::salvo_utils::endpoint;
use crate::{AppError, CreatedJsonResult, JsonResult};

/// Derives the [`PersonalSessionOwner`] from the caller's active session,
/// so that newly created personal sessions are attributed correctly.
pub(crate) fn personal_session_owner_from_caller(caller: &CallerSession) -> PersonalSessionOwner {
    match caller {
        CallerSession::OAuthSession(entry) => {
            if let Some(uid) = entry.user_id {
                PersonalSessionOwner::User(uid)
            } else {
                PersonalSessionOwner::OAuthClient(entry.client_id)
            }
        }
        CallerSession::PersonalSession(entry) => PersonalSessionOwner::User(entry.actor_user_id),
    }
}

/// Create a new personal session and its initial access token.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.add", skip_all)]
pub async fn add_session(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleOutcome<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        session: caller_session,
        user: admin_user,
        ..
    } = ctx;
    let mut rng = crate::handlers::account::make_rng();
    let body: coauth_admin_types::CreatePersonalSessionRequest = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("Invalid personal session request"))?;
    let actor_user_id = body
        .actor_user_id
        .parse::<Ulid>()
        .map_err(|_| AppError::bad_request("Invalid actor user ID"))?;
    if body.human_name.trim().is_empty()
        || body.scope.trim().is_empty()
        || body.expires_in == Some(0)
    {
        return Err(AppError::bad_request(
            "Invalid personal session name, scope or lifetime",
        ));
    }
    let owner = personal_session_owner_from_caller(&caller_session);

    // Look up the target user
    let target_user = repo
        .user()
        .lookup(actor_user_id)
        .await?
        .ok_or_else(|| AppError::not_found("Specified user does not exist"))?;

    if !target_user.is_valid_actor() {
        return Err(AppError::gone("Target user account is not active"));
    }

    let parsed_scope: Scope = body
        .scope
        .parse()
        .map_err(|_| AppError::bad_request("Provided scope string is malformed"))?;

    // Persist the personal session
    let new_session = repo
        .personal_session()
        .add(
            &mut rng,
            &clock,
            owner,
            &target_user,
            body.human_name,
            parsed_scope,
        )
        .await?;

    // Issue the initial access token
    let raw_token = TokenType::PersonalAccessToken.generate(&mut rng);
    let token_record = repo
        .personal_access_token()
        .add(
            &mut rng,
            &clock,
            &new_session,
            &raw_token,
            body.expires_in
                .map(|secs| SignedDuration::from_secs(i64::from(secs))),
        )
        .await?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        GovernanceOperation::PersonalSessionCreated.into(),
        "personal_session",
        Some(new_session.id),
        serde_json::json!({"expires_in":body.expires_in}),
    )
    .await?;
    repo.save().await?;

    Ok(crate::handlers::admin::CreatedJson(
        SingleOutcome::new_canonical(
            to_personal_session((new_session, Some(token_record)))?.with_token(raw_token),
        ),
    ))
}

/// Retrieve a single personal session by its identifier.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.get", skip_all)]
pub async fn get_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let target_id = extract_ulid_param(req)?;

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| AppError::not_found("No personal session matches the given ID"))?;

    let active_token = if entry.is_revoked() {
        None
    } else {
        repo.personal_access_token()
            .find_active_for_session(&entry)
            .await?
    };

    Ok(Json(SingleOutcome::new_canonical(to_personal_session((
        entry,
        active_token,
    ))?)))
}

/// Whether a personal session is currently active or has been revoked.
#[derive(Deserialize, Clone, Copy)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
enum PersonalSessionStatus {
    Active,
    Revoked,
}

impl std::fmt::Display for PersonalSessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => f.write_str("active"),
            Self::Revoked => f.write_str("revoked"),
        }
    }
}

/// Query-string parameters that control filtering on the list endpoint.
#[derive(Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "PersonalSessionFilter")]
pub struct FilterParams {
    /// Narrow results to sessions owned by this user
    #[serde(rename = "filter[owner_user]")]
    #[cfg_attr(
        feature = "openapi",
        schemars(with = "Option<crate::handlers::admin::schema::Ulid>")
    )]
    owner_user: Option<Ulid>,

    /// Narrow results to sessions owned by this OAuth client
    #[serde(rename = "filter[owner_client]")]
    #[cfg_attr(
        feature = "openapi",
        schemars(with = "Option<crate::handlers::admin::schema::Ulid>")
    )]
    owner_client: Option<Ulid>,

    /// Narrow results to sessions where the acting user matches
    #[serde(rename = "filter[actor_user]")]
    #[cfg_attr(
        feature = "openapi",
        schemars(with = "Option<crate::handlers::admin::schema::Ulid>")
    )]
    actor_user: Option<Ulid>,

    /// Only return sessions whose scope contains every listed token
    #[serde(default, rename = "filter[scope]")]
    scope: Vec<String>,

    /// Restrict by lifecycle status
    #[serde(rename = "filter[status]")]
    status: Option<PersonalSessionStatus>,

    /// Upper bound on the access-token expiry timestamp
    #[serde(rename = "filter[expires_before]")]
    expires_before: Option<Timestamp>,

    /// Lower bound on the access-token expiry timestamp
    #[serde(rename = "filter[expires_after]")]
    expires_after: Option<Timestamp>,

    /// Whether the access token carries an expiry at all
    #[serde(rename = "filter[expires]")]
    expires: Option<bool>,
}

impl std::fmt::Display for FilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut delim = '?';

        if let Some(val) = self.owner_user {
            write!(f, "{delim}filter[owner_user]={val}")?;
            delim = '&';
        }
        if let Some(val) = self.owner_client {
            write!(f, "{delim}filter[owner_client]={val}")?;
            delim = '&';
        }
        if let Some(val) = self.actor_user {
            write!(f, "{delim}filter[actor_user]={val}")?;
            delim = '&';
        }
        for tok in &self.scope {
            write!(f, "{delim}filter[scope]={tok}")?;
            delim = '&';
        }
        if let Some(val) = self.status {
            write!(f, "{delim}filter[status]={val}")?;
            delim = '&';
        }
        if let Some(ts) = self.expires_before {
            write!(
                f,
                "{delim}filter[expires_before]={}",
                format_timestamp_canonical(ts)
            )?;
            delim = '&';
        }
        if let Some(ts) = self.expires_after {
            write!(
                f,
                "{delim}filter[expires_after]={}",
                format_timestamp_canonical(ts)
            )?;
            delim = '&';
        }
        if let Some(val) = self.expires {
            write!(f, "{delim}filter[expires]={val}")?;
            delim = '&';
        }

        let _ = delim;
        Ok(())
    }
}

/// List personal sessions, with optional filtering and cursor-based pagination.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.list", skip_all)]
pub async fn list_sessions(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedOutcome<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let (pagination, include_count) = extract_pagination(req)?;
    let parameters: FilterParams = req
        .parse_queries()
        .map_err(|error| AppError::bad_request(format!("Invalid filter parameters: {error}")))?;

    let base_url = format!("{path}{parameters}", path = PersonalSession::PATH);
    let base_url = include_count.add_to_base(&base_url);

    let mut filter = PersonalSessionFilter::new();

    // Resolve and apply the owner-user filter
    let resolved_owner = if let Some(uid) = parameters.owner_user {
        let u = repo
            .user()
            .lookup(uid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("User {uid} does not exist")))?;
        Some(u)
    } else {
        None
    };

    filter = match &resolved_owner {
        Some(u) => filter.for_owner_user(u),
        None => filter,
    };

    // Resolve and apply the owner-client filter
    let resolved_client = if let Some(cid) = parameters.owner_client {
        let c = repo
            .oauth_client()
            .lookup(cid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("Client {cid} does not exist")))?;
        Some(c)
    } else {
        None
    };

    filter = match &resolved_client {
        Some(c) => filter.for_owner_oauth_client(c),
        None => filter,
    };

    // Resolve and apply the actor-user filter
    let resolved_actor = if let Some(uid) = parameters.actor_user {
        let u = repo
            .user()
            .lookup(uid)
            .await?
            .ok_or_else(|| AppError::not_found(format!("User {uid} does not exist")))?;
        Some(u)
    } else {
        None
    };

    filter = match &resolved_actor {
        Some(u) => filter.for_actor_user(u),
        None => filter,
    };

    // Parse and apply scope tokens
    let requested_scope: Scope = parameters
        .scope
        .into_iter()
        .map(|raw| {
            ScopeToken::from_str(&raw)
                .map_err(|_| AppError::bad_request(format!("Scope token {raw:?} is not valid")))
        })
        .collect::<Result<_, _>>()?;

    if !requested_scope.is_empty() {
        filter = filter.with_scope(&requested_scope);
    }

    // Apply status filter
    filter = match parameters.status {
        Some(PersonalSessionStatus::Active) => filter.active_only(),
        Some(PersonalSessionStatus::Revoked) => filter.finished_only(),
        None => filter,
    };

    // Apply expiry-window filters
    if let Some(after) = parameters.expires_after {
        filter = filter.with_expires_after(after);
    }
    if let Some(before) = parameters.expires_before {
        filter = filter.with_expires_before(before);
    }
    if let Some(has_expiry) = parameters.expires {
        filter = filter.with_expires(has_expiry);
    }

    let result = match include_count {
        IncludeCount::True => {
            let page = repo.personal_session().list(filter, pagination).await?;
            let total = repo.personal_session().count(filter).await?;
            paginated_response_for_page(
                page.try_map(to_personal_session)?,
                pagination,
                Some(total),
                &base_url,
            )
        }
        IncludeCount::False => {
            let page = repo.personal_session().list(filter, pagination).await?;
            paginated_response_for_page(
                page.try_map(to_personal_session)?,
                pagination,
                None,
                &base_url,
            )
        }
        IncludeCount::Only => {
            let total = repo.personal_session().count(filter).await?;
            paginated_response_for_count_only(total, &base_url)
        }
    };

    Ok(Json(result))
}

/// Rotate the access token for an existing personal session.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.add", skip_all)]
pub async fn regenerate_session(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleOutcome<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        session: caller_session,
        user: admin_user,
        ..
    } = ctx;
    let target_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();
    let body: coauth_admin_types::RegeneratePersonalSessionRequest = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("Invalid personal session rotation request"))?;
    if body.expires_in == Some(0) {
        return Err(AppError::bad_request("Invalid personal session lifetime"));
    }

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| AppError::not_found("Requested session does not exist"))?;

    if !entry.is_valid() {
        return Err(AppError::unprocessable_entity("Session not valid"));
    }

    // Only the session owner may regenerate the token
    let caller_owner = personal_session_owner_from_caller(&caller_session);
    if entry.owner != caller_owner {
        return Err(AppError::forbidden("Session does not belong to you"));
    }

    // Revoke the currently-active token
    let previous_token = repo
        .personal_access_token()
        .find_active_for_session(&entry)
        .await?;
    let Some(prev) = previous_token else {
        error!("session appears valid but has no active access token");
        return Err(AppError::unprocessable_entity("Session not valid"));
    };

    repo.personal_access_token().revoke(&clock, prev).await?;

    // Mint the replacement token
    let new_token_str = TokenType::PersonalAccessToken.generate(&mut rng);
    let new_token_record = repo
        .personal_access_token()
        .add(
            &mut rng,
            &clock,
            &entry,
            &new_token_str,
            body.expires_in
                .map(|secs| SignedDuration::from_secs(i64::from(secs))),
        )
        .await?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        GovernanceOperation::PersonalSessionRotated.into(),
        "personal_session",
        Some(target_id),
        serde_json::json!({"expires_in":body.expires_in}),
    )
    .await?;
    repo.save().await?;

    Ok(crate::handlers::admin::CreatedJson(
        SingleOutcome::new_canonical(
            to_personal_session((entry, Some(new_token_record)))?.with_token(new_token_str),
        ),
    ))
}

/// Revoke a personal session, invalidating its access token.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.personal_sessions.revoke", skip_all)]
pub async fn revoke_session(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<PersonalSession>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let target_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();

    let entry = repo
        .personal_session()
        .lookup(target_id)
        .await?
        .ok_or_else(|| {
            AppError::not_found(format!("Personal session with ID {target_id} not found"))
        })?;

    if entry.is_revoked() {
        return Err(AppError::conflict(format!(
            "Personal session with ID {target_id} is already revoked"
        )));
    }

    let revoked = repo.personal_session().revoke(&clock, entry).await?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        coauth_data::audit::AdminOperation::SessionTerminated,
        "personal_session",
        Some(target_id),
        serde_json::json!({}),
    )
    .await?;

    repo.save().await?;

    Ok(Json(SingleOutcome::new_canonical(to_personal_session((
        revoked, None,
    ))?)))
}

#[cfg(test)]
mod tests;
