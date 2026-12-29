// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::str::FromStr as _;

use coauth_data::RepositoryAccess;
use coauth_data::audit::AdminOperation;
use coauth_data::user::UserEmailFilter;
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde::Deserialize;
use ulid::Ulid;

use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::model::{Resource, UserEmail, to_user_email};
use crate::handlers::admin::parameters::{IncludeCount, extract_pagination, extract_ulid_param};
use crate::handlers::admin::response::{
    PaginatedOutcome, SingleOutcome, paginated_response_for_count_only, paginated_response_for_page,
};
use crate::salvo_utils::endpoint;
use crate::{AppError, AppResult, CreatedJsonResult, JsonResult};

/// JSON body accepted by `POST /_coauth/admin/user-emails`.
#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "AddUserEmailRequest")]
pub struct AddRequestBody {
    /// Identifier of the user who should own this email.
    #[cfg_attr(
        feature = "openapi",
        schemars(with = "crate::handlers::admin::schema::Ulid")
    )]
    user_id: Ulid,

    /// The email address to attach.
    #[cfg_attr(feature = "openapi", schemars(email))]
    email: String,
}

/// Add a new email address to an existing user account.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_emails.add", skip_all)]
pub async fn add_email(
    req: &mut Request,
    depot: &Depot,
) -> CreatedJsonResult<SingleOutcome<UserEmail>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let mut rng = crate::handlers::account::make_rng();
    let body: AddRequestBody = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("invalid JSON request body"))?;

    // Resolve the target user
    let owner = repo
        .user()
        .lookup(body.user_id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User ID {} not found", body.user_id)))?;

    // Ensure the provided address is syntactically valid
    if let Err(source) = coauth_email_types::Address::from_str(&body.email) {
        return Err(AppError::with_source(
            StatusCode::BAD_REQUEST,
            format!("Email {:?} is not valid", body.email),
            Box::new(source),
            false,
        ));
    }

    // Reject duplicates
    let existing = repo
        .user_email()
        .count(UserEmailFilter::new().for_email(&body.email))
        .await?;

    if existing > 0 {
        return Err(AppError::conflict(format!(
            "User email {:?} already in use",
            body.email
        )));
    }

    // Persist the new email
    let entry = repo
        .user_email()
        .add(&mut rng, &clock, &owner, body.email)
        .await?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::UserEmailAdded,
        "user_email",
        Some(entry.id),
        serde_json::json!({ "user_id": owner.id.to_string(), "email": entry.email }),
    )
    .await?;

    repo.save().await?;

    Ok(crate::handlers::admin::CreatedJson(
        SingleOutcome::new_canonical(to_user_email(entry)),
    ))
}

/// Remove a user email by its identifier.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_emails.delete", skip_all)]
pub async fn delete_email(req: &mut Request, depot: &Depot) -> AppResult<StatusCode> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let email_id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();

    let entry = repo
        .user_email()
        .lookup(email_id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User email ID {email_id} not found")))?;

    let user_id = entry.user_id;
    let email = entry.email.clone();
    repo.user_email().remove(entry).await?;

    crate::handlers::admin::audit_helper::record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        AdminOperation::UserEmailRemoved,
        "user_email",
        Some(email_id),
        serde_json::json!({ "user_id": user_id.to_string(), "email": email }),
    )
    .await?;

    repo.save().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Retrieve a single user email record by its identifier.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_emails.get", skip_all)]
pub async fn get_email(req: &mut Request, depot: &Depot) -> JsonResult<SingleOutcome<UserEmail>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let email_id = extract_ulid_param(req)?;

    let entry = repo
        .user_email()
        .lookup(email_id)
        .await?
        .ok_or_else(|| AppError::not_found(format!("User email ID {email_id} not found")))?;

    Ok(Json(SingleOutcome::new_canonical(to_user_email(entry))))
}

/// Query-string parameters for filtering user email results.
#[derive(Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "UserEmailFilter")]
pub struct FilterParams {
    /// Narrow results to emails belonging to this user
    #[serde(rename = "filter[user]")]
    #[cfg_attr(
        feature = "openapi",
        schemars(with = "Option<crate::handlers::admin::schema::Ulid>")
    )]
    user: Option<Ulid>,

    /// Narrow results to a specific email address
    #[serde(rename = "filter[email]")]
    email: Option<String>,
}

impl std::fmt::Display for FilterParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut delimiter = '?';

        if let Some(uid) = self.user {
            write!(f, "{delimiter}filter[user]={uid}")?;
            delimiter = '&';
        }

        if let Some(addr) = &self.email {
            write!(f, "{delimiter}filter[email]={addr}")?;
            delimiter = '&';
        }

        let _ = delimiter;
        Ok(())
    }
}

/// List user emails with optional filtering and pagination.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_emails.list", skip_all)]
pub async fn list_emails(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<PaginatedOutcome<UserEmail>> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext { mut repo, .. } = ctx;
    let (pagination, include_count) = extract_pagination(req)?;
    let parameters: FilterParams = req
        .parse_queries()
        .map_err(|error| AppError::bad_request(format!("Invalid filter parameters: {error}")))?;

    let base_url = format!("{path}{parameters}", path = UserEmail::PATH);
    let base_url = include_count.add_to_base(&base_url);
    let mut filter = UserEmailFilter::default();

    // Optionally scope to a particular user
    let resolved_user = match parameters.user {
        Some(uid) => {
            let u = repo
                .user()
                .lookup(uid)
                .await?
                .ok_or_else(|| AppError::not_found(format!("User ID {uid} not found")))?;
            Some(u)
        }
        None => None,
    };

    filter = match &resolved_user {
        Some(u) => filter.for_user(u),
        None => filter,
    };

    // Optionally match by email address
    filter = match &parameters.email {
        Some(addr) => filter.for_email(addr),
        None => filter,
    };

    let result = match include_count {
        IncludeCount::True => {
            let page = repo
                .user_email()
                .list(filter, pagination)
                .await?
                .map(to_user_email);
            let total = repo.user_email().count(filter).await?;
            paginated_response_for_page(page, pagination, Some(total), &base_url)
        }
        IncludeCount::False => {
            let page = repo
                .user_email()
                .list(filter, pagination)
                .await?
                .map(to_user_email);
            paginated_response_for_page(page, pagination, None, &base_url)
        }
        IncludeCount::Only => {
            let total = repo.user_email().count(filter).await?;
            paginated_response_for_count_only(total, &base_url)
        }
    };

    Ok(Json(result))
}

#[derive(Deserialize)]
pub struct UpdateRequestBody {
    email: Option<String>,
    confirmed: Option<bool>,
    is_primary: Option<bool>,
}
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.user_emails.update", skip_all)]
pub async fn update_email(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<SingleOutcome<UserEmail>> {
    let call_context = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = call_context;
    let id = extract_ulid_param(req)?;
    let mut rng = crate::handlers::account::make_rng();
    let body: UpdateRequestBody = req
        .parse_json()
        .await
        .map_err(|error| AppError::bad_request(error.to_string()))?;

    let user_email = crate::services::user_admin::patch_user_email(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        admin_user.as_ref(),
        id,
        coauth_data::UserEmailPatch {
            email: body.email,
            confirmed: body.confirmed,
            is_primary: body.is_primary,
        },
    )
    .await
    .map_err(map_service_error)?;

    repo.save().await?;

    Ok(Json(SingleOutcome::new_canonical(to_user_email(
        user_email,
    ))))
}

fn map_service_error(error: crate::services::user_admin::UserAdminServiceError) -> AppError {
    match error {
        crate::services::user_admin::UserAdminServiceError::UserEmailNotFound(id) => {
            AppError::not_found(format!("User email ID {id} not found"))
        }
        crate::services::user_admin::UserAdminServiceError::InvalidEmail { email, .. } => {
            AppError::bad_request(format!("Email {email:?} is not valid"))
        }
        crate::services::user_admin::UserAdminServiceError::EmailAlreadyInUse(email) => {
            AppError::conflict(format!("User email {email:?} already in use"))
        }
        crate::services::user_admin::UserAdminServiceError::Repository(error) => {
            AppError::internal(error)
        }
        crate::services::user_admin::UserAdminServiceError::UserNotFound(id) => {
            AppError::bad_request(format!("Unexpected user lookup failure for {id}"))
        }
        crate::services::user_admin::UserAdminServiceError::ReferencedUserNotFound(id) => {
            AppError::bad_request(format!("Referenced user ID {id} not found"))
        }
        crate::services::user_admin::UserAdminServiceError::UpstreamOAuthLinkNotFound(id) => {
            AppError::bad_request(format!(
                "Unexpected upstream oauth link lookup failure for {id}"
            ))
        }
        crate::services::user_admin::UserAdminServiceError::ProviderNotFound(id) => {
            AppError::bad_request(format!("Provider ID {id} not found"))
        }
        crate::services::user_admin::UserAdminServiceError::InvalidDisplayName => {
            AppError::bad_request("Invalid display name")
        }
        crate::services::user_admin::UserAdminServiceError::InvalidStatusTransition {
            from,
            to,
        } => AppError::bad_request(format!(
            "Unexpected account status transition from {} to {}",
            from.as_str(),
            to.as_str(),
        )),
        crate::services::user_admin::UserAdminServiceError::UpstreamSubjectAlreadyLinked {
            provider_id,
            subject,
        } => AppError::conflict(format!(
            "Provider ID {provider_id} already has subject {subject}"
        )),
        crate::services::user_admin::UserAdminServiceError::Station(error) => {
            AppError::internal(std::io::Error::other(error.to_string()))
        }
        crate::services::user_admin::UserAdminServiceError::MissingAccountStatusPublication
        | crate::services::user_admin::UserAdminServiceError::InvalidAccountStatusPublication(_) => {
            AppError::internal(std::io::Error::other(
                "unexpected account status publication error",
            ))
        }
    }
}

#[cfg(test)]
mod tests;
