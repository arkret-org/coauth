//! REST API endpoints for user registration.
//!
//! These endpoints serve as thin HTTP adapters over the business logic in
//! [`crate::handlers::account::service::registration`]. They parse requests,
//! check config/policy constraints, delegate to service functions, and map
//! results to JSON responses.

use coauth_account_types::{ChangeRegistrationEmailOutcome, RegisterInput, RegisterOutcome};
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::{DepotExt, RouteError, extract_bound_activity_tracker, make_clock, make_rng};
use crate::handlers::account::registration_cookie::UserRegistrationSessions;
use crate::handlers::account::service::registration::{
    BeginPasswordRegistrationError, BeginPasswordRegistrationRequestBody,
    BeginPasswordRegistrationResult, EmailAvailabilityCheck, LoadRegistrationProgressError,
    RegistrationDisplayNameOutcome, RegistrationDisplayNameWorkflowError,
    RegistrationEmailChangeError, RegistrationEmailChangeOutcome, RegistrationFinishError,
    RegistrationFinishOutcome, RegistrationResendError, RegistrationResendOutcome,
    RegistrationVerificationError, RegistrationVerificationOutcome, begin_password_registration,
    change_registration_email, finish_registration, load_registration_status,
    next_registration_step, resend_registration_verification, submit_registration_display_name,
    submit_registration_email_code, submit_registration_phone_code,
};
use crate::salvo_utils::cookies::CookieJar;
use crate::salvo_utils::{SessionInfoExt, endpoint};

fn require_registration_owner(
    req: &Request,
    depot: &Depot,
    registration_id: Ulid,
) -> Result<(CookieJar, UserRegistrationSessions), RouteError> {
    let cookie_jar = depot.cookie_jar(req)?;
    let sessions = UserRegistrationSessions::load(&cookie_jar);
    if !sessions.contains(registration_id) {
        return Err(RouteError::Unauthorized);
    }
    Ok((cookie_jar, sessions))
}

// ── POST /_coauth/account/auth/register ─────────────────────────────────

#[endpoint]
pub async fn post_register(
    req: &mut Request,
    depot: &Depot,
    res: &mut Response,
) -> Result<Json<RegisterOutcome>, RouteError> {
    let input: RegisterInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;
    let password = Zeroizing::new(input.password);
    let password_confirm = Zeroizing::new(input.password_confirm);

    // Account-first onboarding (account-lifecycle.md 2.1.1): the account record
    // is created without a principal DID. The client completes cold-root custody
    // and its client-signed DID inception after sign-in, then binds the resulting
    // principal_id. An unbound account can sign in but cannot issue a session
    // grant (principal_unknown) and therefore cannot make any persistent write.
    let site_config = depot.site_config()?;
    let password_manager = depot.password_manager()?;
    let station = depot.station()?;
    let policy_factory = depot.policy_factory()?;
    let limiter = depot.limiter()?;
    let repo_factory = depot.repo_factory()?;
    let url_builder = depot.url_builder()?;
    let notification_language = crate::handlers::notification_language(
        req, depot,
        // No account tier: this runs before any user is identified, so the
        // request headers are the only preference available.
        None, None,
    );

    let clock = make_clock();
    let mut rng = make_rng();

    let activity_tracker = extract_bound_activity_tracker(req, depot);
    let requester = activity_tracker.requester_fingerprint();
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|h| h.to_str().ok())
        .map(std::borrow::ToOwned::to_owned);
    let ip_address = activity_tracker.ip();

    if site_config.captcha.is_some() {
        let http_client = depot.http_client()?;
        if let Err(error) = crate::handlers::captcha::verify_token(
            activity_tracker.ip(),
            &http_client,
            url_builder.public_hostname(),
            site_config.captcha.as_ref(),
            input.captcha_token.as_deref(),
        )
        .await
        {
            tracing::warn!(error = %error, "CAPTCHA verification failed on registration");
            return Ok(Json(RegisterOutcome {
                status: "error".to_owned(),
                id: None,
                next_step: None,
                error: Some("captcha_failed".into()),
            }));
        }
    }

    let repo = repo_factory.create().await?;

    let started = match begin_password_registration(
        repo,
        &mut rng,
        &clock,
        &password_manager,
        station.as_ref(),
        policy_factory.as_ref(),
        &limiter,
        BeginPasswordRegistrationRequestBody {
            handle: input.handle,
            email: input.email,
            phone: if site_config.phone_verification_enabled {
                input.phone
            } else {
                None
            },
            password,
            password_confirm,
            user_agent,
            ip_address,
            requester,
            notification_language,
            post_auth_action: input.post_auth_action,
            password_registration_enabled: site_config.password_registration_enabled,
            password_registration_contact_required: site_config
                .password_registration_contact_required,
            terms_url: site_config.tos_uri.clone(),
            email_availability: EmailAvailabilityCheck::Precheck,
        },
    )
    .await
    .map_err(|error| {
        tracing::error!(
            error = &error as &dyn std::error::Error,
            "Registration failed"
        );
        match error {
            BeginPasswordRegistrationError::Repository(error) => RouteError::from(error),
            BeginPasswordRegistrationError::Internal(error) => RouteError::Internal(error.into()),
        }
    })? {
        BeginPasswordRegistrationResult::Started(started) => started,
        BeginPasswordRegistrationResult::Rejected { issues } => {
            return Ok(Json(RegisterOutcome {
                status: "error".to_owned(),
                id: None,
                next_step: None,
                error: Some(
                    issues
                        .into_iter()
                        .map(|issue| issue.as_api_error())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            }));
        }
    };

    let registration = started.registration;
    let email_verified = started.email_verified;
    let phone_verified = started.phone_verified;

    let step = next_registration_step(&registration, email_verified, phone_verified);

    let cookie_jar = depot.cookie_jar(req)?;
    let cookie_jar = UserRegistrationSessions::load(&cookie_jar)
        .add(&registration)
        .save(cookie_jar, &clock);
    cookie_jar.write_to_response(res);

    Ok(Json(RegisterOutcome {
        status: "success".to_owned(),
        id: Some(registration.id.to_string()),
        next_step: Some(step.to_owned()),
        error: None,
    }))
}

// ── GET /_coauth/account/auth/register/:id ──────────────────────────────

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct RegistrationStatusOutcome {
    pub id: String,
    pub handle: String,
    pub email_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_email: Option<String>,
    pub phone_pending: bool,
    pub steps_completed: Vec<&'static str>,
    pub next_step: &'static str,
}

#[endpoint]
pub async fn get_registration(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<RegistrationStatusOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let repo_factory = depot.repo_factory()?;
    let mut repo = repo_factory.read().await?;

    let status = load_registration_status(&mut repo, id)
        .await
        .map_err(|error| match error {
            LoadRegistrationProgressError::NotFound => RouteError::NotFound,
            LoadRegistrationProgressError::Repository(error) => RouteError::from(error),
        })?;

    repo.cancel().await?;

    Ok(Json(RegistrationStatusOutcome {
        id: status.registration.id.to_string(),
        handle: status.registration.localpart,
        email_pending: status.email_pending,
        pending_email: status.pending_email.as_deref().map(super::mask_email),
        phone_pending: status.phone_pending,
        steps_completed: status.steps_completed,
        next_step: status.next_step,
    }))
}

// ── POST /_coauth/account/auth/register/:id/verify-email ────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct VerifyEmailInput {
    pub code: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct VerifyEmailOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[endpoint]
pub async fn post_verify_email(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<VerifyEmailOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let input: VerifyEmailInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;

    let repo_factory = depot.repo_factory()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let repo = repo_factory.create().await?;

    let outcome =
        match submit_registration_email_code(repo, &limiter, &clock, id, &input.code).await {
            Ok(outcome) => outcome,
            Err(RegistrationVerificationError::NotFound) => return Err(RouteError::NotFound),
            Err(RegistrationVerificationError::NotAvailable) => {
                return Err(RouteError::BadRequest(
                    "no email authentication for this registration".into(),
                ));
            }
            Err(RegistrationVerificationError::Repository(error)) => return Err(error.into()),
        };

    let (status, next_step, error) = match outcome {
        RegistrationVerificationOutcome::Advanced { next_step } => {
            ("success", Some(next_step), None)
        }
        RegistrationVerificationOutcome::RegistrationCompleted => {
            ("error", None, Some("registration_already_completed".into()))
        }
        RegistrationVerificationOutcome::AlreadyVerified => {
            ("error", None, Some("email_already_verified".into()))
        }
        RegistrationVerificationOutcome::InvalidCode => {
            ("error", None, Some("invalid_code".into()))
        }
        RegistrationVerificationOutcome::RateLimited => {
            ("error", None, Some("rate_limited".into()))
        }
    };

    Ok(Json(VerifyEmailOutcome {
        status,
        next_step,
        error,
    }))
}

// ── POST /_coauth/account/auth/register/:id/resend-verification ────────

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct ResendVerificationOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Resend the next pending verification code for a registration.
///
/// Unlike the authenticated `/email-auth/:id/resend` endpoint, this one works
/// during registration when the user does not yet have a browser session.
#[endpoint]
pub async fn post_resend_verification(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<ResendVerificationOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let repo_factory = depot.repo_factory()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let mut rng = make_rng();
    let notification_language = crate::handlers::notification_language(
        req, depot,
        // No account tier: this runs before any user is identified, so the
        // request headers are the only preference available.
        None, None,
    );

    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();

    let repo = repo_factory.create().await?;

    let outcome = match resend_registration_verification(
        repo,
        &limiter,
        &mut rng,
        &clock,
        requester,
        id,
        notification_language,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(RegistrationResendError::NotFound) => return Err(RouteError::NotFound),
        Err(RegistrationResendError::Repository(error)) => return Err(error.into()),
    };

    let (status, error) = match outcome {
        RegistrationResendOutcome::RegistrationCompleted => {
            ("error", Some("registration_already_completed".into()))
        }
        RegistrationResendOutcome::Resent => ("resent", None),
        RegistrationResendOutcome::AlreadyVerified => ("already_verified", None),
        RegistrationResendOutcome::RateLimited => ("rate_limited", None),
    };

    Ok(Json(ResendVerificationOutcome { status, error }))
}

// ── POST /_coauth/account/auth/register/:id/change-email ──────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct ChangeRegistrationEmailInput {
    pub email: String,
}

#[endpoint]
pub async fn post_change_email(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<ChangeRegistrationEmailOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let input: ChangeRegistrationEmailInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;

    let repo_factory = depot.repo_factory()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let mut rng = make_rng();
    let notification_language = crate::handlers::notification_language(
        req, depot,
        // No account tier: this runs before any user is identified, so the
        // request headers are the only preference available.
        None, None,
    );

    let requester = extract_bound_activity_tracker(req, depot).requester_fingerprint();

    let repo = repo_factory.create().await?;

    let outcome = match change_registration_email(
        repo,
        &limiter,
        &mut rng,
        &clock,
        requester,
        id,
        &input.email,
        notification_language,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(RegistrationEmailChangeError::NotFound) => return Err(RouteError::NotFound),
        Err(RegistrationEmailChangeError::NotAvailable) => {
            return Err(RouteError::BadRequest(
                "no email authentication for this registration".into(),
            ));
        }
        Err(RegistrationEmailChangeError::Repository(error)) => return Err(error.into()),
    };

    let (status, error) = match outcome {
        RegistrationEmailChangeOutcome::Updated => ("updated", None),
        RegistrationEmailChangeOutcome::RegistrationCompleted => {
            ("error", Some("registration_already_completed".into()))
        }
        RegistrationEmailChangeOutcome::AlreadyVerified => {
            ("error", Some("email_already_verified".into()))
        }
        RegistrationEmailChangeOutcome::InvalidEmail => ("error", Some("email_invalid".into())),
        RegistrationEmailChangeOutcome::EmailInUse => ("error", Some("email_in_use".into())),
        RegistrationEmailChangeOutcome::RateLimited => ("error", Some("rate_limited".into())),
    };

    Ok(Json(ChangeRegistrationEmailOutcome {
        status: status.to_owned(),
        error,
    }))
}

// ── POST /_coauth/account/auth/register/:id/verify-phone ────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct VerifyPhoneInput {
    pub code: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct VerifyPhoneOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[endpoint]
pub async fn post_verify_phone(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<VerifyPhoneOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let input: VerifyPhoneInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;

    let repo_factory = depot.repo_factory()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let repo = repo_factory.create().await?;

    let outcome =
        match submit_registration_phone_code(repo, &limiter, &clock, id, &input.code).await {
            Ok(outcome) => outcome,
            Err(RegistrationVerificationError::NotFound) => return Err(RouteError::NotFound),
            Err(RegistrationVerificationError::NotAvailable) => {
                return Err(RouteError::BadRequest(
                    "no phone authentication for this registration".into(),
                ));
            }
            Err(RegistrationVerificationError::Repository(error)) => return Err(error.into()),
        };

    let (status, next_step, error) = match outcome {
        RegistrationVerificationOutcome::Advanced { next_step } => {
            ("success", Some(next_step), None)
        }
        RegistrationVerificationOutcome::RegistrationCompleted => {
            ("error", None, Some("registration_already_completed".into()))
        }
        RegistrationVerificationOutcome::AlreadyVerified => {
            ("error", None, Some("phone_already_verified".into()))
        }
        RegistrationVerificationOutcome::InvalidCode => {
            ("error", None, Some("invalid_code".into()))
        }
        RegistrationVerificationOutcome::RateLimited => {
            ("error", None, Some("rate_limited".into()))
        }
    };

    Ok(Json(VerifyPhoneOutcome {
        status,
        next_step,
        error,
    }))
}

// ── POST /_coauth/account/auth/register/:id/display-name ────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct DisplayNameInput {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub skip: Option<bool>,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct DisplayNameOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[endpoint]
pub async fn post_display_name(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<DisplayNameOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let _ = require_registration_owner(req, depot, id)?;

    let input: DisplayNameInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;

    let repo_factory = depot.repo_factory()?;
    let repo = repo_factory.create().await?;

    let outcome = match submit_registration_display_name(
        repo,
        id,
        input.display_name,
        input.skip.unwrap_or(false),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(RegistrationDisplayNameWorkflowError::NotFound) => return Err(RouteError::NotFound),
        Err(RegistrationDisplayNameWorkflowError::Repository(error)) => return Err(error.into()),
    };

    let (status, next_step, error) = match outcome {
        RegistrationDisplayNameOutcome::Advanced { next_step } => {
            ("success", Some(next_step), None)
        }
        RegistrationDisplayNameOutcome::RegistrationCompleted => {
            ("error", None, Some("registration_already_completed".into()))
        }
        RegistrationDisplayNameOutcome::InvalidDisplayName => {
            ("error", None, Some("invalid_display_name".into()))
        }
    };

    Ok(Json(DisplayNameOutcome {
        status,
        next_step,
        error,
    }))
}

// ── POST /_coauth/account/auth/register/:id/finish ──────────────────────

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct FinishRegistrationOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// If the registration was started as part of another flow (e.g. an
    /// OAuth authorization grant continuation), the frontend uses this to
    /// resume that flow after the account is created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_auth_action: Option<coauth_account_types::PostAuthAction>,
}

#[derive(Default, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct FinishRegistrationInput {
    #[serde(default)]
    pub bootstrap_admin_token: Option<String>,
}

#[endpoint]
pub async fn post_finish(
    req: &mut Request,
    depot: &Depot,
    res: &mut Response,
) -> Result<Json<FinishRegistrationOutcome>, RouteError> {
    let id: Ulid = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?
        .parse()
        .map_err(|_| RouteError::BadRequest("invalid id".into()))?;
    let (cookie_jar, registration_sessions) = require_registration_owner(req, depot, id)?;

    let site_config = depot.site_config()?;
    let station = depot.station()?;
    let repo_factory = depot.repo_factory()?;
    let input = if req
        .payload()
        .await
        .map_err(|error| RouteError::Internal(error.into()))?
        .is_empty()
    {
        FinishRegistrationInput::default()
    } else {
        req.parse_json()
            .await
            .map_err(|_| RouteError::BadRequest("invalid request body".into()))?
    };

    let clock = make_clock();
    let mut rng = make_rng();

    let activity_tracker = extract_bound_activity_tracker(req, depot);
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|h| h.to_str().ok())
        .map(std::borrow::ToOwned::to_owned);

    let repo = repo_factory.create().await?;

    let outcome = match finish_registration(
        repo,
        &mut rng,
        &clock,
        station.as_ref(),
        id,
        Some(true),
        site_config.registration_token_required,
        site_config.bootstrap_admin_token.as_deref(),
        input.bootstrap_admin_token,
        user_agent,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(RegistrationFinishError::NotFound) => return Err(RouteError::NotFound),
        Err(RegistrationFinishError::Repository(error)) => return Err(error.into()),
        Err(RegistrationFinishError::Internal(error)) => {
            return Err(RouteError::Internal(error.into()));
        }
    };

    let completed = match outcome {
        RegistrationFinishOutcome::Completed(completed) => completed,
        RegistrationFinishOutcome::Rejected { error } => {
            return Ok(Json(FinishRegistrationOutcome {
                status: "error",
                error: Some(error.into()),
                post_auth_action: None,
            }));
        }
    };

    // Record the browser session activity
    activity_tracker
        .record_browser_session(&clock, &completed.user_session)
        .await;

    // Clear the completed registration from the registration cookie and set the
    // browser session cookie to log the user in.
    let cookie_jar = registration_sessions
        .remove(id)
        .save(cookie_jar, &clock)
        .set_session(&completed.user_session);
    cookie_jar.write_to_response(res);

    let post_auth_action = completed.registration.post_auth_action.clone();
    Ok(Json(FinishRegistrationOutcome {
        status: "success",
        error: None,
        post_auth_action,
    }))
}

#[cfg(test)]
mod tests {
    use coauth_data::RepositoryAccess;
    use coauth_data::user::{UserEmailRepository, UserRegistrationRepository};
    use hyper::{Request, StatusCode};

    use crate::handlers::test_utils::{
        CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup, test_site_config,
        unique_test_nonce,
    };

    #[tokio::test]
    async fn registration_steps_enforce_cookie_ownership_and_mask_pending_email() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut config = test_site_config();
        config.password_registration_contact_required = true;
        let state = TestState::from_pool_with_site_config(pool.clone(), config)
            .await
            .unwrap();

        let nonce = unique_test_nonce();
        let handle = format!("reg-owner-{nonce}");
        let email = format!("secretalice-{nonce}@example.com");

        let start_res = state
            .request(
                Request::post("/_coauth/account/auth/register").json(serde_json::json!({
                    "handle": handle,
                    "email": email,
                    "phone": null,
                    "password": "1amTester!2026LongEnough",
                    "password_confirm": "1amTester!2026LongEnough",
                    "captcha_token": null,
                    "post_auth_action": null
                })),
            )
            .await;
        start_res.assert_status(StatusCode::OK);
        assert!(
            start_res
                .headers()
                .contains_key(crate::server::ARKRET_REQUEST_ID_HEADER)
        );
        let started: coauth_account_types::RegisterOutcome = start_res.json();
        assert_eq!(started.status, "success");
        let reg_id = started.id.expect("registration id");
        assert_eq!(started.next_step.as_deref(), Some("verify_email"));

        let owner_cookies = CookieHelper::new();
        owner_cookies.import_response(&start_res);

        // Unauthenticated callers without the registration cookie get 403 on all step endpoints.
        for (method, path, body) in [
            (
                "GET",
                format!("/_coauth/account/auth/register/{reg_id}"),
                None,
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/verify-email"),
                Some(serde_json::json!({"code": "000000"})),
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/resend-verification"),
                Some(serde_json::json!({})),
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/change-email"),
                Some(serde_json::json!({"email": "attacker@example.com"})),
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/verify-phone"),
                Some(serde_json::json!({"code": "000000"})),
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/display-name"),
                Some(serde_json::json!({"skip": true})),
            ),
            (
                "POST",
                format!("/_coauth/account/auth/register/{reg_id}/finish"),
                Some(serde_json::json!({})),
            ),
        ] {
            let req = match (method, body) {
                ("GET", _) => Request::get(&path).empty(),
                ("POST", Some(json)) => Request::post(&path).json(json),
                _ => unreachable!(),
            };
            let res = state.request(req).await;
            res.assert_status(StatusCode::FORBIDDEN);
            assert!(!res.body().contains("secretalice"));
        }

        // Owner receives masked pending_email on GET /register/:id.
        let status_res = state
            .request(owner_cookies.with_cookies(
                Request::get(format!("/_coauth/account/auth/register/{reg_id}")).empty(),
            ))
            .await;
        status_res.assert_status(StatusCode::OK);
        let status_json: serde_json::Value = status_res.json();
        assert_eq!(status_json["pending_email"], "s***@example.com");
        assert!(!status_res.body().contains("secretalice"));

        // Verify email with a seeded code from the DB, set display name, and finish.
        let reg_ulid: ulid::Ulid = reg_id.parse().unwrap();
        let mut repo = state.repository().await.unwrap();
        let reg = repo
            .user_registration()
            .lookup(reg_ulid)
            .await
            .unwrap()
            .unwrap();
        let email_auth = repo
            .user_email()
            .lookup_authentication(reg.email_authentication_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        let mut rng = state.rng();
        let code = repo
            .user_email()
            .add_authentication_code(
                &mut rng,
                &state.clock,
                jiff::SignedDuration::from_mins(10),
                &email_auth,
                "654321".to_owned(),
            )
            .await
            .unwrap();
        repo.save().await.unwrap();

        let verify_res = state
            .request(
                owner_cookies.with_cookies(
                    Request::post(format!(
                        "/_coauth/account/auth/register/{reg_id}/verify-email"
                    ))
                    .json(serde_json::json!({"code": code.code})),
                ),
            )
            .await;
        verify_res.assert_status(StatusCode::OK);
        let verify_json: serde_json::Value = verify_res.json();
        assert_eq!(verify_json["status"], "success");
        assert_eq!(verify_json["next_step"], "display_name");

        let display_res = state
            .request(
                owner_cookies.with_cookies(
                    Request::post(format!(
                        "/_coauth/account/auth/register/{reg_id}/display-name"
                    ))
                    .json(serde_json::json!({"display_name": "Alice Tester"})),
                ),
            )
            .await;
        display_res.assert_status(StatusCode::OK);
        let display_json: serde_json::Value = display_res.json();
        assert_eq!(display_json["status"], "success");

        let finish_res = state
            .request(
                owner_cookies.with_cookies(
                    Request::post(format!("/_coauth/account/auth/register/{reg_id}/finish"))
                        .json(serde_json::json!({})),
                ),
            )
            .await;
        finish_res.assert_status(StatusCode::OK);
        let finish_json: serde_json::Value = finish_res.json();
        assert_eq!(finish_json["status"], "success");

        // Finishing removes the registration ID from the cookie and logs the user in.
        owner_cookies.import_response(&finish_res);
        let after_finish_status = state
            .request(owner_cookies.with_cookies(
                Request::get(format!("/_coauth/account/auth/register/{reg_id}")).empty(),
            ))
            .await;
        after_finish_status.assert_status(StatusCode::FORBIDDEN);

        let viewer_res = state
            .request(owner_cookies.with_cookies(Request::get("/_coauth/self/viewer").empty()))
            .await;
        viewer_res.assert_status(StatusCode::OK);
        let viewer: coauth_account_types::ViewerOutcome = viewer_res.json();
        assert!(viewer.viewer.as_user().is_some());

        state.shutdown().await;
    }
}
