use arkret_locale::UiLocale;
use coauth_account_types::EmailAuthStatusOutcome;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{DepotExt, NodeType, RouteError, make_clock, make_rng};
use crate::handlers::account::service::contacts::{
    CompleteEmailVerificationError, LoadEmailVerificationStatusError, RemoveUserEmailError,
    ResendEmailVerificationError, StartEmailVerificationError, complete_email_verification,
    load_email_verification_status, remove_user_email, resend_email_verification_code,
    start_email_verification,
};
use crate::salvo_utils::endpoint;

// ── Response types ─────────────────────────────────────────────

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct StartEmailAuthOutcome {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<EmailAuthData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violations: Option<Vec<String>>,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct EmailAuthData {
    pub id: String,
    pub email: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct CompleteEmailAuthOutcome {
    pub status: &'static str,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct ResendEmailAuthCodeOutcome {
    pub status: &'static str,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct RemoveEmailOutcome {
    pub status: &'static str,
}

// ── GET /_coauth/account/email-auth/:id ─────────────────────────────────

#[endpoint]
pub async fn get_email_auth(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<EmailAuthStatusOutcome>, RouteError> {
    let id = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?;
    let ulid = NodeType::UserEmailAuthentication.extract_ulid(&id)?;

    let clock = make_clock();
    let (requester, mut repo) =
        crate::handlers::account::authenticated_requester(req, depot, &clock).await?;

    let auth = load_email_verification_status(&mut repo, ulid, requester.browser_session())
        .await
        .map_err(|error| match error {
            LoadEmailVerificationStatusError::Unauthorized
            | LoadEmailVerificationStatusError::NotOwned => RouteError::Unauthorized,
            LoadEmailVerificationStatusError::NotFound => RouteError::NotFound,
            LoadEmailVerificationStatusError::Repository(error) => error.into(),
        })?;

    repo.cancel().await?;

    Ok(Json(EmailAuthStatusOutcome {
        id: NodeType::UserEmailAuthentication.serialize(auth.id),
        email: auth.email,
        completed_at: auth
            .completed_at
            .map(arkret_canonical::format_timestamp_canonical),
    }))
}

// ── POST /_coauth/account/email-auth/start ──────────────────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct StartEmailAuthInput {
    pub email: String,
    pub password: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
}

#[endpoint]
pub async fn start_email_auth(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<StartEmailAuthOutcome>, RouteError> {
    let input: StartEmailAuthInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;
    let password = input.password.map(Zeroizing::new);

    let config = depot.site_config()?;
    let password_manager = depot.password_manager()?;
    let limiter = depot.limiter()?;
    let clock = make_clock();
    let mut rng = make_rng();
    let (requester, repo) =
        crate::handlers::account::authenticated_requester(req, depot, &clock).await?;

    // Resolved after the requester so the recipient's own stored preference is
    // the top tier: a verification mail is read later, on whatever device they
    // open, not necessarily the browser that triggered it.
    let notification_language = crate::handlers::notification_language(
        req,
        depot,
        requester
            .user()
            .and_then(|user| user.preferred_locale)
            .map(UiLocale::code),
        input.language.as_deref(),
    );

    match start_email_verification(
        repo,
        &mut rng,
        &clock,
        &limiter,
        &password_manager,
        config.email_change_allowed,
        config.password_login_enabled,
        requester.is_admin(),
        requester.fingerprint(),
        requester.browser_session(),
        input.email,
        password,
        notification_language,
    )
    .await
    {
        Err(StartEmailVerificationError::Unauthorized) => Err(RouteError::Unauthorized),
        Err(StartEmailVerificationError::Disabled) => Ok(Json(StartEmailAuthOutcome {
            status: "DENIED",
            authentication: None,
            violations: Some(vec!["Email changes are not allowed".into()]),
        })),
        Err(StartEmailVerificationError::InvalidEmail) => Ok(Json(StartEmailAuthOutcome {
            status: "INVALID_EMAIL_ADDRESS",
            authentication: None,
            violations: None,
        })),
        Err(StartEmailVerificationError::IncorrectPassword) => Ok(Json(StartEmailAuthOutcome {
            status: "INCORRECT_PASSWORD",
            authentication: None,
            violations: None,
        })),
        Ok(started) => Ok(Json(StartEmailAuthOutcome {
            status: "STARTED",
            authentication: Some(EmailAuthData {
                id: NodeType::UserEmailAuthentication.serialize(started.authentication.id),
                email: started.authentication.email,
            }),
            violations: None,
        })),
        Err(StartEmailVerificationError::RateLimited) => Ok(Json(StartEmailAuthOutcome {
            status: "RATE_LIMITED",
            authentication: None,
            violations: None,
        })),
        Err(StartEmailVerificationError::Password(error)) => {
            Err(RouteError::Internal(error.into()))
        }
        Err(StartEmailVerificationError::Repository(error)) => Err(error.into()),
    }
}

// ── POST /_coauth/account/email-auth/:id/complete ───────────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct CompleteEmailAuthInput {
    pub code: String,
}

#[endpoint]
pub async fn complete_email_auth(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<CompleteEmailAuthOutcome>, RouteError> {
    let id = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?;
    let ulid = NodeType::UserEmailAuthentication.extract_ulid(&id)?;

    let input: CompleteEmailAuthInput = req
        .parse_json()
        .await
        .map_err(|_| RouteError::BadRequest("invalid json body".into()))?;

    let limiter = depot.limiter()?;
    let clock = make_clock();
    let mut rng = make_rng();

    let (requester, repo) =
        crate::handlers::account::authenticated_requester(req, depot, &clock).await?;

    match complete_email_verification(
        repo,
        &limiter,
        &mut rng,
        &clock,
        ulid,
        requester.browser_session(),
        &input.code,
    )
    .await
    {
        Err(CompleteEmailVerificationError::Unauthorized) => Err(RouteError::Unauthorized),
        Ok(()) => Ok(Json(CompleteEmailAuthOutcome {
            status: "COMPLETED",
        })),
        Err(CompleteEmailVerificationError::NotFound) => Err(RouteError::NotFound),
        Err(CompleteEmailVerificationError::NotOwned) => Err(RouteError::Unauthorized),
        Err(CompleteEmailVerificationError::AlreadyCompleted) => {
            Ok(Json(CompleteEmailAuthOutcome {
                status: "COMPLETED",
            }))
        }
        Err(CompleteEmailVerificationError::RateLimited) => Ok(Json(CompleteEmailAuthOutcome {
            status: "RATE_LIMITED",
        })),
        Err(CompleteEmailVerificationError::InvalidCode) => Ok(Json(CompleteEmailAuthOutcome {
            status: "INVALID_CODE",
        })),
        Err(CompleteEmailVerificationError::CodeExpired) => Ok(Json(CompleteEmailAuthOutcome {
            status: "CODE_EXPIRED",
        })),
        Err(CompleteEmailVerificationError::Repository(error)) => Err(error.into()),
    }
}

// ── POST /_coauth/account/email-auth/:id/resend ─────────────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct ResendEmailAuthInput {
    #[serde(default)]
    pub language: Option<String>,
}

#[endpoint]
pub async fn resend_email_auth_code(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<ResendEmailAuthCodeOutcome>, RouteError> {
    let id = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?;
    let ulid = NodeType::UserEmailAuthentication.extract_ulid(&id)?;

    let input: ResendEmailAuthInput = req
        .parse_json()
        .await
        .unwrap_or(ResendEmailAuthInput { language: None });

    let limiter = depot.limiter()?;
    let clock = make_clock();
    let mut rng = make_rng();
    let (requester, repo) =
        crate::handlers::account::authenticated_requester(req, depot, &clock).await?;

    // Resolved after the requester so the recipient's own stored preference is
    // the top tier: a verification mail is read later, on whatever device they
    // open, not necessarily the browser that triggered it.
    let notification_language = crate::handlers::notification_language(
        req,
        depot,
        requester
            .user()
            .and_then(|user| user.preferred_locale)
            .map(UiLocale::code),
        input.language.as_deref(),
    );

    match resend_email_verification_code(
        repo,
        &limiter,
        &mut rng,
        &clock,
        requester.fingerprint(),
        ulid,
        requester.browser_session(),
        notification_language,
    )
    .await
    {
        Err(ResendEmailVerificationError::Unauthorized) => Err(RouteError::Unauthorized),
        Ok(()) => Ok(Json(ResendEmailAuthCodeOutcome { status: "RESENT" })),
        Err(ResendEmailVerificationError::NotFound) => Err(RouteError::NotFound),
        Err(ResendEmailVerificationError::NotOwned) => Err(RouteError::Unauthorized),
        Err(ResendEmailVerificationError::AlreadyCompleted) => {
            Ok(Json(ResendEmailAuthCodeOutcome {
                status: "COMPLETED",
            }))
        }
        Err(ResendEmailVerificationError::RateLimited) => Ok(Json(ResendEmailAuthCodeOutcome {
            status: "RATE_LIMITED",
        })),
        Err(ResendEmailVerificationError::Repository(error)) => Err(error.into()),
    }
}

// ── DELETE /_coauth/self/user-emails/:id ─────────────────────────────

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
pub struct RemoveEmailInput {
    pub password: Option<String>,
}

#[endpoint]
pub async fn remove_email(
    req: &mut Request,
    depot: &Depot,
) -> Result<Json<RemoveEmailOutcome>, RouteError> {
    let id = req
        .param::<String>("id")
        .ok_or(RouteError::BadRequest("missing id".into()))?;
    let ulid = NodeType::UserEmail.extract_ulid(&id)?;

    // Body is optional for DELETE
    let input: RemoveEmailInput = req
        .parse_json()
        .await
        .unwrap_or(RemoveEmailInput { password: None });
    let password = input.password.map(Zeroizing::new);

    let config = depot.site_config()?;
    let password_manager = depot.password_manager()?;
    let clock = make_clock();
    let mut rng = make_rng();

    let (requester, repo) =
        crate::handlers::account::authenticated_requester(req, depot, &clock).await?;

    match remove_user_email(
        repo,
        &mut rng,
        &clock,
        &password_manager,
        requester.user().map(|user| user.id),
        requester.is_admin(),
        config.password_login_enabled,
        password,
        ulid,
    )
    .await
    {
        Ok(()) => Ok(Json(RemoveEmailOutcome { status: "REMOVED" })),
        Err(RemoveUserEmailError::Unauthorized) => Err(RouteError::Unauthorized),
        Err(RemoveUserEmailError::NotFound) => Err(RouteError::NotFound),
        Err(RemoveUserEmailError::UserNotFound) => Err(RouteError::LoadFailed),
        Err(RemoveUserEmailError::IncorrectPassword) => Ok(Json(RemoveEmailOutcome {
            status: "INCORRECT_PASSWORD",
        })),
        Err(RemoveUserEmailError::Password(error)) => Err(RouteError::Internal(error.into())),
        Err(RemoveUserEmailError::Repository(error)) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use coauth_data::RepositoryAccess;
    use coauth_data::user::{BrowserSessionRepository, UserEmailRepository, UserRepository};
    use hyper::{Request, StatusCode};

    use crate::handlers::test_utils::{
        CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup, unique_test_nonce,
    };
    use crate::salvo_utils::SessionInfoExt as _;

    #[tokio::test]
    async fn get_email_auth_requires_session_and_ownership() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let state = TestState::from_pool(pool.clone()).await.unwrap();
        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let nonce = unique_test_nonce();

        let alice = repo
            .user()
            .add(&mut rng, &state.clock, format!("alice-email-{nonce}"))
            .await
            .unwrap();
        let alice_session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &alice, None)
            .await
            .unwrap();
        let bob = repo
            .user()
            .add(&mut rng, &state.clock, format!("bob-email-{nonce}"))
            .await
            .unwrap();
        let bob_session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &bob, None)
            .await
            .unwrap();

        let auth = repo
            .user_email()
            .add_authentication_for_session(
                &mut rng,
                &state.clock,
                format!("alice-{nonce}@example.com"),
                &alice_session,
            )
            .await
            .unwrap();
        repo.save().await.unwrap();

        let auth_id = super::NodeType::UserEmailAuthentication.serialize(auth.id);
        let path = format!("/_coauth/account/email-auth/{auth_id}");

        // Unauthenticated caller must receive 403 and no email disclosure.
        let unauth_res = state.request(Request::get(&path).empty()).await;
        unauth_res.assert_status(StatusCode::FORBIDDEN);
        assert!(
            unauth_res
                .headers()
                .contains_key(crate::server::ARKRET_REQUEST_ID_HEADER)
        );
        assert!(!unauth_res.body().contains("example.com"));

        // Different user session must receive 403 and no email disclosure.
        let bob_cookies = CookieHelper::new();
        bob_cookies.import(state.cookie_jar().set_session(&bob_session));
        let bob_res = state
            .request(bob_cookies.with_cookies(Request::get(&path).empty()))
            .await;
        bob_res.assert_status(StatusCode::FORBIDDEN);
        assert!(!bob_res.body().contains("example.com"));

        // Owning session receives 200 and the email auth payload.
        let alice_cookies = CookieHelper::new();
        alice_cookies.import(state.cookie_jar().set_session(&alice_session));
        let alice_res = state
            .request(alice_cookies.with_cookies(Request::get(&path).empty()))
            .await;
        alice_res.assert_status(StatusCode::OK);
        let payload: coauth_account_types::EmailAuthStatusOutcome = alice_res.json();
        assert_eq!(payload.id, auth_id);
        assert_eq!(payload.email, format!("alice-{nonce}@example.com"));
        assert!(payload.completed_at.is_none());

        state.shutdown().await;
    }
}
