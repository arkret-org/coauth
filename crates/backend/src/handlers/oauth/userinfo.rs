use coauth_config::ArkretConfig;
use coauth_data::oauth::OAuthClientRepository;
use coauth_data::{BoxClock, BoxRepository, BoxRng, SystemClock};
use coauth_jose::constraints::Constrainable;
use coauth_jose::jwt::{JsonWebSignatureHeader, Jwt};
use coauth_oauth_types::scope::OPENID;
use rand_chacha::ChaChaRng;
use rand_core::SeedableRng;
use salvo::Extractible;
use salvo::prelude::*;
use serde::Serialize;
use serde_with::skip_serializing_none;
use thiserror::Error;
use ulid::Ulid;

use crate::handlers::arkret;
use crate::salvo_utils::user_authorization::{AuthorizationVerificationError, UserAuthorization};

#[skip_serializing_none]
#[derive(Serialize)]
struct UserInfo {
    sub: String,
    handle: String,
    #[serde(rename = "org.arkret.principal_id")]
    principal_id: Option<arkret_identifiers::DidCoreId>,
    #[serde(rename = "org.arkret.device_id")]
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    #[serde(rename = "org.arkret.session_id")]
    session_id: String,
    name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
}

#[derive(Serialize)]
struct SignedUserInfo {
    iss: String,
    aud: String,
    #[serde(flatten)]
    user_info: UserInfo,
}

#[derive(Debug, Error)]
pub enum RouteError {
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    #[error("failed to authenticate")]
    AuthorizationVerificationError(
        #[from] AuthorizationVerificationError<coauth_data::RepositoryError>,
    ),

    #[error("session is not allowed to access the userinfo endpoint")]
    Unauthorized,

    #[error("no suitable key found for signing")]
    InvalidSigningKey,

    #[error("failed to load client {0}")]
    NoSuchClient(Ulid),

    #[error("failed to load user {0}")]
    NoSuchUser(Ulid),
}

impl_from_error_for_route!(coauth_data::RepositoryError);
impl_from_error_for_route!(coauth_keyring::WrongAlgorithmError);
impl_from_error_for_route!(coauth_jose::jwt::JwtSignatureError);

impl From<crate::handlers::common::RouteError> for RouteError {
    fn from(e: crate::handlers::common::RouteError) -> Self {
        Self::Internal(Box::new(e))
    }
}

impl Scribe for RouteError {
    fn render(self, res: &mut Response) {
        let request_id = crate::server::request_id_from_response(res)
            .unwrap_or("unavailable")
            .to_owned();
        let event_id = sentry::capture_error(&self);

        match self {
            Self::Internal(_)
            | Self::InvalidSigningKey
            | Self::NoSuchClient(_)
            | Self::NoSuchUser(_) => {
                let error_chain = crate::salvo_utils::fancy_error::format_error_chain(&self);
                tracing::error!(
                    request_id = %request_id,
                    error = %error_chain,
                    "OAuth userinfo endpoint failed"
                );
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Text::Plain("Internal server error"));
            }
            Self::AuthorizationVerificationError(_) | Self::Unauthorized => {
                tracing::warn!(
                    request_id = %request_id,
                    error = %self,
                    "OAuth userinfo request unauthorized"
                );
                res.status_code(StatusCode::UNAUTHORIZED);
            }
        }

        let sentry_event_id = crate::salvo_utils::sentry::SentryEventId::from(event_id);
        sentry_event_id.write_to_response(res);
    }
}

#[handler]
#[tracing::instrument(name = "handlers.oauth.userinfo.get", skip_all)]
pub async fn get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    match handle_get(req, depot).await {
        Ok(response) => match response {
            UserinfoOutcome::Json(user_info) => {
                res.render(Json(user_info));
            }
            UserinfoOutcome::Jwt(token) => {
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/jwt"),
                );
                res.render(Text::Plain(token));
            }
        },
        Err(e) => e.render(res),
    }
}

enum UserinfoOutcome {
    Json(UserInfo),
    Jwt(String),
}

async fn handle_get(req: &mut Request, depot: &mut Depot) -> Result<UserinfoOutcome, RouteError> {
    let user_authorization = UserAuthorization::extract(req, depot)
        .await
        .map_err(|e| match e {
            crate::salvo_utils::user_authorization::UserAuthorizationError::Internal(e) => {
                RouteError::Internal(e)
            }
            _ => RouteError::Unauthorized,
        })?;

    use crate::handlers::common::DepotExt as _;

    // Pull infrastructure off the depot via the typed DepotExt so a
    // misconfigured server returns a 500 instead of panicking on the first
    // request. The `?` operator funnels the common `RouteError` into
    // `RouteError::Internal` via the `From` impl above.
    let url_builder = depot.url_builder()?;
    let arkret_config: ArkretConfig = depot.arkret_config()?;
    let keyring = depot.keyring()?;
    let activity_tracker = crate::handlers::account::extract_bound_activity_tracker(req, depot);

    #[allow(clippy::box_default)] // Box::default() doesn't apply to dyn Clock+Send
    let clock: BoxClock = Box::new(SystemClock::default());
    let mut rng: BoxRng =
        Box::new(ChaChaRng::from_rng(rand_core::OsRng).expect("Failed to seed rng"));

    let mut repo: BoxRepository = depot.repo().await?;
    // The userinfo endpoint requires the `openid` scope (enforced by
    // `protected`).
    let session = user_authorization
        .protected(&mut repo, &clock, &[&OPENID])
        .await?;

    // Fail if the session is not associated with a user.
    let Some(user_id) = session.user_id else {
        return Err(RouteError::Unauthorized);
    };

    activity_tracker
        .record_oauth_session(&clock, &session)
        .await;

    let user = repo
        .user()
        .lookup(user_id)
        .await?
        .ok_or(RouteError::NoSuchUser(user_id))?;
    let subject_did = arkret::oidc_subject_for_user(&arkret_config, &user);
    let principal_id =
        arkret::published_principal_id_for_user(&mut repo, &arkret_config, &user).await?;

    let user_info = UserInfo {
        sub: subject_did.clone(),
        handle: arkret::user_handle(&url_builder, &user),
        principal_id,
        device_id: arkret::primary_device_id(&session.scope),
        session_id: session.id.to_string(),
        name: user.display_name.clone(),
        picture: user.avatar_url.clone(),
        // The OIDC `locale` claim is how the account tier reaches a client
        // that never touches coauth's database. It carries the canonical code,
        // so inkson can feed it straight into the shared resolver.
        locale: user.preferred_locale.map(|locale| locale.code().to_owned()),
    };

    let client = repo
        .oauth_client()
        .lookup(session.client_id)
        .await?
        .ok_or(RouteError::NoSuchClient(session.client_id))?;

    repo.save().await?;

    if let Some(alg) = client.userinfo_signed_response_alg {
        let key = keyring
            .signing_key_for_algorithm(&alg)
            .ok_or(RouteError::InvalidSigningKey)?;

        let signer = keyring.signer_for_algorithm(&alg)?;
        let header = JsonWebSignatureHeader::new(alg)
            .with_kid(key.kid().ok_or(RouteError::InvalidSigningKey)?);

        let signed_user_info = SignedUserInfo {
            iss: url_builder.oidc_issuer().to_string(),
            aud: client.client_id,
            user_info,
        };

        let token = Jwt::sign_with_rng(&mut rng, header, signed_user_info, &*signer)?;
        Ok(UserinfoOutcome::Jwt(token.into_string()))
    } else {
        Ok(UserinfoOutcome::Json(user_info))
    }
}

#[cfg(test)]
mod tests {
    use super::UserInfo;

    #[test]
    fn userinfo_serializes_canonical_handle_without_username_claims() {
        let value = serde_json::to_value(UserInfo {
            sub: "ak:did_core:webvh:z6mkfixture".to_owned(),
            handle: "alice:auth.example.com".to_owned(),
            principal_id: None,
            device_id: None,
            session_id: "session-1".to_owned(),
            name: None,
            picture: None,
            locale: None,
        })
        .unwrap();

        assert_eq!(value["handle"], "alice:auth.example.com");
        assert!(value.get("username").is_none());
        assert!(value.get("preferred_username").is_none());
    }

    #[tokio::test]
    async fn userinfo_internal_errors_sanitize_body_and_omit_ulids() {
        use salvo::prelude::*;
        use salvo::test::ResponseExt as _;
        use ulid::Ulid;

        let secret_ulid = Ulid::generate();
        for err in [
            super::RouteError::NoSuchClient(secret_ulid),
            super::RouteError::NoSuchUser(secret_ulid),
            super::RouteError::Internal(Box::new(std::io::Error::other("secret db error"))),
        ] {
            let mut res = Response::new();
            err.render(&mut res);
            assert_eq!(res.status_code, Some(StatusCode::INTERNAL_SERVER_ERROR));
            let body = res.take_string().await.unwrap();
            assert_eq!(body, "Internal server error");
            assert!(!body.contains(&secret_ulid.to_string()));
            assert!(!body.contains("secret db error"));
        }
    }
}
