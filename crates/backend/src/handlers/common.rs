//! Shared infrastructure types used across all handler modules.
//!
//! This module provides the core building blocks that every API surface
//! (account, admin, OAuth, views, etc.) depends on:
//!
//! - [`DepotExt`] — typed access to shared application state
//! - [`RouteError`] — common HTTP error type
//! - [`Requester`] / [`RequestingEntity`] — authenticated caller context
//! - [`make_rng`] / [`make_clock`] — factory helpers for randomness and clocks

use std::net::IpAddr;
use std::ops::Deref;
use std::sync::Arc;

use coauth_config::ArkretConfig;
use coauth_data::{
    BoxClock, BoxRepository, BoxRepositoryFactory, BoxRng, BrowserSession, RepositoryError,
    Session, SiteConfig, SystemClock, UrlBuilder, User,
};
use coauth_principal::ConnectorAdmin;
use rand_chacha::ChaChaRng;
use rand_core::{CryptoRngCore, SeedableRng};
use salvo::prelude::*;
use ulid::Ulid;

use crate::handlers::passwords::PasswordManager;
use crate::handlers::{BoundActivityTracker, Limiter, RequesterFingerprint};
use crate::policy::PolicyFactory;
use crate::salvo_utils::cookies::CookieJar;
use crate::salvo_utils::{SessionInfo, SessionInfoExt};
use crate::services::dpop::DpopVerifier;

// ── Requester / Auth ───────────────────────────────────────────

/// The authenticated entity making an API request, together with
/// connection metadata (IP address, user-agent).
pub struct Requester {
    /// Who is making the request (anonymous, browser session, or OAuth
    /// session).
    pub entity: RequestingEntity,
    /// Client IP address (after trusted-proxy unwrapping).
    pub ip_address: Option<IpAddr>,
    /// Raw `User-Agent` header value.
    pub user_agent: Option<String>,
}

impl Requester {
    #[must_use]
    pub fn fingerprint(&self) -> RequesterFingerprint {
        if let Some(ip) = self.ip_address {
            RequesterFingerprint::new(ip)
        } else {
            RequesterFingerprint::EMPTY
        }
    }
}

impl Deref for Requester {
    type Target = RequestingEntity;

    fn deref(&self) -> &Self::Target {
        &self.entity
    }
}

/// Describes who is making a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RequestingEntity {
    /// No authenticated session (public/anonymous access).
    #[default]
    Anonymous,
    /// A logged-in user via a browser session cookie.
    BrowserSession(Box<BrowserSession>),
    /// An OAuth client acting on behalf of (optionally) a user.
    OAuthSession(Box<(Session, Option<User>)>),
}

impl RequestingEntity {
    #[must_use]
    pub fn browser_session(&self) -> Option<&BrowserSession> {
        match self {
            Self::BrowserSession(session) => Some(session),
            _ => None,
        }
    }

    #[must_use]
    pub fn user(&self) -> Option<&User> {
        match self {
            Self::BrowserSession(session) => Some(&session.user),
            Self::OAuthSession(tuple) => tuple.1.as_ref(),
            Self::Anonymous => None,
        }
    }

    #[must_use]
    pub fn oauth_session(&self) -> Option<&Session> {
        match self {
            Self::OAuthSession(tuple) => Some(&tuple.0),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_owner_or_admin(&self, owner_id: Option<Ulid>) -> bool {
        if self.is_admin() {
            return true;
        }
        let Some(owner_id) = owner_id else {
            return false;
        };
        let Some(user) = self.user() else {
            return false;
        };
        user.id == owner_id
    }

    #[must_use]
    pub fn is_admin(&self) -> bool {
        match self {
            Self::OAuthSession(tuple) => crate::handlers::admin::has_admin_scope(&tuple.0.scope),
            _ => false,
        }
    }
}

impl From<BrowserSession> for RequestingEntity {
    fn from(session: BrowserSession) -> Self {
        Self::BrowserSession(Box::new(session))
    }
}

impl<T> From<Option<T>> for RequestingEntity
where
    T: Into<RequestingEntity>,
{
    fn from(session: Option<T>) -> Self {
        session.map_or_default(Into::into)
    }
}

// ── Error type ─────────────────────────────────────────────────

#[derive(thiserror::Error, Debug)]
pub enum RouteError {
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    #[error("Loading of some database objects failed")]
    LoadFailed,

    #[error("Invalid access token")]
    InvalidToken,

    #[error("Unauthorized")]
    Unauthorized,

    #[error("Not found")]
    NotFound,

    #[error("Bad request: {0}")]
    BadRequest(String),
}

impl_from_error_for_route!(self::RouteError: RepositoryError);

impl Scribe for RouteError {
    fn render(self, res: &mut Response) {
        match self {
            Self::Internal(ref err) => {
                let request_id = crate::server::request_id_from_response(res)
                    .unwrap_or("unavailable")
                    .to_owned();
                let error_chain = crate::salvo_utils::fancy_error::format_error_chain(err.as_ref());
                tracing::error!(
                    request_id = %request_id,
                    error = %error_chain,
                    "Account route failed internally"
                );
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({"error": "internal_error"})));
            }
            Self::LoadFailed => {
                let request_id = crate::server::request_id_from_response(res)
                    .unwrap_or("unavailable")
                    .to_owned();
                tracing::error!(
                    request_id = %request_id,
                    "Account route failed to load required database object"
                );
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                res.render(Json(serde_json::json!({"error": "internal_error"})));
            }
            Self::InvalidToken => {
                res.status_code(StatusCode::UNAUTHORIZED);
                res.render(Json(serde_json::json!({"error": "invalid_token"})));
            }
            Self::Unauthorized => {
                res.status_code(StatusCode::FORBIDDEN);
                res.render(Json(serde_json::json!({"error": "unauthorized"})));
            }
            Self::NotFound => {
                res.status_code(StatusCode::NOT_FOUND);
                res.render(Json(serde_json::json!({"error": "not_found"})));
            }
            Self::BadRequest(msg) => {
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(serde_json::json!({"error": msg})));
            }
        }
    }
}

#[cfg(feature = "openapi")]
impl salvo::oapi::EndpointOutRegister for RouteError {
    fn register(
        _components: &mut salvo::oapi::Components,
        _operation: &mut salvo::oapi::Operation,
    ) {
        use salvo::oapi::{BasicType, Content, Object, Response};

        let error_schema = Object::new()
            .property("error", Object::new().schema_type(BasicType::String))
            .required("error");

        for (status, desc) in [
            ("400", "Bad request"),
            ("401", "Invalid or missing access token"),
            ("403", "Unauthorized"),
            ("404", "Resource not found"),
            ("500", "Internal server error"),
        ] {
            let response = Response::new(desc)
                .add_content("application/json", Content::new(error_schema.clone()));
            _operation
                .responses
                .insert(status, salvo::oapi::RefOr::Type(response));
        }
    }
}

// ── Depot helpers ──────────────────────────────────────────────

/// Extension trait for [`Depot`] that provides typed access to shared state
/// injected by the server setup.
pub trait DepotExt {
    fn repo_factory(&self) -> Result<&BoxRepositoryFactory, RouteError>;
    /// Convenience shortcut for `self.repo_factory()?.create().await?` which is
    /// repeated in 40+ handler files.
    fn repo(&self) -> impl std::future::Future<Output = Result<BoxRepository, RouteError>> + Send;
    /// Query-scoped repository for independent reads without a request transaction.
    fn read_repo(
        &self,
    ) -> impl std::future::Future<Output = Result<BoxRepository, RouteError>> + Send;
    fn site_config(&self) -> Result<SiteConfig, RouteError>;
    fn station(&self) -> Result<Arc<dyn ConnectorAdmin>, RouteError>;
    fn policy_factory(&self) -> Result<Arc<PolicyFactory>, RouteError>;
    fn password_manager(&self) -> Result<PasswordManager, RouteError>;
    fn url_builder(&self) -> Result<UrlBuilder, RouteError>;
    fn limiter(&self) -> Result<Limiter, RouteError>;
    fn templates(&self) -> Result<coauth_templates::Templates, RouteError>;
    fn frontend_script_src(&self) -> Result<String, RouteError>;
    fn translator(&self) -> Result<Arc<coauth_i18n::Translator>, RouteError>;
    fn arkret_config(&self) -> Result<ArkretConfig, RouteError>;
    fn cookie_manager(&self) -> Result<crate::handlers::CookieManager, RouteError>;
    fn metadata_cache(&self) -> Result<crate::handlers::MetadataCache, RouteError>;
    fn jwks_cache(&self) -> Result<crate::handlers::JwksCache, RouteError>;
    fn http_client(&self) -> Result<reqwest::Client, RouteError>;
    fn encrypter(&self) -> Result<coauth_keyring::Encrypter, RouteError>;
    fn keyring(&self) -> Result<coauth_keyring::Keyring, RouteError>;
    fn app_version(&self) -> Result<coauth_data::AppVersion, RouteError>;
    fn risk_action_state_service(
        &self,
    ) -> Result<crate::services::risk_action_state::RiskActionStateServiceHandle, RouteError>;
    fn risk_action_proposals_service(
        &self,
    ) -> Result<coauth_data::risk_action_proposals::RiskActionProposalsServiceHandle, RouteError>;
    fn account_claims_service(
        &self,
    ) -> Result<coauth_data::account_claims::AccountClaimsServiceHandle, RouteError>;
    fn admin_invite_review_service(
        &self,
    ) -> Result<coauth_data::admin_invite_review::AdminInviteReviewServiceHandle, RouteError>;
    fn upstream_oidc_service(
        &self,
    ) -> Result<crate::services::upstream_oidc::UpstreamOidcServiceHandle, RouteError>;
    fn did_resolver_service(
        &self,
    ) -> Result<crate::services::did_resolver::DidResolverServiceHandle, RouteError>;
    /// Shared store of accepted, purpose-scoped DID bindings (DID-P2-A).
    fn verified_did_binding_store(
        &self,
    ) -> Result<crate::services::did_binding::VerifiedDidBindingStoreHandle, RouteError>;
    fn dpop_verifier(&self) -> Result<DpopVerifier, RouteError>;
    fn webauthn_service(
        &self,
    ) -> Result<crate::services::webauthn::WebauthnServiceHandle, RouteError>;
    fn cookie_jar(&self, req: &Request) -> Result<CookieJar, RouteError>;
}

fn depot_get<T: Send + Sync + Clone + 'static>(depot: &Depot, key: &str) -> Result<T, RouteError> {
    depot.get::<T>(key).cloned().map_err(|_| {
        RouteError::Internal(Box::new(std::io::Error::other(format!(
            "{key} not found in depot"
        ))))
    })
}

impl DepotExt for Depot {
    async fn read_repo(&self) -> Result<BoxRepository, RouteError> {
        self.repo_factory()?
            .read()
            .await
            .map_err(|e| RouteError::Internal(Box::new(e)))
    }
    fn repo_factory(&self) -> Result<&BoxRepositoryFactory, RouteError> {
        self.get::<BoxRepositoryFactory>("box_repository_factory")
            .map_err(|_| {
                RouteError::Internal(Box::new(std::io::Error::other(
                    "box_repository_factory not found in depot",
                )))
            })
    }

    async fn repo(&self) -> Result<BoxRepository, RouteError> {
        let factory = self.repo_factory()?;
        factory
            .create()
            .await
            .map_err(|e| RouteError::Internal(Box::new(e)))
    }

    fn site_config(&self) -> Result<SiteConfig, RouteError> {
        depot_get(self, "site_config")
    }

    fn station(&self) -> Result<Arc<dyn ConnectorAdmin>, RouteError> {
        depot_get(self, "station_admin")
    }

    fn policy_factory(&self) -> Result<Arc<PolicyFactory>, RouteError> {
        depot_get(self, "policy_factory")
    }

    fn password_manager(&self) -> Result<PasswordManager, RouteError> {
        depot_get(self, "password_manager")
    }

    fn url_builder(&self) -> Result<UrlBuilder, RouteError> {
        depot_get(self, "url_builder")
    }

    fn limiter(&self) -> Result<Limiter, RouteError> {
        depot_get(self, "limiter")
    }

    fn templates(&self) -> Result<coauth_templates::Templates, RouteError> {
        depot_get(self, "templates")
    }

    fn frontend_script_src(&self) -> Result<String, RouteError> {
        depot_get(self, "frontend_script_src")
    }

    fn translator(&self) -> Result<Arc<coauth_i18n::Translator>, RouteError> {
        depot_get(self, "translator")
    }

    fn arkret_config(&self) -> Result<ArkretConfig, RouteError> {
        depot_get(self, "arkret_config")
    }

    fn cookie_manager(&self) -> Result<crate::handlers::CookieManager, RouteError> {
        depot_get(self, "cookie_manager")
    }

    fn metadata_cache(&self) -> Result<crate::handlers::MetadataCache, RouteError> {
        depot_get(self, "metadata_cache")
    }

    fn jwks_cache(&self) -> Result<crate::handlers::JwksCache, RouteError> {
        depot_get(self, "jwks_cache")
    }

    fn http_client(&self) -> Result<reqwest::Client, RouteError> {
        depot_get(self, "http_client")
    }

    fn encrypter(&self) -> Result<coauth_keyring::Encrypter, RouteError> {
        depot_get(self, "encrypter")
    }

    fn keyring(&self) -> Result<coauth_keyring::Keyring, RouteError> {
        depot_get(self, "keyring")
    }

    fn app_version(&self) -> Result<coauth_data::AppVersion, RouteError> {
        depot_get(self, "app_version")
    }

    fn risk_action_state_service(
        &self,
    ) -> Result<crate::services::risk_action_state::RiskActionStateServiceHandle, RouteError> {
        depot_get(self, "risk_action_state_service")
    }

    fn risk_action_proposals_service(
        &self,
    ) -> Result<coauth_data::risk_action_proposals::RiskActionProposalsServiceHandle, RouteError>
    {
        depot_get(self, "risk_action_proposals_service")
    }

    fn account_claims_service(
        &self,
    ) -> Result<coauth_data::account_claims::AccountClaimsServiceHandle, RouteError> {
        depot_get(self, "account_claims_service")
    }

    fn admin_invite_review_service(
        &self,
    ) -> Result<coauth_data::admin_invite_review::AdminInviteReviewServiceHandle, RouteError> {
        depot_get(self, "admin_invite_review_service")
    }

    fn upstream_oidc_service(
        &self,
    ) -> Result<crate::services::upstream_oidc::UpstreamOidcServiceHandle, RouteError> {
        depot_get(self, "upstream_oidc_service")
    }

    fn did_resolver_service(
        &self,
    ) -> Result<crate::services::did_resolver::DidResolverServiceHandle, RouteError> {
        depot_get(self, "did_resolver_service")
    }

    fn verified_did_binding_store(
        &self,
    ) -> Result<crate::services::did_binding::VerifiedDidBindingStoreHandle, RouteError> {
        depot_get(self, crate::services::did_binding::DEPOT_KEY)
    }

    fn dpop_verifier(&self) -> Result<DpopVerifier, RouteError> {
        depot_get(self, "dpop_verifier")
    }

    fn webauthn_service(
        &self,
    ) -> Result<crate::services::webauthn::WebauthnServiceHandle, RouteError> {
        depot_get(self, "webauthn_service")
    }

    fn cookie_jar(&self, req: &Request) -> Result<CookieJar, RouteError> {
        let cm = self.cookie_manager()?;
        Ok(cm.cookie_jar_from_request(req.cookies()))
    }
}

#[must_use]
pub fn make_clock() -> BoxClock {
    Box::new(SystemClock::default())
}

#[must_use]
pub fn make_rng() -> BoxRng {
    let rng = ChaChaRng::from_rng(rand_core::OsRng).expect("Failed to seed rng");
    Box::new(rng)
}

/// Derive a sendable RNG for APIs that cannot borrow the request-scoped RNG.
#[must_use]
pub fn make_rng_from(rng: &mut (dyn CryptoRngCore + Send)) -> ChaChaRng {
    ChaChaRng::from_rng(rng).expect("seeding ChaChaRng should not fail")
}

// ── User-agent parsing helper ──────────────────────────────────

pub type UserAgentInfo = coauth_account_types::UserAgent;

#[must_use]
pub fn parse_user_agent(ua: &str) -> UserAgentInfo {
    let parsed = woothee::parser::Parser::new().parse(ua);
    let (name, os, category) = match parsed {
        Some(result) => (
            if result.name != "UNKNOWN" {
                Some(result.name.to_owned())
            } else {
                None
            },
            if result.os != "UNKNOWN" {
                Some(result.os.to_owned())
            } else {
                None
            },
            result.category,
        ),
        None => (None, None, "UNKNOWN"),
    };

    let device_type = match category {
        "pc" => coauth_account_types::DeviceType::Pc,
        "smartphone" | "mobilephone" => coauth_account_types::DeviceType::Mobile,
        _ => coauth_account_types::DeviceType::Unknown,
    };

    UserAgentInfo {
        name,
        model: None,
        os,
        device_type,
    }
}

// ── Activity tracker extraction ────────────────────────────────

pub fn extract_bound_activity_tracker(req: &Request, depot: &Depot) -> BoundActivityTracker {
    let activity_tracker = depot
        .get::<crate::handlers::ActivityTracker>("activity_tracker")
        .expect("ActivityTracker not found in depot")
        .clone();

    let trusted_proxies = depot
        .get::<Vec<ipnetwork::IpNetwork>>("trusted_proxies")
        .map_or(&[][..], std::vec::Vec::as_slice);

    let ip = infer_client_ip(req, trusted_proxies);
    activity_tracker.bind(ip)
}

#[derive(Clone, Copy)]
pub(crate) struct ObservedIp(pub Option<IpAddr>);

pub(crate) fn infer_client_ip(
    req: &Request,
    trusted_proxies: &[ipnetwork::IpNetwork],
) -> Option<IpAddr> {
    if let Some(source) = req.extensions().get::<ObservedIp>() {
        return source.0;
    }
    let peer = req.remote_addr().ip()?.to_canonical();
    let trusted = |ip| trusted_proxies.iter().any(|network| network.contains(ip));
    if !trusted(peer) {
        return Some(peer);
    }
    let headers: Vec<_> = req.headers().get_all("x-forwarded-for").iter().collect();
    for header in headers.into_iter().rev() {
        for item in header.to_str().ok()?.rsplit(',') {
            let ip = item.trim().parse::<IpAddr>().ok()?.to_canonical();
            if !trusted(ip) {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(test)]
#[test]
fn forwarded_source_requires_trusted_peer_and_unbroken_chain() {
    let mut req = Request::new();
    let trusted = ["10.0.0.0/8".parse().unwrap()];
    req.headers_mut().insert(
        "x-forwarded-for",
        "203.0.113.7, 192.0.2.1, 10.0.0.2".parse().unwrap(),
    );
    *req.remote_addr_mut() = "198.51.100.1:80"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    assert_eq!(
        infer_client_ip(&req, &trusted),
        Some("198.51.100.1".parse().unwrap())
    );
    *req.remote_addr_mut() = "10.0.0.1:80"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    assert_eq!(
        infer_client_ip(&req, &trusted),
        Some("192.0.2.1".parse().unwrap())
    );
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.7, bad".parse().unwrap());
    assert_eq!(infer_client_ip(&req, &trusted), None);
}

// ── Cookie jar extraction helper ───────────────────────────────

pub fn extract_session_info(req: &Request, depot: &Depot) -> SessionInfo {
    let Ok(cookie_jar) = CookieJar::extract_from_request(req, depot) else {
        return SessionInfo::default();
    };
    let (session_info, _) = cookie_jar.session_info();
    session_info
}
