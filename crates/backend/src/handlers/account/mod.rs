//! Account management API endpoints consumed by the frontend SPA.
//!
//! These endpoints let users manage their sessions, emails, passwords, and
//! profile. All responses use JSON and authentication is via browser session
//! cookies or OAuth bearer tokens.

#![allow(clippy::module_name_repetitions)]

use coauth_data::{BoxRepository, Clock, SiteConfig, User};
use salvo::prelude::{Depot, Request};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::handlers::BoundActivityTracker;
// Re-export shared types so that existing `crate::handlers::account::X` paths
// continue to work until all call-sites are migrated.
pub use crate::handlers::common::{
    DepotExt, Requester, RequestingEntity, RouteError, UserAgentInfo,
    extract_bound_activity_tracker, extract_session_info, make_clock, make_rng, parse_user_agent,
};
use crate::handlers::passwords::PasswordManager;
use crate::salvo_utils::SessionInfo;
use crate::services::user_profile::UserProfileServiceError;

pub mod agents;
pub mod approval;
pub mod auth;
pub mod avatar;
pub mod bootstrap_admin_status;
pub mod emails;
pub mod invite_relay;
pub mod journey;
pub mod linked_accounts;
pub mod notification_prefs;
pub mod oauth_clients;
#[cfg(feature = "openapi")]
pub mod openapi;
pub mod password;
pub mod primary_handle;
pub mod recovery;
pub mod register;
pub mod session_grants;
pub mod sessions;
pub mod site_config;
pub mod upstream_oauth;
pub mod users;
pub mod viewer;

// ── Helper: extract requester from session cookie ──────────────

/// Open the standard `self/` endpoint preamble: bind the activity tracker to
/// the client IP, read the session cookie, create a repository and resolve the
/// authenticated requester from it.
///
/// The four statements are order-dependent — [`get_requester`] records browser
/// activity through the bound tracker and needs the cookie-derived
/// [`SessionInfo`] — so they are kept together here rather than repeated at
/// every call site.
pub async fn authenticated_requester(
    req: &Request,
    depot: &Depot,
    clock: &impl Clock,
) -> Result<(Requester, BoxRepository), RouteError> {
    let activity_tracker = extract_bound_activity_tracker(req, depot);
    let session_info = extract_session_info(req, depot);
    let repo = depot.repo().await?;
    get_requester(clock, &activity_tracker, repo, &session_info).await
}

pub async fn get_requester(
    clock: &impl Clock,
    activity_tracker: &BoundActivityTracker,
    mut repo: BoxRepository,
    session_info: &SessionInfo,
) -> Result<(Requester, BoxRepository), RouteError> {
    let maybe_session = session_info.load_active_session(&mut repo).await?;

    if let Some(session) = maybe_session.as_ref() {
        activity_tracker
            .record_browser_session(clock, session)
            .await;
    }

    let entity = RequestingEntity::from(maybe_session);

    let requester = Requester {
        entity,
        ip_address: activity_tracker.ip(),
        user_agent: None,
    };

    Ok((requester, repo))
}

// ── Helper: verify password if needed ──────────────────────────

pub async fn verify_password_if_needed(
    requester: &Requester,
    config: &SiteConfig,
    password_manager: &PasswordManager,
    password: Option<Zeroizing<String>>,
    user: &User,
    repo: &mut BoxRepository,
) -> Result<bool, RouteError> {
    crate::handlers::account::service::password::verify_password_if_needed(
        requester.is_admin(),
        config.password_login_enabled,
        password_manager,
        password,
        user,
        repo,
    )
    .await
    .map_err(|error| RouteError::Internal(Box::new(error)))
}

// ── Node ID helpers ────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    Authentication,
    BrowserSession,
    OAuthClient,
    OAuthSession,
    UpstreamOAuthProvider,
    UpstreamOAuthLink,
    User,
    UserEmail,
    UserEmailAuthentication,
    UserRecoveryTicket,
}

impl NodeType {
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::BrowserSession => "browser_session",
            Self::OAuthClient => "oauth_client",
            Self::OAuthSession => "oauth_session",
            Self::UpstreamOAuthProvider => "upstream_oauth_provider",
            Self::UpstreamOAuthLink => "upstream_oauth_link",
            Self::User => "user",
            Self::UserEmail => "user_email",
            Self::UserEmailAuthentication => "user_email_authentication",
            Self::UserRecoveryTicket => "user_recovery_ticket",
        }
    }

    #[must_use]
    pub fn from_prefix(prefix: &str) -> Option<Self> {
        match prefix {
            "authentication" => Some(Self::Authentication),
            "browser_session" => Some(Self::BrowserSession),
            "oauth_client" => Some(Self::OAuthClient),
            "oauth_session" => Some(Self::OAuthSession),
            "upstream_oauth_provider" => Some(Self::UpstreamOAuthProvider),
            "upstream_oauth_link" => Some(Self::UpstreamOAuthLink),
            "user" => Some(Self::User),
            "user_email" => Some(Self::UserEmail),
            "user_email_authentication" => Some(Self::UserEmailAuthentication),
            "user_recovery_ticket" => Some(Self::UserRecoveryTicket),
            _ => None,
        }
    }

    #[must_use]
    pub fn serialize(self, id: Ulid) -> String {
        format!("{}:{}", self.prefix(), id)
    }

    pub fn deserialize(s: &str) -> Result<(Self, Ulid), RouteError> {
        let (prefix, id) = s
            .split_once(':')
            .ok_or_else(|| RouteError::BadRequest("invalid id format".into()))?;
        let node_type = Self::from_prefix(prefix)
            .ok_or_else(|| RouteError::BadRequest("unknown id prefix".into()))?;
        let ulid: Ulid = id
            .parse()
            .map_err(|_| RouteError::BadRequest("invalid ulid".into()))?;
        Ok((node_type, ulid))
    }

    pub fn extract_ulid(self, id: &str) -> Result<Ulid, RouteError> {
        let (node_type, ulid) = Self::deserialize(id)?;
        if node_type == self {
            Ok(ulid)
        } else {
            Err(RouteError::BadRequest(format!(
                "expected {} id, got {}",
                self.prefix(),
                node_type.prefix()
            )))
        }
    }
}

// ── Email masking ──────────────────────────────────────────────

/// Mask an email address for display in unauthenticated/low-trust responses,
/// e.g. `alice@example.com` -> `a***@example.com`.
///
/// The first character of the local part is kept, the rest is replaced with a
/// fixed `***` marker, and the domain is preserved so the user can still
/// recognize their own address without disclosing the full local part to
/// anyone holding the (unauthenticated) recovery ticket/session id.
#[must_use]
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next();
            match first {
                Some(first) => format!("{first}***@{domain}"),
                // Empty local part: nothing to reveal.
                None => format!("***@{domain}"),
            }
        }
        // Not a well-formed address; mask the whole thing rather than echo it.
        None => "***".to_owned(),
    }
}

/// Cookie management for user registration sessions.
pub mod registration_cookie;
pub(crate) mod service;

/// Single mapping from the user-profile service error surface to the account
/// route error surface. Handlers MUST route every `UserProfileServiceError`
/// through this function so one variant cannot map to two different statuses.
pub(crate) fn map_user_profile_error(error: UserProfileServiceError) -> RouteError {
    match error {
        UserProfileServiceError::NotFound => RouteError::NotFound,
        UserProfileServiceError::Unauthorized => RouteError::Unauthorized,
        UserProfileServiceError::InvalidDisplayName => {
            RouteError::BadRequest("Invalid display name".into())
        }
        UserProfileServiceError::UnsupportedNotificationChannel(channel) => {
            RouteError::BadRequest(format!("Unsupported notification channel: {channel}"))
        }
        UserProfileServiceError::DuplicateNotificationChannel(channel) => {
            RouteError::BadRequest(format!("Duplicate notification channel: {channel}"))
        }
        UserProfileServiceError::Station(error) => RouteError::Internal(error.into()),
        UserProfileServiceError::Repository(error) => RouteError::from(error),
    }
}
