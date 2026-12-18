use std::num::NonZeroU64;

use jiff::SignedDuration;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use crate::ConfigurationSection;

/// Five minutes expressed in microseconds -- the default token lifetime
const ACCESS_TOKEN_TTL_MICROS: i64 = 5 * 60 * 1_000_000;

/// Hard ceiling on bearer access-token lifetime: 15 minutes. Bearer tokens are
/// not revocation-checked on every request, so their lifetime is the window an
/// attacker keeps access after a leak; this matches the
/// `capped_bearer_expiry <= 15min` rule enforced on the coland side. Both the
/// configuration schema and the token issuance path clamp to this value.
pub const MAX_ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;

fn default_access_token_ttl() -> SignedDuration {
    SignedDuration::from_micros(ACCESS_TOKEN_TTL_MICROS)
}

fn access_token_ttl_is_default(ttl: &SignedDuration) -> bool {
    *ttl == default_access_token_ttl()
}

fn default_bool_true() -> bool {
    true
}

/// Tuning options for automatic expiration of idle sessions
#[serde_as]
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct InactiveSessionExpirationConfig {
    /// SignedDuration (in seconds) after which an idle session is terminated
    #[schemars(with = "u64", range(min = 600, max = 7_776_000))]
    #[serde(with = "arkret_canonical::timestamp::duration_seconds")]
    pub ttl: SignedDuration,

    /// Apply the inactivity timeout to OAuth sessions
    #[serde(default = "default_bool_true")]
    pub expire_oauth_sessions: bool,

    /// Apply the inactivity timeout to browser (user) sessions
    #[serde(default = "default_bool_true")]
    pub expire_user_sessions: bool,
}

/// Hard and soft caps on the number of active sessions per user
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct SessionLimitConfig {
    pub soft_limit: NonZeroU64,
    pub hard_limit: NonZeroU64,
}

/// Experimental feature flags -- change at your own risk
#[serde_as]
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct ExperimentalConfig {
    /// Lifetime of access tokens (seconds). Default: 300 (5 min). Hard-capped
    /// at 900 (15 min): bearer access tokens must be short-lived, matching the
    /// `capped_bearer_expiry <= 15min` rule enforced on the coland side. The
    /// issuance path additionally clamps to this ceiling as a defence in depth.
    #[schemars(with = "u64", range(min = 60, max = 900))]
    #[serde(
        default = "default_access_token_ttl",
        skip_serializing_if = "access_token_ttl_is_default"
    )]
    #[serde(with = "arkret_canonical::timestamp::duration_seconds")]
    pub access_token_ttl: SignedDuration,

    /// Opt-in automatic expiration of sessions that have been idle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive_session_expiration: Option<InactiveSessionExpirationConfig>,

    /// URI for an embeddable plan-management interface. Forwarded to the
    /// client and injected into an `iframe src`, so it is validated at
    /// config load time: it MUST parse as an absolute URL with an `https`
    /// scheme. Non-`https` schemes (notably `javascript:` / `data:`) are
    /// rejected to prevent script injection / phishing through the embed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_management_iframe_uri: Option<String>,

    /// Limit the total number of concurrent application sessions per user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_limit: Option<SessionLimitConfig>,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            access_token_ttl: default_access_token_ttl(),
            inactive_session_expiration: None,
            plan_management_iframe_uri: None,
            session_limit: None,
        }
    }
}

impl ExperimentalConfig {
    pub(crate) fn is_default(&self) -> bool {
        access_token_ttl_is_default(&self.access_token_ttl)
            && self.inactive_session_expiration.is_none()
            && self.plan_management_iframe_uri.is_none()
            && self.session_limit.is_none()
    }
}

impl ConfigurationSection for ExperimentalConfig {
    const PATH: &'static str = "experimental";

    fn validate(
        &self,
        _figment: &figment::Figment,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        // The plan-management URI is injected verbatim into an `iframe src`
        // on the account surface. Restrict it to absolute `https` URLs so a
        // `javascript:` / `data:` / other-scheme value can never reach the
        // embed (script injection / phishing). Fail closed at startup.
        if let Some(uri) = &self.plan_management_iframe_uri {
            let parsed = url::Url::parse(uri).map_err(|error| {
                format!("experimental.plan_management_iframe_uri is not a valid URL: {error}")
            })?;
            if parsed.scheme() != "https" {
                return Err(format!(
                    "experimental.plan_management_iframe_uri must use the https scheme, got \
                     `{}`; non-https schemes are rejected to prevent iframe script injection",
                    parsed.scheme()
                )
                .into());
            }
        }

        Ok(())
    }
}
