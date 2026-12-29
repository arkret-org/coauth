use std::net::IpAddr;

use arkret_canonical::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Resource;

macro_rules! impl_resource {
    ($type:ty, $kind:literal, $path:literal) => {
        impl Resource for $type {
            const KIND: &'static str = $kind;
            const PATH: &'static str = $path;

            fn id(&self) -> String {
                self.id.clone()
            }
        }
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct UserEmail {
    #[serde(skip)]
    pub id: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub user_id: String,
    pub email: String,
    pub confirmed_at: Option<Timestamp>,
    pub is_primary: bool,
}

impl_resource!(UserEmail, "user-email", "/_coauth/admin/user-emails");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct OAuthSession {
    #[serde(skip)]
    pub id: String,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub user_id: Option<String>,
    pub user_session_id: Option<String>,
    pub client_id: String,
    pub scope: String,
    pub user_agent: Option<String>,
    pub last_active_at: Option<Timestamp>,
    pub last_active_ip: Option<IpAddr>,
    pub human_name: Option<String>,
}

impl_resource!(
    OAuthSession,
    "oauth-session",
    "/_coauth/admin/oauth-sessions"
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct UserSession {
    #[serde(skip)]
    pub id: String,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub user_id: String,
    pub user_agent: Option<String>,
    pub last_active_at: Option<Timestamp>,
    pub last_active_ip: Option<IpAddr>,
}

impl_resource!(UserSession, "user-session", "/_coauth/admin/user-sessions");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct UpstreamOAuthLink {
    #[serde(skip)]
    pub id: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub provider_id: String,
    pub subject: String,
    pub user_id: Option<String>,
    pub human_account_name: Option<String>,
}

impl_resource!(
    UpstreamOAuthLink,
    "upstream-oauth-link",
    "/_coauth/admin/upstream-oauth-links"
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct UserRegistrationToken {
    #[serde(skip)]
    pub id: String,
    pub token: String,
    pub valid: bool,
    pub usage_limit: Option<u32>,
    pub times_used: u32,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

impl_resource!(
    UserRegistrationToken,
    "user-registration_token",
    "/_coauth/admin/user-registration-tokens"
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct UpstreamOAuthProvider {
    #[serde(skip)]
    pub id: String,
    pub oidc_issuer_uri: Option<String>,
    pub human_name: Option<String>,
    pub brand_name: Option<String>,
    pub created_at: Timestamp,
    pub disabled_at: Option<Timestamp>,
    pub source: String,
}

impl_resource!(
    UpstreamOAuthProvider,
    "upstream-oauth-provider",
    "/_coauth/admin/upstream-oauth-providers"
);

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
#[serde(deny_unknown_fields)]
pub struct CreatePersonalSessionRequest {
    pub actor_user_id: String,
    pub human_name: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
#[serde(deny_unknown_fields)]
pub struct RegeneratePersonalSessionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct PersonalSession {
    #[serde(skip)]
    pub id: String,
    pub created_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub owner_user_id: Option<String>,
    pub owner_client_id: Option<String>,
    pub actor_user_id: String,
    pub human_name: String,
    pub scope: String,
    pub last_active_at: Option<Timestamp>,
    pub last_active_ip: Option<IpAddr>,
    pub expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
}

impl PersonalSession {
    pub fn with_token(mut self, access_token: String) -> Self {
        self.access_token = Some(access_token);
        self
    }
}

impl_resource!(
    PersonalSession,
    "personal-session",
    "/_coauth/admin/personal-sessions"
);

/// JSON request body for creating or updating an upstream OAuth provider.
///
/// Mirrors `UpstreamOAuthProviderParams` but accepts the client secret in
/// plaintext (the server encrypts it before persisting) and accepts enums as
/// strings to keep the API stable across data-layer refactors.
#[derive(Deserialize, Serialize, Default)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "UpstreamOAuthProviderRequest")]
pub struct UpstreamProviderRequestBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_issuer_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub human_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand_name: Option<String>,
    /// Space-separated OAuth scope, e.g. "openid email profile"
    pub scope: String,
    /// One of: none, `client_secret_basic`, `client_secret_post`,
    /// `client_secret_jwt`, `private_key_jwt`, `sign_in_with_apple`,
    /// `qq_connect`, feishu, lark, dingtalk, wechat, wecom
    pub token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_signing_alg: Option<String>,
    /// JWS algorithm name, e.g. "RS256"
    pub id_token_signed_response_alg: String,
    #[serde(default)]
    pub fetch_userinfo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_signed_response_alg: Option<String>,
    pub client_id: String,
    /// Plaintext client secret. Encrypted server-side before being persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Claims-import configuration as JSON. See
    /// `provider::ClaimsImports`.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schemars(with = "serde_json::Value"))]
    pub claims_imports: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint_override: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_override: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint_override: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri_override: Option<url::Url>,
    /// One of: oidc, insecure, disabled
    #[serde(default = "default_discovery_mode")]
    pub discovery_mode: String,
    /// One of: auto, s256, disabled
    #[serde(default = "default_pkce_mode")]
    pub pkce_mode: String,
    /// One of: query, `form_post`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<String>,
    #[serde(default)]
    pub additional_authorization_parameters: Vec<(String, String)>,
    #[serde(default)]
    pub forward_login_hint: bool,
    #[serde(default)]
    pub ui_order: i32,
    /// One of: `do_nothing`, `logout_browser_only`, `logout_all`
    #[serde(default = "default_on_backchannel_logout")]
    pub on_backchannel_logout: String,
}

fn default_discovery_mode() -> String {
    "oidc".to_owned()
}
fn default_pkce_mode() -> String {
    "auto".to_owned()
}
fn default_on_backchannel_logout() -> String {
    "do_nothing".to_owned()
}

/// Payload for `POST /_coauth/admin/user-registration-tokens`.
#[derive(Deserialize, Serialize, Default)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename = "AddUserRegistrationTokenRequest")]
pub struct CreateRegistrationTokenBody {
    /// Explicit token string. A random one is generated when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,

    /// Cap on how many times this token may be redeemed. Unlimited when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limit: Option<u32>,

    /// Point in time after which the token is no longer valid. Never expires
    /// when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}
