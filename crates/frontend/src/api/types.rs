pub use coauth_account_types::{
    AppSession, BootstrapAdminStatus, BrowserSession, ChangeRegistrationEmailOutcome,
    ChannelPreference, DeviceLinkOutcome, EmailAuthStatusOutcome as UserEmailAuthentication,
    LinkedAccount, LinkedAccountsOutcome, NotificationPreferencesOutcome, OAuthClientDetail,
    OAuthSession, PatchViewerProfileOutcome, RecoveryStatusOutcome, RecoveryTicketStatusOutcome,
    RegisterInput, RegisterOutcome, SecuritySummaryOutcome, Session,
    SiteConfigOutcome as SiteConfig, UnlinkOutcome, UpdateNotificationPreferencesOutcome,
    ViewerOutcome,
};
use serde::{Deserialize, Serialize};

// ── Mutation payloads ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct SetPasswordPayload {
    pub status: SetPasswordStatus,
    #[serde(default)]
    pub trust_boundary: Option<PasswordRecoveryTrustBoundary>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SetPasswordStatus {
    Allowed,
    WrongPassword,
    InvalidNewPassword,
    NotFound,
    NoCurrentPassword,
    PasswordChangesDisabled,
    AccountLocked,
    ExpiredRecoveryTicket,
    NoSuchRecoveryTicket,
    RecoveryTicketAlreadyUsed,
    DeviceTrustRecoveryRequired,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PasswordRecoveryTrustBoundary {
    pub recovery_credential_kind: String,
    pub account_password_reset: bool,
    pub device_trust_reset: bool,
    pub trusted_recovery_service_used: bool,
    pub device_trust_recovery_required: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct EmailAuthData {
    pub id: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct AddEmailPayload {
    pub status: AddEmailStatus,
    #[serde(default)]
    pub authentication: Option<EmailAuthData>,
    #[serde(default)]
    pub violations: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AddEmailStatus {
    Started,
    Denied,
    InvalidEmailAddress,
    IncorrectPassword,
    RateLimited,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct RemoveEmailPayload {
    pub status: RemoveEmailStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoveEmailStatus {
    Removed,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct EndSessionPayload {
    pub status: EndSessionStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EndSessionStatus {
    Ended,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CompleteEmailAuthPayload {
    pub status: CompleteEmailAuthStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompleteEmailAuthStatus {
    Completed,
    InvalidCode,
    CodeExpired,
    RateLimited,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct DeactivateUserPayload {
    pub status: DeactivateUserStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeactivateUserStatus {
    Deactivated,
    NotFound,
    IncorrectPassword,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ResendRecoveryEmailPayload {
    pub status: String,
    #[serde(default)]
    pub progress_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ResendEmailAuthCodePayload {
    pub status: String,
}

// ── Auth API types ────────────────────────────────────────────

pub use coauth_account_types::passkey::{
    PasskeyListOutcome, PasskeyMutationOutcome, PasskeySummary,
};
pub use coauth_account_types::{LoginOutcome, ProvidersOutcome};

// ── Registration API types ────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct RegisterStatusOutcome {
    pub id: String,
    pub handle: String,
    #[serde(default)]
    pub email_pending: bool,
    #[serde(default)]
    pub pending_email: Option<String>,
    pub next_step: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct StepOutcome {
    pub status: String,
    #[serde(default)]
    pub next_step: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Set when the registration was started as part of another flow
    /// (e.g. an OAuth authorization grant continuation). The frontend
    /// uses this to resume the original flow after the account is created.
    #[serde(default)]
    pub post_auth_action: Option<coauth_account_types::PostAuthAction>,
}

// ── Recovery API types ────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct RecoveryStartOutcome {
    pub status: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

// ── OAuth Approval API types ─────────────────────────────────

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ApprovalClientInfo {
    pub id: String,
    pub client_id: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ApprovalUserInfo {
    pub principal_address: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ApprovalDataOutcome {
    pub grant_id: String,
    pub client: ApprovalClientInfo,
    pub scope: String,
    pub user: ApprovalUserInfo,
    #[serde(default)]
    pub policy_violation: bool,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub response_mode: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct OAuthApprovalSubmitOutcome {
    pub status: String,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub response_mode: Option<String>,
    #[serde(default)]
    pub form_parameters: Vec<(String, String)>,
    #[serde(default)]
    pub error: Option<String>,
}

// ── Device Code API types ─────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct DeviceApprovalOutcome {
    pub status: String,
}

// ── Linked accounts list (GET /_coauth/self/linked-accounts) ───────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_email_payload_parses_started_and_authentication() {
        let payload: AddEmailPayload = serde_json::from_str(
            r#"{"status":"STARTED","authentication":{"id":"user_email_authentication:01JTEST","email":"alice@example.test"}}"#,
        )
        .unwrap();
        assert_eq!(payload.status, AddEmailStatus::Started);
        assert_eq!(
            payload.authentication.as_ref().map(|a| a.id.as_str()),
            Some("user_email_authentication:01JTEST")
        );
    }

    #[test]
    fn complete_email_auth_payload_parses_expired_and_rate_limited() {
        for (raw, expected) in [
            (
                r#"{"status":"COMPLETED"}"#,
                CompleteEmailAuthStatus::Completed,
            ),
            (
                r#"{"status":"INVALID_CODE"}"#,
                CompleteEmailAuthStatus::InvalidCode,
            ),
            (
                r#"{"status":"CODE_EXPIRED"}"#,
                CompleteEmailAuthStatus::CodeExpired,
            ),
            (
                r#"{"status":"RATE_LIMITED"}"#,
                CompleteEmailAuthStatus::RateLimited,
            ),
        ] {
            let parsed: CompleteEmailAuthPayload = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed.status, expected);
        }
    }
}
