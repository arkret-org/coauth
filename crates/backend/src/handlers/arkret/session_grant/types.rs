use arkret_canonical::Timestamp;
use arkret_identifiers::{DidCoreId, SessionGrantId};
use coauth_data::SessionGrant;
use salvo::http::StatusCode;
use serde::Serialize;

#[derive(Debug, Clone)]
pub(crate) struct SessionGrantTarget {
    pub audience_id: DidCoreId,
    pub station_name: Option<String>,
    pub station_endpoint: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SessionGrantRecord {
    id: String,
    grant_id: SessionGrantId,
    browser_session_id: Option<String>,
    issuer_id: DidCoreId,
    subject_id: DidCoreId,
    device_id: Option<String>,
    audience_id: DidCoreId,
    scopes: Vec<String>,
    #[serde(serialize_with = "arkret_canonical::serialize_canonical_timestamp")]
    created_at: Timestamp,
    #[serde(serialize_with = "arkret_canonical::serialize_canonical_timestamp")]
    expires_at: Timestamp,
    #[serde(serialize_with = "arkret_canonical::serialize_optional_canonical_timestamp")]
    revoked_at: Option<Timestamp>,
}

impl From<SessionGrant> for SessionGrantRecord {
    fn from(value: SessionGrant) -> Self {
        Self {
            id: value.id.to_string(),
            grant_id: value.grant_id,
            browser_session_id: value.browser_session_id.map(|id| id.to_string()),
            issuer_id: value.issuer_id,
            subject_id: value.subject_id,
            device_id: value.device_id,
            audience_id: value.audience_id,
            scopes: value
                .scope
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            created_at: value.created_at,
            expires_at: value.expires_at,
            revoked_at: value.revoked_at,
        }
    }
}

/// HTTP status the Spec registry assigns `code` in a given entry context.
///
/// Preserve the registered reason, including any context-specific override.
pub(crate) fn account_lifecycle_status(
    reason: &str,
    context: arkret_wire::ErrorStatusContext,
) -> StatusCode {
    let status = arkret_wire::error_codes::problem_status_in(reason, context)
        .expect("account lifecycle reasons are registered");
    StatusCode::from_u16(status).expect("registry HTTP statuses are valid")
}
