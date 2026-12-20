use std::sync::Arc;

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;
use ulid::Ulid;

pub type AccountClaimsServiceHandle = Arc<dyn AccountClaimsService>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountClaimStatus {
    Active,
    Revoked,
    Expired,
}

impl AccountClaimStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AccountClaimRecord {
    pub id: Ulid,
    pub account_id: Option<Ulid>,
    pub claim_kind: String,
    pub subject: String,
    pub issuer: String,
    pub verifier_did: String,
    pub represented_organization: String,
    /// Verifier-owned claim document. `claim_kind` selects the verifier and
    /// its registered schema; lifecycle `status` does not select this shape.
    pub payload: Value,
    pub status: AccountClaimStatus,
    pub issued_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub revoked_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct IssueAccountClaim {
    pub account_id: Option<Ulid>,
    pub claim_kind: String,
    pub subject: String,
    pub issuer: String,
    pub verifier_did: String,
    pub represented_organization: String,
    /// Claim document already validated by the verifier selected by
    /// `claim_kind`; it is an open verifier boundary, not lifecycle data.
    pub payload: Value,
    pub issued_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Default)]
pub struct AccountClaimFilter {
    pub account_id: Option<Ulid>,
    pub subject: Option<String>,
    pub claim_kind: Option<String>,
    pub status: Option<AccountClaimStatus>,
    pub limit: Option<i64>,
}

impl AccountClaimFilter {
    #[must_use]
    pub fn for_account(account_id: Ulid) -> Self {
        Self {
            account_id: Some(account_id),
            limit: Some(100),
            ..Self::default()
        }
    }
}

#[derive(Debug, Error)]
pub enum AccountClaimsError {
    #[error("account claim storage failed: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[async_trait]
pub trait AccountClaimsService: Send + Sync {
    async fn issue(
        &self,
        input: IssueAccountClaim,
    ) -> Result<AccountClaimRecord, AccountClaimsError>;

    async fn list(
        &self,
        filter: AccountClaimFilter,
        now: Timestamp,
    ) -> Result<Vec<AccountClaimRecord>, AccountClaimsError>;

    async fn revoke(
        &self,
        id: Ulid,
        reason: String,
        revoked_at: Timestamp,
    ) -> Result<Option<AccountClaimRecord>, AccountClaimsError>;
}
