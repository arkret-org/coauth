//! Cascade-revoke active session grants when a device is revoked.
//!
//! Persist revocations and invalidate active grants in one SQL statement.

use arkret_canonical::Timestamp;
use coauth_data::{BoxRepository, RepositoryAccess};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeviceRevokeError {
    #[error("repository error: {0}")]
    Repository(#[from] coauth_data::RepositoryError),
}

/// Outcome of a device-revoke cascade.
#[derive(Debug, Clone)]
pub struct DeviceRevocationStatusView {
    /// Number of session grants revoked.
    pub revoked_session_grants: usize,
    /// Time the cascade was applied.
    pub revoked_at: Timestamp,
}

/// Revoke every active session grant for `device_id` (optionally scoped to
/// `account_id`) and revoke it. Caller is responsible for `repo.save()` (so
/// the device-mutation and the cascade share one commit).
pub async fn cascade_revoke_session_grants(
    repo: &mut BoxRepository,
    clock: &dyn coauth_data::Clock,
    device_id: &str,
    account_id: Option<ulid::Ulid>,
) -> Result<DeviceRevocationStatusView, DeviceRevokeError> {
    let now = clock.now();
    let total = repo
        .oauth_session_grant()
        .revoke_device(account_id, device_id, now)
        .await?;

    Ok(DeviceRevocationStatusView {
        revoked_session_grants: total,
        revoked_at: now,
    })
}
