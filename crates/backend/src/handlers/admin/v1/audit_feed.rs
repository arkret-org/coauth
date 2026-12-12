//! Admin endpoint for retrieving recent admin audit operations.
//!
//! Returns a feed of admin operations, optionally filtered by admin user or
//! resource type. Queries the [`AuditRepository`] for persisted admin
//! operation log entries.
use chrono::{DateTime, Utc};
use coauth_admin_types::{AuditEntry, AuditFeedOutcome};
use coauth_data::RepositoryAccess;
use coauth_data::audit::{AdminOperation, AdminOperationFilter, AdminOperationLog};
use coauth_keyring::Encrypter;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use ulid::Ulid;

use crate::handlers::admin::audit_helper::{
    AuditSignatureStatus, verify_admin_operation_signature,
};
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::services::station_trust::owning_station_did_for;
use crate::{AppError, JsonResult};

/// Convert an [`AdminOperation`] enum variant into a human-readable
/// dot-separated operation string for the API response.
fn format_operation(op: &AdminOperation) -> String {
    match op {
        AdminOperation::UserCreated => "user.create".to_owned(),
        AdminOperation::UserLocked => "user.lock".to_owned(),
        AdminOperation::UserUnlocked => "user.unlock".to_owned(),
        AdminOperation::UserDeactivated => "user.deactivate".to_owned(),
        AdminOperation::UserReactivated => "user.reactivate".to_owned(),
        AdminOperation::UserPasswordSet => "user.set_password".to_owned(),
        AdminOperation::UserAdminSet => "user.set_admin".to_owned(),
        AdminOperation::UserUpdated => "user.update".to_owned(),
        AdminOperation::UserEmailAdded => "user_email.add".to_owned(),
        AdminOperation::UserEmailUpdated => "user_email.update".to_owned(),
        AdminOperation::UserEmailRemoved => "user_email.remove".to_owned(),
        AdminOperation::SessionTerminated => "session.finish".to_owned(),
        AdminOperation::RegistrationTokenCreated => "registration_token.create".to_owned(),
        AdminOperation::RegistrationTokenRevoked => "registration_token.revoke".to_owned(),
        AdminOperation::PolicyDataUpdated => "policy_data.update".to_owned(),
        AdminOperation::UpstreamProviderModified => "upstream_provider.modify".to_owned(),
        AdminOperation::UpstreamLinkCreated => "upstream_link.create".to_owned(),
        AdminOperation::UpstreamLinkUpdated => "upstream_link.update".to_owned(),
        AdminOperation::UpstreamLinkDeleted => "upstream_link.delete".to_owned(),
        AdminOperation::OAuthClientLocalizedMetadataUpdated => {
            "oauth_client.localized_metadata.update".to_owned()
        }
        AdminOperation::Other(s) => s.clone(),
    }
}

fn audit_entry_from_log(
    log: AdminOperationLog,
    signature_status: AuditSignatureStatus,
) -> AuditEntry {
    let details = if log.details.is_null() || log.details == serde_json::json!({}) {
        None
    } else {
        Some(log.details)
    };

    AuditEntry {
        id: log.id.to_string(),
        admin_user_id: Some(log.admin_user_id.to_string()),
        operation: format_operation(&log.operation),
        resource_kind: log.resource_type,
        resource_id: log.resource_id.map_or_default(|id| id.to_string()),
        details,
        created_at: log.created_at,
        signature_status,
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(try_from = "u16")]
struct PageSize(u16);

impl Default for PageSize {
    fn default() -> Self {
        Self(AdminOperationFilter::DEFAULT_LIMIT)
    }
}

impl TryFrom<u16> for PageSize {
    type Error = &'static str;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1..=100 => Ok(Self(value)),
            _ => Err("limit must be between 1 and 100"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditFeedQuery {
    #[serde(default)]
    limit: PageSize,
    admin_user_id: Option<String>,
    resource_type: Option<String>,
    cursor: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditCursor {
    audit_feed_digest: [u8; 32],
    created_at: DateTime<Utc>,
    id: Ulid,
}

struct AuditPage {
    filter: AdminOperationFilter,
    limit: PageSize,
    digest: [u8; 32],
}

impl AuditPage {
    fn parse(query: &str, encrypter: &Encrypter) -> Result<Self, AppError> {
        let AuditFeedQuery {
            admin_user_id,
            resource_type,
            limit,
            cursor,
        } = serde_urlencoded::from_str(query)
            .map_err(|error| AppError::bad_request(format!("Invalid audit parameters: {error}")))?;
        let mut filter = AdminOperationFilter::new().with_limit(limit.0 + 1);
        if let Some(value) = admin_user_id {
            let id = value
                .parse::<Ulid>()
                .ok()
                .filter(|id| id.to_string().eq_ignore_ascii_case(&value))
                .ok_or_else(|| AppError::bad_request("admin_user_id must be a valid ULID"))?;
            filter = filter.for_admin_user(id);
        }
        if let Some(resource) = resource_type {
            filter = filter.for_resource_type(resource);
        }
        let scope = serde_json::to_vec(&(filter.admin_user_id, &filter.resource_type, limit))
            .map_err(AppError::internal)?;
        let digest = Sha256::digest(scope).into();
        if let Some(token) = cursor {
            let position = (token.len() <= 1024)
                .then(|| encrypter.decrypt_string(&token).ok())
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<AuditCursor>(&bytes).ok())
                .filter(|position| position.audit_feed_digest == digest)
                .ok_or_else(|| AppError::bad_request("Invalid cursor for this audit query"))?;
            filter.before = Some((position.created_at, position.id));
        }
        Ok(Self {
            filter,
            limit,
            digest,
        })
    }

    fn finish(
        self,
        mut logs: Vec<AdminOperationLog>,
        encrypter: &Encrypter,
        verify: impl Fn(&AdminOperationLog) -> AuditSignatureStatus,
    ) -> Result<AuditFeedOutcome, AppError> {
        let size = usize::from(self.limit.0);
        let next_cursor = if logs.len() > size {
            // The lookahead row belongs to the next page. Do not verify it twice.
            logs.truncate(size);
            let last = &logs[size - 1];
            let position = AuditCursor {
                audit_feed_digest: self.digest,
                created_at: last.created_at,
                id: last.id,
            };
            let bytes = serde_json::to_vec(&position).map_err(AppError::internal)?;
            Some(
                encrypter
                    .encrypt_to_string(&bytes)
                    .map_err(|e| AppError::internal(std::io::Error::other(e.to_string())))?,
            )
        } else {
            None
        };
        let data = logs
            .into_iter()
            .map(|log| {
                let status = verify(&log);
                audit_entry_from_log(log, status)
            })
            .collect();
        Ok(AuditFeedOutcome { data, next_cursor })
    }
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.audit_feed", skip_all)]
pub async fn handler(req: &mut Request, depot: &Depot) -> JsonResult<AuditFeedOutcome> {
    let encrypter = depot.encrypter()?;
    let page = AuditPage::parse(req.uri().query().unwrap_or_default(), &encrypter)?;
    let keyring = depot.keyring()?;
    let arkret_config = depot.arkret_config()?;
    let service_did = owning_station_did_for(&arkret_config);
    let mut repo = extract_call_context(req, depot).await?.repo;
    let logs = repo
        .audit()
        .list_admin_operations(page.filter.clone())
        .await?;
    repo.cancel().await?;
    Ok(Json(page.finish(logs, &encrypter, |log| {
        verify_admin_operation_signature(log, &keyring, &service_did)
    })?))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use coauth_data::RepositoryFactory as _;
    use coauth_data::audit::NewAdminOperationLog;
    use coauth_data::clock::MockClock;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng as _;

    use super::*;

    #[test]
    fn invalid_or_ambiguous_filters_fail_before_opening_a_repository() {
        let key = Encrypter::new(&[8; 32]);
        for query in [
            "admin_user_id=",
            "admin_user_id=oops",
            "admin_user_id=ZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            "admin_user_id=bad&admin_user_id=00000000000000000000000001",
            "admin_user=typo",
            "limit=0",
            "limit=101",
            "limit=99999999999999999",
            "limit=1&limit=2",
            "cursor=broken",
        ] {
            assert!(
                matches!(AuditPage::parse(query,&key),Err(e) if e.status()==salvo::http::StatusCode::BAD_REQUEST),
                "{query}"
            );
        }
        assert_eq!(AuditPage::parse("", &key).unwrap().filter.limit(), 51);
        assert_eq!(
            AuditPage::parse("limit=100", &key).unwrap().filter.limit(),
            101
        );
    }

    #[tokio::test]
    async fn audit_feed_same_time_pages_are_disjoint_bounded_and_bound_to_filters() {
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut repo = coauth_storage_postgres::PgRepositoryFactory::new(pool.clone())
            .create()
            .await
            .unwrap();
        let key = Encrypter::new(&[8; 32]);
        let clock = MockClock::default();
        let mut rng = ChaChaRng::seed_from_u64(87);
        let admins = [Ulid::from(1u128), Ulid::from(2u128)];
        let mut expected = Vec::new();
        for n in 0..51 {
            let log = repo
                .audit()
                .add_admin_operation(
                    &mut rng,
                    &clock,
                    NewAdminOperationLog::new(
                        admins[n % 2],
                        AdminOperation::UserUpdated,
                        if n % 3 == 0 { "device" } else { "account" },
                        serde_json::json!({}),
                    ),
                )
                .await
                .unwrap();
            expected.push(log.id.to_string());
        }
        expected.sort_unstable_by(|a, b| b.cmp(a));
        let mut ids = Vec::new();
        let mut query = "limit=25".to_owned();
        let verified = Cell::new(0);
        for size in [25, 25, 1] {
            let request = AuditPage::parse(&query, &key).unwrap();
            let logs = repo
                .audit()
                .list_admin_operations(request.filter.clone())
                .await
                .unwrap();
            assert_eq!(logs.len(), if size == 25 { 26 } else { 1 });
            let page = request
                .finish(logs, &key, |_| {
                    verified.set(verified.get() + 1);
                    AuditSignatureStatus::Unsigned
                })
                .unwrap();
            assert_eq!(page.data.len(), size);
            ids.extend(page.data.into_iter().map(|row| row.id));
            assert_eq!(verified.get(), ids.len());
            if size == 1 {
                assert!(page.next_cursor.is_none());
            } else {
                let cursor =
                    serde_urlencoded::to_string([("cursor", page.next_cursor.unwrap())]).unwrap();
                query = format!("limit=25&{cursor}");
                for changed in [
                    "limit=24",
                    "limit=25&resource_type=device",
                    &format!("limit=25&admin_user_id={}", admins[0]),
                ] {
                    assert!(AuditPage::parse(&format!("{changed}&{cursor}"), &key).is_err());
                }
            }
        }
        assert_eq!(ids, expected);
        for (query, count) in [
            (format!("admin_user_id={}", admins[0]), 26),
            (
                format!("admin_user_id={}&resource_type=device", admins[1]),
                8,
            ),
        ] {
            let request = AuditPage::parse(&query, &key).unwrap();
            let logs = repo
                .audit()
                .list_admin_operations(request.filter)
                .await
                .unwrap();
            assert_eq!(logs.len(), count);
            assert!(
                logs.iter()
                    .all(|r| query.contains(&r.admin_user_id.to_string()))
            );
        }
        repo.cancel().await.unwrap();
    }
}
