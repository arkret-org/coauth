//! Arkret device administration endpoints.

use coauth_admin_types::{
    DeviceListResBody, DeviceMfaState, DeviceRecord, DeviceRevocationStatusView, DeviceRiskLevel,
    RevokeDeviceRequestBody,
};
use coauth_data::oauth::SessionGrantFilter;
use coauth_data::{Pagination, RepositoryAccess};
use salvo::prelude::*;
use ulid::Ulid;

use crate::handlers::admin::audit_helper::{GovernanceOperation, record_admin_operation_signed};
use crate::handlers::admin::call_context::extract_call_context;
use crate::handlers::admin::parameters::extract_ulid_param;
use crate::handlers::common::DepotExt;
use crate::salvo_utils::endpoint;
use crate::services::device_revoke::cascade_revoke_session_grants;
use crate::{AppError, JsonResult};

const DESTRUCTIVE_REASON_MAX_CHARS: usize = 512;

fn validate_destructive_reason(reason: &str) -> Result<String, AppError> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(AppError::bad_request("reason is required"));
    }
    if reason.chars().count() > DESTRUCTIVE_REASON_MAX_CHARS {
        return Err(AppError::bad_request(
            "reason must not exceed 512 characters",
        ));
    }
    if reason.chars().any(char::is_control) {
        return Err(AppError::bad_request("reason must be a single line"));
    }

    let lower = reason.to_ascii_lowercase();
    const SENSITIVE_MARKERS: &[&str] = &[
        "-----begin private key",
        "authorization:",
        "bearer ey",
        "password=",
        "secret=",
        "token=",
    ];
    if SENSITIVE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return Err(AppError::bad_request(
            "reason must not contain credentials or secrets",
        ));
    }
    Ok(reason.to_owned())
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceQuery {
    limit: Option<u16>,
    cursor: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceCursor {
    device_id: String,
    owner: String,
    scope: Option<Ulid>,
    limit: u16,
}

async fn inventory(
    repo: &mut coauth_data::BoxRepository,
    account: Option<Ulid>,
    now: arkret_canonical::Timestamp,
    query: &str,
    encrypter: &coauth_keyring::Encrypter,
) -> Result<DeviceListResBody, AppError> {
    let params: DeviceQuery = serde_urlencoded::from_str(query)
        .map_err(|_| AppError::bad_request("invalid device query"))?;
    let limit = params.limit.unwrap_or(25);
    if !(1..=100).contains(&limit) {
        return Err(AppError::bad_request("limit must be between 1 and 100"));
    }
    let position = params
        .cursor
        .map(|token| {
            (token.len() <= 1024)
                .then(|| encrypter.decrypt_string(&token).ok())
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<DeviceCursor>(&bytes).ok())
                .filter(|cursor| cursor.scope == account && cursor.limit == limit)
                .ok_or_else(|| AppError::bad_request("invalid cursor for this device query"))
        })
        .transpose()?;
    let after = position
        .as_ref()
        .map(|p| (p.device_id.as_str(), p.owner.as_str()));
    let mut rows = repo
        .oauth_session_grant()
        .device_inventory(account, now, after, limit + 1)
        .await?;
    let next_cursor = if rows.len() > usize::from(limit) {
        rows.truncate(usize::from(limit));
        let last = &rows[usize::from(limit) - 1];
        let bytes = serde_json::to_vec(&DeviceCursor {
            device_id: last.device_id.clone(),
            owner: last.account_id.clone(),
            scope: account,
            limit,
        })
        .map_err(AppError::internal)?;
        Some(
            encrypter
                .encrypt_to_string(&bytes)
                .map_err(|e| AppError::internal(std::io::Error::other(e.to_string())))?,
        )
    } else {
        None
    };
    let data = rows
        .into_iter()
        .map(|row| DeviceRecord {
            id: row.device_id,
            account_id: Some(row.account_id),
            display_name: None,
            risk_level: DeviceRiskLevel::Unknown,
            mfa_state: DeviceMfaState::Unknown,
            registered_at: Some(row.registered_at),
            revoked_at: row.revoked_at,
        })
        .collect();
    Ok(DeviceListResBody { data, next_cursor })
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.devices.list", skip_all)]
pub async fn list_devices(req: &mut Request, depot: &Depot) -> JsonResult<DeviceListResBody> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo, clock, ..
    } = ctx;

    let encrypter = depot.encrypter()?;
    Ok(Json(
        inventory(
            &mut repo,
            None,
            clock.now(),
            req.uri().query().unwrap_or_default(),
            &encrypter,
        )
        .await?,
    ))
}

/// List the devices owned by a single account.
///
/// Reuses the same session-grant aggregation as the flat
/// `/_coauth/admin/devices` inventory, restricting the result to devices
/// whose owning account ULID matches the `{id}` path parameter.
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.devices.list", skip_all)]
pub async fn list_account_devices(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<DeviceListResBody> {
    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo, clock, ..
    } = ctx;
    let account_id = extract_ulid_param(req)?;

    // 404 if the account does not exist, mirroring the other
    // accounts/{id}/* sub-routes.
    if repo.user().lookup(account_id).await?.is_none() {
        return Err(AppError::not_found(format!(
            "Account ID {account_id} not found"
        )));
    }

    let encrypter = depot.encrypter()?;
    Ok(Json(
        inventory(
            &mut repo,
            Some(account_id),
            clock.now(),
            req.uri().query().unwrap_or_default(),
            &encrypter,
        )
        .await?,
    ))
}

#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.devices.revoke", skip_all)]
pub async fn revoke_device(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<DeviceRevocationStatusView> {
    let device_id = req
        .param::<String>("id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("missing device id"))?;
    let body: RevokeDeviceRequestBody = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("invalid JSON request body"))?;
    let reason = validate_destructive_reason(&body.reason)?;

    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let Some(admin_user) = admin_user.as_ref() else {
        return Err(AppError::forbidden(
            "device revocation requires an authenticated admin user for audit",
        ));
    };
    // High-risk: a supplied approval_proof MUST be a real detached JWS
    // bound to the admin DID over the canonical revocation transcript;
    // a forged/garbage proof is rejected rather than logged as a boolean.
    let approval_verification_method =
        crate::handlers::admin::v1::revocation_approval::verify_revocation_approval_proof(
            depot,
            &mut repo,
            &*clock,
            admin_user,
            "device.revoke",
            &device_id,
            None,
            &reason,
            body.approval_proof.as_deref(),
            body.approval_approved_at,
            body.approval_nonce.as_deref(),
        )
        .await?;
    let mut rng = crate::handlers::account::make_rng();

    // Cascade-revoke every active session grant tied to this device, in
    // the same repository transaction as the audit-log entry. Either both
    // succeed (`repo.save()` below) or both roll back.
    let outcome = cascade_revoke_session_grants(&mut repo, &*clock, &device_id, None)
        .await
        .map_err(AppError::internal)?;

    record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        Some(admin_user),
        GovernanceOperation::DeviceRevoked.into(),
        "device",
        None,
        serde_json::json!({
            "device_id": device_id,
            "reason": reason,
            "approval_proof_present": body.approval_proof.is_some(),
            "approval_verification_method": approval_verification_method,
            "revoked_session_grants": outcome.revoked_session_grants,
            "revoked_at": outcome.revoked_at,
        }),
    )
    .await?;
    repo.save().await?;

    Ok(Json(DeviceRevocationStatusView {
        device: DeviceRecord {
            id: device_id,
            account_id: None,
            display_name: None,
            risk_level: DeviceRiskLevel::Unknown,
            mfa_state: DeviceMfaState::Unknown,
            registered_at: None,
            revoked_at: Some(outcome.revoked_at),
        },
        revoked_session_grants: outcome.revoked_session_grants,
    }))
}

/// Revoke a single device belonging to a specific account.
///
/// Same cascade as the flat `/_coauth/admin/devices/{id}/revoke` endpoint,
/// but scoped under `accounts/{id}`: the account ULID is validated and
/// recorded in the audit log alongside the device id. The device id is the
/// `{device_id}` path parameter (the account is `{id}`).
#[endpoint]
#[tracing::instrument(name = "handler.admin.v1.accounts.devices.revoke", skip_all)]
pub async fn revoke_account_device(
    req: &mut Request,
    depot: &Depot,
) -> JsonResult<DeviceRevocationStatusView> {
    let account_id = extract_ulid_param(req)?;
    let device_id = req
        .param::<String>("device_id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("missing device id"))?;
    let body: RevokeDeviceRequestBody = req
        .parse_json()
        .await
        .map_err(|_| AppError::bad_request("invalid JSON request body"))?;
    let reason = validate_destructive_reason(&body.reason)?;

    let ctx = extract_call_context(req, depot).await?;
    let crate::handlers::admin::call_context::CallContext {
        mut repo,
        clock,
        user: admin_user,
        ..
    } = ctx;
    let Some(admin_user) = admin_user.as_ref() else {
        return Err(AppError::forbidden(
            "device revocation requires an authenticated admin user for audit",
        ));
    };
    if repo.user().lookup(account_id).await?.is_none() {
        return Err(AppError::not_found(format!(
            "Account ID {account_id} not found"
        )));
    }
    let ownership_probe = repo
        .oauth_session_grant()
        .list(
            SessionGrantFilter::new()
                .for_account(account_id)
                .for_device(&device_id),
            Pagination::first(1),
        )
        .await?;
    if ownership_probe.edges.is_empty() {
        repo.cancel().await?;
        return Err(AppError::not_found(format!(
            "Device {device_id} not found for account {account_id}"
        )));
    }
    // High-risk: a supplied approval_proof MUST be a real detached JWS
    // bound to the admin DID over the canonical revocation transcript.
    let approval_verification_method =
        crate::handlers::admin::v1::revocation_approval::verify_revocation_approval_proof(
            depot,
            &mut repo,
            &*clock,
            admin_user,
            "device.revoke",
            &device_id,
            Some(&account_id.to_string()),
            &reason,
            body.approval_proof.as_deref(),
            body.approval_approved_at,
            body.approval_nonce.as_deref(),
        )
        .await?;
    let mut rng = crate::handlers::account::make_rng();

    // Same atomic cascade as the flat endpoint, scoped strictly to
    // `account_id`: device-revoke audit entry + every active session grant
    // for `(account_id, device_id)`, committed together.
    let outcome = cascade_revoke_session_grants(&mut repo, &*clock, &device_id, Some(account_id))
        .await
        .map_err(AppError::internal)?;

    record_admin_operation_signed(
        &crate::handlers::admin::audit_helper::RequestAudit::new(req, depot)?,
        &mut repo,
        &mut rng,
        &*clock,
        Some(admin_user),
        GovernanceOperation::DeviceRevoked.into(),
        "device",
        None,
        serde_json::json!({
            "account_id": account_id.to_string(),
            "device_id": device_id,
            "reason": reason,
            "approval_proof_present": body.approval_proof.is_some(),
            "approval_verification_method": approval_verification_method,
            "revoked_session_grants": outcome.revoked_session_grants,
            "revoked_at": outcome.revoked_at,
        }),
    )
    .await?;
    repo.save().await?;

    Ok(Json(DeviceRevocationStatusView {
        device: DeviceRecord {
            id: device_id,
            account_id: Some(account_id.to_string()),
            display_name: None,
            risk_level: DeviceRiskLevel::Unknown,
            mfa_state: DeviceMfaState::Unknown,
            registered_at: None,
            revoked_at: Some(outcome.revoked_at),
        },
        revoked_session_grants: outcome.revoked_session_grants,
    }))
}

#[cfg(test)]
mod tests {

    use arkret_canonical::Timestamp;
    use coauth_data::audit::AdminOperationFilter;
    use hyper::{Request, StatusCode};

    use super::*;
    use crate::handlers::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[test]
    fn destructive_reason_policy_rejects_secrets_and_multiline_text() {
        assert!(validate_destructive_reason("SEC-1234 lost device").is_ok());
        assert!(validate_destructive_reason("first\nsecond").is_err());
        assert!(validate_destructive_reason("token=secret-value").is_err());
        assert!(validate_destructive_reason(&"x".repeat(513)).is_err());
    }

    #[tokio::test]
    async fn device_pages_distinguish_equal_ids_and_reject_mismatched_scopes() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;
        let mut repo = state.repository().await.unwrap();
        let mut rng = state.rng();
        let mut owners = Vec::new();
        let first = "ak:device:0196419b-0000-7000-8000-000000000001";
        let second = "ak:device:0196419b-0000-7000-8000-000000000002";
        for handle in ["page-one", "page-two"] {
            let user = repo
                .user()
                .add(&mut rng, &*state.clock, handle.to_owned())
                .await
                .unwrap();
            let session = repo
                .browser_session()
                .add(&mut rng, &*state.clock, &user, None)
                .await
                .unwrap();
            owners.push(user.id);
            state.seed_device_grant(&mut repo, &session, first).await;
            if handle == "page-one" {
                state.seed_device_grant(&mut repo, &session, second).await;
                let clock = coauth_data::SystemClock::default();
                assert_eq!(
                    repo.oauth_session_grant()
                        .revoke_device(Some(user.id), first, coauth_data::Clock::now(&clock))
                        .await
                        .unwrap(),
                    1
                );
            }
        }
        repo.save().await.unwrap();
        let global = "/_coauth/admin/devices";
        let scoped = format!("/_coauth/admin/accounts/{}/devices", owners[0]);
        let get = async |url: String| {
            state
                .request(Request::get(url).bearer(&token).empty())
                .await
        };
        let read = async |url: String| {
            let response = get(url).await;
            response.assert_status(StatusCode::OK);
            response.json::<DeviceListResBody>()
        };
        let page = read(format!("{global}?limit=1")).await;
        assert_eq!(page.data.len(), 1);
        let cursor = page.next_cursor.unwrap();
        let next = serde_urlencoded::to_string([("cursor", &cursor)]).unwrap();
        let page2 = read(format!("{global}?limit=1&{next}")).await;
        assert_eq!(page2.data.len(), 1);
        assert_eq!(page.data[0].id, first);
        assert_eq!(page2.data[0].id, first);
        assert!(page.data[0].account_id < page2.data[0].account_id);
        let tail = serde_urlencoded::to_string([("cursor", page2.next_cursor.unwrap())]).unwrap();
        let page3 = read(format!("{global}?limit=1&{tail}")).await;
        assert_eq!(page3.data[0].id, second);
        assert!(page3.next_cursor.is_none());

        let own = read(format!("{scoped}?limit=1")).await;
        assert!(own.data[0].revoked_at.is_some());
        let own_next = serde_urlencoded::to_string([("cursor", own.next_cursor.unwrap())]).unwrap();
        let last = read(format!("{scoped}?limit=1&{own_next}")).await;
        assert_eq!(last.data[0].id, second);
        assert!(last.next_cursor.is_none());
        for url in [
            format!("{scoped}?limit=1&{next}"),
            format!("{global}?limit=2&{next}"),
            format!("{global}?limit=0"),
            format!("{global}?limit=101"),
            format!("{global}?cursor=broken"),
            format!(
                "/_coauth/admin/accounts/{}/devices?limit=1&{own_next}",
                owners[1]
            ),
        ] {
            get(url).await.assert_status(StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn device_inventory_lists_and_revokes_persisted_session_grant_devices() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let token = state.token_with_scope("urn:coauth:admin").await;

        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &*state.clock, "device-admin-alice".to_owned())
            .await
            .unwrap();
        let browser_session = repo
            .browser_session()
            .add(
                &mut rng,
                &*state.clock,
                &user,
                Some("test-agent".to_owned()),
            )
            .await
            .unwrap();
        let device_id = "ak:device:0196419b-0000-7000-8000-000000000006";
        let grant_clock = coauth_data::SystemClock::default();
        let grant = state
            .seed_device_grant(&mut repo, &browser_session, device_id)
            .await;
        repo.save().await.unwrap();

        let cascade_at =
            arkret_canonical::Timestamp::from_parts(grant.created_at.as_second() + 1, 0).unwrap();
        let frozen_clock = coauth_data::clock::MockClock::new(cascade_at);
        let mut repo = state.repository().await.unwrap();
        let first = cascade_revoke_session_grants(&mut repo, &frozen_clock, device_id, None)
            .await
            .unwrap();
        assert_eq!(first.revoked_session_grants, 1);
        assert_eq!(first.revoked_at, cascade_at);
        let revoked = repo
            .oauth_session_grant()
            .lookup(grant.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(revoked.revoked_at, Some(cascade_at));
        let empty = cascade_revoke_session_grants(&mut repo, &frozen_clock, device_id, None)
            .await
            .unwrap();
        assert_eq!(empty.revoked_session_grants, 0);
        assert_eq!(empty.revoked_at, cascade_at);
        repo.cancel().await.unwrap();

        let response = state
            .request(
                Request::get("/_coauth/admin/devices")
                    .bearer(&token)
                    .empty(),
            )
            .await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body["data"][0]["id"], device_id);
        assert_eq!(body["data"][0]["account_id"], user.id.to_string());
        assert!(body["data"][0]["registered_at"].is_string());
        assert_eq!(body["data"][0]["revoked_at"], serde_json::Value::Null);

        let response = state
            .request(
                Request::post(format!("/_coauth/admin/devices/{device_id}/revoke"))
                    .bearer(&token)
                    .json(serde_json::json!({ "reason": "lost device" })),
            )
            .await;
        let revoke_finished_at = coauth_data::Clock::now(&grant_clock);
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body["device"]["id"], device_id);
        assert_eq!(body["revoked_session_grants"], 1);
        let revoked_at: Timestamp =
            serde_json::from_value(body["device"]["revoked_at"].clone()).unwrap();

        let mut repo = state.repository().await.unwrap();
        let revoked = repo
            .oauth_session_grant()
            .lookup(grant.id)
            .await
            .unwrap()
            .unwrap();
        let persisted_at = arkret_canonical::normalize_timestamp_canonical(
            revoked
                .revoked_at
                .expect("the actual grant must be revoked"),
        );
        let outcome_at = arkret_canonical::normalize_timestamp_canonical(revoked_at);
        let finished_at = arkret_canonical::normalize_timestamp_canonical(revoke_finished_at);
        assert!(
            outcome_at <= persisted_at && persisted_at <= finished_at,
            "grant revocation {persisted_at} must be inside cascade {outcome_at}..={finished_at}",
        );
        let logs = repo
            .audit()
            .list_admin_operations(
                AdminOperationFilter::new()
                    .for_resource_type("device")
                    .with_limit(100),
            )
            .await
            .unwrap();
        let log = logs
            .iter()
            .find(|log| log.details["device_id"] == device_id)
            .expect("the same transaction records the device revocation audit");
        assert_eq!(log.details["revoked_session_grants"], 1);
        let audit_at: Timestamp =
            serde_json::from_value(log.details["revoked_at"].clone()).unwrap();
        assert_eq!(audit_at, revoked_at);

        assert_eq!(
            crate::handlers::admin::audit_helper::verify_admin_operation_signature(
                log,
                &state.keyring,
                &crate::services::station_trust::owning_station_did_for(&state.arkret_config)
            ),
            coauth_admin_types::AuditSignatureStatus::Verified
        );
        for _ in 0..1001 {
            repo.audit()
                .add_admin_operation(
                    &mut rng,
                    &grant_clock,
                    coauth_data::audit::NewAdminOperationLog::new(
                        user.id,
                        GovernanceOperation::DeviceRevoked.into(),
                        "device",
                        serde_json::json!({"device_id":"unrelated"}),
                    ),
                )
                .await
                .unwrap();
        }
        for account in [None, Some(user.id)] {
            let devices = inventory(&mut repo, account, finished_at, "", &state.encrypter)
                .await
                .unwrap()
                .data;
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].account_id, Some(user.id.to_string()));
            assert_eq!(devices[0].revoked_at, Some(outcome_at));
        }

        // Cross-account isolation: revoking a device belonging to `user`
        // under another account's URL must return 404 Not Found without
        // revoking `user`'s grants or emitting an audit log.
        let other_user = repo
            .user()
            .add(&mut rng, &grant_clock, "other_device_owner".to_owned())
            .await
            .unwrap();
        repo.save().await.unwrap();

        let cross_response = state
            .request(
                Request::post(format!(
                    "/_coauth/admin/accounts/{}/devices/{device_id}/revoke",
                    other_user.id
                ))
                .bearer(&token)
                .json(serde_json::json!({ "reason": "cross account attempt" })),
            )
            .await;
        cross_response.assert_status(StatusCode::NOT_FOUND);
    }
}
