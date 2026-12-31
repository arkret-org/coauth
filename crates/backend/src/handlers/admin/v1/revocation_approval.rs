//! Shared approval-proof verification for destructive admin revocations.
//!
//! Device revocation (cascading every session grant) and account-DID
//! binding removal are high-risk identity operations. `key-management.md`
//! §7 ("SHOULD use proposal / approval constraints for high-risk actions") and the account
//! risk-action workflow already require detached-JWS approval evidence for
//! `disable` / `erase`. To keep the module's high-risk governance posture
//! consistent, the optional `approval_proof` supplied to a revocation MUST
//! be a real detached JWS bound to the authenticated admin's primary DID
//! over a canonical revocation transcript — it is no longer recorded as a
//! mere `approval_proof_present` boolean.
//!
//! Semantics: when no proof is supplied the revocation proceeds (admin
//! token + audit trail remain the baseline gate, matching spec's SHOULD).
//! When a proof *is* supplied it MUST verify, otherwise the request is
//! rejected — closing the previous gap where a forged/garbage proof was
//! silently accepted and only its presence logged.

use arkret_canonical::{Timestamp, canonical_json_bytes};
use arkret_identifiers::{Did, project_did_to_core_id};
use coauth_data::RepositoryAccess as _;
use coauth_data::dpop_replay::NewDpopJtiReplay;
use jiff::SignedDuration;
use serde::Serialize;

use crate::AppError;
use crate::handlers::admin::v1::accounts::risk_action::native_approval::verify_native_approval_jws;
use crate::handlers::common::DepotExt;
use crate::services::station_trust::owning_station_id_for;

const MAX_APPROVAL_AGE_SECONDS: i64 = 300;
const APPROVAL_REPLAY_RETENTION_SECONDS: i64 = 360;

/// Canonical transcript that an admin revocation approval JWS must cover.
///
/// The detached-JWS payload is the canonical-JSON encoding of this struct,
/// binding the signature to the exact operation (kind), target resource,
/// reason, timestamp, and one-time nonce so a captured signature cannot be
/// replayed against a different device / DID / account or reused later.
#[derive(Debug, Serialize)]
struct RevocationApprovalTranscript<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    /// Stable operation discriminator, e.g. `device.revoke` or
    /// `account_did_binding.revoke`.
    operation: &'static str,
    /// Targeted resource identifier (device id or DID).
    target: &'a str,
    /// Optional account scope (account ULID), when the revocation is
    /// account-scoped.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<&'a str>,
    /// Operator-supplied reason, bound into the signed transcript.
    reason: &'a str,
    /// Authenticated admin DID the proof is anchored to.
    approved_by: &'a Did,
    /// Timestamp covered by the approval proof.
    #[serde(serialize_with = "arkret_canonical::serialize_canonical_timestamp")]
    approved_at: Timestamp,
    /// Single-use nonce bound into the signed transcript.
    nonce: &'a str,
}

fn validate_approval_timestamp_and_nonce<'a>(
    now: Timestamp,
    approval_approved_at: Option<Timestamp>,
    approval_nonce: Option<&'a str>,
) -> Result<(Timestamp, &'a str), AppError> {
    let approved_at = approval_approved_at.ok_or_else(|| {
        AppError::bad_request(
            "approval_approved_at_required: approval_proof requires approval_approved_at",
        )
    })?;
    let nonce = approval_nonce
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AppError::bad_request(
                "approval_nonce_required: approval_proof requires non-empty approval_nonce",
            )
        })?;
    if !arkret_identifiers::ProtocolTimeToleranceScenario::ApprovalApprovedAt
        .accepts_at(approved_at, now)
        || now - approved_at > SignedDuration::from_secs(MAX_APPROVAL_AGE_SECONDS)
    {
        return Err(AppError::bad_request(
            "approval_proof_expired: approval_approved_at is outside the permitted freshness window",
        ));
    }
    Ok((approved_at, nonce))
}

fn revocation_replay_digest(
    approved_by: &Did,
    operation: &str,
    nonce: &str,
) -> Result<String, AppError> {
    let scope = serde_json::json!({
        "kind": "admin_revocation_approval",
        "approved_by": approved_by.as_str(),
        "operation": operation,
        "nonce": nonce,
    });
    let bytes = canonical_json_bytes(&scope)
        .map_err(|error| AppError::internal(std::io::Error::other(error.to_string())))?;
    Ok(format!(
        "admin_revocation_approval:{}",
        arkret_canonical::sha256_hex(&bytes)
    ))
}

/// Verify an optional admin revocation `approval_proof` against the
/// authenticated admin user's primary `did:webvh` DID for the owning Station.
///
/// Returns:
/// - `Ok(None)` when no proof was supplied (revocation proceeds on the admin-token + audit
///   baseline).
/// - `Ok(Some(verification_method))` when a proof was supplied and verified against the
///   authenticated admin's primary `did:webvh` DID document, within the freshness window, and its
///   one-time nonce has been atomically consumed.
/// - `Err(_)` when a proof was supplied but is empty / malformed / missing timestamp or nonce /
///   expired / replayed / not anchored to a `did:webvh` admin DID / signature-invalid.
///
/// The caller's open `repo` is reused so the resolve, acceptance persistence,
/// and replay-nonce consumption share the same transaction as the revocation +
/// audit write.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_revocation_approval_proof(
    depot: &salvo::Depot,
    repo: &mut coauth_data::BoxRepository,
    clock: &dyn coauth_data::Clock,
    admin_user: &coauth_data::User,
    operation: &'static str,
    target: &str,
    account_id: Option<&str>,
    reason: &str,
    approval_proof: Option<&str>,
    approval_approved_at: Option<Timestamp>,
    approval_nonce: Option<&str>,
) -> Result<Option<String>, AppError> {
    let proof = match approval_proof
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(proof) => proof,
        None => return Ok(None),
    };

    let now = clock.now();
    let (approved_at, nonce) =
        validate_approval_timestamp_and_nonce(now, approval_approved_at, approval_nonce)?;

    let arkret_config = depot.arkret_config()?;
    let did_resolver = depot.did_resolver_service()?;
    let keyring = depot.keyring()?;
    let url_builder = depot.url_builder()?;
    let http_client = depot.http_client().map_err(AppError::internal)?;
    let station_id = owning_station_id_for(&arkret_config);

    let approved_by = did_resolver
        .primary_did_for_user(repo, &station_id, admin_user)
        .await
        .map_err(|error| AppError::bad_request(format!("principal_id_policy: {error}")))?;
    if !approved_by.as_str().starts_with("did:webvh:") {
        return Err(AppError::bad_request(
            "admin_did_method_unsupported: admin approval requires a did:webvh principal",
        ));
    }

    let transcript = RevocationApprovalTranscript {
        kind: "org.arkret.coauth.admin_revocation.approval.v1",
        operation,
        target,
        account_id,
        reason,
        approved_by: &approved_by,
        approved_at,
        nonce,
    };
    let payload = canonical_json_bytes(&transcript)
        .map_err(|error| AppError::internal(std::io::Error::other(error.to_string())))?;

    // §4 row 7 — an admin revocation approval is a high-risk write, so the
    // approver's own `did:webvh` DID must satisfy `fresh_within(HIGH_RISK_MAX_AGE)`
    // under the closed `AdminAction` purpose using current method-native pins.
    let resolution = did_resolver
        .resolve_did_binding_evidence(
            &http_client,
            &url_builder,
            &arkret_config,
            &keyring,
            repo,
            approved_by.as_str(),
        )
        .await
        .map_err(|error| AppError::bad_request(format!("admin_did_resolve_failed: {error}")))?;
    let principal = project_did_to_core_id(&approved_by)
        .map_err(|error| AppError::bad_request(format!("principal_id_policy: {error}")))?;
    let verification_method = verify_native_approval_jws(&resolution, &principal, &payload, proof)
        .map_err(|error| AppError::bad_request(format!("approval_proof_invalid: {error}")))?;
    crate::services::did_binding::accept_authority_resolution(
        &url_builder,
        &arkret_config,
        repo,
        depot.verified_did_binding_store()?.as_ref(),
        &resolution,
        approved_by.as_str(),
        arkret_identity::DidBindingPurpose::AdminAction,
        crate::services::did_binding::high_risk_freshness(),
        now,
    )
    .await
    .map_err(|error| AppError::bad_request(format!("admin_did_resolve_failed: {error}")))?;

    let jti_digest = revocation_replay_digest(&approved_by, operation, nonce)?;
    let fresh_nonce = repo
        .dpop_replay()
        .consume_jti(NewDpopJtiReplay {
            jti_digest,
            seen_at: now,
            expires_at: approved_at + SignedDuration::from_secs(APPROVAL_REPLAY_RETENTION_SECONDS),
        })
        .await?;
    if !fresh_nonce {
        return Err(AppError::bad_request(
            "approval_nonce_replayed: approval_nonce has already been used",
        ));
    }

    Ok(Some(verification_method))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_transcript_includes_approved_at_and_nonce() {
        let did = Did::new("did:webvh:ztest:auth.example:users:admin").unwrap();
        let approved_at = arkret_canonical::Timestamp::from_parts(1_760_000_000, 0).unwrap();
        let transcript = RevocationApprovalTranscript {
            kind: "org.arkret.coauth.admin_revocation.approval.v1",
            operation: "device.revoke",
            target: "ak:device:0196419b-0000-7000-8000-000000000006",
            account_id: Some("01J44Q10GR4AMTFZEEF936DTCM"),
            reason: "lost device",
            approved_by: &did,
            approved_at,
            nonce: "nonce-1234",
        };
        let value: serde_json::Value =
            serde_json::from_slice(&canonical_json_bytes(&transcript).unwrap()).unwrap();
        assert!(value.get("approved_at").is_some());
        assert_eq!(value["nonce"], "nonce-1234");

        let mut other_nonce = transcript;
        other_nonce.nonce = "nonce-5678";
        assert_ne!(
            canonical_json_bytes(&other_nonce).unwrap(),
            serde_json::to_vec(&value).unwrap()
        );
    }

    #[test]
    fn approval_timestamp_and_nonce_enforce_presence_and_freshness() {
        let now = arkret_canonical::Timestamp::from_parts(1_760_000_500, 0).unwrap();
        assert!(validate_approval_timestamp_and_nonce(now, None, Some("n")).is_err());
        assert!(validate_approval_timestamp_and_nonce(now, Some(now), None).is_err());
        assert!(validate_approval_timestamp_and_nonce(now, Some(now), Some("  ")).is_err());
        assert!(
            validate_approval_timestamp_and_nonce(
                now,
                Some(now - SignedDuration::from_secs(MAX_APPROVAL_AGE_SECONDS + 1)),
                Some("n"),
            )
            .is_err()
        );
        assert!(
            validate_approval_timestamp_and_nonce(
                now,
                Some(now + SignedDuration::from_millis(30_001)),
                Some("n"),
            )
            .is_err()
        );
        assert!(
            validate_approval_timestamp_and_nonce(
                now,
                Some(now + SignedDuration::from_secs(30)),
                Some("n")
            )
            .is_ok()
        );
        let (ts, nonce) = validate_approval_timestamp_and_nonce(
            now,
            Some(now - SignedDuration::from_secs(MAX_APPROVAL_AGE_SECONDS)),
            Some(" once "),
        )
        .unwrap();
        assert_eq!(
            ts,
            now - SignedDuration::from_secs(MAX_APPROVAL_AGE_SECONDS)
        );
        assert_eq!(nonce, "once");
    }
}
