//! `ak.gate.account.command.issue_security_rotation_approval.v1`
//! (`POST /_arkret/gate/account/security-rotation-approvals`).

use arkret_identifiers::{DeviceId, DidCoreId, Hash, SessionGrantSecret, TransactionId};
use arkret_models_crypto::security_transaction::{
    SecurityRotationAaApproval, SecurityRotationAaApprovalPurpose,
};
use arkret_models_identity::{SessionGrantCredentialClass, SessionGrantHolderBinding};
use arkret_wire::recovery_policy_approval::{
    RECOVERY_POLICY_APPROVAL_MAX_AGE, RECOVERY_POLICY_AUTHENTICATION_MAX_AGE,
};
use arkret_wire::{AccountId, Base64UrlString};
use chrono::{DateTime, Utc};
use coauth_data::RepositoryAccess as _;
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use ed25519_dalek::Signer as _;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};

use super::canonical_response::ArkretCanonicalJson;
use super::{ArkretRouteError, owning_station_id_for};
use crate::handlers::common::DepotExt as _;
use crate::services::dpop::{
    DpopVerifier, dpop_authorization_token, dpop_header_from_request, dpop_htu, dpop_replay_record,
    verified_proof_valid_through,
};

/// Author-scoped continuation basis derived by the owning Station when a
/// `SecurityRotationTransaction` pauses at an irreversible prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRotationContinuationBasis {
    pub transaction_request_digest: Hash,
    pub prepared_plan_digest: Hash,
    pub accepted_steps_digest: Hash,
    pub accepted_step_count: u8,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub previous_window_expires_at: DateTime<Utc>,
    pub remaining_work_commitment: Hash,
}

impl SecurityRotationContinuationBasis {
    fn validate(&self, prepared_plan_digest: &Hash) -> Result<(), &'static str> {
        if !(1..=3).contains(&self.accepted_step_count) {
            return Err("continuation_basis.accepted_step_count must be in 1..=3");
        }
        if &self.prepared_plan_digest != prepared_plan_digest {
            return Err("continuation_basis.prepared_plan_digest must match prepared_plan_digest");
        }
        if !self.prepared_plan_digest.as_str().starts_with("sha256:")
            || !self.accepted_steps_digest.as_str().starts_with("sha256:")
            || !self
                .remaining_work_commitment
                .as_str()
                .starts_with("sha256:")
        {
            return Err("continuation_basis digests must use sha256");
        }
        Ok(())
    }
}

/// Strict two-branch request body for
/// `ak.gate.account.command.issue_security_rotation_approval.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", deny_unknown_fields)]
pub enum SecurityRotationApprovalRequestBody {
    #[serde(rename = "security_rotation_create")]
    Create {
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        device_generation: u64,
        transaction_id: TransactionId,
        prepared_plan_digest: Hash,
        request_intent_digest: Hash,
    },
    #[serde(rename = "security_rotation_continue_irreversible_prefix")]
    ContinueIrreversiblePrefix {
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        device_generation: u64,
        transaction_id: TransactionId,
        prepared_plan_digest: Hash,
        continuation_basis: SecurityRotationContinuationBasis,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        execution_window_expires_at: DateTime<Utc>,
    },
}

impl SecurityRotationApprovalRequestBody {
    fn account_id(&self) -> &AccountId {
        match self {
            Self::Create { account_id, .. }
            | Self::ContinueIrreversiblePrefix { account_id, .. } => account_id,
        }
    }

    fn authorizing_device_id(&self) -> &DeviceId {
        match self {
            Self::Create {
                authorizing_device_id,
                ..
            }
            | Self::ContinueIrreversiblePrefix {
                authorizing_device_id,
                ..
            } => authorizing_device_id,
        }
    }

    fn device_generation(&self) -> u64 {
        match self {
            Self::Create {
                device_generation, ..
            }
            | Self::ContinueIrreversiblePrefix {
                device_generation, ..
            } => *device_generation,
        }
    }

    fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Create { transaction_id, .. }
            | Self::ContinueIrreversiblePrefix { transaction_id, .. } => transaction_id,
        }
    }

    fn prepared_plan_digest(&self) -> &Hash {
        match self {
            Self::Create {
                prepared_plan_digest,
                ..
            }
            | Self::ContinueIrreversiblePrefix {
                prepared_plan_digest,
                ..
            } => prepared_plan_digest,
        }
    }

    fn purpose(&self) -> SecurityRotationAaApprovalPurpose {
        match self {
            Self::Create { .. } => SecurityRotationAaApprovalPurpose::SecurityRotationCreate,
            Self::ContinueIrreversiblePrefix { .. } => {
                SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix
            }
        }
    }

    fn validate(&self, now: DateTime<Utc>) -> Result<(), String> {
        self.account_id()
            .validate()
            .map_err(|error| error.to_string())?;
        if !self.prepared_plan_digest().as_str().starts_with("sha256:") {
            return Err("prepared_plan_digest must use sha256".to_owned());
        }
        match self {
            Self::Create {
                request_intent_digest,
                ..
            } => {
                if !request_intent_digest.as_str().starts_with("sha256:") {
                    return Err("request_intent_digest must use sha256".to_owned());
                }
            }
            Self::ContinueIrreversiblePrefix {
                prepared_plan_digest,
                continuation_basis,
                execution_window_expires_at,
                ..
            } => {
                continuation_basis
                    .validate(prepared_plan_digest)
                    .map_err(str::to_owned)?;
                if *execution_window_expires_at <= now
                    || *execution_window_expires_at <= continuation_basis.previous_window_expires_at
                {
                    return Err(
                        "execution_window_expires_at must be strictly after now and previous_window_expires_at"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }

    fn derive_request_intent_digest(&self, issuer_id: &DidCoreId) -> Result<Hash, String> {
        match self {
            Self::Create {
                request_intent_digest,
                ..
            } => Ok(request_intent_digest.clone()),
            Self::ContinueIrreversiblePrefix {
                account_id,
                authorizing_device_id,
                device_generation,
                transaction_id,
                prepared_plan_digest,
                continuation_basis,
                execution_window_expires_at,
            } => {
                let intent = serde_json::json!({
                    "purpose": SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix,
                    "issuer_id": issuer_id,
                    "station_id": &account_id.station_id,
                    "account_id": account_id,
                    "authorizing_device_id": authorizing_device_id,
                    "device_generation": device_generation.to_string(),
                    "transaction_id": transaction_id,
                    "prepared_plan_digest": prepared_plan_digest,
                    "continuation_basis": continuation_basis,
                    "execution_window_expires_at": arkret_canonical::format_timestamp_canonical(*execution_window_expires_at),
                });
                Hash::new(
                    arkret_canonical::canonical_sha256(&intent)
                        .map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())
            }
        }
    }
}

const SECURITY_ROTATION_AA_APPROVAL_DOMAIN: &str = "ak.security_rotation_aa_approval.v1";

fn security_rotation_approval_signing_preimage(
    approval: &SecurityRotationAaApproval,
) -> Result<Vec<u8>, String> {
    let unsigned = arkret_canonical::canonical::unsigned_value(approval, &["signature"])
        .map_err(|error| error.to_string())?;
    let jcs =
        arkret_canonical::canonical_json_bytes(&unsigned).map_err(|error| error.to_string())?;
    let mut preimage =
        Vec::with_capacity(SECURITY_ROTATION_AA_APPROVAL_DOMAIN.len() + 1 + jcs.len());
    preimage.extend_from_slice(SECURITY_ROTATION_AA_APPROVAL_DOMAIN.as_bytes());
    preimage.push(b'\n');
    preimage.extend_from_slice(&jcs);
    Ok(preimage)
}

fn sign_security_rotation_approval(
    mut approval: SecurityRotationAaApproval,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<SecurityRotationAaApproval, String> {
    let preimage = security_rotation_approval_signing_preimage(&approval)?;
    let sig = signing_key.sign(&preimage);
    approval.signature = Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes()))
        .map_err(|error| error.to_string())?;
    approval
        .validate_structural()
        .map_err(|error| error.to_string())?;
    Ok(approval)
}

fn proof_invalid(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::ErrorCode::SIGNATURE_INVALID,
        message: message.into(),
        details: vec![(
            "reason_code",
            serde_json::json!(arkret_wire::ReasonCode::PROOF_INVALID),
        )],
    }
}

fn authentication_required() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNAUTHORIZED,
        arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED,
        "fresh Account Authority authentication is required for security rotation approval",
    )
}

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(request_body = crate::salvo_utils::OpenApiObject))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub async fn issue_security_rotation_approval(
    req: &mut Request,
    depot: &Depot,
) -> Result<ArkretCanonicalJson, ArkretRouteError> {
    let secret = SessionGrantSecret::new(
        dpop_authorization_token(req).ok_or_else(|| proof_invalid("DPoP SessionGrant required"))?,
    )
    .map_err(|_| proof_invalid("invalid SessionGrant"))?;
    let proof =
        dpop_header_from_request(req).ok_or_else(|| proof_invalid("DPoP proof required"))?;
    let htu = dpop_htu(&depot.url_builder()?.http_base(), req);
    let body: SecurityRotationApprovalRequestBody = req.parse_json().await.map_err(|_| {
        ArkretRouteError::BadRequest("invalid security rotation approval request".into())
    })?;
    let clock = crate::handlers::make_clock();
    body.validate(clock.now()).map_err(|error| {
        ArkretRouteError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            error,
        )
    })?;

    let config = depot.arkret_config()?;
    let issuer = owning_station_id_for(&config);
    let issuer_context =
        crate::services::account_status_publication::AccountStatusIssuerContext::from_depot(depot)?;
    let mut repo = depot.repo().await?;
    let grant = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer, &secret)
        .await?
        .ok_or_else(|| proof_invalid("SessionGrant is unknown or inactive"))?;
    let metadata = &grant.metadata;
    let device_id = metadata
        .device_id
        .as_ref()
        .filter(|_| {
            metadata.credential_class == SessionGrantCredentialClass::Standard
                && matches!(
                    metadata.holder_binding,
                    SessionGrantHolderBinding::HumanDevice { .. }
                )
                && metadata.audience_id == metadata.account_id.station_id
        })
        .ok_or_else(|| {
            proof_invalid("an owning-Station standard Human Device SessionGrant is required")
        })?;
    if body.account_id() != &metadata.account_id || body.authorizing_device_id() != device_id {
        return Err(proof_invalid(
            "security rotation approval target does not match the authenticated Account and Device",
        ));
    }

    let verified = DpopVerifier::verify_without_replay(
        &proof,
        "POST",
        &htu,
        clock.now(),
        Some(secret.as_str()),
    )
    .map_err(|error| proof_invalid(error.to_string()))?;
    DpopVerifier::require_matching_jkt(&verified.jkt, &metadata.cnf_jkt)
        .map_err(|error| proof_invalid(error.to_string()))?;
    let dpop_valid_through = verified_proof_valid_through(&verified)
        .map_err(|error| proof_invalid(error.to_string()))?;

    let browser_id = grant
        .browser_session_id
        .ok_or_else(authentication_required)?;
    let browser = repo
        .browser_session()
        .lookup(browser_id)
        .await?
        .filter(|session| {
            session.finished_at.is_none()
                && session.user.id.to_string() == grant.local_account_id.as_str()
        })
        .ok_or_else(authentication_required)?;
    let user = repo
        .user()
        .lookup_for_gate(browser.user.id)
        .await?
        .filter(|user| user.is_valid())
        .ok_or_else(authentication_required)?;
    let binding = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(
            metadata.account_id.principal_id.as_str(),
            metadata.audience_id.as_str(),
        )
        .await?
        .filter(|binding| binding.user_id == user.id && binding.account_id == metadata.account_id)
        .ok_or_else(|| proof_invalid("security rotation target is outside the exact Account"))?;

    let keyring = depot.keyring()?;
    let prepared = issuer_context
        .prepare(&mut repo, &keyring, &issuer, &binding, clock.now())
        .await
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    if !repo
        .dpop_replay()
        .consume_jti(dpop_replay_record(&verified.claims.jti, clock.now()))
        .await?
    {
        return Err(proof_invalid("DPoP proof was already used"));
    }
    let browser = repo
        .browser_session()
        .lookup(browser_id)
        .await?
        .filter(|session| session.finished_at.is_none())
        .ok_or_else(authentication_required)?;
    let last_authenticated_at = repo
        .browser_session()
        .get_last_authentication(&browser)
        .await?
        .map(|authentication| authentication.created_at)
        .ok_or_else(authentication_required)?;
    let observed = clock.now();
    let now = arkret_canonical::normalize_timestamp_canonical(observed);
    let expires_at = (now + RECOVERY_POLICY_APPROVAL_MAX_AGE)
        .min(metadata.expires_at)
        .min(last_authenticated_at + RECOVERY_POLICY_AUTHENTICATION_MAX_AGE);
    let expires_at = arkret_canonical::normalize_timestamp_canonical(expires_at);
    let active = repo
        .oauth_session_grant()
        .lookup_by_secret(&issuer, &secret)
        .await?
        .is_some_and(|current| current.is_active(&*clock));
    if !active || now > dpop_valid_through {
        return Err(proof_invalid(
            "SessionGrant or DPoP proof is no longer active",
        ));
    }
    if last_authenticated_at > observed || expires_at <= now {
        return Err(authentication_required());
    }

    let request_intent_digest = body
        .derive_request_intent_digest(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let verification_method = prepared.verification_method().clone();
    let signing_seed = keyring
        .account_authority_seed()
        .map_err(|error| ArkretRouteError::Internal(Box::new(error)))?;
    let approval = SecurityRotationAaApproval {
        issuer_id: issuer.clone(),
        station_id: metadata.account_id.station_id.clone(),
        account_id: metadata.account_id.clone(),
        authorizing_device_id: device_id.clone(),
        device_generation: body.device_generation(),
        transaction_id: body.transaction_id().clone(),
        prepared_plan_digest: body.prepared_plan_digest().clone(),
        request_intent_digest,
        purpose: body.purpose(),
        issued_at: now,
        expires_at,
        verification_method,
        signature: Base64UrlString::new("A".repeat(86))
            .map_err(|error| ArkretRouteError::Internal(error.into()))?,
    };
    issuer_context
        .ensure_current_authority(&issuer)
        .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let approval = sign_security_rotation_approval(
        approval,
        &ed25519_dalek::SigningKey::from_bytes(&signing_seed),
    )
    .map_err(|error| ArkretRouteError::Internal(error.into()))?;
    let bytes = arkret_canonical::canonical_json_bytes(&approval)?;
    repo.save().await?;
    Ok(ArkretCanonicalJson(bytes))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use ed25519_dalek::Verifier as _;

    use super::*;

    fn sample_hash(byte: char) -> Hash {
        Hash::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn sample_account_id() -> AccountId {
        AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkprincipal").unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap(),
        )
    }

    fn sample_device_id() -> DeviceId {
        DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap()
    }

    fn sample_tx_id() -> TransactionId {
        TransactionId::new("ak:transaction:01964137-0000-7000-8000-000000000002").unwrap()
    }

    #[test]
    fn security_rotation_approval_create_and_continue_sign_and_verify() {
        let now = arkret_canonical::normalize_timestamp_canonical(Utc::now());
        let issuer = DidCoreId::new("ak:did_core:webvh:z6mkstation").unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let create_req = SecurityRotationApprovalRequestBody::Create {
            account_id: sample_account_id(),
            authorizing_device_id: sample_device_id(),
            device_generation: 3,
            transaction_id: sample_tx_id(),
            prepared_plan_digest: sample_hash('a'),
            request_intent_digest: sample_hash('b'),
        };
        create_req.validate(now).unwrap();
        let create_digest = create_req.derive_request_intent_digest(&issuer).unwrap();
        assert_eq!(create_digest, sample_hash('b'));

        let continue_req = SecurityRotationApprovalRequestBody::ContinueIrreversiblePrefix {
            account_id: sample_account_id(),
            authorizing_device_id: sample_device_id(),
            device_generation: 3,
            transaction_id: sample_tx_id(),
            prepared_plan_digest: sample_hash('a'),
            continuation_basis: SecurityRotationContinuationBasis {
                transaction_request_digest: sample_hash('c'),
                prepared_plan_digest: sample_hash('a'),
                accepted_steps_digest: sample_hash('d'),
                accepted_step_count: 2,
                previous_window_expires_at: now - Duration::seconds(10),
                remaining_work_commitment: sample_hash('e'),
            },
            execution_window_expires_at: now + Duration::minutes(10),
        };
        continue_req.validate(now).unwrap();
        let continue_digest = continue_req.derive_request_intent_digest(&issuer).unwrap();
        assert!(continue_digest.as_str().starts_with("sha256:"));

        let approval = sign_security_rotation_approval(
            SecurityRotationAaApproval {
                issuer_id: issuer,
                station_id: sample_account_id().station_id,
                account_id: sample_account_id(),
                authorizing_device_id: sample_device_id(),
                device_generation: 3,
                transaction_id: sample_tx_id(),
                prepared_plan_digest: sample_hash('a'),
                request_intent_digest: continue_digest,
                purpose:
                    SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix,
                issued_at: now,
                expires_at: now + Duration::minutes(5),
                verification_method: arkret_wire::DidUrl::new(
                    "did:webvh:z6mkstation:auth.example#account-authority",
                )
                .unwrap(),
                signature: Base64UrlString::new("A".repeat(86)).unwrap(),
            },
            &signing_key,
        )
        .unwrap();

        let preimage = security_rotation_approval_signing_preimage(&approval).unwrap();
        assert!(preimage.starts_with(b"ak.security_rotation_aa_approval.v1\n"));
        let raw_sig = arkret_canonical::base64url_decode(approval.signature.as_str()).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&raw_sig).unwrap();
        verifying_key.verify(&preimage, &sig).unwrap();
    }
}
