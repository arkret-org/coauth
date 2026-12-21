//! Durable Account Authority controller-lifecycle gate issuance.
use arkret_models_identity::agent_signer_evidence::{
    AgentAttestationProof, ControllerAccountEligibility, ControllerAccountGateAttestation,
    ControllerAccountGateAttestationIssueResponseBody, ControllerAccountGateBasis,
    ControllerAccountGateIssuanceInput, ControllerAccountStatus,
};
use arkret_models_kernel::objects::account_status::AccountStatus;
use arkret_wire::{DidUrl, NonEmptyString};
use coauth_data::account_handoff::{
    ControllerGateAttestationCommit, ControllerGateAttestationReserve,
    NewControllerGateAttestationIssuance,
};
use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
use coauth_data::{
    AccountStatusLedgerRepository as _, Clock as _, LocalAccountId, RepositoryAccess as _,
};
use jiff::SignedDuration;
use salvo::prelude::*;

use super::ArkretRouteError;
use crate::arkret_key_bridge::sdk_signing_key_from_seed_bytes;
use crate::handlers::common::DepotExt;
use crate::services::station_trust::owning_station_id_for;

const GATE_TTL: SignedDuration = SignedDuration::from_mins(5);
const REPLAY_RETENTION: SignedDuration = jiff::SignedDuration::from_hours((7) * 24);

pub struct ControllerGateCanonicalJson(Vec<u8>);

impl Scribe for ControllerGateCanonicalJson {
    fn render(self, response: &mut Response) {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        response
            .write_body(self.0)
            .expect("canonical controller gate outcome is writable");
    }
}

/// Deployment-private controller-gate attestation issuance adapter.
#[handler]
pub async fn issue_controller_gate_attestation(
    req: &mut Request,
    depot: &Depot,
) -> Result<ControllerGateCanonicalJson, ArkretRouteError> {
    let canonical_body = req
        .payload()
        .await
        .map_err(|_| schema_violation("invalid controller gate attestation request"))?
        .to_vec();
    let request: ControllerAccountGateIssuanceInput = serde_json::from_slice(&canonical_body)
        .map_err(|_| schema_violation("invalid controller gate attestation request"))?;

    let canonical_intent = arkret_canonical::canonical_json_bytes(&request)
        .map_err(|error| schema_violation(error.to_string()))?;
    let canonical_intent_digest =
        arkret_identifiers::Hash::new(arkret_canonical::sha256_digest(&canonical_intent))?;
    let clock = crate::handlers::make_clock();
    let now = clock
        .now()
        .replace_nanosecond(0)
        .ok_or_else(|| ArkretRouteError::Internal("invalid clock precision".into()))?;

    let mut repo = depot.repo().await?;
    authenticate_internal_channel_caller(req, depot, &request)
        .inspect_err(|_| tracing::warn!("controller gate Agent Authority authentication failed"))?;
    let reserve = repo
        .account_handoff()
        .reserve_controller_gate_attestation(NewControllerGateAttestationIssuance {
            request_id: request.request_id.clone(),
            canonical_intent_digest: canonical_intent_digest.clone(),
            principal_id: request.principal_id.clone(),
            agent_authority_id: request.agent_authority_id.clone(),
            retained_until: now + REPLAY_RETENTION,
            now,
        })
        .await?;
    match reserve {
        ControllerGateAttestationReserve::Replay(record) => {
            let bytes = record.canonical_outcome.ok_or_else(indeterminate)?;
            repo.cancel().await.ok();
            return Ok(ControllerGateCanonicalJson(bytes));
        }
        ControllerGateAttestationReserve::Conflict(_) => {
            repo.cancel().await.ok();
            return Err(duplicate_conflict());
        }
        ControllerGateAttestationReserve::Indeterminate(_) => {
            repo.cancel().await.ok();
            return Err(indeterminate());
        }
        ControllerGateAttestationReserve::Reserved(_) => {}
    }

    // Exact replay above is independent of today's user, binding and ledger.
    // New issuance holds the actual user, binding and stable ledger head cut.
    let candidate = repo
        .principal_did()
        .get_by_principal_id_and_audience(
            request.principal_id.as_str(),
            request.agent_authority_id.as_str(),
        )
        .await?
        .ok_or_else(not_found)?;
    let authority_id = owning_station_id_for(&depot.arkret_config()?);
    let local_account = LocalAccountId::new(candidate.user_id.to_string())
        .map_err(|_| schema_violation("invalid private account coordinate"))?;
    // Publication appends under this head lock before mutating the account.
    // Use the same order, including the no-record serialization point.
    let current = repo
        .account_status_ledger()
        .current_for_gate(authority_id.as_str(), local_account.as_str())
        .await?;
    let user = repo
        .user()
        .lookup_for_gate(candidate.user_id)
        .await?
        .ok_or_else(not_found)?;
    let binding = repo
        .principal_did()
        .get_by_principal_id_and_audience_for_gate(
            request.principal_id.as_str(),
            request.agent_authority_id.as_str(),
        )
        .await?
        .ok_or_else(not_found)?;
    if binding != candidate
        || binding.user_id != user.id
        || binding.accepted_id != request.agent_authority_id
        || binding.audience_id != request.agent_authority_id
        || binding.principal_id != request.principal_id
        || binding.account_id.principal_id != request.principal_id
        || binding.account_id.station_id != authority_id
        || binding.binding_receipt.account_authority_id != authority_id
    {
        return Err(not_found());
    }
    let basis = if current.as_ref().is_none_or(|head| {
        head.status_sequence == 1 && head.previous_account_status_record_id.is_none()
    }) {
        default_basis_for_locked_head(
            binding.binding_revision,
            binding.binding_receipt_digest.clone(),
            &binding.account_id,
            &binding.principal_control_realm_id,
            &authority_id,
            user.status,
            current.as_ref(),
        )?
    } else {
        let record = current.as_ref().ok_or_else(not_found)?;
        if record.status != user.status {
            return Err(not_found());
        }
        let source = repo
            .account_status_ledger()
            .issuer_source(
                authority_id.as_str(),
                local_account.as_str(),
                record.account_status_record_id.as_str(),
            )
            .await?
            .ok_or_else(indeterminate)?;
        let digest =
            crate::services::account_status_publication::verify_retained_account_status_source(
                source, record, &binding,
            )
            .map_err(|_| indeterminate())?;
        ControllerAccountGateBasis::AccountStatusRecord {
            account_status_record_id: record.account_status_record_id.clone(),
            status_record_digest: digest,
        }
    };

    let (status, eligibility) = controller_status(user.status);
    let authority_did =
        crate::services::station_trust::owning_station_did_for(&depot.arkret_config()?);
    let keyring = depot.keyring()?;
    // The attestation is signed as the owning Station, and coland verifies it
    // by resolving `verification_method` out of the Station's DID document.
    // That document authorizes exactly one method for this Account Authority,
    // holding the designated Account Authority key. Selecting "an Ed25519
    // key" by algorithm returned whichever key sat last in the keyring and
    // wrote its `kid` as the fragment - a method that exists in no DID
    // document, so the attestation could never verify.
    let signing_seed = keyring.account_authority_seed().map_err(|error| {
        ArkretRouteError::Internal(format!("Account Authority signing key: {error}").into())
    })?;
    let signing_key_id =
        crate::services::peer_protocol_client::ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT;
    let expires_at = now + GATE_TTL;
    let basis_digest =
        arkret_identifiers::Hash::new(arkret_canonical::canonical_sha256(&serde_json::json!({
            "principal_id": &request.principal_id,
            "accepted_id": &request.agent_authority_id,
            "status": status,
            "basis": &basis,
        }))?)?;
    let mut attestation = ControllerAccountGateAttestation {
        schema: NonEmptyString::new(
            arkret_wire::SchemaId::CONTROLLER_ACCOUNT_GATE_ATTESTATION_V1.to_owned(),
        )
        .map_err(|error| ArkretRouteError::Internal(std::io::Error::other(error).into()))?,
        principal_id: request.principal_id.clone(),
        eligibility,
        status,
        basis,
        basis_digest,
        authority_id,
        verification_method: DidUrl::new(format!("{authority_did}#{signing_key_id}"))
            .map_err(|error| ArkretRouteError::Internal(std::io::Error::other(error).into()))?,
        issued_at: now,
        expires_at,
        proof: AgentAttestationProof {
            signature: NonEmptyString::new("A".repeat(86))
                .map_err(|error| ArkretRouteError::Internal(std::io::Error::other(error).into()))?,
        },
    };
    let sdk_signing_key = sdk_signing_key_from_seed_bytes(&signing_seed);
    sign_controller_gate_with_sdk(&mut attestation, &sdk_signing_key)?;
    let outcome = ControllerAccountGateAttestationIssueResponseBody {
        request_id: request.request_id.clone(),
        controller_account_gate_attestation: attestation,
    };
    let canonical_outcome = arkret_canonical::canonical_json_bytes(&outcome)?;
    let outcome_digest =
        arkret_identifiers::Hash::new(arkret_canonical::sha256_digest(&canonical_outcome))?;
    let committed = repo
        .account_handoff()
        .commit_controller_gate_attestation(
            &request.request_id,
            &canonical_intent_digest,
            &canonical_outcome,
            &outcome_digest,
            expires_at,
            now,
        )
        .await?;
    let response = match committed {
        ControllerGateAttestationCommit::Committed(record)
        | ControllerGateAttestationCommit::Replay(record) => {
            record.canonical_outcome.ok_or_else(indeterminate)?
        }
        ControllerGateAttestationCommit::Conflict(_) => return Err(duplicate_conflict()),
        ControllerGateAttestationCommit::Indeterminate(_) => return Err(indeterminate()),
    };
    repo.save().await?;
    Ok(ControllerGateCanonicalJson(response))
}

/// Lifecycle §3.1 installs the initial active record in the binding's own
/// transaction. That genesis is the baseline, not a stricter successor.
/// Successors (including a later return to active) cannot be relabelled as it.
/// No registered Event/checkpoint source is available for the strict branch;
/// record identity and digest must never be cast into those wire members.
fn default_basis_for_locked_head(
    binding_revision: u64,
    binding_receipt_digest: arkret_identifiers::Hash,
    account: &arkret_wire::AccountId,
    pcr: &arkret_identifiers::RealmId,
    authority: &arkret_identifiers::DidCoreId,
    user_status: AccountStatus,
    current: Option<&arkret_models_kernel::account_status::AccountStatusRecord>,
) -> Result<ControllerAccountGateBasis, ArkretRouteError> {
    let is_initial = current.is_none_or(|head| {
        head.status_sequence == 1
            && head.previous_account_status_record_id.is_none()
            && head.status == AccountStatus::Active
            && head.account_id == *account
            && head.principal_control_realm_id == *pcr
            && head.account_authority_id == *authority
            && head.binding_revision == binding_revision
    });
    if !is_initial || user_status != AccountStatus::Active {
        return Err(ArkretRouteError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            "controller gate accepted status checkpoint unavailable",
        ));
    }
    Ok(ControllerAccountGateBasis::AccountBindingDefault {
        binding_revision,
        binding_receipt_digest,
    })
}

fn sign_controller_gate_with_sdk(
    attestation: &mut ControllerAccountGateAttestation,
    signing_key: &crate::arkret_key_bridge::SdkSigningKey,
) -> Result<(), ArkretRouteError> {
    arkret_signatures::agent_evidence::sign_controller_account_gate_attestation(
        attestation,
        signing_key,
    )
    .map_err(|error| {
        ArkretRouteError::Internal(Box::new(std::io::Error::other(format!(
            "controller gate signing failed: {error}"
        ))))
    })
}

/// Authenticate the caller on the registered deployment-internal channel
/// (`sync/service-http-binding.md` §2.2.3).
///
/// The internal identity comes only from verifying the credential configured
/// for this exact Account Authority / Station edge. Request identity headers,
/// path fields and body fields do not decide that identity. The fixed route and
/// matched peer configuration provide the remaining binding. The channel is the complete
/// authentication contract for this operation and replaces the RFC 9421 request signature, so the
/// request body no longer carries a service-resolution carrier.
///
/// The verified caller MUST equal `agent_authority_id`; the caller's verbatim
/// equality with the principal's current `AcceptedAtServiceBinding.service_id`
/// is enforced by the binding lookup in the handler, which resolves the
/// principal only under that exact accepted service id.
///
/// The *response* attestation keeps its signature, its verification method's
/// public DID assertion authorization, its TTL and its exact replay: it leaves
/// this relationship and enters the external Agent evidence chain.
fn authenticate_internal_channel_caller(
    req: &Request,
    depot: &Depot,
    request: &ControllerAccountGateIssuanceInput,
) -> Result<(), ArkretRouteError> {
    let config = depot.arkret_config()?;
    let (_, authenticated_caller) =
        super::authenticated_station(&config, req).ok_or_else(not_found)?;
    if authenticated_caller != request.agent_authority_id {
        return Err(not_found());
    }
    Ok(())
}

fn controller_status(
    status: AccountStatus,
) -> (ControllerAccountStatus, ControllerAccountEligibility) {
    match status {
        AccountStatus::Active => (
            ControllerAccountStatus::Active,
            ControllerAccountEligibility::Active,
        ),
        AccountStatus::SoftLoggedOut => (
            ControllerAccountStatus::SoftLoggedOut,
            ControllerAccountEligibility::Inactive,
        ),
        AccountStatus::Locked => (
            ControllerAccountStatus::Locked,
            ControllerAccountEligibility::Inactive,
        ),
        AccountStatus::Suspended => (
            ControllerAccountStatus::Suspended,
            ControllerAccountEligibility::Inactive,
        ),
        AccountStatus::Deactivated => (
            ControllerAccountStatus::Deactivated,
            ControllerAccountEligibility::Inactive,
        ),
        AccountStatus::ErasurePending => (
            ControllerAccountStatus::ErasurePending,
            ControllerAccountEligibility::Inactive,
        ),
    }
}

#[track_caller]
fn not_found() -> ArkretRouteError {
    tracing::warn!(location = %std::panic::Location::caller(), "controller gate verification rejected");
    ArkretRouteError::coded(
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
        "controller gate unavailable",
    )
}

fn duplicate_conflict() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::CONFLICT,
        arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
        "request_id was reused with a different controller gate intent",
    )
}

fn indeterminate() -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::FAILED_PRECONDITION,
        "controller gate issuance is indeterminate",
    )
}

fn schema_violation(message: impl Into<String>) -> ArkretRouteError {
    ArkretRouteError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        arkret_wire::ErrorCode::SCHEMA_VIOLATION,
        message,
    )
}

#[cfg(test)]
mod tests;

// Exercise the registered issuer route against the PostgreSQL authority ledger.
#[cfg(test)]
mod controller_gate_http_regression;
