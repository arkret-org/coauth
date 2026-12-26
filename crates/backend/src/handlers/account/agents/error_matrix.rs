//! Rejection mapping for Agent session grants.
use arkret_canonical::Timestamp;

use crate::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAuthRejection {
    /// `verification_method_principal_mismatch` — the proof's
    /// verification_method DID does not match the agent principal claimed
    /// in the request body. MUST be checked **before** invoking the proof
    /// validator (fail-closed at the edge).
    VerificationMethodPrincipalMismatch,
    /// `proof_invalid` — the proof JWS failed signature or canonicalization
    /// validation. Distinct from `verification_method_principal_mismatch`
    /// (which fires before the validator runs) so clients can tell a
    /// principal mismatch apart from a crypto failure.
    ProofInvalid,
    AgentKeyRevoked,
    AgentKeyGenerationFenced,
    AgentKeyUnauthorized,
    AuthorityRateLimited,
    ControllerBlocked(&'static str),
    /// The effective cutoff also covers endpoint and issuer bounds.
    AgentKeyAuthorizationExpired,
    /// `agent_deactivated` — the target agent has been deactivated; the
    /// `ak.agent.deactivate` FSM transition is terminal so this rejection
    /// is permanent. Renders 403.
    AgentDeactivated,
    /// `agent_paused` — the agent is in the `paused` FSM state. Renders 403.
    /// Also used for AUTH-3 revocation-freshness-window denials: existing
    /// tokens minted before the pause fail closed within
    /// [`PAUSED_REVOCATION_FRESHNESS_WINDOW`].
    AgentPaused,
    /// `accountability_grant_missing` — the controller's accountability
    /// relation for this Agent is absent, revoked, or expired.
    AccountabilityGrantMissing,
    /// `agent_requested_scope_commitment_invalid` — verifier-private scope
    /// evidence no longer matches the accepted-at Agent DID commitment.
    AgentRequestedScopeCommitmentInvalid,
    /// Accepted Agent key authorization omits a mandatory runtime operation.
    AgentKeyScopeReauthorizationRequired,
    /// Requested/current session omits a mandatory runtime operation.
    AgentSessionScopeRefreshRequired,
    /// `capability_denied` — an active Realm capability grant did not cover
    /// the requested agent session content action or resource selector.
    CapabilityDenied,
    /// A current policy refusal uses universal `capability_denied` for session
    /// operations. Realm policy rejected the requested agent session
    /// scope or narrowed it to an empty effective set.
    PolicyViolation,
    /// Missing dependency evidence uses universal `service_unavailable` for
    /// session operations. Coauth could not obtain an authoritative Realm
    /// policy projection for a resource-scoped agent session grant.
    PolicyUnavailable,
}

impl AgentAuthRejection {
    /// Canonical wire-code string from `error-code-registry.json`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::AgentKeyRevoked
            | Self::AgentKeyGenerationFenced
            | Self::AgentKeyUnauthorized
            | Self::AgentKeyAuthorizationExpired => {
                arkret_wire::ErrorCode::ENDPOINT_REVOKED_OR_FENCED
            }
            Self::AuthorityRateLimited => arkret_wire::ErrorCode::RATE_LIMITED,
            Self::ControllerBlocked(reason) => reason,
            Self::AgentRequestedScopeCommitmentInvalid
            | Self::AgentKeyScopeReauthorizationRequired
            | Self::AgentSessionScopeRefreshRequired => arkret_wire::ErrorCode::FAILED_PRECONDITION,
            Self::AgentDeactivated | Self::AgentPaused => {
                arkret_wire::ErrorCode::ACCOUNT_STATE_BLOCKED
            }
            Self::VerificationMethodPrincipalMismatch | Self::ProofInvalid => {
                arkret_wire::ErrorCode::SIGNATURE_INVALID
            }
            Self::AccountabilityGrantMissing => arkret_wire::ErrorCode::CAPABILITY_DENIED,
            Self::CapabilityDenied => arkret_wire::ErrorCode::CAPABILITY_DENIED,
            Self::PolicyViolation => arkret_wire::ErrorCode::CAPABILITY_DENIED,
            Self::PolicyUnavailable => arkret_wire::ReasonCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Session issuance and refresh use the registered context overrides.
    #[must_use]
    pub fn http_status(self) -> http::StatusCode {
        match self {
            Self::AgentKeyRevoked | Self::AgentKeyGenerationFenced => http::StatusCode::CONFLICT,
            Self::AgentKeyUnauthorized | Self::AgentKeyAuthorizationExpired => {
                http::StatusCode::FORBIDDEN
            }
            Self::AuthorityRateLimited => http::StatusCode::TOO_MANY_REQUESTS,
            Self::ControllerBlocked(reason) => arkret_wire::error_codes::problem_status_in(
                reason,
                arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh,
            )
            .and_then(|status| http::StatusCode::from_u16(status).ok())
            .unwrap_or(http::StatusCode::FORBIDDEN),
            Self::VerificationMethodPrincipalMismatch | Self::ProofInvalid => {
                http::StatusCode::UNAUTHORIZED
            }
            Self::AgentRequestedScopeCommitmentInvalid
            | Self::AgentKeyScopeReauthorizationRequired
            | Self::AgentSessionScopeRefreshRequired => http::StatusCode::CONFLICT,
            Self::AgentPaused
            | Self::AgentDeactivated
            | Self::CapabilityDenied
            | Self::PolicyViolation => http::StatusCode::FORBIDDEN,
            Self::AccountabilityGrantMissing => http::StatusCode::FORBIDDEN,
            Self::PolicyUnavailable => http::StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Build an [`AppError`] whose body carries the canonical wire code.
    /// The handler attaches the rendered code in the error response title
    /// per the rest of the coauth wire surface.
    #[must_use]
    pub fn into_app_error(self) -> AppError {
        let code = self.code();
        let error = match self.http_status() {
            http::StatusCode::UNAUTHORIZED => AppError::unauthorized(code),
            http::StatusCode::FORBIDDEN => AppError::forbidden(code),
            http::StatusCode::BAD_REQUEST => AppError::bad_request(code),
            other => AppError::new(other, code),
        };
        error.with_protocol_code(self.reason_code().unwrap_or(code))
    }

    #[must_use]
    pub fn reason_code(self) -> Option<&'static str> {
        match self {
            Self::VerificationMethodPrincipalMismatch => {
                Some("verification_method_principal_mismatch")
            }
            Self::AgentKeyRevoked => Some(arkret_wire::ReasonCode::DEVICE_REVOKED),
            Self::AgentKeyGenerationFenced => {
                Some(arkret_wire::ReasonCode::DEVICE_GENERATION_FENCED)
            }
            Self::AgentKeyUnauthorized => Some(arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED),
            Self::AuthorityRateLimited | Self::ControllerBlocked(_) => None,
            Self::AgentKeyAuthorizationExpired => {
                Some(arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED)
            }
            Self::AgentRequestedScopeCommitmentInvalid => {
                Some("agent_requested_scope_commitment_invalid")
            }

            Self::AgentKeyScopeReauthorizationRequired => {
                Some(arkret_wire::ReasonCode::AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED)
            }
            Self::AgentSessionScopeRefreshRequired => {
                Some(arkret_wire::ReasonCode::AGENT_SESSION_SCOPE_REFRESH_REQUIRED)
            }
            Self::ProofInvalid => Some("proof_invalid"),
            Self::AgentDeactivated => Some("agent_deactivated"),
            Self::AgentPaused => Some("agent_paused"),
            Self::AccountabilityGrantMissing => {
                Some(arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING)
            }
            Self::CapabilityDenied | Self::PolicyViolation | Self::PolicyUnavailable => None,
        }
    }
}

pub(super) fn agent_runtime_scope_rejection(
    layer: arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer,
) -> AgentAuthRejection {
    match layer {
        arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer::Provision => {
            AgentAuthRejection::AgentKeyScopeReauthorizationRequired
        }
        arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer::KeyAuthorization => {
            AgentAuthRejection::AgentKeyScopeReauthorizationRequired
        }
        arkret_schema::agent_runtime_scope::AgentRuntimeScopeLayer::Session => {
            AgentAuthRejection::AgentSessionScopeRefreshRequired
        }
    }
}

/// AUTH-3 — revocation freshness window. When an agent is paused, any
/// outstanding session tokens MUST fail closed within this window even
/// before the reducer fan-out catches up. Default 30 s per spec discussion,
/// always bounded by the capped agent-session TTL under the natural-expiry
/// strategy (the full ceiling tunable lives on the deployment config and is
/// surfaced under `ak.profile.agent_runtime.v1` in a follow-up).
// TODO(R3.1): plumb a deployment-config override
// (`arkret.agent_runtime.revocation_freshness_window_seconds`) so SREs
// can dial this in for tighter / looser windows.
pub const PAUSED_REVOCATION_FRESHNESS_WINDOW: jiff::SignedDuration =
    jiff::SignedDuration::from_secs(30);

/// AUTH-1: fail-closed DID match. Returns
/// [`AgentAuthRejection::VerificationMethodPrincipalMismatch`] when the
/// proof's verification_method DID does not project to the Agent
/// principal core ID carried by the request body.
/// This MUST be invoked **before** the proof validator so a crypto bug
/// can't mask a principal-binding bug.
///
/// `verification_method` is the DID URL extracted from the JWS header (or
/// the embedded `verification_method` claim); `agent_principal_id` is the
/// canonical `DidCoreId` carried by `agent_id`.
pub fn enforce_verification_method_binding(
    verification_method: &str,
    agent_principal_id: &str,
) -> Result<(), AgentAuthRejection> {
    // The verification_method is a complete DID URL, while the Agent wire
    // identity is a `DidCoreId`. Compare them only after applying the
    // normative DID -> core-ID projection.
    let vm_did = verification_method
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let projected = arkret_identifiers::Did::new(vm_did.to_owned())
        .ok()
        .and_then(|did| arkret_identifiers::project_did_to_core_id(&did).ok());
    if projected
        .as_ref()
        .map(arkret_identifiers::DidCoreId::as_str)
        != Some(agent_principal_id)
    {
        return Err(AgentAuthRejection::VerificationMethodPrincipalMismatch);
    }
    Ok(())
}

/// AUTH-2: agent FSM lifecycle gate. Reject session-grant issuance and
/// agent-key-pair issuance when the target agent is paused or deactivated.
/// Callers MUST invoke this **before** running the proof validator (same
/// fail-closed reasoning as AUTH-1).
///
/// `is_paused` / `is_deactivated` come from the reducer-stamped agent
/// state projection in coland; coauth queries them over the principal
/// server binding before issuing the grant.
pub fn enforce_agent_lifecycle_gate(
    is_paused: bool,
    is_deactivated: bool,
) -> Result<(), AgentAuthRejection> {
    // Deactivated is terminal — check first.
    if is_deactivated {
        return Err(AgentAuthRejection::AgentDeactivated);
    }
    if is_paused {
        return Err(AgentAuthRejection::AgentPaused);
    }
    Ok(())
}

/// AUTH-3: revocation freshness window enforcement. Given a paused-at
/// timestamp and "now", return `Err(AgentPaused)` while the freshness
/// window is still open so existing tokens fail closed even before the
/// reducer fan-out catches up.
///
/// Returns `Ok(())` once the window has elapsed (token rejection is then
/// the responsibility of the underlying revocation-list lookup).
pub fn enforce_paused_revocation_freshness(
    paused_at: Timestamp,
    now: Timestamp,
) -> Result<(), AgentAuthRejection> {
    if now < paused_at + PAUSED_REVOCATION_FRESHNESS_WINDOW {
        return Err(AgentAuthRejection::AgentPaused);
    }
    Ok(())
}
