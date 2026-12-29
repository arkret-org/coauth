//! Agent proof challenge replay protection.

use arkret_canonical::Timestamp;
use coauth_data::Clock;
use rand_core::RngCore;

use crate::repository_impl;

/// Parameters used to record a one-time consumption of an agent-key-proof
/// challenge.
#[derive(Debug, Clone)]
pub struct NewAgentSessionProofReplay {
    /// Agent principal DID the proof authenticated.
    pub agent_id: String,
    /// Accepted authorization Event delimiting the proof identity.
    pub authorization_ref: String,
    /// Verification method DID URL the proof was signed with.
    pub verification_method: String,
    /// One-time challenge value consumed.
    pub challenge: String,
    /// `sha256:<hex>` digest the proof covered.
    pub request_canonical_digest: String,
    /// Audience the proof asserted.
    pub audience_id: String,
    /// Proof `expires_at`.
    pub proof_expires_at: Timestamp,
    /// Replay-table prune horizon (`proof_expires_at` + grace window).
    pub prune_after: Timestamp,
}

repository_impl! {
    /// Single-use challenge repository.
    pub trait AgentSessionProofReplayRepository {
        /// Backend error type.
        type Error;

        /// Atomically consume an agent-key-proof challenge. Returns `true` when
        /// this call won the single-use insert (the proof has not been seen before
        /// within its replay window); `false` when the challenge was already
        /// consumed (replay) and the caller MUST fail closed.
        async fn consume_proof_challenge(
            &mut self,
            rng: &mut (dyn RngCore + Send),
            clock: &dyn Clock,
            parameters: NewAgentSessionProofReplay,
        ) -> Result<bool, Self::Error>;

        /// Delete a bounded batch past the prune horizon. Returns the number of rows
        /// removed.
        async fn prune_expired_replay(&mut self, now: Timestamp, limit: u32) -> Result<usize, Self::Error>;
    }
}
