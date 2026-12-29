//! Durable DPoP proof replay repository.

use arkret_canonical::Timestamp;

use crate::repository_impl;

/// Parameters used to record a DPoP proof `jti` replay key.
#[derive(Debug, Clone)]
pub struct NewDpopJtiReplay {
    /// SHA-256 digest of the caller-supplied `jti`.
    pub jti_digest: String,
    /// Time the verifier accepted the proof.
    pub seen_at: Timestamp,
    /// Replay-window expiry. The row can be pruned after this instant.
    pub expires_at: Timestamp,
}

repository_impl! {
    /// Repository for durable DPoP proof `jti` replay detection.
    pub trait DpopReplayRepository {
        /// Backend error type.
        type Error;

        /// Remove a bounded batch of expired replay records and return the number removed.
        async fn prune_expired(&mut self, now: Timestamp, limit: u32) -> Result<usize, Self::Error>;

        /// Atomically consume a DPoP `jti`. Returns `true` when the insert won
        /// the single-use race and `false` when the digest already exists inside
        /// the replay window.
        async fn consume_jti(&mut self, parameters: NewDpopJtiReplay) -> Result<bool, Self::Error>;
    }
}
