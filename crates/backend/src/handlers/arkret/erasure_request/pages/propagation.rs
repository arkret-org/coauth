//! Derive the origin's pending slots from the authenticated, immutable seal
//! and the entire retained winner set before any page limit is applied.
use std::collections::BTreeSet;
use std::num::NonZeroU64;

use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::erasure::{
    AccountErasureEvidence, ErasureAttemptOutcome, ErasureStorageBoundary,
};
use arkret_wire::DidCoreId;

const DEFAULT_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

pub(super) struct Progress<'a> {
    pub(super) manifests: BTreeSet<&'a DidCoreId>,
    pub(super) boundaries: Vec<(&'a DidCoreId, ErasureStorageBoundary)>,
    expired: bool,
    pub(super) completed: bool,
}

impl Progress<'_> {
    fn missing(&self) -> usize {
        self.manifests.len() + self.boundaries.len()
    }

    pub(super) fn timed_out(&self) -> usize {
        if self.expired { self.missing() } else { 0 }
    }

    pub(super) fn state(&self) -> &'static str {
        if self.missing() == 0 {
            "converged"
        } else if self.expired {
            "incomplete"
        } else {
            "waiting"
        }
    }
}

/// The caller has verified the signature, inventory, issuer, trigger, subject,
/// peer floors and unique winners via AccountErasureEvidence::from_winners.
/// Every read reconstructs missing slots, so late proofs clear only their
/// own timeout and a restart cannot extend the original window.
pub(super) fn evaluate(
    evidence: &AccountErasureEvidence,
    now: Timestamp,
    window: Option<NonZeroU64>,
) -> Option<Progress<'_>> {
    let seal = evidence.affected_peer_manifest.as_ref()?;
    let mut manifests = BTreeSet::from([&seal.account_authority_id, &seal.account_id.station_id]);
    manifests.extend(evidence.peers.iter().map(|peer| &peer.service_id));
    let mut boundaries = Vec::new();
    let mut all_erased = true;
    for group in evidence
        .receipts
        .chunk_by(|a, b| a.issuer_id == b.issuer_id)
    {
        let first = &group[0];
        manifests.remove(&first.issuer_id);
        for boundary in &first.applicable_storage_boundaries {
            if !group.iter().any(|r| {
                r.scope
                    .as_ref()
                    .is_some_and(|s| s.storage_boundary == *boundary)
            }) {
                boundaries.push((&first.issuer_id, *boundary));
            }
        }
        all_erased &= group.iter().all(|r| {
            matches!(
                r.outcome,
                ErasureAttemptOutcome::Completed | ErasureAttemptOutcome::NoApplicableBoundaries
            )
        });
    }
    let elapsed = now
        .as_millisecond()
        .saturating_sub(seal.issued_at.as_millisecond());
    let expired =
        elapsed >= 0 && elapsed as u64 >= window.map_or(DEFAULT_WINDOW_MS, NonZeroU64::get);
    Some(Progress {
        completed: all_erased && manifests.is_empty() && boundaries.is_empty(),
        manifests,
        boundaries,
        expired,
    })
}
