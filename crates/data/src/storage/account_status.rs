//! Durable Account Authority issuer ledger.

use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use arkret_models_kernel::governance::erasure::AccountErasureAffectedPeerSnapshot;

use crate::{LocalAccountId, repository_impl};

/// Result of attempting to append an immutable record at the current head.
#[derive(Clone, Debug)]
pub enum AccountStatusAppendOutcome {
    /// The exact record was appended.
    Appended,
    /// The same record already exists.
    Duplicate,
    /// The candidate is not the next record after the durable current head.
    Conflict {
        /// Current durable head, if the ledger is non-empty.
        current: Option<Box<AccountStatusRecord>>,
    },
}

repository_impl! {
    /// Persistence port for Account Authority issuer records.
    pub trait AccountStatusLedgerRepository {
        /// Backend error type.
        type Error;

        /// Append with a durable current-head compare-and-swap.
        async fn append(
            &mut self,
            local_account_id: &LocalAccountId,
            record: &AccountStatusRecord,
        ) -> Result<AccountStatusAppendOutcome, Self::Error>;

        /// Append a NEW issuer record with immutable accepted signing provenance.
        /// Duplicate originals never backfill missing sources from today's DID.
        async fn append_with_issuer_source(
            &mut self,
            local_account_id: &LocalAccountId,
            record: &AccountStatusRecord,
            source: &serde_json::Value,
        ) -> Result<AccountStatusAppendOutcome, Self::Error>;

        /// Keep fork evidence outside job retention and halt the affected publication lane.
        async fn quarantine_fork(
            &mut self,
            record: &AccountStatusRecord,
            destination: &arkret_wire::DidCoreId,
            problem: &arkret_wire::Problem,
        ) -> Result<(), Self::Error>;

        /// Durably associate a verified receiver receipt with its exact issuer record.
        async fn retain_receipt(
            &mut self,
            receipt: &AccountStatusReceipt,
        ) -> Result<(), Self::Error>;

        /// Bind one authenticated complete home snapshot to the original acceptance.
        async fn seal_erasure_peers(
            &mut self,
            snapshot: &AccountErasureAffectedPeerSnapshot,
        ) -> Result<(), Self::Error>;

        /// Read the sealed snapshot only in the matching home partition.
        async fn erasure_peers(
            &mut self,
            record_id: &str,
            home: &str,
        ) -> Result<Option<AccountErasureAffectedPeerSnapshot>, Self::Error>;

        /// Read the original private source retained with this exact record.
        async fn issuer_source(
            &mut self,
            account_authority_id: &str,
            local_account_id: &str,
            record_id: &str,
        ) -> Result<Option<serde_json::Value>, Self::Error>;

        /// Return the current head.
        async fn current(
            &mut self,
            account_authority_id: &str,
            local_account_id: &str,
        ) -> Result<Option<AccountStatusRecord>, Self::Error>;

        /// Lock the stable ledger head (including an empty ledger) and read it.
        /// The lock is held by the enclosing transaction, sharing append's
        /// serialization point. A missing record here is a protected absence.
        async fn current_for_gate(
            &mut self,
            account_authority_id: &str,
            local_account_id: &str,
        ) -> Result<Option<AccountStatusRecord>, Self::Error>;

        /// Return a bounded ascending contiguous range.
        async fn resolve(
            &mut self,
            account_authority_id: &str,
            local_account_id: &str,
            from_status_sequence: u64,
            limit: u16,
        ) -> Result<Vec<AccountStatusRecord>, Self::Error>;
    }
}
