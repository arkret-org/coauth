//! Durable account-handoff, identity-creation lease, and challenge storage.

use arkret_canonical::Timestamp;
use coauth_data::{
    AccountHandoffAuthorizationCheckpoint, AccountHandoffCreation,
    AccountHandoffCreationAttemptCommit, AccountHandoffCreationAttemptReserve, AccountHandoffGrant,
    AccountHandoffGrantInput, ControllerGateAttestationCommit, ControllerGateAttestationReserve,
    DevicePairingAdmissionCommit, DevicePairingAdmissionReserve, DevicePairingFailureRecord,
    DevicePairingFinalizeCommit, DevicePairingPendingRecord, DevicePairingStageInsert,
    DidBindingChallengeConsume, DidBindingChallengeInput, DidBindingChallengeIssue,
    IdentityAbandonmentCommit, IdentityAbandonmentCommitInput, IdentityBindingChallengeInput,
    IdentityBindingChallengeIssue, IdentityCreationBindingCommit, IdentityCreationRegisterReplay,
    IdentityCreationRegisterReserve, IdentityCreationRegistrationAdmission,
    IdentityCreationRegistrationContext, NewAccountHandoffCreationAttempt,
    NewControllerGateAttestationIssuance, NewDevicePairingAdmission, NewDevicePairingPendingRecord,
    PublishedDidRegisterCommit, PublishedDidRegisterReplay, Ulid,
};

use crate::repository_impl;

/// Internal input for one atomic repository operation.
pub struct DevicePairingFinalizeInput<'a> {
    /// Request id.
    pub request_id: &'a arkret_models_kernel::device_pairing::DevicePairingRequestId,
    /// Pairing code.
    pub pairing_code: &'a arkret_models_kernel::device_pairing::DevicePairingCode,
    /// Account id.
    pub account_id: &'a arkret_wire::AccountId,
    /// Target proof.
    pub target_proof: &'a arkret_models_kernel::device_pairing::DevicePairingTargetProof,
    /// Candidate endpoint PoP.
    pub candidate_pop: &'a arkret_models_kernel::device_pairing::DevicePairingCandidatePop,
    /// Request digest.
    pub request_digest: &'a arkret_identifiers::Hash,
    /// Canonical outcome.
    pub canonical_outcome: &'a [u8],
    /// Now.
    pub now: Timestamp,
}

repository_impl! {
    /// Stores the durable state machine used by account-first identity creation.
    pub trait AccountHandoffRepository {
        /// Backend-specific failure type.
        type Error;

        /// Install the durable external-effect fence for one gate issuance.
        async fn reserve_controller_gate_attestation(
            &mut self,
            input: NewControllerGateAttestationIssuance,
        ) -> Result<ControllerGateAttestationReserve, Self::Error>;

        /// Commit the exact canonical signed outcome. A retry can only replay the
        /// same bytes and can never mint a second attestation.
        async fn commit_controller_gate_attestation(
            &mut self,
            request_id: &arkret_identifiers::RequestId,
            canonical_intent_digest: &arkret_identifiers::Hash,
            canonical_outcome: &[u8],
            outcome_digest: &arkret_identifiers::Hash,
            attestation_expires_at: Timestamp,
            now: Timestamp,
        ) -> Result<ControllerGateAttestationCommit, Self::Error>;

        /// Install the durable fence before contacting the external OIDC token
        /// endpoint. Same-intent `Pending(Reserved)` must never re-exchange.
        async fn reserve_creation_attempt(
            &mut self,
            input: NewAccountHandoffCreationAttempt,
        ) -> Result<AccountHandoffCreationAttemptReserve, Self::Error>;

        /// Persist the non-sensitive authorization conclusion. Exact Authorized
        /// replay is allowed to resume the local commit without re-exchanging.
        async fn checkpoint_creation_authorization(
            &mut self,
            request_id: &arkret_identifiers::RequestId,
            canonical_intent_digest: &arkret_identifiers::Hash,
            checkpoint: &AccountHandoffAuthorizationCheckpoint,
            now: Timestamp,
        ) -> Result<AccountHandoffCreationAttemptCommit, Self::Error>;

        /// Commit the exact canonical outcome after the handoff and lease were
        /// created in the caller's same repository transaction.
        async fn commit_creation_attempt(
            &mut self,
            request_id: &arkret_identifiers::RequestId,
            canonical_intent_digest: &arkret_identifiers::Hash,
            canonical_outcome: &[u8],
            outcome_digest: &arkret_identifiers::Hash,
            now: Timestamp,
        ) -> Result<AccountHandoffCreationAttemptCommit, Self::Error>;

        /// Look up a handoff by its replay-protection request identifier.
        async fn get_by_request_id(
            &mut self,
            request_id: &arkret_identifiers::RequestId,
        ) -> Result<Option<AccountHandoffGrant>, Self::Error>;

        /// Resolve an unexpired, unconsumed handoff bearer value.
        async fn get_active_by_token(
            &mut self,
            token: &str,
            now: Timestamp,
        ) -> Result<Option<AccountHandoffGrant>, Self::Error>;

        /// Load a handoff by opaque token for exact completed-operation replay,
        /// including a row already consumed by that completed operation.
        async fn get_by_token(
            &mut self,
            token: &str,
            now: Timestamp,
        ) -> Result<Option<AccountHandoffGrant>, Self::Error>;

        /// Insert a newly minted, account-less device-pairing stage. The
        /// Station-provided internal idempotency key and canonical request
        /// digest live on this same pending row: equal key + digest replays
        /// the exact response bytes, while equal key + different digest
        /// conflicts without creating a second pairing ledger. A request id
        /// or pairing-code collision is reported so the caller can mint fresh
        /// server material without overwriting an existing credential.
        async fn insert_device_pairing_stage(
            &mut self,
            input: NewDevicePairingPendingRecord,
        ) -> Result<DevicePairingStageInsert, Self::Error>;

        /// Read the immutable challenge material needed to verify finalize.
        async fn get_device_pairing_stage(
            &mut self,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
        ) -> Result<Option<DevicePairingPendingRecord>, Self::Error>;

        /// Locate and lock the exact retained pending row named by a pairing
        /// code. Unknown codes stay side-effect free; callers decide whether a
        /// located row is usable and charge its request-keyed failure budget.
        async fn get_device_pairing_by_code(
            &mut self,
            pairing_code: &arkret_models_kernel::device_pairing::DevicePairingCode,
            now: Timestamp,
        ) -> Result<Option<DevicePairingPendingRecord>, Self::Error>;

        /// Serialize before code lookup. A hit with no row must never fall back to the code.
        async fn resolve_pairing_claim(
            &mut self,
            account: &arkret_wire::AccountId,
            device: &arkret_wire::DeviceId,
            key: &str,
            authorization: &str,
            digest: &str,
        ) -> Result<crate::account_handoff::PairingClaimLookup, Self::Error>;

        /// Verify that an approving claim_request_id matches the winning claim receipt for this request.
        async fn verify_pairing_claim_binding(
            &mut self,
            account: &arkret_wire::AccountId,
            device: &arkret_wire::DeviceId,
            key: &str,
            authorization: &str,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
        ) -> Result<bool, Self::Error>;

        /// Save the minimal success binding in the claimant transaction.
        async fn save_pairing_claim(
            &mut self,
            account: &arkret_wire::AccountId,
            device: &arkret_wire::DeviceId,
            key: &str,
            authorization: &str,
            digest: &str,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
        ) -> Result<(), Self::Error>;

        /// Freeze the first authenticated claimant under the pending row lock.
        async fn claim_device_pairing(&mut self,request_id:&arkret_models_kernel::device_pairing::DevicePairingRequestId,account:&arkret_wire::AccountId,device:&arkret_wire::DeviceId,now:Timestamp)->Result<bool,Self::Error>;

        /// Spend one private failure-budget unit for an exact retained request.
        /// Unknown requests and records with an accepted terminal outcome are
        /// deliberately side-effect free.  The tenth unit atomically expires
        /// an otherwise pending record and consumes its code.
        async fn record_device_pairing_failure(
            &mut self,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
            now: Timestamp,
        ) -> Result<DevicePairingFailureRecord, Self::Error>;

        /// Spend one failure-budget unit only when an exact pairing code maps
        /// to a retained request. An unknown or mistyped code cannot create a
        /// request-keyed ledger row.
        async fn record_device_pairing_code_failure(
            &mut self,
            pairing_code: &arkret_models_kernel::device_pairing::DevicePairingCode,
            now: Timestamp,
        ) -> Result<DevicePairingFailureRecord, Self::Error>;

        /// Atomically commit staged -> ready_for_claim, replay the exact prior
        /// outcome, or reject a conflicting/not-found request.  The backend
        /// serializes by AccountId and expires every other unaccepted
        /// ready_for_claim row for that account in the same transaction.
        async fn finalize_device_pairing(&mut self, input: DevicePairingFinalizeInput<'_>) -> Result<DevicePairingFinalizeCommit, Self::Error>;

        /// Install or recover the Authority-owned private pairing journal.
        /// The first write freezes the canonical request and Event submission
        /// before any external effect. Equal intent resumes; a changed digest or holder is a
        /// zero-write conflict; completed intent replays exact outcome bytes.
        async fn reserve_device_pairing_admission(
            &mut self,
            input: NewDevicePairingAdmission,
            now: Timestamp,
        ) -> Result<DevicePairingAdmissionReserve, Self::Error>;

        /// Persist the cryptographically verified StreamCommit used to resume
        /// after a lost local response. This is private journal state, not a
        /// protocol receipt or canonical intermediate state.
        async fn record_device_pairing_commit(
            &mut self,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
            request_digest: &arkret_identifiers::Hash,
            stream_commit_bytes: &[u8],
            stream_commit_digest: &arkret_identifiers::Hash,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;

        /// Finish the local half exactly once: consume code/pending state,
        /// publish authorized, and retain the byte-identical terminal result.
        async fn complete_device_pairing_admission(
            &mut self,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
            request_digest: &arkret_identifiers::Hash,
            device_id: &arkret_identifiers::DeviceId,
            authorized_event_ref: &arkret_wire::EventId,
            canonical_outcome: &[u8],
            now: Timestamp,
        ) -> Result<DevicePairingAdmissionCommit, Self::Error>;

        /// Remove only a still-pending journal after an authenticated terminal
        /// peer rejection proves the Station wrote nothing.
        async fn abandon_pending_device_pairing_admission(
            &mut self,
            request_id: &arkret_models_kernel::device_pairing::DevicePairingRequestId,
            request_digest: &arkret_identifiers::Hash,
        ) -> Result<bool, Self::Error>;

        /// Persist a handoff and acquire or reclaim its identity-creation lease.
        async fn create_with_lease(
            &mut self,
            input: AccountHandoffGrantInput,
        ) -> Result<AccountHandoffCreation, Self::Error>;

        /// Resolve the current lease or binding outcome for an existing unexpired,
        /// unrevoked handoff. Read-only reconciliation may present a handoff that
        /// its completed register command already consumed.
        async fn resolve_creation(
            &mut self,
            grant: &AccountHandoffGrant,
            now: Timestamp,
        ) -> Result<AccountHandoffCreation, Self::Error>;

        /// Freeze the selected registration branch, anchor and request transcript.
        async fn reserve_and_issue_challenge(
            &mut self,
            input: IdentityBindingChallengeInput,
        ) -> Result<IdentityBindingChallengeIssue, Self::Error>;

        /// Persist or exactly replay the high-freshness challenge for an
        /// already-published DID.
        async fn issue_did_binding_challenge(
            &mut self,
            input: DidBindingChallengeInput,
        ) -> Result<DidBindingChallengeIssue, Self::Error>;

        /// Consume an exact challenge for the target service account inside the
        /// caller's account-binding transaction.
        async fn consume_did_binding_challenge(
            &mut self,
            local_account_id: Ulid,
            account_subject: &arkret_identifiers::Hash,
            request_digest: &arkret_identifiers::Hash,
            now: Timestamp,
        ) -> Result<DidBindingChallengeConsume, Self::Error>;

        /// Lock and classify a published-DID registration retry against its
        /// durable challenge and canonical request digest.
        async fn published_did_registration_replay(
            &mut self,
            grant: &AccountHandoffGrant,
            challenge_id: &str,
            request_digest: &arkret_identifiers::Hash,
            now: Timestamp,
        ) -> Result<PublishedDidRegisterReplay, Self::Error>;

        /// Consume the published-DID challenge and retain the exact registration
        /// outcome in the caller's account-binding transaction.
        async fn commit_published_did_registration(
            &mut self,
            grant: &AccountHandoffGrant,
            challenge_id: &str,
            request_digest: &arkret_identifiers::Hash,
            outcome: &arkret_models_kernel::account_operations::AccountRegisterResponseBody,
            now: Timestamp,
        ) -> Result<PublishedDidRegisterCommit, Self::Error>;

        /// Atomically verify fresh authentication, reserve the orphan anchor,
        /// record the terminal replay outcome and release the creation lease.
        async fn abandon_identity_creation(
            &mut self,
            input: IdentityAbandonmentCommitInput,
        ) -> Result<IdentityAbandonmentCommit, Self::Error>;

        /// Require a live lease for first acceptance, or the same accepted request for continuation.
        async fn registration_context(
            &mut self,
            grant: &AccountHandoffGrant,
            lease_id: &str,
            lease_fence: u64,
            challenge_id: &str,
        ) -> Result<IdentityCreationRegistrationAdmission, Self::Error>;

        /// Resolve a completed register request against its exact durable
        /// holder, lease, fence and canonical request digest.
        async fn registration_replay(
            &mut self,
            grant: &AccountHandoffGrant,
            lease_id: &str,
            lease_fence: u64,
            challenge_id: &str,
            request_digest: &arkret_identifiers::Hash,
        ) -> Result<IdentityCreationRegisterReplay, Self::Error>;

        /// Freeze the exact complete registration request before its first
        /// external side effect. Different bytes cannot reuse the dispatch fence.
        async fn reserve_registration_dispatch(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            request_digest: &arkret_identifiers::Hash,
            now: Timestamp,
        ) -> Result<IdentityCreationRegisterReserve, Self::Error>;

        /// Record that the reserved inception operation has been durably published.
        async fn mark_did_published(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            registry_receipt: &arkret_models_identity::DidOperationSubmitResponseBody,
            log_head_digest: &arkret_identifiers::Hash,
            registration_did_evidence: &arkret_wire::RegistrationDidEvidence,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;

        /// Freeze the independently validated terminal DID evidence before PCR dispatch.
        async fn mark_did_validated(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            request_digest: &arkret_identifiers::Hash,
            log_head_digest: &arkret_identifiers::Hash,
            evidence: &arkret_wire::RegistrationDidEvidence,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;

        /// Freeze an exact PCR dispatch before the network call. Once recorded,
        /// missing local acceptance cannot establish that the PCR was never accepted.
        async fn reserve_pcr_genesis_dispatch(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            request_digest: &arkret_identifiers::Hash,
        registration_request_digest: &arkret_identifiers::Hash,
        ) -> Result<bool, Self::Error>;

        /// Record the verified remote PCR-genesis acceptance outcome.
        async fn mark_pcr_accepted(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            request_digest: &arkret_identifiers::Hash,
            outcome: &arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;

        /// Record the durable service-account to principal binding.
        async fn mark_account_bound(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            binding_receipt: &arkret_models_identity::AccountBindingReceipt,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;

        /// Commit the first Standard SessionGrant and exact register replay outcome.
        async fn mark_completed(
            &mut self,
            context: &IdentityCreationRegistrationContext,
            request_digest: &arkret_identifiers::Hash,
            outcome: &arkret_models_kernel::account_operations::AccountRegisterResponseBody,
            now: Timestamp,
        ) -> Result<IdentityCreationBindingCommit, Self::Error>;

        /// Consume a handoff after the first session grant has been issued.
        async fn consume_grant(
            &mut self,
            grant: &AccountHandoffGrant,
            now: Timestamp,
        ) -> Result<bool, Self::Error>;
    }
}
