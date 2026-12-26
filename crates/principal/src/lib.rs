// Copyright (c) 2026 Arkret Authors.
//
// SPDX-License-Identifier: AGPL-3.0-only

pub mod registry;

use std::sync::Arc;

pub use self::registry::ConnectorRegistry;

#[derive(Debug)]
pub struct ConnectorAccountProfile {
    pub displayname: Option<String>,
    pub avatar_url: Option<String>,
    pub deactivated: bool,
}

/// Terminal receiver decisions. These original records must not be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationRejection {
    BindingRollback,
    Fork,
    Stale,
    TransitionInvalid,
    ErasureTerminal,
    InvalidRequest,
}

impl PublicationRejection {
    /// Only a registered refusal matching the HTTP status is a terminal
    /// decision about this request. A transport or proxy error is not one.
    pub fn from_problem(status: u16, problem: &arkret_wire::Problem) -> Option<Self> {
        use arkret_wire::ErrorCode;
        let code = problem.error_code()?;
        if problem.status != status || code.http_status() != status {
            return None;
        }
        match code {
            ErrorCode::FailedPrecondition => {
                Self::from_reason(problem.extensions.get("reason_code")?.as_str()?)
            }
            ErrorCode::InvalidRequest
            | ErrorCode::SchemaViolation
            | ErrorCode::DuplicateConflict
            | ErrorCode::CapabilityDenied => Some(Self::InvalidRequest),
            _ => None,
        }
    }

    pub fn from_reason(reason: &str) -> Option<Self> {
        use arkret_wire::ReasonCode;
        match reason {
            ReasonCode::ACCOUNT_STATUS_BINDING_ROLLBACK => Some(Self::BindingRollback),
            ReasonCode::ACCOUNT_STATUS_RECORD_FORK => Some(Self::Fork),
            ReasonCode::ACCOUNT_STATUS_RECORD_STALE => Some(Self::Stale),
            ReasonCode::ACCOUNT_STATUS_TRANSITION_INVALID => Some(Self::TransitionInvalid),
            ReasonCode::ERASURE_PENDING_IS_TERMINAL => Some(Self::ErasureTerminal),
            _ => None,
        }
    }
}
impl std::fmt::Display for PublicationRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "terminal account-status refusal {self:?}")
    }
}
impl std::error::Error for PublicationRejection {}

/// One exact account-status publication delivery to a configured Station.
#[derive(Debug, Clone)]
pub struct PrincipalAccountStatusPublicationRequest {
    destination_name: String,
    idempotency_key: String,
    body_digest: arkret_wire::Hash,
    body: arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody,
}

#[derive(Debug, Clone)]
pub struct PrincipalErasureReceiptRequest {
    storage_boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
    destination_name: String,
    triggering_status_record_id: arkret_wire::AccountStatusRecordId,
    account_id: String,
    principal_id: arkret_wire::DidCoreId,
}

impl PrincipalErasureReceiptRequest {
    #[must_use]
    pub fn new(
        destination_name: String,
        triggering_status_record_id: arkret_wire::AccountStatusRecordId,
        account_id: String,
        principal_id: arkret_wire::DidCoreId,
    ) -> Self {
        Self {
            storage_boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary::AccountPrivateStore,
            destination_name,
            triggering_status_record_id,
            account_id,
            principal_id,
        }
    }

    #[must_use]
    pub fn destination_name(&self) -> &str {
        &self.destination_name
    }

    #[must_use]
    pub fn for_boundary(
        &self,
        storage_boundary: arkret_models_kernel::governance::erasure::ErasureStorageBoundary,
    ) -> Self {
        Self {
            storage_boundary,
            ..self.clone()
        }
    }

    #[must_use]
    pub fn storage_boundary(
        &self,
    ) -> arkret_models_kernel::governance::erasure::ErasureStorageBoundary {
        self.storage_boundary
    }

    #[must_use]
    pub fn triggering_status_record_id(&self) -> &arkret_wire::AccountStatusRecordId {
        &self.triggering_status_record_id
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub fn principal_id(&self) -> &arkret_wire::DidCoreId {
        &self.principal_id
    }
}

impl PrincipalAccountStatusPublicationRequest {
    /// Build a destination-scoped delivery request.
    #[must_use]
    pub fn new(
        destination_name: String,
        idempotency_key: String,
        body_digest: arkret_wire::Hash,
        body: arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody,
    ) -> Self {
        Self {
            destination_name,
            idempotency_key,
            body_digest,
            body,
        }
    }

    #[must_use]
    pub fn destination_name(&self) -> &str {
        &self.destination_name
    }

    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    #[must_use]
    pub fn body_digest(&self) -> &arkret_wire::Hash {
        &self.body_digest
    }

    #[must_use]
    pub fn body(
        &self,
    ) -> &arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody {
        &self.body
    }
}

/// Account directory, identity and lifecycle operations.
///
/// This trait keeps account-lifecycle call sites testable while
/// Arkret/Coland integrations use session grants and downstream discovery.
#[async_trait::async_trait]
pub trait ConnectorAdmin: Send + Sync {
    /// Get the principal system authority used for generated account
    /// identifiers.
    fn account_id(&self) -> &str;

    /// Resolve the configured destination name and exact service audience
    /// used to select a durable account/PCR binding.
    fn account_status_destination(
        &self,
    ) -> Result<(String, arkret_wire::DidCoreId), anyhow::Error> {
        Err(anyhow::anyhow!(
            "account-status destination is not implemented by this principal connector"
        ))
    }

    /// Get the downstream principal account address for the given handle.
    ///
    /// # Parameters
    ///
    /// * `handle` - The local account handle.
    fn principal_address(&self, handle: &str) -> String {
        format!("{handle}@{}", self.account_id())
    }

    /// Verify a bearer token coming from a downstream principal service.
    ///
    /// Returns `true` if the token is valid, `false` otherwise.
    ///
    /// # Parameters
    ///
    /// * `token` - The token to verify.
    ///
    /// # Errors
    ///
    /// Returns an error if the token failed to verify.
    async fn verify_token(&self, token: &str) -> Result<bool, anyhow::Error>;

    /// Query the state of a user in the downstream principal system.
    ///
    /// # Parameters
    ///
    /// * `handle` - The handle of the user to query.
    ///
    /// # Errors
    ///
    /// Returns an error if the downstream system is unreachable or the user
    /// does not exist.
    async fn query_user(&self, handle: &str) -> Result<ConnectorAccountProfile, anyhow::Error>;

    /// Check whether a given handle is available in the downstream principal
    /// system.
    ///
    /// # Parameters
    ///
    /// * `handle` - The handle to check.
    ///
    /// # Errors
    ///
    /// Returns an error if the downstream system is unreachable.
    async fn is_handle_available(&self, handle: &str) -> Result<bool, anyhow::Error>;

    /// Submit an exact authority-signed account-status publication.
    async fn submit_account_status_publication(
        &self,
        _request: &PrincipalAccountStatusPublicationRequest,
    ) -> Result<
        arkret_models_kernel::account_lifecycle::AccountStatusPublicationResponseBody,
        anyhow::Error,
    > {
        Err(anyhow::anyhow!(
            "account-status publication is not implemented by this principal connector"
        ))
    }

    /// Fetch and validate the terminal physical-erasure receipt created by an
    /// accepted erasure_pending status record. `None` means execution is still
    /// pending and must be retried; it never means completed.
    async fn erasure_receipt(
        &self,
        _request: &PrincipalErasureReceiptRequest,
    ) -> Result<
        Option<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>,
        anyhow::Error,
    > {
        Err(anyhow::anyhow!(
            "erasure receipt lookup is not implemented by this principal connector"
        ))
    }
}

/// Helper trait: obtain a reference to the inner `ConnectorAdmin`
/// from a wrapper type. Used to de-duplicate the two blanket impls below.
trait AsAdmin {
    type Target: ConnectorAdmin + ?Sized;
    fn as_admin(&self) -> &Self::Target;
}

impl<T: ConnectorAdmin + ?Sized> AsAdmin for &T {
    type Target = T;
    fn as_admin(&self) -> &T {
        self
    }
}

impl<T: ConnectorAdmin + ?Sized> AsAdmin for Arc<T> {
    type Target = T;
    fn as_admin(&self) -> &T {
        self.as_ref()
    }
}

/// Blanket implementation: anything that can produce a `&dyn
/// ConnectorAdmin` via [`AsAdmin`] is itself a valid admin handle.
#[async_trait::async_trait]
impl<W> ConnectorAdmin for W
where
    W: AsAdmin + Send + Sync,
    W::Target: ConnectorAdmin,
{
    fn account_id(&self) -> &str {
        self.as_admin().account_id()
    }

    fn account_status_destination(
        &self,
    ) -> Result<(String, arkret_wire::DidCoreId), anyhow::Error> {
        self.as_admin().account_status_destination()
    }

    async fn verify_token(&self, token: &str) -> Result<bool, anyhow::Error> {
        self.as_admin().verify_token(token).await
    }

    async fn query_user(&self, handle: &str) -> Result<ConnectorAccountProfile, anyhow::Error> {
        self.as_admin().query_user(handle).await
    }

    async fn is_handle_available(&self, handle: &str) -> Result<bool, anyhow::Error> {
        self.as_admin().is_handle_available(handle).await
    }

    async fn submit_account_status_publication(
        &self,
        request: &PrincipalAccountStatusPublicationRequest,
    ) -> Result<
        arkret_models_kernel::account_lifecycle::AccountStatusPublicationResponseBody,
        anyhow::Error,
    > {
        self.as_admin()
            .submit_account_status_publication(request)
            .await
    }

    async fn erasure_receipt(
        &self,
        request: &PrincipalErasureReceiptRequest,
    ) -> Result<
        Option<arkret_models_kernel::governance::erasure::ErasureReceiptPackage>,
        anyhow::Error,
    > {
        self.as_admin().erasure_receipt(request).await
    }
}

/// A named provider for account lifecycle operations.
///
/// [`ConnectorAdmin`] is the primary implementation of this trait
/// for Arkret/Coland-facing principal connectors.
pub trait ConnectorProvider: ConnectorAdmin {
    /// A human-readable name for this connector (e.g. "coland").
    fn provider_name(&self) -> &str;
}
