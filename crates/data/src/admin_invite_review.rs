// Copyright 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Persistence for the initiating deployment's administrator invite review queue.
//!
//! `batch_invite` saves registration-token mint parameters here when its local
//! gate needs administrator review. These rows belong to the issuing Coauth
//! deployment, and administrators resolve them through the admin API.
//!
//! Holder-private invite admission and `ak.account.holder_quarantine` are owned
//! by the holder Station; this administrative outbox does not implement them
//! or change a holder's Consent state.
//!
//! - `payload` carries an opaque JSON envelope so callers can stash the deferred token bundle (or
//!   the original invite request body) without coupling the queue schema to one caller's shape.
//! - Status transitions are intentionally narrow: `pending` → `approved` or `pending` → `rejected`.
//!   Re-opening a resolved row is a future concern (out of scope this round).

use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_wire::DidCoreId;
use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub type AdminInviteReviewServiceHandle = Arc<dyn AdminInviteReviewService>;

/// Lifecycle state of a queued invite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminInviteReviewStatus {
    Pending,
    Approved,
    Rejected,
}

impl AdminInviteReviewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Outbound DTO for a queued row.
#[derive(Clone, Debug)]
pub struct AdminInviteReviewRecord {
    pub id: Uuid,
    pub created_at: Timestamp,
    pub peer_principal_id: DidCoreId,
    pub target_holder_principal_id: DidCoreId,
    pub request_reference: String,
    pub scope: String,
    pub requesting_admin_localpart: Option<String>,
    /// Original invite review document. Its shape is independent of the
    /// review lifecycle `status` and is never dispatched by that status.
    pub payload: Value,
    pub status: AdminInviteReviewStatus,
    pub resolved_at: Option<Timestamp>,
    pub resolution_note: Option<String>,
}

/// Inbound DTO for `enqueue`. `payload` may be `Value::Null` when the
/// caller only needs to record the gate decision (the typical case for
/// `batch_invite`, which has not minted any tokens yet at the gate point).
#[derive(Clone, Debug)]
pub struct EnqueueAdminInviteReview {
    pub peer_principal_id: DidCoreId,
    pub target_holder_principal_id: DidCoreId,
    pub request_reference: String,
    pub scope: String,
    pub requesting_admin_localpart: Option<String>,
    pub payload: Value,
}

#[derive(Debug, Error)]
pub enum AdminInviteReviewError {
    #[error("admin invite review storage failed: {0}")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
}

#[async_trait]
pub trait AdminInviteReviewService: Send + Sync {
    async fn enqueue(
        &self,
        input: EnqueueAdminInviteReview,
    ) -> Result<AdminInviteReviewRecord, AdminInviteReviewError>;

    async fn list_pending(
        &self,
        limit: i64,
    ) -> Result<Vec<AdminInviteReviewRecord>, AdminInviteReviewError>;

    async fn get(
        &self,
        id: Uuid,
    ) -> Result<Option<AdminInviteReviewRecord>, AdminInviteReviewError>;

    /// Mark a row as resolved (`approved` or `rejected`). Returns `Ok(None)`
    /// when the row does not exist or is already resolved.
    async fn mark_resolved(
        &self,
        id: Uuid,
        new_status: AdminInviteReviewStatus,
        note: Option<String>,
        resolved_at: Timestamp,
    ) -> Result<Option<AdminInviteReviewRecord>, AdminInviteReviewError>;
}
