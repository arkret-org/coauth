//! Admin DTOs for the coauth account administration surface.
//!
//! Mirrors the JSON:API attributes block emitted by:
//!
//! - `GET /_coauth/admin/accounts` — paginated account list.
//! - `GET /_coauth/admin/accounts/{account_id}` — single-account detail.
//! - `POST /_coauth/admin/accounts/{account_id}/ {lock|disable|erase|reset-recovery}` — mutation
//!   endpoints that return the same `AccountRecord` envelope.
//!
//! The status axis is a typed enum on the wire, so any new server-side
//! lifecycle state surfaces as a compile error in every consumer instead of
//! collapsing into a stringly-typed comparison.
//!
//! `locked_at` and `deactivated_at` are part of the account lifecycle
//! projection the backend emits and must be carried by every consumer of
//! this shape.

use arkret_identifiers::DidCoreId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Lifecycle bucket for a coauth account. Wire format is the canonical
/// account-lifecycle `status` axis from
/// `arkret/spec/v1/zh/identity/account-lifecycle.md`:
/// `active` / `soft_logged_out` / `locked` / `suspended` / `deactivated` /
/// `erasure_pending`.
///
/// Kept as a typed enum so the admin UI can drive its badge tone /
/// gating off a `match` rather than stringly-typed comparisons. The backend
/// currently only derives `active` / `locked` / `deactivated` from the user
/// row, but the full closed enum decodes here so a governance/erasure state
/// added server-side surfaces as a new variant rather than a decode failure.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum AdminAccountStatus {
    #[default]
    Active,
    SoftLoggedOut,
    Locked,
    Suspended,
    Deactivated,
    ErasurePending,
}

impl AdminAccountStatus {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            AdminAccountStatus::Active => "Active",
            AdminAccountStatus::SoftLoggedOut => "Soft logged out",
            AdminAccountStatus::Locked => "Locked",
            AdminAccountStatus::Suspended => "Suspended",
            AdminAccountStatus::Deactivated => "Deactivated",
            AdminAccountStatus::ErasurePending => "Erasure pending",
        }
    }

    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "active" => Some(AdminAccountStatus::Active),
            "soft_logged_out" => Some(AdminAccountStatus::SoftLoggedOut),
            "locked" => Some(AdminAccountStatus::Locked),
            "suspended" => Some(AdminAccountStatus::Suspended),
            "deactivated" => Some(AdminAccountStatus::Deactivated),
            "erasure_pending" => Some(AdminAccountStatus::ErasurePending),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_locked(&self) -> bool {
        matches!(self, AdminAccountStatus::Locked)
    }

    #[must_use]
    pub fn is_deactivated(&self) -> bool {
        matches!(self, AdminAccountStatus::Deactivated)
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, AdminAccountStatus::Active)
    }
}

impl std::fmt::Display for AdminAccountStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminAccountStatus::Active => f.write_str("active"),
            AdminAccountStatus::SoftLoggedOut => f.write_str("soft_logged_out"),
            AdminAccountStatus::Locked => f.write_str("locked"),
            AdminAccountStatus::Suspended => f.write_str("suspended"),
            AdminAccountStatus::Deactivated => f.write_str("deactivated"),
            AdminAccountStatus::ErasurePending => f.write_str("erasure_pending"),
        }
    }
}

/// JSON:API `attributes` payload for one account.
///
/// Field order mirrors `AccountRecord` in
/// `coauth/crates/backend/src/handlers/admin/v1/accounts.rs` so the
/// generated `OpenAPI` document and the codmin client decoder stay in
/// lock-step. The `id` is intentionally NOT here — it lives on the
/// JSON:API envelope (`SingleResource::id`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[cfg_attr(
    feature = "openapi",
    derive(schemars::JsonSchema, salvo::oapi::ToSchema)
)]
pub struct AdminAccountAttributes {
    /// Stable account handle.
    #[serde(default)]
    pub handle: String,

    /// Arkret account lifecycle state.
    #[serde(default)]
    pub status: AdminAccountStatus,

    /// When the account was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,

    /// When the account was last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,

    /// When the account was locked, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at: Option<DateTime<Utc>>,

    /// When the account was deactivated, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivated_at: Option<DateTime<Utc>>,

    /// Whether the account can request coauth admin privileges.
    #[serde(default)]
    pub admin: bool,

    /// Human-facing display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// Optional avatar URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,

    /// Preferred locale for account-facing UX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_locale: Option<String>,

    /// Primary principal identifier once DID binding storage is available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schemars(with = "Option<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<String>)))]
    pub primary_principal_id: Option<DidCoreId>,

    /// Bound principal identifiers.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schemars(with = "Vec<String>"))]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<String>)))]
    pub principal_ids: Vec<DidCoreId>,
}

impl AdminAccountAttributes {
    /// Convenience: pick the best available primary principal id. Prefers the
    /// explicit `primary_principal_id` and falls back to the first
    /// entry in `principal_ids` so callers do not have to repeat that
    /// fallback at every call site.
    #[must_use]
    pub fn effective_primary_id(&self) -> Option<&DidCoreId> {
        self.primary_principal_id
            .as_ref()
            .or_else(|| self.principal_ids.first())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_wire_round_trip() {
        for (wire, label) in [
            ("active", "Active"),
            ("soft_logged_out", "Soft logged out"),
            ("locked", "Locked"),
            ("suspended", "Suspended"),
            ("deactivated", "Deactivated"),
            ("erasure_pending", "Erasure pending"),
        ] {
            let s = AdminAccountStatus::from_wire(wire).expect("variant");
            assert_eq!(s.label(), label);
            // Round-trip through serde so the lowercase wire form holds.
            let json = serde_json::to_string(&s).unwrap();
            let back: AdminAccountStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(s, back);
        }
        assert!(AdminAccountStatus::from_wire("nope").is_none());
        // The removed non-spec `disabled` value is not accepted.
        assert!(AdminAccountStatus::from_wire("disabled").is_none());
    }

    #[test]
    fn admin_account_attributes_default_is_active() {
        let a = AdminAccountAttributes::default();
        assert_eq!(a.status, AdminAccountStatus::Active);
        assert_eq!(a.principal_ids.len(), 0);
    }

    #[test]
    fn effective_primary_id_falls_back_to_principal_list() {
        let mut a = AdminAccountAttributes::default();
        assert_eq!(a.effective_primary_id(), None);

        a.principal_ids
            .push(DidCoreId::new("ak:did_core:web:fallback.example").unwrap());
        assert_eq!(
            a.effective_primary_id().map(DidCoreId::as_str),
            Some("ak:did_core:web:fallback.example")
        );

        a.primary_principal_id = Some(DidCoreId::new("ak:did_core:web:explicit.example").unwrap());
        assert_eq!(
            a.effective_primary_id().map(DidCoreId::as_str),
            Some("ak:did_core:web:explicit.example")
        );
    }

    #[test]
    fn omit_unset_optional_timestamp_fields_on_serialize() {
        let a = AdminAccountAttributes {
            handle: "alice".into(),
            ..AdminAccountAttributes::default()
        };
        let s = serde_json::to_string(&a).unwrap();
        assert!(s.contains("\"handle\":\"alice\""));
        assert!(s.contains("\"status\":\"active\""));
        assert!(!s.contains("\"locked_at\""));
        assert!(!s.contains("\"deactivated_at\""));
        assert!(!s.contains("\"created_at\""));
        assert!(!s.contains("\"updated_at\""));
        assert!(!s.contains("\"display_name\""));
    }

    #[test]
    fn deserialize_matches_backend_wire_with_locked_and_deactivated_at() {
        // Mirrors what the coauth backend emits for a locked account.
        let wire = r#"{
            "handle": "alice",
            "status": "locked",
            "created_at": "2026-05-01T00:00:00.000Z",
            "updated_at": "2026-05-02T00:00:00.000Z",
            "locked_at": "2026-05-02T00:00:00.000Z",
            "deactivated_at": null,
            "admin": false,
            "display_name": null,
            "avatar_url": null,
            "preferred_locale": null,
            "primary_principal_id": null,
            "principal_ids": []
        }"#;
        let a: AdminAccountAttributes = serde_json::from_str(wire).unwrap();
        assert_eq!(a.status, AdminAccountStatus::Locked);
        assert!(a.locked_at.is_some());
        assert!(a.deactivated_at.is_none());
        assert!(!a.admin);
    }

    #[test]
    fn status_helpers_classify_lifecycle() {
        assert!(AdminAccountStatus::Active.is_active());
        assert!(!AdminAccountStatus::Active.is_locked());
        assert!(AdminAccountStatus::Locked.is_locked());
        assert!(!AdminAccountStatus::Locked.is_active());
        assert!(AdminAccountStatus::Deactivated.is_deactivated());
        assert!(!AdminAccountStatus::Deactivated.is_active());
    }
}
