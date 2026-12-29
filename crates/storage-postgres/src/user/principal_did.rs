use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::user::{PrincipalDidRepository, VerifiedPrincipalDidBindingInput};
use coauth_data::{Clock, PrincipalDidBinding, User, new_id};
use diesel::prelude::*;
use horme::{OptionalExtension, RunQueryDsl};
use rand_core::RngCore;
use ulid::Ulid;
use uuid::Uuid;

use crate::schema::{principal_did_bindings, principal_did_owners};
use crate::{DatabaseError, DatabaseInconsistencyError};

/// PostgreSQL implementation of [`PrincipalDidRepository`].
pub struct PgPrincipalDidRepository<'c, P = diesel_async::AsyncPgConnection> {
    conn: &'c mut P,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgPrincipalDidRepository<'c, P>
{
    /// Create a repository over an active connection.
    pub fn new(conn: &'c mut P) -> Self {
        Self { conn }
    }

    async fn binding_query_for_user_and_audience(
        &mut self,
        user_id: Uuid,
        audience_id: &str,
    ) -> Result<Option<PrincipalDidBinding>, DatabaseError> {
        let row = principal_did_bindings::table
            .inner_join(principal_did_owners::table)
            .filter(principal_did_bindings::user_id.eq(user_id))
            .filter(principal_did_bindings::audience_id.eq(audience_id))
            .select(PrincipalDidJoinedRow::as_select())
            .first::<PrincipalDidJoinedRow>(self.conn)
            .await
            .optional()?;
        row.map(binding_from_row).transpose()
    }
}

#[derive(Debug, Queryable, Selectable)]
struct PrincipalDidJoinedRow {
    #[diesel(select_expression = principal_did_bindings::id)]
    id: Uuid,
    #[diesel(select_expression = principal_did_bindings::user_id)]
    user_id: Uuid,
    #[diesel(select_expression = principal_did_bindings::audience_id)]
    audience_id: arkret_identifiers::DidCoreId,
    #[diesel(select_expression = principal_did_owners::principal_id)]
    principal_id: arkret_identifiers::DidCoreId,
    #[diesel(select_expression = principal_did_owners::key_log_head)]
    key_log_head: String,
    #[diesel(select_expression = principal_did_bindings::verified_did)]
    verified_did: String,
    #[diesel(select_expression = principal_did_bindings::verified_version_id)]
    verified_version_id: String,
    #[diesel(select_expression = principal_did_bindings::binding_receipt)]
    binding_receipt: serde_json::Value,
    #[diesel(select_expression = principal_did_bindings::accepted_id)]
    accepted_id: arkret_identifiers::DidCoreId,
    #[diesel(select_expression = principal_did_bindings::binding_revision)]
    binding_revision: i64,
    #[diesel(select_expression = principal_did_bindings::binding_receipt_digest)]
    binding_receipt_digest: String,
    #[diesel(select_expression = principal_did_bindings::account_id)]
    account_id: serde_json::Value,
    #[diesel(select_expression = principal_did_bindings::principal_control_realm_id)]
    principal_control_realm_id: String,
    #[diesel(select_expression = principal_did_bindings::created_at)]
    created_at: Timestamp,
    #[diesel(select_expression = principal_did_bindings::updated_at)]
    updated_at: Timestamp,
}

fn binding_from_row(row: PrincipalDidJoinedRow) -> Result<PrincipalDidBinding, DatabaseError> {
    let id = Ulid::from(row.id);
    let key_log_head = arkret_identifiers::Hash::new(row.key_log_head).map_err(|error| {
        DatabaseInconsistencyError::on("principal_did_owners")
            .column("key_log_head")
            .row(id)
            .source(error)
    })?;
    let account_id: arkret_wire::AccountId =
        serde_json::from_value(row.account_id).map_err(|error| {
            DatabaseInconsistencyError::on("principal_did_bindings")
                .column("account_id")
                .row(id)
                .source(error)
        })?;
    account_id.validate().map_err(|error| {
        DatabaseInconsistencyError::on("principal_did_bindings")
            .column("account_id")
            .row(id)
            .source(error)
    })?;
    let binding_receipt: arkret_models_identity::AccountBindingReceipt =
        serde_json::from_value(row.binding_receipt).map_err(|error| {
            DatabaseInconsistencyError::on("principal_did_bindings")
                .column("binding_receipt")
                .row(id)
                .source(error)
        })?;
    binding_receipt.validate_shape().map_err(|error| {
        DatabaseInconsistencyError::on("principal_did_bindings")
            .column("binding_receipt")
            .row(id)
            .source(error)
    })?;
    let verified_did = arkret_identifiers::Did::new(row.verified_did).map_err(|error| {
        DatabaseInconsistencyError::on("principal_did_bindings")
            .column("verified_did")
            .row(id)
            .source(error)
    })?;
    if arkret_identifiers::project_did_to_core_id(&verified_did)
        .map_or(true, |projected| projected != row.principal_id)
    {
        return Err(DatabaseInconsistencyError::on("principal_did_bindings")
            .column("verified_did")
            .row(id)
            .into());
    }
    Ok(PrincipalDidBinding {
        id,
        user_id: Ulid::from(row.user_id),
        audience_id: row.audience_id,
        principal_id: row.principal_id,
        key_log_head,
        verified_did,
        verified_version_id: row.verified_version_id,
        binding_receipt,
        accepted_id: row.accepted_id,
        binding_revision: u64::try_from(row.binding_revision).map_err(|error| {
            DatabaseInconsistencyError::on("principal_did_bindings")
                .column("binding_revision")
                .row(id)
                .source(error)
        })?,
        binding_receipt_digest: arkret_identifiers::Hash::new(row.binding_receipt_digest).map_err(
            |error| {
                DatabaseInconsistencyError::on("principal_did_bindings")
                    .column("binding_receipt_digest")
                    .row(id)
                    .source(error)
            },
        )?,
        account_id,
        principal_control_realm_id: arkret_identifiers::RealmId::new(
            row.principal_control_realm_id,
        )
        .map_err(|error| {
            DatabaseInconsistencyError::on("principal_did_bindings")
                .column("principal_control_realm_id")
                .row(id)
                .source(error)
        })?,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

#[derive(Debug, Queryable, Selectable)]
#[diesel(table_name = principal_did_owners)]
struct PrincipalDidOwnerLookup {
    id: Uuid,
    user_id: Uuid,
    key_log_head: String,
}

#[derive(Insertable)]
#[diesel(table_name = principal_did_owners)]
struct NewPrincipalDidOwner {
    id: Uuid,
    user_id: Uuid,
    principal_id: arkret_identifiers::DidCoreId,
    key_log_head: String,
    created_at: Timestamp,
    updated_at: Timestamp,
}

#[derive(Insertable)]
#[diesel(table_name = principal_did_bindings)]
struct NewPrincipalDidBinding {
    id: Uuid,
    principal_did_owner_id: Uuid,
    user_id: Uuid,
    audience_id: arkret_identifiers::DidCoreId,
    verified_did: String,
    verified_version_id: String,
    binding_receipt: serde_json::Value,
    accepted_id: arkret_identifiers::DidCoreId,
    binding_revision: i64,
    binding_receipt_digest: String,
    account_id: serde_json::Value,
    principal_control_realm_id: String,
    created_at: Timestamp,
    updated_at: Timestamp,
}

#[async_trait]
impl<P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PrincipalDidRepository for PgPrincipalDidRepository<'_, P>
{
    type Error = DatabaseError;

    async fn list_for_users_and_audience(
        &mut self,
        users: &[Ulid],
        audience_id: &str,
    ) -> Result<Vec<PrincipalDidBinding>, Self::Error> {
        if users.is_empty() {
            return Ok(Vec::new());
        }
        let rows = principal_did_bindings::table
            .inner_join(principal_did_owners::table)
            .filter(principal_did_bindings::user_id.eq_any(users.iter().copied().map(Uuid::from)))
            .filter(principal_did_bindings::audience_id.eq(audience_id))
            .select(PrincipalDidJoinedRow::as_select())
            .load::<PrincipalDidJoinedRow>(self.conn)
            .await?;
        rows.into_iter().map(binding_from_row).collect()
    }

    async fn get_for_user_and_audience(
        &mut self,
        user: &User,
        audience_id: &str,
    ) -> Result<Option<PrincipalDidBinding>, Self::Error> {
        self.binding_query_for_user_and_audience(Uuid::from(user.id), audience_id)
            .await
    }

    async fn get_by_principal_id(
        &mut self,
        principal_id: &str,
    ) -> Result<Option<PrincipalDidBinding>, Self::Error> {
        let row = principal_did_bindings::table
            .inner_join(principal_did_owners::table)
            .filter(principal_did_owners::principal_id.eq(principal_id))
            .order(principal_did_bindings::created_at.asc())
            .select(PrincipalDidJoinedRow::as_select())
            .first::<PrincipalDidJoinedRow>(self.conn)
            .await
            .optional()?;
        row.map(binding_from_row).transpose()
    }

    async fn get_by_principal_id_and_audience(
        &mut self,
        principal_id: &str,
        audience_id: &str,
    ) -> Result<Option<PrincipalDidBinding>, Self::Error> {
        let row = principal_did_bindings::table
            .inner_join(principal_did_owners::table)
            .filter(principal_did_owners::principal_id.eq(principal_id))
            .filter(principal_did_bindings::audience_id.eq(audience_id))
            .select(PrincipalDidJoinedRow::as_select())
            .first::<PrincipalDidJoinedRow>(self.conn)
            .await
            .optional()?;
        row.map(binding_from_row).transpose()
    }

    async fn get_by_principal_id_and_audience_for_gate(
        &mut self,
        principal_id: &str,
        audience_id: &str,
    ) -> Result<Option<PrincipalDidBinding>, Self::Error> {
        let row = principal_did_bindings::table
            .inner_join(principal_did_owners::table)
            .filter(principal_did_owners::principal_id.eq(principal_id))
            .filter(principal_did_bindings::audience_id.eq(audience_id))
            .select(PrincipalDidJoinedRow::as_select())
            .for_update()
            .first::<PrincipalDidJoinedRow>(self.conn)
            .await
            .optional()?;
        row.map(binding_from_row).transpose()
    }

    async fn add_verified(
        &mut self,
        rng: &mut (dyn RngCore + Send),
        clock: &dyn Clock,
        user: &User,
        input: VerifiedPrincipalDidBindingInput,
    ) -> Result<PrincipalDidBinding, Self::Error> {
        let VerifiedPrincipalDidBindingInput {
            audience_id,
            principal_id,
            key_log_head,
            verified_did,
            verified_version_id,
            binding_receipt,
            accepted_id,
            binding_revision,
            binding_receipt_digest,
            account_id,
            principal_control_realm_id,
        } = input;
        account_id
            .validate()
            .map_err(|_| DatabaseError::invalid_operation())?;
        let projected = arkret_identifiers::project_did_to_core_id(&verified_did);
        let resolution_snapshot_is_valid = projected
            .is_ok_and(|projected| projected == principal_id)
            && !verified_version_id.trim().is_empty()
            && binding_receipt.validate_shape().is_ok()
            && binding_receipt.principal_id == principal_id
            && binding_receipt.did == verified_did
            && binding_receipt.did_version_id == verified_version_id;
        if !resolution_snapshot_is_valid
            || binding_revision < 1
            || accepted_id != audience_id
            || account_id.principal_id != principal_id
            || account_id.station_id != accepted_id
        {
            return Err(DatabaseError::invalid_operation());
        }

        if let Some(binding) = self
            .binding_query_for_user_and_audience(Uuid::from(user.id), audience_id.as_str())
            .await?
            && (binding.principal_id != principal_id || binding.account_id != account_id)
        {
            return Err(DatabaseError::invalid_operation());
        }

        let now = clock.now();
        let owner_id = new_id(now, rng);
        let owner_row = NewPrincipalDidOwner {
            id: Uuid::from(owner_id),
            user_id: Uuid::from(user.id),
            principal_id: principal_id.clone(),
            key_log_head: key_log_head.to_string(),
            created_at: now,
            updated_at: now,
        };
        diesel::insert_into(principal_did_owners::table)
            .values(owner_row)
            .on_conflict(principal_did_owners::principal_id)
            .do_nothing()
            .execute(self.conn)
            .await?;

        let owner = principal_did_owners::table
            .filter(principal_did_owners::principal_id.eq(&principal_id))
            .select(PrincipalDidOwnerLookup::as_select())
            .first::<PrincipalDidOwnerLookup>(self.conn)
            .await?;
        if owner.user_id != Uuid::from(user.id) {
            return Err(DatabaseError::invalid_operation());
        }

        if owner.key_log_head != key_log_head.to_string() {
            diesel::update(
                principal_did_owners::table.filter(principal_did_owners::id.eq(owner.id)),
            )
            .set((
                principal_did_owners::key_log_head.eq(key_log_head.to_string()),
                principal_did_owners::updated_at.eq(now),
            ))
            .execute(self.conn)
            .await?;
        }

        let binding_row = NewPrincipalDidBinding {
            id: Uuid::from(new_id(now, rng)),
            principal_did_owner_id: owner.id,
            user_id: Uuid::from(user.id),
            audience_id: audience_id.clone(),
            verified_did: verified_did.to_string(),
            verified_version_id: verified_version_id.clone(),
            binding_receipt: serde_json::to_value(&binding_receipt)?,
            accepted_id: accepted_id.clone(),
            binding_revision: i64::try_from(binding_revision)?,
            binding_receipt_digest: binding_receipt_digest.to_string(),
            account_id: serde_json::to_value(&account_id)?,
            principal_control_realm_id: principal_control_realm_id.to_string(),
            created_at: now,
            updated_at: now,
        };
        diesel::insert_into(principal_did_bindings::table)
            .values(binding_row)
            .on_conflict((
                principal_did_bindings::principal_did_owner_id,
                principal_did_bindings::audience_id,
            ))
            .do_update()
            .set((
                principal_did_bindings::verified_did.eq(verified_did.to_string()),
                principal_did_bindings::verified_version_id.eq(verified_version_id),
                principal_did_bindings::binding_receipt.eq(serde_json::to_value(&binding_receipt)?),
                principal_did_bindings::accepted_id.eq(&accepted_id),
                principal_did_bindings::binding_revision.eq(i64::try_from(binding_revision)?),
                principal_did_bindings::binding_receipt_digest
                    .eq(binding_receipt_digest.to_string()),
                principal_did_bindings::account_id.eq(serde_json::to_value(&account_id)?),
                principal_did_bindings::principal_control_realm_id
                    .eq(principal_control_realm_id.to_string()),
                principal_did_bindings::updated_at.eq(now),
            ))
            .execute(self.conn)
            .await?;

        let binding = self
            .binding_query_for_user_and_audience(Uuid::from(user.id), audience_id.as_str())
            .await?
            .ok_or_else(DatabaseError::invalid_operation)?;
        if binding.principal_id != principal_id {
            return Err(DatabaseError::invalid_operation());
        }
        Ok(binding)
    }

    async fn remove_for_user_and_core(
        &mut self,
        user: &User,
        principal_id: &str,
    ) -> Result<(), Self::Error> {
        let rows = diesel::delete(
            principal_did_owners::table
                .filter(principal_did_owners::user_id.eq(Uuid::from(user.id)))
                .filter(principal_did_owners::principal_id.eq(principal_id)),
        )
        .execute(self.conn)
        .await?;
        DatabaseError::ensure_affected_rows_usize(rows, 1)
    }
}
