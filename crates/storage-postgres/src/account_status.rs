//! PostgreSQL Account Authority issuer ledger.

use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use arkret_models_kernel::governance::erasure::AccountErasureAffectedPeerSnapshot;
use async_trait::async_trait;
use coauth_data::{AccountStatusAppendOutcome, AccountStatusLedgerRepository, LocalAccountId};
use diesel::prelude::*;
use horme::{OptionalExtension, RunQueryDsl};

use crate::DatabaseError;
use crate::schema::{account_status_ledger_heads, account_status_records};

/// PostgreSQL-backed Account Authority issuer ledger.
pub struct PgAccountStatusLedgerRepository<'c, P = diesel_async::AsyncPgConnection> {
    conn: &'c mut P,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgAccountStatusLedgerRepository<'c, P>
{
    /// Construct a ledger repository over the caller's active transaction.
    pub fn new(conn: &'c mut P) -> Self {
        Self { conn }
    }

    fn decode(value: serde_json::Value) -> Result<AccountStatusRecord, DatabaseError> {
        let record: AccountStatusRecord = serde_json::from_value(value)?;
        record
            .validate_shape()
            .map_err(DatabaseError::to_invalid_operation)?;
        Ok(record)
    }

    async fn lock_head(
        &mut self,
        authority: &str,
        local_account_id: &str,
    ) -> Result<(), DatabaseError> {
        diesel::insert_into(account_status_ledger_heads::table)
            .values((
                account_status_ledger_heads::account_authority_id.eq(authority),
                account_status_ledger_heads::local_account_id.eq(local_account_id),
            ))
            .on_conflict_do_nothing()
            .execute(self.conn)
            .await?;
        account_status_ledger_heads::table
            .filter(account_status_ledger_heads::account_authority_id.eq(authority))
            .filter(account_status_ledger_heads::local_account_id.eq(local_account_id))
            .select(account_status_ledger_heads::local_account_id)
            .for_update()
            .first::<String>(self.conn)
            .await?;

        Ok(())
    }

    async fn current_locked(
        &mut self,
        authority: &str,
        local_account_id: &str,
    ) -> Result<Option<AccountStatusRecord>, DatabaseError> {
        let value = account_status_records::table
            .filter(account_status_records::account_authority_id.eq(authority))
            .filter(account_status_records::local_account_id.eq(local_account_id))
            .order(account_status_records::status_sequence.desc())
            .select(account_status_records::record)
            .for_update()
            .first::<serde_json::Value>(self.conn)
            .await
            .optional()?;
        value.map(Self::decode).transpose()
    }
}

#[derive(Insertable)]
#[diesel(table_name = account_status_records)]
struct NewRecord {
    account_authority_id: String,
    local_account_id: String,
    status_sequence: i64,
    record_id: String,
    record: serde_json::Value,
    issued_at: arkret_canonical::Timestamp,
}

#[async_trait]
impl<P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    AccountStatusLedgerRepository for PgAccountStatusLedgerRepository<'_, P>
{
    type Error = DatabaseError;

    async fn append(
        &mut self,
        local_account_id: &LocalAccountId,
        record: &AccountStatusRecord,
    ) -> Result<AccountStatusAppendOutcome, Self::Error> {
        record
            .validate_shape()
            .map_err(DatabaseError::to_invalid_operation)?;
        let existing = account_status_records::table
            .filter(account_status_records::record_id.eq(record.account_status_record_id.as_str()))
            .select(account_status_records::record)
            .first::<serde_json::Value>(self.conn)
            .await
            .optional()?;
        if let Some(existing) = existing {
            let existing = Self::decode(existing)?;
            return if existing.account_status_record_id == record.account_status_record_id {
                Ok(AccountStatusAppendOutcome::Duplicate)
            } else {
                Err(DatabaseError::invalid_operation())
            };
        }

        self.lock_head(
            record.account_authority_id.as_str(),
            local_account_id.as_str(),
        )
        .await?;

        let current = self
            .current_locked(
                record.account_authority_id.as_str(),
                local_account_id.as_str(),
            )
            .await?;
        if current
            .as_ref()
            .is_some_and(|head| head.account_status_record_id == record.account_status_record_id)
        {
            return Ok(AccountStatusAppendOutcome::Duplicate);
        }
        let is_next = match &current {
            None => {
                record.status_sequence == 1 && record.previous_account_status_record_id.is_none()
            }
            Some(head) => {
                record.status_sequence == head.status_sequence + 1
                    && record.previous_account_status_record_id.as_ref()
                        == Some(&head.account_status_record_id)
            }
        };
        if !is_next {
            return Ok(AccountStatusAppendOutcome::Conflict {
                current: current.map(Box::new),
            });
        }

        let status_sequence = i64::try_from(record.status_sequence)?;
        diesel::insert_into(account_status_records::table)
            .values(NewRecord {
                account_authority_id: record.account_authority_id.to_string(),
                local_account_id: local_account_id.to_string(),
                status_sequence,
                record_id: record.account_status_record_id.to_string(),
                record: serde_json::to_value(record)?,
                issued_at: record.issued_at,
            })
            .execute(self.conn)
            .await?;
        diesel::update(
            account_status_ledger_heads::table
                .filter(
                    account_status_ledger_heads::account_authority_id
                        .eq(record.account_authority_id.as_str()),
                )
                .filter(
                    account_status_ledger_heads::local_account_id.eq(local_account_id.as_str()),
                ),
        )
        .set((
            account_status_ledger_heads::current_status_sequence.eq(status_sequence),
            account_status_ledger_heads::current_record_id
                .eq(record.account_status_record_id.as_str()),
        ))
        .execute(self.conn)
        .await?;
        Ok(AccountStatusAppendOutcome::Appended)
    }

    async fn quarantine_fork(
        &mut self,
        record: &AccountStatusRecord,
        destination: &arkret_wire::DidCoreId,
        problem: &arkret_wire::Problem,
    ) -> Result<(), Self::Error> {
        use crate::schema::account_status_quarantines as forks;
        if destination != &record.account_id.station_id {
            return Err(DatabaseError::invalid_operation());
        }
        diesel::insert_into(forks::table)
            .values((
                forks::record_id.eq(record.account_status_record_id.as_str()),
                forks::destination_id.eq(destination.as_str()),
                forks::problem.eq(serde_json::to_value(problem)?),
            ))
            .on_conflict_do_nothing()
            .execute(self.conn)
            .await?;
        Ok(())
    }

    async fn retain_receipt(&mut self, receipt: &AccountStatusReceipt) -> Result<(), Self::Error> {
        use crate::schema::account_status_delivery_receipts as deliveries;
        let id = receipt.account_status_record_id.as_str();
        let destination = receipt.receiver_id.as_str();
        let record = account_status_records::table
            .filter(account_status_records::record_id.eq(id))
            .select(account_status_records::record)
            .first::<serde_json::Value>(self.conn)
            .await?;
        receipt
            .validate_for_record(&Self::decode(record)?)
            .map_err(DatabaseError::to_invalid_operation)?;
        let value = serde_json::to_value(receipt)?;
        let affected = diesel::insert_into(deliveries::table)
            .values((
                deliveries::record_id.eq(id),
                deliveries::destination_id.eq(destination),
                deliveries::receipt.eq(&value),
            ))
            .on_conflict((deliveries::record_id, deliveries::destination_id))
            .do_nothing()
            .execute(self.conn)
            .await?;
        if affected == 0 {
            let retained = deliveries::table
                .find((id, destination))
                .select(deliveries::receipt)
                .first::<serde_json::Value>(self.conn)
                .await?;
            if retained != value {
                return Err(DatabaseError::invalid_operation());
            }
        }
        Ok(())
    }

    async fn seal_erasure_peers(
        &mut self,
        snapshot: &AccountErasureAffectedPeerSnapshot,
    ) -> Result<(), Self::Error> {
        use crate::schema::account_status_delivery_receipts as deliveries;
        let manifest = &snapshot.manifest;
        let id = manifest.account_status_record_id.as_str();
        let home = manifest.account_id.station_id.as_str();
        let (receipt, existing) = deliveries::table
            .find((id, home))
            .select((deliveries::receipt, deliveries::affected_peer_snapshot))
            .for_update()
            .first::<(serde_json::Value, Option<serde_json::Value>)>(self.conn)
            .await?;
        let receipt: AccountStatusReceipt = serde_json::from_value(receipt)?;
        let original = account_status_records::table
            .filter(account_status_records::record_id.eq(id))
            .select(account_status_records::record)
            .first::<serde_json::Value>(self.conn)
            .await?;
        let record = Self::decode(original)?;
        receipt
            .validate_for_record(&record)
            .map_err(DatabaseError::to_invalid_operation)?;
        manifest
            .validate_for_record(&record, receipt.accepted_at)
            .map_err(DatabaseError::to_invalid_operation)?;
        snapshot
            .validate()
            .map_err(DatabaseError::to_invalid_operation)?;
        let value = serde_json::to_value(snapshot)?;
        if let Some(existing) = existing {
            return if existing == value {
                Ok(())
            } else {
                Err(DatabaseError::invalid_operation())
            };
        }
        diesel::update(deliveries::table.find((id, home)))
            .set(deliveries::affected_peer_snapshot.eq(Some(value)))
            .execute(self.conn)
            .await?;
        Ok(())
    }

    async fn erasure_peers(
        &mut self,
        record_id: &str,
        home: &str,
    ) -> Result<Option<AccountErasureAffectedPeerSnapshot>, Self::Error> {
        use crate::schema::account_status_delivery_receipts as deliveries;
        let stored = deliveries::table
            .find((record_id, home))
            .select(deliveries::affected_peer_snapshot)
            .first::<Option<serde_json::Value>>(self.conn)
            .await
            .optional()?
            .flatten();
        let Some(stored) = stored else {
            return Ok(None);
        };
        let snapshot: AccountErasureAffectedPeerSnapshot = serde_json::from_value(stored)?;
        snapshot
            .validate()
            .map_err(DatabaseError::to_invalid_operation)?;
        if snapshot.manifest.account_status_record_id.as_str() != record_id
            || snapshot.manifest.account_id.station_id.as_str() != home
        {
            return Err(DatabaseError::invalid_operation());
        }
        Ok(Some(snapshot))
    }

    async fn append_with_issuer_source(
        &mut self,
        local_account_id: &LocalAccountId,
        record: &AccountStatusRecord,
        source: &serde_json::Value,
    ) -> Result<AccountStatusAppendOutcome, Self::Error> {
        if source.get("record_id").and_then(serde_json::Value::as_str)
            != Some(record.account_status_record_id.as_str())
        {
            return Err(DatabaseError::invalid_operation());
        }
        let result = self.append(local_account_id, record).await?;
        match &result {
            AccountStatusAppendOutcome::Appended => {
                let affected = diesel::update(
                    account_status_records::table
                        .filter(
                            account_status_records::account_authority_id
                                .eq(record.account_authority_id.as_str()),
                        )
                        .filter(
                            account_status_records::local_account_id.eq(local_account_id.as_str()),
                        )
                        .filter(
                            account_status_records::record_id
                                .eq(record.account_status_record_id.as_str()),
                        )
                        .filter(account_status_records::issuer_source.is_null()),
                )
                .set(account_status_records::issuer_source.eq(Some(source.clone())))
                .execute(self.conn)
                .await?;
                if affected != 1 {
                    return Err(DatabaseError::invalid_operation());
                }
            }
            AccountStatusAppendOutcome::Duplicate => {
                // Exact replay has to retain the ORIGINAL source, never mint a replacement.
                let held = self
                    .issuer_source(
                        record.account_authority_id.as_str(),
                        local_account_id.as_str(),
                        record.account_status_record_id.as_str(),
                    )
                    .await?;
                if held.as_ref() != Some(source) {
                    return Err(DatabaseError::invalid_operation());
                }
            }
            AccountStatusAppendOutcome::Conflict { .. } => {}
        }
        Ok(result)
    }

    async fn issuer_source(
        &mut self,
        authority: &str,
        local_account_id: &str,
        record_id: &str,
    ) -> Result<Option<serde_json::Value>, Self::Error> {
        let value = account_status_records::table
            .filter(account_status_records::account_authority_id.eq(authority))
            .filter(account_status_records::local_account_id.eq(local_account_id))
            .filter(account_status_records::record_id.eq(record_id))
            .select(account_status_records::issuer_source)
            .first::<Option<serde_json::Value>>(self.conn)
            .await
            .optional()?;
        Ok(value.flatten())
    }

    async fn current(
        &mut self,
        account_authority_id: &str,
        local_account_id: &str,
    ) -> Result<Option<AccountStatusRecord>, Self::Error> {
        self.current_locked(account_authority_id, local_account_id)
            .await
    }

    async fn current_for_gate(
        &mut self,
        account_authority_id: &str,
        local_account_id: &str,
    ) -> Result<Option<AccountStatusRecord>, Self::Error> {
        self.lock_head(account_authority_id, local_account_id)
            .await?;
        self.current_locked(account_authority_id, local_account_id)
            .await
    }

    async fn resolve(
        &mut self,
        account_authority_id: &str,
        local_account_id: &str,
        from_status_sequence: u64,
        limit: u16,
    ) -> Result<Vec<AccountStatusRecord>, Self::Error> {
        let from = i64::try_from(from_status_sequence)?;
        let values = account_status_records::table
            .filter(account_status_records::account_authority_id.eq(account_authority_id))
            .filter(account_status_records::local_account_id.eq(local_account_id))
            .filter(account_status_records::status_sequence.ge(from))
            .order(account_status_records::status_sequence.asc())
            .limit(i64::from(limit))
            .select(account_status_records::record)
            .load::<serde_json::Value>(self.conn)
            .await?;
        values.into_iter().map(Self::decode).collect()
    }
}

#[cfg(test)]
mod tests;
