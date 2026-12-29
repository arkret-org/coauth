//! PostgreSQL implementation of the self-service erasure intent repository
//! (`ak.gate.account.erasure_request.command.create.v1`, account-lifecycle.md §8.1).

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::erasure_request::{
    ErasurePageHandle, NewUserErasureRequest, UserErasureRequest, UserErasureRequestRepository,
};
use diesel::prelude::*;
use horme::{OptionalExtension, RunQueryDsl};
use ulid::Ulid;

use crate::DatabaseError;
use crate::schema::{erasure_page_handles, user_erasure_requests};

/// PostgreSQL implementation of [`UserErasureRequestRepository`].
pub struct PgUserErasureRequestRepository<'c, P = diesel_async::AsyncPgConnection> {
    conn: &'c mut P,
    protection: &'c crate::session_grant_protection::GrantProtection,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgUserErasureRequestRepository<'c, P>
{
    /// Construct from an active PostgreSQL connection.
    #[must_use]
    pub(crate) fn new(
        conn: &'c mut P,
        protection: &'c crate::session_grant_protection::GrantProtection,
    ) -> Self {
        Self { conn, protection }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = user_erasure_requests)]
struct UserErasureRequestRow {
    request_id: String,
    user_id: uuid::Uuid,
    request_digest: String,
    canonical_outcome: Vec<u8>,
    recorded_at: Timestamp,
    withdrawal_window_ends_at: Option<Timestamp>,
    record_issued_at: Option<Timestamp>,
    account_status_record_id: Option<String>,
}

impl From<UserErasureRequestRow> for UserErasureRequest {
    fn from(value: UserErasureRequestRow) -> Self {
        Self {
            request_id: value.request_id,
            user_id: value.user_id.into(),
            request_digest: value.request_digest,
            canonical_outcome: value.canonical_outcome,
            recorded_at: value.recorded_at,
            withdrawal_window_ends_at: value.withdrawal_window_ends_at,
            record_issued_at: value.record_issued_at,
            account_status_record_id: value.account_status_record_id,
        }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = erasure_page_handles)]
struct PageHandleRow {
    handle: String,
    request_id: String,
    binding_digest: Vec<u8>,
    snapshot_digest: Vec<u8>,
    item_offset: i64,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

impl From<PageHandleRow> for ErasurePageHandle {
    fn from(row: PageHandleRow) -> Self {
        Self {
            handle: row.handle,
            request_id: row.request_id,
            binding_digest: row.binding_digest,
            snapshot_digest: row.snapshot_digest,
            item_offset: row.item_offset,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
        }
    }
}

#[derive(Insertable)]
#[diesel(table_name = user_erasure_requests)]
struct InsertableUserErasureRequest {
    request_id: String,
    user_id: uuid::Uuid,
    request_digest: String,
    canonical_outcome: Vec<u8>,
    recorded_at: Timestamp,
    withdrawal_window_ends_at: Option<Timestamp>,
}

#[async_trait]
impl<P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    UserErasureRequestRepository for PgUserErasureRequestRepository<'_, P>
{
    type Error = DatabaseError;

    #[tracing::instrument(name = "db.user_erasure_request.lookup", skip_all, err)]
    async fn lookup(
        &mut self,
        request_id: &str,
    ) -> Result<Option<UserErasureRequest>, Self::Error> {
        user_erasure_requests::table
            .filter(user_erasure_requests::request_id.eq(request_id))
            .select(UserErasureRequestRow::as_select())
            .first(self.conn)
            .await
            .optional()?
            .map(|mut row| {
                row.canonical_outcome = self.protection.open(
                    row.user_id,
                    &format!("erasure/{}", row.request_id),
                    &row.canonical_outcome,
                )?;
                Ok(row.into())
            })
            .transpose()
    }

    #[tracing::instrument(name = "db.user_erasure_request.lookup_page_handle", skip_all)]
    async fn lookup_page_handle(
        &mut self,
        handle: &str,
    ) -> Result<Option<ErasurePageHandle>, Self::Error> {
        erasure_page_handles::table
            .find(handle)
            .select(PageHandleRow::as_select())
            .first(self.conn)
            .await
            .optional()
            .map(|row| row.map(Into::into))
            .map_err(Into::into)
    }

    #[tracing::instrument(name = "db.user_erasure_request.insert_page_handle", skip_all)]
    async fn insert_page_handle(&mut self, page: ErasurePageHandle) -> Result<(), Self::Error> {
        use diesel::sql_types::{BigInt, Bytea, Text, Timestamptz};
        // PostgreSQL timestamps have microsecond precision. Reject any extra
        // digits before conversion rather than silently rounding an issuance.
        if arkret_canonical::normalize_timestamp_canonical(page.issued_at) != page.issued_at
            || arkret_canonical::normalize_timestamp_canonical(page.expires_at) != page.expires_at
            || !(22..=256).contains(&page.handle.len())
            || !arkret_canonical::base64url_decode(&page.handle).is_ok_and(|raw| raw.len() >= 16)
        {
            return Err(DatabaseError::InvalidOperation { source: None });
        }
        // GC participates in the same statement as the fresh issuance. No
        // cleanup on reads or collisions. Locked rows can wait for a later pass.
        diesel::sql_query(
            "WITH fresh AS (
                INSERT INTO erasure_page_handles
                    (handle,request_id,binding_digest,snapshot_digest,item_offset,issued_at,expires_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7)
                RETURNING issued_at
            ), expired AS (
                SELECT handle FROM erasure_page_handles
                WHERE expires_at <= (SELECT issued_at FROM fresh)
                ORDER BY expires_at,handle LIMIT 128 FOR UPDATE SKIP LOCKED
            )
            DELETE FROM erasure_page_handles h USING expired e WHERE h.handle=e.handle"
        )
        .bind::<Text,_>(&page.handle)
        .bind::<Text,_>(&page.request_id)
        .bind::<Bytea,_>(&page.binding_digest)
        .bind::<Bytea,_>(&page.snapshot_digest)
        .bind::<BigInt,_>(page.item_offset)
        .bind::<Timestamptz,_>(page.issued_at)
        .bind::<Timestamptz,_>(page.expires_at)
        .execute(self.conn)
        .await?;
        Ok(())
    }

    #[tracing::instrument(name = "db.user_erasure_request.lookup_by_status", skip_all, err)]
    async fn lookup_by_status(
        &mut self,
        record_id: &str,
    ) -> Result<Option<UserErasureRequest>, Self::Error> {
        user_erasure_requests::table
            .filter(user_erasure_requests::account_status_record_id.eq(record_id))
            .select(UserErasureRequestRow::as_select())
            .first(self.conn)
            .await
            .optional()?
            .map(|mut row| {
                row.canonical_outcome = self.protection.open(
                    row.user_id,
                    &format!("erasure/{}", row.request_id),
                    &row.canonical_outcome,
                )?;
                Ok(row.into())
            })
            .transpose()
    }

    #[tracing::instrument(name = "db.user_erasure_request.find_live_for_user", skip_all, err)]
    async fn find_live_for_user(
        &mut self,
        user_id: Ulid,
    ) -> Result<Option<UserErasureRequest>, Self::Error> {
        user_erasure_requests::table
            .filter(user_erasure_requests::user_id.eq(uuid::Uuid::from(user_id)))
            .filter(user_erasure_requests::record_issued_at.is_null())
            .select(UserErasureRequestRow::as_select())
            .first(self.conn)
            .await
            .optional()?
            .map(|mut row| {
                row.canonical_outcome = self.protection.open(
                    row.user_id,
                    &format!("erasure/{}", row.request_id),
                    &row.canonical_outcome,
                )?;
                Ok(row.into())
            })
            .transpose()
    }

    #[tracing::instrument(name = "db.user_erasure_request.insert", skip_all, err)]
    async fn insert(&mut self, parameters: NewUserErasureRequest) -> Result<bool, Self::Error> {
        let sealed = self.protection.seal(
            parameters.user_id.into(),
            &format!("erasure/{}", parameters.request_id),
            &parameters.canonical_outcome,
        )?;
        let row = InsertableUserErasureRequest {
            request_id: parameters.request_id,
            user_id: parameters.user_id.into(),
            request_digest: parameters.request_digest,
            canonical_outcome: sealed.into_bytes(),
            recorded_at: parameters.recorded_at,
            withdrawal_window_ends_at: parameters.withdrawal_window_ends_at,
        };
        let inserted = diesel::insert_into(user_erasure_requests::table)
            .values(row)
            .on_conflict_do_nothing()
            .execute(self.conn)
            .await?;
        Ok(inserted == 1)
    }

    #[tracing::instrument(name = "db.user_erasure_request.mark_record_issued", skip_all, err)]
    async fn mark_record_issued(
        &mut self,
        request_id: &str,
        account_status_record_id: &str,
        issued_at: Timestamp,
    ) -> Result<bool, Self::Error> {
        let updated = diesel::update(
            user_erasure_requests::table
                .filter(user_erasure_requests::request_id.eq(request_id))
                .filter(user_erasure_requests::record_issued_at.is_null()),
        )
        .set((
            user_erasure_requests::record_issued_at.eq(issued_at),
            user_erasure_requests::account_status_record_id.eq(account_status_record_id),
        ))
        .execute(self.conn)
        .await?;
        Ok(updated == 1)
    }
}

#[cfg(test)]
mod tests {
    use coauth_data::user::UserRepository as _;
    use coauth_data::{Clock as _, RepositoryAccess as _, RepositoryFactory as _};
    use jiff::SignedDuration;
    use rand_core::SeedableRng as _;

    use super::*;

    async fn seed(pool: &crate::test_utils::TestDatabase) -> ErasurePageHandle {
        let factory = crate::PgRepositoryFactory::new((**pool).clone())
            .with_grant_encrypter(&coauth_keyring::Encrypter::new(&[31; 32]));
        let mut repo = factory.create().await.unwrap();
        let clock = coauth_data::clock::SystemClock::default();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(1508);
        let user = repo
            .user()
            .add(&mut rng, &clock, "erasure-page-holder".to_owned())
            .await
            .unwrap();
        let issued_at = arkret_canonical::normalize_timestamp_canonical(clock.now());
        let request_id = "ak:request:00000000-0000-7000-8000-000000001508".to_owned();
        assert!(
            repo.user_erasure_request()
                .insert(NewUserErasureRequest {
                    request_id: request_id.clone(),
                    user_id: user.id,
                    request_digest: format!("sha256:{}", "1".repeat(64)),
                    canonical_outcome: b"{}".to_vec(),
                    recorded_at: issued_at,
                    withdrawal_window_ends_at: None,
                })
                .await
                .unwrap()
        );
        let retained = repo
            .user_erasure_request()
            .lookup(&request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.canonical_outcome, b"{}");
        repo.save().await.unwrap();
        ErasurePageHandle {
            handle: arkret_canonical::base64url_encode([1u8; 32]),
            request_id,
            binding_digest: vec![2; 32],
            snapshot_digest: vec![3; 32],
            item_offset: 128,
            issued_at,
            expires_at: issued_at + SignedDuration::from_secs(604_800),
        }
    }

    #[tokio::test]
    async fn erasure_page_handle_survives_reopen_and_collisions_never_rebind() {
        let Some(pool) = crate::test_utils::setup_test_pool().await else {
            return;
        };
        let page = seed(&pool).await;
        let factory = crate::PgRepositoryFactory::new((*pool).clone());
        let mut repo = factory.create().await.unwrap();
        repo.user_erasure_request()
            .insert_page_handle(page.clone())
            .await
            .unwrap();
        repo.save().await.unwrap();
        let mut changed = page.clone();
        changed.binding_digest[0] ^= 1;
        changed.snapshot_digest[0] ^= 1;
        changed.item_offset += 1;
        changed.expires_at -= SignedDuration::from_millis(1);
        for duplicate in [page.clone(), changed] {
            let mut repo = factory.create().await.unwrap();
            assert!(
                repo.user_erasure_request()
                    .insert_page_handle(duplicate)
                    .await
                    .is_err()
            );
            repo.cancel().await.unwrap();
        }
        let mut repo = factory.create().await.unwrap();
        assert_eq!(
            repo.user_erasure_request()
                .lookup_page_handle(&page.handle)
                .await
                .unwrap(),
            Some(page.clone())
        );
        assert!(
            repo.user_erasure_request()
                .lookup_page_handle(&arkret_canonical::base64url_encode([4u8; 32]))
                .await
                .unwrap()
                .is_none()
        );
        repo.cancel().await.unwrap();
    }

    #[tokio::test]
    async fn erasure_page_handle_rejects_invalid_issuance_and_gc_obeys_exact_expiry() {
        let Some(pool) = crate::test_utils::setup_test_pool().await else {
            return;
        };
        let page = seed(&pool).await;
        let factory = crate::PgRepositoryFactory::new((*pool).clone());
        for invalid in [
            ErasurePageHandle {
                handle: "a".repeat(21),
                ..page.clone()
            },
            ErasurePageHandle {
                handle: "a".repeat(257),
                ..page.clone()
            },
            ErasurePageHandle {
                handle: "+".repeat(32),
                ..page.clone()
            },
            ErasurePageHandle {
                request_id: "missing".into(),
                ..page.clone()
            },
            ErasurePageHandle {
                binding_digest: vec![1; 31],
                ..page.clone()
            },
            ErasurePageHandle {
                snapshot_digest: vec![1; 33],
                ..page.clone()
            },
            ErasurePageHandle {
                item_offset: 0,
                ..page.clone()
            },
            ErasurePageHandle {
                issued_at: page.expires_at,
                ..page.clone()
            },
            ErasurePageHandle {
                issued_at: page.issued_at + SignedDuration::from_micros(1),
                ..page.clone()
            },
            ErasurePageHandle {
                expires_at: page.expires_at + SignedDuration::from_millis(1),
                ..page.clone()
            },
        ] {
            let mut repo = factory.create().await.unwrap();
            assert!(
                repo.user_erasure_request()
                    .insert_page_handle(invalid)
                    .await
                    .is_err()
            );
            repo.cancel().await.unwrap();
        }
        let mut repo = factory.create().await.unwrap();
        let expiring = ErasurePageHandle {
            handle: arkret_canonical::base64url_encode([5u8; 16]),
            expires_at: page.issued_at + SignedDuration::from_millis(1),
            ..page.clone()
        };
        repo.user_erasure_request()
            .insert_page_handle(expiring.clone())
            .await
            .unwrap();
        repo.user_erasure_request()
            .insert_page_handle(page.clone())
            .await
            .unwrap();
        assert_eq!(
            repo.user_erasure_request()
                .lookup_page_handle(&expiring.handle)
                .await
                .unwrap(),
            Some(expiring.clone())
        );
        repo.user_erasure_request()
            .insert_page_handle(ErasurePageHandle {
                handle: arkret_canonical::base64url_encode([6u8; 32]),
                issued_at: expiring.expires_at,
                ..page.clone()
            })
            .await
            .unwrap();
        repo.save().await.unwrap();
        let mut repo = factory.create().await.unwrap();
        assert!(
            repo.user_erasure_request()
                .lookup_page_handle(&expiring.handle)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            repo.user_erasure_request()
                .lookup_page_handle(&page.handle)
                .await
                .unwrap(),
            Some(page.clone())
        );
        repo.cancel().await.unwrap();
    }
}
