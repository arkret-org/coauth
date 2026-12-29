//! PostgreSQL implementation of the DPoP proof replay repository.

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::dpop_replay::{DpopReplayRepository, NewDpopJtiReplay};
use diesel::prelude::*;
use horme::RunQueryDsl;

use crate::DatabaseError;
use crate::schema::dpop_jti_replay;

/// PostgreSQL implementation of [`DpopReplayRepository`].
pub struct PgDpopReplayRepository<'c, P = diesel_async::AsyncPgConnection> {
    conn: &'c mut P,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgDpopReplayRepository<'c, P>
{
    /// Construct from an active PostgreSQL connection.
    #[must_use]
    pub fn new(conn: &'c mut P) -> Self {
        Self { conn }
    }
}

#[derive(Insertable)]
#[diesel(table_name = dpop_jti_replay)]
struct InsertableDpopJtiReplay {
    jti_digest: String,
    seen_at: Timestamp,
    expires_at: Timestamp,
    created_at: Timestamp,
}

#[async_trait]
impl<P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    DpopReplayRepository for PgDpopReplayRepository<'_, P>
{
    type Error = DatabaseError;

    #[tracing::instrument(name = "db.dpop_replay.consume_jti", skip_all, err)]
    async fn consume_jti(&mut self, parameters: NewDpopJtiReplay) -> Result<bool, Self::Error> {
        let row = InsertableDpopJtiReplay {
            jti_digest: parameters.jti_digest,
            seen_at: parameters.seen_at,
            expires_at: parameters.expires_at,
            created_at: parameters.seen_at,
        };

        use diesel::query_dsl::methods::FilterDsl as _;
        let inserted = diesel::insert_into(dpop_jti_replay::table)
            .values(&row)
            .on_conflict(dpop_jti_replay::jti_digest)
            .do_update()
            .set((
                dpop_jti_replay::seen_at.eq(row.seen_at),
                dpop_jti_replay::expires_at.eq(row.expires_at),
                dpop_jti_replay::created_at.eq(row.created_at),
            ))
            .filter(dpop_jti_replay::expires_at.le(row.seen_at))
            .execute(self.conn)
            .await?;

        Ok(inserted == 1)
    }

    async fn prune_expired(&mut self, now: Timestamp, limit: u32) -> Result<usize, Self::Error> {
        // ctid is used only within this statement, while the selected rows
        // are locked. Busy rows can be revisited by a later sweep.
        Ok(diesel::sql_query(
            "DELETE FROM dpop_jti_replay WHERE ctid IN (
                SELECT ctid FROM dpop_jti_replay
                WHERE expires_at <= $1 ORDER BY expires_at
                LIMIT $2 FOR UPDATE SKIP LOCKED
            )",
        )
        .bind::<diesel::sql_types::Timestamptz, _>(now)
        .bind::<diesel::sql_types::BigInt, _>(i64::from(limit))
        .execute(self.conn)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use coauth_data::{RepositoryAccess as _, RepositoryFactory as _};

    use super::*;

    #[tokio::test]
    async fn batches_skip_locked_rows_and_preserve_live_proofs() {
        let Some(pool) = crate::test_utils::setup_test_pool().await else {
            return;
        };
        let factory = crate::PgRepositoryFactory::new(pool.clone());
        let now = Timestamp::now();
        let proof = |id: i64| NewDpopJtiReplay {
            jti_digest: format!("batch-{id}"),
            seen_at: now - jiff::SignedDuration::from_secs(10),
            expires_at: now + jiff::SignedDuration::from_secs(id),
        };
        let mut seed = factory.create().await.unwrap();
        for id in -2..=1 {
            assert!(seed.dpop_replay().consume_jti(proof(id)).await.unwrap());
        }
        seed.save().await.unwrap();
        let mut locked = factory.create().await.unwrap();
        assert_eq!(locked.dpop_replay().prune_expired(now, 1).await.unwrap(), 1);
        let mut batch = factory.create().await.unwrap();
        assert_eq!(batch.dpop_replay().prune_expired(now, 5).await.unwrap(), 2);
        batch.save().await.unwrap();
        locked.cancel().await.unwrap();
        let mut check = factory.create().await.unwrap();
        assert_eq!(check.dpop_replay().prune_expired(now, 1).await.unwrap(), 1);
        assert_eq!(check.dpop_replay().prune_expired(now, 1).await.unwrap(), 0);
        assert!(!check.dpop_replay().consume_jti(proof(1)).await.unwrap());
        check.cancel().await.unwrap();
    }
}
