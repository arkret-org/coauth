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

    async fn prune_expired(&mut self, now: Timestamp) -> Result<usize, Self::Error> {
        Ok(diesel::delete(diesel::QueryDsl::filter(
            dpop_jti_replay::table,
            dpop_jti_replay::expires_at.le(now),
        ))
        .execute(self.conn)
        .await?)
    }
}
