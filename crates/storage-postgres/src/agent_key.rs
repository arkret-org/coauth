//! PostgreSQL implementation of the agent-key-proof
//! replay repository.

use arkret_canonical::Timestamp;
use async_trait::async_trait;
use coauth_data::agent_key::{AgentSessionProofReplayRepository, NewAgentSessionProofReplay};
use coauth_data::{Clock, new_id};
use diesel::prelude::*;
use horme::RunQueryDsl;
use rand_core::RngCore;
use uuid::Uuid;

use crate::DatabaseError;
use crate::schema::agent_session_proof_replay;

/// PostgreSQL implementation of [`AgentSessionProofReplayRepository`].
pub struct PgAgentSessionProofReplayRepository<'c, P = diesel_async::AsyncPgConnection> {
    conn: &'c mut P,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgAgentSessionProofReplayRepository<'c, P>
{
    /// Construct from an active PostgreSQL connection.
    #[must_use]
    pub fn new(conn: &'c mut P) -> Self {
        Self { conn }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use coauth_data::clock::MockClock;
    use coauth_data::{RepositoryAccess as _, RepositoryFactory as _};
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng;

    use super::*;
    use crate::PgRepositoryFactory;

    fn unique_label(name: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time is after unix epoch")
            .as_nanos();
        format!("{name}-{nanos}")
    }

    fn proof_replay(label: &str, clock: &dyn Clock) -> NewAgentSessionProofReplay {
        let now = clock.now();
        NewAgentSessionProofReplay {
            agent_id: format!("ak:did_core:web:{label}-agent.example"),
            authorization_ref: format!("authorization-{label}"),
            verification_method: format!("did:web:{label}-agent.example#runtime-key-1"),
            challenge: format!("challenge-{label}"),
            request_canonical_digest: format!("sha256:{}", "1".repeat(64)),
            audience_id: "ak:did_core:web:arkret.example".to_owned(),
            proof_expires_at: now + jiff::SignedDuration::from_mins(5),
            prune_after: now + jiff::SignedDuration::from_mins(10),
        }
    }

    #[tokio::test]
    async fn proof_challenge_consumption_rejects_replay() {
        let Some(pool) = crate::test_utils::setup_test_pool().await else {
            return;
        };
        let mut repo = PgRepositoryFactory::new(pool.clone())
            .create()
            .await
            .unwrap();
        let clock = MockClock::default();
        let mut rng = ChaChaRng::seed_from_u64(0xa91e);
        let replay = proof_replay(&unique_label("agent-proof-replay"), &clock);

        let first = repo
            .agent_session_proof_replay()
            .consume_proof_challenge(&mut rng, &clock, replay.clone())
            .await
            .unwrap();
        let second = repo
            .agent_session_proof_replay()
            .consume_proof_challenge(&mut rng, &clock, replay.clone())
            .await
            .unwrap();

        assert!(first, "first challenge consumption must win");
        assert!(!second, "replayed challenge must fail closed");
        let horizon = replay.prune_after;
        let mut another_authorization = replay;
        another_authorization
            .authorization_ref
            .push_str("-replacement");
        assert!(
            repo.agent_session_proof_replay()
                .consume_proof_challenge(&mut rng, &clock, another_authorization)
                .await
                .unwrap(),
            "a different authorization has an independent proof identity"
        );

        let mut proofs = repo.agent_session_proof_replay();
        assert_eq!(proofs.prune_expired_replay(horizon, 1).await.unwrap(), 0);
        let later = horizon + jiff::SignedDuration::from_secs(1);
        for remaining in [1, 1, 0] {
            assert_eq!(
                proofs.prune_expired_replay(later, 1).await.unwrap(),
                remaining
            );
        }
        drop(proofs);
        repo.cancel().await.unwrap();
    }
}

#[derive(Insertable)]
#[diesel(table_name = agent_session_proof_replay)]
struct InsertableProofReplay {
    id: Uuid,
    agent_id: String,
    authorization_ref: String,
    verification_method: String,
    challenge: String,
    request_canonical_digest: String,
    audience_id: String,
    consumed_at: Timestamp,
    proof_expires_at: Timestamp,
    prune_after: Timestamp,
    created_at: Timestamp,
}

#[async_trait]
impl<P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    AgentSessionProofReplayRepository for PgAgentSessionProofReplayRepository<'_, P>
{
    type Error = DatabaseError;

    #[tracing::instrument(
        name = "db.agent_session_proof_replay.consume_proof_challenge",
        skip_all,
        err
    )]
    async fn consume_proof_challenge(
        &mut self,
        rng: &mut (dyn RngCore + Send),
        clock: &dyn Clock,
        parameters: NewAgentSessionProofReplay,
    ) -> Result<bool, Self::Error> {
        let now = clock.now();
        let id = new_id(now, rng);
        let row = InsertableProofReplay {
            id: Uuid::from(id),
            agent_id: parameters.agent_id,
            authorization_ref: parameters.authorization_ref,
            verification_method: parameters.verification_method,
            challenge: parameters.challenge,
            request_canonical_digest: parameters.request_canonical_digest,
            audience_id: parameters.audience_id,
            consumed_at: now,
            proof_expires_at: parameters.proof_expires_at,
            prune_after: parameters.prune_after,
            created_at: now,
        };

        // Single-use: a repeated challenge makes the
        // insert a no-op. The first caller inserts one row and wins; a replay
        // inserts zero and loses.
        let inserted = diesel::insert_into(agent_session_proof_replay::table)
            .values(&row)
            .on_conflict_do_nothing()
            .execute(self.conn)
            .await?;

        Ok(inserted == 1)
    }

    #[tracing::instrument(
        name = "db.agent_session_proof_replay.prune_expired_replay",
        skip_all,
        err
    )]
    async fn prune_expired_replay(
        &mut self,
        now: Timestamp,
        limit: u32,
    ) -> Result<usize, Self::Error> {
        // ctid is used only within this statement, while the selected rows
        // are locked. Busy rows can be revisited by a later sweep.
        Ok(diesel::sql_query(
            "DELETE FROM agent_session_proof_replay WHERE ctid IN (
                SELECT ctid FROM agent_session_proof_replay
                WHERE prune_after < $1 ORDER BY prune_after
                LIMIT $2 FOR UPDATE SKIP LOCKED
            )",
        )
        .bind::<diesel::sql_types::Timestamptz, _>(now)
        .bind::<diesel::sql_types::BigInt, _>(i64::from(limit))
        .execute(self.conn)
        .await?)
    }
}
