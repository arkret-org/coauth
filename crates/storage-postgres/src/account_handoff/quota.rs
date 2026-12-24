//! Quota admission on the caller's transaction connection. Callers take the
//! subject/audience lock before checking replays, deciding and recording debits.

use super::*;

#[derive(QueryableByName)]
struct RateWindowRow {
    #[diesel(sql_type = BigInt)]
    count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    oldest_at: Option<Timestamp>,
}

#[derive(QueryableByName)]
struct HolderQuotaWindows {
    #[diesel(sql_type = BigInt)]
    minute_count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    minute_oldest: Option<Timestamp>,
    #[diesel(sql_type = BigInt)]
    hour_count: i64,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    hour_oldest: Option<Timestamp>,
}

impl<'c, P: horme::GetConnection<Connection = diesel_async::AsyncPgConnection> + Sync>
    PgAccountHandoffRepository<'c, P>
{
    pub(super) async fn lock_lease_quota(
        &mut self,
        account_subject: &arkret_identifiers::Hash,
        audience_id: &str,
    ) -> Result<(), DatabaseError> {
        // Serialize the no-row acquisition case as well as renewal. PostgreSQL
        // `text` cannot contain NUL bytes, so use a length-prefixed transcript
        // rather than the protocol-style NUL separator used by some hashes.
        let key = lease_quota_advisory_key(account_subject, audience_id);
        // A PostgreSQL `void` result is not SQL NULL. Select a sentinel row
        // from the volatile lock function instead of testing the result with
        // `IS NULL`, which is always false and trips the debug assertion.
        let lock = diesel::sql_query(
            "SELECT TRUE AS locked \
             FROM pg_advisory_xact_lock(hashtextextended($1, 0))",
        )
        .bind::<Text, _>(key)
        .get_result::<AdvisoryLockRow>(self.conn)
        .await?;
        debug_assert!(lock.locked);
        Ok(())
    }

    pub(super) async fn quota_event_exists(
        &mut self,
        request_id: Uuid,
        action: &str,
    ) -> Result<bool, DatabaseError> {
        Ok(diesel::sql_query(
            "SELECT EXISTS(SELECT 1 FROM identity_creation_rate_limit_events \
             WHERE request_id = $1 AND action = $2) AS present",
        )
        .bind::<SqlUuid, _>(request_id)
        .bind::<Text, _>(action)
        .get_result::<ExistsRow>(self.conn)
        .await?
        .present)
    }

    pub(super) async fn consume_acquisition_quota(
        &mut self,
        request_id: Uuid,
        account_subject: &arkret_identifiers::Hash,
        audience_id: &str,
        holder_jkt: &str,
        now: Timestamp,
    ) -> Result<Option<u64>, DatabaseError> {
        if self.quota_event_exists(request_id, "acquisition").await? {
            return Ok(None);
        }
        let window = diesel::sql_query(
            "SELECT COUNT(*)::bigint AS count, MIN(occurred_at) AS oldest_at \
             FROM identity_creation_rate_limit_events \
             WHERE account_subject = $1 AND audience_id = $2 AND action = 'acquisition' \
             AND occurred_at > $3",
        )
        .bind::<Text, _>(account_subject.as_str())
        .bind::<Text, _>(audience_id)
        .bind::<Timestamptz, _>(now - SignedDuration::from_mins(10))
        .get_result::<RateWindowRow>(self.conn)
        .await?;
        if window.count >= 5 {
            let retry_at = window
                .oldest_at
                .ok_or_else(DatabaseError::invalid_operation)?
                + SignedDuration::from_mins(10);
            return Ok(Some(retry_after_ms(retry_at, now)));
        }
        self.insert_quota_event(
            request_id,
            account_subject,
            audience_id,
            holder_jkt,
            "acquisition",
            now,
        )
        .await?;
        Ok(None)
    }

    pub(super) async fn consume_holder_quota(
        &mut self,
        request_id: Uuid,
        account_subject: &arkret_identifiers::Hash,
        audience_id: &str,
        holder_jkt: &str,
        action: &str,
        now: Timestamp,
    ) -> Result<Option<u64>, DatabaseError> {
        if self.quota_event_exists(request_id, action).await? {
            return Ok(None);
        }
        // Read both open windows under the same lease lock and statement snapshot.
        let minute = SignedDuration::from_mins(1);
        let hour = SignedDuration::from_hours(1);
        let windows = diesel::sql_query(
            "SELECT COUNT(*) FILTER (WHERE occurred_at > $5) AS minute_count, \
                    MIN(occurred_at) FILTER (WHERE occurred_at > $5) AS minute_oldest, \
                    COUNT(*) AS hour_count, MIN(occurred_at) AS hour_oldest \
             FROM identity_creation_rate_limit_events \
             WHERE account_subject = $1 AND audience_id = $2 AND holder_jkt = $3 \
             AND action = $4 AND occurred_at > $6",
        )
        .bind::<Text, _>(account_subject.as_str())
        .bind::<Text, _>(audience_id)
        .bind::<Text, _>(holder_jkt)
        .bind::<Text, _>(action)
        .bind::<Timestamptz, _>(now - minute)
        .bind::<Timestamptz, _>(now - hour)
        .get_result::<HolderQuotaWindows>(self.conn)
        .await?;
        let mut retry_at = None;
        for (count, oldest, duration, limit) in [
            (windows.minute_count, windows.minute_oldest, minute, 1),
            (windows.hour_count, windows.hour_oldest, hour, 12),
        ] {
            if count >= limit {
                retry_at = retry_at.max(oldest.map(|at| at + duration));
            }
        }
        if let Some(retry_at) = retry_at {
            return Ok(Some(retry_after_ms(retry_at, now)));
        }
        self.insert_quota_event(
            request_id,
            account_subject,
            audience_id,
            holder_jkt,
            action,
            now,
        )
        .await?;
        Ok(None)
    }

    async fn insert_quota_event(
        &mut self,
        request_id: Uuid,
        account_subject: &arkret_identifiers::Hash,
        audience_id: &str,
        holder_jkt: &str,
        action: &str,
        now: Timestamp,
    ) -> Result<(), DatabaseError> {
        diesel::sql_query(
            "INSERT INTO identity_creation_rate_limit_events \
             (request_id, account_subject, audience_id, holder_jkt, action, occurred_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (request_id, action) DO NOTHING",
        )
        .bind::<SqlUuid, _>(request_id)
        .bind::<Text, _>(account_subject.as_str())
        .bind::<Text, _>(audience_id)
        .bind::<Text, _>(holder_jkt)
        .bind::<Text, _>(action)
        .bind::<Timestamptz, _>(now)
        .execute(self.conn)
        .await?;
        Ok(())
    }
}

pub(super) fn lease_quota_advisory_key(
    account_subject: &arkret_identifiers::Hash,
    audience_id: &str,
) -> String {
    let account_subject = account_subject.as_str();
    format!("{}:{account_subject}{audience_id}", account_subject.len())
}
