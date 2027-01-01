use diesel_async::SimpleAsyncConnection;

use super::*;

#[tokio::test]
async fn cleanup_protects_every_replay_reference_before_limiting_a_batch() {
    let Some(pool) = crate::test_utils::setup_test_pool().await else {
        return;
    };
    let mut conn = pool.get().await.unwrap();
    // Only the projected columns matter. Use a transaction-local fixture to
    // exercise equal expiries and a long protected prefix without issuing grants.
    conn.batch_execute(
        "BEGIN;
         CREATE TEMP TABLE oauth_session_grants (
             id uuid PRIMARY KEY, grant_id uuid NOT NULL, expires_at timestamptz NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE oauth_session_grant_operations (
             target_session_grant_id uuid, result_grant_id uuid, affected_grant_ids uuid[],
             retained_until timestamptz NOT NULL, state text NOT NULL
         ) ON COMMIT DROP;",
    )
    .await
    .unwrap();
    let protection = GrantProtection::default();
    let cutoff: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let mut repo = PgOAuthSessionGrantRepository::new(&mut *conn, &protection);
    assert_eq!(
        repo.cleanup_expired(None, cutoff, 1000).await.unwrap(),
        (0, None)
    );
    conn.batch_execute(
        "INSERT INTO oauth_session_grants
          SELECT md5(i::text)::uuid, md5(i::text)::uuid,
                 CASE WHEN i <= 1200 THEN timestamptz '2026-11-01 00:00Z'
                      WHEN i = 2202 THEN timestamptz '2026-12-01 00:00Z'
                      ELSE timestamptz '2026-11-30 00:00Z' END
          FROM generate_series(1,2202) i;
         INSERT INTO oauth_session_grant_operations
          SELECT md5(i::text)::uuid, md5((i+1)::text)::uuid,
                 ARRAY[NULL::uuid, md5((i+2)::text)::uuid], '2026-12-01 00:00Z','committed'
          FROM generate_series(1,1200,3) i;
         INSERT INTO oauth_session_grant_operations VALUES
           (md5('1201')::uuid, NULL, '{}', '2026-12-01 00:00Z','evicted'),
           (NULL, md5('1202')::uuid, '{}', '2026-11-30 23:59Z','committed');",
    )
    .await
    .unwrap();
    let mut repo = PgOAuthSessionGrantRepository::new(&mut *conn, &protection);
    let (count, cursor) = repo.cleanup_expired(None, cutoff, 1000).await.unwrap();
    assert_eq!(count, 1000);
    assert_eq!(cursor, Some("2026-11-30T00:00:00Z".parse().unwrap()));
    assert_eq!(
        repo.cleanup_expired(cursor, cutoff, 1000).await.unwrap(),
        (1, cursor)
    );
    conn.batch_execute(
        "DO $$ BEGIN
           IF (SELECT count(*) FROM oauth_session_grants) <> 1201
              OR EXISTS (SELECT md5(i::text)::uuid FROM generate_series(1,1200) i
                         EXCEPT SELECT grant_id FROM oauth_session_grants)
              OR NOT EXISTS (SELECT FROM oauth_session_grants WHERE grant_id = md5('2202')::uuid)
           THEN RAISE EXCEPTION 'incorrect grant retention'; END IF;
         END $$;
         ROLLBACK;",
    )
    .await
    .unwrap();
}
