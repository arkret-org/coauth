use std::num::NonZeroU32;

use diesel::sql_types::{BigInt, Uuid as DieselUuid};
use diesel::{QueryableByName, sql_query};
use diesel_async::RunQueryDsl as _;
use rand_core::SeedableRng;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::*;

#[tokio::test]
async fn database_transport_connection_classifies_actual_driver_connect_failure() {
    use diesel_async::AsyncConnection as _;
    // Reserve a port without listening, so the actual driver must fail
    // before PostgreSQL startup or any application statement.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = socket.local_addr().unwrap().port();
    let url = format!("postgresql://arkret@127.0.0.1:{port}/arkret");
    let error = match AsyncPgConnection::establish(&url).await {
        Ok(_) => panic!("a reserved non-listening port cannot accept PostgreSQL"),
        Err(error) => error,
    };
    assert!(is_transport_connection_failure(&error));
}

#[tokio::test]
async fn database_transport_connection_recovers_wrapped_connect_failure_only() {
    let mut attempts = 0;
    let result = retry_transport_connection(|| {
        attempts += 1;
        std::future::ready(if attempts == 2 {
            Ok(7_u8)
        } else {
            Err(diesel::ConnectionError::CouldntSetupConfiguration(
                diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::UnableToSendCommand,
                    Box::new("error connecting to server".to_owned()),
                ),
            ))
        })
    })
    .await
    .unwrap();
    assert_eq!(result, 7);
    assert_eq!(attempts, 2);
    let mut attempts = 0;
    let result: diesel::ConnectionResult<()> = retry_transport_connection(|| {
        attempts += 1;
        std::future::ready(Err(diesel::ConnectionError::CouldntSetupConfiguration(
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::Unknown,
                Box::new("error connecting to server".to_owned()),
            ),
        )))
    })
    .await;
    assert!(result.is_err());
    assert_eq!(attempts, 1);
}

#[tokio::test]
async fn database_transport_connection_retries_only_before_sql_and_is_bounded() {
    let mut attempts = 0;
    let result = retry_transport_connection(|| {
        attempts += 1;
        std::future::ready(if attempts == 2 {
            Ok(7_u8)
        } else {
            Err(diesel::ConnectionError::BadConnection(
                "error connecting to server".to_owned(),
            ))
        })
    })
    .await
    .unwrap();
    assert_eq!(result, 7);
    assert_eq!(attempts, 2);
    let mut attempts = 0;
    let result: diesel::ConnectionResult<()> = retry_transport_connection(|| {
        attempts += 1;
        std::future::ready(Err(diesel::ConnectionError::BadConnection(
            "authentication failed".to_owned(),
        )))
    })
    .await;
    assert!(result.is_err());
    assert_eq!(attempts, 1);
    let mut attempts = 0;
    let result: diesel::ConnectionResult<()> = retry_transport_connection(|| {
        attempts += 1;
        std::future::ready(Err(diesel::ConnectionError::BadConnection(
            "error connecting to server".to_owned(),
        )))
    })
    .await;
    assert!(result.is_err());
    assert_eq!(attempts, 3);
}

#[derive(QueryableByName)]
struct RowCount {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[tokio::test]
async fn test_diesel_pool_recycles_connections_back_to_a_clean_session() {
    // Hold the shared fixture lease while creating/dropping the probe table.
    // Other tests reset all public tables and must not race this DDL.
    let Some(_database_lease) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
        return;
    };
    let database_url = coauth_config::runtime_var("DATABASE_URL")
        .expect("the test database lease requires DATABASE_URL");
    let config = DatabaseConfig {
        uri: Some(database_url),
        max_connections: NonZeroU32::new(1).unwrap(),
        connect_timeout: std::time::Duration::from_secs(7),
        ..Default::default()
    };
    let pool = diesel_pool_from_config(&config).await.unwrap();
    assert_eq!(pool.status().max_size, 1);
    assert_eq!(pool.timeouts().wait, Some(config.connect_timeout));
    assert_eq!(pool.timeouts().create, Some(config.connect_timeout));
    let row_id = Uuid::now_v7();
    let table_name = format!("codex_pool_cleanup_test_{}", Uuid::now_v7().simple());

    {
        let mut conn = pool.get().await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), pool.get())
                .await
                .is_err()
        );
        let drop_table_sql = format!("DROP TABLE IF EXISTS {table_name}");
        sql_query(&drop_table_sql)
            .execute(&mut *conn)
            .await
            .unwrap();
        let create_table_sql = format!(
            r"
                    CREATE TABLE IF NOT EXISTS {table_name} (
                        id UUID PRIMARY KEY
                    )
                "
        );
        sql_query(&create_table_sql)
            .execute(&mut *conn)
            .await
            .unwrap();

        sql_query("BEGIN").execute(&mut *conn).await.unwrap();
        let insert_sql = format!("INSERT INTO {table_name} (id) VALUES ($1)");
        sql_query(&insert_sql)
            .bind::<DieselUuid, _>(row_id)
            .execute(&mut *conn)
            .await
            .unwrap();
    }

    let mut conn = pool.get().await.unwrap();
    let select_sql = format!("SELECT COUNT(*) AS count FROM {table_name} WHERE id = $1");
    let row_count = sql_query(&select_sql)
        .bind::<DieselUuid, _>(row_id)
        .get_result::<RowCount>(&mut *conn)
        .await
        .unwrap();

    assert_eq!(row_count.count, 0);

    let insert_sql = format!("INSERT INTO {table_name} (id) VALUES ($1)");
    sql_query(&insert_sql)
        .bind::<DieselUuid, _>(row_id)
        .execute(&mut *conn)
        .await
        .unwrap();

    let row_count = sql_query(&select_sql)
        .bind::<DieselUuid, _>(row_id)
        .get_result::<RowCount>(&mut *conn)
        .await
        .unwrap();

    assert_eq!(row_count.count, 1);

    let drop_sql = format!("DROP TABLE IF EXISTS {table_name}");
    sql_query(&drop_sql).execute(&mut *conn).await.unwrap();
}
#[tokio::test]
async fn password_manager_uses_active_scheme_and_rejects_conflicting_peppers() {
    let config = serde_json::from_value(serde_json::json!({
        "scheme": { "algorithm": "argon2id" }
    }))
    .unwrap();
    let manager = password_manager_from_config(&config).await.unwrap();
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
    let (version, hash) = manager
        .hash(&mut rng, Zeroizing::new("hunter2".to_owned()))
        .await
        .unwrap();
    assert_eq!(version, 1);
    assert!(hash.starts_with("$argon2id$"));
    let config = serde_json::from_value(serde_json::json!({"enabled": false})).unwrap();
    let manager = password_manager_from_config(&config).await.unwrap();
    assert!(!manager.is_enabled());
    assert!(
        manager
            .hash(&mut rng, Zeroizing::new("hunter2".to_owned()))
            .await
            .is_err()
    );
    let config = serde_json::from_value(serde_json::json!({
        "scheme": {"algorithm": "argon2id", "secret": "pepper", "secret_file": "unused"}
    }))
    .unwrap();
    assert!(
        password_manager_from_config(&config)
            .await
            .err()
            .expect("conflicting peppers must fail")
            .to_string()
            .contains("both `secret` and `secret_file`")
    );
}
