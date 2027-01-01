// Copyright 2026 Arkret Team
//
// SPDX-License-Identifier: Apache-2.0

//! Test utilities: temporary test databases and the shared principal-DID
//! binding fixtures used by both this crate's repository tests and the
//! `coauth-backend` handler tests.

use std::ops::Deref;

use coauth_data::user::VerifiedPrincipalDidBindingInput;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use horme::RunQueryDsl as _;

/// Build a cryptographically valid WebVH principal registration anchor for
/// storage and handler tests. Human account registration supports WebVH only.
pub fn principal_registration_anchor_fixture(
    local_id: &str,
    root_seed: [u8; 32],
) -> arkret_models_identity::PrincipalRegistrationAnchor {
    let endpoint = url::Url::parse("https://registration.example/").expect("fixture endpoint");
    let next_root_public_key_multibase = "z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG";
    let inception = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            principal_endpoint: &endpoint,
            local_id,
            also_known_as: &[],
            version_created_at: arkret_canonical::normalize_timestamp_canonical(
                coauth_data::Clock::now(&coauth_data::SystemClock::default()),
            ),
            root_seed: &root_seed,
            next_root_public_key_multibase,
            witness_policy: None,
        },
    )
    .expect("valid WebVH inception fixture");
    arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
        registration_did_operation: Box::new(inception.webvh_operation),
        log_entries: vec![
            serde_json::from_value(inception.log_entry.clone()).expect("typed log entry"),
        ],
        witness_records: Vec::new(),
        normalized_did_document: serde_json::from_value::<arkret_wire::W3cDidDocument>(
            inception.log_entry["state"].clone(),
        )
        .expect("typed DID document")
        .try_into()
        .expect("canonical projection"),
    }
}

/// Session-scoped Postgres advisory-lock key that serializes every test
/// holding a [`TestDatabase`]. Postgres releases a session-level advisory lock
/// when the owning session closes, so the guard needs no async drop.
const TEST_DATABASE_ADVISORY_LOCK_KEY: i64 = 0x0063_6f61_7574_68db;

const MIGRATION_SQL: &str = include_str!("../migrations/00000000000000_initial/up.sql");

/// Exclusive handle on the shared test database.
///
/// Holding one guarantees two things for the duration of a test:
///
/// * no other test in any process may hold one at the same time, and
/// * every application table starts empty.
///
/// Both are required because the repository tests assert on global state
/// (`count(all) == 0`) and seed deterministic identifiers from fixed RNG
/// seeds, so two tests sharing a populated database collide on `users_pkey`
/// and on handle uniqueness instead of exercising their assertions.
pub struct TestDatabase {
    pool: Pool<AsyncPgConnection>,
    /// Owns the advisory lock. Dropping it closes the session and releases
    /// the lock for the next test.
    _lock: AsyncPgConnection,
}

impl Deref for TestDatabase {
    type Target = Pool<AsyncPgConnection>;

    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

/// Take exclusive ownership of the test database and return a connection pool
/// for it.
///
/// Returns `Some(database)` when `DATABASE_URL` names a scratch Postgres.
///
/// Without `DATABASE_URL` this **panics** by default. Returning `None`
/// silently made `cargo test --workspace` green on a machine with no
/// database while every Postgres-backed case had run zero assertions, which
/// is the opposite of coland's `TestDatabase::lease_blocking()` in the same
/// workspace and hid the real state of this crate for as long as it existed.
///
/// Set `COAUTH_SKIP_POSTGRES_TESTS=1` to accept the skip deliberately; each
/// skipped case then prints one `SKIP(no DATABASE_URL)` line naming itself,
/// so the count of what did not run is visible in the output instead of
/// being indistinguishable from a pass.
///
/// Migrations are expected to already have been applied to the test database.
///
/// # Panics
///
/// Panics when `DATABASE_URL` is unset and the skip has not been opted into,
/// and when it is set but the database cannot be reached or reset; a test
/// database that cannot be isolated must fail loudly rather than run against
/// leftover rows.
#[must_use = "tests should early-return when this returns None"]
pub async fn setup_test_pool() -> Option<TestDatabase> {
    setup_test_pool_with_max_size(5).await
}

fn allow_local_postgres_skip(value: Option<&str>, ci: bool) -> bool {
    !ci && value == Some("1")
}

/// Lease the same isolated test database with a pool constructed at the
/// requested capacity. A later resize of an unused pool can retain permits.
pub async fn setup_test_pool_with_max_size(max_size: usize) -> Option<TestDatabase> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(database_url) => database_url,
        Err(_) => {
            assert!(
                allow_local_postgres_skip(
                    std::env::var("COAUTH_SKIP_POSTGRES_TESTS").ok().as_deref(),
                    std::env::var_os("CI").is_some(),
                ),
                "DATABASE_URL is unset, so this case cannot exercise anything. Point it at a \
                 scratch database (`just db-migrate` against it first), or set \
                 COAUTH_SKIP_POSTGRES_TESTS=1 outside CI to accept that every Postgres-backed case is \
                 skipped."
            );
            eprintln!(
                "SKIP(no DATABASE_URL): {}",
                std::thread::current().name().unwrap_or("<unnamed test>")
            );
            return None;
        }
    };

    let database_name = resettable_test_database_name(&database_url)
        .unwrap_or_else(|error| panic!("refusing destructive test database reset: {error}"));

    let target = crate::pg_tls::PgTarget::parse(&database_url).expect("invalid test DATABASE_URL");
    let mut lock = target
        .establish_diesel()
        .await
        .expect("could not connect to the test database");
    diesel::sql_query(format!(
        "SELECT pg_advisory_lock({TEST_DATABASE_ADVISORY_LOCK_KEY})"
    ))
    .execute(&mut lock)
    .await
    .expect("could not acquire the test database advisory lock");
    verify_schema_fingerprint(&mut lock, &database_name).await;
    reset_database(&mut lock).await;

    let mut manager_config =
        diesel_async::pooled_connection::ManagerConfig::<AsyncPgConnection>::default();
    manager_config.custom_setup = Box::new(move |_| {
        let target = target.clone();
        Box::pin(async move { target.establish_diesel().await })
    });
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(
        &database_url,
        manager_config,
    );
    let pool = Pool::builder(manager)
        .max_size(max_size)
        .build()
        .expect("could not build test pool");
    Some(TestDatabase { pool, _lock: lock })
}

fn resettable_test_database_name(database_url: &str) -> Result<String, &'static str> {
    let url = url::Url::parse(database_url).map_err(|_| "DATABASE_URL must be a PostgreSQL URL")?;
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err("DATABASE_URL must be a PostgreSQL URL");
    }
    let name = url.path().strip_prefix('/').unwrap_or_default();
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err("use one explicit ASCII scratch database name");
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "postgres" | "template0" | "template1"
    ) {
        return Err("PostgreSQL maintenance and template databases cannot be test reset targets");
    }
    if !name
        .to_ascii_lowercase()
        .split(['_', '-'])
        .any(|part| matches!(part, "test" | "tests" | "scratch"))
    {
        return Err("database name must contain a separate test, tests or scratch component");
    }
    if url.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "dbname" | "database" | "service" | "servicefile"
        )
    }) {
        return Err("database selection cannot be overridden in URL parameters");
    }
    Ok(name.to_owned())
}

#[derive(diesel::QueryableByName)]
struct FingerprintRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    fingerprint: String,
}

/// Tests require an already migrated scratch database. Check for the required
/// schema before the first reset and detect in-place migration edits thereafter.
async fn verify_schema_fingerprint(connection: &mut AsyncPgConnection, database_url: &str) {
    #[derive(diesel::QueryableByName)]
    struct SchemaPresence {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        present: bool,
    }
    let schema = diesel::sql_query(
        "SELECT to_regclass('public.users') IS NOT NULL
           AND to_regclass('public.queue_workers') IS NOT NULL
           AND to_regclass('public.queue_jobs') IS NOT NULL
           AND to_regclass('public.device_pairing_claim_receipts') IS NOT NULL
           AND EXISTS (SELECT FROM information_schema.columns
                        WHERE table_schema='public' AND table_name='device_pairing_pending'
                          AND column_name='claimed_by_device_id' AND data_type='text')
           AND EXISTS (SELECT FROM information_schema.columns
                        WHERE table_schema='public' AND table_name='device_pairing_pending'
                          AND column_name='candidate_pop' AND data_type='jsonb')
           AND EXISTS (SELECT FROM pg_constraint
                        WHERE conrelid=to_regclass('public.account_handoff_grants')
                          AND conname='account_handoff_grants_allowed_operations_closed'
                          AND pg_get_constraintdef(oid) LIKE '%ak.gate.account.erasure_request.command.create.v1%')
           AS present",
    )
    .get_result::<SchemaPresence>(&mut *connection)
    .await
    .expect("could not inspect scratch database schema");
    assert!(
        schema.present,
        "scratch database has not received the actual Coauth migration; refusing reset"
    );
    let current: String = arkret_canonical::sha256_hex(MIGRATION_SQL.as_bytes())
        .chars()
        .take(8)
        .collect();
    diesel::sql_query(
        "CREATE TABLE IF NOT EXISTS coauth_test_schema_fingerprint (
             singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
             fingerprint text NOT NULL)",
    )
    .execute(connection)
    .await
    .expect("could not create the test schema fingerprint table");
    let recorded = diesel::sql_query(
        "SELECT fingerprint FROM coauth_test_schema_fingerprint WHERE singleton = TRUE",
    )
    .get_results::<FingerprintRow>(connection)
    .await
    .expect("could not read the test schema fingerprint");
    // `.first()` here would resolve to diesel's `LimitDsl::first`, not the
    // slice method: `RunQueryDsl` is in scope for this module.
    match recorded.into_iter().next() {
        None => {
            diesel::sql_query(
                "INSERT INTO coauth_test_schema_fingerprint (singleton, fingerprint)
                 VALUES (true, $1)",
            )
            .bind::<diesel::sql_types::Text, _>(current)
            .execute(connection)
            .await
            .expect("could not record the test schema fingerprint");
        }
        Some(row) if row.fingerprint == current => {}
        Some(row) => panic!(
            "the test database at {database_url} was migrated under schema {}, but \
             the current migration chain fingerprints as {current}. Prepare a fresh scratch \
             database with all Coauth migrations and point DATABASE_URL at it.",
            row.fingerprint
        ),
    }
}

#[cfg(test)]
mod reset_target_tests {
    use super::resettable_test_database_name;

    #[test]
    fn skip_requires_explicit_local_opt_in() {
        assert!(super::allow_local_postgres_skip(Some("1"), false));
        for value in [None, Some(""), Some("0"), Some("true"), Some(" 1")] {
            assert!(!super::allow_local_postgres_skip(value, false));
        }
        assert!(!super::allow_local_postgres_skip(Some("1"), true));
    }

    #[test]
    fn reset_only_accepts_explicit_test_database_names() {
        for name in [
            "coauth_test",
            "arkret_test_ab12",
            "scratch-authority",
            "coauth_contract_tests",
        ] {
            assert_eq!(
                resettable_test_database_name(&format!("postgresql://localhost/{name}")).unwrap(),
                name
            );
        }
        for target in [
            "postgres",
            "template0",
            "template1",
            "coauth",
            "soland_dev",
            "latest_production",
            "%70ostgres",
            "coauth_test?dbname=postgres",
            "coauth_test?service=production",
            "",
        ] {
            assert!(
                resettable_test_database_name(&format!("postgresql://localhost/{target}")).is_err(),
                "{target}"
            );
        }
    }
}

#[derive(diesel::QueryableByName)]
struct QualifiedTableName {
    #[diesel(sql_type = diesel::sql_types::Text)]
    qualified_name: String,
}

/// Empty every application table. The diesel migration ledger and this
/// harness's own fingerprint row are preserved: truncating either would
/// invalidate the already-applied schema or disarm the staleness fence.
async fn reset_database(connection: &mut AsyncPgConnection) {
    let tables = diesel::sql_query(
        "SELECT format('%I.%I', schemaname, tablename) AS qualified_name \
         FROM pg_tables \
         WHERE schemaname = 'public' AND tablename NOT IN ('__diesel_schema_migrations', 'coauth_test_schema_fingerprint')",
    )
    .get_results::<QualifiedTableName>(connection)
    .await
    .expect("could not enumerate the test database tables");
    if tables.is_empty() {
        return;
    }
    let names = tables
        .iter()
        .map(|table| table.qualified_name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    diesel::sql_query(format!("TRUNCATE TABLE {names} RESTART IDENTITY CASCADE"))
        .execute(connection)
        .await
        .expect("could not reset the test database");
}

/// Deterministic principal core DID plus key-log head for a binding fixture.
///
/// # Panics
///
/// Panics when the fixture digest is not a valid hash.
#[must_use]
pub fn principal_binding_test_material(label: &str) -> (String, arkret_identifiers::Hash) {
    let principal_id = format!("ak:did_core:webvh:z{label}");
    let key_log_head = arkret_identifiers::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    (principal_id, key_log_head)
}

/// Stable identity core of an Account Authority's complete DID.
///
/// # Panics
///
/// Panics when `did` is not a complete DID this profile can project.
#[must_use]
pub fn account_authority_core_id(did: &str) -> arkret_identifiers::DidCoreId {
    arkret_identifiers::project_did_to_core_id(
        &arkret_identifiers::Did::new(did.to_owned()).unwrap(),
    )
    .unwrap()
}

/// Public account-authority coordinate for a binding fixture.
#[must_use]
pub fn account_id(principal_id: &str, station_id: &str) -> arkret_wire::AccountId {
    arkret_wire::AccountId::new(
        arkret_identifiers::DidCoreId::new(principal_id).unwrap(),
        arkret_identifiers::DidCoreId::new(station_id).unwrap(),
    )
}

/// Fixed principal control realm accepted by the binding fixtures.
#[must_use]
pub fn principal_control_realm_id() -> arkret_identifiers::RealmId {
    arkret_identifiers::RealmId::from_event_id(&arkret_identifiers::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x42; 32],
    ))
}

/// Closed metadata received over the authenticated registration channel.
///
/// # Panics
///
/// Panics when the fixture inputs do not produce a shape-valid receipt.
#[must_use]
pub fn account_binding_receipt(
    account_authority_did: &str,
    did: arkret_identifiers::Did,
    version_id: &str,
    _log_head_digest: arkret_identifiers::Hash,
) -> arkret_models_identity::AccountBindingReceipt {
    // The receipt's `principal_id` is the projection of its own `did`:
    // `AccountBindingReceipt::validate_shape` requires exactly that, so a
    // receipt cannot express a mismatch between the two. Fixtures that need a
    // mismatched *binding* express it in `VerifiedPrincipalDidBindingInput`
    // instead, which is where `add_verified` compares the two and where the
    // case under test expects the rejection.
    let principal_id = arkret_identifiers::project_did_to_core_id(&did)
        .expect("a fixture receipt DID projects to a core id");
    let issued_at = "2026-01-01T00:00:00Z"
        .parse::<arkret_canonical::Timestamp>()
        .expect("fixture timestamp");
    let receipt = arkret_models_identity::AccountBindingReceipt {
        account_authority_id: account_authority_core_id(account_authority_did),
        account_subject: arkret_identifiers::Hash::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
        principal_id,
        did,
        did_version_id: version_id.to_owned(),
        control_key_digest: arkret_identifiers::Hash::new(format!("sha256:{}", "2".repeat(64)))
            .unwrap(),
        identity_creation_lease_handle: "test-identity-creation-lease".to_owned(),
        lease_fence: 1,
        operation_status: arkret_models_identity::IdentityCreationOperationStatus::Accepted,
        registration_anchor_digest: arkret_identifiers::Hash::new(format!(
            "sha256:{}",
            "3".repeat(64)
        ))
        .unwrap(),
        issued_at,
    };
    receipt.validate_shape().unwrap();
    receipt
}

/// Accepted principal-DID binding input for one account and audience.
///
/// # Panics
///
/// Panics when `principal_id` is not a `ak:did_core:webvh:` core DID.
#[must_use]
pub fn verified_principal_binding_input(
    account_authority_did: &str,
    audience: impl Into<String>,
    principal_id: String,
    key_log_head: arkret_identifiers::Hash,
) -> VerifiedPrincipalDidBindingInput {
    let audience = audience.into();
    let method_specific_id = principal_id
        .strip_prefix("ak:did_core:webvh:")
        .expect("webvh test principal core");
    let did = format!("did:webvh:{method_specific_id}:fixture.example");
    let account_id = account_id(&principal_id, &audience);
    let audience_id = arkret_identifiers::DidCoreId::new(audience).unwrap();
    let principal_id = arkret_identifiers::DidCoreId::new(principal_id).unwrap();
    let did = arkret_identifiers::Did::new(did).unwrap();
    VerifiedPrincipalDidBindingInput {
        audience_id: audience_id.clone(),
        principal_id: principal_id.clone(),
        key_log_head: key_log_head.clone(),
        verified_did: did.clone(),
        verified_version_id: "1-fixture".to_owned(),
        binding_receipt: account_binding_receipt(
            account_authority_did,
            did,
            "1-fixture",
            key_log_head,
        ),
        // The accepted service identity is the Station the binding is
        // scoped to; the Account Authority that accepted it is carried by the
        // receipt.
        accepted_id: audience_id,
        binding_revision: 1,
        binding_receipt_digest: arkret_identifiers::Hash::new(format!("sha256:{}", "b".repeat(64)))
            .unwrap(),
        account_id,
        principal_control_realm_id: principal_control_realm_id(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_receipt_rejects_retired_proof_and_invalid_fence() {
        let receipt = account_binding_receipt(
            "did:webvh:zaccountauthority:account.example",
            arkret_identifiers::Did::new("did:webvh:zfixturereceipt:principal.example").unwrap(),
            "1-fixture",
            arkret_identifiers::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        );
        let mut wire = serde_json::to_value(&receipt).unwrap();
        assert!(wire.get("proof").is_none());
        wire["proof"] = serde_json::json!({});
        assert!(
            serde_json::from_value::<arkret_models_identity::AccountBindingReceipt>(wire).is_err()
        );
        let mut invalid = receipt;
        invalid.lease_fence = 0;
        assert!(invalid.validate_shape().is_err());
    }
}
