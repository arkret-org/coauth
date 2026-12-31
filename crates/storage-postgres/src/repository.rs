use async_trait::async_trait;
use coauth_data::account::AccountRepository;
use coauth_data::account_handoff::AccountHandoffRepository;
use coauth_data::agent_key::AgentSessionProofReplayRepository;
use coauth_data::audit::AuditRepository;
use coauth_data::did_binding::VerifiedDidBindingRepository;
use coauth_data::dpop_replay::DpopReplayRepository;
use coauth_data::erasure_request::UserErasureRequestRepository;
use coauth_data::notification::{NotificationRepository, NotificationTemplateRepository};
use coauth_data::oauth::{
    OAuthAccessTokenRepository, OAuthAuthorizationGrantRepository, OAuthClientRepository,
    OAuthDeviceCodeGrantRepository, OAuthRefreshTokenRepository, OAuthSessionRepository,
    SessionGrantRepository,
};
use coauth_data::organization_control::OrganizationControlRepository;
use coauth_data::personal::PersonalSessionRepository;
use coauth_data::policy_data::PolicyDataRepository;
use coauth_data::queue::{QueueJobRepository, QueueScheduleRepository, QueueWorkerRepository};
use coauth_data::storage::recovery_authority::RecoveryAuthorityRepository;
use coauth_data::upstream_oauth::{
    UpstreamOAuthLinkRepository, UpstreamOAuthProviderRepository, UpstreamOAuthSessionRepository,
};
use coauth_data::user::{
    BrowserSessionRepository, PrincipalDidRepository, UserEmailRepository, UserPasswordRepository,
    UserPhoneRepository, UserRecoveryRepository, UserRegistrationRepository,
    UserRegistrationTokenRepository, UserRepository, UserTermsRepository,
};
use coauth_data::{
    AccountStatusLedgerRepository, BoxRepository, BoxRepositoryFactory, MapErr, Repository,
    RepositoryAccess, RepositoryError, RepositoryFactory, RepositoryTransaction,
};
use diesel_async::pooled_connection::deadpool::{Object as PooledConnection, Pool};
use diesel_async::{AnsiTransactionManager, AsyncPgConnection, TransactionManager};
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use horme::GetConnection as _;
use tracing::Instrument;

use crate::DatabaseError;
use crate::account::PgAccountRepository;
use crate::account_handoff::PgAccountHandoffRepository;
use crate::account_status::PgAccountStatusLedgerRepository;
use crate::agent_key::PgAgentSessionProofReplayRepository;
use crate::audit::PgAuditRepository;
use crate::did_binding::PgVerifiedDidBindingRepository;
use crate::dpop_replay::PgDpopReplayRepository;
use crate::erasure_request::PgUserErasureRequestRepository;
use crate::notification::PgNotificationRepository;
use crate::notification_template::PgNotificationTemplateRepository;
use crate::oauth::{
    PgOAuthAccessTokenRepository, PgOAuthAuthorizationGrantRepository, PgOAuthClientRepository,
    PgOAuthDeviceCodeGrantRepository, PgOAuthRefreshTokenRepository, PgOAuthSessionGrantRepository,
    PgOAuthSessionRepository,
};
use crate::organization_control::PgOrganizationControlRepository;
use crate::personal::{PgPersonalAccessTokenRepository, PgPersonalSessionRepository};
use crate::policy_data::PgPolicyDataRepository;
use crate::queue::job::PgQueueJobRepository;
use crate::queue::schedule::PgQueueScheduleRepository;
use crate::queue::worker::PgQueueWorkerRepository;
use crate::recovery_authority::PgRecoveryAuthorityRepository;
use crate::station_trust::PgStationTrustRepository;
use crate::telemetry::DB_CLIENT_CONNECTIONS_CREATE_TIME_HISTOGRAM;
use crate::upstream_oauth::{
    PgUpstreamOAuthLinkRepository, PgUpstreamOAuthProviderRepository,
    PgUpstreamOAuthSessionRepository,
};
use crate::user::{
    PgBrowserSessionRepository, PgPrincipalDidRepository, PgUserEmailRepository,
    PgUserPasswordRepository, PgUserPhoneRepository, PgUserRecoveryRepository,
    PgUserRegistrationRepository, PgUserRegistrationTokenRepository, PgUserRepository,
    PgUserTermsRepository,
};

/// An implementation of the [`RepositoryFactory`] trait backed by a
/// diesel-async deadpool connection pool.
#[derive(Clone)]
pub struct PgRepositoryFactory {
    protection: crate::session_grant_protection::GrantProtection,
    pool: Pool<AsyncPgConnection>,
}

impl PgRepositoryFactory {
    /// Create a new [`PgRepositoryFactory`] from a diesel-async connection
    /// pool.
    #[must_use]
    pub fn new(pool: Pool<AsyncPgConnection>) -> Self {
        Self {
            pool,
            protection: crate::session_grant_protection::GrantProtection::default(),
        }
    }

    /// Bind grant and recovery ledgers to the configured Account Authority key.
    /// A factory without this key cannot open or create protected originals.
    #[must_use]
    pub fn with_grant_encrypter(mut self, key: &coauth_keyring::Encrypter) -> Self {
        self.protection = crate::session_grant_protection::GrantProtection::new(key);
        self
    }

    /// Keep acquisition, schedule advancement and retries on a single transaction.
    pub async fn try_queue_leader(&self) -> Result<Option<BoxRepository>, RepositoryError> {
        let conn = crate::pool::get_connection(&self.pool).await?;
        let mut repo = PgRepository::transaction(conn).await?;
        repo.protection = self.protection.clone();
        if !repo.try_queue_leadership().await? {
            repo.boxed().cancel().await?;
            return Ok(None);
        }
        Ok(Some(repo.boxed()))
    }

    /// Box the factory
    #[must_use]
    pub fn boxed(self) -> BoxRepositoryFactory {
        Box::new(self)
    }

    /// Get the underlying connection pool
    #[must_use]
    pub fn pool(&self) -> &Pool<AsyncPgConnection> {
        &self.pool
    }
}

#[async_trait]
impl RepositoryFactory for PgRepositoryFactory {
    async fn read(&self) -> Result<BoxRepository, RepositoryError> {
        let mut repo = PgRepository::from_pool(self.pool.clone());
        repo.protection = self.protection.clone();
        Ok(repo.boxed())
    }

    async fn create(&self) -> Result<BoxRepository, RepositoryError> {
        let start = std::time::Instant::now();
        let conn = crate::pool::get_connection(&self.pool)
            .await
            .map_err(RepositoryError::from)?;

        let mut repo = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            PgRepository::transaction(conn),
        )
        .await
        .map_err(|source| {
            RepositoryError::from(DatabaseError::Pool {
                source: Box::new(source),
            })
        })?
        .map_err(RepositoryError::from)?;

        repo.protection = self.protection.clone();
        let repo = repo.boxed();

        // Measure the time it took to create the connection
        let duration = start.elapsed();
        let duration_ms = duration.as_millis().try_into().unwrap_or(u64::MAX);
        DB_CLIENT_CONNECTIONS_CREATE_TIME_HISTOGRAM.record(duration_ms, &[]);

        Ok(repo)
    }
}

/// A PostgreSQL repository using query leases or an explicitly owned session.
///
/// A `BEGIN` is issued when the repository is created (via
/// [`PgRepositoryFactory::create`]). Calling [`RepositoryTransaction::save`]
/// issues `COMMIT`; calling [`RepositoryTransaction::cancel`] issues
/// `ROLLBACK`. If the repository is dropped without either, its physical
/// connection is detached from the pool and closed, so PostgreSQL rolls back
/// the transaction before another checkout can observe it.
pub struct PgRepository {
    protection: crate::session_grant_protection::GrantProtection,
    conn: crate::pool::PgConnection,
    transaction_open: bool,
}

impl PgRepository {
    /// Retain a physical session, closing it on drop to release session locks.
    ///
    /// This does not start a transaction. Use the factory's `create` method for
    /// a managed transaction, or `from_pool` for ordinary autocommit queries.
    pub fn new(conn: PooledConnection<AsyncPgConnection>) -> Self {
        Self {
            conn: crate::pool::PgConnection::Transaction(Some(Box::new(conn))),
            protection: crate::session_grant_protection::GrantProtection::default(),
            transaction_open: false,
        }
    }

    /// Create an autocommit repository that leases only while executing SQL.
    /// Use the factory's `create` method for a multi-operation transaction.
    pub fn from_pool(pool: Pool<AsyncPgConnection>) -> Self {
        Self {
            conn: crate::pool::PgConnection::Queries(horme::Db::new(pool)),
            protection: crate::session_grant_protection::GrantProtection::default(),
            transaction_open: false,
        }
    }

    /// Open a transaction on one retained connection. Saving or cancelling
    /// returns it to the pool; dropping the unfinished session rolls it back.
    pub async fn transaction(
        conn: PooledConnection<AsyncPgConnection>,
    ) -> Result<Self, DatabaseError> {
        let mut repo = Self::new(conn);
        let mut lease = repo.conn.get_mut_conn().await?;
        AnsiTransactionManager::begin_transaction(&mut *lease).await?;
        drop(lease);
        repo.transaction_open = true;
        Ok(repo)
    }

    /// Serialize provider and OAuth client changes without leaking a session lock.
    pub async fn lock_configuration(&mut self) -> Result<(), DatabaseError> {
        use horme::RunQueryDsl as _;
        if !self.transaction_open {
            return Err(DatabaseError::invalid_operation());
        }
        let key = crate::advisory_lock::advisory_lock_key("coauth config sync");
        diesel::sql_query(format!("SELECT pg_advisory_xact_lock({key})"))
            .execute(self.connection())
            .await?;
        Ok(())
    }

    /// Acquire the scheduler lease until the surrounding transaction completes.
    async fn try_queue_leadership(&mut self) -> Result<bool, DatabaseError> {
        use horme::RunQueryDsl as _;

        use crate::advisory_lock::{AdvisoryLockResult, advisory_lock_key};
        if !self.transaction_open {
            return Err(DatabaseError::invalid_operation());
        }
        let key = advisory_lock_key("leader-duties");
        let lock: AdvisoryLockResult = diesel::sql_query(format!(
            "SELECT pg_try_advisory_xact_lock({key}) AS acquired"
        ))
        .get_result(self.connection())
        .await?;
        Ok(lock.acquired)
    }

    /// Transform the repository into a type-erased [`BoxRepository`]
    pub fn boxed(self) -> BoxRepository {
        Box::new(MapErr::new(self, |error: DatabaseError| {
            RepositoryError::from(error)
        }))
    }

    /// Borrow the connection for SQL while retaining its cancellation guard.
    pub fn connection(&mut self) -> &mut crate::pool::PgConnection {
        &mut self.conn
    }
}

impl Repository<DatabaseError> for PgRepository {}

impl RepositoryTransaction for PgRepository {
    type Error = DatabaseError;

    fn save(mut self: Box<Self>) -> BoxFuture<'static, Result<(), Self::Error>> {
        let span = tracing::info_span!("db.save");
        async move {
            if !self.transaction_open {
                return Ok(());
            }
            let mut lease = self.conn.get_mut_conn().await?;
            AnsiTransactionManager::commit_transaction(&mut *lease).await?;
            drop(lease);
            self.conn.finish();
            Ok(())
        }
        .instrument(span)
        .boxed()
    }

    fn cancel(mut self: Box<Self>) -> BoxFuture<'static, Result<(), Self::Error>> {
        let span = tracing::info_span!("db.cancel");
        async move {
            if !self.transaction_open {
                return Ok(());
            }
            let mut lease = self.conn.get_mut_conn().await?;
            AnsiTransactionManager::rollback_transaction(&mut *lease).await?;
            drop(lease);
            self.conn.finish();
            Ok(())
        }
        .instrument(span)
        .boxed()
    }
}

/// Implement [`RepositoryAccess`] for [`PgRepository`] from a list of
/// `accessor: DataTrait => PgRepositoryType` triples.
///
/// Every accessor has the same body — box the backend repository over a
/// borrow of the open connection — so only the three names differ. Keeping
/// them as one list makes the diff for a new repository a single line and
/// stops the trait and its backend implementation from drifting apart.
macro_rules! pg_repository_access {
    ($(
        $name:ident: $($repo:ident)::+ => $pg:ident
    ),* $(,)?) => {
        impl RepositoryAccess for PgRepository {
            type Error = DatabaseError;

            fn risk_action_proposals(&mut self) -> Box<dyn coauth_data::risk_action_proposals::RiskActionProposalsRepository + '_> {Box::new(crate::risk_action_proposals::PgRiskActionProposalsRepository(self.connection()))}
            fn user_erasure_request(&mut self) -> Box<dyn UserErasureRequestRepository<Error=Self::Error> + '_> {
                Box::new(PgUserErasureRequestRepository::new(&mut self.conn, &self.protection))
            }
            fn account_handoff<'c>(&'c mut self) -> Box<dyn AccountHandoffRepository<Error=Self::Error>+'c>{
                Box::new(PgAccountHandoffRepository::new(&mut self.conn).with_protection(&self.protection))
            }
            fn oauth_session_grant<'c>(&'c mut self) -> Box<dyn SessionGrantRepository<Error = Self::Error> + 'c> {
                Box::new(PgOAuthSessionGrantRepository::new(&mut self.conn, &self.protection))
            }
            fn recovery_authority<'c>(&'c mut self) -> Box<dyn RecoveryAuthorityRepository<Error = Self::Error> + 'c> {
                Box::new(PgRecoveryAuthorityRepository::new(&mut self.conn, &self.protection))
            }
            $(
                fn $name<'c>(&'c mut self)
                -> Box<dyn $($repo)::+ <Error = Self::Error> + 'c> {
                    Box::new($pg::new(self.connection()))
                }
            )*
        }
    };
}

pg_repository_access! {
    account: AccountRepository => PgAccountRepository,
    account_status_ledger: AccountStatusLedgerRepository => PgAccountStatusLedgerRepository,
    agent_session_proof_replay: AgentSessionProofReplayRepository => PgAgentSessionProofReplayRepository,
    organization_control: OrganizationControlRepository => PgOrganizationControlRepository,
    verified_did_binding: VerifiedDidBindingRepository => PgVerifiedDidBindingRepository,
    dpop_replay: DpopReplayRepository => PgDpopReplayRepository,
    upstream_oauth_link: UpstreamOAuthLinkRepository => PgUpstreamOAuthLinkRepository,
    upstream_oauth_provider: UpstreamOAuthProviderRepository => PgUpstreamOAuthProviderRepository,
    upstream_oauth_session: UpstreamOAuthSessionRepository => PgUpstreamOAuthSessionRepository,
    user: UserRepository => PgUserRepository,
    user_email: UserEmailRepository => PgUserEmailRepository,
    user_phone: UserPhoneRepository => PgUserPhoneRepository,
    user_password: UserPasswordRepository => PgUserPasswordRepository,
    user_recovery: UserRecoveryRepository => PgUserRecoveryRepository,
    user_terms: UserTermsRepository => PgUserTermsRepository,
    principal_did: PrincipalDidRepository => PgPrincipalDidRepository,
    user_registration: UserRegistrationRepository => PgUserRegistrationRepository,
    user_registration_token: UserRegistrationTokenRepository => PgUserRegistrationTokenRepository,
    browser_session: BrowserSessionRepository => PgBrowserSessionRepository,
    audit: AuditRepository => PgAuditRepository,
    notification: NotificationRepository => PgNotificationRepository,
    oauth_client: OAuthClientRepository => PgOAuthClientRepository,
    oauth_authorization_grant: OAuthAuthorizationGrantRepository => PgOAuthAuthorizationGrantRepository,
    oauth_session: OAuthSessionRepository => PgOAuthSessionRepository,
    oauth_access_token: OAuthAccessTokenRepository => PgOAuthAccessTokenRepository,
    oauth_refresh_token: OAuthRefreshTokenRepository => PgOAuthRefreshTokenRepository,
    oauth_device_code_grant: OAuthDeviceCodeGrantRepository => PgOAuthDeviceCodeGrantRepository,
    personal_access_token: coauth_data::personal::PersonalAccessTokenRepository => PgPersonalAccessTokenRepository,
    personal_session: PersonalSessionRepository => PgPersonalSessionRepository,
    queue_worker: QueueWorkerRepository => PgQueueWorkerRepository,
    queue_job: QueueJobRepository => PgQueueJobRepository,
    queue_schedule: QueueScheduleRepository => PgQueueScheduleRepository,
    policy_data: PolicyDataRepository => PgPolicyDataRepository,
    station_trust: coauth_data::storage::station_trust::StationTrustRepository => PgStationTrustRepository,
    notification_template: NotificationTemplateRepository => PgNotificationTemplateRepository,
}

#[cfg(test)]
mod tests {
    use horme::RunQueryDsl;

    use super::*;

    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }

    #[derive(diesel::QueryableByName)]
    struct Session {
        #[diesel(sql_type = diesel::sql_types::Integer)]
        pid: i32,
    }

    #[tokio::test]
    async fn dropping_transaction_closes_session_and_releases_single_pool_slot() {
        let manager = diesel_async::pooled_connection::AsyncDieselConnectionManager::<
            AsyncPgConnection,
        >::new(
            std::env::var("DATABASE_URL").expect("isolated test database required")
        );
        let pool = Pool::builder(manager).max_size(1).build().unwrap();
        let conn = crate::pool::get_connection(&pool).await.unwrap();
        let mut repo = PgRepository::transaction(conn).await.unwrap();
        let original = diesel::sql_query("SELECT pg_backend_pid() AS pid")
            .get_result::<Session>(repo.connection())
            .await
            .unwrap();
        diesel::sql_query("SELECT pg_advisory_xact_lock(89641273)")
            .execute(repo.connection())
            .await
            .unwrap();
        drop(repo);
        let mut db = crate::pool::queries(&pool);
        let replacement = diesel::sql_query("SELECT pg_backend_pid() AS pid")
            .get_result::<Session>(&mut db)
            .await
            .unwrap();
        assert_ne!(original.pid, replacement.pid);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            diesel::sql_query("SELECT pg_advisory_xact_lock(89641273)").execute(&mut db),
        )
        .await
        .expect("dropping the transaction must release its database locks")
        .unwrap();
    }

    #[tokio::test]
    async fn nested_horme_transaction_preserves_outer_rollback_and_commit() {
        let manager = diesel_async::pooled_connection::AsyncDieselConnectionManager::<
            AsyncPgConnection,
        >::new(
            std::env::var("DATABASE_URL").expect("isolated test database required")
        );
        let pool = Pool::builder(manager).max_size(1).build().unwrap();
        let mut conn = crate::pool::get_connection(&pool).await.unwrap();
        diesel::sql_query("CREATE TEMP TABLE horme_nested_probe (value INTEGER)")
            .execute(&mut *conn)
            .await
            .unwrap();
        let mut repo = PgRepository::transaction(conn).await.unwrap();
        horme::transaction(repo.connection(), async |conn| {
            diesel::sql_query("INSERT INTO horme_nested_probe VALUES (1)")
                .execute(conn)
                .await?;
            Ok::<_, horme::Error>(())
        })
        .await
        .unwrap();
        Box::new(repo).cancel().await.unwrap();
        let mut db = crate::pool::queries(&pool);
        let count = diesel::sql_query("SELECT COUNT(*) AS count FROM horme_nested_probe")
            .get_result::<Count>(&mut db)
            .await
            .unwrap();
        assert_eq!(
            count.count, 0,
            "nested success must not commit the outer transaction"
        );

        let conn = crate::pool::get_connection(&pool).await.unwrap();
        let mut repo = PgRepository::transaction(conn).await.unwrap();
        horme::transaction(repo.connection(), async |conn| {
            diesel::sql_query("INSERT INTO horme_nested_probe VALUES (2)")
                .execute(conn)
                .await?;
            Ok::<_, horme::Error>(())
        })
        .await
        .unwrap();
        Box::new(repo).save().await.unwrap();
        let count = diesel::sql_query("SELECT COUNT(*) AS count FROM horme_nested_probe")
            .get_result::<Count>(&mut db)
            .await
            .unwrap();
        assert_eq!(count.count, 1);
    }
}
