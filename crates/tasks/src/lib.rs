//! Asynchronous job queue for the coauth authentication service.
//!
//! Jobs are enqueued by HTTP handlers and executed in the background by a
//! PostgreSQL-backed worker.  The main categories are:
//!
//! * **Notifications** -- verification codes, password-reset links, etc.
//! * **principal provisioning** -- principal user creation / deactivation.
//! * **Cleanup** -- expiring stale sessions, tokens, and grants.
//! * **Account recovery** -- recovery-ticket workflows.
//!
//! Start here:
//!
//! * [`init`] registers every handler and returns an idle [`QueueWorker`].
//! * [`init_and_run`] does the same but immediately spawns the worker.

use std::sync::{Arc, LazyLock};

use coauth_data::{
    BoxRepository, Clock, RepositoryError, RepositoryFactory, SiteConfig, UrlBuilder,
};
use coauth_messaging::NotificationCenter;
use coauth_principal::ConnectorAdmin;
use coauth_storage_postgres::PgRepositoryFactory;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::deadpool::Pool as DieselPool;
use new_queue::QueueRunnerError;
use opentelemetry::metrics::Meter;
use rand_core::SeedableRng;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub use crate::new_queue::QueueWorker;
pub use crate::supervisor::QueueHealth;

// ── Sub-modules ─────────────────────────────────────────────────────────
mod account_status_publication;
mod cleanup;
mod new_queue;
mod notifications;
mod principal;
mod sessions;
mod supervisor;
mod user;

// ── Telemetry ───────────────────────────────────────────────────────────

static METER: LazyLock<Meter> = LazyLock::new(|| {
    let scope = opentelemetry::InstrumentationScope::builder(env!("CARGO_PKG_NAME"))
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_schema_url(opentelemetry_semantic_conventions::SCHEMA_URL)
        .build();

    opentelemetry::global::meter_with_scope(scope)
});

// ── Shared worker state ─────────────────────────────────────────────────

/// Shared state that every background job receives.
#[derive(Clone)]
struct State {
    repo_factory: PgRepositoryFactory,
    /// Raw database URL kept around for tokio-postgres `LISTEN`/`NOTIFY`.
    db_url: String,
    pg_tls_overrides: coauth_storage_postgres::pg_tls::PgTlsOverrides,
    notifier: NotificationCenter,
    wall_clock: Arc<dyn Clock>,
    principal_connection: Arc<dyn ConnectorAdmin>,
    urls: UrlBuilder,
    site_cfg: SiteConfig,
    encrypter: coauth_keyring::Encrypter,
}

impl State {
    /// Build a new `State` with explicit PostgreSQL TLS overrides.
    #[allow(
        clippy::too_many_arguments,
        reason = "The task composition root receives each independent runtime service explicitly."
    )]
    pub fn new_with_tls(
        repo_factory: PgRepositoryFactory,
        db_url: String,
        pg_tls_overrides: coauth_storage_postgres::pg_tls::PgTlsOverrides,
        clock: impl Clock + 'static,
        notifier: NotificationCenter,
        principal: impl ConnectorAdmin + 'static,
        urls: UrlBuilder,
        site_cfg: SiteConfig,
        encrypter: coauth_keyring::Encrypter,
    ) -> Self {
        Self {
            repo_factory,
            db_url,
            pg_tls_overrides,
            notifier,
            wall_clock: Arc::new(clock),
            principal_connection: Arc::new(principal),
            urls,
            site_cfg,
            encrypter,
        }
    }

    // -- Accessors --------------------------------------------------------

    pub fn pool(&self) -> &DieselPool<AsyncPgConnection> {
        self.repo_factory.pool()
    }

    pub fn database_url(&self) -> &str {
        &self.db_url
    }

    pub fn pg_tls_overrides(&self) -> &coauth_storage_postgres::pg_tls::PgTlsOverrides {
        &self.pg_tls_overrides
    }

    pub fn clock(&self) -> &dyn Clock {
        &self.wall_clock
    }

    pub fn notifications(&self) -> &NotificationCenter {
        &self.notifier
    }

    /// Seed a fresh CSPRNG from the OS entropy source.
    #[allow(clippy::unused_self)]
    pub fn rng(&self) -> rand_chacha::ChaChaRng {
        rand_chacha::ChaChaRng::from_rng(rand_core::OsRng).expect("failed to seed rng")
    }

    pub async fn repository(&self) -> Result<BoxRepository, RepositoryError> {
        self.repo_factory.create().await
    }

    pub fn principal_connection(&self) -> &dyn ConnectorAdmin {
        self.principal_connection.as_ref()
    }

    pub fn url_builder(&self) -> &UrlBuilder {
        &self.urls
    }

    pub fn encrypter(&self) -> &coauth_keyring::Encrypter {
        &self.encrypter
    }

    pub fn site_config(&self) -> &SiteConfig {
        &self.site_cfg
    }
}

// ── Handler registration ────────────────────────────────────────────────

/// Wire up every known job type so the worker can dispatch them.
fn register_all_handlers(w: &mut QueueWorker) {
    use coauth_data::queue;

    // Token & session cleanup
    w.register_handler::<queue::CleanupRevokedOAuthAccessTokensJob>();
    w.register_handler::<queue::CleanupExpiredOAuthAccessTokensJob>();
    w.register_handler::<queue::CleanupRevokedOAuthRefreshTokensJob>();
    w.register_handler::<queue::CleanupConsumedOAuthRefreshTokensJob>();
    w.register_handler::<queue::CleanupFinishedOAuthSessionsJob>();
    w.register_handler::<queue::CleanupFinishedUserSessionsJob>();
    w.register_handler::<queue::CleanupExpiredSessionGrantsJob>();

    // Grant & device-code cleanup
    w.register_handler::<queue::CleanupOAuthAuthorizationGrantsJob>();
    w.register_handler::<queue::CleanupOAuthDeviceCodeGrantsJob>();

    // User-related cleanup
    w.register_handler::<queue::CleanupUserRegistrationsJob>();
    w.register_handler::<queue::CleanupUserRecoverySessionsJob>();
    w.register_handler::<queue::CleanupUserEmailAuthenticationsJob>();

    // Upstream OAuth cleanup
    w.register_handler::<queue::CleanupUpstreamOAuthSessionsJob>();
    w.register_handler::<queue::CleanupUpstreamOAuthLinksJob>();

    // Queue self-maintenance
    w.register_handler::<queue::CleanupQueueJobsJob>();

    // IP address cleanup
    w.register_handler::<queue::CleanupInactiveOAuthSessionIpsJob>();
    w.register_handler::<queue::CleanupInactiveUserSessionIpsJob>();

    // User lifecycle
    w.register_handler::<queue::DeactivateUserJob>();
    w.register_handler::<queue::AccountProjectionRewriteJob>();

    // principal device management
    w.register_handler::<queue::ProvisionUserJob>();
    w.register_handler::<queue::SyncDevicesJob>();

    // Collaboration capability fanout

    // Account lifecycle publication
    w.register_handler::<queue::AccountStatusPublicationJob>();

    // Notifications & messaging
    w.register_handler::<queue::ProcessNotificationDeliveriesJob>();
    w.register_handler::<queue::DispatchNotificationJob>();

    // Session expiry
    w.register_handler::<queue::ExpireInactiveSessionsJob>();
    w.register_handler::<queue::ExpireInactiveOAuthSessionsJob>();
    w.register_handler::<queue::ExpireInactiveUserSessionsJob>();

    // Policy data pruning
    w.register_handler::<queue::PruneStalePolicyDataJob>();
}

// ── Recurring schedules ─────────────────────────────────────────────────

/// Set up every cron-driven recurring job.
///
/// Schedules are deliberately spread across the hour in ~5-minute increments
/// to keep database load even.
fn attach_recurring_schedules(w: &mut QueueWorker) -> Result<(), QueueRunnerError> {
    use coauth_data::queue;

    // -- High-frequency: notification delivery (every minute) -------------
    w.add_schedule(
        "process-notification-deliveries",
        "15 * * * * *".parse()?,
        queue::ProcessNotificationDeliveriesJob::default(),
    );

    // -- Hourly token cleanup (minutes 0, 5) ------------------------------
    w.add_schedule(
        "cleanup-revoked-oauth-access-tokens",
        "0 0 * * * *".parse()?,
        queue::CleanupRevokedOAuthAccessTokensJob,
    );
    w.add_schedule(
        "cleanup-revoked-oauth-refresh-tokens",
        "0 5 * * * *".parse()?,
        queue::CleanupRevokedOAuthRefreshTokensJob,
    );
    w.add_schedule(
        "cleanup-consumed-oauth-refresh-tokens",
        "0 5 * * * *".parse()?,
        queue::CleanupConsumedOAuthRefreshTokensJob,
    );

    // -- Hourly session cleanup (minutes 15-25) ---------------------------
    w.add_schedule(
        "cleanup-finished-oauth-sessions",
        "0 15 * * * *".parse()?,
        queue::CleanupFinishedOAuthSessionsJob,
    );
    w.add_schedule(
        "cleanup-finished-user-sessions",
        "0 20 * * * *".parse()?,
        queue::CleanupFinishedUserSessionsJob,
    );
    w.add_schedule(
        "cleanup-inactive-oauth-session-ips",
        "0 25 * * * *".parse()?,
        queue::CleanupInactiveOAuthSessionIpsJob,
    );
    w.add_schedule(
        "cleanup-inactive-user-session-ips",
        "0 25 * * * *".parse()?,
        queue::CleanupInactiveUserSessionIpsJob,
    );
    w.add_schedule(
        "cleanup-expired-session-grants",
        // Hourly at minute 27, just ahead of the auth-grant slot.
        "0 27 * * * *".parse()?,
        queue::CleanupExpiredSessionGrantsJob,
    );

    // -- Hourly grant cleanup (minutes 30-35) -----------------------------
    w.add_schedule(
        "cleanup-oauth-authorization-grants",
        "0 30 * * * *".parse()?,
        queue::CleanupOAuthAuthorizationGrantsJob,
    );
    w.add_schedule(
        "cleanup-oauth-device-code-grants",
        "0 35 * * * *".parse()?,
        queue::CleanupOAuthDeviceCodeGrantsJob,
    );

    // -- Hourly upstream OAuth cleanup (minute 40) ------------------------
    w.add_schedule(
        "cleanup-upstream-oauth-sessions",
        "0 40 * * * *".parse()?,
        queue::CleanupUpstreamOAuthSessionsJob,
    );
    w.add_schedule(
        "cleanup-upstream-oauth-links",
        "0 40 * * * *".parse()?,
        queue::CleanupUpstreamOAuthLinksJob,
    );

    // -- Hourly user-related cleanup (minutes 45-55) ----------------------
    w.add_schedule(
        "cleanup-user-registrations",
        "0 45 * * * *".parse()?,
        queue::CleanupUserRegistrationsJob,
    );
    w.add_schedule(
        "cleanup-user-recovery-sessions",
        "0 50 * * * *".parse()?,
        queue::CleanupUserRecoverySessionsJob,
    );
    w.add_schedule(
        "cleanup-user-email-authentications",
        "0 50 * * * *".parse()?,
        queue::CleanupUserEmailAuthenticationsJob,
    );
    w.add_schedule(
        "cleanup-queue-jobs",
        "0 55 * * * *".parse()?,
        queue::CleanupQueueJobsJob,
    );

    // -- Less frequent schedules ------------------------------------------
    w.add_schedule(
        "cleanup-expired-oauth-access-tokens",
        // Every 4 hours at minute 5
        "0 5 */4 * * *".parse()?,
        queue::CleanupExpiredOAuthAccessTokensJob,
    );
    w.add_schedule(
        "expire-inactive-sessions",
        // Every 15 minutes at second 30
        "30 */15 * * * *".parse()?,
        queue::ExpireInactiveSessionsJob,
    );
    w.add_schedule(
        "prune-stale-policy-data",
        // Once a day at 02:00
        "0 0 2 * * *".parse()?,
        queue::PruneStalePolicyDataJob,
    );

    Ok(())
}

// ── Public entry points ─────────────────────────────────────────────────

/// Build the worker with all handlers and schedules but do **not** start it.
///
/// Useful in integration tests where you want to drive the worker manually.
///
/// # Errors
///
/// Returns an error when the initial database connection fails.
#[allow(clippy::too_many_arguments)]
pub async fn init(
    repository_factory: PgRepositoryFactory,
    database_url: String,
    clock: impl Clock + 'static,
    notifications: &NotificationCenter,
    principal: impl ConnectorAdmin + 'static,
    url_builder: UrlBuilder,
    site_config: &SiteConfig,
    encrypter: coauth_keyring::Encrypter,
    cancellation_token: CancellationToken,
) -> Result<QueueWorker, QueueRunnerError> {
    init_with_tls(
        repository_factory,
        database_url,
        coauth_storage_postgres::pg_tls::PgTlsOverrides::default(),
        clock,
        notifications,
        principal,
        url_builder,
        site_config,
        encrypter,
        cancellation_token,
    )
    .await
}

/// Build the worker with explicit PostgreSQL TLS overrides.
#[allow(clippy::too_many_arguments)]
pub async fn init_with_tls(
    repository_factory: PgRepositoryFactory,
    database_url: String,
    pg_tls_overrides: coauth_storage_postgres::pg_tls::PgTlsOverrides,
    clock: impl Clock + 'static,
    notifications: &NotificationCenter,
    principal: impl ConnectorAdmin + 'static,
    url_builder: UrlBuilder,
    site_config: &SiteConfig,
    encrypter: coauth_keyring::Encrypter,
    cancellation_token: CancellationToken,
) -> Result<QueueWorker, QueueRunnerError> {
    let shared = State::new_with_tls(
        repository_factory,
        database_url,
        pg_tls_overrides,
        clock,
        notifications.clone(),
        principal,
        url_builder,
        site_config.clone(),
        encrypter,
    );

    build_worker(shared, cancellation_token.child_token()).await
}

async fn build_worker(
    shared: State,
    cancellation_token: CancellationToken,
) -> Result<QueueWorker, QueueRunnerError> {
    let mut worker = QueueWorker::new(shared, cancellation_token).await?;

    register_all_handlers(&mut worker);
    attach_recurring_schedules(&mut worker)?;

    Ok(worker)
}

/// Build the worker **and** spawn it onto the given [`TaskTracker`].
///
/// # Errors
///
/// Returns an error when the initial database connection fails.
#[expect(clippy::too_many_arguments, reason = "this is fine")]
pub async fn init_and_run(
    repository_factory: PgRepositoryFactory,
    database_url: String,
    clock: impl Clock + 'static,
    notifications: &NotificationCenter,
    principal: impl ConnectorAdmin + 'static,
    url_builder: UrlBuilder,
    site_config: &SiteConfig,
    encrypter: coauth_keyring::Encrypter,
    cancellation_token: CancellationToken,
    task_tracker: &TaskTracker,
) -> Result<QueueHealth, QueueRunnerError> {
    init_and_run_with_tls(
        repository_factory,
        database_url,
        coauth_storage_postgres::pg_tls::PgTlsOverrides::default(),
        clock,
        notifications,
        principal,
        url_builder,
        site_config,
        encrypter,
        cancellation_token,
        task_tracker,
    )
    .await
}

/// Build the worker with explicit PostgreSQL TLS overrides and spawn it onto [`TaskTracker`].
#[expect(clippy::too_many_arguments, reason = "this is fine")]
pub async fn init_and_run_with_tls(
    repository_factory: PgRepositoryFactory,
    database_url: String,
    pg_tls_overrides: coauth_storage_postgres::pg_tls::PgTlsOverrides,
    clock: impl Clock + 'static,
    notifications: &NotificationCenter,
    principal: impl ConnectorAdmin + 'static,
    url_builder: UrlBuilder,
    site_config: &SiteConfig,
    encrypter: coauth_keyring::Encrypter,
    cancellation_token: CancellationToken,
    task_tracker: &TaskTracker,
) -> Result<QueueHealth, QueueRunnerError> {
    let shared = State::new_with_tls(
        repository_factory,
        database_url,
        pg_tls_overrides,
        clock,
        notifications.clone(),
        principal,
        url_builder,
        site_config.clone(),
        encrypter,
    );
    // Retain the startup check while supervising subsequent worker instances.
    let first = build_worker(shared.clone(), cancellation_token.child_token()).await?;
    let health = QueueHealth::default();
    let mut first = Some(first);
    task_tracker.spawn(supervisor::run(
        cancellation_token,
        health.clone(),
        move |token, health| {
            let first = first.take();
            let shared = shared.clone();
            async move {
                let worker = match first {
                    Some(worker) => worker,
                    None => build_worker(shared, token).await?,
                };
                worker.run(&health).await
            }
        },
    ));

    Ok(health)
}
