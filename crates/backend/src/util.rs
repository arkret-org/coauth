use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use coauth_config::{
    AccountConfig, ArkretConfig, BrandingConfig, CaptchaConfig, DatabaseConfig, EmailConfig,
    EmailProviderConfig, EmailSmtpMode, ExperimentalConfig, HttpConfig, PasswordsConfig, PgSslMode,
    PolicyConfig, PolicyEngine, SmsConfig, SmsProviderConfig, TemplatesConfig,
};
use coauth_data::{
    BoxRepositoryFactory, RepositoryAccess, RepositoryFactory, SessionExpirationConfig,
    SessionLimitConfig, SiteConfig, UrlBuilder,
};
use coauth_messaging::NotificationCenter;
use coauth_messaging::email::{Mailer, SmtpCredentials, SmtpMode, Transport as MailTransport};
use coauth_messaging::sms::{SmsSender, SmsTransport};
use coauth_principal::{ConnectorAdmin, ConnectorRegistry};
use coauth_templates::{SiteConfigExt, Templates};
use diesel_async::pooled_connection::deadpool::{
    Hook as DieselPoolHook, HookError as DieselPoolHookError, Pool as DieselPool,
};
use diesel_async::pooled_connection::{
    AsyncDieselConnectionManager, ManagerConfig, PoolError as AsyncPoolError,
};
use diesel_async::{AsyncPgConnection, SimpleAsyncConnection};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use crate::handlers::passwords::PasswordManager;
use crate::policy::PolicyFactory;

fn cleanup_pooled_postgres_connection() -> DieselPoolHook<AsyncPgConnection> {
    DieselPoolHook::async_fn(|conn: &mut AsyncPgConnection, _metrics| {
        Box::pin(async move {
            // Pooled sessions must be reset before reuse. `ROLLBACK` clears any
            // leaked transaction, and `pg_advisory_unlock_all()` clears leader
            // locks that are session-scoped.
            tokio::time::timeout(
                Duration::from_secs(5),
                conn.batch_execute("ROLLBACK; SELECT pg_advisory_unlock_all();"),
            )
            .await
            .map_err(|_| {
                DieselPoolHookError::Message("PostgreSQL session cleanup timed out".into())
            })?
            .map_err(|error| DieselPoolHookError::Backend(AsyncPoolError::QueryError(error)))?;

            Ok(())
        })
    })
}

/// Check whether `c` is a valid character for a handle.
fn valid_handle_character(c: char) -> bool {
    c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || c == '='
        || c == '_'
        || c == '-'
        || c == '.'
        || c == '/'
        || c == '+'
}

/// Check whether `handle` is a valid handle.
///
/// Handles must be non-empty, at most 255 characters, must not start with
/// an underscore, and may only contain lowercase ASCII letters, digits, and
/// the characters `= _ - . / +`.
pub fn handle_valid(handle: &str) -> bool {
    if handle.is_empty() || handle.len() > 255 {
        return false;
    }

    // Should not start with an underscore
    if handle.starts_with('_') {
        return false;
    }

    // Should only contain valid characters
    if !handle.chars().all(valid_handle_character) {
        return false;
    }

    true
}

/// Compare bearer-style secrets without leaking the matching prefix length.
#[must_use]
pub fn constant_time_token_eq(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    left.ct_eq(&right).into()
}

fn hasher_from_loaded(
    algorithm: coauth_config::passwords::Algorithm,
    cost: Option<u32>,
    secret: Option<zeroize::Zeroizing<Vec<u8>>>,
) -> crate::handlers::passwords::Hasher {
    use crate::handlers::passwords::Hasher;
    match algorithm {
        coauth_config::passwords::Algorithm::Pbkdf2 => Hasher::pbkdf2(secret),
        coauth_config::passwords::Algorithm::Bcrypt => Hasher::bcrypt(cost, secret),
        coauth_config::passwords::Algorithm::Argon2id => Hasher::argon2id(secret),
    }
}

pub async fn password_manager_from_config(
    config: &PasswordsConfig,
) -> Result<PasswordManager, anyhow::Error> {
    if !config.enabled() {
        return Ok(PasswordManager::disabled());
    }

    let (algorithm, cost, secret) = config.load().await?;
    let hasher = hasher_from_loaded(algorithm, cost, secret);
    let legacy = config
        .load_legacy()
        .await?
        .into_iter()
        .map(|(alg, c, s)| hasher_from_loaded(alg, c, s))
        .collect();
    Ok(PasswordManager::with_legacy(
        config.minimum_complexity(),
        hasher,
        legacy,
    ))
}

pub fn mailer_from_config(
    config: &EmailConfig,
    templates: &Templates,
) -> Result<Mailer, anyhow::Error> {
    let from = config
        .from
        .parse()
        .context("invalid email configuration: invalid 'from' address")?;
    let reply_to = config
        .reply_to
        .parse()
        .context("invalid email configuration: invalid 'reply_to' address")?;
    let transport = match &config.provider {
        EmailProviderConfig::Blackhole => MailTransport::blackhole(),
        EmailProviderConfig::Smtp(provider) => {
            let credentials = match (&provider.username, &provider.password) {
                (Some(username), Some(password)) => Some(SmtpCredentials::new(
                    username.to_owned(),
                    password.to_owned(),
                )),
                (None, None) => None,
                _ => {
                    anyhow::bail!("invalid email configuration: missing username or password");
                }
            };

            let mode = match provider.mode {
                EmailSmtpMode::Plain => SmtpMode::Plain,
                EmailSmtpMode::StartTls => SmtpMode::StartTls,
                EmailSmtpMode::Tls => SmtpMode::Tls,
            };

            MailTransport::smtp(mode, &provider.hostname, provider.port, credentials)
                .context("failed to build SMTP transport")?
        }
        EmailProviderConfig::Sendmail(provider) => {
            MailTransport::sendmail(Some(provider.command.clone()))
        }
        EmailProviderConfig::HttpWebhook(provider) => MailTransport::http_webhook(
            crate::reqwest_client(),
            provider
                .url
                .parse()
                .context("invalid email configuration: invalid provider.url")?,
            provider.api_key.clone(),
            provider.headers.clone(),
        ),
        EmailProviderConfig::PaloudInternal(provider) => MailTransport::paloud_internal(
            crate::reqwest_client(),
            provider
                .url
                .parse()
                .context("invalid email configuration: invalid provider.url")?,
            provider.key_id.clone(),
            provider.secret.clone(),
            provider.workspace.clone(),
        ),
        EmailProviderConfig::Resend(provider) => MailTransport::resend(
            crate::reqwest_client(),
            provider
                .base_url
                .parse()
                .context("invalid email configuration: invalid provider.base_url")?,
            provider.api_key.clone(),
        ),
        EmailProviderConfig::Sendgrid(provider) => MailTransport::sendgrid(
            crate::reqwest_client(),
            provider
                .base_url
                .parse()
                .context("invalid email configuration: invalid provider.base_url")?,
            provider.api_key.clone(),
        ),
        EmailProviderConfig::Twilio(provider) => MailTransport::twilio(
            crate::reqwest_client(),
            provider
                .base_url
                .parse()
                .context("invalid email configuration: invalid provider.base_url")?,
            provider.api_key.clone(),
        ),
        EmailProviderConfig::Brevo(provider) => MailTransport::brevo(
            crate::reqwest_client(),
            provider
                .base_url
                .parse()
                .context("invalid email configuration: invalid provider.base_url")?,
            provider.api_key.clone(),
        ),
        EmailProviderConfig::AwsSes(provider) => MailTransport::aws_ses(
            crate::reqwest_client(),
            provider.region.clone(),
            provider.access_key_id.clone(),
            provider.secret_access_key.clone(),
            provider.session_token.clone(),
            provider
                .endpoint
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("invalid email configuration: invalid provider.endpoint")?,
            provider.configuration_set_name.clone(),
        ),
    };

    Ok(Mailer::new(templates.clone(), transport, from, reply_to))
}

pub fn sms_sender_from_config(config: &SmsConfig) -> Result<SmsSender, anyhow::Error> {
    let transport = match &config.provider {
        SmsProviderConfig::Blackhole => SmsTransport::blackhole(),
        SmsProviderConfig::Twilio(provider) => SmsTransport::twilio_with_client(
            crate::reqwest_client(),
            provider.account_sid.clone(),
            provider.auth_token.clone(),
            provider.from_number.clone(),
        ),
        SmsProviderConfig::HttpWebhook(provider) => SmsTransport::http_webhook_with_client(
            crate::reqwest_client(),
            provider
                .url
                .parse()
                .context("invalid sms configuration: invalid provider.url")?,
            provider.api_key.clone(),
            provider.from_number.clone(),
        ),
        SmsProviderConfig::AliyunSms(provider) => SmsTransport::aliyun_with_client(
            crate::reqwest_client(),
            provider.access_key_id.clone(),
            provider.access_key_secret.clone(),
            provider.sign_name.clone(),
            provider.template_code.clone(),
        ),
        SmsProviderConfig::TencentCloudSms(provider) => SmsTransport::tencent_cloud_with_client(
            crate::reqwest_client(),
            provider.secret_id.clone(),
            provider.secret_key.clone(),
            provider.sdk_app_id.clone(),
            provider.sign_name.clone(),
            provider.template_id.clone(),
        ),
        SmsProviderConfig::PaloudInternal(provider) => SmsTransport::paloud_internal_with_client(
            crate::reqwest_client(),
            provider
                .url
                .parse()
                .context("invalid sms configuration: invalid provider.url")?,
            provider.key_id.clone(),
            provider.secret.clone(),
            provider.workspace.clone(),
        ),
    };

    Ok(SmsSender::new(transport))
}

pub fn notification_center_from_config(
    email_config: &EmailConfig,
    sms_config: &SmsConfig,
    templates: &Templates,
) -> Result<NotificationCenter, anyhow::Error> {
    let mailer = mailer_from_config(email_config, templates)?;
    let sms = sms_sender_from_config(sms_config)?;
    Ok(NotificationCenter::email_only(mailer).with_sms(sms))
}

/// Test the connection to the mailer in a background task
pub fn test_mailer_in_background(mailer: &Mailer, timeout: Duration) {
    let mailer = mailer.clone();

    let span = tracing::info_span!("cli.test_mailer");
    tokio::spawn(async move {
        match tokio::time::timeout(timeout, mailer.test_connection()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(
                    error = &err as &dyn std::error::Error,
                    "Could not connect to the mail backend, tasks sending mails may fail!"
                );
            }
            Err(_) => {
                tracing::warn!("Timed out while testing the mail backend connection, tasks sending mails may fail!");
            }
        }
    }
    .instrument(span));
}

pub async fn policy_factory_from_config(
    config: &PolicyConfig,
    _experimental_config: &ExperimentalConfig,
) -> Result<PolicyFactory, anyhow::Error> {
    match config.engine {
        PolicyEngine::Cedar => {
            #[cfg(feature = "cedar")]
            {
                let path = config
                    .cedar_policy_file
                    .clone()
                    .unwrap_or_else(default_cedar_policy_path);
                PolicyFactory::load_cedar_from_file(path.as_str())
                    .await
                    .with_context(|| format!("failed to load Cedar policy from {path}"))
            }

            #[cfg(not(feature = "cedar"))]
            anyhow::bail!(
                "Cedar policy engine is not available. \
                 Recompile with the `cedar` feature to enable it."
            )
        }
    }
}

#[cfg(feature = "cedar")]
fn default_cedar_policy_path() -> camino::Utf8PathBuf {
    let installed_path = camino::Utf8PathBuf::from("/usr/local/share/coauth/cedar/default.cedar");
    if installed_path.exists() {
        return installed_path;
    }

    let checkout_path = camino::Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../policies/cedar/default.cedar");
    if checkout_path.exists() {
        return checkout_path;
    }

    installed_path
}

pub fn captcha_config_from_config(
    captcha_config: &CaptchaConfig,
) -> Result<Option<coauth_data::CaptchaConfig>, anyhow::Error> {
    let Some(service) = captcha_config.service else {
        return Ok(None);
    };

    let service = match service {
        coauth_config::CaptchaServiceKind::RecaptchaV2 => coauth_data::CaptchaService::RecaptchaV2,
        coauth_config::CaptchaServiceKind::CloudflareTurnstile => {
            coauth_data::CaptchaService::CloudflareTurnstile
        }
        coauth_config::CaptchaServiceKind::HCaptcha => coauth_data::CaptchaService::HCaptcha,
    };

    Ok(Some(coauth_data::CaptchaConfig {
        service,
        site_key: captcha_config
            .site_key
            .clone()
            .context("missing site key")?,
        secret_key: captcha_config
            .secret_key
            .clone()
            .context("missing secret key")?,
    }))
}

pub fn site_config_from_config(
    branding_config: &BrandingConfig,
    http_config: &HttpConfig,
    experimental_config: &ExperimentalConfig,
    password_config: &PasswordsConfig,
    account_config: &AccountConfig,
    captcha_config: &CaptchaConfig,
    sms_config: &SmsConfig,
) -> Result<SiteConfig, anyhow::Error> {
    let captcha = captcha_config_from_config(captcha_config)?;
    let session_expiration = experimental_config
        .inactive_session_expiration
        .as_ref()
        .map(|c| SessionExpirationConfig {
            oauth_session_inactivity_ttl: c.expire_oauth_sessions.then_some(c.ttl),
            user_session_inactivity_ttl: c.expire_user_sessions.then_some(c.ttl),
        });

    Ok(SiteConfig {
        access_token_ttl: experimental_config.access_token_ttl,
        server_name: server_name_from_public_base(&http_config.public_base_url),
        policy_uri: branding_config.policy_uri.clone(),
        tos_uri: branding_config.tos_uri.clone(),
        imprint: branding_config.imprint.clone(),
        password_login_enabled: password_config.enabled(),
        password_registration_enabled: password_config.enabled()
            && account_config.password_registration_enabled,
        password_registration_contact_required: account_config
            .password_registration_contact_required,
        registration_email_delivery_bypass_allowed: account_config
            .registration_email_delivery_bypass_allowed,
        registration_token_required: account_config.registration_token_required,
        bootstrap_admin_token: account_config.bootstrap_admin_token.clone(),
        email_change_allowed: account_config.email_change_allowed,
        displayname_change_allowed: account_config.displayname_change_allowed,
        password_change_allowed: password_config.enabled()
            && account_config.password_change_allowed,
        account_recovery_allowed: password_config.enabled()
            && account_config.password_recovery_enabled,
        account_deactivation_allowed: account_config.account_deactivation_allowed,
        captcha,
        minimum_password_complexity: password_config.minimum_complexity(),
        session_expiration,
        login_with_email_allowed: account_config.login_with_email_allowed,
        admin_portal_url: account_config.admin_portal_url.clone(),
        bound_sessions_available: {
            use coauth_config::http::Resource;
            http_config.listeners.iter().any(|listener| {
                let resources = &listener.resources;
                resources.iter().any(|r| matches!(r, Resource::Human))
                    && resources.iter().any(|r| matches!(r, Resource::RestApi))
            })
        },
        plan_management_iframe_uri: experimental_config.plan_management_iframe_uri.clone(),
        session_limit: experimental_config
            .session_limit
            .as_ref()
            .map(|c| SessionLimitConfig {
                soft_limit: c.soft_limit,
                hard_limit: c.hard_limit,
            }),
        phone_verification_enabled: !matches!(&sms_config.provider, SmsProviderConfig::Blackhole),
    })
}

fn server_name_from_public_base(public_base_url: &url::Url) -> String {
    let host = public_base_url.host_str().unwrap_or("localhost");
    match public_base_url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

pub async fn templates_from_config(
    config: &TemplatesConfig,
    site_config: &SiteConfig,
    url_builder: &UrlBuilder,
    strict: bool,
) -> Result<Templates, anyhow::Error> {
    let default_locale = match config.default_locale.as_deref() {
        Some(raw) => raw.parse::<icu_locid::Locale>().with_context(|| {
            format!("Invalid templates.default_locale {raw:?} in configuration")
        })?,
        None => icu_locid::locale!("en"),
    };

    Templates::load_with_default_locale(
        config.path.clone(),
        url_builder.clone(),
        config.translations_path.clone(),
        default_locale,
        site_config.templates_branding(),
        site_config.templates_features(),
        strict,
    )
    .await
    .with_context(|| format!("Failed to load the templates at {}", config.path))
}

/// Build a connection string from the [`DatabaseConfig`] for use with
/// diesel-async.
///
/// This mirrors the logic from [`database_connect_options_from_config`] but
/// produces a plain URL string suitable for
/// [`AsyncDieselConnectionManager`].
pub fn database_url_from_config(config: &DatabaseConfig) -> Result<String, anyhow::Error> {
    if let Some(uri) = config.uri.as_deref() {
        return Ok(uri.to_owned());
    }

    let mut url = String::from("postgres://");
    if let Some(username) = config.username.as_deref() {
        url.push_str(username);
        if let Some(password) = config.password.as_deref() {
            url.push(':');
            url.push_str(password);
        }
        url.push('@');
    }
    if let Some(host) = config.host.as_deref() {
        url.push_str(host);
    } else if config.socket.is_none() {
        url.push_str("localhost");
    }
    if let Some(port) = config.port {
        url.push(':');
        url.push_str(&port.to_string());
    }
    if let Some(database) = config.database.as_deref() {
        url.push('/');
        url.push_str(database);
    }
    url.push_str("?application_name=coauth");
    if let Some(socket) = config.socket.as_deref() {
        url.push_str("&host=");
        url.push_str(socket.as_str());
    }

    Ok(url)
}

/// Extract explicit PostgreSQL TLS settings from [`DatabaseConfig`].
pub fn pg_tls_overrides_from_config(
    config: &DatabaseConfig,
) -> coauth_storage_postgres::pg_tls::PgTlsOverrides {
    use coauth_storage_postgres::pg_tls::PgSslMode as StorageSslMode;
    coauth_storage_postgres::pg_tls::PgTlsOverrides {
        ssl_mode: config.ssl_mode.map(|mode| match mode {
            PgSslMode::Disable => StorageSslMode::Disable,
            PgSslMode::Allow => StorageSslMode::Allow,
            PgSslMode::Prefer => StorageSslMode::Prefer,
            PgSslMode::Require => StorageSslMode::Require,
            PgSslMode::VerifyCa => StorageSslMode::VerifyCa,
            PgSslMode::VerifyFull => StorageSslMode::VerifyFull,
        }),
        ca_pem: config.ssl_ca.clone(),
        ca_file: config.ssl_ca_file.clone(),
        client_cert_pem: config.ssl_certificate.clone(),
        client_cert_file: config.ssl_certificate_file.clone(),
        client_key_pem: config.ssl_key.clone(),
        client_key_file: config.ssl_key_file.clone(),
    }
}

/// Create a diesel-async deadpool connection pool from the configuration.
///
/// This pool is used by [`PgRepositoryFactory`] for all non-migration
/// database access.
#[tracing::instrument(name = "db.connect.diesel", skip_all)]
pub async fn diesel_pool_from_config(
    config: &DatabaseConfig,
) -> Result<DieselPool<AsyncPgConnection>, anyhow::Error> {
    let url = database_url_from_config(config)?;
    let tls_overrides = pg_tls_overrides_from_config(config);
    let target =
        coauth_storage_postgres::pg_tls::PgTarget::parse_with_overrides(&url, &tls_overrides)?;
    let mut manager_config = ManagerConfig::<AsyncPgConnection>::default();
    manager_config.custom_setup = Box::new(move |_| {
        let target = target.clone();
        Box::pin(async move {
            let mut conn = retry_transport_connection(|| target.establish_diesel()).await?;
            coauth_storage_postgres::pool::configure_connection(&mut conn)
                .await
                .map_err(diesel::ConnectionError::CouldntSetupConfiguration)?;
            Ok(conn)
        })
    });
    let manager =
        AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(url, manager_config);
    let pool = DieselPool::builder(manager)
        .max_size(config.max_connections.get() as usize)
        .wait_timeout(Some(config.connect_timeout))
        .create_timeout(Some(config.connect_timeout))
        .recycle_timeout(Some(std::time::Duration::from_secs(5)))
        .pre_recycle(cleanup_pooled_postgres_connection())
        .runtime(deadpool::Runtime::Tokio1)
        .build()
        .context("could not build diesel connection pool")?;
    Ok(pool)
}

fn is_transport_connection_failure(error: &diesel::ConnectionError) -> bool {
    match error {
        diesel::ConnectionError::BadConnection(reason) => reason == "error connecting to server",
        diesel::ConnectionError::CouldntSetupConfiguration(
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UnableToSendCommand,
                information,
            ),
        ) => information.message() == "error connecting to server",
        _ => false,
    }
}

/// Retry only a transport failure while establishing a new connection. No
/// application SQL has run, and the pool's existing create deadline bounds
/// the complete attempt. Authentication and configuration errors propagate.
async fn retry_transport_connection<T, F, Fut>(mut connect: F) -> diesel::ConnectionResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = diesel::ConnectionResult<T>>,
{
    for attempt in 0..3 {
        match connect().await {
            Err(ref error) if is_transport_connection_failure(error) && attempt < 2 => {
                tracing::warn!(
                    attempt = attempt + 1,
                    "Database transport connection failed before SQL; retrying"
                );
                tokio::time::sleep(Duration::from_millis(200 * (attempt + 1))).await;
            }
            result => return result,
        }
    }
    unreachable!("the last connection attempt always returns")
}

/// Update the policy factory dynamic data from the database and spawn a
/// task to periodically refresh it. Lives in `util.rs` rather than the
/// `policy` crate because it wires together a policy factory with a
/// repository factory + task tracker, which are backend-level concerns.
pub async fn load_policy_factory_dynamic_data_continuously(
    policy_factory: &Arc<PolicyFactory>,
    repository_factory: BoxRepositoryFactory,
    cancellation_token: CancellationToken,
    task_tracker: &TaskTracker,
) -> Result<(), anyhow::Error> {
    let policy_factory = policy_factory.clone();

    // Static providers ignore dynamic data, so there is no point
    // loading it from the database or spawning a periodic refresh task.
    if !policy_factory.supports_dynamic_data() {
        tracing::debug!(
            "Policy backend does not support dynamic data; skipping dynamic data polling"
        );
        return Ok(());
    }

    load_policy_factory_dynamic_data(&policy_factory, &*repository_factory).await?;

    task_tracker.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_mins(1));

        loop {
            tokio::select! {
                () = cancellation_token.cancelled() => {
                    return;
                }
                _ = interval.tick() => {}
            }

            if let Err(err) =
                load_policy_factory_dynamic_data(&policy_factory, &*repository_factory).await
            {
                tracing::error!(
                    error = ?err,
                    "Failed to load policy factory dynamic data"
                );
                cancellation_token.cancel();
                return;
            }
        }
    });

    Ok(())
}

/// Update the policy factory dynamic data from the database
#[tracing::instrument(name = "policy.load_dynamic_data", skip_all)]
pub async fn load_policy_factory_dynamic_data(
    policy_factory: &PolicyFactory,
    repository_factory: &(dyn RepositoryFactory + Send + Sync),
) -> Result<(), anyhow::Error> {
    let mut repo = repository_factory
        .read()
        .await
        .context("Failed to acquire database connection")?;

    let policy_data = repo.policy_data().get().await;
    repo.cancel()
        .await
        .context("Failed to close read-only policy transaction")?;

    if let Some(data) = policy_data? {
        let id = data.id;
        let updated = policy_factory.set_dynamic_data(data).await?;
        if updated {
            tracing::info!(policy_data.id = %id, "Loaded dynamic policy data from the database");
        }
    }

    Ok(())
}

/// Create the local principal account facade used by account/profile flows.
///
/// Backed by coauth's own Postgres (`users`) via `repository_factory` — see
/// [`crate::services::principal_facade::DbConnectorAdmin`]. Replaces the
/// former in-memory mock, which lost all state on restart.
pub fn station_connection_from_config(
    site_config: &SiteConfig,
    repository_factory: BoxRepositoryFactory,
    arkret_config: ArkretConfig,
    http_client: reqwest::Client,
    keyring: &coauth_keyring::Keyring,
    url_builder: &UrlBuilder,
) -> Result<(Arc<dyn ConnectorAdmin>, ConnectorRegistry), anyhow::Error> {
    let source_trust_domain = arkret_identifiers::TrustDomainId::new(
        crate::handlers::arkret::trust_domain_for(url_builder, &arkret_config),
    )
    .map_err(|error| anyhow::anyhow!("configured Arkret trust domain is invalid: {error}"))?;

    let provider = Arc::new(
        crate::services::principal_facade::DbConnectorAdmin::new(
            site_config.server_name.clone(),
            repository_factory,
            arkret_config,
            http_client,
        )
        .with_peer_signing(keyring.clone(), source_trust_domain, url_builder.clone()),
    );
    let admin: Arc<dyn ConnectorAdmin> = provider.clone();
    let mut registry = ConnectorRegistry::new();
    registry.register(provider);
    Ok((admin, registry))
}

#[cfg(test)]
mod tests {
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
        let Some(_database_lease) = coauth_storage_postgres::test_utils::setup_test_pool().await
        else {
            return;
        };
        let database_url = coauth_config::runtime_var("DATABASE_URL")
            .expect("the test database lease requires DATABASE_URL");
        let config = DatabaseConfig {
            uri: Some(database_url),
            max_connections: NonZeroU32::new(1).unwrap(),
            ..Default::default()
        };
        let pool = diesel_pool_from_config(&config).await.unwrap();
        let row_id = Uuid::now_v7();
        let table_name = format!("codex_pool_cleanup_test_{}", Uuid::now_v7().simple());

        {
            let mut conn = pool.get().await.unwrap();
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

        // Legacy schemes are wired through password_manager_from_config and support rehash.
        let config: PasswordsConfig = serde_json::from_value(serde_json::json!({
            "scheme": { "algorithm": "argon2id", "secret": "new-pepper" },
            "legacy_schemes": [
                { "algorithm": "bcrypt", "cost": 4, "secret": "old-pepper" }
            ]
        }))
        .unwrap();
        let manager = password_manager_from_config(&config).await.unwrap();
        let legacy_only: PasswordsConfig = serde_json::from_value(serde_json::json!({
            "scheme": { "algorithm": "bcrypt", "cost": 4, "secret": "old-pepper" }
        }))
        .unwrap();
        let legacy_manager = password_manager_from_config(&legacy_only).await.unwrap();
        let (_, legacy_hash) = legacy_manager
            .hash(&mut rng, Zeroizing::new("hunter2".to_owned()))
            .await
            .unwrap();
        let outcome = manager
            .verify_for_login(
                &mut rng,
                1,
                Zeroizing::new("hunter2".to_owned()),
                legacy_hash,
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            crate::handlers::passwords::LoginPasswordVerification::Matched {
                rehashed: Some((1, _))
            }
        ));
    }
}
