use anyhow::Error as AnyhowError;
use coauth_config::ArkretConfig;
use coauth_data::upstream_oauth::UpstreamOAuthProviderRepository;
use coauth_data::user::{BrowserSessionRepository, UserPasswordRepository, UserRepository};
use coauth_data::{
    BoxRepository, BrowserSession, Clock, RepositoryAccess, RepositoryError, SiteConfig,
    UpstreamOAuthProvider, UrlBuilder, User,
};
use coauth_principal::ConnectorAdmin;
use rand_chacha::rand_core::CryptoRngCore;
use thiserror::Error;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::handlers::passwords::{LoginPasswordVerification, PasswordManager};
use crate::handlers::{Limiter, RequesterFingerprint, arkret};

#[derive(Debug)]
pub struct PasswordLoginRequestBody {
    pub username_or_email: String,
    pub password: Zeroizing<String>,
    pub user_agent: Option<String>,
    pub requester: RequesterFingerprint,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PasswordLoginOutcome {
    Disabled,
    InvalidCredentials,
    RateLimited,
    AccountDeactivated,
    AccountLocked,
    Authenticated {
        user: User,
        user_session: BrowserSession,
    },
}

#[derive(Debug, Error)]
pub enum PasswordLoginError {
    #[error(transparent)]
    Password(AnyhowError),

    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

pub async fn load_enabled_upstream_providers<R: RepositoryAccess>(
    repo: &mut R,
) -> Result<Vec<UpstreamOAuthProvider>, R::Error> {
    repo.upstream_oauth_provider().all_enabled().await
}

pub async fn login_with_password(
    mut repo: BoxRepository,
    rng: &mut (dyn CryptoRngCore + Send),
    clock: &dyn Clock,
    password_manager: &PasswordManager,
    limiter: &Limiter,
    station: &dyn ConnectorAdmin,
    url_builder: &UrlBuilder,
    arkret_config: &ArkretConfig,
    site_config: &SiteConfig,
    request: PasswordLoginRequestBody,
) -> Result<PasswordLoginOutcome, PasswordLoginError> {
    if !site_config.password_login_enabled {
        return Ok(PasswordLoginOutcome::Disabled);
    }

    // Anti-enumeration: when the username or email is unknown we return
    // the same `InvalidCredentials` outcome the caller would see for a
    // wrong password. Do NOT introduce a more specific "user_not_found"
    // signal — the HTTP response shape is the only thing exposed to the
    // attacker, and giving them a way to distinguish "user exists but
    // bad password" from "no such user" is exactly the leak we are
    // trying to avoid. We also run a dummy password verify so the
    // response latency matches the real-verify path.
    let Some(user) = find_user_by_login_identifier(
        site_config,
        station,
        url_builder,
        arkret_config,
        &mut repo,
        &request.username_or_email,
    )
    .await?
    else {
        password_manager
            .dummy_verify(&mut *rng, request.password)
            .await
            .map_err(PasswordLoginError::Password)?;
        return Ok(PasswordLoginOutcome::InvalidCredentials);
    };

    if limiter
        .check_password(request.requester, &user)
        .await
        .is_err()
    {
        return Ok(PasswordLoginOutcome::RateLimited);
    }

    // Failed-login lockout, before the password is verified: while the account
    // is locked out a correct guess MUST NOT authenticate, otherwise the
    // lockout only delays the attacker instead of stopping the run. The
    // sliding-window limiter above does not cover this — it bounds attempt
    // rate and is spent by successful logins too, so an attacker pacing
    // themselves under the rate guesses indefinitely.
    if limiter.check_login_lockout(&user).await.is_err() {
        return Ok(PasswordLoginOutcome::AccountLocked);
    }

    let Some(user_password) = repo.user_password().active(&user).await? else {
        // The account exists but has no active password (e.g. SSO-only).
        // Match the real-verify timing for the same anti-enumeration reason.
        password_manager
            .dummy_verify(&mut *rng, request.password)
            .await
            .map_err(PasswordLoginError::Password)?;
        return Ok(PasswordLoginOutcome::InvalidCredentials);
    };

    let rehashed = match password_manager
        .verify_for_login(
            &mut *rng,
            user_password.version,
            request.password,
            user_password.hashed_password.clone(),
        )
        .await
    {
        Ok(LoginPasswordVerification::Matched { rehashed }) => rehashed,
        Ok(LoginPasswordVerification::NotMatched) => {
            limiter.record_failed_login(&user).await;
            return Ok(PasswordLoginOutcome::InvalidCredentials);
        }
        Err(error) => return Err(PasswordLoginError::Password(error)),
    };

    // The password verified and the account was not locked out when we
    // checked, so this run is over. Ordering matters: reaching this after a
    // lockout check that passed is what stops a lucky guess mid-lockout from
    // clearing the lockout it should have been refused by.
    limiter.record_successful_login(&user).await;

    if user.deactivated_at.is_some() {
        return Ok(PasswordLoginOutcome::AccountDeactivated);
    }

    if user.locked_at.is_some() {
        return Ok(PasswordLoginOutcome::AccountLocked);
    }

    debug_assert!(user.is_valid());

    let user_session = repo
        .browser_session()
        .add(&mut *rng, clock, &user, request.user_agent)
        .await?;

    if let Some((version, hash)) = rehashed {
        // Updating the verified row keeps a concurrent password reset active.
        repo.user_password()
            .rehash(&user_password, version, hash)
            .await?;
    }

    repo.browser_session()
        .authenticate_with_password(&mut *rng, clock, &user_session, &user_password)
        .await?;

    repo.save().await?;

    Ok(PasswordLoginOutcome::Authenticated { user, user_session })
}

pub async fn logout_browser_session(
    mut repo: BoxRepository,
    clock: &dyn Clock,
    session_id: Option<Ulid>,
) -> Result<Option<BrowserSession>, RepositoryError> {
    let maybe_session = if let Some(session_id) = session_id {
        let maybe_session = repo.browser_session().lookup(session_id).await?;

        if let Some(session) = maybe_session {
            if session.finished_at.is_none() {
                repo.browser_session()
                    .finish(clock, session.clone())
                    .await?;
                Some(session)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    repo.save().await?;

    Ok(maybe_session)
}

async fn find_user_by_email_or_by_username(
    site_config: &SiteConfig,
    repo: &mut BoxRepository,
    username_or_email: &str,
) -> Result<Option<User>, RepositoryError> {
    if site_config.login_with_email_allowed && username_or_email.contains('@') {
        let maybe_user_email = repo.user_email().find_by_email(username_or_email).await?;

        if let Some(user_email) = maybe_user_email {
            let user = repo.user().lookup(user_email.user_id).await?;

            if user.is_some() {
                return Ok(user);
            }
        }
    }

    repo.user().find_by_handle(username_or_email).await
}

async fn find_user_by_login_identifier(
    site_config: &SiteConfig,
    station: &dyn ConnectorAdmin,
    url_builder: &UrlBuilder,
    _arkret_config: &ArkretConfig,
    repo: &mut BoxRepository,
    identifier: &str,
) -> Result<Option<User>, RepositoryError> {
    if let Some(username) = arkret::parse_local_handle(url_builder, identifier)
        && let Some(user) = repo.user().find_by_handle(&username).await?
    {
        return Ok(Some(user));
    }

    let _ = station;
    find_user_by_email_or_by_username(site_config, repo, identifier).await
}

#[cfg(test)]
mod lockout_wiring_tests {
    use std::num::NonZeroU32;

    use coauth_data::RepositoryAccess;
    use coauth_data::user::{UserPasswordRepository, UserRepository};
    use ulid::Ulid;

    use super::*;
    use crate::handlers::test_utils::{TestState, setup};

    const PASSWORD: &str = "this is a good enough password";

    async fn attempt(
        state: &TestState,
        limiter: &Limiter,
        localpart: &str,
        password: &str,
    ) -> PasswordLoginOutcome {
        login_with_password(
            state.repository().await.unwrap(),
            &mut state.rng(),
            &state.clock,
            &state.password_manager,
            limiter,
            state.station_admin.as_ref(),
            &state.url_builder,
            &state.arkret_config,
            &state.site_config,
            PasswordLoginRequestBody {
                username_or_email: localpart.to_owned(),
                password: Zeroizing::new(password.to_owned()),
                user_agent: None,
                requester: RequesterFingerprint::EMPTY,
            },
        )
        .await
        .unwrap()
    }

    /// Pins the failed-login lockout to its production caller.
    ///
    /// The unit tests in `handlers::rate_limit` prove the tracker counts and
    /// locks; nothing there proves `login_with_password` consults it. That is
    /// the exact shape the 2026-07-16 finding describes: a control that exists
    /// but has no caller reads as implemented and stops nothing. Deleting
    /// either `record_failed_login` or `check_login_lockout` from the login
    /// path makes the final assertion below authenticate instead of lock.
    #[tokio::test]
    async fn login_with_password_locks_the_account_after_consecutive_failures() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let state = TestState::from_pool(pool.clone()).await.unwrap();

        let localpart = format!("lockout-{}", Ulid::generate().to_string().to_lowercase());
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut state.rng(), &state.clock, localpart.clone())
            .await
            .unwrap();
        let (version, hashed_password) = state
            .password_manager
            .hash(state.rng(), Zeroizing::new(PASSWORD.to_owned()))
            .await
            .unwrap();
        repo.user_password()
            .add(
                &mut state.rng(),
                &state.clock,
                &user,
                version,
                hashed_password,
            )
            .await
            .unwrap();
        repo.save().await.unwrap();

        let mut rate_limits = coauth_config::RateLimitingConfig::default();
        let threshold = rate_limits.login.lockout.consecutive_failures;
        assert!(threshold > 0, "the shipped default must enable the lockout");
        // This test isolates the lockout wiring. The independent per-IP quota
        // defaults to a three-attempt burst and would otherwise return
        // `RateLimited` before the shipped ten-failure lockout threshold. Keep
        // the production lockout config, but give this one requester enough
        // ordinary attempt budget to reach it and make the final assertion
        // exercise `check_login_lockout`.
        rate_limits.login.per_ip.burst = NonZeroU32::new(threshold + 1).unwrap();
        let limiter = Limiter::new(&rate_limits).unwrap();

        for _ in 0..threshold {
            assert!(
                matches!(
                    attempt(&state, &limiter, &localpart, "wrong password entirely").await,
                    PasswordLoginOutcome::InvalidCredentials
                ),
                "a wrong password must report invalid credentials, not lock immediately"
            );
        }

        // The load-bearing assertion: the CORRECT password now. Without the
        // lockout consulted here this authenticates, which is precisely the
        // brute-force run the control exists to end.
        assert!(
            matches!(
                attempt(&state, &limiter, &localpart, PASSWORD).await,
                PasswordLoginOutcome::AccountLocked
            ),
            "past the threshold even a correct password must be refused"
        );
    }

    #[tokio::test]
    async fn login_with_password_rehashes_legacy_scheme_and_rejects_bad_candidates_without_error() {
        setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let mut state = TestState::from_pool(pool.clone()).await.unwrap();
        let legacy_hasher = crate::handlers::passwords::Hasher::bcrypt(
            Some(4),
            Some(Zeroizing::new(b"old-pep".to_vec())),
        );
        let legacy_only = PasswordManager::new(0, legacy_hasher.clone());

        let localpart = format!("rehash-{}", Ulid::generate().to_string().to_lowercase());
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut state.rng(), &state.clock, localpart.clone())
            .await
            .unwrap();
        let (version, legacy_hash) = legacy_only
            .hash(state.rng(), Zeroizing::new(PASSWORD.to_owned()))
            .await
            .unwrap();
        repo.user_password()
            .add(&mut state.rng(), &state.clock, &user, version, legacy_hash)
            .await
            .unwrap();
        repo.save().await.unwrap();

        // Advance clock so PgUserPasswordRepository::active selects the rehashed row.
        state.clock.advance(jiff::SignedDuration::from_secs(10));
        state.password_manager = PasswordManager::with_legacy(
            0,
            crate::handlers::passwords::Hasher::argon2id(Some(Zeroizing::new(b"new-pep".to_vec()))),
            vec![legacy_hasher],
        );

        let mut rate_limits = coauth_config::RateLimitingConfig::default();
        rate_limits.login.per_ip.burst = NonZeroU32::new(20).unwrap();
        let limiter = Limiter::new(&rate_limits).unwrap();

        // Over-limit and NUL candidate passwords on both existing and unknown users return
        // InvalidCredentials (not Err/500).
        let over_limit = "x".repeat(5000);
        assert!(matches!(
            attempt(&state, &limiter, &localpart, &over_limit).await,
            PasswordLoginOutcome::InvalidCredentials
        ));
        assert!(matches!(
            attempt(&state, &limiter, "nonexistent-user", "abc\0def").await,
            PasswordLoginOutcome::InvalidCredentials
        ));

        // Successful login under legacy scheme atomically rehashes to Argon2id.
        assert!(matches!(
            attempt(&state, &limiter, &localpart, PASSWORD).await,
            PasswordLoginOutcome::Authenticated { .. }
        ));

        let mut repo = state.repository().await.unwrap();
        let active = repo.user_password().active(&user).await.unwrap().unwrap();
        assert!(active.hashed_password.starts_with("$argon2id$"));
        repo.cancel().await.unwrap();
    }
}

#[cfg(test)]
mod postgres_contract_tests {
    use std::num::NonZeroU32;

    use coauth_data::RepositoryFactory as _;
    use coauth_data::clock::MockClock;
    use coauth_storage_postgres::PgRepositoryFactory;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng;

    use super::*;
    use crate::handlers::passwords::Hasher;
    use crate::handlers::test_utils::test_site_config;
    use crate::services::principal_facade::DbConnectorAdmin;

    const PASSWORD: &str = "this is a good enough password";

    #[tokio::test]
    async fn login_rehash_and_bcrypt_rollback_and_bad_candidates_work_against_postgres() {
        crate::handlers::test_utils::setup();
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let repo_factory = PgRepositoryFactory::new(pool.clone());
        let clock = MockClock::default();
        let mut rng = ChaChaRng::seed_from_u64(99);
        let site_config = test_site_config();
        let arkret_config = ArkretConfig::default();
        let url_builder = UrlBuilder::new("https://auth.example.com/".parse().unwrap(), None, None);
        let station = DbConnectorAdmin::new(
            site_config.server_name.clone(),
            repo_factory.clone().boxed(),
            arkret_config.clone(),
            crate::reqwest_client(),
        );
        let mut rate_limits = coauth_config::RateLimitingConfig::default();
        rate_limits.login.per_ip.burst = NonZeroU32::new(50).unwrap();
        let limiter = Limiter::new(&rate_limits).unwrap();

        let legacy_bcrypt = Hasher::bcrypt(Some(4), Some(Zeroizing::new(b"old-pep".to_vec())));
        let active_argon = Hasher::argon2id(Some(Zeroizing::new(b"new-pep".to_vec())));

        let mut repo = repo_factory.create().await.unwrap();
        let localpart = format!("pw-mig-{}", Ulid::generate().to_string().to_lowercase());
        let user = repo
            .user()
            .add(&mut rng, &clock, localpart.clone())
            .await
            .unwrap();
        let (v, legacy_hash) = PasswordManager::new(0, legacy_bcrypt.clone())
            .hash(&mut rng, Zeroizing::new(PASSWORD.to_owned()))
            .await
            .unwrap();
        let legacy_password = repo
            .user_password()
            .add(&mut rng, &clock, &user, v, legacy_hash)
            .await
            .unwrap();
        repo.save().await.unwrap();

        clock.advance(jiff::SignedDuration::from_secs(5));
        let migrated_pm =
            PasswordManager::with_legacy(0, active_argon.clone(), vec![legacy_bcrypt]);

        // Bad candidates (NUL and over-limit) return InvalidCredentials without Err.
        for bad_pw in ["abc\0def".to_owned(), "x".repeat(5000)] {
            let outcome = login_with_password(
                repo_factory.create().await.unwrap(),
                &mut rng,
                &clock,
                &migrated_pm,
                &limiter,
                &station,
                &url_builder,
                &arkret_config,
                &site_config,
                PasswordLoginRequestBody {
                    username_or_email: localpart.clone(),
                    password: Zeroizing::new(bad_pw.clone()),
                    user_agent: None,
                    requester: RequesterFingerprint::EMPTY,
                },
            )
            .await
            .unwrap();
            assert!(matches!(outcome, PasswordLoginOutcome::InvalidCredentials));

            let unknown_outcome = login_with_password(
                repo_factory.create().await.unwrap(),
                &mut rng,
                &clock,
                &migrated_pm,
                &limiter,
                &station,
                &url_builder,
                &arkret_config,
                &site_config,
                PasswordLoginRequestBody {
                    username_or_email: "no-such-user".to_owned(),
                    password: Zeroizing::new(bad_pw),
                    user_agent: None,
                    requester: RequesterFingerprint::EMPTY,
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                unknown_outcome,
                PasswordLoginOutcome::InvalidCredentials
            ));
        }

        // Valid login under legacy bcrypt atomically rehashes to Argon2id.
        let outcome = login_with_password(
            repo_factory.create().await.unwrap(),
            &mut rng,
            &clock,
            &migrated_pm,
            &limiter,
            &station,
            &url_builder,
            &arkret_config,
            &site_config,
            PasswordLoginRequestBody {
                username_or_email: localpart.clone(),
                password: Zeroizing::new(PASSWORD.to_owned()),
                user_agent: None,
                requester: RequesterFingerprint::EMPTY,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome,
            PasswordLoginOutcome::Authenticated { .. }
        ));

        let mut repo = repo_factory.create().await.unwrap();
        let active = repo.user_password().active(&user).await.unwrap().unwrap();
        assert_eq!(active.id, legacy_password.id);
        assert!(active.hashed_password.starts_with("$argon2id$"));

        // Rollback scenario: user with an 80-byte Argon2id password logs in while active scheme is
        // bcrypt.
        let long_pw = "L".repeat(80);
        let long_user_name = format!("pw-long-{}", Ulid::generate().to_string().to_lowercase());
        let long_user = repo
            .user()
            .add(&mut rng, &clock, long_user_name.clone())
            .await
            .unwrap();
        let (v, long_argon_hash) = PasswordManager::new(0, active_argon.clone())
            .hash(&mut rng, Zeroizing::new(long_pw.clone()))
            .await
            .unwrap();
        repo.user_password()
            .add(&mut rng, &clock, &long_user, v, long_argon_hash.clone())
            .await
            .unwrap();
        repo.save().await.unwrap();

        clock.advance(jiff::SignedDuration::from_secs(5));
        let rollback_pm =
            PasswordManager::with_legacy(0, Hasher::bcrypt(Some(4), None), vec![active_argon]);
        let rollback_outcome = login_with_password(
            repo_factory.create().await.unwrap(),
            &mut rng,
            &clock,
            &rollback_pm,
            &limiter,
            &station,
            &url_builder,
            &arkret_config,
            &site_config,
            PasswordLoginRequestBody {
                username_or_email: long_user_name,
                password: Zeroizing::new(long_pw),
                user_agent: None,
                requester: RequesterFingerprint::EMPTY,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            rollback_outcome,
            PasswordLoginOutcome::Authenticated { .. }
        ));
        let mut repo = repo_factory.create().await.unwrap();
        let still_argon = repo
            .user_password()
            .active(&long_user)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_argon.hashed_password, long_argon_hash);
        repo.cancel().await.unwrap();
    }
}
