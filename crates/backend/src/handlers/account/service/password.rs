//! Service functions for password management.
//!
//! These functions encapsulate the business logic for changing a user's
//! password while already authenticated. Recovery-session orchestration lives
//! in [`crate::handlers::account::service::recovery`].

use anyhow::Error as AnyhowError;
use coauth_data::user::{UserPasswordRepository, UserRepository};
use coauth_data::{BoxRepository, Clock, RepositoryAccess, RepositoryError, User};
use rand_chacha::rand_core::CryptoRngCore;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::handlers::passwords::{PasswordManager, PasswordValidationError};
use crate::handlers::{Limiter, RequesterFingerprint, make_rng_from};

// ── Change password ───────────────────────────────────────────

#[derive(Debug, Error)]
pub enum ChangePasswordError {
    #[error("password manager is disabled")]
    PasswordDisabled,

    #[error("invalid new password: {0}")]
    InvalidNewPassword(#[from] PasswordValidationError),

    #[error("new password is too weak")]
    PasswordTooWeak,

    #[error("user not found")]
    UserNotFound,

    #[error("password changes are not allowed")]
    PasswordChangesDisabled,

    #[error("no current password set")]
    NoCurrentPassword,

    #[error("current password is required")]
    CurrentPasswordRequired,

    #[error("current password is incorrect")]
    WrongPassword,

    #[error("too many password attempts")]
    RateLimited,

    #[error(transparent)]
    Password(AnyhowError),

    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, Error)]
pub enum VerifyPasswordIfNeededError {
    #[error(transparent)]
    Password(AnyhowError),

    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

/// Change the password for an existing user.
///
/// When `is_admin` is `false`, the `current_password` must be provided and
/// verified against the stored hash. Admins can set a new password without
/// knowing the current one.
///
/// The caller is responsible for verifying ownership (`is_owner_or_admin`)
/// before calling this function.
pub async fn change_password(
    mut repo: BoxRepository,
    rng: &mut (dyn CryptoRngCore + Send),
    clock: &dyn Clock,
    password_manager: &PasswordManager,
    limiter: &Limiter,
    requester: RequesterFingerprint,
    user_id: ulid::Ulid,
    current_password: Option<Zeroizing<String>>,
    new_password: Zeroizing<String>,
    is_admin: bool,
    password_change_allowed: bool,
    keep_browser_session_id: Option<ulid::Ulid>,
    keep_oauth_session_id: Option<ulid::Ulid>,
) -> Result<(), ChangePasswordError> {
    if !password_manager.is_enabled() {
        return Err(ChangePasswordError::PasswordDisabled);
    }

    password_manager.validate_new_password(&new_password)?;

    if !password_manager
        .is_password_complex_enough(&new_password)
        .await
        .map_err(|e| ChangePasswordError::Password(e.into()))?
    {
        return Err(ChangePasswordError::PasswordTooWeak);
    }

    let user = repo
        .user()
        .lookup(user_id)
        .await?
        .ok_or(ChangePasswordError::UserNotFound)?;

    if !is_admin {
        if !password_change_allowed {
            return Err(ChangePasswordError::PasswordChangesDisabled);
        }

        // Rate limit the current-password verification path (per requester IP
        // and per target user), mirroring the login limiter, so the
        // authenticated change-password endpoint cannot be abused to brute
        // force the current password.
        if let Err(error) = limiter.check_password(requester, &user).await {
            tracing::warn!(error = &error as &dyn std::error::Error);
            return Err(ChangePasswordError::RateLimited);
        }

        let active_password = repo
            .user_password()
            .active(&user)
            .await?
            .ok_or(ChangePasswordError::NoCurrentPassword)?;

        let current = current_password.ok_or(ChangePasswordError::CurrentPasswordRequired)?;

        if !password_manager
            .verify(
                active_password.version,
                current,
                active_password.hashed_password,
            )
            .await
            .map_err(ChangePasswordError::Password)?
            .is_success()
        {
            return Err(ChangePasswordError::WrongPassword);
        }
    }

    let (version, hash) = password_manager
        .hash(make_rng_from(rng), new_password)
        .await
        .map_err(ChangePasswordError::Password)?;

    repo.user_password()
        .add(rng, clock, &user, version, hash)
        .await?;

    // Revoke all existing sessions established with the previous password,
    // preserving the session performing this request so the user is not logged
    // out of the device they just used to change their password.
    crate::handlers::account::service::sessions::revoke_user_sessions(
        &mut repo,
        clock,
        &user,
        keep_browser_session_id,
        keep_oauth_session_id,
    )
    .await?;

    repo.save().await?;

    Ok(())
}

pub async fn verify_password_if_needed(
    is_admin: bool,
    password_login_enabled: bool,
    password_manager: &PasswordManager,
    password: Option<Zeroizing<String>>,
    user: &User,
    repo: &mut BoxRepository,
) -> Result<bool, VerifyPasswordIfNeededError> {
    if is_admin {
        return Ok(true);
    }

    if !password_login_enabled {
        return Ok(true);
    }

    let user_password = repo.user_password().active(user).await?;

    let Some(user_password) = user_password else {
        return Ok(true);
    };

    let Some(password) = password else {
        return Ok(false);
    };

    let res = password_manager
        .verify(
            user_password.version,
            password,
            user_password.hashed_password,
        )
        .await
        .map_err(VerifyPasswordIfNeededError::Password)?;

    Ok(res.is_success())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use coauth_data::RepositoryFactory as _;
    use coauth_data::clock::MockClock;
    use coauth_storage_postgres::PgRepositoryFactory;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng;
    use ulid::Ulid;

    use super::*;
    use crate::handlers::passwords::{Hasher, PasswordValidationError};

    #[tokio::test]
    async fn change_password_and_verify_if_needed_enforce_bcrypt_contract_against_postgres() {
        let Some(pool) = coauth_storage_postgres::test_utils::setup_test_pool().await else {
            return;
        };
        let repo_factory = PgRepositoryFactory::new(pool.clone());
        let clock = MockClock::default();
        let mut rng = ChaChaRng::seed_from_u64(77);
        let mut rate_limits = coauth_config::RateLimitingConfig::default();
        rate_limits.login.per_ip.burst = NonZeroU32::new(50).unwrap();
        let limiter = Limiter::new(&rate_limits).unwrap();

        // 8-byte pepper => max password bytes = 71 - 8 = 63.
        let pm = PasswordManager::new(
            0,
            Hasher::bcrypt(Some(4), Some(Zeroizing::new(b"pep12345".to_vec()))),
        );

        let mut repo = repo_factory.create().await.unwrap();
        let user = repo
            .user()
            .add(
                &mut rng,
                &clock,
                format!("chpw-{}", Ulid::generate().to_string().to_lowercase()),
            )
            .await
            .unwrap();
        let initial_pw = "initial-secret-pw".to_owned();
        let (v, hash) = pm
            .hash(&mut rng, Zeroizing::new(initial_pw.clone()))
            .await
            .unwrap();
        repo.user_password()
            .add(&mut rng, &clock, &user, v, hash)
            .await
            .unwrap();
        repo.save().await.unwrap();

        // Empty, NUL, and 64-byte new passwords fail deterministically with InvalidNewPassword.
        for (bad_pw, expected) in [
            (String::new(), PasswordValidationError::Empty),
            ("good\0bad".to_owned(), PasswordValidationError::ContainsNul),
            ("z".repeat(64), PasswordValidationError::TooLong),
        ] {
            let err = change_password(
                repo_factory.create().await.unwrap(),
                &mut rng,
                &clock,
                &pm,
                &limiter,
                RequesterFingerprint::EMPTY,
                user.id,
                Some(Zeroizing::new(initial_pw.clone())),
                Zeroizing::new(bad_pw),
                false,
                true,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, ChangePasswordError::InvalidNewPassword(kind) if kind == expected),
                "unexpected error: {err:?}"
            );
            assert!(!err.to_string().contains("63"));
            assert!(!err.to_string().contains("pep12345"));
        }

        // Over-limit or NUL old password returns WrongPassword (not 500) and
        // verify_password_if_needed returns Ok(false).
        for bad_old in ["a".repeat(64), "init\0ial".to_owned()] {
            let err = change_password(
                repo_factory.create().await.unwrap(),
                &mut rng,
                &clock,
                &pm,
                &limiter,
                RequesterFingerprint::EMPTY,
                user.id,
                Some(Zeroizing::new(bad_old.clone())),
                Zeroizing::new("valid-new-password".to_owned()),
                false,
                true,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, ChangePasswordError::WrongPassword));

            let mut check_repo = repo_factory.create().await.unwrap();
            let ok = verify_password_if_needed(
                false,
                true,
                &pm,
                Some(Zeroizing::new(bad_old)),
                &user,
                &mut check_repo,
            )
            .await
            .unwrap();
            assert!(!ok);
            check_repo.cancel().await.unwrap();
        }

        // Exact 63-byte password succeeds and commits.
        clock.advance(jiff::SignedDuration::from_secs(5));
        let pw63 = "k".repeat(62) + "9";
        change_password(
            repo_factory.create().await.unwrap(),
            &mut rng,
            &clock,
            &pm,
            &limiter,
            RequesterFingerprint::EMPTY,
            user.id,
            Some(Zeroizing::new(initial_pw)),
            Zeroizing::new(pw63.clone()),
            false,
            true,
            None,
            None,
        )
        .await
        .unwrap();

        let mut verify_repo = repo_factory.create().await.unwrap();
        assert!(
            verify_password_if_needed(
                false,
                true,
                &pm,
                Some(Zeroizing::new(pw63)),
                &user,
                &mut verify_repo,
            )
            .await
            .unwrap()
        );
        verify_repo.cancel().await.unwrap();
    }
}
