// Copyright 2024, 2025 Taidge Ltd.
// Copyright 2022-2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use pbkdf2::Pbkdf2;
use rand_core::{CryptoRng, RngCore, SeedableRng};
use thiserror::Error;
use zeroize::Zeroizing;
use zxcvbn::zxcvbn;

pub type SchemeVersion = u16;

const BCRYPT_MIN_COST: u32 = 4;
const BCRYPT_MAX_COST: u32 = 31;
const BCRYPT_DEFAULT_COST: u32 = 12;
const BCRYPT_MAX_INPUT_BYTES: usize = 71;
const MAX_NON_BCRYPT_PASSWORD_BYTES: usize = 4096;
const DUMMY_PASSWORD: &[u8] = b"x";

/// Validation error for newly supplied passwords.
///
/// Messages are intentionally static and never echo the password, pepper, or
/// remaining byte budget (which would reveal `pepper.len()`).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PasswordValidationError {
    #[error("Password manager is disabled")]
    Disabled,
    #[error("Password cannot be empty")]
    Empty,
    #[error("Password contains unsupported NUL byte")]
    ContainsNul,
    #[error("Password exceeds maximum allowed length")]
    TooLong,
}

/// Outcome of verifying a password for login, including an optional rehashed
/// replacement when the bcrypt work factor needs updating.
#[must_use]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum LoginPasswordVerification {
    /// The supplied password did not match.
    NotMatched,
    /// The supplied password matched. When `rehashed` is `Some`, the caller
    /// should persist the new `(version, hash)` in the same transaction.
    Matched {
        rehashed: Option<(SchemeVersion, String)>,
    },
}

/// Outcome of verifying a password against its stored hash.
#[must_use]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum PasswordVerificationResult {
    /// The supplied password matched.
    Matched,
    /// The supplied password did not match.
    NotMatched,
}

impl PasswordVerificationResult {
    fn matched() -> Self {
        Self::Matched
    }

    fn not_matched() -> Self {
        Self::NotMatched
    }
}

impl PasswordVerificationResult {
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Matched)
    }
}

impl From<bool> for PasswordVerificationResult {
    fn from(ok: bool) -> Self {
        if ok {
            Self::matched()
        } else {
            Self::not_matched()
        }
    }
}

#[derive(Debug, Error)]
#[error("Password manager is disabled")]
pub struct PasswordManagerDisabledError;

#[derive(Clone, Debug)]
pub struct PasswordManager {
    inner: Option<Arc<InnerPasswordManager>>,
}

struct InnerPasswordManager {
    /// Minimum complexity score of new passwords (between 0 and 4) as evaluated
    /// by zxcvbn.
    minimum_complexity: u8,
    current_hasher: Hasher,
}

impl std::fmt::Debug for InnerPasswordManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InnerPasswordManager")
            .field("minimum_complexity", &self.minimum_complexity)
            .field("current_hasher", &self.current_hasher)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerificationMatch {
    NotMatched,
    CurrentMatched,
    CostUpgrade,
}

impl InnerPasswordManager {
    fn verify_blocking(
        &self,
        hashed_password: &str,
        password: &[u8],
    ) -> Result<VerificationMatch, anyhow::Error> {
        let outcome = self
            .current_hasher
            .verify_candidate(hashed_password, password)?;
        Ok(if !outcome.is_success() {
            VerificationMatch::NotMatched
        } else if self.current_hasher.needs_rehash(hashed_password) {
            VerificationMatch::CostUpgrade
        } else {
            VerificationMatch::CurrentMatched
        })
    }
}

// The blocking task owns its permit even if the caller disconnects.
// Bound memory use across all managers, including unknown-user verification.
static PASSWORD_WORK: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| {
        tokio::sync::Semaphore::new(
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(8),
        )
    });

async fn password_work<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let permit = PASSWORD_WORK
        .acquire()
        .await
        .expect("password semaphore is never closed");
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
}

impl PasswordManager {
    /// Creates a password manager with one active hasher and complexity score.
    #[must_use]
    pub fn new(minimum_complexity: u8, hasher: Hasher) -> Self {
        Self {
            inner: Some(Arc::new(InnerPasswordManager {
                minimum_complexity,
                current_hasher: hasher,
            })),
        }
    }

    /// Creates a new disabled password manager
    #[must_use]
    pub const fn disabled() -> Self {
        Self { inner: None }
    }

    /// Checks if the password manager is enabled or not
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Get the inner password manager
    ///
    /// # Errors
    ///
    /// Returns an error if the password manager is disabled
    fn get_inner(&self) -> Result<Arc<InnerPasswordManager>, PasswordManagerDisabledError> {
        self.inner.clone().ok_or(PasswordManagerDisabledError)
    }

    /// Validate a newly supplied password against the active hashing scheme
    /// input contract (non-empty, no NUL bytes, and within UTF-8 byte bounds)
    /// before complexity checks or hashing.
    pub fn validate_new_password(&self, password: &str) -> Result<(), PasswordValidationError> {
        let inner = self
            .inner
            .as_ref()
            .ok_or(PasswordValidationError::Disabled)?;
        inner.current_hasher.validate_new_password(password)
    }

    /// Returns true if and only if the given password satisfies the minimum
    /// complexity requirements.
    ///
    /// # Errors
    ///
    /// Returns an error if the password manager is disabled
    pub async fn is_password_complex_enough(
        &self,
        password: &str,
    ) -> Result<bool, PasswordManagerDisabledError> {
        let inner = self.get_inner()?;
        let password = Zeroizing::new(password.to_owned());
        password_work(move || u8::from(zxcvbn(&password, &[]).score()) >= inner.minimum_complexity)
            .await
            .map_err(|_| PasswordManagerDisabledError)
    }

    /// Run a dummy hash with the supplied password to produce timing
    /// equivalent to a real [`PasswordManager::verify`] call against the
    /// current scheme.
    ///
    /// Use this on login paths where the username is unknown or has no
    /// active password, so attackers cannot use response latency to
    /// distinguish "user exists but bad password" from "no such user".
    /// The hash output is discarded.
    ///
    /// For candidate inputs that contain NUL bytes or exceed the scheme byte
    /// limit, a valid dummy input is hashed so the timing remains constant and
    /// `Ok(())` is returned without triggering a server error.
    ///
    /// Silently returns `Ok(())` if the password manager is disabled, so
    /// the caller does not need to special-case that path.
    #[tracing::instrument(name = "passwords.dummy_verify", skip_all)]
    pub async fn dummy_verify<R: CryptoRng + RngCore + Send>(
        &self,
        rng: R,
        password: Zeroizing<String>,
    ) -> Result<(), anyhow::Error> {
        let Some(inner) = self.inner.clone() else {
            return Ok(());
        };

        // Seed a future-local RNG so the RNG passed in parameters doesn't have to be
        // 'static
        let rng = rand_chacha::ChaChaRng::from_rng(rng)?;
        let span = tracing::Span::current();

        password_work(move || {
            span.in_scope(move || {
                inner
                    .current_hasher
                    .dummy_hash_blocking(rng, password.as_bytes())
            })
        })
        .await??;

        Ok(())
    }

    /// Hash a password with the default hashing scheme.
    /// Returns the version of the hashing scheme used and the hashed password.
    ///
    /// # Errors
    ///
    /// Returns an error if the password violates the input contract, hashing
    /// fails, or the password manager is disabled.
    #[tracing::instrument(name = "passwords.hash", skip_all)]
    pub async fn hash<R: CryptoRng + RngCore + Send>(
        &self,
        rng: R,
        password: Zeroizing<String>,
    ) -> Result<(SchemeVersion, String), anyhow::Error> {
        let inner = self.get_inner()?;
        inner.current_hasher.validate_new_password(&password)?;

        // Seed a future-local RNG so the RNG passed in parameters doesn't have to be
        // 'static
        let rng = rand_chacha::ChaChaRng::from_rng(rng)?;
        let span = tracing::Span::current();

        let hashed = password_work(move || {
            span.in_scope(move || inner.current_hasher.hash_blocking(rng, password))
        })
        .await??;

        Ok((1, hashed))
    }

    /// Verify a password hash for the given hashing scheme.
    ///
    /// Candidate passwords that contain NUL bytes or exceed the scheme byte
    /// limit perform a constant-time dummy verification and return `NotMatched`.
    ///
    /// # Errors
    ///
    /// Returns an error if the password hash verification failed or if the
    /// password manager is disabled
    #[tracing::instrument(name = "passwords.verify", skip_all, fields(%scheme))]
    pub async fn verify(
        &self,
        scheme: SchemeVersion,
        password: Zeroizing<String>,
        hashed_password: String,
    ) -> Result<PasswordVerificationResult, anyhow::Error> {
        let inner = self.get_inner()?;
        let span = tracing::Span::current();

        let outcome = password_work(move || {
            span.in_scope(move || {
                anyhow::ensure!(scheme == 1, "Password hash must use the current v1 scheme");
                match inner.verify_blocking(&hashed_password, password.as_bytes())? {
                    VerificationMatch::NotMatched => Ok(PasswordVerificationResult::NotMatched),
                    VerificationMatch::CurrentMatched | VerificationMatch::CostUpgrade => {
                        Ok(PasswordVerificationResult::Matched)
                    }
                }
            })
        })
        .await??;

        Ok(outcome)
    }

    /// Verify the password and upgrade the bcrypt work factor when needed.
    #[tracing::instrument(name = "passwords.verify_for_login", skip_all, fields(%scheme))]
    pub async fn verify_for_login<R: CryptoRng + RngCore + Send>(
        &self,
        rng: R,
        scheme: SchemeVersion,
        password: Zeroizing<String>,
        hashed_password: String,
    ) -> Result<LoginPasswordVerification, anyhow::Error> {
        let inner = self.get_inner()?;
        let rng = rand_chacha::ChaChaRng::from_rng(rng)?;
        let span = tracing::Span::current();

        password_work(move || {
            span.in_scope(move || {
                anyhow::ensure!(scheme == 1, "Password hash must use the current v1 scheme");
                match inner.verify_blocking(&hashed_password, password.as_bytes())? {
                    VerificationMatch::NotMatched => Ok(LoginPasswordVerification::NotMatched),
                    VerificationMatch::CurrentMatched => {
                        Ok(LoginPasswordVerification::Matched { rehashed: None })
                    }
                    VerificationMatch::CostUpgrade => {
                        let new_hash = inner.current_hasher.hash_blocking(rng, password)?;
                        Ok(LoginPasswordVerification::Matched {
                            rehashed: Some((1, new_hash)),
                        })
                    }
                }
            })
        })
        .await?
    }
}

/// A hashing scheme, with an optional pepper
#[derive(Clone)]
pub struct Hasher {
    algorithm: Algorithm,
    /// Optional pepper mixed into the password hash.
    pepper: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hasher")
            .field("algorithm", &self.algorithm)
            .field("pepper", &self.pepper.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Hasher {
    /// Creates a new hashing scheme based on the bcrypt algorithm
    #[must_use]
    pub const fn bcrypt(cost: Option<u32>, pepper: Option<Zeroizing<Vec<u8>>>) -> Self {
        let algorithm = Algorithm::Bcrypt { cost };
        Self { algorithm, pepper }
    }

    /// Creates a new hashing scheme based on the argon2id algorithm
    #[must_use]
    pub const fn argon2id(pepper: Option<Zeroizing<Vec<u8>>>) -> Self {
        let algorithm = Algorithm::Argon2id;
        Self { algorithm, pepper }
    }

    /// Creates a new hashing scheme based on the pbkdf2 algorithm
    #[must_use]
    pub const fn pbkdf2(pepper: Option<Zeroizing<Vec<u8>>>) -> Self {
        let algorithm = Algorithm::Pbkdf2;
        Self { algorithm, pepper }
    }

    fn pepper_bytes(&self) -> Option<&[u8]> {
        self.pepper.as_deref().map(Vec::as_slice)
    }

    fn max_password_bytes(&self) -> usize {
        match self.algorithm {
            Algorithm::Bcrypt { .. } => {
                let pepper_len = self.pepper_bytes().map_or(0, <[u8]>::len);
                BCRYPT_MAX_INPUT_BYTES.saturating_sub(pepper_len)
            }
            Algorithm::Argon2id | Algorithm::Pbkdf2 => MAX_NON_BCRYPT_PASSWORD_BYTES,
        }
    }

    fn validate_new_password(&self, password: &str) -> Result<(), PasswordValidationError> {
        if password.is_empty() {
            return Err(PasswordValidationError::Empty);
        }
        if password.as_bytes().contains(&0) {
            return Err(PasswordValidationError::ContainsNul);
        }
        if password.len() > self.max_password_bytes() {
            return Err(PasswordValidationError::TooLong);
        }
        Ok(())
    }

    fn is_valid_candidate_bytes(&self, password: &[u8]) -> bool {
        !password.contains(&0) && password.len() <= self.max_password_bytes()
    }

    fn needs_rehash(&self, hashed_password: &str) -> bool {
        match self.algorithm {
            Algorithm::Bcrypt { cost } => {
                let target_cost = cost.unwrap_or(BCRYPT_DEFAULT_COST);
                hashed_password
                    .parse::<bcrypt::HashParts>()
                    .is_ok_and(|parts| parts.get_cost() < target_cost)
            }
            Algorithm::Argon2id | Algorithm::Pbkdf2 => false,
        }
    }

    fn dummy_hash_blocking<R: CryptoRng + RngCore>(
        &self,
        rng: R,
        password: &[u8],
    ) -> Result<String, anyhow::Error> {
        let candidate = if self.is_valid_candidate_bytes(password) {
            password
        } else {
            DUMMY_PASSWORD
        };
        self.algorithm
            .hash_blocking(rng, candidate, self.pepper_bytes())
    }

    fn hash_blocking<R: CryptoRng + RngCore>(
        &self,
        rng: R,
        password: Zeroizing<String>,
    ) -> Result<String, anyhow::Error> {
        self.algorithm
            .hash_blocking(rng, password.as_bytes(), self.pepper_bytes())
    }

    fn verify_candidate(
        &self,
        hashed_password: &str,
        password: &[u8],
    ) -> Result<PasswordVerificationResult, anyhow::Error> {
        if !self.is_valid_candidate_bytes(password) {
            let _ = self.algorithm.verify_blocking(
                hashed_password,
                DUMMY_PASSWORD,
                self.pepper_bytes(),
            )?;
            return Ok(PasswordVerificationResult::NotMatched);
        }

        self.algorithm
            .verify_blocking(hashed_password, password, self.pepper_bytes())
    }
}

fn concat_password_and_pepper(password: &[u8], pepper: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let pepper_len = pepper.map_or(0, <[u8]>::len);
    let mut combined = Zeroizing::new(Vec::with_capacity(password.len() + pepper_len));
    combined.extend_from_slice(password);
    if let Some(pepper) = pepper {
        combined.extend_from_slice(pepper);
    }
    combined
}

#[derive(Debug, Clone, Copy)]
enum Algorithm {
    Bcrypt { cost: Option<u32> },
    Argon2id,
    Pbkdf2,
}

impl Algorithm {
    fn validate_bcrypt_inputs(password: &[u8], pepper: Option<&[u8]>) -> Result<(), anyhow::Error> {
        anyhow::ensure!(
            !password.contains(&0),
            "Password contains unsupported NUL byte"
        );
        if let Some(pepper) = pepper {
            anyhow::ensure!(
                !pepper.contains(&0),
                "Password pepper contains unsupported NUL byte"
            );
        }
        let total_len = password.len().saturating_add(pepper.map_or(0, <[u8]>::len));
        anyhow::ensure!(
            total_len <= BCRYPT_MAX_INPUT_BYTES,
            "Password exceeds maximum allowed length"
        );
        Ok(())
    }

    fn hash_blocking<R: CryptoRng + RngCore>(
        self,
        mut rng: R,
        password: &[u8],
        pepper: Option<&[u8]>,
    ) -> Result<String, anyhow::Error> {
        match self {
            Self::Bcrypt { cost } => {
                let cost = cost.unwrap_or(BCRYPT_DEFAULT_COST);
                anyhow::ensure!(
                    (BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost),
                    "bcrypt cost must be between {BCRYPT_MIN_COST} and {BCRYPT_MAX_COST}"
                );
                Self::validate_bcrypt_inputs(password, pepper)?;

                let combined = concat_password_and_pepper(password, pepper);
                let mut salt = [0u8; 16];
                rng.fill_bytes(&mut salt);

                let hashed = bcrypt::non_truncating_hash_with_salt(&*combined, cost, salt)?;
                Ok(hashed.format_for_version(bcrypt::Version::TwoB))
            }

            Self::Argon2id => {
                let algorithm = argon2::Algorithm::default();
                let version = argon2::Version::default();
                let parameters = argon2::Params::default();

                let phf = if let Some(secret) = pepper {
                    Argon2::new_with_secret(secret, algorithm, version, parameters)?
                } else {
                    Argon2::new(algorithm, version, parameters)
                };

                let salt = SaltString::generate(rng);
                let hashed = phf.hash_password(password, &salt)?;
                Ok(hashed.to_string())
            }

            Self::Pbkdf2 => {
                let combined = concat_password_and_pepper(password, pepper);
                let salt = SaltString::generate(rng);
                let hashed = Pbkdf2.hash_password(&combined, &salt)?;
                Ok(hashed.to_string())
            }
        }
    }

    fn verify_blocking(
        self,
        hashed_password: &str,
        password: &[u8],
        pepper: Option<&[u8]>,
    ) -> Result<PasswordVerificationResult, anyhow::Error> {
        let outcome = match self {
            Algorithm::Bcrypt { .. } => {
                Self::validate_bcrypt_inputs(password, pepper)?;
                let combined = concat_password_and_pepper(password, pepper);
                let ok = bcrypt::non_truncating_verify(&*combined, hashed_password)?;
                PasswordVerificationResult::from(ok)
            }

            Algorithm::Argon2id => {
                let algorithm = argon2::Algorithm::default();
                let version = argon2::Version::default();
                let parameters = argon2::Params::default();

                let phf = if let Some(secret) = pepper {
                    Argon2::new_with_secret(secret, algorithm, version, parameters)?
                } else {
                    Argon2::new(algorithm, version, parameters)
                };

                let parsed = PasswordHash::new(hashed_password)?;

                match phf.verify_password(password, &parsed) {
                    Ok(()) => PasswordVerificationResult::matched(),
                    Err(argon2::password_hash::Error::Password) => {
                        PasswordVerificationResult::not_matched()
                    }
                    Err(e) => return Err(e.into()),
                }
            }

            Algorithm::Pbkdf2 => {
                let combined = concat_password_and_pepper(password, pepper);
                let parsed = PasswordHash::new(hashed_password)?;

                match Pbkdf2.verify_password(&combined, &parsed) {
                    Ok(()) => PasswordVerificationResult::matched(),
                    Err(pbkdf2::password_hash::Error::Password) => {
                        PasswordVerificationResult::not_matched()
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests;
