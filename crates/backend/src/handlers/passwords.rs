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
/// replacement when a legacy scheme matched.
#[must_use]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum LoginPasswordVerification {
    /// The supplied password did not match any configured scheme.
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
    legacy_hashers: Vec<Hasher>,
}

impl std::fmt::Debug for InnerPasswordManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InnerPasswordManager")
            .field("minimum_complexity", &self.minimum_complexity)
            .field("current_hasher", &self.current_hasher)
            .field("legacy_hashers", &self.legacy_hashers)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerificationMatch {
    NotMatched,
    CurrentMatched,
    LegacyMatched,
}

impl InnerPasswordManager {
    fn verify_blocking(
        &self,
        hashed_password: &str,
        password: &[u8],
    ) -> Result<VerificationMatch, anyhow::Error> {
        let allow_skip = !self.legacy_hashers.is_empty();
        let mut matched_any_hasher = false;

        if let Some(outcome) =
            self.current_hasher
                .verify_candidate(hashed_password, password, allow_skip)?
        {
            matched_any_hasher = true;
            if outcome.is_success() {
                if self.current_hasher.needs_rehash(hashed_password) {
                    return Ok(VerificationMatch::LegacyMatched);
                }
                return Ok(VerificationMatch::CurrentMatched);
            }
        }

        for legacy in &self.legacy_hashers {
            if let Some(outcome) = legacy.verify_candidate(hashed_password, password, true)? {
                matched_any_hasher = true;
                if outcome.is_success() {
                    return Ok(VerificationMatch::LegacyMatched);
                }
            }
        }

        anyhow::ensure!(
            matched_any_hasher,
            "Stored password hash does not match any configured hashing scheme"
        );

        Ok(VerificationMatch::NotMatched)
    }
}

impl PasswordManager {
    /// Creates a password manager with one active hasher and complexity score.
    #[must_use]
    pub fn new(minimum_complexity: u8, hasher: Hasher) -> Self {
        Self::with_legacy(minimum_complexity, hasher, Vec::new())
    }

    /// Creates a password manager with one active hasher, optional legacy
    /// verification hashers, and complexity score.
    #[must_use]
    pub fn with_legacy(
        minimum_complexity: u8,
        hasher: Hasher,
        legacy_hashers: Vec<Hasher>,
    ) -> Self {
        Self {
            inner: Some(Arc::new(InnerPasswordManager {
                minimum_complexity,
                current_hasher: hasher,
                legacy_hashers,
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
    pub fn is_password_complex_enough(
        &self,
        password: &str,
    ) -> Result<bool, PasswordManagerDisabledError> {
        let inner = self.get_inner()?;
        let score = zxcvbn(password, &[]);
        Ok(u8::from(score.score()) >= inner.minimum_complexity)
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

        tokio::task::spawn_blocking(move || {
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

        let hashed = tokio::task::spawn_blocking(move || {
            span.in_scope(move || inner.current_hasher.hash_blocking(rng, password))
        })
        .await??;

        Ok((1, hashed))
    }

    /// Verify a password hash for the given hashing scheme.
    ///
    /// Checks the active scheme first and then any configured legacy schemes.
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

        let outcome = tokio::task::spawn_blocking(move || {
            span.in_scope(move || {
                anyhow::ensure!(scheme == 1, "Password hash must use the current v1 scheme");
                match inner.verify_blocking(&hashed_password, password.as_bytes())? {
                    VerificationMatch::NotMatched => Ok(PasswordVerificationResult::NotMatched),
                    VerificationMatch::CurrentMatched | VerificationMatch::LegacyMatched => {
                        Ok(PasswordVerificationResult::Matched)
                    }
                }
            })
        })
        .await??;

        Ok(outcome)
    }

    /// Verify a password for login and transparently rehash to the current
    /// active scheme when a legacy scheme matched.
    ///
    /// If the active scheme rejects the verified legacy password under its
    /// input contract (for example, a rollback to bcrypt when the legacy
    /// password exceeds `71 - pepper.len()` bytes), rehashing is skipped
    /// without truncating and `rehashed` is `None`.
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

        tokio::task::spawn_blocking(move || {
            span.in_scope(move || {
                anyhow::ensure!(scheme == 1, "Password hash must use the current v1 scheme");
                match inner.verify_blocking(&hashed_password, password.as_bytes())? {
                    VerificationMatch::NotMatched => Ok(LoginPasswordVerification::NotMatched),
                    VerificationMatch::CurrentMatched => {
                        Ok(LoginPasswordVerification::Matched { rehashed: None })
                    }
                    VerificationMatch::LegacyMatched => {
                        if let Err(err) = inner.current_hasher.validate_new_password(&password) {
                            tracing::warn!(
                                reason = %err,
                                "Skipping automatic password rehash because verified password does not satisfy active scheme constraints"
                            );
                            return Ok(LoginPasswordVerification::Matched { rehashed: None });
                        }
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
                    .is_ok_and(|parts| parts.get_cost() != target_cost)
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
        allow_skip: bool,
    ) -> Result<Option<PasswordVerificationResult>, anyhow::Error> {
        if allow_skip && !hash_matches_algorithm(self.algorithm, hashed_password) {
            return Ok(None);
        }

        if !self.is_valid_candidate_bytes(password) {
            let _ = self.algorithm.verify_blocking(
                hashed_password,
                DUMMY_PASSWORD,
                self.pepper_bytes(),
            )?;
            return Ok(Some(PasswordVerificationResult::NotMatched));
        }

        self.algorithm
            .verify_blocking(hashed_password, password, self.pepper_bytes())
            .map(Some)
    }
}

fn hash_matches_algorithm(algorithm: Algorithm, hashed_password: &str) -> bool {
    match algorithm {
        Algorithm::Bcrypt { .. } => {
            hashed_password.starts_with("$2a$")
                || hashed_password.starts_with("$2b$")
                || hashed_password.starts_with("$2x$")
                || hashed_password.starts_with("$2y$")
        }
        Algorithm::Argon2id => hashed_password.starts_with("$argon2id$"),
        Algorithm::Pbkdf2 => hashed_password.starts_with("$pbkdf2"),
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
mod tests {
    use rand_core::SeedableRng;

    use super::*;

    #[test]
    fn hashing_bcrypt() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let password = b"hunter2";
        let password2 = b"wrong-password";
        let pepper = b"a-secret-pepper";
        let pepper2 = b"the-wrong-pepper";

        let alg = Algorithm::Bcrypt { cost: Some(10) };
        // Hash with a pepper
        let hash = alg
            .hash_blocking(&mut rng, password, Some(pepper))
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper2))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );

        // Hash without pepper
        let hash = alg
            .hash_blocking(&mut rng, password, None)
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
    }

    #[test]
    fn hashing_argon2id() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let password = b"hunter2";
        let password2 = b"wrong-password";
        let pepper = b"a-secret-pepper";
        let pepper2 = b"the-wrong-pepper";

        let alg = Algorithm::Argon2id;
        // Hash with a pepper
        let hash = alg
            .hash_blocking(&mut rng, password, Some(pepper))
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper2))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );

        // Hash without pepper
        let hash = alg
            .hash_blocking(&mut rng, password, None)
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
    }

    #[test]
    fn hashing_pbkdf2() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let password = b"hunter2";
        let password2 = b"wrong-password";
        let pepper = b"a-secret-pepper";
        let pepper2 = b"the-wrong-pepper";

        let alg = Algorithm::Pbkdf2;
        // Hash with a pepper
        let hash = alg
            .hash_blocking(&mut rng, password, Some(pepper))
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper2))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );

        // Hash without pepper
        let hash = alg
            .hash_blocking(&mut rng, password, None)
            .expect("Couldn't hash password");
        insta::assert_snapshot!(hash);

        assert_eq!(
            alg.verify_blocking(&hash, password, None)
                .expect("Verification failed"),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password2, None)
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            alg.verify_blocking(&hash, password, Some(pepper))
                .expect("Verification failed"),
            PasswordVerificationResult::NotMatched
        );
    }

    #[tokio::test]
    async fn dummy_verify_succeeds_and_is_disabled_safe() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);
        let password = Zeroizing::new("hunter2".to_owned());

        let manager = PasswordManager::new(0, Hasher::argon2id(None));
        manager
            .dummy_verify(&mut rng, password.clone())
            .await
            .expect("dummy verify should succeed when enabled");

        let disabled = PasswordManager::disabled();
        disabled
            .dummy_verify(&mut rng, password)
            .await
            .expect("dummy verify on a disabled manager is a no-op");
    }

    #[tokio::test]
    async fn active_scheme_verifies_password_and_rejects_unknown_tag() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let password = Zeroizing::new("hunter2".to_owned());
        for hasher in [
            Hasher::argon2id(None),
            Hasher::bcrypt(Some(10), Some(Zeroizing::new(b"a-secret-pepper".to_vec()))),
            Hasher::pbkdf2(None),
        ] {
            let manager = PasswordManager::new(0, hasher);
            let (version, hash) = manager.hash(&mut rng, password.clone()).await.unwrap();
            assert_eq!(version, 1);
            assert_eq!(
                manager
                    .verify(version, password.clone(), hash.clone())
                    .await
                    .unwrap(),
                PasswordVerificationResult::Matched
            );
            assert_eq!(
                manager
                    .verify(
                        version,
                        Zeroizing::new("wrong-password".to_owned()),
                        hash.clone()
                    )
                    .await
                    .unwrap(),
                PasswordVerificationResult::NotMatched
            );
            manager
                .verify(2, password.clone(), hash)
                .await
                .expect_err("unknown scheme tag must fail closed");
        }
    }

    #[test]
    fn hasher_and_manager_debug_redact_pepper() {
        let manager = PasswordManager::with_legacy(
            3,
            Hasher::argon2id(Some(Zeroizing::new(b"active-secret-pepper".to_vec()))),
            vec![Hasher::bcrypt(
                Some(4),
                Some(Zeroizing::new(b"legacy-secret-pepper".to_vec())),
            )],
        );
        let debug = format!("{manager:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("active-secret-pepper"));
        assert!(!debug.contains("legacy-secret-pepper"));
    }

    #[tokio::test]
    async fn bcrypt_boundary_and_utf8_bytes_are_enforced_without_truncation() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);

        // No pepper: 71 bytes accepted and full 71st byte participates, 72 bytes rejected.
        let manager = PasswordManager::new(0, Hasher::bcrypt(Some(4), None));
        let pw71 = Zeroizing::new("a".repeat(70) + "1");
        let pw71_alt = Zeroizing::new("a".repeat(70) + "2");
        let pw72 = Zeroizing::new("a".repeat(72));
        manager.validate_new_password(&pw71).unwrap();
        assert_eq!(
            manager.validate_new_password(&pw72),
            Err(PasswordValidationError::TooLong)
        );
        assert!(manager.hash(&mut rng, pw72.clone()).await.is_err());

        let (v, hash) = manager.hash(&mut rng, pw71.clone()).await.unwrap();
        assert_eq!(
            manager.verify(v, pw71.clone(), hash.clone()).await.unwrap(),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            manager.verify(v, pw71_alt, hash.clone()).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );
        // Verification on over-limit candidate must not return Err (500), must return NotMatched.
        assert_eq!(
            manager.verify(v, pw72.clone(), hash.clone()).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );
        manager.dummy_verify(&mut rng, pw72).await.unwrap();

        // Multi-byte UTF-8: 23 x 3-byte chars = 69 bytes (accepted), 24 x 3-byte chars = 72 bytes
        // (rejected).
        let utf8_69 = Zeroizing::new("\u{4e2d}".repeat(23));
        let utf8_69_alt = Zeroizing::new("\u{4e2d}".repeat(22) + "\u{6587}");
        let utf8_72 = Zeroizing::new("\u{4e2d}".repeat(24));
        assert_eq!(utf8_69.len(), 69);
        assert_eq!(utf8_72.len(), 72);
        manager.validate_new_password(&utf8_69).unwrap();
        assert_eq!(
            manager.validate_new_password(&utf8_72),
            Err(PasswordValidationError::TooLong)
        );
        let (v, hash_utf8) = manager.hash(&mut rng, utf8_69.clone()).await.unwrap();
        assert_eq!(
            manager.verify(v, utf8_69, hash_utf8.clone()).await.unwrap(),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            manager.verify(v, utf8_69_alt, hash_utf8).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );

        // With 10-byte pepper: max password is 61 bytes; 62 bytes is rejected and error never leaks
        // pepper length.
        let pepper = Zeroizing::new(b"0123456789".to_vec());
        let peppered = PasswordManager::new(0, Hasher::bcrypt(Some(4), Some(pepper)));
        let pw61 = Zeroizing::new("b".repeat(60) + "x");
        let pw61_alt = Zeroizing::new("b".repeat(60) + "y");
        let pw62 = Zeroizing::new("b".repeat(62));
        peppered.validate_new_password(&pw61).unwrap();
        let err = peppered.validate_new_password(&pw62).unwrap_err();
        assert_eq!(err, PasswordValidationError::TooLong);
        assert!(!err.to_string().contains("61"));
        assert!(!err.to_string().contains("10"));
        let (v, hash_p) = peppered.hash(&mut rng, pw61.clone()).await.unwrap();
        assert_eq!(
            peppered.verify(v, pw61, hash_p.clone()).await.unwrap(),
            PasswordVerificationResult::Matched
        );
        assert_eq!(
            peppered.verify(v, pw61_alt, hash_p.clone()).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );
        assert_eq!(
            peppered.verify(v, pw62, hash_p).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );

        // NUL byte rejection on write and constant-time NotMatched on verify.
        let nul_pw = Zeroizing::new("abc\0def".to_owned());
        assert_eq!(
            peppered.validate_new_password(&nul_pw),
            Err(PasswordValidationError::ContainsNul)
        );
        assert_eq!(
            peppered.verify(v, nul_pw.clone(), hash).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );
        peppered.dummy_verify(&mut rng, nul_pw).await.unwrap();
    }

    #[tokio::test]
    async fn legacy_scheme_verifies_and_rehashes_and_rollback_to_bcrypt_respects_contract() {
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(42);
        let legacy_bcrypt = Hasher::bcrypt(Some(4), Some(Zeroizing::new(b"old-pepper".to_vec())));
        let legacy_manager = PasswordManager::new(0, legacy_bcrypt.clone());
        let short_pw = Zeroizing::new("legacy-short-password".to_owned());
        let (_, legacy_hash) = legacy_manager
            .hash(&mut rng, short_pw.clone())
            .await
            .unwrap();

        // Migrate to Argon2id with bcrypt in legacy_schemes: login verifies and produces Argon2id
        // rehash.
        let active_argon = Hasher::argon2id(Some(Zeroizing::new(b"new-pepper".to_vec())));
        let migrated = PasswordManager::with_legacy(0, active_argon.clone(), vec![legacy_bcrypt]);
        let outcome = migrated
            .verify_for_login(&mut rng, 1, short_pw.clone(), legacy_hash.clone())
            .await
            .unwrap();
        let LoginPasswordVerification::Matched {
            rehashed: Some((new_v, new_hash)),
        } = outcome
        else {
            panic!("expected legacy match with rehash");
        };
        assert_eq!(new_v, 1);
        assert!(new_hash.starts_with("$argon2id$"));
        assert_eq!(
            migrated
                .verify(new_v, short_pw.clone(), new_hash.clone())
                .await
                .unwrap(),
            PasswordVerificationResult::Matched
        );
        // Logging in with the new hash does not rehash again.
        let second = migrated
            .verify_for_login(&mut rng, 1, short_pw, new_hash.clone())
            .await
            .unwrap();
        assert_eq!(
            second,
            LoginPasswordVerification::Matched { rehashed: None }
        );

        // Rollback to bcrypt with argon2id in legacy_schemes:
        // An 80-byte argon2id password verifies under legacy, and rehash to bcrypt is skipped
        // (never truncated).
        let long_pw = Zeroizing::new("x".repeat(80));
        let (_, long_argon_hash) = PasswordManager::new(0, active_argon.clone())
            .hash(&mut rng, long_pw.clone())
            .await
            .unwrap();
        let rolled_back =
            PasswordManager::with_legacy(0, Hasher::bcrypt(Some(4), None), vec![active_argon]);
        let rollback_outcome = rolled_back
            .verify_for_login(&mut rng, 1, long_pw.clone(), long_argon_hash)
            .await
            .unwrap();
        assert_eq!(
            rollback_outcome,
            LoginPasswordVerification::Matched { rehashed: None }
        );
        // Over-limit candidate against bcrypt active+legacy still fails closed as NotMatched.
        assert_eq!(
            rolled_back.verify(1, long_pw, legacy_hash).await.unwrap(),
            PasswordVerificationResult::NotMatched
        );
    }
}
