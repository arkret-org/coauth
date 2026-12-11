use anyhow::bail;
use camino::Utf8PathBuf;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ConfigurationSection;

// ---------------------------------------------------------------------------
// Defaults & Constraints
// ---------------------------------------------------------------------------

/// Minimum password strength score (zxcvbn)
const DEFAULT_MIN_COMPLEXITY: u8 = 3;

/// Minimum allowed bcrypt cost factor
pub const BCRYPT_MIN_COST: u32 = 4;

/// Maximum allowed bcrypt cost factor
pub const BCRYPT_MAX_COST: u32 = 31;

/// Maximum allowed bcrypt pepper byte length (< 71 bytes so at least 1 password byte remains)
pub const BCRYPT_MAX_PEPPER_BYTES: usize = 70;

/// bcrypt cost factor used when none is specified
#[allow(clippy::unnecessary_wraps)]
fn bcrypt_cost_default() -> Option<u32> {
    Some(12)
}

fn validate_pepper_bytes(algorithm: Algorithm, pepper: &[u8]) -> Result<(), String> {
    if pepper.contains(&0) {
        return Err("Password pepper must not contain NUL bytes".to_owned());
    }

    if algorithm == Algorithm::Bcrypt && pepper.len() > BCRYPT_MAX_PEPPER_BYTES {
        return Err(format!(
            "bcrypt password pepper must be fewer than {} bytes",
            BCRYPT_MAX_PEPPER_BYTES + 1
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Algorithm enum
// ---------------------------------------------------------------------------

/// Supported password hashing algorithms
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    /// bcrypt adaptive hashing
    Bcrypt,
    /// argon2id (memory-hard)
    #[default]
    Argon2id,
    /// PBKDF2 key derivation
    Pbkdf2,
}

// ---------------------------------------------------------------------------
// HashingScheme
// ---------------------------------------------------------------------------

/// Parameters for a password hashing algorithm
#[derive(Clone, Serialize, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct HashingScheme {
    /// Which hashing algorithm to apply
    pub algorithm: Algorithm,

    /// bcrypt work-factor (only relevant for bcrypt, 4..=31)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(default = "bcrypt_cost_default", range(min = 4, max = 31))]
    pub cost: Option<u32>,

    /// Pepper secret mixed into the hash -- makes brute-force harder after a
    /// database leak
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub secret: Option<Zeroizing<String>>,

    /// Like `secret` but read from an external file
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub secret_file: Option<Utf8PathBuf>,
}

impl std::fmt::Debug for HashingScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingScheme")
            .field("algorithm", &self.algorithm)
            .field("cost", &self.cost)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("secret_file", &self.secret_file)
            .finish()
    }
}

impl HashingScheme {
    fn validate_params(&self) -> Result<(), String> {
        if self.secret.is_some() && self.secret_file.is_some() {
            return Err("Cannot specify both `secret` and `secret_file`".to_owned());
        }

        if self.algorithm == Algorithm::Bcrypt
            && let Some(cost) = self.cost
            && !(BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost)
        {
            return Err(format!(
                "bcrypt cost must be between {BCRYPT_MIN_COST} and {BCRYPT_MAX_COST}"
            ));
        }

        if let Some(secret) = &self.secret {
            validate_pepper_bytes(self.algorithm, secret.as_bytes())?;
        }

        if let Some(path) = &self.secret_file
            && let Ok(bytes) = std::fs::read(path)
        {
            let bytes = Zeroizing::new(bytes);
            validate_pepper_bytes(self.algorithm, &bytes)?;
        }

        Ok(())
    }

    /// Resolve the hashing parameters and optional pepper secret for this scheme.
    ///
    /// # Errors
    ///
    /// Fails if an external secret file cannot be read, both secret sources are
    /// configured, or scheme parameters/pepper violate algorithm constraints.
    pub async fn load(
        &self,
    ) -> Result<(Algorithm, Option<u32>, Option<Zeroizing<Vec<u8>>>), anyhow::Error> {
        if self.algorithm == Algorithm::Bcrypt
            && let Some(cost) = self.cost
            && !(BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost)
        {
            bail!("bcrypt cost must be between {BCRYPT_MIN_COST} and {BCRYPT_MAX_COST}");
        }

        let pepper = match (&self.secret, &self.secret_file) {
            (Some(secret), None) => Some(Zeroizing::new(secret.as_bytes().to_vec())),
            (None, Some(path)) => Some(Zeroizing::new(tokio::fs::read(path).await?)),
            (Some(_), Some(_)) => bail!("Cannot specify both `secret` and `secret_file`"),
            (None, None) => None,
        };

        if let Some(pepper_bytes) = &pepper
            && let Err(msg) = validate_pepper_bytes(self.algorithm, pepper_bytes)
        {
            bail!("{msg}");
        }

        Ok((self.algorithm, self.cost, pepper))
    }
}

// ---------------------------------------------------------------------------
// PasswordsConfig
// ---------------------------------------------------------------------------

/// Password authentication and hashing behaviour
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordsConfig {
    /// Master switch for password-based login
    #[serde(default = "default_pw_enabled")]
    pub enabled: bool,

    /// Parameters for the active password hashing algorithm
    #[serde(default)]
    pub scheme: HashingScheme,

    /// Legacy password hashing schemes accepted during verification and
    /// automatically rehashed to `scheme` on successful login
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy_schemes: Vec<HashingScheme>,

    /// Minimum zxcvbn complexity score (0-4):
    ///   0 = <100 guesses, 1 = <10k, 2 = <1M, 3 = <100M, 4 = beyond
    #[serde(default = "default_min_complexity")]
    #[schemars(range(min = 0, max = 4))]
    minimum_complexity: u8,
}

fn default_pw_enabled() -> bool {
    true
}

fn default_min_complexity() -> u8 {
    DEFAULT_MIN_COMPLEXITY
}

impl Default for PasswordsConfig {
    fn default() -> Self {
        Self {
            enabled: default_pw_enabled(),
            scheme: HashingScheme::default(),
            legacy_schemes: Vec::new(),
            minimum_complexity: DEFAULT_MIN_COMPLEXITY,
        }
    }
}

impl PasswordsConfig {
    /// Whether password login is turned on
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Required minimum password complexity score (0--4)
    #[must_use]
    pub fn minimum_complexity(&self) -> u8 {
        self.minimum_complexity
    }

    /// Resolve the active hashing parameters and optional pepper secret.
    ///
    /// # Errors
    ///
    /// Fails if an external secret file cannot be read, both secret sources are
    /// configured, or scheme parameters/pepper violate algorithm constraints.
    pub async fn load(
        &self,
    ) -> Result<(Algorithm, Option<u32>, Option<Zeroizing<Vec<u8>>>), anyhow::Error> {
        self.scheme.load().await
    }

    /// Resolve all configured legacy hashing schemes.
    ///
    /// # Errors
    ///
    /// Fails if any legacy scheme cannot be loaded or violates algorithm constraints.
    pub async fn load_legacy(
        &self,
    ) -> Result<Vec<(Algorithm, Option<u32>, Option<Zeroizing<Vec<u8>>>)>, anyhow::Error> {
        let mut loaded = Vec::with_capacity(self.legacy_schemes.len());
        for scheme in &self.legacy_schemes {
            loaded.push(scheme.load().await?);
        }
        Ok(loaded)
    }
}

impl ConfigurationSection for PasswordsConfig {
    const PATH: &'static str = "passwords";

    fn validate(
        &self,
        figment: &figment::Figment,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        let make_err = |msg: String| {
            let mut err = figment::Error::from(msg);
            err.metadata = figment.find_metadata(Self::PATH).cloned();
            err.profile = Some(figment::Profile::Default);
            err.path = vec![Self::PATH.to_owned()];
            err
        };

        if self.minimum_complexity > 4 {
            return Err(
                make_err("Minimum password complexity must be between 0 and 4".into()).into(),
            );
        }

        // Nothing to validate when password auth is off
        if !self.enabled {
            return Ok(());
        }

        if let Err(msg) = self.scheme.validate_params() {
            return Err(make_err(msg).into());
        }

        for legacy in &self.legacy_schemes {
            if let Err(msg) = legacy.validate_params() {
                return Err(make_err(msg).into());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use figment::Figment;
    use zeroize::Zeroizing;

    use super::{Algorithm, HashingScheme, PasswordsConfig};
    use crate::ConfigurationSection;

    #[test]
    fn rejects_password_complexity_above_zxcvbn_range() {
        let config = PasswordsConfig {
            minimum_complexity: 5,
            ..PasswordsConfig::default()
        };

        let error = config
            .validate(&Figment::new())
            .expect_err("out-of-range complexity must be rejected");

        assert!(error.to_string().contains("between 0 and 4"));
    }

    #[test]
    fn rejects_unknown_password_configuration_members() {
        for value in [
            serde_json::json!({"unexpected": true}),
            serde_json::json!({"scheme": {"algorithm": "argon2id", "unexpected": true}}),
        ] {
            let error = serde_json::from_value::<PasswordsConfig>(value).unwrap_err();
            assert!(error.to_string().contains("unknown field"));
        }
    }

    #[test]
    fn hashing_scheme_debug_redacts_secret() {
        let scheme = HashingScheme {
            algorithm: Algorithm::Argon2id,
            cost: None,
            secret: Some(Zeroizing::new("top-secret-pepper".to_owned())),
            secret_file: None,
        };
        let debug = format!("{scheme:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("top-secret-pepper"));
    }

    #[test]
    fn validates_bcrypt_cost_and_pepper_constraints() {
        for invalid_cost in [3, 32] {
            let config = PasswordsConfig {
                scheme: HashingScheme {
                    algorithm: Algorithm::Bcrypt,
                    cost: Some(invalid_cost),
                    secret: None,
                    secret_file: None,
                },
                ..PasswordsConfig::default()
            };
            let err = config.validate(&Figment::new()).unwrap_err();
            assert!(err.to_string().contains("bcrypt cost"));
        }

        for valid_cost in [4, 12, 31] {
            let config = PasswordsConfig {
                scheme: HashingScheme {
                    algorithm: Algorithm::Bcrypt,
                    cost: Some(valid_cost),
                    secret: None,
                    secret_file: None,
                },
                ..PasswordsConfig::default()
            };
            config.validate(&Figment::new()).unwrap();
        }

        let nul_secret = PasswordsConfig {
            scheme: HashingScheme {
                algorithm: Algorithm::Argon2id,
                cost: None,
                secret: Some(Zeroizing::new("bad\0pepper".to_owned())),
                secret_file: None,
            },
            ..PasswordsConfig::default()
        };
        assert!(
            nul_secret
                .validate(&Figment::new())
                .unwrap_err()
                .to_string()
                .contains("NUL")
        );

        let too_long_bcrypt_pepper = PasswordsConfig {
            scheme: HashingScheme {
                algorithm: Algorithm::Bcrypt,
                cost: Some(10),
                secret: Some(Zeroizing::new("p".repeat(71))),
                secret_file: None,
            },
            ..PasswordsConfig::default()
        };
        assert!(
            too_long_bcrypt_pepper
                .validate(&Figment::new())
                .unwrap_err()
                .to_string()
                .contains("71")
        );

        let max_bcrypt_pepper = PasswordsConfig {
            scheme: HashingScheme {
                algorithm: Algorithm::Bcrypt,
                cost: Some(10),
                secret: Some(Zeroizing::new("p".repeat(70))),
                secret_file: None,
            },
            ..PasswordsConfig::default()
        };
        max_bcrypt_pepper.validate(&Figment::new()).unwrap();
    }

    #[tokio::test]
    async fn validates_and_loads_secret_file_and_legacy_schemes() {
        let dir = tempfile::tempdir().unwrap();
        let bad_file = dir.path().join("bad-pepper.txt");
        std::fs::write(&bad_file, b"abc\0def").unwrap();
        let bad_path = camino::Utf8PathBuf::from_path_buf(bad_file).unwrap();

        let bad_config = PasswordsConfig {
            legacy_schemes: vec![HashingScheme {
                algorithm: Algorithm::Bcrypt,
                cost: Some(10),
                secret: None,
                secret_file: Some(bad_path),
            }],
            ..PasswordsConfig::default()
        };
        assert!(bad_config.validate(&Figment::new()).is_err());
        assert!(bad_config.load_legacy().await.is_err());

        let good_file = dir.path().join("good-pepper.txt");
        std::fs::write(&good_file, b"legacy-pepper").unwrap();
        let good_path = camino::Utf8PathBuf::from_path_buf(good_file).unwrap();

        let good_config: PasswordsConfig = serde_json::from_value(serde_json::json!({
            "scheme": { "algorithm": "argon2id", "secret": "active-pepper" },
            "legacy_schemes": [
                { "algorithm": "bcrypt", "cost": 10, "secret_file": good_path.as_str() }
            ]
        }))
        .unwrap();
        good_config.validate(&Figment::new()).unwrap();
        let (alg, _, secret) = good_config.load().await.unwrap();
        assert_eq!(alg, Algorithm::Argon2id);
        assert_eq!(secret.unwrap().as_slice(), b"active-pepper");

        let legacy = good_config.load_legacy().await.unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].0, Algorithm::Bcrypt);
        assert_eq!(legacy[0].1, Some(10));
        assert_eq!(legacy[0].2.as_ref().unwrap().as_slice(), b"legacy-pepper");
    }
}
