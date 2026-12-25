// Copyright 2025, 2026 Taidge Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 9449 (OAuth 2.0 Demonstrating Proof of Possession / DPoP) verifier.
//!
//! Implements the proof-token shape that protects device-bound session
//! grants. A DPoP proof is a compact-serialisation JWS with:
//!
//! * `typ = "dpop+jwt"`
//! * `alg = "Ed25519"` — locked by the SDK verifier (`arkret_signatures::dpop::DPOP_PROOF_ALG`).
//! * `jwk` — the protected-header MUST carry the public key the proof is signed with. We verify the
//!   JWS using exactly that embedded key, then reconstruct the RFC 7638 JWK SHA-256 thumbprint
//!   (`jkt`) and bind it to the issued session grant via a `cnf.jkt` claim (RFC 9449 §6.1).
//!
//! Bindings enforced on every proof:
//!
//! * `htm` — HTTP method on the incoming request must match.
//! * `htu` — Absolute endpoint URL on the incoming request must match (scheme + authority + path;
//!   we explicitly strip query / fragment).
//! * `ath` — When a Bearer access token is carried alongside the proof, `ath =
//!   base64url(sha256(access_token))` (RFC 9449 §4.3).
//! * `iat` — SDK proof age and future-clock leeway must pass.
//! * `jti` — Production uses [`RepositoryJtiStore`] for durable replay admission shared by
//!   replicas. Handoff may consume the JTI within its own transaction.
//!
//! The SDK owns cryptographic proof verification. This adapter owns replay
//! admission and the session grant's `cnf.jkt` binding.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use arkret_canonical::Timestamp;
use arkret_signatures::dpop::{DpopVerificationRequest, VerifiedDpopProof, verify_dpop_proof};
use async_trait::async_trait;
use coauth_data::{NewDpopJtiReplay, RepositoryAccess as _, RepositoryFactory as _};
use coauth_jose::jwk::PublicJsonWebKey;
use coauth_storage_postgres::PgRepositoryFactory;
use jiff::SignedDuration;
use thiserror::Error;
use tokio::sync::Mutex;

/// Accepted proof freshness (`ak.dpop.freshness.v1`) and future-clock leeway
/// derived from the generated `Dpop` scenario clock tier.
const MAX_PROOF_AGE: SignedDuration = SignedDuration::from_secs(30);
const MAX_FUTURE_SKEW: SignedDuration = SignedDuration::from_millis(
    arkret_identifiers::clock_tier_descriptor(
        arkret_identifiers::ProtocolTimeToleranceScenario::Dpop.clock_tier(),
    )
    .max_future_skew_ms,
);

/// Inclusive upper bound of the already verified proof's existing iat window.
/// This is host-local timing evidence, never a token or a caller assertion.
pub(crate) fn verified_proof_valid_through(
    proof: &VerifiedDpopProof,
) -> Result<Timestamp, DpopError> {
    // DPoP compares integer seconds. The final accepted second includes
    // every subsecond instant, even after a blocking admission step.
    Timestamp::from_parts(proof.claims.iat, 999_999_999)
        .and_then(|issued| issued.checked_add(MAX_PROOF_AGE))
        .ok_or_else(|| arkret_signatures::dpop::DpopVerificationError::IssuedAtOutOfRange.into())
}

/// Preserve the SDK's inclusive iat boundaries and future-clock leeway after
/// blocking native admission work, without rechecking any historical inner PoP.
pub(crate) fn require_proof_fresh_at(
    valid_through: Timestamp,
    now: Timestamp,
) -> Result<(), DpopError> {
    let valid_from = Timestamp::from_parts(valid_through.as_second(), 0)
        .and_then(|last_second| last_second.checked_sub(MAX_PROOF_AGE))
        .and_then(|issued| issued.checked_sub(MAX_FUTURE_SKEW))
        .ok_or(arkret_signatures::dpop::DpopVerificationError::IssuedAtOutOfRange)?;
    if now < valid_from || now > valid_through {
        return Err(arkret_signatures::dpop::DpopVerificationError::IssuedAtOutOfRange.into());
    }
    Ok(())
}

/// Time window for jti replay detection — once a jti is observed it is
/// rejected until this duration elapses. Strictly longer than the 60 s total
/// `iat` acceptance span (`[-30, 30]` s) and >= 60 s per `ak.dpop.freshness.v1`.
const NONCE_TTL: StdDuration = StdDuration::from_secs(90);
const MAX_IN_MEMORY_JTIS: usize = 100_000;

/// What can go wrong while verifying a DPoP proof. Cryptographic, target
/// and freshness failures surface verbatim from the SDK verifier; this
/// type adds the replay-window and `jkt`-binding failures enforced on top.
#[derive(Error)]
pub enum DpopError {
    #[error("DPoP header is missing")]
    Missing,

    #[error(transparent)]
    Verification(#[from] arkret_signatures::dpop::DpopVerificationError),

    #[error("DPoP identifier was already presented within the replay window")]
    JtiReplayed(String),

    #[error("DPoP thumbprint does not match the bound token")]
    JktMismatch { expected: String, actual: String },

    #[error("DPoP replay store failed")]
    ReplayStore(String),

    #[error("DPoP verifier is unavailable")]
    VerifierUnavailable(String),
}

impl std::fmt::Debug for DpopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Replay-protection store for DPoP `jti` values (RFC 9449 §4.3).
///
/// Production injects [`RepositoryJtiStore`] through [`DpopVerifier::with_store`].
/// [`InMemoryJtiStore`] is a bounded process-local implementation for tests and
/// explicitly local consumers; it cannot share replay admission across replicas.
#[async_trait]
pub trait JtiReplayStore: Send + Sync + std::fmt::Debug {
    /// Atomically check whether `jti` is still inside its replay window
    /// and, if not, record it as seen until `now + ttl`.
    ///
    /// # Errors
    ///
    /// Returns [`DpopError::JtiReplayed`] when `jti` was already recorded
    /// and has not yet expired.
    async fn check_and_record(
        &self,
        jti: &str,
        now: Timestamp,
        ttl: StdDuration,
    ) -> Result<(), DpopError>;
}

/// Default in-process [`JtiReplayStore`], keyed by `jti` → expiry
/// timestamp. Adequate for single-node deployments and tests; replaced by
/// a shared backend in multi-replica production.
#[derive(Debug)]
pub struct InMemoryJtiStore {
    seen: Mutex<HashMap<String, Timestamp>>,
    max_entries: usize,
}

impl Default for InMemoryJtiStore {
    fn default() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            max_entries: MAX_IN_MEMORY_JTIS,
        }
    }
}

#[async_trait]
impl JtiReplayStore for InMemoryJtiStore {
    async fn check_and_record(
        &self,
        jti: &str,
        now: Timestamp,
        ttl: StdDuration,
    ) -> Result<(), DpopError> {
        let mut guard = self.seen.lock().await;
        guard.retain(|_, expiry| *expiry > now);
        if guard.contains_key(jti) {
            return Err(DpopError::JtiReplayed(jti.to_owned()));
        }
        if guard.len() >= self.max_entries {
            return Err(DpopError::ReplayStore(
                "in-memory DPoP replay store capacity exhausted".to_owned(),
            ));
        }
        let expiry =
            now + SignedDuration::try_from(ttl).expect("NONCE_TTL fits in jiff::SignedDuration");
        guard.insert(jti.to_owned(), expiry);
        Ok(())
    }
}

/// Database-backed [`JtiReplayStore`] for multi-replica deployments.
#[derive(Clone)]
pub struct RepositoryJtiStore {
    repository_factory: PgRepositoryFactory,
}

impl RepositoryJtiStore {
    /// Construct a DPoP replay store backed by the shared PostgreSQL
    /// repository factory.
    #[must_use]
    pub fn new(repository_factory: PgRepositoryFactory) -> Self {
        Self { repository_factory }
    }
}

impl std::fmt::Debug for RepositoryJtiStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepositoryJtiStore").finish_non_exhaustive()
    }
}

#[async_trait]
impl JtiReplayStore for RepositoryJtiStore {
    async fn check_and_record(
        &self,
        jti: &str,
        now: Timestamp,
        ttl: StdDuration,
    ) -> Result<(), DpopError> {
        let expires_at =
            now + SignedDuration::try_from(ttl).expect("NONCE_TTL fits in jiff::SignedDuration");
        let jti_digest = dpop_jti_digest(jti);
        let mut repo = self
            .repository_factory
            .create()
            .await
            .map_err(|error| DpopError::ReplayStore(error.to_string()))?;

        let inserted = repo
            .dpop_replay()
            .consume_jti(NewDpopJtiReplay {
                jti_digest,
                seen_at: now,
                expires_at,
            })
            .await
            .map_err(|error| DpopError::ReplayStore(error.to_string()))?;

        repo.save()
            .await
            .map_err(|error| DpopError::ReplayStore(error.to_string()))?;

        if inserted {
            Ok(())
        } else {
            Err(DpopError::JtiReplayed(jti.to_owned()))
        }
    }
}

pub(crate) fn dpop_jti_digest(jti: &str) -> String {
    arkret_canonical::sha256_digest(jti.as_bytes())
}

/// Adapt the SDK JWK of a verified proof into the coauth JOSE public-key
/// type used by session-grant issuance.
pub(crate) fn session_public_jwk(
    jwk: &arkret_signatures::jwk::JsonWebKey,
) -> serde_json::Result<PublicJsonWebKey> {
    serde_json::from_value(serde_json::to_value(jwk)?)
}

/// RFC 9449 DPoP proof verifier. Cheap to clone — holds an `Arc` over a
/// pluggable [`JtiReplayStore`].
#[derive(Debug, Clone)]
pub struct DpopVerifier {
    jti_store: Arc<dyn JtiReplayStore>,
}

impl Default for DpopVerifier {
    fn default() -> Self {
        Self {
            jti_store: Arc::new(InMemoryJtiStore::default()),
        }
    }
}

impl DpopVerifier {
    /// Construct a new verifier backed by a fresh in-process replay store.
    /// Production handlers should use the depot-injected verifier instead so
    /// replay state stays repository-backed across replicas.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a verifier backed by a caller-supplied [`JtiReplayStore`].
    ///
    /// Use this to inject a shared (Redis / Postgres) backend in
    /// multi-replica deployments, or a deterministic store in tests.
    #[must_use]
    pub fn with_store(jti_store: Arc<dyn JtiReplayStore>) -> Self {
        Self { jti_store }
    }

    pub(crate) async fn check_and_record_replay_key(
        &self,
        key: &str,
        now: Timestamp,
        ttl: StdDuration,
    ) -> Result<(), DpopError> {
        self.jti_store.check_and_record(key, now, ttl).await
    }

    /// Verify a DPoP proof.
    ///
    /// `dpop_header` is the raw value of the request's `DPoP` HTTP header.
    /// `htm` is the request method (case-normalised to uppercase by the
    /// caller — we match exactly). `htu` is the canonicalised target URL
    /// without query / fragment. `now` is the verifier's clock.
    /// `access_token` is the Bearer token, if one was presented; when set,
    /// the proof MUST carry a matching `ath` claim.
    ///
    /// On success returns the SDK-verified proof: its `jkt` thumbprint,
    /// decoded claims, and the embedded public JWK. On failure returns the
    /// most-specific [`DpopError`] variant.
    ///
    /// # Errors
    ///
    /// Returns `DpopError` if any of the RFC 9449 invariants are not
    /// satisfied.
    pub async fn verify(
        &self,
        dpop_header: &str,
        htm: &str,
        htu: &str,
        now: Timestamp,
        access_token: Option<&str>,
    ) -> Result<VerifiedDpopProof, DpopError> {
        let verification = Self::verify_without_replay(dpop_header, htm, htu, now, access_token)?;
        self.jti_store
            .check_and_record(&verification.claims.jti, now, NONCE_TTL)
            .await?;

        Ok(verification)
    }

    /// Verify every cryptographic, target and freshness property without
    /// consuming the proof JTI. Transactional protocols use this form so the
    /// durable outcome and JTI replay row can be committed atomically.
    pub fn verify_without_replay(
        dpop_header: &str,
        htm: &str,
        htu: &str,
        now: Timestamp,
        access_token: Option<&str>,
    ) -> Result<VerifiedDpopProof, DpopError> {
        let trimmed = dpop_header.trim();
        if trimmed.is_empty() {
            return Err(DpopError::Missing);
        }

        Ok(verify_dpop_proof(&DpopVerificationRequest {
            proof_jwt: trimmed,
            method: htm,
            htu,
            access_token,
            now,
            max_age: MAX_PROOF_AGE,
            max_future_skew: MAX_FUTURE_SKEW,
            expected_nonce: None,
        })?)
    }

    /// Convenience helper to confirm that a proof presented on a
    /// follow-up request matches the `jkt` baked into the previously
    /// issued grant.
    ///
    /// # Errors
    ///
    /// Returns [`DpopError::JktMismatch`] when the thumbprints diverge.
    pub fn require_matching_jkt(actual: &str, expected: &str) -> Result<(), DpopError> {
        if actual == expected {
            Ok(())
        } else {
            Err(DpopError::JktMismatch {
                expected: expected.to_owned(),
                actual: actual.to_owned(),
            })
        }
    }
}

pub(crate) fn dpop_replay_record(jti: &str, now: Timestamp) -> NewDpopJtiReplay {
    NewDpopJtiReplay {
        jti_digest: dpop_jti_digest(jti),
        seen_at: now,
        expires_at: now
            + SignedDuration::try_from(NONCE_TTL).expect("NONCE_TTL fits in jiff::SignedDuration"),
    }
}

// Both credential fields are non-list fields. Reject ambiguity before any
// parsing, proof consumption or ledger lookup, including proxy folding.
fn single_credential_header<'a>(req: &'a salvo::Request, name: &'static str) -> Option<&'a str> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    (values.next().is_none() && !value.is_empty() && !value.contains(',')).then_some(value)
}

/// Read the `DPoP` header off a salvo request.
#[must_use]
pub fn dpop_header_from_request(req: &salvo::Request) -> Option<String> {
    single_credential_header(req, "dpop")
        .filter(|value| !value.contains(char::is_whitespace))
        .map(str::to_owned)
}

/// Read a DPoP-bound credential from the request's `Authorization` header.
/// The current-v1 profile has one presentation form only:
/// `Authorization: DPoP <credential>`. Bearer and whitespace-bearing token
/// values fail closed instead of selecting a compatibility parser.
#[must_use]
pub fn dpop_authorization_token(req: &salvo::Request) -> Option<&str> {
    let value = single_credential_header(req, "authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("DPoP")
        || token.is_empty()
        || token.contains(char::is_whitespace)
    {
        return None;
    }
    Some(token)
}

/// Compute the canonical `htu` (HTTP target URI) for the current
/// request: `<scheme>://<authority><path>`, anchored to the service's
/// configured public base URL.
///
/// `public_base_url` is intentionally **required** rather than optional: the
/// `htu` binding is only meaningful when it is derived from a trusted,
/// server-side source. The previous fallback to the attacker-controlled
/// `Host` header (with a hard-coded `http://` scheme) is removed so a
/// caller can never accidentally weaken the binding by omitting the base
/// — callers must always thread through their `UrlBuilder` public base.
#[must_use]
pub fn dpop_htu(public_base_url: &url::Url, req: &salvo::Request) -> String {
    let path = req.uri().path();
    let origin = public_base_url.origin().ascii_serialization();
    // The deployment may strip the external mount before Salvo routing.
    // Only restore it for a registered path received at the service root.
    let mount = public_base_url.path().trim_end_matches('/');
    if path.starts_with("/_arkret/")
        && !mount.is_empty()
        && !path
            .strip_prefix(mount)
            .is_some_and(|rest| rest.starts_with("/_arkret/"))
    {
        format!("{origin}{mount}{path}")
    } else {
        format!("{origin}{path}")
    }
}

#[cfg(test)]
mod tests {
    use arkret_signatures::dpop::{DpopVerificationError, VerifiedDpopClaims};
    use arkret_signatures::dpop_access_token_hash;
    use coauth_iana::jose::JsonWebSignatureAlg;
    use coauth_jose::jwa::AsymmetricSigningKey;
    use coauth_jose::jwk::JsonWebKeyPublicParameters;
    use coauth_jose::jwt::{JsonWebSignatureHeader, Jwt};
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn gate_dpop_uses_exact_external_mount_once() {
        let base = url::Url::parse("https://issuer.example:8443/auth/").unwrap();
        for suffix in [
            "device-pairings",
            "device-pairings/approve",
            "device-pairings/claim-code",
            "session-grants/refresh",
        ] {
            let path = format!("/_arkret/gate/account/{suffix}");
            for prefix in ["", "/auth"] {
                let mut req = salvo::Request::new();
                *req.uri_mut() = format!("https://internal.invalid{prefix}{path}?ignore")
                    .parse()
                    .unwrap();
                assert_eq!(
                    dpop_htu(&base, &req),
                    format!("https://issuer.example:8443/auth{path}")
                );
            }
        }
    }

    #[test]
    fn refresh_requires_one_unfolded_presentation_and_one_proof() {
        for (name, value, other) in [
            ("Authorization", "DPoP grant", "DPoP other"),
            ("DPoP", "header.payload.proof", "other.jwt.proof"),
        ] {
            let read = |values: &[&str]| {
                let mut req = salvo::Request::new();
                for value in values {
                    req.headers_mut().append(name, value.parse().unwrap());
                }
                if name == "DPoP" {
                    dpop_header_from_request(&req)
                } else {
                    dpop_authorization_token(&req).map(str::to_owned)
                }
            };
            assert!(read(&[value]).is_some());
            assert!(read(&[]).is_none());
            for duplicate in [value, other] {
                assert!(read(&[value, duplicate]).is_none());
                assert!(read(&[&format!("{value},{duplicate}")]).is_none());
                assert!(read(&[&format!("{value}, {duplicate}")]).is_none());
            }
        }
    }

    fn sign_proof(claims: &VerifiedDpopClaims, signing: &SigningKey) -> String {
        let verifying = signing.verifying_key();
        let public = PublicJsonWebKey::new(JsonWebKeyPublicParameters::from(&verifying));
        let header: JsonWebSignatureHeader = serde_json::from_value(serde_json::json!({
            "alg": JsonWebSignatureAlg::Ed25519,
            "typ": "dpop+jwt",
            "jwk": public,
        }))
        .expect("DPoP header");
        let signer = AsymmetricSigningKey::ed25519(signing.clone());
        Jwt::sign(header, claims.clone(), &signer)
            .expect("DPoP sign")
            .into_string()
    }

    #[test]
    fn delayed_admission_preserves_verified_iat_boundaries_and_checked_arithmetic() {
        let issued = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "last-admission-window".into(),
            htm: "POST".into(),
            htu: "https://example.test/issue".into(),
            iat: issued.as_second(),
            ath: None,
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);
        let verified =
            DpopVerifier::verify_without_replay(&proof, "POST", &claims.htu, issued, None).unwrap();
        let through = verified_proof_valid_through(&verified).unwrap();
        assert_eq!(
            through,
            issued + MAX_PROOF_AGE + SignedDuration::from_nanos(999_999_999)
        );
        for now in [
            issued - MAX_FUTURE_SKEW,
            issued,
            issued + MAX_PROOF_AGE,
            through,
        ] {
            require_proof_fresh_at(through, now).unwrap();
            DpopVerifier::verify_without_replay(&proof, "POST", &claims.htu, now, None).unwrap();
        }
        for now in [
            issued - MAX_FUTURE_SKEW - SignedDuration::from_nanos(1),
            through + SignedDuration::from_nanos(1),
        ] {
            assert!(require_proof_fresh_at(through, now).is_err());
            assert!(
                DpopVerifier::verify_without_replay(&proof, "POST", &claims.htu, now, None)
                    .is_err()
            );
        }
        let mut impossible = verified;
        impossible.claims.iat = i64::MAX;
        assert!(verified_proof_valid_through(&impossible).is_err());
        assert!(require_proof_fresh_at(arkret_canonical::Timestamp::MIN, issued).is_err());
    }

    #[tokio::test]
    async fn verifies_well_formed_proof_and_extracts_jkt() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-1".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: now.as_second(),
            ath: None,
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        let result = verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                None,
            )
            .await
            .expect("DPoP proof verifies");
        assert_ne!(result.jkt, "");
    }

    #[tokio::test]
    async fn rejects_replayed_jti() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-replay".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: now.as_second(),
            ath: None,
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                None,
            )
            .await
            .expect("first verify succeeds");

        let second = verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                None,
            )
            .await;
        assert!(matches!(second, Err(DpopError::JtiReplayed(_))));
    }

    #[tokio::test]
    async fn rejects_htm_mismatch() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-htm".to_owned(),
            htm: "GET".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: now.as_second(),
            ath: None,
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        let result = verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                None,
            )
            .await;
        assert!(matches!(
            result,
            Err(DpopError::Verification(
                DpopVerificationError::MethodMismatch
            ))
        ));
    }

    #[tokio::test]
    async fn rejects_iat_outside_skew() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-iat".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: (now - SignedDuration::from_secs(600)).as_second(),
            ath: None,
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        let result = verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                None,
            )
            .await;
        assert!(matches!(
            result,
            Err(DpopError::Verification(
                DpopVerificationError::IssuedAtOutOfRange
            ))
        ));
    }

    #[tokio::test]
    async fn enforces_ath_when_access_token_present() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let token = "some-access-token";
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-ath".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: now.as_second(),
            ath: Some(dpop_access_token_hash(token)),
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                Some(token),
            )
            .await
            .expect("ath matches");
    }

    #[tokio::test]
    async fn rejects_ath_for_a_different_access_token() {
        let signing = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let now = arkret_canonical::Timestamp::now();
        let claims = VerifiedDpopClaims {
            canonical_request_digest: None,
            jti: "test-jti-ath-mismatch".to_owned(),
            htm: "POST".to_owned(),
            htu: "https://example.test/_arkret/gate/account/session-grants/refresh".to_owned(),
            iat: now.as_second(),
            ath: Some(dpop_access_token_hash("bound-access-token")),
            nonce: None,
        };
        let proof = sign_proof(&claims, &signing);

        let verifier = DpopVerifier::new();
        let result = verifier
            .verify(
                &proof,
                "POST",
                "https://example.test/_arkret/gate/account/session-grants/refresh",
                now,
                Some("other-access-token"),
            )
            .await;
        assert!(matches!(
            result,
            Err(DpopError::Verification(
                DpopVerificationError::AccessTokenHashMismatch
            ))
        ));
    }

    #[test]
    fn replay_failure_diagnostics_do_not_include_raw_identifiers() {
        for failure in [
            DpopError::JtiReplayed("opaque-marker".into()),
            DpopError::ReplayStore("opaque-marker".into()),
        ] {
            assert!(!format!("{failure} {failure:?}").contains("opaque-marker"));
        }
    }

    #[test]
    fn rejects_jkt_mismatch_against_bound_session_grant() {
        let result = DpopVerifier::require_matching_jkt("runtime-jkt", "grant-bound-jkt");

        assert!(matches!(
            result,
            Err(DpopError::JktMismatch {
                expected,
                actual,
            }) if expected == "grant-bound-jkt" && actual == "runtime-jkt"
        ));
    }
}
