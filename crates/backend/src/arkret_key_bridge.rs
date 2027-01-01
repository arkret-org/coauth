//! Ed25519 seed, key parsing and detached-JWS helpers shared by Coauth and Arkret.
//! Both use ed25519-dalek 3.x; JOSE signatures cross the signature-trait boundary as bytes.

/// Ed25519 signing key in the generation the Arkret SDK signs with
/// (`ed25519-dalek` 3.x).
pub type SdkSigningKey = ed25519_dalek::SigningKey;

/// Ed25519 verifying key in the generation the Arkret SDK verifies with
/// (`ed25519-dalek` 3.x).
pub type SdkVerifyingKey = ed25519_dalek::VerifyingKey;

/// Returned when 32 bytes are not a canonical compressed Ed25519 point.
///
/// The parsing error is deliberately opaque: call sites map this onto their own protocol-level
/// error and must not branch on the underlying `SignatureError`.
#[derive(Debug, thiserror::Error)]
#[error("value is not a canonical Ed25519 public key")]
pub struct MalformedEd25519PublicKey;

/// Builds an SDK signing key from a raw 32-byte Ed25519 seed.
///
/// The seed comes from `coauth_keyring::Keyring::account_authority_seed`, or
/// from a fixed test seed. An Ed25519 seed is opaque bytes of the fixed seed length, so this
/// direction cannot fail.
#[must_use]
pub fn sdk_signing_key_from_seed_bytes(seed: &[u8; 32]) -> SdkSigningKey {
    SdkSigningKey::from_bytes(seed)
}

/// Signs the SDK detached-JWS transcript with an exact protected key identifier.
/// Test callers keep the signing trait inside this module.
#[cfg(test)]
pub(crate) fn sdk_detached_jws_for_test(seed: &[u8; 32], key_id: &str, payload: &[u8]) -> String {
    use ed25519_dalek::Signer as _;

    let input =
        arkret_signatures::ed25519_detached_jws_signing_input(payload, Some(key_id)).unwrap();
    let signature = sdk_signing_key_from_seed_bytes(seed).sign(input.as_bytes());
    arkret_signatures::ed25519_detached_jws_from_signature(&signature.to_bytes(), Some(key_id))
        .unwrap()
}

/// Builds an SDK verifying key from a raw 32-byte compressed
/// Ed25519 public key.
///
/// The bytes come off the wire — a DID document verification method, a JWK, or
/// a peer-supplied key — so decompression can fail.
///
/// # Errors
///
/// Returns [`MalformedEd25519PublicKey`] when the bytes do not decompress to a
/// valid Edwards point.
pub fn sdk_verifying_key_from_public_key_bytes(
    public_key: &[u8; 32],
) -> Result<SdkVerifyingKey, MalformedEd25519PublicKey> {
    arkret_signatures::native_ed25519_key(public_key).map_err(|_| MalformedEd25519PublicKey)
}

/// Validates the JOSE public-key bytes at the protocol boundary.
///
/// # Errors
/// Returns [`MalformedEd25519PublicKey`] if decoding fails.
pub fn sdk_verifying_key_from_jose_verifying_key(
    jose_key: &ed25519_dalek::VerifyingKey,
) -> Result<SdkVerifyingKey, MalformedEd25519PublicKey> {
    sdk_verifying_key_from_public_key_bytes(&jose_key.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_dalek_dependency(metadata: &serde_json::Value) -> bool {
        let Some(backend) = metadata["packages"]
            .as_array()
            .and_then(|packages| packages.iter().find(|p| p["name"] == "coauth-backend"))
        else {
            return false;
        };
        if !backend["targets"].as_array().is_some_and(|targets| {
            targets.iter().any(|target| {
                target["name"] == "coauth_backend" && target["kind"] == serde_json::json!(["lib"])
            })
        }) {
            return false;
        }
        let Some(dependencies) = backend["dependencies"].as_array() else {
            return false;
        };
        let mut found = false;
        for dep in dependencies {
            let Some(name) = dep["name"].as_str() else {
                return false;
            };
            if dep["rename"].as_str().unwrap_or(name).replace('-', "_") == "ed25519_dalek_3" {
                return false;
            }
            if name == "ed25519-dalek" {
                if !dep["rename"].is_null()
                    || dep["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                {
                    return false;
                }
                found |= dep["kind"].is_null();
            }
        }
        found
    }

    #[test]
    fn legacy_ed25519_alias_is_absent() {
        let output = std::process::Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
                "--locked",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(canonical_dalek_dependency(&metadata));
    }

    #[test]
    fn dependency_guard_checks_declared_target_and_package_identity() {
        let manifest = serde_json::json!({"packages": [{
            "name": "coauth-backend",
            "description": "ed25519_dalek_3",
            "targets": [{"kind":["lib"], "name":"coauth_backend","src_path":"nested/arkret_key_bridge.rs"}],
            "dependencies": [{"name":"ed25519-dalek", "source":"registry+https://github.com/rust-lang/crates.io-index"}]
        }]});
        assert!(canonical_dalek_dependency(&manifest));
        for field in ["targets", "dependencies"] {
            let mut broken = manifest.clone();
            broken["packages"][0][field] = serde_json::json!([]);
            assert!(!canonical_dalek_dependency(&broken));
        }
        for (field, value) in [
            ("rename", "ed25519-dalek-3"),
            ("source", "path+file:///other"),
        ] {
            let mut broken = manifest.clone();
            broken["packages"][0]["dependencies"][0][field] = value.into();
            assert!(!canonical_dalek_dependency(&broken));
        }
        assert!(!canonical_dalek_dependency(
            &serde_json::json!({"packages":[]})
        ));
    }

    #[test]
    fn jose_and_sdk_helpers_preserve_public_key_bytes() {
        let seed = [0x2a_u8; 32];
        let jose_key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let sdk_key = sdk_signing_key_from_seed_bytes(&seed).verifying_key();

        assert_eq!(jose_key.to_bytes(), sdk_key.to_bytes());
        assert_eq!(
            sdk_verifying_key_from_jose_verifying_key(&jose_key)
                .expect("JOSE public key is accepted by the SDK helper")
                .to_bytes(),
            sdk_key.to_bytes(),
        );
    }

    #[test]
    fn public_key_parser_preserves_validation() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&identity).is_ok());
        assert!(sdk_verifying_key_from_public_key_bytes(&identity).is_err());
        for seed in 0..16 {
            let key = sdk_signing_key_from_seed_bytes(&[seed; 32]).verifying_key();
            assert_eq!(
                sdk_verifying_key_from_public_key_bytes(key.as_bytes()).unwrap(),
                key
            );
        }
    }

    #[test]
    fn jose_and_sdk_signatures_match_the_fixed_compact_transcript() {
        use coauth_iana::jose::JsonWebSignatureAlg;
        use coauth_jose::jwt::{JsonWebSignatureHeader, Jwt};

        // Fixed seed and canonical input; expected bytes independently computed
        // with OpenSSL Ed25519 through Python cryptography before this test.
        let jose_key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let sdk_key = sdk_signing_key_from_seed_bytes(&[42; 32]);
        let payload = serde_json::json!({"hello": "world"});
        let jwt = Jwt::sign::<_, coauth_jose::jwa::Signature>(
            JsonWebSignatureHeader::new(JsonWebSignatureAlg::Ed25519),
            payload.clone(),
            &coauth_jose::jwa::AsymmetricSigningKey::from(jose_key.clone()),
        )
        .unwrap();
        use ed25519_dalek::Signer as _;

        let canonical = arkret_canonical::canonical_json_bytes(&payload).unwrap();
        let header =
            arkret_canonical::canonical_json_bytes(&serde_json::json!({"alg": "Ed25519"})).unwrap();
        let signing_input = format!(
            "{}.{}",
            arkret_canonical::base64url_encode(header),
            arkret_canonical::base64url_encode(&canonical),
        );
        let expected_signature = sdk_key.sign(signing_input.as_bytes()).to_bytes();
        assert_eq!(
            hex::encode(expected_signature),
            "123fa802b1723a4fd75b165fcd16a189812aa449d1f4d6d3f309859ebb06a6daa8da8f6bd35f89b7dd090a82541d1bc663a9fe36dbe973158bcda5e2d33dbb04"
        );
        let expected = format!(
            "{}.{}",
            signing_input,
            arkret_canonical::base64url_encode(expected_signature)
        );
        assert_eq!(jwt.as_str(), expected);
        let parts: Vec<_> = expected.split('.').collect();
        let detached = arkret_signatures::sign_ed25519_detached_jws(&sdk_key, &canonical).unwrap();
        assert_eq!(detached, format!("{}..{}", parts[0], parts[2]));
        jwt.verify::<_, coauth_jose::jwa::Signature>(
            &coauth_jose::jwa::AsymmetricVerifyingKey::from(jose_key.verifying_key()),
        )
        .unwrap();
        let signature = arkret_canonical::base64url_decode(parts[2]).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        let transcript = format!("{}.{}", parts[0], parts[1]);
        sdk_key
            .verifying_key()
            .verify_strict(transcript.as_bytes(), &signature)
            .unwrap();
        assert!(
            sdk_key
                .verifying_key()
                .verify_strict(b"changed transcript", &signature)
                .is_err()
        );
        let altered: Jwt<'_, serde_json::Value> = Jwt::try_from(
            "eyJhbGciOiJFZDI1NTE5In0.e30.Ej-oArFyOk_XWxZfzRahiYEqpEnR9NbT8wmFnrsGptqo2o9r01-Jt90JCoJUHRvGY6n-NtvpcxWLzaXi0z27BA"
        ).unwrap();
        assert!(
            altered
                .verify::<_, coauth_jose::jwa::Signature>(
                    &coauth_jose::jwa::AsymmetricVerifyingKey::from(jose_key.verifying_key())
                )
                .is_err()
        );
    }

    #[test]
    fn jose_and_sdk_jwt_policies_keep_distinct_header_and_key_selection_rules() {
        use arkret_signatures::jwt::{
            JwtVerificationError, JwtVerificationPolicy, verify_ed25519_jwt_with_jwks,
        };
        use coauth_iana::jose::JsonWebSignatureAlg;
        use coauth_jose::jwt::{JsonWebSignatureHeader, Jwt};

        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let public_key = arkret_canonical::base64url_encode(key.verifying_key().to_bytes());
        let jwks = serde_json::json!({"keys": [{"kty":"OKP", "crv":"Ed25519", "x":public_key, "kid":"one", "use":"sig"}]});
        let sdk_jwks = serde_json::from_value(jwks.clone()).unwrap();
        let jose_jwks = serde_json::from_value(jwks.clone()).unwrap();
        let policy = JwtVerificationPolicy::new(1000).max_clock_skew_seconds(0);
        let claims = serde_json::json!({"exp":2000, "iat":1000});
        let normal = Jwt::sign::<_, coauth_jose::jwa::Signature>(
            JsonWebSignatureHeader::new(JsonWebSignatureAlg::Ed25519),
            claims.clone(),
            &coauth_jose::jwa::AsymmetricSigningKey::from(key.clone()),
        )
        .unwrap();
        normal.verify_with_jwks(&jose_jwks).unwrap();
        verify_ed25519_jwt_with_jwks(normal.as_str(), &sdk_jwks, &policy).unwrap();

        // JOSE understands a broader registered header set. The SDK refuses
        // every crit member, including [], whereas JOSE refuses non-empty lists.
        let empty_crit: JsonWebSignatureHeader =
            serde_json::from_value(serde_json::json!({"alg":"Ed25519", "crit":[]})).unwrap();
        let jwt = Jwt::sign::<_, coauth_jose::jwa::Signature>(
            empty_crit,
            claims.clone(),
            &coauth_jose::jwa::AsymmetricSigningKey::from(key.clone()),
        )
        .unwrap();
        jwt.verify_with_jwks(&jose_jwks).unwrap();
        assert_eq!(
            verify_ed25519_jwt_with_jwks(jwt.as_str(), &sdk_jwks, &policy).unwrap_err(),
            JwtVerificationError::UnsupportedCriticalHeader
        );
        let critical: JsonWebSignatureHeader =
            serde_json::from_value(serde_json::json!({"alg":"Ed25519", "crit":["exp"]})).unwrap();
        let jwt = Jwt::sign::<_, coauth_jose::jwa::Signature>(
            critical,
            claims,
            &coauth_jose::jwa::AsymmetricSigningKey::from(key.clone()),
        )
        .unwrap();
        assert!(jwt.verify_with_jwks(&jose_jwks).is_err());
        assert_eq!(
            verify_ed25519_jwt_with_jwks(jwt.as_str(), &sdk_jwks, &policy).unwrap_err(),
            JwtVerificationError::UnsupportedCriticalHeader
        );

        let mut multiple = jwks;
        multiple["keys"].as_array_mut().unwrap().push(serde_json::json!({
            "kty":"OKP", "crv":"Ed25519", "x":arkret_canonical::base64url_encode(ed25519_dalek::SigningKey::from_bytes(&[43;32]).verifying_key().to_bytes()), "kid":"two", "use":"sig"
        }));
        let sdk_jwks = serde_json::from_value(multiple.clone()).unwrap();
        let jose_jwks = serde_json::from_value(multiple).unwrap();
        normal.verify_with_jwks(&jose_jwks).unwrap();
        assert_eq!(
            verify_ed25519_jwt_with_jwks(normal.as_str(), &sdk_jwks, &policy).unwrap_err(),
            JwtVerificationError::AmbiguousKeySelection
        );
    }
}
