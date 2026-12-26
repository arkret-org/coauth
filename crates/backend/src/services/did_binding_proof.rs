use arkret_signatures::{Ed25519DetachedJwsVerifier, VerifierError};
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum SdkJwsVerifyError {
    #[error("compact JWS shape is invalid: {0}")]
    InvalidShape(String),
    #[error("verification_method '{0}' not present in the resolved DID document")]
    MethodNotFound(String),
    #[error("resolved verification_method JWK is not a supported Ed25519 key: {0}")]
    UnsupportedJwk(String),
    #[error("Ed25519 signature did not verify")]
    SignatureMismatch,
    #[error("test_signing_material_denied")]
    TestSigningMaterialDenied,
}

pub(crate) fn verify_detached_jws_with_sdk(
    detached_jws: &str,
    payload_bytes: &[u8],
    verification_methods: &[serde_json::Value],
) -> Result<String, SdkJwsVerifyError> {
    let verifier = Ed25519DetachedJwsVerifier::new();
    let verification_method = verifier
        .detached_jws_key_id(detached_jws)
        .map_err(|error| SdkJwsVerifyError::InvalidShape(error.to_string()))?
        .ok_or_else(|| SdkJwsVerifyError::InvalidShape("missing kid".to_owned()))?
        .clone();
    let method = verification_methods
        .iter()
        .find(|method| {
            crate::handlers::arkret::verification_method_id(method)
                == Some(verification_method.as_str())
        })
        .ok_or_else(|| SdkJwsVerifyError::MethodNotFound(verification_method.clone()))?;
    let controller =
        crate::handlers::arkret::verification_method_controller(method).ok_or_else(|| {
            SdkJwsVerifyError::UnsupportedJwk(
                "verification method is missing controller".to_owned(),
            )
        })?;
    crate::handlers::arkret::enforce_formal_verification_method_admission(method, controller, None)
        .map_err(|error| match error {
            crate::handlers::arkret::FormalKeyAdmissionError::TestSigningMaterialDenied => {
                SdkJwsVerifyError::TestSigningMaterialDenied
            }
            crate::handlers::arkret::FormalKeyAdmissionError::Invalid(message) => {
                SdkJwsVerifyError::UnsupportedJwk(message)
            }
        })?;
    let material = crate::handlers::arkret::verification_method_material(method)
        .map_err(SdkJwsVerifyError::UnsupportedJwk)?;
    let verified = verifier
        .verify_detached_jws_with_metadata(detached_jws, payload_bytes, &material)
        .map_err(|error| match error {
            VerifierError::Encoding(message) | VerifierError::Binding(message) => {
                SdkJwsVerifyError::InvalidShape(message)
            }
            VerifierError::UnsupportedKey(message) => SdkJwsVerifyError::UnsupportedJwk(message),
            VerifierError::Backend(_) => SdkJwsVerifyError::SignatureMismatch,
        })?;
    if verified.key_id() != Some(verification_method.as_str()) {
        return Err(SdkJwsVerifyError::InvalidShape(
            "canonical protected-header kid changed during verification".to_owned(),
        ));
    }
    Ok(verification_method)
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    use ed25519_dalek::Signer as _;

    use super::*;

    fn detached_jws_fixture(
        payload: &[u8],
        extra_header: serde_json::Map<String, serde_json::Value>,
    ) -> (String, Vec<serde_json::Value>) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        let verification_method = "did:web:issuer.example#key-1";
        let mut header = serde_json::Map::from_iter([
            ("alg".to_owned(), serde_json::json!("Ed25519")),
            ("kid".to_owned(), serde_json::json!(verification_method)),
        ]);
        header.extend(extra_header);
        let header_bytes = arkret_canonical::canonical_json_bytes(&header).unwrap();
        let header_b64u = Base64UrlUnpadded::encode_string(&header_bytes);
        let signing_input = format!(
            "{header_b64u}.{}",
            Base64UrlUnpadded::encode_string(payload)
        );
        let signature = Base64UrlUnpadded::encode_string(
            &signing_key.sign(signing_input.as_bytes()).to_bytes(),
        );
        let methods = vec![serde_json::json!({
            "id": verification_method,
            "type": "JsonWebKey2020",
            "controller": "did:web:issuer.example",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": Base64UrlUnpadded::encode_string(
                    signing_key.verifying_key().as_bytes()
                )
            }
        })];
        (format!("{header_b64u}..{signature}"), methods)
    }

    #[test]
    fn detached_jws_consumer_uses_the_sdk_canonical_carrier() {
        let payload = b"canonical payload";
        let (jws, methods) = detached_jws_fixture(payload, serde_json::Map::new());
        assert_eq!(
            verify_detached_jws_with_sdk(&jws, payload, &methods).unwrap(),
            "did:web:issuer.example#key-1"
        );

        let attached = jws.replacen("..", ".YXR0YWNoZWQ.", 1);
        assert!(matches!(
            verify_detached_jws_with_sdk(&attached, payload, &methods),
            Err(SdkJwsVerifyError::InvalidShape(_))
        ));

        let protected = jws.split_once("..").unwrap().0;
        let tampered = format!(
            "{protected}..{}",
            Base64UrlUnpadded::encode_string(&[0_u8; 64])
        );
        assert!(matches!(
            verify_detached_jws_with_sdk(&tampered, payload, &methods),
            Err(SdkJwsVerifyError::SignatureMismatch)
        ));
    }

    #[test]
    fn detached_jws_consumer_rejects_unregistered_header_extensions() {
        let payload = b"canonical payload";
        let (jws, methods) = detached_jws_fixture(
            payload,
            serde_json::Map::from_iter([("crit".to_owned(), serde_json::json!(["exp"]))]),
        );
        assert!(matches!(
            verify_detached_jws_with_sdk(&jws, payload, &methods),
            Err(SdkJwsVerifyError::InvalidShape(_))
        ));
    }
}
