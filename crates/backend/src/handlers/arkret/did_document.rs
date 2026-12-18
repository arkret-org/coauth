//! Wire types and formal key-admission helpers for DID documents coauth
//! consumes as a resolver client (`did:webvh`, external `did:web` / `did:plc`,
//! delegated-registry documents).
//!
//! coauth deliberately provides NO DID-document hosting: DID hosting is the
//! Station's job (coland's embedded webvh provider); coauth artefacts are
//! verified via introspection + OAuth JWKS instead.
//!
//! Uses `arkret_models_identity::W3cDidDocument` directly as the single DID
//! document model, paired with read-only inspection and JOSE helpers over
//! `raw_properties`.

use arkret_identity::test_material::{
    FormalTestMaterialPolicyError, PublicKeyFingerprintInput, enforce_formal_test_material_policy,
};
pub use arkret_models_identity::W3cDidDocument;
use arkret_signatures::proof::PublicKeyMaterial;
use coauth_jose::jwk::{JsonWebKeyPublicParameters, PublicJsonWebKey};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

/// Failure returned before resolved key material may become a formal
/// verification or trust-admission basis.
#[derive(Debug, thiserror::Error)]
pub enum FormalKeyAdmissionError {
    #[error("test_signing_material_denied")]
    TestSigningMaterialDenied,
    #[error("formal key admission input is invalid: {0}")]
    Invalid(String),
}

/// Return the raw `verificationMethod` entries preserved on `document`.
#[must_use]
pub fn did_document_verification_methods(document: &W3cDidDocument) -> &[Value] {
    document
        .raw_properties
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Look up a `verificationMethod` entry by `id`.
#[must_use]
pub fn find_verification_method<'a>(document: &'a W3cDidDocument, id: &str) -> Option<&'a Value> {
    did_document_verification_methods(document)
        .iter()
        .find(|method| verification_method_id(method) == Some(id))
}

/// Extract the `id` string from a `verificationMethod` JSON object.
#[must_use]
pub fn verification_method_id(method: &Value) -> Option<&str> {
    method.get("id").and_then(Value::as_str)
}

/// Extract the `controller` string from a `verificationMethod` JSON object.
#[must_use]
pub fn verification_method_controller(method: &Value) -> Option<&str> {
    method.get("controller").and_then(Value::as_str)
}

/// Return true when `method_id` appears in the document's `assertionMethod`
/// relationship array (either as a DID URL string or embedded method object).
#[must_use]
pub fn has_assertion_method(document: &W3cDidDocument, method_id: &str) -> bool {
    relationship_ids(document, "assertionMethod")
        .into_iter()
        .flatten()
        .any(|id| id == method_id)
}

fn relationship_ids<'a>(document: &'a W3cDidDocument, relationship: &str) -> Option<Vec<&'a str>> {
    let entries = document.raw_properties.get(relationship)?.as_array()?;
    let mut ids = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(id) = entry.as_str() {
            ids.push(id);
        } else if let Some(id) = entry.get("id").and_then(Value::as_str) {
            ids.push(id);
        }
    }
    Some(ids)
}

/// Extract `PublicKeyMaterial` from a raw `verificationMethod` JSON object.
pub fn verification_method_material(method: &Value) -> Result<PublicKeyMaterial, String> {
    let jwk = method.get("publicKeyJwk").filter(|value| !value.is_null());
    let multibase = method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .map(str::to_owned);
    match (jwk, multibase) {
        (Some(jwk_value), None) => {
            let parsed: PublicJsonWebKey = serde_json::from_value(jwk_value.clone())
                .map_err(|error| format!("publicKeyJwk is invalid: {error}"))?;
            let value = serde_json::to_value(parsed)
                .map_err(|error| format!("publicKeyJwk is invalid: {error}"))?;
            Ok(PublicKeyMaterial::Jwk { value })
        }
        (None, Some(value)) => Ok(PublicKeyMaterial::Ed25519Multibase { value }),
        (Some(_), Some(_)) => Err(
            "verification method must not contain both publicKeyJwk and publicKeyMultibase"
                .to_owned(),
        ),
        (None, None) => {
            Err("verification method must contain publicKeyJwk or publicKeyMultibase".to_owned())
        }
    }
}

/// Convert a raw `verificationMethod` JSON object into a `PublicJsonWebKey`.
pub fn verification_method_jwk(method: &Value) -> Result<PublicJsonWebKey, String> {
    if let Some(jwk_value) = method.get("publicKeyJwk").filter(|value| !value.is_null()) {
        return serde_json::from_value(jwk_value.clone())
            .map_err(|error| format!("publicKeyJwk is invalid: {error}"));
    }
    let bytes = verification_method_material(method)?
        .ed25519_bytes()
        .map_err(|error| format!("publicKeyMultibase is invalid: {error}"))?;
    let verifying_key = VerifyingKey::from_bytes(&bytes)
        .map_err(|error| format!("publicKeyMultibase is invalid: {error}"))?;
    Ok(PublicJsonWebKey::new(JsonWebKeyPublicParameters::from(
        &verifying_key,
    )))
}

/// Apply the SDK-owned public-test-material policy to a `verificationMethod`.
///
/// The fingerprint is computed from the algorithm-defined bytes, never from
/// the JWK / multibase serialization. There is deliberately no configuration
/// or test-mode argument on this formal-path API.
pub fn enforce_formal_verification_method_admission(
    method: &Value,
    document_did: &str,
    trust_domain: Option<&arkret_wire::TrustDomainId>,
) -> Result<(), FormalKeyAdmissionError> {
    let did = arkret_wire::Did::new(document_did.to_owned())
        .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
    let raw_id = verification_method_id(method).ok_or_else(|| {
        FormalKeyAdmissionError::Invalid("verification method is missing id".to_owned())
    })?;
    let key_id = arkret_wire::DidUrl::new(raw_id.to_owned())
        .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_owned()))?;

    let enforce = |key: Option<&PublicKeyFingerprintInput<'_>>| {
        enforce_formal_test_material_policy(key, Some(&did), Some(&key_id), trust_domain).map_err(
            |error| match error {
                FormalTestMaterialPolicyError::Denied(_) => {
                    FormalKeyAdmissionError::TestSigningMaterialDenied
                }
                FormalTestMaterialPolicyError::InvalidPublicKey(error) => {
                    FormalKeyAdmissionError::Invalid(error.to_string())
                }
            },
        )
    };

    let has_multibase = method
        .get("publicKeyMultibase")
        .is_some_and(|value| !value.is_null());
    let has_jwk = method
        .get("publicKeyJwk")
        .is_some_and(|value| !value.is_null());
    if has_multibase && has_jwk {
        return Err(FormalKeyAdmissionError::Invalid(
            "verification method contains ambiguous key material".to_owned(),
        ));
    }
    if let Some(multibase) = method.get("publicKeyMultibase").and_then(Value::as_str) {
        let decoded = arkret_canonical::decode_multibase_base58btc(multibase)
            .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
        if decoded.starts_with(&[0xec, 0x01]) {
            let key: [u8; 32] = decoded[2..].try_into().map_err(|_| {
                FormalKeyAdmissionError::Invalid(
                    "X25519 Multikey must contain exactly 32 public key bytes".to_owned(),
                )
            })?;
            arkret_crypto::hpke::validate_x25519_recipient_key(&key)
                .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
            // Agreement material never enters the signing-key inventory.
            // Its DID and key id still pass the same formal admission gate.
            return enforce(None);
        }
        let bytes = PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        }
        .ed25519_bytes()
        .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
        return enforce(Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&bytes)));
    }

    let Some(jwk_value) = method.get("publicKeyJwk").filter(|value| !value.is_null()) else {
        return enforce(None);
    };
    let parsed_jwk: PublicJsonWebKey = serde_json::from_value(jwk_value.clone())
        .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
    let value = serde_json::to_value(parsed_jwk)
        .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
    match (
        value.get("kty").and_then(Value::as_str),
        value.get("crv").and_then(Value::as_str),
    ) {
        (Some("OKP"), Some("Ed25519")) => {
            let bytes = verification_method_material(method)
                .map_err(FormalKeyAdmissionError::Invalid)?
                .ed25519_bytes()
                .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))?;
            enforce(Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&bytes)))
        }
        (Some("EC"), Some("P-256")) => {
            let decode = |field: &str| {
                value
                    .get(field)
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        FormalKeyAdmissionError::Invalid(format!("P-256 JWK is missing {field}"))
                    })
                    .and_then(|encoded| {
                        arkret_canonical::base64url::base64url_decode(encoded)
                            .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_string()))
                    })
            };
            let x = decode("x")?;
            let y = decode("y")?;
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            enforce(Some(&PublicKeyFingerprintInput::P256Sec1Uncompressed(
                &point,
            )))
        }
        _ => enforce(None),
    }
}

/// Reject reserved identifiers and published key material before a resolved
/// document is converted into a cached or durable accepted binding.
pub fn enforce_formal_document_admission(
    document: &W3cDidDocument,
    trust_domain: &arkret_wire::TrustDomainId,
) -> Result<(), FormalKeyAdmissionError> {
    let did = &document.id;
    enforce_formal_test_material_policy(None, Some(did), None, Some(trust_domain)).map_err(
        |error| match error {
            FormalTestMaterialPolicyError::Denied(_) => {
                FormalKeyAdmissionError::TestSigningMaterialDenied
            }
            FormalTestMaterialPolicyError::InvalidPublicKey(error) => {
                FormalKeyAdmissionError::Invalid(error.to_string())
            }
        },
    )?;
    // Relationship references are themselves DID URLs and therefore part of
    // the formal identifier-admission boundary. Check them independently of
    // `verificationMethod`: a malformed or incomplete document must not turn
    // a reserved test key id into a generic dangling-reference error later in
    // document conversion.
    for relationship in ["authentication", "assertionMethod"] {
        for reference in relationship_ids(document, relationship)
            .into_iter()
            .flatten()
        {
            let key_id = arkret_wire::DidUrl::new(reference.to_owned())
                .map_err(|error| FormalKeyAdmissionError::Invalid(error.to_owned()))?;
            enforce_formal_test_material_policy(None, Some(did), Some(&key_id), Some(trust_domain))
                .map_err(|error| match error {
                    FormalTestMaterialPolicyError::Denied(_) => {
                        FormalKeyAdmissionError::TestSigningMaterialDenied
                    }
                    FormalTestMaterialPolicyError::InvalidPublicKey(error) => {
                        FormalKeyAdmissionError::Invalid(error.to_string())
                    }
                })?;
        }
    }
    for method in did_document_verification_methods(document) {
        enforce_formal_verification_method_admission(method, did.as_str(), Some(trust_domain))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use camino::{Utf8Path as Path, Utf8PathBuf as PathBuf};
    use serde_json::json;

    use super::*;

    #[test]
    fn resolver_preserves_profile_members_and_unknown_extensions() {
        let original = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:web:resolver.example",
            "controller": "did:web:controller.example",
            "capabilityDelegation": ["did:web:controller.example#key"],
            "verificationMethod": [{
                "id": "did:web:resolver.example#key",
                "type": "Multikey",
                "controller": "did:web:resolver.example",
                "publicKeyMultibase": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                "customKeyPolicy": {"purpose": "external"}
            }],
            "service": [{
                "id": "did:web:resolver.example#station",
                "type": "ArkretService",
                "service_kind": "station",
                "serviceEndpoint": "https://station.example/",
                "customRoutingHint": {"region": "test"}
            }],
            "metadata": {"primary_handle": null, "customPreference": true},
            "customDocumentPolicy": ["retained"]
        });
        for aliases in [None, Some(json!(["at://resolver.example"]))] {
            let mut original = original.clone();
            if let Some(aliases) = aliases {
                original
                    .as_object_mut()
                    .unwrap()
                    .insert("alsoKnownAs".to_owned(), aliases);
            }
            let document: W3cDidDocument = serde_json::from_value(original.clone()).unwrap();
            assert_eq!(serde_json::to_value(document).unwrap(), original);
        }
    }

    #[test]
    fn did_webvh_multikey_document_deserializes_and_converts_to_jwk() {
        let public_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&public_key);
        let did = "did:webvh:ztest:local.host:webvh:alice";
        let document: W3cDidDocument = serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#device-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase,
            }],
            "authentication": [format!("{did}#device-1")],
            "assertionMethod": [format!("{did}#device-1")],
        }))
        .expect("coland did:webvh Multikey document should deserialize");

        let method = &did_document_verification_methods(&document)[0];
        assert_eq!(
            verification_method_material(method)
                .expect("Multikey material should be supported")
                .ed25519_bytes()
                .expect("Multikey should decode"),
            public_key
        );
        let jwk = serde_json::to_value(
            verification_method_jwk(method).expect("Multikey should convert to Ed25519 JWK"),
        )
        .expect("JWK should serialize");
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["x"], arkret_canonical::base64url_encode(public_key));
    }

    #[test]
    fn invalid_ed25519_multikey_does_not_convert_to_jwk() {
        let invalid_public_key = [7u8; 32];
        let did = "did:webvh:ztest:local.host:webvh:alice";
        let method = json!({
            "id": format!("{did}#device-1"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                &invalid_public_key
            ),
        });

        assert!(verification_method_jwk(&method).is_err());
    }

    #[test]
    fn verification_method_rejects_ambiguous_key_material() {
        let method = json!({
            "id": "did:web:example.test#key-1",
            "type": "Multikey",
            "controller": "did:web:example.test",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": arkret_canonical::base64url_encode([7u8; 32]),
            },
            "publicKeyMultibase": arkret_canonical::ed25519_pubkey_to_did_key_multibase(&[7u8; 32]),
        });

        assert!(verification_method_material(&method).is_err());
    }

    #[test]
    fn formal_document_admits_x25519_agreement_without_signing_authority() {
        let did = "did:web:coauth.production";
        let key_id = format!("{did}#content-backup");
        let key = arkret_crypto::hpke::generate_x25519_keypair().unwrap();
        let multikey = |bytes: &[u8]| {
            arkret_canonical::encode_multibase_base58btc([&[0xec, 0x01][..], bytes].concat())
        };
        let document: W3cDidDocument = serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [{
                "id": key_id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": multikey(key.public_key()),
            }],
            "keyAgreement": [key_id],
        }))
        .unwrap();
        let trust_domain =
            arkret_wire::TrustDomainId::new("ak:trust_domain:coauth.production").unwrap();
        enforce_formal_document_admission(&document, &trust_domain).unwrap();
        let method = &did_document_verification_methods(&document)[0];
        assert!(verification_method_jwk(method).is_err());
        assert!(
            verification_method_material(method)
                .unwrap()
                .ed25519_bytes()
                .is_err()
        );
        for invalid in [vec![0; 32], vec![1; 31], vec![1; 33]] {
            let invalid_doc: W3cDidDocument = serde_json::from_value(json!({
                "id": did,
                "verificationMethod": [{
                    "id": key_id, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": multikey(&invalid),
                }],
                "keyAgreement": [key_id],
            }))
            .unwrap();
            assert!(enforce_formal_document_admission(&invalid_doc, &trust_domain).is_err());
        }
        let reserved_doc: W3cDidDocument = serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#archive-fixture"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey(key.public_key()),
            }],
            "keyAgreement": [key_id],
        }))
        .unwrap();
        assert!(matches!(
            enforce_formal_document_admission(&reserved_doc, &trust_domain),
            Err(FormalKeyAdmissionError::TestSigningMaterialDenied)
        ));
    }

    fn spec_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret")
    }

    fn inventory_document(value: &str) -> W3cDidDocument {
        let (did, key_id) = value
            .split_once('#')
            .map_or((value, format!("{value}#runtime-1")), |(did, _)| {
                (did, value.to_owned())
            });
        let public_key = ed25519_dalek::SigningKey::from_bytes(&[93u8; 32])
            .verifying_key()
            .to_bytes();
        serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [{
                "id": key_id,
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": arkret_canonical::base64url_encode(public_key),
                },
            }],
            "authentication": [key_id],
            "assertionMethod": [key_id],
        }))
        .expect("inventory document should deserialize")
    }

    #[test]
    fn reserved_relationship_reference_is_denied_without_a_declared_method() {
        let did = "did:webvh:QmS1gUenXyfWpb5krKbJbiZ93L1yJ6wJFBrf8zNNste4v9:server.example";
        let reserved = format!("{did}#device-fixture");
        let document: W3cDidDocument = serde_json::from_value(json!({
            "id": did,
            "authentication": [reserved],
        }))
        .expect("document should deserialize before formal admission");
        let trust_domain =
            arkret_wire::TrustDomainId::new("ak:trust_domain:coauth.production".to_owned())
                .expect("trust domain should be valid");

        assert!(matches!(
            enforce_formal_document_admission(&document, &trust_domain),
            Err(FormalKeyAdmissionError::TestSigningMaterialDenied)
        ));
    }

    /// Consume the formal closed inventory through Coauth's production
    /// document-admission API.  This pins the distinction between material
    /// that must be denied and deployment-like / fixture-derived identities
    /// that production profiles must continue to accept.
    #[test]
    fn formal_identity_inventory_roles_match_coauth_document_admission() {
        const ROLES: [&str; 3] = [
            "test_material",
            "deployment_like_example",
            "derived_positive",
        ];
        let root = spec_root();
        let registry: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("spec/v1/artifacts/registry/test-material-registry.json"))
                .expect("formal test-material registry should be readable"),
        )
        .expect("formal test-material registry should parse");
        let rows = registry["identity_examples"]
            .as_array()
            .expect("identity_examples should be an array");
        let trust_domain =
            arkret_wire::TrustDomainId::new("ak:trust_domain:coauth.production".to_owned())
                .expect("trust domain should be valid");
        let mut roles = BTreeMap::<&str, usize>::new();
        let mut values = BTreeSet::new();

        for row in rows {
            let value = row["value"]
                .as_str()
                .expect("inventory value should be a string");
            let role = row["role"]
                .as_str()
                .expect("inventory role should be a string");
            assert!(ROLES.contains(&role), "{value}: unknown role {role}");
            assert!(values.insert(value), "{value}: duplicate inventory value");
            *roles.entry(role).or_default() += 1;

            let document = inventory_document(value);
            let result = if value.contains('#') {
                enforce_formal_verification_method_admission(
                    &did_document_verification_methods(&document)[0],
                    "did:web:coauth.production",
                    Some(&trust_domain),
                )
            } else {
                enforce_formal_document_admission(&document, &trust_domain)
            };
            if role == "test_material" {
                assert!(
                    matches!(
                        result,
                        Err(FormalKeyAdmissionError::TestSigningMaterialDenied)
                    ),
                    "{value}: registered test material must be denied"
                );
            } else {
                result.unwrap_or_else(|error| {
                    panic!("{value}: {role} must be admitted by production policy: {error}")
                });
            }

            if role == "derived_positive" {
                let reference = row["derivation_ref"]
                    .as_str()
                    .expect("derived_positive should carry derivation_ref");
                let (file, pointer) = reference
                    .split_once('#')
                    .expect("derivation_ref should contain a JSON pointer");
                let fixture: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(root.join(file)).expect("derivation fixture should be readable"),
                )
                .expect("derivation fixture should parse");
                assert_eq!(
                    fixture.pointer(pointer).and_then(Value::as_str),
                    Some(value),
                    "{value}: derived identity must equal its formal fixture pointer"
                );
            }
        }

        assert_eq!(roles.values().sum::<usize>(), rows.len());
        for role in ROLES {
            assert!(
                roles.get(role).is_some_and(|count| *count > 0),
                "missing inventory role {role}"
            );
        }
    }
}
