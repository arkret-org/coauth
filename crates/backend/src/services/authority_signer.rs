//! Typed Account Authority signing boundary. A remote signer must bind each
//! method to the immutable key version enrolled for that Station and purpose.
use arkret_models_kernel::account_status::UnsignedAccountStatusRecord;
use arkret_models_kernel::{RealmOrganizationPayload, SignatureMaterial};
use arkret_wire::{DidUrl, RealmId};
use coauth_keyring::{AccountAuthorityKeyError, Keyring};

use crate::arkret_key_bridge::{SdkSigningKey, sdk_signing_key_from_seed_bytes};

#[derive(Debug, thiserror::Error)]
pub enum AuthoritySigningError {
    #[error(transparent)]
    Key(#[from] AccountAuthorityKeyError),
    #[error("authority signer is unavailable")]
    Unavailable,
    #[error("signing request rejected")]
    Rejected,
    #[error("verification method no longer references the enrolled key version")]
    Rotated,
    #[error("signature preparation failed: {0}")]
    InvalidMaterial(String),
}

/// Only a signature crosses the boundary. The caller owns the signed fields
/// and checks the result against the expected verification key.
#[async_trait::async_trait]
pub trait AccountAuthoritySigner: Send + Sync {
    fn ed25519_public_key(&self, method: &DidUrl) -> Result<[u8; 32], AuthoritySigningError>;
    async fn organization_proof(
        &self,
        realm: &RealmId,
        payload: &RealmOrganizationPayload,
    ) -> Result<SignatureMaterial, AuthoritySigningError>;
    async fn account_status_jws(
        &self,
        method: &DidUrl,
        record: &UnsignedAccountStatusRecord,
    ) -> Result<String, AuthoritySigningError>;
}

fn designated_key(
    keyring: &Keyring,
    method: &DidUrl,
) -> Result<SdkSigningKey, AuthoritySigningError> {
    if method
        .as_str()
        .split_once('#')
        .map(|(_, fragment)| fragment)
        != Some(super::peer_protocol_client::ACCOUNT_AUTHORITY_VERIFICATION_METHOD_FRAGMENT)
    {
        return Err(AuthoritySigningError::Rejected);
    }
    let seed = zeroize::Zeroizing::new(keyring.account_authority_seed()?);
    Ok(sdk_signing_key_from_seed_bytes(&seed))
}

#[async_trait::async_trait]
impl AccountAuthoritySigner for Keyring {
    fn ed25519_public_key(&self, method: &DidUrl) -> Result<[u8; 32], AuthoritySigningError> {
        Ok(designated_key(self, method)?.verifying_key().to_bytes())
    }

    async fn organization_proof(
        &self,
        realm: &RealmId,
        payload: &RealmOrganizationPayload,
    ) -> Result<SignatureMaterial, AuthoritySigningError> {
        let key = designated_key(self, &payload.authorization.verification_method)?;
        arkret_signatures::realm_organization_statement_sign(realm, payload, &key)
            .map(|signed| signed.authorization.proof)
            .map_err(|e| AuthoritySigningError::InvalidMaterial(e.to_string()))
    }

    async fn account_status_jws(
        &self,
        method: &DidUrl,
        record: &UnsignedAccountStatusRecord,
    ) -> Result<String, AuthoritySigningError> {
        let key = designated_key(self, method)?;
        let metadata = record
            .proof_metadata(method.clone())
            .map_err(|e| AuthoritySigningError::InvalidMaterial(e.to_string()))?;
        let binding = record
            .canonical_proof_binding_bytes(&metadata)
            .map_err(|e| AuthoritySigningError::InvalidMaterial(e.to_string()))?;
        arkret_signatures::sign_ed25519_detached_jws(&key, &binding)
            .map_err(|e| AuthoritySigningError::InvalidMaterial(e.to_string()))
    }
}
