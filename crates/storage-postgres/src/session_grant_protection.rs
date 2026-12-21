//! Protect exact issuer originals with the Account Authority's runtime key.
//! The authenticated plaintext includes the field and row identity so that
//! copying one encrypted column into another fails closed.
use coauth_keyring::Encrypter;
use uuid::Uuid;

use crate::DatabaseError;

#[derive(Clone, Default)]
pub(crate) struct GrantProtection(Option<Encrypter>);

impl GrantProtection {
    pub(crate) fn new(key: &Encrypter) -> Self {
        Self(Some(key.clone()))
    }

    fn key(&self) -> Result<&Encrypter, DatabaseError> {
        self.0.as_ref().ok_or_else(DatabaseError::invalid_operation)
    }

    pub(crate) fn seal(
        &self,
        id: Uuid,
        field: &str,
        value: &[u8],
    ) -> Result<String, DatabaseError> {
        let mut envelope = format!("coauth.session-grant.v1/{id}/{field}\n").into_bytes();
        envelope.extend_from_slice(value);
        self.key()?
            .encrypt_to_string(&envelope)
            .map(|ciphertext| format!("sg1:{ciphertext}"))
            .map_err(|_| DatabaseError::invalid_operation())
    }

    pub(crate) fn open(
        &self,
        id: Uuid,
        field: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, DatabaseError> {
        let input = std::str::from_utf8(ciphertext)
            .ok()
            .and_then(|s| s.strip_prefix("sg1:"))
            .ok_or_else(DatabaseError::invalid_operation)?;
        let plain = self
            .key()?
            .decrypt_string(input)
            .map_err(|_| DatabaseError::invalid_operation())?;
        let prefix = format!("coauth.session-grant.v1/{id}/{field}\n");
        plain
            .strip_prefix(prefix.as_bytes())
            .map(<[u8]>::to_vec)
            .ok_or_else(DatabaseError::invalid_operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_grant_fields_are_bound_to_key_row_and_purpose() {
        let protection = GrantProtection::new(&Encrypter::new(&[23; 32]));
        let id = Uuid::nil();
        let sealed = protection.seal(id, "intent", b"private").unwrap();
        assert_ne!(sealed, protection.seal(id, "intent", b"private").unwrap());
        assert_eq!(
            protection.open(id, "intent", sealed.as_bytes()).unwrap(),
            b"private"
        );
        assert!(protection.open(id, "outcome", sealed.as_bytes()).is_err());
        assert!(
            protection
                .open(Uuid::from_u128(1), "intent", sealed.as_bytes())
                .is_err()
        );
        assert!(protection.open(id, "intent", b"private").is_err());
        assert!(
            GrantProtection::default()
                .seal(id, "intent", b"private")
                .is_err()
        );
        assert!(
            GrantProtection::new(&Encrypter::new(&[24; 32]))
                .open(id, "intent", sealed.as_bytes())
                .is_err()
        );
    }
}
