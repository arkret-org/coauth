//! Test-only Ed25519 helpers for signing Account Status fixture events.
//! Production storage code does not hold signing keys.

/// Ed25519 signing key in the generation the Arkret SDK signs with
/// (`ed25519-dalek` 3.x).
pub type SdkSigningKey = ed25519_dalek::SigningKey;

/// Builds an SDK signing key from a raw 32-byte Ed25519 seed.
///
/// An Ed25519 seed is exactly 32 bytes.
pub fn sdk_signing_key_from_seed_bytes(seed: &[u8; 32]) -> SdkSigningKey {
    SdkSigningKey::from_bytes(seed)
}
