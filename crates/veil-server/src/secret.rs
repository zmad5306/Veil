//! Secret-safe value wrappers, high-entropy token generation, and token hashing.
//!
//! All secret wrappers zeroize their backing memory on drop and redact their
//! values in `Debug` output so passwords, TOTP seeds, master keys, and session
//! tokens are never accidentally leaked into logs or error messages.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// Zeroizing string wrapper whose `Debug` output is always `[REDACTED]`.
///
/// Intentionally does not implement `Display` or `Serialize` to prevent
/// accidental formatting into logs or API responses.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a plaintext secret string in a zeroizing container.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Borrows the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretString {}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Zeroizing 32-byte key wrapper whose `Debug` output is always `[REDACTED]`.
#[derive(Clone)]
pub struct SecretBytes32(Zeroizing<[u8; 32]>);

impl SecretBytes32 {
    /// Creates a new zeroizing 32-byte secret key.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the underlying 32-byte key slice.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretBytes32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for SecretBytes32 {}

/// Generates a 256-bit cryptographically random opaque bearer token encoded as
/// URL-safe unpadded Base64.
#[must_use]
pub fn generate_opaque_token() -> SecretString {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    SecretString::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()))
}

/// Computes the SHA-256 digest of a raw opaque token for storage and lookup.
///
/// Storing only the SHA-256 hash ensures database compromise does not reveal
/// usable bearer, refresh, or step-up tokens.
#[must_use]
pub fn hash_token(raw_token: &str) -> [u8; 32] {
    let digest = Sha256::digest(raw_token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Performs a constant-time equality check over two UTF-8 byte slices.
#[must_use]
pub fn constant_time_str_eq(lhs: &str, rhs: &str) -> bool {
    lhs.as_bytes().ct_eq(rhs.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_wrappers_redact_debug_and_compare_in_constant_time() {
        let s = SecretString::new("super_secret_password");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert!(!format!("{s:?}").contains("super_secret_password"));
        assert_eq!(s, SecretString::new("super_secret_password"));
        assert_ne!(s, SecretString::new("other"));

        let k = SecretBytes32::new([0x42; 32]);
        assert_eq!(format!("{k:?}"), "[REDACTED]");
        assert_eq!(k, SecretBytes32::new([0x42; 32]));
        assert_ne!(k, SecretBytes32::new([0x43; 32]));
    }

    #[test]
    fn generated_tokens_are_unique_and_hash_deterministically() {
        let t1 = generate_opaque_token();
        let t2 = generate_opaque_token();
        assert_ne!(t1, t2);
        assert_eq!(t1.expose_secret().len(), 43);
        assert_eq!(
            hash_token(t1.expose_secret()),
            hash_token(t1.expose_secret())
        );
        assert_ne!(
            hash_token(t1.expose_secret()),
            hash_token(t2.expose_secret())
        );
    }
}
