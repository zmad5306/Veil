//! Client-side key derivation and asymmetric key envelope wrapping/unwrapping.
//!
//! Full implementation is delivered in Phase 1 Story #7.

/// Supported asymmetric key-wrapping algorithms for recipient device envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyWrapAlgorithm {
    /// X25519 ephemeral-static ECDH with HKDF-SHA256 and AEAD key wrapping.
    X25519HkdfSha256Aes256Gcm,
}

/// Opaque wrapped document key envelope safe for storage on the Orchestration Server.
///
/// Contains only wrapped key ciphertext and integrity metadata — never raw symmetric keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyEnvelope {
    /// Key-wrapping algorithm used to seal the document key.
    pub algorithm: KeyWrapAlgorithm,
    /// Monotonic key version for rollback detection and rotation.
    pub key_version: u32,
    /// Ephemeral public key bytes paired with the recipient's registered public key.
    pub ephemeral_public_key: Vec<u8>,
    /// Authenticated wrapped symmetric key ciphertext.
    pub wrapped_key_ciphertext: Vec<u8>,
}
