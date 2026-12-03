//! Zero-knowledge encrypted metadata and opaque blob naming schema.
//!
//! Full implementation is delivered in Phase 1 Story #5.

/// Placeholder descriptor for an encrypted document metadata header.
///
/// Plaintext filenames, folder paths, and MIME metadata are encrypted client-side
/// before leaving the trusted client execution context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedMetadata {
    /// Version of the encrypted metadata binary schema.
    pub schema_version: u16,
    /// Opaque authenticated ciphertext bytes representing serialized metadata.
    pub ciphertext: Vec<u8>,
}
