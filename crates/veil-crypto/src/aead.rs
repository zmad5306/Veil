//! Binary-agnostic AEAD algorithm definitions and envelope format constants.
//!
//! Streaming AEAD encryption/decryption implementations are delivered in Story #4.

use core::fmt;

/// Current binary envelope format version for encrypted Veil payloads.
pub const ENVELOPE_FORMAT_VERSION: u16 = 1;

/// Symmetric key length in bytes (256-bit keys for AES-256-GCM and ChaCha20-Poly1305).
pub const KEY_LEN: usize = 32;

/// AEAD nonce length in bytes (96-bit nonces).
pub const NONCE_LEN: usize = 12;

/// AEAD authentication tag length in bytes (128-bit tags).
pub const TAG_LEN: usize = 16;

/// Supported authenticated encryption cipher suites for binary-agnostic payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CipherSuite {
    /// Hardware-accelerated AES-256-GCM (AES-NI / `ARMv8` Crypto Extensions).
    Aes256Gcm = 1,
    /// Constant-time ChaCha20-Poly1305 for software portability.
    ChaCha20Poly1305 = 2,
}

impl CipherSuite {
    /// Returns the wire-format identifier for this cipher suite.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parses a cipher suite from its wire-format identifier.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Returns the canonical algorithm identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// Returns the required symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        KEY_LEN
    }

    /// Returns the required nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        NONCE_LEN
    }

    /// Returns the authentication tag length in bytes.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        TAG_LEN
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_suite_round_trips_wire_ids() {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            assert_eq!(CipherSuite::from_id(suite.id()), Some(suite));
            assert_eq!(suite.key_len(), 32);
            assert_eq!(suite.nonce_len(), 12);
            assert_eq!(suite.tag_len(), 16);
        }
        assert_eq!(CipherSuite::from_id(0), None);
        assert_eq!(CipherSuite::from_id(255), None);
    }
}
