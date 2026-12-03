//! Audited memory-hygiene boundary for sensitive plaintext and key material.
//!
//! # Audit Boundary
//! This module is the designated location for OS-level memory pinning
//! (`mlock`/`madvise` on Unix, `VirtualLock` on Windows) delivered in Story #8.
//! Any future `#[allow(unsafe_code)]` block inside this module must:
//! 1. Be scoped to the smallest possible FFI call site.
//! 2. Carry a `// SAFETY:` justification (enforced by `clippy::undocumented_unsafe_blocks`).
//! 3. Contain at most one unsafe operation per block (`clippy::multiple_unsafe_ops_per_block`).

use core::fmt;
use core::hint::black_box;

/// Policy governing how OS memory-pinning failures (e.g. `RLIMIT_MEMLOCK`) are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockPolicy {
    /// Fail closed if backing pages cannot be pinned against swap.
    Required,
    /// Attempt to pin pages but continue with zeroization guarantees if OS limits reject pinning.
    BestEffort,
}

/// Sensitive byte buffer that redacts its contents in debug output and scrubs
/// memory upon [`SecretBytes::purge`] or [`Drop`].
///
/// Story #8 upgrades this container with `zeroize::ZeroizeOnDrop` and OS page locking.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wraps sensitive bytes in a self-scrubbing container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Borrows the underlying sensitive bytes without cloning.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the byte length of the secret buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret buffer contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Immediately overwrites the backing buffer with zeros and clears its length.
    pub fn purge(&mut self) {
        self.inner.fill(0);
        // Prevent the optimizer from eliding the zeroing store prior to clear/drop.
        black_box(self.inner.as_mut_slice());
        self.inner.clear();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.purge();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.inner.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_redacts_debug_output() {
        let secret = SecretBytes::new(b"top-secret-key-material".to_vec());
        let formatted = format!("{secret:?}");
        assert!(formatted.contains("REDACTED"));
        assert!(!formatted.contains("top-secret"));
    }

    #[test]
    fn secret_bytes_purge_clears_buffer() {
        let mut secret = SecretBytes::new(vec![0xAA; 64]);
        assert_eq!(secret.len(), 64);
        secret.purge();
        assert!(secret.is_empty());
        assert_eq!(secret.as_slice(), &[]);
    }
}
