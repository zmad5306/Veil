//! Secret-safe structured error types for `veil-cli`.

use thiserror::Error;
use veil_core::CoreError;
use veil_crypto::CryptoError;
use veil_storage::StorageError;

/// Top-level error type returned by `veil-cli` operations.
///
/// Error messages never include passwords, passphrases, TOTP secrets/codes,
/// bearer/refresh tokens, step-up assertions, or private key material.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid user input or CLI argument combination.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Invalid CLI configuration or path resolution failure.
    #[error("configuration error: {0}")]
    Config(String),

    /// Operation requires an active authenticated local session.
    #[error("not authenticated: {0}")]
    NotAuthenticated(String),

    /// TOTP verification code was required but not supplied.
    #[error("TOTP verification code required: {0}")]
    TotpCodeRequired(String),

    /// Server capability claim verification failed or returned capabilities forbid the operation.
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Orchestration Server rejected the request with a structured error response.
    #[error("server error {status} ({code}): {message}")]
    Server {
        /// HTTP status code returned by the server.
        status: u16,
        /// Stable machine-readable error code returned by `veil-server`.
        code: String,
        /// Safe client-facing error description returned by `veil-server`.
        message: String,
        /// Optional retry-after delay in seconds for rate-limited requests.
        retry_after_seconds: Option<u64>,
    },

    /// Network or HTTP transport error (sanitized; never includes headers or bodies).
    #[error("HTTP transport error: {0}")]
    Transport(String),

    /// Local filesystem or terminal I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding/decoding failure (sanitized).
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Cryptographic operation or keystore authentication failure.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    /// Blind storage backend failure.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Core domain identifier or configuration validation failure.
    #[error("validation error: {0}")]
    Core(#[from] CoreError),
}

/// Canonical machine-readable security error code: peer or account root public key mismatch.
pub const ERR_IDENTITY_KEY_MISMATCH: &str = "IDENTITY_KEY_MISMATCH";

/// Canonical machine-readable security error code: device roster sequence rollback detected.
pub const ERR_DEVICE_ROSTER_ROLLBACK: &str = "DEVICE_ROSTER_ROLLBACK";

/// Canonical machine-readable security error code: conflicting device roster hash at same sequence.
pub const ERR_DEVICE_ROSTER_EQUIVOCATION: &str = "DEVICE_ROSTER_EQUIVOCATION";

/// Canonical machine-readable security error code: missing, invalid, or mismatched device roster.
pub const ERR_DEVICE_ROSTER_UNVERIFIED: &str = "DEVICE_ROSTER_UNVERIFIED";

/// Canonical machine-readable security error code: invalid or rolled-back workspace authority chain.
pub const ERR_WORKSPACE_AUTHORITY_INVALID: &str = "WORKSPACE_AUTHORITY_INVALID";

/// Canonical machine-readable security error code: invalid, forged, or revoked-signer WKEK commitment.
pub const ERR_WKEK_COMMITMENT_INVALID: &str = "WKEK_COMMITMENT_INVALID";

/// Canonical machine-readable security error code: workspace requires signed authority mutations.
pub const ERR_SIGNED_AUTHORITY_REQUIRED: &str = "SIGNED_AUTHORITY_REQUIRED";

/// Canonical machine-readable security error code: strict post-quantum hybrid KEM wrapping required.
pub const ERR_PQ_HYBRID_KEM_REQUIRED: &str = "PQ_HYBRID_KEM_REQUIRED";

/// Canonical machine-readable security error code: operator confirmation required to rotate a
/// stale WKEK epoch signed by a now-revoked device.
pub const ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED: &str =
    "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED";

/// Canonical machine-readable security error code: Epic #124 pairing SAS/digest mismatch.
pub const ERR_DEVICE_PAIRING_SAS_MISMATCH: &str = "DEVICE_PAIRING_SAS_MISMATCH";

/// Canonical machine-readable security error code: blind-storage blob rollback, replay, fork,
/// equivocation, downgrade, or invalid/forged `BlobFreshnessCommitment` detected (ADR-005 §3.5.3).
pub const ERR_BLOB_ROLLBACK_DETECTED: &str = "BLOB_ROLLBACK_DETECTED";

/// Canonical machine-readable security error code: workspace manifest rollback, replay,
/// revision mismatch, equivocation, or downgrade detected (ADR-005 §3.5.3).
pub const ERR_MANIFEST_ROLLBACK_DETECTED: &str = "MANIFEST_ROLLBACK_DETECTED";

/// Canonical machine-readable security error code: server audit-log checkpoint rollback,
/// truncation, hash-chain tampering, or anchor mismatch detected (ADR-005 §3.5.4).
pub const ERR_AUDIT_ROLLBACK_DETECTED: &str = "AUDIT_ROLLBACK_DETECTED";

/// Canonical server error code: optimistic CAS conflict on `POST .../commitment` or `/v1/keys/rotate`.
pub const ERR_COMMITMENT_CONFLICT: &str = "COMMITMENT_CONFLICT";

/// Canonical server error code: signed `BlobFreshnessCommitment` required by server policy or ratchet.
pub const ERR_BLOB_COMMITMENT_REQUIRED: &str = "BLOB_COMMITMENT_REQUIRED";

/// Canonical server error code: malformed or cryptographically invalid `BlobFreshnessCommitment`.
pub const ERR_BLOB_COMMITMENT_INVALID: &str = "BLOB_COMMITMENT_INVALID";

/// Canonical server error code: audit checkpoint external anchoring grace window exceeded (HTTP 503).
pub const ERR_AUDIT_ANCHORING_UNAVAILABLE: &str = "AUDIT_ANCHORING_UNAVAILABLE";

impl CliError {
    /// Constructs a local fail-closed security verification error carrying a stable machine-readable
    /// `code` prefix inside [`CliError::CapabilityDenied`] (preserving `is_definitive_server_rejection() == false`
    /// and exhaustive enum matching in downstream crates such as `veil-desktop`).
    #[must_use]
    pub fn security_code(code: &'static str, message: impl core::fmt::Display) -> Self {
        Self::CapabilityDenied(format!("{code}: {message}"))
    }

    /// Returns the server error code if this error originated from an Orchestration Server response.
    #[must_use]
    pub fn server_code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }

    /// Returns the stable machine-readable error code for either a structured `veil-server` error
    /// or a local client security verification error constructed via [`Self::security_code`].
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code.as_str()),
            Self::CapabilityDenied(msg) => {
                let (prefix, _) = msg.split_once(": ")?;
                if !prefix.is_empty()
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    Some(prefix)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Returns `true` when [`Self::error_code`] equals `expected`.
    #[must_use]
    pub fn has_error_code(&self, expected: &str) -> bool {
        self.error_code() == Some(expected)
    }

    /// Returns the HTTP status code if this error originated from an Orchestration Server response.
    #[must_use]
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::Server { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns `true` ONLY when `self` proves `veil-server` definitively rejected a
    /// write/rotation before committing it (deterministic `4xx` other than `408`/`429`).
    ///
    /// Ambiguous outcomes (transport/timeout/disconnect, `5xx`, `408`, `429`, response
    /// parse/size errors) return `false` so callers NEVER delete newly staged ciphertext
    /// that the server may have already committed.
    #[must_use]
    pub const fn is_definitive_server_rejection(&self) -> bool {
        matches!(
            self,
            Self::Server { status, .. }
                if *status >= 400 && *status <= 499 && *status != 408 && *status != 429
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_definitive_server_rejection_classifies_all_error_variants() {
        for status in [400_u16, 401, 403, 404, 409, 412, 422] {
            let err = CliError::Server {
                status,
                code: "ERR".to_owned(),
                message: "rejected".to_owned(),
                retry_after_seconds: None,
            };
            assert!(
                err.is_definitive_server_rejection(),
                "expected status {status} to be definitive rejection"
            );
        }

        for status in [408_u16, 429, 500, 502, 503, 504] {
            let err = CliError::Server {
                status,
                code: "ERR".to_owned(),
                message: "ambiguous".to_owned(),
                retry_after_seconds: None,
            };
            assert!(
                !err.is_definitive_server_rejection(),
                "expected status {status} to be ambiguous"
            );
        }

        assert!(!CliError::Transport("timeout".to_owned()).is_definitive_server_rejection());
        assert!(!CliError::Serialization("bad json".to_owned()).is_definitive_server_rejection());
        assert!(!CliError::Io(std::io::Error::other("io")).is_definitive_server_rejection());
        assert!(
            !CliError::Storage(StorageError::BackendUnavailable("down".to_owned()))
                .is_definitive_server_rejection()
        );
    }
}
