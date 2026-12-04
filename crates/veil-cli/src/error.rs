//! Secret-safe structured error types for `veil-cli`.

use thiserror::Error;
use veil_core::CoreError;
use veil_crypto::CryptoError;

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

    /// Core domain identifier or configuration validation failure.
    #[error("validation error: {0}")]
    Core(#[from] CoreError),
}

impl CliError {
    /// Returns the server error code if this error originated from an Orchestration Server response.
    #[must_use]
    pub fn server_code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }
}
