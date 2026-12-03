//! Structured error types for the Veil Orchestration Server.

use core::fmt;

use veil_core::CoreError;

/// Top-level error enum returned by `veil-server` handlers and services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// Underlying core validation or configuration error.
    Core(CoreError),
    /// Caller failed identity or TOTP authentication.
    Unauthorized(String),
    /// Authenticated caller was denied by RBAC/ABAC policy enforcement.
    Forbidden(String),
    /// Requested opaque resource or account was not found.
    NotFound(String),
    /// Internal server or database failure (safe to log, redacted externally).
    Internal(String),
}

impl From<CoreError> for ServerError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => write!(f, "core error: {err}"),
            Self::Unauthorized(detail) => write!(f, "unauthorized: {detail}"),
            Self::Forbidden(detail) => write!(f, "forbidden: {detail}"),
            Self::NotFound(detail) => write!(f, "not found: {detail}"),
            Self::Internal(detail) => write!(f, "internal server error: {detail}"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            Self::Unauthorized(_) | Self::Forbidden(_) | Self::NotFound(_) | Self::Internal(_) => {
                None
            }
        }
    }
}
