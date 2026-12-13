//! Secret-safe error types and structured IPC error payloads for `veil-desktop`.
//!
//! Error messages returned across the Rust-to-`WebView` IPC boundary MUST NEVER
//! contain passwords, keystore passphrases, TOTP codes, bearer/refresh/step-up
//! tokens, raw private keys, WKEKs, DEKs, or decrypted document plaintext.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use veil_cli::CliError;
use veil_core::CoreError;
use veil_crypto::CryptoError;
use veil_lok_worker::LokError;
use veil_sandbox::SandboxError;
use veil_storage::StorageError;

/// Top-level error type for `veil-desktop` runtime and IPC command handlers.
#[derive(Debug, Error)]
pub enum DesktopError {
    /// Caller supplied invalid or empty request fields.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Desktop runtime configuration or local keystore metadata error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Operation requires an active authenticated session.
    #[error("not authenticated: {0}")]
    NotAuthenticated(String),

    /// Session is locked and all keys/tokens have been purged from memory.
    #[error("session locked: {0}")]
    SessionLocked(String),

    /// TOTP MFA verification is required before accessing protected operations.
    #[error("TOTP verification required: {0}")]
    TotpRequired(String),

    /// Local device keystore has not been unlocked in the current desktop session.
    #[error("vault is locked: {0}")]
    VaultLocked(String),

    /// Pinned Ed25519 capability verification or policy enforcement denied access.
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Local encrypted draft was permanently wiped because live server verification
    /// confirmed access was revoked, downgraded to view-only, or the document was deleted.
    #[error("draft access revoked ({reason}): local encrypted draft wiped")]
    DraftAccessRevoked {
        /// Stable machine-readable sub-reason (`"revoked"`, `"downgraded_view_only"`, or `"deleted"`).
        reason: String,
    },

    /// Requested Rust-side document session identifier was not found or already closed.
    #[error("document session `{0}` not found")]
    DocumentSessionNotFound(Uuid),

    /// Hardened Tauri security configuration invariant failed validation.
    #[error("security policy violation: {0}")]
    SecurityPolicyViolation(String),

    /// Orchestration Server rejected the request with a structured API error.
    #[error("server error {status} ({code}): {message}")]
    Server {
        /// HTTP status code returned by `veil-server`.
        status: u16,
        /// Stable machine-readable error code returned by `veil-server`.
        code: String,
        /// Safe client-facing error description returned by `veil-server`.
        message: String,
        /// Optional retry-after delay in seconds for rate-limited requests.
        retry_after_seconds: Option<u64>,
    },

    /// Sanitized HTTP transport error (never includes headers or bodies).
    #[error("HTTP transport error: {0}")]
    Transport(String),

    /// Local filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Sanitized serialization or wire-format decoding failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Cryptographic operation or keystore authentication failure.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    /// Blind storage backend failure.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Optimistic concurrency conflict while committing an encrypted blob or workspace manifest.
    #[error("storage conflict: {0}")]
    Conflict(String),

    /// Target folder is not empty and caller did not confirm recursive deletion.
    #[error("Folder is not empty; confirm deletion to remove all items inside.")]
    FolderNotEmpty {
        /// Number of descendant files inside the folder subtree.
        child_file_count: usize,
        /// Number of descendant folders inside the folder subtree.
        child_folder_count: usize,
        /// Number of descendant files with explicit per-document sharing restrictions.
        restricted_file_count: usize,
    },

    /// Core domain identifier or configuration validation failure.
    #[error("validation error: {0}")]
    Core(#[from] CoreError),

    /// OS sandbox execution, IPC pipe, or posture enforcement failure.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),

    /// Document sharing persisted encrypted access, but a follow-up permission update failed.
    #[error("share partial failure: {0}")]
    SharePartialFailure(String),

    /// Tauri desktop runtime initialization or event loop failure.
    #[error("desktop runtime error: {0}")]
    Runtime(String),
}

impl From<CliError> for DesktopError {
    fn from(err: CliError) -> Self {
        match err {
            CliError::InvalidInput(msg) => Self::InvalidInput(msg),
            CliError::Config(msg) => Self::Config(msg),
            CliError::NotAuthenticated(msg) => Self::NotAuthenticated(msg),
            CliError::TotpCodeRequired(msg) => Self::TotpRequired(msg),
            CliError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            CliError::Server {
                status,
                code,
                message,
                retry_after_seconds,
            } => Self::Server {
                status,
                code,
                message,
                retry_after_seconds,
            },
            CliError::Transport(msg) => Self::Transport(msg),
            CliError::Io(io_err) => Self::Io(io_err),
            CliError::Serialization(msg) => Self::Serialization(msg),
            CliError::Crypto(crypto_err) => Self::Crypto(crypto_err),
            CliError::Storage(storage_err) => Self::Storage(storage_err),
            CliError::Core(core_err) => Self::Core(core_err),
        }
    }
}

impl From<LokError> for DesktopError {
    fn from(err: LokError) -> Self {
        match err {
            LokError::UnoCommandRejected(msg) => Self::SecurityPolicyViolation(msg),
            LokError::InvalidArgument(msg) | LokError::InvalidPath(msg) => Self::InvalidInput(msg),
            LokError::Sandbox(sandbox_err) => Self::Sandbox(sandbox_err),
            LokError::Io(io_err) => Self::Io(io_err),
            LokError::NoDocumentOpen => {
                Self::Runtime("no LibreOfficeKit document is currently open".to_owned())
            }
            LokError::RuntimeUnavailable(msg) => {
                Self::Runtime(format!("LibreOfficeKit runtime unavailable: {msg}"))
            }
            LokError::LibraryLoad(msg) => {
                Self::Runtime(format!("LibreOfficeKit library load failed: {msg}"))
            }
            LokError::InitializationFailed(msg) => {
                Self::Runtime(format!("LibreOfficeKit initialization failed: {msg}"))
            }
            LokError::UnsupportedApi(slot) => {
                Self::Runtime(format!("LibreOfficeKit missing required API slot: {slot}"))
            }
            LokError::EngineFailure(msg) => {
                Self::Runtime(format!("LibreOfficeKit engine failure: {msg}"))
            }
            LokError::Protocol(msg) => {
                Self::Runtime(format!("LibreOfficeKit IPC protocol error: {msg}"))
            }
        }
    }
}

/// Structured, secret-free error payload serialized across Tauri IPC to the `WebView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcErrorDto {
    /// Stable machine-readable error code for UI handling.
    pub code: String,
    /// Human-readable sanitized error message.
    pub message: String,
    /// Optional HTTP status code when the error originated from `veil-server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Optional retry delay in seconds for rate-limited server responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Optional descendant file count when `code == "folder_not_empty"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_file_count: Option<usize>,
    /// Optional descendant folder count when `code == "folder_not_empty"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_folder_count: Option<usize>,
    /// Optional total descendant item count when `code == "folder_not_empty"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_count: Option<usize>,
    /// Optional descendant restricted/shared file count when `code == "folder_not_empty"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restricted_file_count: Option<usize>,
}

impl DesktopError {
    /// Returns `true` if this error represents an optimistic concurrency storage conflict.
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::Conflict(_) | Self::Storage(StorageError::Conflict { .. })
        )
    }

    /// Returns a stable machine-readable error code for IPC consumers.
    #[must_use]
    pub fn ipc_code(&self) -> &str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::Config(_) => "config_error",
            Self::NotAuthenticated(_) => "not_authenticated",
            Self::SessionLocked(_) => "session_locked",
            Self::TotpRequired(_) => "totp_required",
            Self::VaultLocked(_) => "vault_locked",
            Self::CapabilityDenied(_) => "capability_denied",
            Self::DraftAccessRevoked { .. } => "draft_access_revoked",
            Self::DocumentSessionNotFound(_) => "document_session_not_found",
            Self::SecurityPolicyViolation(_) => "security_policy_violation",
            Self::Server { code, .. } => code.as_str(),
            Self::Transport(_) => "transport_error",
            Self::Io(_) => "io_error",
            Self::Serialization(_) => "serialization_error",
            Self::Crypto(CryptoError::MemoryLockFailed(_)) => "memory_lock_failed",
            Self::Crypto(_) => "crypto_error",
            Self::Conflict(_) | Self::Storage(StorageError::Conflict { .. }) => "storage_conflict",
            Self::FolderNotEmpty { .. } => "folder_not_empty",
            Self::Storage(_) => "storage_error",
            Self::Core(_) => "validation_error",
            Self::Sandbox(_) => "sandbox_error",
            Self::SharePartialFailure(_) => "share_partial_failure",
            Self::Runtime(_) => "runtime_error",
        }
    }

    /// Converts this error into a secret-safe [`IpcErrorDto`].
    #[must_use]
    pub fn to_ipc_dto(&self) -> IpcErrorDto {
        match self {
            Self::Server {
                status,
                code,
                message,
                retry_after_seconds,
            } => IpcErrorDto {
                code: code.clone(),
                message: message.clone(),
                status: Some(*status),
                retry_after_seconds: *retry_after_seconds,
                child_file_count: None,
                child_folder_count: None,
                child_count: None,
                restricted_file_count: None,
            },
            Self::FolderNotEmpty {
                child_file_count,
                child_folder_count,
                restricted_file_count,
            } => IpcErrorDto {
                code: "folder_not_empty".to_owned(),
                message: "Folder is not empty; confirm deletion to remove all items inside."
                    .to_owned(),
                status: None,
                retry_after_seconds: None,
                child_file_count: Some(*child_file_count),
                child_folder_count: Some(*child_folder_count),
                child_count: Some(child_file_count.saturating_add(*child_folder_count)),
                restricted_file_count: Some(*restricted_file_count),
            },
            other => IpcErrorDto {
                code: other.ipc_code().to_owned(),
                message: other.to_string(),
                status: None,
                retry_after_seconds: None,
                child_file_count: None,
                child_folder_count: None,
                child_count: None,
                restricted_file_count: None,
            },
        }
    }
}

impl Serialize for DesktopError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_ipc_dto().serialize(serializer)
    }
}
