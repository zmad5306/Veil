//! Secret-safe error types and structured IPC error payloads for `veil-desktop`.
//!
//! Error messages returned across the Rust-to-`WebView` IPC boundary MUST NEVER
//! contain passwords, keystore passphrases, TOTP codes, bearer/refresh/step-up
//! tokens, raw private keys, WKEKs, DEKs, or decrypted document plaintext.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use veil_cli::{
    CliError, ERR_BLOB_ROLLBACK_DETECTED, ERR_COMMITMENT_CONFLICT, ERR_DEVICE_PAIRING_SAS_MISMATCH,
    ERR_DEVICE_ROSTER_EQUIVOCATION, ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_IDENTITY_KEY_MISMATCH, ERR_MANIFEST_ROLLBACK_DETECTED, ERR_PQ_HYBRID_KEM_REQUIRED,
    ERR_SIGNED_AUTHORITY_REQUIRED, ERR_WKEK_COMMITMENT_INVALID,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
    StaleRevokedSignerWarning, VerificationGateError,
};
use veil_core::CoreError;
use veil_crypto::CryptoError;
use veil_lok_worker::LokError;
use veil_sandbox::SandboxError;
use veil_storage::StorageError;

/// Canonical ADR-005 Story 3 & Story 4 machine-readable error codes propagated verbatim in
/// [`IpcErrorDto::code`].
const STORY3_SECURITY_ERROR_CODES: [&str; 12] = [
    ERR_WORKSPACE_AUTHORITY_INVALID,
    ERR_WKEK_COMMITMENT_INVALID,
    ERR_IDENTITY_KEY_MISMATCH,
    ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_DEVICE_ROSTER_ROLLBACK,
    ERR_DEVICE_ROSTER_EQUIVOCATION,
    ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_PQ_HYBRID_KEM_REQUIRED,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
    ERR_DEVICE_PAIRING_SAS_MISMATCH,
    ERR_BLOB_ROLLBACK_DETECTED,
    ERR_MANIFEST_ROLLBACK_DETECTED,
];

/// Extracts a canonical ADR-005 Story 3 security error code prefix (`"{CODE}: {message}"`)
/// encoded by `veil_cli::CliError::security_code`.
pub(crate) fn extract_story3_security_code(msg: &str) -> Option<(&'static str, String)> {
    let (prefix, rest) = msg.split_once(": ")?;
    let canonical = STORY3_SECURITY_ERROR_CODES
        .iter()
        .copied()
        .find(|code| *code == prefix)?;
    Some((canonical, rest.to_owned()))
}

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

    /// Client-side ADR-005 Story 3 cryptographic or policy verification failure carrying a
    /// canonical machine-readable error code verbatim in [`IpcErrorDto::code`].
    #[error("{code}: {message}")]
    SecurityVerification {
        /// Canonical ADR-005 machine-readable error code.
        code: String,
        /// Safe, secret-free diagnostic message (zero local filesystem paths or secret material).
        message: String,
    },

    /// Path B `rotate_workspace_wkek` operator confirmation gate: stale epoch was signed by a
    /// now-revoked device (valid historical signature + `key_chain` continuity verified),
    /// requiring explicit operator confirmation before rotating.
    #[error("{}: {message}", ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED)]
    StaleRevokedSignerConfirmationRequired {
        /// Non-secret structured signer & revocation metadata for the Desktop confirmation modal.
        warning: Box<StaleRevokedSignerWarning>,
        /// Safe operator-facing explanation.
        message: String,
    },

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
            CliError::CapabilityDenied(msg) => {
                if let Some((code, clean_message)) = extract_story3_security_code(&msg) {
                    Self::SecurityVerification {
                        code: code.to_owned(),
                        message: clean_message,
                    }
                } else {
                    Self::CapabilityDenied(msg)
                }
            }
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

impl From<VerificationGateError> for DesktopError {
    fn from(err: VerificationGateError) -> Self {
        match err {
            VerificationGateError::Security { code, message } => Self::SecurityVerification {
                code: code.to_owned(),
                message,
            },
            VerificationGateError::StaleRevokedSignerConfirmationRequired { warning, message } => {
                Self::StaleRevokedSignerConfirmationRequired { warning, message }
            }
            VerificationGateError::Cli(cli_err) => Self::from(cli_err),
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
    /// Optional structured stale revoked-signer metadata when
    /// `code == "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_revoked_signer_warning: Option<StaleRevokedSignerWarning>,
}

impl DesktopError {
    /// Constructs a structured ADR-005 Story 3 security verification error carrying a canonical
    /// machine-readable error code verbatim in [`IpcErrorDto::code`].
    #[must_use]
    pub fn security_verification(code: &'static str, message: impl Into<String>) -> Self {
        Self::SecurityVerification {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    /// Returns `true` if this error represents an ADR-005 Story 3 cryptographic or policy
    /// verification error (which MUST propagate fail-closed rather than degrading gracefully).
    #[must_use]
    pub const fn is_security_verification(&self) -> bool {
        matches!(
            self,
            Self::SecurityVerification { .. } | Self::StaleRevokedSignerConfirmationRequired { .. }
        )
    }

    /// Returns `true` if this error represents an optimistic concurrency storage or commitment conflict.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        match self {
            Self::Conflict(_) | Self::Storage(StorageError::Conflict { .. }) => true,
            Self::Server {
                status: 409, code, ..
            } if code == ERR_COMMITMENT_CONFLICT => true,
            _ => false,
        }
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
            Self::SecurityVerification { code, .. } | Self::Server { code, .. } => code.as_str(),
            Self::StaleRevokedSignerConfirmationRequired { .. } => {
                ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
            }
            Self::DraftAccessRevoked { .. } => "draft_access_revoked",
            Self::DocumentSessionNotFound(_) => "document_session_not_found",
            Self::SecurityPolicyViolation(_) => "security_policy_violation",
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
                stale_revoked_signer_warning: None,
            },
            Self::SecurityVerification { code, message } => IpcErrorDto {
                code: code.clone(),
                message: message.clone(),
                status: None,
                retry_after_seconds: None,
                child_file_count: None,
                child_folder_count: None,
                child_count: None,
                restricted_file_count: None,
                stale_revoked_signer_warning: None,
            },
            Self::StaleRevokedSignerConfirmationRequired { warning, message } => IpcErrorDto {
                code: ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED.to_owned(),
                message: message.clone(),
                status: None,
                retry_after_seconds: None,
                child_file_count: None,
                child_folder_count: None,
                child_count: None,
                restricted_file_count: None,
                stale_revoked_signer_warning: Some((**warning).clone()),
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
                stale_revoked_signer_warning: None,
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
                stale_revoked_signer_warning: None,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn all_ten_story3_security_codes_survive_cli_to_ipc_dto_verbatim() {
        for expected_code in STORY3_SECURITY_ERROR_CODES {
            let cli_err = CliError::security_code(expected_code, "verification failed");
            let desktop_err = DesktopError::from(cli_err);
            assert_eq!(desktop_err.ipc_code(), expected_code);
            assert!(desktop_err.is_security_verification());
            let dto = desktop_err.to_ipc_dto();
            assert_eq!(dto.code, expected_code);
            assert_eq!(dto.message, "verification failed");
            assert_eq!(dto.stale_revoked_signer_warning, None);
            let json = serde_json::to_value(&dto).expect("serialize IpcErrorDto");
            assert_eq!(json["code"], expected_code);
            assert!(json.get("stale_revoked_signer_warning").is_none());
        }
    }

    #[test]
    fn verification_gate_stale_revoked_signer_serializes_structured_warning() {
        let warning = StaleRevokedSignerWarning {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            wk_version: 2,
            signer_user_id: "usr_bob".to_owned(),
            signer_device_id: "dev_bob_1".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 3,
            revoked_at: Some(1_797_123_456),
        };
        let gate_err = VerificationGateError::StaleRevokedSignerConfirmationRequired {
            warning: Box::new(warning.clone()),
            message: "stale epoch signed by revoked device".to_owned(),
        };
        let desktop_err = DesktopError::from(gate_err);
        assert_eq!(
            desktop_err.ipc_code(),
            ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
        );
        let dto = desktop_err.to_ipc_dto();
        assert_eq!(
            dto.code,
            ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
        );
        assert_eq!(dto.stale_revoked_signer_warning, Some(warning));
        let json = serde_json::to_value(&desktop_err).expect("serialize DesktopError");
        assert_eq!(
            json["code"],
            ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
        );
        assert_eq!(json["stale_revoked_signer_warning"]["wk_version"], 2);
        assert_eq!(
            json["stale_revoked_signer_warning"]["signer_device_id"],
            "dev_bob_1"
        );
    }

    #[test]
    fn plain_capability_denied_preserves_legacy_ipc_code() {
        let desktop_err = DesktopError::from(CliError::CapabilityDenied(
            "capability claim expired".to_owned(),
        ));
        assert!(matches!(desktop_err, DesktopError::CapabilityDenied(_)));
        assert_eq!(desktop_err.ipc_code(), "capability_denied");
        assert!(!desktop_err.is_security_verification());
    }

    #[test]
    fn story4_error_codes_round_trip_through_desktop_error_and_ipc_dto() {
        use veil_cli::{
            ERR_AUDIT_ANCHORING_UNAVAILABLE, ERR_BLOB_COMMITMENT_INVALID,
            ERR_BLOB_COMMITMENT_REQUIRED,
        };

        for rollback_code in [ERR_BLOB_ROLLBACK_DETECTED, ERR_MANIFEST_ROLLBACK_DETECTED] {
            let desktop_err =
                DesktopError::from(CliError::security_code(rollback_code, "rollback detected"));
            assert!(desktop_err.is_security_verification());
            assert!(!desktop_err.is_conflict());
            assert_eq!(desktop_err.ipc_code(), rollback_code);
            let dto = desktop_err.to_ipc_dto();
            assert_eq!(dto.code, rollback_code);
            assert_eq!(dto.status, None);
            assert_eq!(dto.message, "rollback detected");
            let json = serde_json::to_value(&dto).expect("serialize rollback IpcErrorDto");
            assert_eq!(json["code"], rollback_code);
            assert!(json.get("status").is_none());
        }

        let conflict_err = DesktopError::from(CliError::Server {
            status: 409,
            code: ERR_COMMITMENT_CONFLICT.to_owned(),
            message: "expected revision mismatch".to_owned(),
            retry_after_seconds: None,
        });
        assert!(conflict_err.is_conflict());
        assert!(!conflict_err.is_security_verification());
        assert_eq!(conflict_err.ipc_code(), ERR_COMMITMENT_CONFLICT);
        let conflict_dto = conflict_err.to_ipc_dto();
        assert_eq!(conflict_dto.code, ERR_COMMITMENT_CONFLICT);
        assert_eq!(conflict_dto.status, Some(409));
        let conflict_json =
            serde_json::to_value(&conflict_dto).expect("serialize conflict IpcErrorDto");
        assert_eq!(conflict_json["code"], ERR_COMMITMENT_CONFLICT);
        assert_eq!(conflict_json["status"], 409);

        for (status, code) in [
            (409u16, ERR_BLOB_COMMITMENT_REQUIRED),
            (400u16, ERR_BLOB_COMMITMENT_INVALID),
            (503u16, ERR_AUDIT_ANCHORING_UNAVAILABLE),
        ] {
            let err = DesktopError::from(CliError::Server {
                status,
                code: code.to_owned(),
                message: "server policy error".to_owned(),
                retry_after_seconds: None,
            });
            assert!(!err.is_conflict());
            assert!(!err.is_security_verification());
            assert_eq!(err.ipc_code(), code);
            let dto = err.to_ipc_dto();
            assert_eq!(dto.code, code);
            assert_eq!(dto.status, Some(status));
            let json = serde_json::to_value(&dto).expect("serialize server IpcErrorDto");
            assert_eq!(json["code"], code);
            assert_eq!(json["status"], status);
        }
    }
}
