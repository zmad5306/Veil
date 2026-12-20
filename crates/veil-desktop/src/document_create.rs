//! Shared zero-knowledge document creation, native OS file upload, and blank Office
//! document creation pipeline (Story #176).
//!
//! # Security & Zero-Knowledge Invariants
//! - **Unified Pipeline:** Collectives wiki page creation (`markdown_wiki.rs`), native
//!   OS file upload (`upload_workspace_files`), and blank Office document creation
//!   (`create_office_document`) all execute through [`PreparedWorkspaceCreateSession`] and
//!   [`PreparedWorkspaceCreateSession::create_document`].
//! - **Fail-Closed Pre-Flight (Zero Keys Across Picker):** Before spawning the native OS
//!   file picker, `upload_workspace_files` validates `workspace_id`, `folder_path`,
//!   `cipher_suite`, OS display-capture protection, sandbox posture, active non-expired
//!   session (pinning `expected_session_id`), fresh TOTP step-up (`ensure_fresh_step_up`),
//!   and unlocked local vault — immediately purging its short-lived handles BEFORE awaiting
//!   the OS picker so zero unwrapped WKEK or cloned session tokens remain in RAM while the
//!   dialog is open. After non-empty selection, `PreparedWorkspaceCreateSession` re-verifies
//!   all gates and server-signed `Editable` capability before touching disk or storage.
//! - **Strict Rust-Only File Boundary:** Native file selection runs exclusively in Rust
//!   (`rfd::AsyncFileDialog` with `xdg-portal` on Linux, `AppKit` on macOS, and COM on
//!   Windows, dispatched via `app.run_on_main_thread`). Host filesystem paths and plaintext
//!   file bytes NEVER cross into the `WebView`, and `capabilities/desktop-core.json` grants
//!   zero `dialog:*` or `fs:*` permissions.
//! - **Single-Handle No-Follow I/O (100% Safe Rust):** Each selected host file is opened
//!   with `O_NOFOLLOW | O_NONBLOCK` (Unix) or `FILE_FLAG_OPEN_REPARSE_POINT` (Windows),
//!   validated as a regular file under `MAX_UPLOAD_PLAINTEXT_BYTES` from the open handle's
//!   metadata, and read via bounded `Take` from that exact same handle into page-isolated,
//!   `MADV_DONTDUMP`, `ZeroizeOnDrop` [`SecretBuffer`] memory.
//! - **Rollback Safety:** Staged `.vblob` ciphertext is rolled back ONLY on confirmed
//!   pre-registration aborts or confirmed server rejection (HTTP 4xx excluding 408);
//!   ambiguous network/timeout/408/5xx outcomes and any post-registration manifest failure
//!   preserve staged ciphertext so `veil-server` never holds a dangling blob pointer.

use core::fmt;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Cursor, ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{Manager as _, State};
use uuid::Uuid;
use veil_cli::envelope_codec::{
    RecipientDevicePublicKey, manifest_resource_attr_key, wrap_dek_with_workspace_key_for_server,
    wrap_file_dek_for_server,
};
use veil_cli::{
    BlobFreshnessCommitmentInputDto, CallerCommitmentSignerCoords, CapabilityAccessMode,
    EpochVerificationMode, LocalSession, ResourceCommitmentPinV2, SecretText, VeilApiClient,
    build_signed_blob_commitment, sha256_bytes, verify_create_resource_envelopes_response,
};
use veil_core::{DeviceId, ResourceId, WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, DocumentMetadata, MemoryLockPolicy, OpaqueBlobName,
    PayloadKey, PurgeRegistry, SecretBuffer, SharedSecretHandle, SignedBlobFreshnessCommitment,
    WorkspaceManifest, generate_symmetric_key, scrub_stack_frame, seal_blob_stream,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, StorageError, WriteCondition};
use zeroize::Zeroizing;

use crate::display_protection::DisplayProtectionManager;
use crate::editor_io::{
    ScopedPurgeGuard, UnlockedManifestContext, collect_target_device_pubkeys_with_guard,
    parse_optional_cipher_suite, rollback_uncommitted_blob, set_manifest_shares,
    unlock_manifest_with_mode, update_workspace_manifest_with_retry,
};
use crate::editor_runtime::{DocxDocument, PptxDocument, PptxSlide, XlsxDocument, XlsxSheet};
use crate::error::DesktopError;
use crate::ooxml::{ZIP_METHOD_DEFLATE, serialize_docx, serialize_pptx, serialize_xlsx};
use crate::state::{DesktopAppState, ResolvedDeviceKeypair, map_dpop_missing_to_vault_locked};
use crate::verification_adapter::{
    persist_resource_commitment_pin_blocking, read_verified_decrypted_manifest_snapshot_desktop,
    resolve_caller_commitment_signer_coords_desktop,
};
use crate::workspace_browser::{MAX_TREE_DEPTH, classify_virtual_file};

// ---------------------------------------------------------------------------
// Hard Size & Path Bounds
// ---------------------------------------------------------------------------

/// Maximum encrypted `.vblob` size accepted for uploaded/created documents (128 MiB,
/// aligned with `viewer::MAX_VIEW_ONLY_PAYLOAD_BYTES`).
pub const MAX_DOCUMENT_BLOB_BYTES: usize = 128 * 1024 * 1024;

/// Conservative upper bound for `VBLB` header + `VMET` padded metadata (up to 1 MiB) +
/// `VEIL` stream header + per-chunk AEAD framing overhead (21 bytes per 64 KiB chunk).
pub const MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES: usize = 2 * 1024 * 1024;

/// Maximum plaintext byte size accepted for uploaded or newly created documents
/// (`MAX_DOCUMENT_BLOB_BYTES - MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES` = 126 MiB).
pub const MAX_UPLOAD_PLAINTEXT_BYTES: usize =
    MAX_DOCUMENT_BLOB_BYTES - MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES;

/// Maximum UTF-8 byte length of a single folder or filename path segment.
pub const MAX_DOCUMENT_SEGMENT_BYTES: usize = 200;

/// Fixed chunk size (64 KiB) used inside a stack `Zeroizing` buffer when reading local files
/// directly into a pre-allocated [`SecretBuffer`] (preventing `Vec` reallocations that could
/// leave unzeroized plaintext fragments on the heap for files > 1 MiB).
const UPLOAD_READ_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn default_root_folder() -> String {
    "/".to_owned()
}

// ---------------------------------------------------------------------------
// Public Request & Response DTOs
// ---------------------------------------------------------------------------

/// Request payload for `upload_workspace_files` (and testable `*_from_paths_inner`).
#[derive(Deserialize)]
pub struct UploadWorkspaceFilesRequest {
    pub workspace_id: String,
    #[serde(default = "default_root_folder")]
    pub folder_path: String,
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    #[serde(default)]
    pub cipher_suite: Option<String>,
    #[serde(default)]
    pub restricted: bool,
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
}

impl fmt::Debug for UploadWorkspaceFilesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadWorkspaceFilesRequest")
            .field("workspace_id", &self.workspace_id)
            .field("folder_path", &self.folder_path)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("cipher_suite", &self.cipher_suite)
            .field("restricted", &self.restricted)
            .field(
                "additional_recipient_users_count",
                &self.additional_recipient_users.len(),
            )
            .finish()
    }
}

/// Supported blank Office document formats for `create_office_document`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OfficeDocumentFormat {
    Docx,
    Xlsx,
    Pptx,
}

impl OfficeDocumentFormat {
    /// Canonical lowercase file extension (without leading dot).
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
        }
    }

    /// Canonical OOXML MIME type matching `editor_runtime` and `workspace_browser`.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
        }
    }
}

/// Request payload for `create_office_document`.
#[derive(Deserialize)]
pub struct CreateOfficeDocumentRequest {
    pub workspace_id: String,
    #[serde(default = "default_root_folder")]
    pub folder_path: String,
    pub title: String,
    pub format: OfficeDocumentFormat,
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    #[serde(default)]
    pub cipher_suite: Option<String>,
    #[serde(default)]
    pub restricted: bool,
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
}

impl fmt::Debug for CreateOfficeDocumentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOfficeDocumentRequest")
            .field("workspace_id", &self.workspace_id)
            .field("folder_path", &self.folder_path)
            .field("title_len", &self.title.len())
            .field("format", &self.format)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("cipher_suite", &self.cipher_suite)
            .field("restricted", &self.restricted)
            .field(
                "additional_recipient_users_count",
                &self.additional_recipient_users.len(),
            )
            .finish()
    }
}

/// Non-secret summary of a single uploaded and encrypted workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedDocumentDto {
    pub workspace_id: String,
    pub resource_id: String,
    pub virtual_path: String,
    pub filename: String,
    pub opaque_blob_id: String,
    pub mime_type: String,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub manifest_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

/// Sanitized per-file failure record returned across IPC.
///
/// Contains ONLY a sanitized basename, machine code, and friendly path-free reason.
/// Host directory paths NEVER appear in any field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadFailureDto {
    pub filename: String,
    pub code: String,
    pub reason: String,
}

/// Response payload for `upload_workspace_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadFilesResultDto {
    pub workspace_id: String,
    pub folder_path: String,
    pub cancelled: bool,
    pub uploaded: Vec<UploadedDocumentDto>,
    pub failed: Vec<UploadFailureDto>,
}

/// Non-secret summary of a newly created blank encrypted Office document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedDocumentDto {
    pub workspace_id: String,
    pub resource_id: String,
    pub virtual_path: String,
    pub filename: String,
    pub opaque_blob_id: String,
    pub mime_type: String,
    pub ciphertext_bytes: u64,
    pub manifest_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

// ---------------------------------------------------------------------------
// Path, Folder, Filename & Reserved Manifest Validation
// ---------------------------------------------------------------------------

pub(crate) fn decode_percent_strict_bounded(raw: &str) -> Result<String, String> {
    veil_crypto::decode_percent_strict_bounded(raw).map_err(|err| err.to_string())
}

/// Returns `true` if `name` collides with a reserved Veil workspace manifest identifier
/// or internal manifest filename.
#[must_use]
pub fn is_reserved_manifest_name(name: &str) -> bool {
    let trimmed = name.trim();
    is_workspace_manifest_resource_id(trimmed) || veil_crypto::is_reserved_manifest_name(trimmed)
}

pub(crate) fn contains_forbidden_control_or_bidi(value: &str) -> bool {
    veil_crypto::contains_forbidden_control_or_bidi(value)
}

pub(crate) fn is_windows_reserved_device_name(segment: &str) -> bool {
    veil_crypto::is_windows_reserved_device_name(segment)
}

pub(crate) fn validate_single_segment(
    raw_segment: &str,
    _decoded_segment: &str,
) -> Result<(), DesktopError> {
    veil_crypto::validate_folder_segment(raw_segment)
        .map_err(|err| DesktopError::InvalidInput(err.to_string()))?;
    if raw_segment.len() > MAX_DOCUMENT_SEGMENT_BYTES {
        return Err(DesktopError::InvalidInput(format!(
            "path segment must be non-empty, trimmed, and <= {MAX_DOCUMENT_SEGMENT_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Normalizes and validates a target workspace folder path (`""` / `"/"` -> `"/"`, or
/// `"/Folder/Subfolder"`).
pub fn normalize_target_folder_path(raw: &str) -> Result<String, DesktopError> {
    if contains_forbidden_control_or_bidi(raw) {
        return Err(DesktopError::InvalidInput(
            "target folder path cannot contain control or bidirectional format characters"
                .to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_owned());
    }
    if !trimmed.starts_with('/') {
        return Err(DesktopError::InvalidInput(
            "target folder path must start with `/`".to_owned(),
        ));
    }
    let decoded_full =
        decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    if decoded_full.contains("//") || trimmed.contains("//") {
        return Err(DesktopError::InvalidInput(
            "target folder path cannot contain empty segments".to_owned(),
        ));
    }
    let clean = trimmed.trim_end_matches('/');
    let Some(rest) = clean.strip_prefix('/') else {
        return Err(DesktopError::InvalidInput(
            "target folder path cannot consist solely of slashes".to_owned(),
        ));
    };
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.is_empty() || segments.len() > MAX_TREE_DEPTH {
        return Err(DesktopError::InvalidInput(format!(
            "target folder path depth must be <= {MAX_TREE_DEPTH}"
        )));
    }
    let mut normalized = String::new();
    for seg in segments {
        let decoded_seg = decode_percent_strict_bounded(seg).map_err(DesktopError::InvalidInput)?;
        validate_single_segment(seg, &decoded_seg)?;
        normalized.push('/');
        normalized.push_str(seg);
    }
    Ok(normalized)
}

/// Validates and normalizes a single workspace document filename (no separators, traversal,
/// empty stems, leading dots, control/bidi chars, reserved device names, or reserved manifest names).
pub fn validate_document_filename(raw: &str) -> Result<String, DesktopError> {
    if contains_forbidden_control_or_bidi(raw) {
        return Err(DesktopError::InvalidInput(
            "document filename cannot contain control or bidirectional format characters"
                .to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "document filename cannot be empty".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    validate_single_segment(trimmed, &decoded)?;

    // Reject empty or dot-only stems such as `.docx`, `..txt`, ` .pdf`, or `foo.`.
    if let Some((stem, ext)) = trimmed.rsplit_once('.') {
        if stem
            .trim_matches(|c: char| c == '.' || c.is_whitespace())
            .is_empty()
        {
            return Err(DesktopError::InvalidInput(
                "document filename cannot have an empty stem".to_owned(),
            ));
        }
        if ext.trim().is_empty() {
            return Err(DesktopError::InvalidInput(
                "document filename cannot end with a trailing dot".to_owned(),
            ));
        }
    } else if trimmed
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
    {
        return Err(DesktopError::InvalidInput(
            "document filename cannot have an empty stem".to_owned(),
        ));
    }

    Ok(trimmed.to_owned())
}

/// Validates and joins `folder_path` + `filename` into `(normalized_folder, filename, virtual_path)`.
pub fn join_folder_and_filename(
    folder_path: &str,
    filename: &str,
) -> Result<(String, String, String), DesktopError> {
    let normalized_folder = normalize_target_folder_path(folder_path)?;
    let validated_filename = validate_document_filename(filename)?;
    let virtual_path = if normalized_folder == "/" {
        format!("/{validated_filename}")
    } else {
        format!("{normalized_folder}/{validated_filename}")
    };
    let segment_count = virtual_path.trim_start_matches('/').split('/').count();
    if segment_count > MAX_TREE_DEPTH {
        return Err(DesktopError::InvalidInput(format!(
            "document virtual path depth must be <= {MAX_TREE_DEPTH}"
        )));
    }
    if virtual_path.len() > veil_crypto::MAX_VIRTUAL_PATH_BYTES {
        return Err(DesktopError::InvalidInput(format!(
            "document virtual path exceeds maximum allowed length of {} bytes",
            veil_crypto::MAX_VIRTUAL_PATH_BYTES
        )));
    }
    Ok((normalized_folder, validated_filename, virtual_path))
}

/// Normalizes a user-supplied blank Office document title into a validated filename with
/// canonical lowercase `.docx` / `.xlsx` / `.pptx` extension (auto-appended if omitted).
pub fn normalize_office_filename(
    raw_title: &str,
    format: OfficeDocumentFormat,
) -> Result<String, DesktopError> {
    if contains_forbidden_control_or_bidi(raw_title) {
        return Err(DesktopError::InvalidInput(
            "document title cannot contain control or bidirectional format characters".to_owned(),
        ));
    }
    let trimmed = raw_title.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "document title cannot be empty".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    if decoded.contains('/')
        || decoded.contains('\\')
        || decoded.contains(':')
        || contains_forbidden_control_or_bidi(&decoded)
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return Err(DesktopError::InvalidInput(
            "document title contains forbidden path, bidi, or control characters".to_owned(),
        ));
    }

    if is_reserved_manifest_name(trimmed) || is_reserved_manifest_name(&decoded) {
        return Err(DesktopError::InvalidInput(
            "document title uses a reserved workspace manifest name".to_owned(),
        ));
    }
    if is_windows_reserved_device_name(trimmed) || is_windows_reserved_device_name(&decoded) {
        return Err(DesktopError::InvalidInput(
            "document title uses a reserved device name".to_owned(),
        ));
    }

    let suffix = format!(".{}", format.extension());
    let matched_stem = trimmed.len().checked_sub(suffix.len()).and_then(|start| {
        let head = trimmed.get(..start)?;
        let tail = trimmed.get(start..)?;
        tail.eq_ignore_ascii_case(&suffix).then_some(head)
    });
    let candidate = if let Some(raw_stem) = matched_stem {
        let stem = raw_stem.trim_end();
        if stem
            .trim_matches(|c: char| c == '.' || c.is_whitespace())
            .is_empty()
        {
            return Err(DesktopError::InvalidInput(
                "document title cannot have an empty stem".to_owned(),
            ));
        }
        format!("{stem}{suffix}")
    } else {
        if trimmed.starts_with('.')
            || trimmed
                .trim_matches(|c: char| c == '.' || c.is_whitespace())
                .is_empty()
        {
            return Err(DesktopError::InvalidInput(
                "document title cannot start with a dot or have an empty stem".to_owned(),
            ));
        }
        format!("{trimmed}{suffix}")
    };

    validate_document_filename(&candidate)
}

/// Derives canonical MIME metadata for a workspace virtual path using the exact same
/// classification table as `workspace_browser`, `editor_runtime`, and `viewer`.
#[must_use]
pub fn infer_document_mime_type(virtual_path: &str) -> String {
    classify_virtual_file(virtual_path, CapabilityAccessMode::Editable).mime_hint
}

/// Sanitizes a host filesystem path down to a display-safe basename ONLY.
/// Never returns parent directories, drive prefixes, control/bidi characters, or > `MAX_DOCUMENT_SEGMENT_BYTES` UTF-8 bytes.
fn sanitize_basename_for_ipc(path: &Path) -> String {
    let Some(raw) = path.file_name().and_then(|name| name.to_str()) else {
        return "(unnamed file)".to_owned();
    };
    let mut cleaned = String::new();
    for ch in raw.trim().chars() {
        if contains_forbidden_control_or_bidi(ch.encode_utf8(&mut [0u8; 4]))
            || ch == '/'
            || ch == '\\'
        {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > MAX_DOCUMENT_SEGMENT_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "(unnamed file)".to_owned()
    } else {
        trimmed.to_owned()
    }
}

// ---------------------------------------------------------------------------
// Manifest Collision & Rollback Policy Helpers
// ---------------------------------------------------------------------------

pub(crate) fn manifest_has_case_insensitive_path(
    manifest: &WorkspaceManifest,
    target: &str,
) -> bool {
    manifest
        .entries
        .keys()
        .any(|existing| existing.eq_ignore_ascii_case(target))
        || manifest
            .folders
            .iter()
            .any(|folder| folder.eq_ignore_ascii_case(target))
}

pub(crate) fn manifest_has_file_prefix_collision(
    manifest: &WorkspaceManifest,
    target_path: &str,
) -> bool {
    let target_lower = target_path.to_ascii_lowercase();
    let target_prefix = format!("{target_lower}/");
    for existing in manifest.entries.keys() {
        let ex_lower = existing.to_ascii_lowercase();
        if ex_lower.starts_with(&target_prefix) {
            return true;
        }
        let ex_prefix = format!("{ex_lower}/");
        if target_lower.starts_with(&ex_prefix) {
            return true;
        }
        // Reject creating a file under a case-mismatched implicit ancestor folder
        // (e.g. `/implicitonly/NewDoc.docx` when legacy `/ImplicitOnly/seed.md` exists).
        let mut cursor = existing.as_str();
        while let Some(idx) = cursor.rfind('/') {
            if idx == 0 {
                break;
            }
            cursor = &cursor[..idx];
            let cur_prefix = format!("{}/", cursor.to_ascii_lowercase());
            if target_lower.starts_with(&cur_prefix)
                && !target_path.starts_with(&format!("{cursor}/"))
            {
                return true;
            }
        }
    }
    for folder in &manifest.folders {
        let folder_lower = folder.to_ascii_lowercase();
        if folder_lower == target_lower || folder_lower.starts_with(&target_prefix) {
            return true;
        }
        // Reject creating a file under a case-mismatched explicit folder (or any of its
        // implicit ancestor folders), e.g. `/reports/doc.docx` when `/Reports/2026` exists.
        let mut cursor = folder.as_str();
        while !cursor.is_empty() {
            let cur_lower = cursor.to_ascii_lowercase();
            let cur_prefix = format!("{cur_lower}/");
            if target_lower.starts_with(&cur_prefix)
                && !target_path.starts_with(&format!("{cursor}/"))
            {
                return true;
            }
            match cursor.rfind('/') {
                Some(idx) if idx > 0 => cursor = &cursor[..idx],
                _ => break,
            }
        }
    }
    false
}

// Definitive server rejection classification is unified on
// `veil_cli::CliError::is_definitive_server_rejection()` (HTTP 4xx excluding 408 and 429).

// ---------------------------------------------------------------------------
// Shared Zero-Knowledge Document Creation Pipeline
// ---------------------------------------------------------------------------

pub(crate) struct WorkspaceCreateSessionParams {
    pub workspace_id: String,
    pub passphrase: Option<SecretText>,
    pub device_id: Option<String>,
    pub expected_session_id: Option<Uuid>,
    pub cipher_suite: Option<String>,
    pub restricted: bool,
    pub additional_recipient_users: Vec<String>,
}

pub(crate) struct CreateDocumentInput {
    pub virtual_path: String,
    pub filename: String,
    pub mime_type: String,
    pub plaintext: SecretBuffer,
    pub max_plaintext_bytes: usize,
    pub conflict_message: &'static str,
}

pub(crate) struct CreatedDocumentRecord {
    pub workspace_id: String,
    pub resource_id: String,
    pub virtual_path: String,
    pub filename: String,
    pub opaque_blob_id: String,
    pub mime_type: String,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub manifest_revision: u64,
    pub key_wrapping_mode: String,
    pub wk_version: Option<u32>,
}

/// Pre-flighted, zero-knowledge workspace mutation context reused across single
/// creations (`wiki_create_page_inner`, `create_office_document_inner`) and multi-file
/// batches (`upload_workspace_files`).
///
/// Owns a [`ScopedPurgeGuard`] tied to `op_registry`, guaranteeing all registered secrets
/// (session snapshot, WKEK, DEKs, metadata, plaintexts) are unconditionally scrubbed on
/// every exit path including errors, cancellations, and panics.
pub(crate) struct PreparedWorkspaceCreateSession {
    op_registry: PurgeRegistry,
    _purge_guard: ScopedPurgeGuard,
    core_ws_id: WorkspaceId,
    storage_ws_id: veil_storage::WorkspaceId,
    crypto_ws_id: veil_crypto::WorkspaceId,
    cipher_suite: CipherSuite,
    active_session_id: Uuid,
    initial_switch_epoch: u64,
    initial_display_purge_epoch: u64,
    initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
    session_handle: SharedSecretHandle<LocalSession>,
    caller_user_id: String,
    device_id: DeviceId,
    dpop_api: VeilApiClient,
    resolved_keypair: ResolvedDeviceKeypair,
    signer_coords: Option<CallerCommitmentSignerCoords>,
    mctx: UnlockedManifestContext,
    manifest_needs_refresh: bool,
    backend: Arc<dyn StorageBackend>,
    use_restricted: bool,
    recipients: Vec<(String, String, RecipientDevicePublicKey)>,
    surviving_collaborators: BTreeSet<String>,
}

impl PreparedWorkspaceCreateSession {
    /// Runs full fail-closed pre-flight validation:
    /// 1. Validates workspace ID and optional cipher suite.
    /// 2. Verifies display-capture protection, sandbox posture, authenticated non-expired
    ///    session, and `expected_session_id`.
    /// 3. Verifies fresh local TOTP step-up (`ensure_fresh_step_up`) BEFORE touching disk,
    ///    network, or OS file pickers.
    /// 4. Acquires unlocked local vault keypair (or ephemerally unlocks with `passphrase`
    ///    and immediately scrubs `passphrase`).
    /// 5. Unlocks workspace manifest with server-signed `CapabilityAccessMode::Editable`
    ///    (which also validates server-side TOTP step-up).
    /// 6. Resolves the mounted blind-storage backend, caller commitment signer coords, and
    ///    optional restricted recipients.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn prepare(
        state: &DesktopAppState,
        params: WorkspaceCreateSessionParams,
    ) -> Result<Self, DesktopError> {
        let op_registry = PurgeRegistry::new();
        let purge_guard = ScopedPurgeGuard::new(op_registry.clone());
        let passphrase_handle = params.passphrase.map(|pw| op_registry.register_secret(pw));

        let core_ws_id = WorkspaceId::new(&params.workspace_id)?;
        let storage_ws_id = core_ws_id.to_storage_id()?;
        let crypto_ws_id = core_ws_id.to_crypto_id()?;
        let cipher_suite = parse_optional_cipher_suite(params.cipher_suite.as_deref())?
            .unwrap_or(CipherSuite::Aes256Gcm);

        let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
        let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
            state
                .clone_non_expired_authenticated_session(params.expected_session_id, &op_registry)?;
        let caller_user_id = session_handle.with_lock(|s| s.user_id.clone());

        // Fail closed on missing/expired TOTP step-up BEFORE unlocking keys, spawning an OS
        // file picker, reading host files, or calling remote APIs.
        state.ensure_fresh_step_up(active_session_id)?;

        // Acquire unlocked local device keypair and immediately scrub optional passphrase.
        let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
            &session_handle,
            active_session_id,
            params.device_id.as_deref(),
            passphrase_handle.as_ref(),
            &op_registry,
        )?;
        if let Some(pw_handle) = passphrase_handle {
            pw_handle.purge_now();
        }
        let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());

        state.verify_workspace_mutation_continuity(
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard.as_ref(),
        )?;
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while preparing workspace document creation".to_owned(),
            ));
        }

        let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
        state.verify_workspace_mutation_continuity(
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard.as_ref(),
        )?;
        state.ensure_fresh_step_up(active_session_id)?;
        let backend = backend_res?;

        let mctx_opt = unlock_manifest_with_mode(
            state,
            &op_registry,
            &session_handle,
            &core_ws_id,
            &storage_ws_id,
            &device_id,
            resolved_keypair.handle(),
            Some(backend.as_ref()),
            Some(CapabilityAccessMode::Editable),
            EpochVerificationMode::ActiveWrite { require_pq: false },
            || {
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                state.ensure_fresh_step_up(active_session_id)
            },
        )
        .await?;

        state.verify_workspace_mutation_continuity(
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard.as_ref(),
        )?;
        state.ensure_fresh_step_up(active_session_id)?;

        let Some(mctx) = mctx_opt else {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::Config(
                "workspace manifest not initialized on server".to_owned(),
            ));
        };

        let signer_coords = if mctx.signed_mode {
            let (_, coords) = Box::pin(resolve_caller_commitment_signer_coords_desktop(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                &device_id,
                resolved_keypair.handle(),
                mctx.verified_authority.as_ref(),
                false,
                state.now(),
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )?;
                    state.ensure_fresh_step_up(active_session_id)
                },
            ))
            .await?;
            coords
        } else {
            None
        };

        let use_restricted = params.restricted || !params.additional_recipient_users.is_empty();
        let (recipients, surviving_collaborators, _effective_require_pq) = if use_restricted {
            let empty_tracked = BTreeSet::new();
            let collected = collect_target_device_pubkeys_with_guard(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                None,
                &device_id,
                &params.additional_recipient_users,
                &empty_tracked,
                mctx.verified_authority.as_ref(),
                mctx.strict_pq_posture,
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )?;
                    state.ensure_fresh_step_up(active_session_id)
                },
            )
            .await?;
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            state.ensure_fresh_step_up(active_session_id)?;
            collected
        } else {
            (Vec::new(), BTreeSet::new(), mctx.strict_pq_posture)
        };

        Ok(Self {
            op_registry,
            _purge_guard: purge_guard,
            core_ws_id,
            storage_ws_id,
            crypto_ws_id,
            cipher_suite,
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard,
            session_handle,
            caller_user_id,
            device_id,
            dpop_api,
            resolved_keypair,
            signer_coords,
            mctx,
            manifest_needs_refresh: false,
            backend,
            use_restricted,
            recipients,
            surviving_collaborators,
        })
    }

    pub(crate) fn workspace_id(&self) -> &str {
        self.core_ws_id.as_str()
    }

    pub(crate) fn verify_continuity(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )?;
        state.ensure_fresh_step_up(self.active_session_id)
    }

    async fn ensure_manifest_path_available(
        &mut self,
        state: &DesktopAppState,
        virtual_path: &str,
        conflict_message: &'static str,
    ) -> Result<(), DesktopError> {
        if self.manifest_needs_refresh {
            self.verify_continuity(state)?;
            let refreshed_opt = unlock_manifest_with_mode(
                state,
                &self.op_registry,
                &self.session_handle,
                &self.core_ws_id,
                &self.storage_ws_id,
                &self.device_id,
                self.resolved_keypair.handle(),
                Some(self.backend.as_ref()),
                Some(CapabilityAccessMode::Editable),
                EpochVerificationMode::ActiveWrite { require_pq: false },
                || self.verify_continuity(state),
            )
            .await?;
            self.verify_continuity(state)?;
            let Some(refreshed_mctx) = refreshed_opt else {
                return Err(DesktopError::Config(
                    "workspace manifest not initialized on server".to_owned(),
                ));
            };
            self.mctx = refreshed_mctx;
            if self.mctx.signed_mode {
                let (_, coords) = resolve_caller_commitment_signer_coords_desktop(
                    state,
                    &self.dpop_api,
                    &self.session_handle,
                    &self.core_ws_id,
                    &self.device_id,
                    self.resolved_keypair.handle(),
                    self.mctx.verified_authority.as_ref(),
                    false,
                    state.now(),
                    || self.verify_continuity(state),
                )
                .await?;
                self.signer_coords = coords;
            } else {
                self.signer_coords = None;
            }
            self.manifest_needs_refresh = false;
        }

        read_verified_decrypted_manifest_snapshot_desktop(
            state,
            &self.dpop_api,
            &self.session_handle,
            self.backend.as_ref(),
            &self.op_registry,
            &self.crypto_ws_id,
            &self.mctx,
            self.resolved_keypair.handle(),
            || self.verify_continuity(state),
            |m| {
                if manifest_has_case_insensitive_path(m, virtual_path)
                    || manifest_has_file_prefix_collision(m, virtual_path)
                {
                    return Err(DesktopError::Conflict(conflict_message.to_owned()));
                }
                Ok(())
            },
        )
        .await
    }

    /// Encrypts, uploads, registers, and commits a single document into the prepared
    /// workspace. Plaintext, metadata, and DEK buffers are registered in a per-file
    /// [`PurgeRegistry`] guarded by [`ScopedPurgeGuard`] so every exit path — including
    /// non-fatal per-file batch errors — deterministically scrubs them immediately.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn create_document(
        &mut self,
        state: &DesktopAppState,
        input: CreateDocumentInput,
    ) -> Result<CreatedDocumentRecord, DesktopError> {
        let file_registry = PurgeRegistry::new();
        let _file_purge_guard = ScopedPurgeGuard::new(file_registry.clone());
        let plaintext_handle = file_registry.register_secret(input.plaintext);
        let effective_max = input.max_plaintext_bytes.min(MAX_UPLOAD_PLAINTEXT_BYTES);
        let plaintext_len = plaintext_handle.with_lock(|pt| {
            let len = pt.len();
            if len > effective_max {
                return Err(DesktopError::InvalidInput(format!(
                    "document content exceeds maximum size of {effective_max} bytes"
                )));
            }
            Ok::<usize, DesktopError>(len)
        })?;

        self.verify_continuity(state)?;

        // Fail-fast duplicate & file-prefix collision check on commitment-verified manifest
        // without ever returning or holding decrypted `WorkspaceManifest` across an `.await`.
        Box::pin(self.ensure_manifest_path_available(
            state,
            &input.virtual_path,
            input.conflict_message,
        ))
        .await?;

        self.verify_continuity(state)?;

        // Generate fresh 256-bit DEK inside swap-pinned SecretBuffer + random opaque blob name.
        let resource_id = ResourceId::new(format!("res_{}", Uuid::new_v4()))?;
        let blob_name = OpaqueBlobName::random();
        let blob_id = BlobId::new(blob_name.as_str())?;
        let blob_addr = BlobAddress::new(self.storage_ws_id.clone(), blob_id);
        let dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let dek_key = PayloadKey::from_secret_buffer(dek_buf.try_clone()?)?;
        let dek_buf_handle = file_registry.register_secret(dek_buf);
        let dek_key_handle = file_registry.register_secret(dek_key);

        let now = state.now();
        let plaintext_bytes = u64::try_from(plaintext_len).unwrap_or(u64::MAX);
        let mut doc_meta = DocumentMetadata::new(
            input.filename.clone(),
            input.virtual_path.clone(),
            input.mime_type.clone(),
            1,
            now,
            now,
        )?;
        doc_meta.plaintext_size = Some(plaintext_bytes);
        let meta_handle = file_registry.register_secret(doc_meta);

        let mut ciphertext = Vec::new();
        let seal_res = plaintext_handle.with_lock(|pt| {
            meta_handle.with_lock(|meta| {
                dek_key_handle.with_lock(|key| {
                    seal_blob_stream(
                        &self.crypto_ws_id,
                        &blob_name,
                        meta,
                        self.cipher_suite,
                        key,
                        resource_id.as_str().as_bytes(),
                        DEFAULT_CHUNK_SIZE,
                        Cursor::new(pt.as_slice()),
                        &mut ciphertext,
                    )
                })
            })
        });
        plaintext_handle.purge_now();
        meta_handle.purge_now();
        dek_key_handle.purge_now();
        seal_res?;

        if ciphertext.len() > MAX_DOCUMENT_BLOB_BYTES {
            dek_buf_handle.purge_now();
            return Err(DesktopError::InvalidInput(format!(
                "encrypted document blob exceeds maximum size of {MAX_DOCUMENT_BLOB_BYTES} bytes"
            )));
        }
        let ciphertext_bytes = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
        let blob_sha256 = sha256_bytes(&ciphertext);

        let wrap_res = if self.use_restricted {
            let mut envelopes = Vec::with_capacity(self.recipients.len());
            for (uid, dev_id, pk) in &self.recipients {
                let env = dek_buf_handle.with_lock(|dek| {
                    wrap_file_dek_for_server(
                        dek,
                        self.core_ws_id.as_str(),
                        resource_id.as_str(),
                        uid,
                        dev_id,
                        self.cipher_suite,
                        1,
                        pk,
                        self.mctx.strict_pq_posture,
                    )
                })?;
                envelopes.push(env);
            }
            Ok::<_, DesktopError>((
                envelopes,
                None,
                "restricted_device_envelopes".to_owned(),
                None,
            ))
        } else {
            let wwd = self.mctx.with_ephemeral_wkek_buf(
                self.resolved_keypair.handle(),
                &self.op_registry,
                state.keystore_memory_lock_policy(),
                |wkek| {
                    dek_buf_handle.with_lock(|dek| {
                        wrap_dek_with_workspace_key_for_server(
                            dek,
                            wkek,
                            self.core_ws_id.as_str(),
                            resource_id.as_str(),
                            self.mctx.manifest_cipher,
                            self.cipher_suite,
                            self.mctx.wk_version,
                            1,
                        )
                        .map_err(DesktopError::from)
                    })
                },
            )?;
            Ok((
                Vec::new(),
                Some(wwd),
                "workspace_wrapped".to_owned(),
                Some(self.mctx.wk_version),
            ))
        };
        dek_buf_handle.purge_now();
        scrub_stack_frame();
        let (wrapped_envelopes, workspace_wrapped_dek, key_wrapping_mode, wrapped_wk_version) =
            wrap_res?;

        let create_blob_commitment: Option<(
            BlobFreshnessCommitmentInputDto,
            SignedBlobFreshnessCommitment,
            ResourceCommitmentPinV2,
        )> = if let Some(coords) = self.signer_coords {
            let signed = build_signed_blob_commitment(
                self.resolved_keypair.handle(),
                &self.core_ws_id,
                &resource_id,
                1,
                1,
                blob_name.as_str(),
                blob_sha256,
                [0u8; 32],
                &self.caller_user_id,
                &self.device_id,
                coords,
            )
            .map_err(DesktopError::from)?;
            let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, None);
            let pin = ResourceCommitmentPinV2 {
                highest_revision: 1,
                last_blob_sha256_hex: hex::encode(blob_sha256),
                last_commitment_authority_seq: Some(signed.authority_seq),
                last_key_version: Some(1),
            };
            Some((dto, signed, pin))
        } else {
            None
        };

        // Stage opaque `.vblob` via `IfNotExists`.
        self.verify_continuity(state)?;
        let committed_meta = self
            .backend
            .put_blob_atomic(
                &blob_addr,
                BlobStream::from_bytes(ciphertext),
                WriteCondition::IfNotExists,
            )
            .await?;

        // Pre-registration continuity failure: purge secrets immediately before awaiting rollback.
        if let Err(err) = self.verify_continuity(state) {
            self.purge_now();
            rollback_uncommitted_blob(
                self.backend.as_ref(),
                &blob_addr,
                &committed_meta.version,
                None,
            )
            .await;
            return Err(err);
        }

        // Register opaque resource + wrapped DEK(s) + signed BlobFreshnessCommitment with `veil-server`.
        let create_env_res = {
            let mut session_snapshot = self.session_handle.with_lock(|s| s.clone());
            let res = if let Some(ref wwd) = workspace_wrapped_dek {
                self.dpop_api
                    .create_workspace_wrapped_resource_with_blob_commitment(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &self.core_ws_id,
                        &resource_id,
                        blob_name.as_str(),
                        1,
                        &[],
                        &self.device_id,
                        wwd,
                        create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                    )
                    .await
            } else {
                self.dpop_api
                    .create_resource_envelopes_with_blob_commitment(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &self.core_ws_id,
                        &resource_id,
                        blob_name.as_str(),
                        1,
                        &[],
                        &self.device_id,
                        &wrapped_envelopes,
                        None,
                        create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                    )
                    .await
            };
            session_snapshot.purge();
            res
        };

        let created_resp = match create_env_res {
            Ok(resp) => resp,
            Err(cli_err) => {
                if cli_err.is_definitive_server_rejection() {
                    rollback_uncommitted_blob(
                        self.backend.as_ref(),
                        &blob_addr,
                        &committed_meta.version,
                        None,
                    )
                    .await;
                } else {
                    tracing::warn!(
                        workspace_id = %self.core_ws_id.as_str(),
                        resource_id = %resource_id.as_str(),
                        opaque_blob_id = %blob_name.as_str(),
                        "preserving staged encrypted blob after ambiguous server registration outcome"
                    );
                }
                return Err(map_dpop_missing_to_vault_locked(cli_err));
            }
        };

        if let Err(err) = verify_create_resource_envelopes_response(
            &self.core_ws_id,
            &resource_id,
            &created_resp,
            blob_name.as_str(),
            1,
            1,
            &blob_sha256,
            create_blob_commitment.as_ref().map(|(_, s, _)| s),
        ) {
            self.purge_now();
            return Err(DesktopError::from(err));
        }

        if let Some((_, _, doc_pin)) = create_blob_commitment
            && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                state.session_store(),
                &self.core_ws_id,
                resource_id.as_str(),
                doc_pin,
                None,
                now,
            )
            .await
        {
            tracing::warn!(
                workspace_id = %self.core_ws_id.as_str(),
                resource_id = %resource_id.as_str(),
                error = %persist_err,
                "post-commit document commitment pin persistence failed"
            );
        }

        // Server registration succeeded; verify continuity before updating manifest.
        // Do NOT delete the staged blob on post-registration continuity loss because
        // `veil-server` already holds the committed resource envelope referencing it.
        self.verify_continuity(state)?;

        let active_session_id = self.active_session_id;
        let initial_switch_epoch = self.initial_switch_epoch;
        let initial_display_purge_epoch = self.initial_display_purge_epoch;
        let initial_display_guard = self.initial_display_guard.clone();
        let use_restricted = self.use_restricted;
        let surviving_collaborators = &self.surviving_collaborators;
        let manifest_rev_res = Box::pin(update_workspace_manifest_with_retry(
            state,
            &self.dpop_api,
            &self.session_handle,
            self.backend.as_ref(),
            &self.op_registry,
            &self.crypto_ws_id,
            &mut self.mctx,
            self.resolved_keypair.handle(),
            state.keystore_memory_lock_policy(),
            now,
            || {
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                state.ensure_fresh_step_up(active_session_id)
            },
            |manifest| {
                if manifest_has_case_insensitive_path(manifest, &input.virtual_path)
                    || manifest_has_file_prefix_collision(manifest, &input.virtual_path)
                {
                    return Err(DesktopError::Conflict(input.conflict_message.to_owned()));
                }
                manifest.record_entry(&input.virtual_path, blob_name.clone())?;
                manifest.custom_attributes.insert(
                    manifest_resource_attr_key(&input.virtual_path),
                    resource_id.as_str().to_owned(),
                );
                if use_restricted && !surviving_collaborators.is_empty() {
                    set_manifest_shares(manifest, resource_id.as_str(), surviving_collaborators);
                }
                Ok(())
            },
        ))
        .await;

        let manifest_revision = match manifest_rev_res {
            Ok(rev) => {
                // Force a fresh server-signed CapabilityClaims unlock before any next file in
                // a multi-file batch reads the newly committed manifest blob.
                self.manifest_needs_refresh = true;
                rev
            }
            Err(err) => {
                // `veil-server` already holds the committed resource envelope referencing
                // `blob_addr`. Never delete the staged `.vblob` on post-registration
                // manifest failure (even on `Conflict` or `InvalidInput`) so server
                // metadata cannot end up with a dangling blob pointer.
                tracing::warn!(
                    workspace_id = %self.core_ws_id.as_str(),
                    resource_id = %resource_id.as_str(),
                    opaque_blob_id = %blob_name.as_str(),
                    "preserving staged encrypted blob after post-registration manifest commit failure"
                );
                return Err(err);
            }
        };

        // Re-verify session & display-protection continuity after manifest commit `.await`
        // BEFORE returning decrypted `virtual_path`/`filename` metadata. Do NOT roll back
        // the already-committed blob/manifest — purge RAM and fail closed.
        if let Err(err) = self.verify_continuity(state) {
            self.purge_now();
            return Err(err);
        }

        Ok(CreatedDocumentRecord {
            workspace_id: self.core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            virtual_path: input.virtual_path,
            filename: input.filename,
            opaque_blob_id: blob_name.as_str().to_owned(),
            mime_type: input.mime_type,
            plaintext_bytes,
            ciphertext_bytes,
            manifest_revision,
            key_wrapping_mode,
            wk_version: wrapped_wk_version,
        })
    }

    pub(crate) fn purge_now(&self) {
        self.resolved_keypair.release_if_ephemeral();
        self.mctx.purge_now();
        self.op_registry.on_file_close();
    }
}

// ---------------------------------------------------------------------------
// Single-Handle No-Follow Bounded File Reader (100% Safe Rust)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FileReadFailure {
    filename: String,
    code: &'static str,
    reason: &'static str,
}

impl FileReadFailure {
    fn into_dto(self) -> UploadFailureDto {
        UploadFailureDto {
            filename: self.filename,
            code: self.code.to_owned(),
            reason: self.reason.to_owned(),
        }
    }
}

struct ReadLocalFileResult {
    filename: String,
    plaintext: SecretBuffer,
}

fn map_open_io_error(err: &std::io::Error) -> (&'static str, &'static str) {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return (
            "unsupported_file_type",
            "Symbolic links and special files cannot be uploaded.",
        );
    }

    match err.kind() {
        ErrorKind::NotFound => ("file_not_found", "Selected file could not be found."),
        ErrorKind::PermissionDenied => (
            "permission_denied",
            "Permission denied while reading the selected file.",
        ),
        ErrorKind::IsADirectory => (
            "unsupported_file_type",
            "Folders and special files cannot be uploaded.",
        ),
        _ => ("read_failed", "Could not read the selected file."),
    }
}

fn extract_and_validate_host_filename(host_path: &Path) -> Result<String, FileReadFailure> {
    let display_name = sanitize_basename_for_ipc(host_path);
    let Some(raw_os_name) = host_path.file_name() else {
        return Err(FileReadFailure {
            filename: display_name,
            code: "invalid_filename",
            reason: "File path is missing a file name.",
        });
    };
    let Some(raw_name) = raw_os_name.to_str() else {
        return Err(FileReadFailure {
            filename: display_name,
            code: "invalid_filename",
            reason: "File name is not valid UTF-8.",
        });
    };
    validate_document_filename(raw_name).map_err(|_| FileReadFailure {
        filename: display_name,
        code: "invalid_filename",
        reason: "File name is not allowed in this workspace.",
    })
}

/// Opens `host_path` via a single no-follow handle, validates regular-file status and
/// size ceiling from that same handle's metadata, and reads bounded bytes into page-isolated
/// [`SecretBuffer`] memory. Zero `unsafe` code; zero host paths ever returned in errors.
fn read_regular_file_bounded_nofollow(
    host_path: &Path,
    max_plaintext_bytes: usize,
) -> Result<ReadLocalFileResult, FileReadFailure> {
    let validated_filename = extract_and_validate_host_filename(host_path)?;

    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // `FILE_FLAG_BACKUP_SEMANTICS` allows opening directory and directory-reparse-point
        // handles on Windows so `file.metadata()` classifies them as `unsupported_file_type`
        // instead of failing `CreateFileW` with a spurious `ERROR_ACCESS_DENIED`.
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_BACKUP_SEMANTICS);
    }

    let file = opts.open(host_path).map_err(|err| {
        let (code, reason) = map_open_io_error(&err);
        FileReadFailure {
            filename: validated_filename.clone(),
            code,
            reason,
        }
    })?;

    let meta = file.metadata().map_err(|_| FileReadFailure {
        filename: validated_filename.clone(),
        code: "read_failed",
        reason: "Could not inspect the selected file.",
    })?;

    let file_type = meta.file_type();
    #[cfg(windows)]
    let is_reparse_point = {
        use std::os::windows::fs::MetadataExt as _;
        (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse_point = false;

    if file_type.is_symlink() || is_reparse_point {
        return Err(FileReadFailure {
            filename: validated_filename,
            code: "unsupported_file_type",
            reason: "Symbolic links and special files cannot be uploaded.",
        });
    }
    if file_type.is_dir() {
        return Err(FileReadFailure {
            filename: validated_filename,
            code: "unsupported_file_type",
            reason: "Folders and special files cannot be uploaded.",
        });
    }
    if !file_type.is_file() {
        return Err(FileReadFailure {
            filename: validated_filename,
            code: "unsupported_file_type",
            reason: "Only regular files can be uploaded.",
        });
    }

    let effective_max = max_plaintext_bytes.min(MAX_UPLOAD_PLAINTEXT_BYTES);
    let expected_len = usize::try_from(meta.len()).map_err(|_| FileReadFailure {
        filename: validated_filename.clone(),
        code: "file_too_large",
        reason: "File exceeds the maximum allowed size.",
    })?;
    if expected_len > effective_max {
        return Err(FileReadFailure {
            filename: validated_filename,
            code: "file_too_large",
            reason: "File exceeds the maximum allowed size.",
        });
    }

    let plaintext =
        read_open_file_into_secret_buffer(file, &validated_filename, expected_len, effective_max)?;

    Ok(ReadLocalFileResult {
        filename: validated_filename,
        plaintext,
    })
}

fn read_open_file_into_secret_buffer(
    mut file: std::fs::File,
    validated_filename: &str,
    expected_len: usize,
    effective_max: usize,
) -> Result<SecretBuffer, FileReadFailure> {
    // Pre-allocate page-isolated, MADV_DONTDUMP, ZeroizeOnDrop SecretBuffer once at exact
    // handle-metadata length (using NoLock for bulk payloads so OS RLIMIT_MEMLOCK remains
    // reserved for 32-byte DEKs), and stream via a fixed 64 KiB boxed Zeroizing slice so files
    // > 1 MiB never trigger Vec reallocations that could leave unzeroized heap fragments behind.
    let mut plaintext =
        SecretBuffer::zeroed(expected_len, MemoryLockPolicy::NoLock).map_err(|_| {
            FileReadFailure {
                filename: validated_filename.to_owned(),
                code: "memory_allocation_failed",
                reason: "Could not allocate secure memory for the selected file.",
            }
        })?;

    let mut chunk = Zeroizing::new(vec![0u8; UPLOAD_READ_CHUNK_BYTES].into_boxed_slice());
    let mut written = 0usize;
    loop {
        let remaining = expected_len - written;
        let read_cap = if remaining > 0 {
            remaining.min(chunk.len())
        } else {
            // Probe 1 byte past `expected_len` to detect concurrent file growth during read.
            1
        };
        let n = match file.read(&mut chunk[..read_cap]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(FileReadFailure {
                    filename: validated_filename.to_owned(),
                    code: "read_failed",
                    reason: "Could not read the selected file.",
                });
            }
        };
        if remaining == 0 {
            let (code, reason) = if expected_len >= effective_max {
                ("file_too_large", "File exceeds the maximum allowed size.")
            } else {
                (
                    "read_failed",
                    "The selected file changed while it was being read.",
                )
            };
            return Err(FileReadFailure {
                filename: validated_filename.to_owned(),
                code,
                reason,
            });
        }
        plaintext.as_mut_slice()[written..written + n].copy_from_slice(&chunk[..n]);
        written += n;
    }

    if written < expected_len {
        // File shrank concurrently during read: copy into an exact-sized SecretBuffer
        // (dropping `plaintext` immediately zeroizes its full page allocation).
        SecretBuffer::with_policy(&plaintext.as_slice()[..written], MemoryLockPolicy::NoLock)
            .map_err(|_| FileReadFailure {
                filename: validated_filename.to_owned(),
                code: "memory_allocation_failed",
                reason: "Could not allocate secure memory for the selected file.",
            })
    } else {
        Ok(plaintext)
    }
}

const fn is_fatal_batch_error(err: &DesktopError) -> bool {
    matches!(
        err,
        DesktopError::NotAuthenticated(_)
            | DesktopError::SessionLocked(_)
            | DesktopError::TotpRequired(_)
            | DesktopError::VaultLocked(_)
            | DesktopError::CapabilityDenied(_)
            | DesktopError::SecurityPolicyViolation(_)
            | DesktopError::SecurityVerification { .. }
            | DesktopError::StaleRevokedSignerConfirmationRequired { .. }
    )
}

fn map_per_file_create_error(filename: String, err: &DesktopError) -> UploadFailureDto {
    match err {
        DesktopError::Conflict(_) | DesktopError::Storage(StorageError::Conflict { .. }) => {
            UploadFailureDto {
                filename,
                code: "duplicate_path".to_owned(),
                reason: "A file with this name already exists in the folder.".to_owned(),
            }
        }
        DesktopError::InvalidInput(_) => UploadFailureDto {
            filename,
            code: "invalid_file".to_owned(),
            reason: "File name or size is not allowed in this workspace.".to_owned(),
        },
        _ => UploadFailureDto {
            filename,
            code: "upload_failed".to_owned(),
            reason: "Could not encrypt and upload this file.".to_owned(),
        },
    }
}

async fn upload_paths_with_prepared_session(
    state: &DesktopAppState,
    prepared: PreparedWorkspaceCreateSession,
    normalized_folder: String,
    host_paths: Vec<PathBuf>,
    max_plaintext_bytes: usize,
) -> Result<UploadFilesResultDto, DesktopError> {
    upload_paths_with_prepared_session_with_reader(
        state,
        prepared,
        normalized_folder,
        host_paths,
        max_plaintext_bytes,
        Arc::new(read_regular_file_bounded_nofollow),
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn upload_paths_with_prepared_session_with_reader<R>(
    state: &DesktopAppState,
    mut prepared: PreparedWorkspaceCreateSession,
    normalized_folder: String,
    host_paths: Vec<PathBuf>,
    max_plaintext_bytes: usize,
    reader: Arc<R>,
) -> Result<UploadFilesResultDto, DesktopError>
where
    R: Fn(&Path, usize) -> Result<ReadLocalFileResult, FileReadFailure> + Send + Sync + 'static,
{
    let workspace_id = prepared.workspace_id().to_owned();
    if host_paths.is_empty() {
        prepared.purge_now();
        return Ok(UploadFilesResultDto {
            workspace_id,
            folder_path: normalized_folder,
            cancelled: true,
            uploaded: Vec::new(),
            failed: Vec::new(),
        });
    }

    let mut uploaded = Vec::with_capacity(host_paths.len());
    let mut failed = Vec::new();
    let effective_max = max_plaintext_bytes.min(MAX_UPLOAD_PLAINTEXT_BYTES);

    for host_path in host_paths {
        prepared.verify_continuity(state)?;
        let fallback_name = sanitize_basename_for_ipc(&host_path);

        let reader_for_task = Arc::clone(&reader);
        let read_res =
            tokio::task::spawn_blocking(move || reader_for_task(&host_path, effective_max))
                .await
                .map_err(|_| DesktopError::Runtime("file reader worker task failed".to_owned()))?;

        // Re-check session & display-protection continuity immediately after blocking disk read
        // and BEFORE inspecting `read_res`, so a locked or display-protection-tripped session
        // always fails closed (and scrubs any buffered plaintext) even if the last file failed.
        if let Err(err) = prepared.verify_continuity(state) {
            drop(read_res);
            prepared.purge_now();
            return Err(err);
        }

        let read_file = match read_res {
            Ok(file) => file,
            Err(read_failure) => {
                failed.push(read_failure.into_dto());
                continue;
            }
        };

        let Ok((_, filename, virtual_path)) =
            join_folder_and_filename(&normalized_folder, &read_file.filename)
        else {
            failed.push(UploadFailureDto {
                filename: fallback_name,
                code: "invalid_filename".to_owned(),
                reason: "File name or target folder depth is not allowed.".to_owned(),
            });
            continue;
        };
        let mime_type = infer_document_mime_type(&virtual_path);

        match prepared
            .create_document(
                state,
                CreateDocumentInput {
                    virtual_path,
                    filename: filename.clone(),
                    mime_type,
                    plaintext: read_file.plaintext,
                    max_plaintext_bytes: effective_max,
                    conflict_message:
                        "a file or conflicting path already exists at the target location",
                },
            )
            .await
        {
            Ok(record) => {
                tracing::info!(
                    workspace_id = %record.workspace_id,
                    resource_id = %record.resource_id,
                    opaque_blob_id = %record.opaque_blob_id,
                    manifest_revision = record.manifest_revision,
                    ciphertext_bytes = record.ciphertext_bytes,
                    key_wrapping_mode = %record.key_wrapping_mode,
                    wk_version = ?record.wk_version,
                    "uploaded and encrypted workspace file"
                );
                uploaded.push(UploadedDocumentDto {
                    workspace_id: record.workspace_id,
                    resource_id: record.resource_id,
                    virtual_path: record.virtual_path,
                    filename: record.filename,
                    opaque_blob_id: record.opaque_blob_id,
                    mime_type: record.mime_type,
                    plaintext_bytes: record.plaintext_bytes,
                    ciphertext_bytes: record.ciphertext_bytes,
                    manifest_revision: record.manifest_revision,
                    key_wrapping_mode: Some(record.key_wrapping_mode),
                    wk_version: record.wk_version,
                });
            }
            Err(err) if is_fatal_batch_error(&err) => {
                prepared.purge_now();
                return Err(err);
            }
            Err(err) => {
                failed.push(map_per_file_create_error(filename, &err));
            }
        }
    }

    prepared.purge_now();
    Ok(UploadFilesResultDto {
        workspace_id,
        folder_path: normalized_folder,
        cancelled: false,
        uploaded,
        failed,
    })
}

/// Native OS multi-file picker dispatched strictly on the Tauri main thread in Rust.
/// Host paths NEVER cross into the `WebView`.
async fn pick_native_upload_files(
    app: &tauri::AppHandle,
) -> Result<Option<Vec<PathBuf>>, DesktopError> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<Vec<PathBuf>>>();
    let app_for_main = app.clone();
    app.run_on_main_thread(move || {
        let mut dialog = rfd::AsyncFileDialog::new().set_title("Upload encrypted files");
        if let Some(window) = app_for_main.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let future = dialog.pick_files();
        tauri::async_runtime::spawn(async move {
            let picked = future.await.map(|handles| {
                handles
                    .into_iter()
                    .map(|handle| handle.path().to_path_buf())
                    .collect::<Vec<PathBuf>>()
            });
            let _ = tx.send(picked);
        });
    })
    .map_err(|err| DesktopError::Runtime(format!("failed to open native file picker: {err}")))?;

    rx.await.map_err(|_| {
        DesktopError::Runtime("native file picker channel closed unexpectedly".to_owned())
    })
}

// ---------------------------------------------------------------------------
// Public Upload Entrypoints (Tauri Command + Testable Inner Helpers)
// ---------------------------------------------------------------------------

/// Non-secret pre-flight guard captured before opening the native OS file picker.
///
/// Intentionally holds ZERO unwrapped WKEK, ZERO device keys, ZERO `LocalSession` tokens,
/// ZERO vault passphrases, and ZERO `PurgeRegistry` handles across the unbounded OS picker `.await`.
struct PreflightUploadGuard {
    workspace_id: String,
    normalized_folder: String,
    active_session_id: Uuid,
    initial_switch_epoch: u64,
    initial_display_purge_epoch: u64,
    initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
}

impl PreflightUploadGuard {
    fn verify_post_picker_continuity(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )
    }
}

/// Runs fail-closed pre-flight validation BEFORE spawning the OS file picker, immediately
/// purging and dropping all short-lived secret handles before returning so ZERO unwrapped
/// WKEK, ZERO vault passphrases, and ZERO cloned session tokens exist in RAM while the native
/// file dialog is open.
fn preflight_upload_before_picker(
    state: &DesktopAppState,
    request: &mut UploadWorkspaceFilesRequest,
) -> Result<PreflightUploadGuard, DesktopError> {
    // Never retain an inline vault passphrase across the unbounded OS file picker `.await`.
    // Interactive uploads must unlock the local vault first via JIT auth (`unlock_vault`).
    if let Some(inline_passphrase) = request.passphrase.take() {
        drop(inline_passphrase);
        return Err(DesktopError::InvalidInput(
            "inline vault passphrase is not permitted for interactive file picker uploads; unlock the local vault first"
                .to_owned(),
        ));
    }

    let normalized_folder = normalize_target_folder_path(&request.folder_path)?;
    let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
    let _ = core_ws_id.to_storage_id()?;
    let _ = core_ws_id.to_crypto_id()?;
    let _ = parse_optional_cipher_suite(request.cipher_suite.as_deref())?;

    let (
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    ) = {
        let preflight_registry = PurgeRegistry::new();
        let _purge_guard = ScopedPurgeGuard::new(preflight_registry.clone());

        let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
        let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
            state.clone_non_expired_authenticated_session(
                request.expected_session_id,
                &preflight_registry,
            )?;

        state.ensure_fresh_step_up(active_session_id)?;

        let (_device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
            &session_handle,
            active_session_id,
            request.device_id.as_deref(),
            None,
            &preflight_registry,
        )?;
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::VaultLocked(
                "local vault is locked; unlock Veil to continue".to_owned(),
            ));
        }
        resolved_keypair.release_if_ephemeral();

        state.verify_workspace_mutation_continuity(
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard.as_ref(),
        )?;

        session_handle.purge_now();
        preflight_registry.on_file_close();

        (
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard,
        )
    };

    Ok(PreflightUploadGuard {
        workspace_id: core_ws_id.as_str().to_owned(),
        normalized_folder,
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    })
}

/// Interactive file-picker upload pipeline parameterized by an async picker closure so tests
/// can deterministically verify pre-flight passphrase rejection, post-picker continuity, and
/// cancel handling without spawning a native GUI dialog.
pub async fn upload_workspace_files_with_picker_inner<F, Fut>(
    state: &DesktopAppState,
    mut request: UploadWorkspaceFilesRequest,
    picker: F,
) -> Result<UploadFilesResultDto, DesktopError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<PathBuf>>, DesktopError>>,
{
    let preflight = preflight_upload_before_picker(state, &mut request)?;
    // Pin the pre-flight session ID if not explicitly supplied so logging out and
    // logging in as a different session while the OS picker is open fails closed.
    if request.expected_session_id.is_none() {
        request.expected_session_id = Some(preflight.active_session_id);
    }

    let selected_paths = picker().await?;
    preflight.verify_post_picker_continuity(state)?;

    let Some(paths) = selected_paths else {
        return Ok(UploadFilesResultDto {
            workspace_id: preflight.workspace_id,
            folder_path: preflight.normalized_folder,
            cancelled: true,
            uploaded: Vec::new(),
            failed: Vec::new(),
        });
    };
    if paths.is_empty() {
        return Ok(UploadFilesResultDto {
            workspace_id: preflight.workspace_id,
            folder_path: preflight.normalized_folder,
            cancelled: true,
            uploaded: Vec::new(),
            failed: Vec::new(),
        });
    }

    upload_workspace_files_from_paths_inner(state, request, paths).await
}

/// Tauri IPC command: runs zero-key-retaining pre-flight checks, opens the native OS file
/// picker strictly in Rust, and on non-empty selection prepares a fresh zero-knowledge
/// session, reads selected files via single-handle no-follow into zeroizing RAM, encrypts
/// with fresh per-file DEKs, uploads `.vblob`(s), registers envelopes, and commits the
/// updated encrypted manifest.
#[tauri::command]
pub async fn upload_workspace_files(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    request: UploadWorkspaceFilesRequest,
) -> Result<UploadFilesResultDto, DesktopError> {
    upload_workspace_files_with_picker_inner(state.inner(), request, || {
        pick_native_upload_files(&app)
    })
    .await
}

/// Deterministic Rust-only multi-file upload entrypoint taking explicit host paths so
/// integration tests exercise the full zero-knowledge pipeline without spawning a GUI dialog.
pub async fn upload_workspace_files_from_paths_inner(
    state: &DesktopAppState,
    request: UploadWorkspaceFilesRequest,
    host_paths: Vec<PathBuf>,
) -> Result<UploadFilesResultDto, DesktopError> {
    upload_workspace_files_from_paths_with_limit_inner(
        state,
        request,
        host_paths,
        MAX_UPLOAD_PLAINTEXT_BYTES,
    )
    .await
}

/// Deterministic Rust-only multi-file upload entrypoint with an explicit plaintext size cap
/// (clamped to [`MAX_UPLOAD_PLAINTEXT_BYTES`]) for testing oversized-file enforcement cleanly.
pub async fn upload_workspace_files_from_paths_with_limit_inner(
    state: &DesktopAppState,
    request: UploadWorkspaceFilesRequest,
    host_paths: Vec<PathBuf>,
    max_plaintext_bytes: usize,
) -> Result<UploadFilesResultDto, DesktopError> {
    let normalized_folder = normalize_target_folder_path(&request.folder_path)?;
    let prepared = PreparedWorkspaceCreateSession::prepare(
        state,
        WorkspaceCreateSessionParams {
            workspace_id: request.workspace_id,
            passphrase: request.passphrase,
            device_id: request.device_id,
            expected_session_id: request.expected_session_id,
            cipher_suite: request.cipher_suite,
            restricted: request.restricted,
            additional_recipient_users: request.additional_recipient_users,
        },
    )
    .await?;

    upload_paths_with_prepared_session(
        state,
        prepared,
        normalized_folder,
        host_paths,
        max_plaintext_bytes,
    )
    .await
}

// ---------------------------------------------------------------------------
// Blank Office Document Creation (Tauri Command + Testable Inner Helper)
// ---------------------------------------------------------------------------

/// Generates a minimal, spec-valid blank `.docx`, `.xlsx`, or `.pptx` archive strictly
/// in Rust RAM inside a page-isolated [`SecretBuffer`].
pub(crate) fn generate_blank_office_bytes(
    format: OfficeDocumentFormat,
) -> Result<SecretBuffer, DesktopError> {
    let mut raw = match format {
        OfficeDocumentFormat::Docx => serialize_docx(
            &DocxDocument {
                paragraphs: vec![String::new()],
            },
            ZIP_METHOD_DEFLATE,
        )?,
        OfficeDocumentFormat::Xlsx => serialize_xlsx(
            &XlsxDocument {
                sheets: vec![XlsxSheet {
                    name: "Sheet1".to_owned(),
                    rows: vec![vec![String::new()]],
                }],
            },
            ZIP_METHOD_DEFLATE,
        )?,
        OfficeDocumentFormat::Pptx => serialize_pptx(
            &PptxDocument {
                slides: vec![PptxSlide {
                    title: String::new(),
                    body: String::new(),
                }],
            },
            ZIP_METHOD_DEFLATE,
        )?,
    };
    let buf = SecretBuffer::from_vec(std::mem::take(&mut *raw), MemoryLockPolicy::NoLock)?;
    Ok(buf)
}

/// Tauri IPC command: creates a blank encrypted `.docx`, `.xlsx`, or `.pptx` document
/// purely in Rust RAM and commits it via the shared zero-knowledge pipeline.
#[tauri::command]
pub async fn create_office_document(
    state: State<'_, Arc<DesktopAppState>>,
    request: CreateOfficeDocumentRequest,
) -> Result<CreatedDocumentDto, DesktopError> {
    create_office_document_inner(state.inner(), request).await
}

/// Deterministic Rust-only blank Office document creation entrypoint.
pub async fn create_office_document_inner(
    state: &DesktopAppState,
    request: CreateOfficeDocumentRequest,
) -> Result<CreatedDocumentDto, DesktopError> {
    let normalized_filename = normalize_office_filename(&request.title, request.format)?;
    let (_, filename, virtual_path) =
        join_folder_and_filename(&request.folder_path, &normalized_filename)?;

    let mut prepared = Box::pin(PreparedWorkspaceCreateSession::prepare(
        state,
        WorkspaceCreateSessionParams {
            workspace_id: request.workspace_id,
            passphrase: request.passphrase,
            device_id: request.device_id,
            expected_session_id: request.expected_session_id,
            cipher_suite: request.cipher_suite,
            restricted: request.restricted,
            additional_recipient_users: request.additional_recipient_users,
        },
    ))
    .await?;

    let plaintext = generate_blank_office_bytes(request.format)?;
    let record = Box::pin(prepared.create_document(
        state,
        CreateDocumentInput {
            virtual_path,
            filename,
            mime_type: request.format.mime_type().to_owned(),
            plaintext,
            max_plaintext_bytes: MAX_UPLOAD_PLAINTEXT_BYTES,
            conflict_message: "a document or conflicting path already exists at the target location",
        },
    ))
    .await?;
    prepared.purge_now();

    tracing::info!(
        workspace_id = %record.workspace_id,
        resource_id = %record.resource_id,
        opaque_blob_id = %record.opaque_blob_id,
        manifest_revision = record.manifest_revision,
        ciphertext_bytes = record.ciphertext_bytes,
        format = ?request.format,
        key_wrapping_mode = %record.key_wrapping_mode,
        wk_version = ?record.wk_version,
        "created blank encrypted Office document"
    );

    Ok(CreatedDocumentDto {
        workspace_id: record.workspace_id,
        resource_id: record.resource_id,
        virtual_path: record.virtual_path,
        filename: record.filename,
        opaque_blob_id: record.opaque_blob_id,
        mime_type: record.mime_type,
        ciphertext_bytes: record.ciphertext_bytes,
        manifest_revision: record.manifest_revision,
        key_wrapping_mode: Some(record.key_wrapping_mode),
        wk_version: record.wk_version,
    })
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::editor_runtime::{EditableDocumentContent, EditableDocumentFormat};
    use veil_lok_worker::{LokDocumentFormat, validate_ooxml_archive};

    #[test]
    fn folder_path_normalization_accepts_valid_and_rejects_traversal_and_reserved() {
        assert_eq!(normalize_target_folder_path("").unwrap(), "/");
        assert_eq!(normalize_target_folder_path("/").unwrap(), "/");
        assert_eq!(normalize_target_folder_path("  /  ").unwrap(), "/");
        assert_eq!(
            normalize_target_folder_path("/Finance/Q4/").unwrap(),
            "/Finance/Q4"
        );

        for bad in [
            "Finance",
            "/../etc",
            "/a/./b",
            "/a/../b",
            "/%2e%2e/secret",
            "/a//b",
            "/a\\b",
            "/.hidden",
            "/a:b",
            "/a\0b",
            "\n/",
            "/Finance\r\n",
            "\t/Finance",
            "/%20..",
            "/%20.hidden",
            "/%20",
            "/Finance/%20",
            "/res_workspace_manifest",
            "/__workspace_manifest__",
            "/manifest.vblob",
            "/Reports.",
            "/SpaceDot .",
            "/Finance/Reports.",
            "/Reports%2e",
            "/Reports%20.",
        ] {
            let err = normalize_target_folder_path(bad).unwrap_err();
            assert!(
                matches!(err, DesktopError::InvalidInput(_)),
                "expected folder path `{bad}` to be rejected with InvalidInput, got: {err:?}"
            );
            assert!(
                !err.to_string().contains("Reports") && !err.to_string().contains("SpaceDot"),
                "error message must never echo decrypted paths: {err}"
            );
        }

        // `join_folder_and_filename` enforces `MAX_TREE_DEPTH` (64 total segments matching
        // `veil_crypto::MAX_VIRTUAL_PATH_SEGMENTS`), rejecting 64-segment folder + filename (65).
        let depth_63_folder = format!(
            "/{}",
            (1..=63)
                .map(|i| format!("z{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let (_, _, joined_64) = join_folder_and_filename(&depth_63_folder, "Fits.docx").unwrap();
        assert_eq!(joined_64.trim_start_matches('/').split('/').count(), 64);

        let depth_64_folder = format!("{depth_63_folder}/z64");
        let err_65 = join_folder_and_filename(&depth_64_folder, "TooDeep.docx").unwrap_err();
        assert!(
            matches!(err_65, DesktopError::InvalidInput(_)),
            "expected 65-segment virtual path to fail pre-flight with InvalidInput, got: {err_65:?}"
        );
    }

    #[test]
    fn document_filename_validation_rejects_traversal_empty_stems_and_reserved() {
        assert_eq!(
            validate_document_filename("Report Q4.pdf").unwrap(),
            "Report Q4.pdf"
        );
        assert_eq!(validate_document_filename("notes").unwrap(), "notes");

        for bad in [
            "",
            "   ",
            ".",
            "..",
            ".docx",
            " .txt",
            "...",
            "notes.",
            ".hidden.txt",
            "a/b.txt",
            "a\\b.txt",
            "%2e%2e.txt",
            "a%2fb.txt",
            "a:b.txt",
            "bad\0name.txt",
            "bad\nname.txt",
            "\nreport.txt",
            "report.txt\r\n",
            "\treport.txt",
            "%20.docx",
            "%20",
            "%20..",
            "report.txt%20",
            "res_workspace_manifest",
            "RES_WORKSPACE_MANIFEST",
            "__workspace_manifest__",
            "manifest.vblob",
            ".veil-manifest",
        ] {
            assert!(
                validate_document_filename(bad).is_err(),
                "expected filename `{bad}` to be rejected"
            );
        }

        let too_long = format!("{}.txt", "a".repeat(MAX_DOCUMENT_SEGMENT_BYTES));
        assert!(validate_document_filename(&too_long).is_err());
    }

    #[test]
    fn office_filename_normalizes_extension_case_insensitively_and_rejects_empty_stems() {
        assert_eq!(
            normalize_office_filename("Q4 Budget", OfficeDocumentFormat::Xlsx).unwrap(),
            "Q4 Budget.xlsx"
        );
        assert_eq!(
            normalize_office_filename("Q4 Budget.xlsx", OfficeDocumentFormat::Xlsx).unwrap(),
            "Q4 Budget.xlsx"
        );
        assert_eq!(
            normalize_office_filename("Q4 Budget.XLSX", OfficeDocumentFormat::Xlsx).unwrap(),
            "Q4 Budget.xlsx"
        );
        assert_eq!(
            normalize_office_filename("Board Deck", OfficeDocumentFormat::Pptx).unwrap(),
            "Board Deck.pptx"
        );
        assert_eq!(
            normalize_office_filename("Spec.DOCX", OfficeDocumentFormat::Docx).unwrap(),
            "Spec.docx"
        );

        for bad in [
            "",
            "   ",
            ".docx",
            "  .DOCX ",
            "...",
            "../evil",
            "a/b",
            "a\\b",
            "\nQuarterly Memo",
            "Quarterly Memo\r\n",
            "\tQuarterly Memo",
            "%20.docx",
            "%20",
            "manifest.vblob",
            "res_workspace_manifest",
        ] {
            assert!(
                normalize_office_filename(bad, OfficeDocumentFormat::Docx).is_err(),
                "expected office title `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn office_filename_handles_multibyte_utf8_titles_without_char_boundary_panic() {
        let valid_titles = [
            "Étude",
            "Übung",
            "Prüfung",
            "日本語",
            "会议纪要",
            "Отчёт",
            "Q4 — Doc",
            "📄 Doc",
            "🎉🎉",
        ];
        let formats = [
            (OfficeDocumentFormat::Docx, "docx", "DOCX"),
            (OfficeDocumentFormat::Xlsx, "xlsx", "XLSX"),
            (OfficeDocumentFormat::Pptx, "pptx", "PPTX"),
        ];

        for title in valid_titles {
            for (fmt, lower_ext, upper_ext) in formats {
                let expected = format!("{title}.{lower_ext}");
                assert_eq!(
                    normalize_office_filename(title, fmt).unwrap(),
                    expected,
                    "title `{title}` without extension should append `.{lower_ext}`"
                );
                let with_upper = format!("{title}.{upper_ext}");
                assert_eq!(
                    normalize_office_filename(&with_upper, fmt).unwrap(),
                    expected,
                    "title `{with_upper}` should normalize extension to `.{lower_ext}`"
                );
            }
        }

        // Exact length boundary with multi-byte UTF-8:
        // "é".repeat(97) = 194 bytes + ".docx" (5 bytes) = 199 bytes <= 200 (accepted)
        let boundary_ok = "é".repeat(97);
        for (fmt, lower_ext, upper_ext) in formats {
            let expected = format!("{boundary_ok}.{lower_ext}");
            assert_eq!(
                normalize_office_filename(&boundary_ok, fmt).unwrap(),
                expected
            );
            assert_eq!(
                normalize_office_filename(&format!("{boundary_ok}.{upper_ext}"), fmt).unwrap(),
                expected
            );
        }

        // "é".repeat(98) = 196 bytes + ".docx" (5 bytes) = 201 bytes > 200 (rejected cleanly, no panic)
        let boundary_over = "é".repeat(98);
        for (fmt, _lower_ext, upper_ext) in formats {
            assert!(
                normalize_office_filename(&boundary_over, fmt).is_err(),
                "201-byte UTF-8 Office filename should return Err(InvalidInput), not panic"
            );
            assert!(
                normalize_office_filename(&format!("{boundary_over}.{upper_ext}"), fmt).is_err(),
                "201-byte UTF-8 Office filename with extension should return Err(InvalidInput)"
            );
        }
    }

    #[test]
    fn mime_inference_matches_office_and_common_upload_types() {
        assert_eq!(
            infer_document_mime_type("/Docs/Spec.docx"),
            OfficeDocumentFormat::Docx.mime_type()
        );
        assert_eq!(
            infer_document_mime_type("/Docs/Model.xlsx"),
            OfficeDocumentFormat::Xlsx.mime_type()
        );
        assert_eq!(
            infer_document_mime_type("/Docs/Deck.pptx"),
            OfficeDocumentFormat::Pptx.mime_type()
        );
        assert_eq!(
            infer_document_mime_type("/Docs/Report.pdf"),
            "application/pdf"
        );
        assert_eq!(infer_document_mime_type("/Docs/Photo.png"), "image/png");
        assert_eq!(
            infer_document_mime_type("/Docs/archive.bin"),
            "application/octet-stream"
        );
    }

    #[test]
    fn definitive_server_rejection_distinguishes_4xx_from_408_5xx_and_transport() {
        use veil_cli::CliError;

        assert!(
            CliError::Server {
                status: 400,
                code: "BAD_REQUEST".to_owned(),
                message: "bad".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            CliError::Server {
                status: 403,
                code: "FORBIDDEN".to_owned(),
                message: "denied".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            CliError::Server {
                status: 409,
                code: "CONFLICT".to_owned(),
                message: "exists".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            !CliError::Server {
                status: 408,
                code: "REQUEST_TIMEOUT".to_owned(),
                message: "timeout".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection(),
            "HTTP 408 Request Timeout is ambiguous and must preserve staged blobs"
        );
        assert!(
            !CliError::Server {
                status: 500,
                code: "INTERNAL".to_owned(),
                message: "boom".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            !CliError::Server {
                status: 503,
                code: "UNAVAILABLE".to_owned(),
                message: "retry".to_owned(),
                retry_after_seconds: Some(5),
            }
            .is_definitive_server_rejection()
        );
        assert!(
            !CliError::Transport("connection timed out".to_owned())
                .is_definitive_server_rejection()
        );
    }

    #[test]
    fn extract_host_filename_distinguishes_missing_name_from_non_utf8() {
        let root_err = extract_and_validate_host_filename(Path::new("/"))
            .err()
            .unwrap();
        assert_eq!(root_err.code, "invalid_filename");
        assert_eq!(root_err.reason, "File path is missing a file name.");

        let empty_err = extract_and_validate_host_filename(Path::new(""))
            .err()
            .unwrap();
        assert_eq!(empty_err.code, "invalid_filename");
        assert_eq!(empty_err.reason, "File path is missing a file name.");

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;
            let bad_utf8 = Path::new(OsStr::from_bytes(b"/tmp/\xff\xfe_bad.txt"));
            let utf8_err = extract_and_validate_host_filename(bad_utf8).err().unwrap();
            assert_eq!(utf8_err.code, "invalid_filename");
            assert_eq!(utf8_err.reason, "File name is not valid UTF-8.");
        }
    }

    #[test]
    fn blank_office_generators_produce_valid_ooxml_for_all_three_formats() {
        let docx = generate_blank_office_bytes(OfficeDocumentFormat::Docx).unwrap();
        validate_ooxml_archive(LokDocumentFormat::Docx, docx.as_slice()).unwrap();
        let parsed_docx = crate::editor_runtime::parse_document_bytes(
            EditableDocumentFormat::Docx,
            docx.as_slice(),
        )
        .unwrap();
        assert!(matches!(
            parsed_docx,
            EditableDocumentContent::Docx(ref d) if !d.paragraphs.is_empty()
        ));

        let xlsx = generate_blank_office_bytes(OfficeDocumentFormat::Xlsx).unwrap();
        validate_ooxml_archive(LokDocumentFormat::Xlsx, xlsx.as_slice()).unwrap();
        let parsed_xlsx = crate::editor_runtime::parse_document_bytes(
            EditableDocumentFormat::Xlsx,
            xlsx.as_slice(),
        )
        .unwrap();
        assert!(matches!(
            parsed_xlsx,
            EditableDocumentContent::Xlsx(ref wb)
                if wb.sheets.len() == 1 && wb.sheets[0].name == "Sheet1"
        ));

        let pptx = generate_blank_office_bytes(OfficeDocumentFormat::Pptx).unwrap();
        validate_ooxml_archive(LokDocumentFormat::Pptx, pptx.as_slice()).unwrap();
        let parsed_pptx = crate::editor_runtime::parse_document_bytes(
            EditableDocumentFormat::Pptx,
            pptx.as_slice(),
        )
        .unwrap();
        assert!(matches!(
            parsed_pptx,
            EditableDocumentContent::Pptx(ref deck) if deck.slides.len() == 1
        ));
    }

    #[test]
    fn nofollow_reader_rejects_directories_oversized_files_and_symlinks_without_leaking_paths() {
        let dir = tempfile::tempdir().unwrap();
        let secret_parent = dir.path().join("TopSecretHostDirectory");
        std::fs::create_dir_all(&secret_parent).unwrap();

        // 1. Directory rejected without host path leakage.
        let sub_dir = secret_parent.join("NotAFile");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let dir_err = read_regular_file_bounded_nofollow(&sub_dir, 1024)
            .err()
            .unwrap();
        assert_eq!(dir_err.code, "unsupported_file_type");
        assert_eq!(dir_err.filename, "NotAFile");
        assert!(!dir_err.reason.contains("TopSecretHostDirectory"));

        // 2. Oversized regular file rejected before reading full payload.
        let big_file = secret_parent.join("big.bin");
        std::fs::write(&big_file, vec![0x42u8; 2048]).unwrap();
        let big_err = read_regular_file_bounded_nofollow(&big_file, 1024)
            .err()
            .unwrap();
        assert_eq!(big_err.code, "file_too_large");
        assert_eq!(big_err.filename, "big.bin");
        assert!(!big_err.reason.contains("TopSecretHostDirectory"));

        // 3. Regular empty (0-byte) file accepted cleanly.
        let empty_file = secret_parent.join("empty.txt");
        std::fs::write(&empty_file, b"").unwrap();
        let empty_ok = read_regular_file_bounded_nofollow(&empty_file, 1024).unwrap();
        assert_eq!(empty_ok.filename, "empty.txt");
        assert!(empty_ok.plaintext.is_empty());

        // 4. Unix symlink rejected via O_NOFOLLOW without path leakage.
        #[cfg(unix)]
        {
            let target = secret_parent.join("real.txt");
            std::fs::write(&target, b"real content").unwrap();
            let link = secret_parent.join("symlink.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_err = read_regular_file_bounded_nofollow(&link, 1024)
                .err()
                .unwrap();
            assert_eq!(link_err.code, "unsupported_file_type");
            assert_eq!(link_err.filename, "symlink.txt");
            assert!(!link_err.reason.contains("TopSecretHostDirectory"));
        }
    }

    #[test]
    fn bidi_and_windows_reserved_device_names_are_rejected_across_validators() {
        let bidi_chars = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}',
        ];
        for ch in bidi_chars {
            let spoofed_file = format!("invoice_{ch}fdp.exe");
            assert!(
                validate_document_filename(&spoofed_file).is_err(),
                "expected Bidi/format char U+{:04X} to be rejected in filename",
                ch as u32
            );
            let spoofed_folder = format!("/Docs/{ch}Finance");
            assert!(
                normalize_target_folder_path(&spoofed_folder).is_err(),
                "expected Bidi/format char U+{:04X} to be rejected in folder",
                ch as u32
            );
            let spoofed_office = format!("Report{ch}Q4");
            for fmt in [
                OfficeDocumentFormat::Docx,
                OfficeDocumentFormat::Xlsx,
                OfficeDocumentFormat::Pptx,
            ] {
                assert!(
                    normalize_office_filename(&spoofed_office, fmt).is_err(),
                    "expected Bidi/format char U+{:04X} to be rejected in office title",
                    ch as u32
                );
            }
        }

        // Percent-encoded RLO (U+202E = %E2%80%AE) must also be rejected via decoded check.
        assert!(validate_document_filename("invoice%E2%80%AEfdp.exe").is_err());
        assert!(normalize_target_folder_path("/Docs/a%E2%80%AEb").is_err());
        assert!(normalize_office_filename("Memo%E2%80%AE", OfficeDocumentFormat::Docx).is_err());

        // Windows reserved device names (bare, extensions, mixed case, trailing space before dot, percent-encoded).
        let reserved_stems = [
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ];
        for stem in reserved_stems {
            for candidate in [
                stem.to_owned(),
                stem.to_ascii_lowercase(),
                format!("{stem}.txt"),
                format!("{}.docx", stem.to_ascii_lowercase()),
                format!("{stem}.tar.gz"),
                format!("{stem} .txt"),
            ] {
                assert!(
                    validate_document_filename(&candidate).is_err(),
                    "expected Windows reserved filename `{candidate}` to be rejected"
                );
                assert!(
                    normalize_target_folder_path(&format!("/{candidate}")).is_err(),
                    "expected Windows reserved folder `/{candidate}` to be rejected"
                );
            }
            for fmt in [
                OfficeDocumentFormat::Docx,
                OfficeDocumentFormat::Xlsx,
                OfficeDocumentFormat::Pptx,
            ] {
                assert!(
                    normalize_office_filename(stem, fmt).is_err(),
                    "expected Windows reserved office title `{stem}` to be rejected"
                );
                assert!(
                    normalize_office_filename(&format!("{stem}.{}", fmt.extension()), fmt).is_err(),
                    "expected Windows reserved office title `{stem}.{}` to be rejected",
                    fmt.extension()
                );
            }
        }
        assert!(validate_document_filename("%43%4F%4E.txt").is_err());
        assert!(normalize_office_filename("%4E%55%4C", OfficeDocumentFormat::Xlsx).is_err());

        // Non-reserved lookalikes remain valid.
        for valid in ["console.txt", "COM0.txt", "LPT0.pdf", "aux_notes.docx"] {
            assert_eq!(validate_document_filename(valid).unwrap(), valid);
        }
        assert_eq!(
            normalize_office_filename("Console Notes", OfficeDocumentFormat::Docx).unwrap(),
            "Console Notes.docx"
        );
    }

    #[test]
    fn sanitize_basename_strips_bidi_and_truncates_on_utf8_byte_boundary() {
        let spoofed = Path::new("/secret/dir/invoice_\u{202E}fdp.\u{2066}exe\u{FEFF}");
        assert_eq!(sanitize_basename_for_ipc(spoofed), "invoice_fdp.exe");

        let only_bidi = Path::new("/secret/dir/\u{202E}\u{200F}\u{FEFF}");
        assert_eq!(sanitize_basename_for_ipc(only_bidi), "(unnamed file)");

        // 120 copies of 'é' = 240 UTF-8 bytes -> must truncate cleanly to <= 200 UTF-8 bytes.
        let long_utf8_name = "é".repeat(120);
        let long_path = PathBuf::from("/secret/dir").join(&long_utf8_name);
        let sanitized = sanitize_basename_for_ipc(&long_path);
        assert!(sanitized.len() <= MAX_DOCUMENT_SEGMENT_BYTES);
        assert_eq!(sanitized.len(), 200);
        assert_eq!(sanitized.chars().count(), 100);

        // 3-byte UTF-8 chars ('中', 3 bytes each): 66 * 3 = 198 bytes <= 200 (never panics or splits char).
        let long_cjk = "中".repeat(90);
        let cjk_sanitized = sanitize_basename_for_ipc(Path::new(&long_cjk));
        assert!(cjk_sanitized.len() <= MAX_DOCUMENT_SEGMENT_BYTES);
        assert_eq!(cjk_sanitized.len(), 198);
        assert_eq!(cjk_sanitized.chars().count(), 66);
    }

    #[test]
    fn nofollow_reader_handles_multimegabyte_file_via_fixed_chunk_secret_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("large_dataset.bin");
        // 1.5 MiB (> 1 MiB old prealloc cap and spans 24 fixed 64 KiB chunks).
        let payload_len = 1_572_864usize;
        let expected: Vec<u8> = (0..payload_len)
            .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(7)) & 0xFF).unwrap())
            .collect();
        std::fs::write(&file_path, &expected).unwrap();

        let read =
            read_regular_file_bounded_nofollow(&file_path, MAX_UPLOAD_PLAINTEXT_BYTES).unwrap();
        assert_eq!(read.filename, "large_dataset.bin");
        assert_eq!(read.plaintext.len(), payload_len);
        assert_eq!(read.plaintext.as_slice(), expected.as_slice());
        assert_eq!(read.plaintext.policy(), MemoryLockPolicy::NoLock);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn final_file_read_failure_enforces_post_read_continuity_and_purges_session() {
        use std::net::{Ipv4Addr, SocketAddr};
        use tokio::net::TcpListener;
        use veil_crypto::KdfParams;
        use veil_server::{
            AppState, Argon2Config, Clock as _, InMemoryAuditStore, InMemoryIdentityStore,
            InMemoryKeyVaultStore, InMemoryPolicyStore, SecretBytes32, SecretString, ServerConfig,
            TestClock, build_router,
        };
        use veil_storage::InMemoryBlobStore;

        let clock = Arc::new(TestClock::new(chrono::Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "4e".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x4e; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(SecretString::new("unit-bootstrap-176".to_owned()));
        let server_state = AppState::with_stores(
            Arc::new(cfg),
            Arc::new(InMemoryIdentityStore::new()),
            Arc::new(InMemoryPolicyStore::new()),
            Arc::new(InMemoryKeyVaultStore::new()),
            Arc::new(InMemoryAuditStore::new()),
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, build_router(server_state))
                .await
                .unwrap();
        });
        let server_url = format!("http://{addr}");

        let http = reqwest::Client::new();
        let email = "continuity-unit@veil.example";
        let password = "UnitPassword!2026#Continuity";
        let reg = http
            .post(format!("{server_url}/v1/auth/register"))
            .json(&serde_json::json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg.status(), reqwest::StatusCode::CREATED);

        let desktop_dir = tempfile::tempdir().unwrap();
        let clock_for_cli = Arc::clone(&clock);
        let cli_clock: veil_cli::CliClock = Arc::new(move || clock_for_cli.now());
        let state = Arc::new(
            DesktopAppState::with_clock(
                crate::DesktopRuntimeConfig {
                    server_url: server_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: desktop_dir.path().to_path_buf(),
                    sync_root: None,
                    storage_backend: crate::StorageBackendConfig::NextcloudLocal {
                        sync_root: None,
                    },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::Required,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                cli_clock,
            )
            .unwrap()
            .with_storage_backend(Arc::new(InMemoryBlobStore::new())),
        );

        let login_dto = state
            .login(crate::ipc::LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password.to_owned()),
                totp_code: None,
            })
            .await
            .unwrap();
        let session_id = login_dto.session_id.unwrap();

        let op_registry = PurgeRegistry::new();
        let purge_guard = ScopedPurgeGuard::new(op_registry.clone());
        let initial_display_guard = state
            .current_display_protection_manager_and_epoch()
            .unwrap();
        let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
            state
                .clone_non_expired_authenticated_session(Some(session_id), &op_registry)
                .unwrap();

        // Enroll & verify TOTP step-up so pre-read `verify_continuity` passes.
        let enroll_json: serde_json::Value = http
            .post(format!("{server_url}/v1/auth/totp/enroll"))
            .bearer_auth(session_handle.with_lock(|s| s.access_token.expose_secret().to_owned()))
            .json(&serde_json::json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll_json["secret_base32"].as_str().unwrap().to_owned();
        let secret_bytes = totp_rs::Secret::Encoded(totp_secret).to_bytes().unwrap();
        let totp = totp_rs::TOTP::new_unchecked(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            Some("Veil".to_owned()),
            email.to_owned(),
        );
        let code = totp.generate(u64::try_from(clock.now().timestamp()).unwrap());
        let confirm = http
            .post(format!("{server_url}/v1/auth/totp/confirm"))
            .bearer_auth(session_handle.with_lock(|s| s.access_token.expose_secret().to_owned()))
            .json(&serde_json::json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm.status(), reqwest::StatusCode::OK);
        clock.advance_secs(35);
        let fresh_code = totp.generate(u64::try_from(clock.now().timestamp()).unwrap());
        state
            .verify_totp(crate::ipc::VerifyTotpRequest {
                code: SecretText::new(fresh_code),
            })
            .await
            .unwrap();

        let core_ws_id = WorkspaceId::new(format!("ws_{}", Uuid::new_v4())).unwrap();
        let storage_ws_id = core_ws_id.to_storage_id().unwrap();
        let crypto_ws_id = core_ws_id.to_crypto_id().unwrap();
        let device_id = DeviceId::new("dev_unit_continuity").unwrap();
        let session_probe = session_handle.clone();
        let test_kp = veil_cli::UnlockedDeviceKeypair::Classical(
            veil_crypto::ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        );
        let test_kp_handle = op_registry.register_secret(test_kp);
        let kp_probe = test_kp_handle.clone();
        let dummy_env = veil_cli::WrappedKeyEnvelopeDto {
            envelope_id: Uuid::new_v4(),
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: veil_cli::WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            recipient_user_id: "usr_unit".to_owned(),
            recipient_device_id: device_id.as_str().to_owned(),
            key_version: 1,
            wrap_algorithm: "x25519-aes256gcm".to_owned(),
            payload_cipher_suite: "aes-256-gcm".to_owned(),
            ephemeral_public_key_b64: String::new(),
            kem_ciphertext_b64: None,
            nonce_b64: String::new(),
            wrapped_key_ciphertext_b64: String::new(),
            integrity_tag_b64: String::new(),
            aad_context_b64: String::new(),
            status: "active".to_owned(),
            created_at: clock.now(),
            revoked_at: None,
        };
        let manifest_blob_name = OpaqueBlobName::random();
        let dummy_manifest_retrieved = veil_cli::KeyEnvelopeAccessResponseDto {
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: veil_cli::WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            current_blob_id: manifest_blob_name.as_str().to_owned(),
            current_key_version: 1,
            user_id: "usr_unit".to_owned(),
            device_id: device_id.as_str().to_owned(),
            totp_verified: true,
            totp_verified_at: clock.now(),
            envelopes: vec![dummy_env.clone()],
            workspace_wrapped_dek: None,
            current_wk_version: Some(1),
            wkek_epoch_status: Some("active".to_owned()),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            capability_claim: veil_cli::SignedCapabilityClaimDto {
                claims: veil_cli::CapabilityClaimsDto {
                    claim_id: Uuid::new_v4(),
                    user_id: "usr_unit".to_owned(),
                    device_id: device_id.as_str().to_owned(),
                    workspace_id: core_ws_id.as_str().to_owned(),
                    resource_id: veil_cli::WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
                    key_version: 1,
                    access_mode: CapabilityAccessMode::Editable,
                    watermark_required: false,
                    watermark_label: None,
                    issued_at: clock.now(),
                    expires_at: clock.now() + chrono::Duration::minutes(5),
                    retrieval_nonce: Some("nonce_unit".to_owned()),
                    server_key_id: "cap_unit".to_owned(),
                    current_blob_id: Some(manifest_blob_name.as_str().to_owned()),
                    current_blob_sha256_hex: None,
                    current_revision: None,
                },
                signature_algorithm: "ed25519".to_owned(),
                signature_b64: String::new(),
            },
            active_recipient_user_ids: Vec::new(),
            all_active_envelopes_pq_hybrid: None,
            wkek_commitment: None,
            current_blob_sha256_hex: None,
            prev_blob_sha256_hex: None,
            current_revision: None,
            commitment_signature_algorithm: None,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_b64: None,
            commitment_pq_signature_b64: None,
        };
        let mctx = UnlockedManifestContext {
            core_ws_id: core_ws_id.clone(),
            device_id: device_id.clone(),
            manifest_envelope: dummy_env,
            wk_version: 1,
            manifest_addr: BlobAddress::new(
                storage_ws_id.clone(),
                BlobId::new(manifest_blob_name.as_str()).unwrap(),
            ),
            manifest_cipher: CipherSuite::Aes256Gcm,
            strict_pq_posture: false,
            signed_mode: false,
            verified_authority: None,
            verified_head_commitment: None,
            manifest_retrieved: dummy_manifest_retrieved,
        };
        let resolved_keypair = ResolvedDeviceKeypair::from_test_handle(test_kp_handle, true);
        let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());
        let prepared = PreparedWorkspaceCreateSession {
            op_registry,
            _purge_guard: purge_guard,
            core_ws_id,
            storage_ws_id,
            crypto_ws_id,
            cipher_suite: CipherSuite::Aes256Gcm,
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard,
            session_handle,
            caller_user_id: "usr_unit".to_owned(),
            device_id,
            dpop_api,
            resolved_keypair,
            signer_coords: None,
            mctx,
            manifest_needs_refresh: false,
            backend: Arc::new(InMemoryBlobStore::new()),
            use_restricted: false,
            recipients: Vec::new(),
            surviving_collaborators: BTreeSet::new(),
        };

        // Simulate the session locking WHILE the final (only) file fails to read on disk.
        let state_for_reader = Arc::clone(&state);
        let err = upload_paths_with_prepared_session_with_reader(
            &state,
            prepared,
            "/".to_owned(),
            vec![PathBuf::from("/tmp/missing_final_file.txt")],
            MAX_UPLOAD_PLAINTEXT_BYTES,
            Arc::new(move |_path: &Path, _limit: usize| {
                let _ = state_for_reader.lock_session();
                Err(FileReadFailure {
                    filename: "missing_final_file.txt".to_owned(),
                    code: "file_not_found",
                    reason: "Selected file could not be found.",
                })
            }),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, DesktopError::SessionLocked(_)),
            "expected SessionLocked even when the final file failed to read, got: {err:?}"
        );
        assert!(session_probe.is_purged());
        assert!(kp_probe.is_purged());

        server_handle.abort();
    }

    #[test]
    fn definitive_server_rejection_excludes_408_and_429_rate_limit() {
        use veil_cli::CliError;

        assert!(
            !CliError::Server {
                status: 429,
                code: "RATE_LIMITED".to_owned(),
                message: "too many requests".to_owned(),
                retry_after_seconds: Some(5),
            }
            .is_definitive_server_rejection()
        );
        assert!(
            !CliError::Server {
                status: 408,
                code: "REQUEST_TIMEOUT".to_owned(),
                message: "request timed out".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            !CliError::Server {
                status: 503,
                code: "SERVICE_UNAVAILABLE".to_owned(),
                message: "upstream unavailable".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            CliError::Server {
                status: 409,
                code: "WKEK_EPOCH_STALE".to_owned(),
                message: "stale workspace key".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
        assert!(
            CliError::Server {
                status: 403,
                code: "CAPABILITY_DENIED".to_owned(),
                message: "forbidden".to_owned(),
                retry_after_seconds: None,
            }
            .is_definitive_server_rejection()
        );
    }

    #[test]
    fn join_folder_and_filename_enforces_max_virtual_path_bytes() {
        let segment = "a".repeat(180);
        let deep_folder = format!("/{}", vec![segment.as_str(); 22].join("/"));
        assert!(deep_folder.len() < veil_crypto::MAX_VIRTUAL_PATH_BYTES);
        let leaf = format!("{}.txt", "b".repeat(160));
        assert!(deep_folder.len() + 1 + leaf.len() > veil_crypto::MAX_VIRTUAL_PATH_BYTES);

        let err = join_folder_and_filename(&deep_folder, &leaf).unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for path exceeding MAX_VIRTUAL_PATH_BYTES, got {err:?}"
        );
    }
}
