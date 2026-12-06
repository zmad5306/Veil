//! View-only document rendering IPC bridge, magic-byte format verification,
//! managed viewer session tracking, and zero-write purge lifecycle (`#40`, `#41`).
//!
//! # Zero-Knowledge & DLP Boundary (HLR §6, §7)
//! - Strictly supports view-only formats `.pdf`, `.png`, `.jpg`/`.jpeg`, and `.webp`
//!   (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`).
//! - Validates BOTH file extension / decrypted `DocumentMetadata::mime_hint` AND
//!   actual payload magic bytes (`%PDF-`, PNG signature + `IHDR`, JPEG SOI + marker,
//!   WebP `RIFF....WEBP` + VP8/VP8L/VP8X) before streaming bytes over IPC.
//! - Transfers decrypted payloads strictly as raw binary bytes via
//!   [`tauri::ipc::Response`] (`InvokeResponseBody::Raw(Vec<u8>)`) — NEVER Base64
//!   or JSON, NEVER written to temporary files or browser cache, and NEVER cached
//!   inside [`ViewerState`].
//! - Source plaintexts stay swap-pinned inside [`DesktopAppState`]'s
//!   `SharedSecretHandle<ZeroizingPlaintext>` tracked by per-document
//!   [`veil_crypto::PurgeRegistry`]. Staging reads use [`zeroize::Zeroizing<Vec<u8>>`]
//!   which is scrubbed immediately on error or right after handing the owned raw
//!   frame `Vec<u8>` to [`tauri::ipc::Response::new`].
//! - [`ViewerState`] hooks into [`DesktopAppState::session_purge_registry`] so
//!   lock, logout, workspace switch, window close, and application exit
//!   deterministically clear all active viewer session records.
//! - Closing a view-only document invokes [`DesktopAppState::close_document_session`]
//!   (`PurgeRegistry::on_file_close()`) with ZERO filesystem writes and ZERO
//!   `StorageBackend` put/delete/sync operations.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::CapabilityAccessMode;
use zeroize::Zeroizing;

use crate::error::DesktopError;
use crate::state::DesktopAppState;

/// Hard upper bound (128 MiB) on view-only binary IPC payload transfer to prevent
/// unbounded `WebView` memory exhaustion from malformed blobs.
pub const MAX_VIEW_ONLY_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Strictly supported view-only document formats rendered inside the hardened `WebView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewOnlyFormat {
    /// Portable Document Format (`.pdf`) rendered via bundled offline PDF.js onto `<canvas>`.
    Pdf,
    /// Portable Network Graphics (`.png`) rendered via WebGL2 / `Canvas2D` pipeline.
    Png,
    /// JPEG image (`.jpg` / `.jpeg`) rendered via WebGL2 / `Canvas2D` pipeline.
    Jpeg,
    /// WebP image (`.webp`) rendered via WebGL2 / `Canvas2D` pipeline.
    Webp,
    /// Collectives-compatible UTF-8 Markdown (`.md` / `.markdown`) rendered strictly read-only.
    Markdown,
}

impl ViewOnlyFormat {
    /// Canonical IANA MIME type for this verified view-only format.
    #[must_use]
    pub const fn canonical_mime(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Markdown => "text/markdown",
        }
    }

    /// Renderer pipeline identifier consumed by the `WebView` secure viewer.
    #[must_use]
    pub const fn renderer_kind(self) -> &'static str {
        match self {
            Self::Pdf => "pdfjs_canvas",
            Self::Png | Self::Jpeg | Self::Webp => "webgl_canvas",
            Self::Markdown => "markdown_wiki",
        }
    }

    /// Parses a file extension (without leading dot, case-insensitive) into a supported format.
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.trim().to_ascii_lowercase().as_str() {
            "pdf" => Some(Self::Pdf),
            "png" => Some(Self::Png),
            "jpg" | "jpeg" => Some(Self::Jpeg),
            "webp" => Some(Self::Webp),
            "md" | "markdown" => Some(Self::Markdown),
            _ => None,
        }
    }

    /// Parses a MIME type hint (ignoring optional `;parameters`) into a supported format.
    #[must_use]
    pub fn from_mime_hint(mime_hint: &str) -> Option<Self> {
        let base = mime_hint
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match base.as_str() {
            "application/pdf" => Some(Self::Pdf),
            "image/png" => Some(Self::Png),
            "image/jpeg" | "image/jpg" => Some(Self::Jpeg),
            "image/webp" => Some(Self::Webp),
            "text/markdown" | "text/x-markdown" => Some(Self::Markdown),
            _ => None,
        }
    }
}

/// Extracts the final extension from a virtual path or filename, rejecting control chars and
/// empty-stem/dot-only dotfiles (e.g. `.pdf`, `.md`, `..md`).
fn extract_extension(name_or_path: &str) -> Option<&str> {
    if name_or_path.chars().any(char::is_control) {
        return None;
    }
    let basename = name_or_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name_or_path)
        .trim();
    let (stem, ext) = basename.rsplit_once('.')?;
    if stem
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
        || ext.is_empty()
    {
        None
    } else {
        Some(ext)
    }
}

/// Validates decrypted filename, virtual path, and MIME hint against the strict
/// view-only format allowlist (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`, `.md`, `.markdown`).
pub fn validate_view_only_metadata(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
) -> Result<ViewOnlyFormat, DesktopError> {
    let filename_ext = extract_extension(original_filename).ok_or_else(|| {
        DesktopError::InvalidInput(
            "view-only renderer requires a supported file extension (.pdf, .png, .jpg, .webp, .md, .markdown)"
                .to_owned(),
        )
    })?;
    let filename_format = ViewOnlyFormat::from_extension(filename_ext).ok_or_else(|| {
        DesktopError::InvalidInput(format!(
            "unsupported view-only file extension `.{filename_ext}`; allowed: .pdf, .png, .jpg, .webp, .md, .markdown"
        ))
    })?;

    if virtual_path.chars().any(char::is_control) {
        return Err(DesktopError::InvalidInput(
            "view-only virtual path cannot contain control characters".to_owned(),
        ));
    }

    if !virtual_path.trim().is_empty() {
        let path_ext = extract_extension(virtual_path).ok_or_else(|| {
            DesktopError::InvalidInput(
                "view-only virtual path must have a valid supported file extension".to_owned(),
            )
        })?;
        let path_format = ViewOnlyFormat::from_extension(path_ext).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "unsupported view-only virtual path extension `.{path_ext}`"
            ))
        })?;
        if path_format != filename_format {
            return Err(DesktopError::InvalidInput(
                "virtual path extension does not match original filename format".to_owned(),
            ));
        }
    }

    let base_mime = mime_hint
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let mime_format = if filename_format == ViewOnlyFormat::Markdown
        && matches!(
            base_mime.as_str(),
            "text/markdown" | "text/x-markdown" | "text/plain" | "application/octet-stream"
        ) {
        ViewOnlyFormat::Markdown
    } else {
        ViewOnlyFormat::from_mime_hint(mime_hint).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "unsupported view-only MIME type `{mime_hint}`; allowed: application/pdf, image/png, image/jpeg, image/webp, text/markdown"
            ))
        })?
    };

    if mime_format != filename_format {
        return Err(DesktopError::InvalidInput(format!(
            "MIME type `{mime_hint}` conflicts with file extension `.{filename_ext}`"
        )));
    }

    Ok(filename_format)
}

/// Inspects raw decrypted payload header bytes to determine the true binary format.
///
/// Rejects empty, truncated, HTML/SVG/text/OOXML, or spoofed payloads.
pub fn detect_magic_format(bytes: &[u8]) -> Result<ViewOnlyFormat, DesktopError> {
    if bytes.is_empty() {
        return Err(DesktopError::InvalidInput(
            "view-only payload is empty".to_owned(),
        ));
    }

    // PDF: `%PDF-X.Y` (ISO 32000 header, minimum 8 bytes).
    if bytes.len() >= 8
        && bytes.starts_with(b"%PDF-")
        && bytes[5].is_ascii_digit()
        && bytes[6] == b'.'
        && bytes[7].is_ascii_digit()
    {
        return Ok(ViewOnlyFormat::Pdf);
    }

    // PNG: 8-byte PNG signature followed immediately by 4-byte length + `IHDR` chunk type.
    if bytes.len() >= 16 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        return Ok(ViewOnlyFormat::Png);
    }

    // JPEG: SOI (`FF D8`) + start of first marker (`FF <non-zero, non-FF marker>`).
    if bytes.len() >= 4
        && bytes[0] == 0xFF
        && bytes[1] == 0xD8
        && bytes[2] == 0xFF
        && bytes[3] != 0x00
        && bytes[3] != 0xFF
    {
        return Ok(ViewOnlyFormat::Jpeg);
    }

    // WebP: `RIFF` + 4-byte LE size + `WEBP` + known bitstream chunk (`VP8 `, `VP8L`, `VP8X`).
    if bytes.len() >= 16
        && &bytes[0..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
        && matches!(&bytes[12..16], b"VP8 " | b"VP8L" | b"VP8X")
    {
        return Ok(ViewOnlyFormat::Webp);
    }

    Err(DesktopError::InvalidInput(
        "payload magic bytes do not match a valid .pdf, .png, .jpg, or .webp binary header"
            .to_owned(),
    ))
}

/// Enforces size bounds (`max_bytes`), extension/MIME agreement, and binary magic-byte
/// verification before any decrypted payload may cross the raw binary view-only IPC channel.
pub fn validate_view_only_payload_with_limit(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ViewOnlyFormat, DesktopError> {
    if bytes.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "view-only payload exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }

    let meta_format = validate_view_only_metadata(virtual_path, original_filename, mime_hint)?;
    if meta_format == ViewOnlyFormat::Markdown {
        let md_max = max_bytes.min(crate::editor_runtime::DEFAULT_MAX_EDITOR_DOCUMENT_BYTES);
        if bytes.len() > md_max {
            return Err(DesktopError::InvalidInput(format!(
                "view-only markdown payload exceeds maximum allowed size of {md_max} bytes"
            )));
        }
        if bytes.contains(&0) {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload cannot contain NUL bytes".to_owned(),
            ));
        }
        if std::str::from_utf8(bytes).is_err() {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload is not valid UTF-8".to_owned(),
            ));
        }
        if detect_magic_format(bytes).is_ok() {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload cannot start with a binary document magic header"
                    .to_owned(),
            ));
        }
        return Ok(ViewOnlyFormat::Markdown);
    }

    let magic_format = detect_magic_format(bytes)?;
    if meta_format != magic_format {
        return Err(DesktopError::InvalidInput(format!(
            "payload magic bytes ({}) do not match declared document format ({})",
            magic_format.canonical_mime(),
            meta_format.canonical_mime(),
        )));
    }

    Ok(magic_format)
}

/// Enforces [`MAX_VIEW_ONLY_PAYLOAD_BYTES`], extension/MIME agreement, and binary
/// magic-byte verification before any decrypted payload may cross the raw binary
/// view-only IPC channel.
pub fn validate_view_only_payload(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
    bytes: &[u8],
) -> Result<ViewOnlyFormat, DesktopError> {
    validate_view_only_payload_with_limit(
        virtual_path,
        original_filename,
        mime_hint,
        bytes,
        MAX_VIEW_ONLY_PAYLOAD_BYTES,
    )
}

// ---------------------------------------------------------------------------
// IPC DTOs
// ---------------------------------------------------------------------------

/// Request identifying an open Rust-side document session for view-only operations.
#[derive(Debug, Clone, Deserialize)]
pub struct ViewOnlyDocumentRequest {
    /// Unique Rust-side document session identifier from `open_document_session`.
    pub document_session_id: Uuid,
    /// Optional expected active desktop authentication session ID for continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

/// Enforced view-only Data Leak Prevention (DLP) policy exported to the `WebView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ViewOnlyDlpPolicyDto {
    /// Blocks `Ctrl/Cmd+S` save shortcuts.
    pub block_save: bool,
    /// Blocks `Ctrl/Cmd+P`, `window.print()`, `beforeprint`, and `@media print`.
    pub block_print: bool,
    /// Blocks right-click / keyboard context menus.
    pub block_context_menu: bool,
    /// Blocks clipboard copy/cut events and shortcuts.
    pub block_clipboard: bool,
    /// Blocks drag-and-drop exfiltration of canvas or text elements.
    pub block_drag_drop: bool,
    /// Blocks text selection inside the viewer stage.
    pub block_selection: bool,
    /// True in production/release builds (`!cfg!(debug_assertions)`), disabling `WebView` `DevTools`.
    pub devtools_disabled: bool,
    /// Mandates immediate `Uint8Array.fill(0)` + canvas/WebGL clear + Rust zeroization on close.
    pub zeroize_on_close: bool,
    /// Guarantees closing a view-only session performs zero filesystem or storage writes.
    pub zero_disk_writes: bool,
}

impl ViewOnlyDlpPolicyDto {
    /// Returns the active DLP policy for the current build profile.
    #[must_use]
    pub const fn for_current_build() -> Self {
        Self::for_profile(cfg!(debug_assertions))
    }

    /// Deterministic constructor parameterized by `is_debug_build` for testing both
    /// debug and production/release `DevTools` enforcement policies.
    #[must_use]
    pub const fn for_profile(is_debug_build: bool) -> Self {
        Self {
            block_save: true,
            block_print: true,
            block_context_menu: true,
            block_clipboard: true,
            block_drag_drop: true,
            block_selection: true,
            devtools_disabled: !is_debug_build,
            zeroize_on_close: true,
            zero_disk_writes: true,
        }
    }
}

/// Non-secret verified descriptor returned before transferring raw binary payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewOnlyDocumentDescriptorDto {
    /// Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Decrypted display filename.
    pub display_name: String,
    /// Decrypted virtual document path.
    pub virtual_path: String,
    /// Verified canonical MIME type (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`).
    pub mime_type: String,
    /// Verified view-only format enum.
    pub format: ViewOnlyFormat,
    /// Target `WebView` rendering pipeline (`pdfjs_canvas` or `webgl_canvas`).
    pub renderer_kind: String,
    /// Exact plaintext length in bytes.
    pub byte_length: u64,
    /// Lowercase hex SHA-256 digest of the decrypted plaintext.
    pub plaintext_sha256: String,
    /// Verified server capability access mode (`view_only` or `editable`).
    pub access_mode: CapabilityAccessMode,
    /// Whether dynamic watermarking is mandated by policy.
    pub watermark_required: bool,
    /// Optional policy watermark label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Active view-only DLP lockdown policy.
    pub dlp_policy: ViewOnlyDlpPolicyDto,
}

/// Structured confirmation returned after closing and scrubbing a view-only document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CloseViewOnlyDocumentResponseDto {
    /// Closed Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Always `true` when the Rust document session was closed and zeroized.
    pub closed: bool,
    /// Whether an active [`ViewerState`] record was cleared for this document.
    pub viewer_session_cleared: bool,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed on close.
    pub purged_targets: usize,
    /// Remaining open Rust-side document sessions in [`DesktopAppState`].
    pub remaining_open_sessions: usize,
    /// Remaining tracked view-only render sessions in [`ViewerState`].
    pub remaining_viewer_sessions: usize,
    /// Confirms zero filesystem writes occurred during view-only closure.
    pub zero_filesystem_writes: bool,
    /// Confirms zero `StorageBackend` put/delete/sync events occurred during view-only closure.
    pub zero_storage_sync_events: bool,
}

// ---------------------------------------------------------------------------
// Managed ViewerState (Metadata Only — ZERO Plaintext Cached)
// ---------------------------------------------------------------------------

/// Non-secret metadata tracking an active `WebView` render session.
///
/// Plaintext bytes are NEVER stored in [`ActiveViewerSession`] or [`ViewerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveViewerSession {
    /// Associated Rust document session identifier.
    pub document_session_id: Uuid,
    /// Authenticated desktop session identifier that opened this view.
    pub auth_session_id: Uuid,
    /// Verified view-only document format.
    pub format: ViewOnlyFormat,
    /// Verified canonical MIME type.
    pub mime_type: String,
    /// Exact decrypted byte length.
    pub byte_length: u64,
    /// Number of raw binary IPC payload deliveries served for this session.
    pub payload_fetches: u64,
    /// Timestamp when the view-only session was registered.
    pub opened_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct ViewerStateInner {
    sessions: BTreeMap<Uuid, ActiveViewerSession>,
    total_purges: u64,
    total_cleared_entries: usize,
}

/// Tauri-managed registry of active view-only rendering sessions.
///
/// Holds ONLY non-secret session metadata & audit counters (never plaintext bytes)
/// and registers a [`veil_crypto::PurgeRegistry`] hook so lock, logout, workspace
/// switch, window close, and app exit automatically clear all tracked viewer records.
#[derive(Debug, Default)]
pub struct ViewerState {
    inner: Mutex<ViewerStateInner>,
}

impl ViewerState {
    /// Creates an empty [`ViewerState`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or refreshes a verified view-only session record.
    pub fn register_or_refresh(&self, record: ActiveViewerSession) {
        let mut inner = lock_unpoisoned(&self.inner);
        if let Some(existing) = inner.sessions.get_mut(&record.document_session_id) {
            existing.auth_session_id = record.auth_session_id;
            existing.format = record.format;
            existing.mime_type = record.mime_type;
            existing.byte_length = record.byte_length;
        } else {
            inner.sessions.insert(record.document_session_id, record);
        }
    }

    /// Records a verified raw binary payload fetch against an active viewer session.
    pub fn record_payload_fetch(
        &self,
        document_session_id: Uuid,
        auth_session_id: Uuid,
        format: ViewOnlyFormat,
        byte_length: u64,
        now: DateTime<Utc>,
    ) {
        let mut inner = lock_unpoisoned(&self.inner);
        let entry = inner
            .sessions
            .entry(document_session_id)
            .or_insert_with(|| ActiveViewerSession {
                document_session_id,
                auth_session_id,
                format,
                mime_type: format.canonical_mime().to_owned(),
                byte_length,
                payload_fetches: 0,
                opened_at: now,
            });
        entry.auth_session_id = auth_session_id;
        entry.format = format;
        format.canonical_mime().clone_into(&mut entry.mime_type);
        entry.byte_length = byte_length;
        entry.payload_fetches = entry.payload_fetches.saturating_add(1);
    }

    /// Removes a single viewer session record, returning `(was_present, remaining_count)`.
    #[must_use]
    pub fn remove_session(&self, document_session_id: Uuid) -> (bool, usize) {
        let mut inner = lock_unpoisoned(&self.inner);
        let was_present = inner.sessions.remove(&document_session_id).is_some();
        if was_present {
            inner.total_cleared_entries = inner.total_cleared_entries.saturating_add(1);
        }
        (was_present, inner.sessions.len())
    }

    /// Clears all tracked viewer sessions (invoked by `PurgeRegistry` lifecycle hooks).
    #[must_use]
    pub fn clear_all(&self) -> usize {
        let mut inner = lock_unpoisoned(&self.inner);
        let cleared = inner.sessions.len();
        inner.sessions.clear();
        inner.total_purges = inner.total_purges.saturating_add(1);
        inner.total_cleared_entries = inner.total_cleared_entries.saturating_add(cleared);
        cleared
    }

    /// Returns the number of currently tracked active view-only sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        lock_unpoisoned(&self.inner).sessions.len()
    }

    /// Returns `true` if `document_session_id` is currently tracked in [`ViewerState`].
    #[must_use]
    pub fn contains(&self, document_session_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .sessions
            .contains_key(&document_session_id)
    }

    /// Returns the cumulative number of `PurgeRegistry` purge hook invocations observed.
    #[must_use]
    pub fn total_purge_events(&self) -> u64 {
        lock_unpoisoned(&self.inner).total_purges
    }

    /// Returns a snapshot of an active viewer session record, if present.
    #[must_use]
    pub fn get_session(&self, document_session_id: Uuid) -> Option<ActiveViewerSession> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&document_session_id)
            .cloned()
    }
}

/// Registers lifecycle purge hooks on `state` so lock, logout, window close,
/// application exit, and display-capture protection loss automatically clear
/// all [`ViewerState`] records.
pub fn attach_viewer_purge_hook(state: &DesktopAppState, viewer: &Arc<ViewerState>) -> u64 {
    let weak_viewer = Arc::downgrade(viewer);
    state.register_document_close_hook(move |doc_id| {
        if let Some(v) = weak_viewer.upgrade() {
            let (was_present, _) = v.remove_session(doc_id);
            if was_present {
                tracing::debug!(
                    document_session_id = %doc_id,
                    "cleared view-only viewer session record via per-document close hook"
                );
                return 1;
            }
        }
        0
    });

    let viewer_for_display_loss = Arc::clone(viewer);
    state.register_document_loss_hook(move || {
        let cleared = viewer_for_display_loss.clear_all();
        tracing::debug!(
            cleared_viewer_sessions = cleared,
            "cleared view-only viewer session registry on display-capture protection loss"
        );
        cleared
    });

    let viewer_ref = Arc::clone(viewer);
    state
        .session_purge_registry()
        .register_hook(move |_reason| {
            let cleared = viewer_ref.clear_all();
            tracing::debug!(
                cleared_viewer_sessions = cleared,
                "cleared view-only viewer session registry via PurgeRegistry hook"
            );
        })
}

// ---------------------------------------------------------------------------
// Core Testable Service Operations
// ---------------------------------------------------------------------------

/// Validates an open Rust document session for view-only rendering (checking active
/// session continuity, capability claim expiry, extension/MIME metadata, and actual
/// payload magic bytes without copying the full plaintext) and registers it atomically
/// in [`ViewerState`] under canonical lock order (`session` -> `active_documents` ->
/// `viewer`).
pub fn open_view_only_descriptor_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    open_view_only_descriptor_with_limit_inner(state, viewer, request, MAX_VIEW_ONLY_PAYLOAD_BYTES)
}

/// Limit-parameterized companion to [`open_view_only_descriptor_inner`] for deterministic
/// oversized-payload boundary testing.
pub fn open_view_only_descriptor_with_limit_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
    max_bytes: usize,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    let now = state.now();
    let (_auth_session_id, (summary, format)) = state.with_active_document_plaintext(
        request.document_session_id,
        request.expected_session_id,
        |auth_session_id, summary, bytes| {
            let format = validate_view_only_payload_with_limit(
                &summary.virtual_path,
                &summary.original_filename,
                &summary.mime_hint,
                bytes,
                max_bytes,
            )?;

            // Register inside the `session` -> `active_documents` lock scope so a concurrent
            // `lock_session`, `logout`, or window/app purge (which drops `session` and
            // `active_documents` before running `PurgeRegistry` hooks) cannot race with
            // `ViewerState::clear_all()`.
            viewer.register_or_refresh(ActiveViewerSession {
                document_session_id: summary.document_session_id,
                auth_session_id,
                format,
                mime_type: format.canonical_mime().to_owned(),
                byte_length: summary.plaintext_bytes,
                payload_fetches: 0,
                opened_at: now,
            });

            Ok((summary.clone(), format))
        },
    )?;

    tracing::info!(
        document_session_id = %summary.document_session_id,
        format = ?format,
        byte_length = summary.plaintext_bytes,
        "verified view-only document descriptor for secure renderer"
    );

    Ok(ViewOnlyDocumentDescriptorDto {
        document_session_id: summary.document_session_id,
        workspace_id: summary.workspace_id,
        resource_id: summary.resource_id,
        display_name: summary.original_filename,
        virtual_path: summary.virtual_path,
        mime_type: format.canonical_mime().to_owned(),
        format,
        renderer_kind: format.renderer_kind().to_owned(),
        byte_length: summary.plaintext_bytes,
        plaintext_sha256: summary.plaintext_sha256,
        access_mode: summary.access_mode,
        watermark_required: summary.watermark_required,
        watermark_label: summary.watermark_label,
        dlp_policy: ViewOnlyDlpPolicyDto::for_current_build(),
    })
}

/// Validates active session continuity, size bounds, and binary magic headers *before*
/// allocating any staging buffer, then streams the decrypted view-only document strictly
/// as raw binary bytes inside [`tauri::ipc::Response`] (`InvokeResponseBody::Raw(Vec<u8>)`).
///
/// # Memory Hygiene
/// - Source plaintext remains swap-pinned in `ActiveDocumentSession`'s
///   `SharedSecretHandle<ZeroizingPlaintext>`, tracked by its dedicated `PurgeRegistry`.
/// - Validation executes directly against the locked plaintext slice so rejected or
///   oversized (`> MAX_VIEW_ONLY_PAYLOAD_BYTES`) payloads allocate **0 bytes**.
/// - Valid payloads are copied once into [`Zeroizing<Vec<u8>>`] and moved without a
///   second copy (`std::mem::take`) into [`tauri::ipc::Response::new`] only after all
///   fallible steps succeed; any error path still zeroizes the staging buffer on drop.
/// - No Base64, JSON serialization, temporary files, or [`ViewerState`] plaintext
///   caches are ever created.
pub fn fetch_view_only_payload_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    fetch_view_only_payload_with_limit_inner(state, viewer, request, MAX_VIEW_ONLY_PAYLOAD_BYTES)
}

/// Limit-parameterized companion to [`fetch_view_only_payload_inner`] for deterministic
/// oversized-payload boundary testing.
pub fn fetch_view_only_payload_with_limit_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
    max_bytes: usize,
) -> Result<tauri::ipc::Response, DesktopError> {
    let now = state.now();
    // Clone shared `Arc<WatermarkState>` BEFORE entering `with_active_document_plaintext`
    // so `DesktopAppState::watermark_state` lock never nests under `session`/`active_documents`.
    let watermark = state.watermark_state();
    let (_auth_session_id, (summary, format, mut staging)) = state.with_active_document_plaintext(
        request.document_session_id,
        request.expected_session_id,
        |auth_session_id, summary, bytes| {
            // Enforce mandatory `#44` server-verified watermark & fail-closed state
            // BEFORE copying any plaintext bytes into a heap staging buffer.
            watermark.ensure_document_watermark_verified_for_summary(
                auth_session_id,
                summary,
                now,
                true,
            )?;

            // Validate size, metadata, and magic bytes BEFORE allocating any heap copy.
            let format = validate_view_only_payload_with_limit(
                &summary.virtual_path,
                &summary.original_filename,
                &summary.mime_hint,
                bytes,
                max_bytes,
            )?;

            // Single validated staging copy wrapped in Zeroizing<Vec<u8>>.
            let staging = Zeroizing::new(bytes.to_vec());
            let byte_length = u64::try_from(staging.len()).unwrap_or(u64::MAX);

            // Record inside the `session` -> `active_documents` lock scope to eliminate
            // concurrent lock/logout/purge races against `ViewerState::clear_all()`.
            viewer.record_payload_fetch(
                summary.document_session_id,
                auth_session_id,
                format,
                byte_length,
                now,
            );

            Ok((summary.clone(), format, staging))
        },
    )?;

    let byte_length = u64::try_from(staging.len()).unwrap_or(u64::MAX);

    tracing::info!(
        document_session_id = %summary.document_session_id,
        format = ?format,
        byte_length = byte_length,
        "dispatched raw binary view-only payload via tauri::ipc::Response"
    );

    // All fallible steps have succeeded: move the single validated buffer into Tauri's
    // owned raw IPC response frame with zero double-copy overhead.
    let raw_frame = std::mem::take(&mut *staging);
    drop(staging);

    Ok(tauri::ipc::Response::new(raw_frame))
}

/// Closes a view-only document session, removes its [`ViewerState`] entry, and
/// immediately triggers [`DesktopAppState::close_document_session`]
/// (`PurgeRegistry::on_file_close()`) with ZERO filesystem writes and ZERO
/// `StorageBackend` operations.
pub fn close_view_only_document_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<CloseViewOnlyDocumentResponseDto, DesktopError> {
    // Capture whether `ViewerState` tracked this document BEFORE `close_document_session`
    // triggers the per-document close hook that removes it.
    let was_tracked_before_close = viewer.contains(request.document_session_id);
    // Close the Rust document session first so no concurrent `open_view_only_descriptor`
    // or `fetch_view_only_payload` can re-insert into `ViewerState`, then always clear
    // any remaining `ViewerState` entry before propagating any error.
    let close_result = state.close_document_session(request.document_session_id);
    let (removed_after_close, remaining_viewer_sessions) =
        viewer.remove_session(request.document_session_id);
    let viewer_session_cleared = was_tracked_before_close || removed_after_close;
    let close_res = close_result?;

    tracing::info!(
        document_session_id = %request.document_session_id,
        viewer_session_cleared = viewer_session_cleared,
        purged_targets = close_res.purged_targets,
        "closed view-only document session with zero disk or storage writes"
    );

    Ok(CloseViewOnlyDocumentResponseDto {
        document_session_id: close_res.document_session_id,
        closed: close_res.closed,
        viewer_session_cleared,
        purged_targets: close_res.purged_targets,
        remaining_open_sessions: close_res.remaining_open_sessions,
        remaining_viewer_sessions,
        zero_filesystem_writes: true,
        zero_storage_sync_events: true,
    })
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Command Handlers
// ---------------------------------------------------------------------------

/// Returns verified non-secret format, MIME, watermark, and DLP metadata for an
/// open view-only document session prior to fetching its raw binary payload.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn open_view_only_descriptor(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    open_view_only_descriptor_inner(&state, &viewer, &request)
}

/// Streams the decrypted view-only document payload strictly as raw binary bytes
/// (`ArrayBuffer` in `WebView`) via [`tauri::ipc::Response`].
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn fetch_view_only_payload(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    fetch_view_only_payload_inner(&state, &viewer, &request)
}

/// Closes a view-only document session, clears its [`ViewerState`] record, and
/// invokes immediate Rust `PurgeRegistry::on_file_close()` zeroization with zero
/// filesystem or storage backend writes.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn close_view_only_document(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<CloseViewOnlyDocumentResponseDto, DesktopError> {
    close_view_only_document_inner(&state, &viewer, &request)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SAMPLE_PDF: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
    const SAMPLE_PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, // IHDR length
        b'I', b'H', b'D', b'R', // IHDR chunk
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    const SAMPLE_JPEG: &[u8] = &[
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0xFF, 0xD9,
    ];
    const SAMPLE_WEBP: &[u8] = b"RIFF\x14\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f\x00\x00\x00";

    #[test]
    fn validates_all_supported_formats_and_magic_headers() {
        assert_eq!(
            validate_view_only_payload("/Docs/memo.pdf", "memo.pdf", "application/pdf", SAMPLE_PDF)
                .unwrap(),
            ViewOnlyFormat::Pdf
        );
        assert_eq!(
            validate_view_only_payload("/Img/diagram.PNG", "diagram.PNG", "image/png", SAMPLE_PNG)
                .unwrap(),
            ViewOnlyFormat::Png
        );
        assert_eq!(
            validate_view_only_payload("/Img/photo.jpg", "photo.jpg", "image/jpeg", SAMPLE_JPEG)
                .unwrap(),
            ViewOnlyFormat::Jpeg
        );
        assert_eq!(
            validate_view_only_payload(
                "/Img/photo.jpeg",
                "photo.jpeg",
                "image/jpeg; charset=binary",
                SAMPLE_JPEG
            )
            .unwrap(),
            ViewOnlyFormat::Jpeg
        );
        assert_eq!(
            validate_view_only_payload(
                "/Img/banner.webp",
                "banner.webp",
                "image/webp",
                SAMPLE_WEBP
            )
            .unwrap(),
            ViewOnlyFormat::Webp
        );
    }

    #[test]
    fn rejects_unsupported_extensions_and_mime_types() {
        for (path, name, mime, bytes) in [
            (
                "/Docs/report.docx",
                "report.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                b"PK\x03\x04dummy".as_slice(),
            ),
            ("/Docs/notes.txt", "notes.txt", "text/plain", b"hello"),
            (
                "/Docs/page.html",
                "page.html",
                "text/html",
                b"<html><script>alert(1)</script></html>",
            ),
            (
                "/Img/vector.svg",
                "vector.svg",
                "image/svg+xml",
                b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
            ),
            ("/Docs/noext", "noext", "application/pdf", SAMPLE_PDF),
            ("/Docs/.pdf", ".pdf", "application/pdf", SAMPLE_PDF),
            (".pdf", ".pdf", "application/pdf", SAMPLE_PDF),
            ("/Img/.png", ".png", "image/png", SAMPLE_PNG),
        ] {
            let err = validate_view_only_payload(path, name, mime, bytes).unwrap_err();
            assert!(
                matches!(err, DesktopError::InvalidInput(_)),
                "expected InvalidInput for {name}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_stem_dotfiles_and_oversized_payloads() {
        assert_eq!(extract_extension(".pdf"), None);
        assert_eq!(extract_extension("/Docs/.pdf"), None);
        assert_eq!(extract_extension("report."), None);
        assert_eq!(extract_extension("/Docs/report.pdf"), Some("pdf"));
        assert_eq!(extract_extension("/Docs/.hidden.pdf"), Some("pdf"));

        // Exceeding MAX_VIEW_ONLY_PAYLOAD_BYTES must be rejected immediately.
        let mut oversized = vec![0u8; MAX_VIEW_ONLY_PAYLOAD_BYTES + 1];
        oversized[..SAMPLE_PDF.len()].copy_from_slice(SAMPLE_PDF);
        let err =
            validate_view_only_payload("/Docs/huge.pdf", "huge.pdf", "application/pdf", &oversized)
                .unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Boundary check with small custom limit.
        let limit_err = validate_view_only_payload_with_limit(
            "/Docs/memo.pdf",
            "memo.pdf",
            "application/pdf",
            SAMPLE_PDF,
            SAMPLE_PDF.len() - 1,
        )
        .unwrap_err();
        assert!(matches!(limit_err, DesktopError::InvalidInput(_)));
    }

    #[test]
    fn rejects_spoofed_magic_bytes_and_truncated_headers() {
        // Spoofed PDF containing HTML
        let html_as_pdf = validate_view_only_payload(
            "/Docs/evil.pdf",
            "evil.pdf",
            "application/pdf",
            b"<html><body>not a pdf</body></html>",
        );
        assert!(matches!(html_as_pdf, Err(DesktopError::InvalidInput(_))));

        // PNG bytes disguised as PDF
        let png_as_pdf = validate_view_only_payload(
            "/Docs/wrong.pdf",
            "wrong.pdf",
            "application/pdf",
            SAMPLE_PNG,
        );
        assert!(matches!(png_as_pdf, Err(DesktopError::InvalidInput(_))));

        // Mismatched MIME vs extension
        let mime_mismatch =
            validate_view_only_payload("/Img/pic.png", "pic.png", "image/jpeg", SAMPLE_PNG);
        assert!(matches!(mime_mismatch, Err(DesktopError::InvalidInput(_))));

        // Mismatched virtual_path vs original_filename extension
        let path_mismatch =
            validate_view_only_payload("/Img/pic.jpg", "pic.png", "image/png", SAMPLE_PNG);
        assert!(matches!(path_mismatch, Err(DesktopError::InvalidInput(_))));

        // Truncated headers
        for (name, mime, truncated) in [
            ("t.pdf", "application/pdf", b"%PDF-".as_slice()),
            ("t.png", "image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("t.jpg", "image/jpeg", &[0xFF, 0xD8, 0xFF]),
            ("t.webp", "image/webp", b"RIFF\x00\x00\x00\x00WEBP"),
            ("empty.pdf", "application/pdf", b""),
        ] {
            let res = validate_view_only_payload(&format!("/{name}"), name, mime, truncated);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected truncated {name} to fail, got {res:?}"
            );
        }
    }

    #[test]
    fn dlp_policy_disables_devtools_in_release_profile() {
        let release = ViewOnlyDlpPolicyDto::for_profile(false);
        assert!(release.devtools_disabled);
        assert!(release.block_save);
        assert!(release.block_print);
        assert!(release.block_context_menu);
        assert!(release.block_clipboard);
        assert!(release.block_drag_drop);
        assert!(release.block_selection);
        assert!(release.zeroize_on_close);
        assert!(release.zero_disk_writes);

        let debug = ViewOnlyDlpPolicyDto::for_profile(true);
        assert!(!debug.devtools_disabled);
        assert!(debug.block_save);
        assert!(debug.block_print);
    }

    #[test]
    fn viewer_state_tracks_and_clears_sessions_without_caching_plaintext() {
        let state = ViewerState::new();
        let doc_id = Uuid::new_v4();
        let auth_id = Uuid::new_v4();
        let now = Utc::now();

        state.register_or_refresh(ActiveViewerSession {
            document_session_id: doc_id,
            auth_session_id: auth_id,
            format: ViewOnlyFormat::Pdf,
            mime_type: "application/pdf".to_owned(),
            byte_length: 128,
            payload_fetches: 0,
            opened_at: now,
        });
        assert_eq!(state.active_session_count(), 1);
        assert!(state.contains(doc_id));

        state.record_payload_fetch(doc_id, auth_id, ViewOnlyFormat::Pdf, 128, now);
        assert_eq!(state.get_session(doc_id).unwrap().payload_fetches, 1);

        let cleared = state.clear_all();
        assert_eq!(cleared, 1);
        assert_eq!(state.active_session_count(), 0);
        assert_eq!(state.total_purge_events(), 1);
    }

    #[test]
    fn validates_view_only_markdown_and_rejects_spoofed_or_non_markdown_payloads() {
        let md = validate_view_only_payload(
            "/Engineering/Readme.md",
            "Readme.md",
            "text/markdown",
            b"# Engineering Wiki\n\n- [x] Ready\n",
        )
        .expect("valid .md payload should pass");
        assert_eq!(md, ViewOnlyFormat::Markdown);
        assert_eq!(md.canonical_mime(), "text/markdown");
        assert_eq!(md.renderer_kind(), "markdown_wiki");

        let markdown_ext = validate_view_only_payload(
            "/Guides/Runbook.markdown",
            "Runbook.markdown",
            "text/plain",
            b"# Runbook\n",
        )
        .expect(".markdown with text/plain hint should pass");
        assert_eq!(markdown_ext, ViewOnlyFormat::Markdown);

        let x_md = validate_view_only_payload(
            "/Guides/Legacy.md",
            "Legacy.md",
            "text/x-markdown; charset=utf-8",
            b"",
        )
        .expect("empty valid UTF-8 .md should pass");
        assert_eq!(x_md, ViewOnlyFormat::Markdown);

        // `.txt`, `.html`, `.svg`, and dotfiles must remain rejected.
        for (path, name, mime, bytes) in [
            (
                "/Docs/notes.txt",
                "notes.txt",
                "text/plain",
                b"hello".as_slice(),
            ),
            (
                "/Docs/evil.html",
                "evil.html",
                "text/html",
                b"<h1>hi</h1>".as_slice(),
            ),
            (
                "/Docs/vec.svg",
                "vec.svg",
                "image/svg+xml",
                b"<svg/>".as_slice(),
            ),
            ("/.md", ".md", "text/markdown", b"# dotfile".as_slice()),
            (
                "/..markdown",
                "..markdown",
                "text/markdown",
                b"# dotfile".as_slice(),
            ),
            (
                "/Docs/page.md",
                "page.md",
                "text/html",
                b"# bad mime".as_slice(),
            ),
            (
                "/Docs/page.md",
                "page.md",
                "application/pdf",
                b"# bad mime".as_slice(),
            ),
            (
                "/Docs/nul.md",
                "nul.md",
                "text/markdown",
                b"# hi\0there".as_slice(),
            ),
            (
                "/Docs/badutf8.md",
                "badutf8.md",
                "text/markdown",
                &[0xFF, 0xFE, 0xFD],
            ),
            ("/Docs/spoof.md", "spoof.md", "text/markdown", SAMPLE_PNG),
            (
                "/Docs/spoof_pdf.md",
                "spoof_pdf.md",
                "text/markdown",
                SAMPLE_PDF,
            ),
        ] {
            let res = validate_view_only_payload(path, name, mime, bytes);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected {path} ({mime}) to be rejected, got {res:?}"
            );
        }
    }

    #[test]
    fn rejects_dotfile_control_char_and_extensionless_virtual_path_bypasses() {
        for (path, name, mime, bytes) in [
            ("/.md", "good.md", "text/markdown", b"# hi".as_slice()),
            ("/..md", "good.md", "text/markdown", b"# hi".as_slice()),
            (
                "/Docs/evil\0.md",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil\n.md",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil_noext",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil_noext",
                "good.pdf",
                "application/pdf",
                SAMPLE_PDF,
            ),
            ("/\0", "good.pdf", "application/pdf", SAMPLE_PDF),
        ] {
            let res = validate_view_only_payload(path, name, mime, bytes);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected virtual_path `{path:?}` with filename `{name}` to be rejected, got {res:?}"
            );
        }
    }
}
