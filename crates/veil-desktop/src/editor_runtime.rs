//! Embedded headless/local document editor runtime supervision, format routing,
//! pure-safe in-memory `.txt`/OOXML editing, and typed Tauri IPC commands (Issue #36).
//!
//! # Architecture & Security Invariants (ADR-001; HLR §5, §6, §7)
//! - Strictly `#![forbid(unsafe_code)]` (inherited from crate root) and zero disk writes
//!   for plaintext documents.
//! - Fail-closed transport binding (`EditorBindConfig`): allows ONLY loopback TCP
//!   (`IpAddr::is_loopback() == true`) or validated OS IPC channel names (`[A-Za-z0-9._-]`)
//!   with `external_network_disabled == true` and `disable_disk_persistence == true`.
//! - Format allowlist strictly routes editable formats (`.txt`, `.docx`, `.xlsx`, `.pptx`)
//!   and rejects view-only formats (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.webp`) and
//!   `CapabilityAccessMode::ViewOnly` document sessions fail-closed.
//! - Plaintext byte buffers are stored strictly in `veil_crypto::SecretBuffer` /
//!   `zeroize::Zeroizing` tracked by per-session `PurgeRegistry` instances; structured
//!   content is explicitly zeroized on close, teardown, and `Drop`.
//! - Lifecycle supervision (`EditorRuntimeManager`) manages spawn, health probes,
//!   bounded crash recovery (`max_restarts`, failing closed to `Failed` when exhausted),
//!   and deterministic forced teardown hooked into `DesktopAppState::session_purge_registry()`
//!   (covering `lock_session`, `logout`, window close, and app exit) plus per-document
//!   `PurgeRegistry` hooks (`close_document_session`) and `Drop`.
//! - Lock ordering invariant: `DesktopAppState` mutexes are NEVER held across `.await`
//!   and NEVER held while locking `EditorRuntimeManager` internal state.

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tauri::State;
use uuid::Uuid;
use veil_crypto::{MemoryLockPolicy, PurgeRegistry, SecretBuffer, SharedSecretHandle};
use veil_sandbox::{
    OsPipeSandboxExecutor, SandboxEnforcementMode, SandboxExecutor, SandboxPlatform, SandboxPolicy,
    SandboxProcess, SandboxSpawnSpec,
};
use zeroize::{Zeroize, Zeroizing};

use crate::draft_store::DraftEditorKind;
use crate::error::DesktopError;
use crate::ooxml::{
    self, MAX_DOCX_PARAGRAPHS, MAX_PPTX_SLIDES, MAX_XLSX_COLS, MAX_XLSX_ROWS, MAX_XLSX_SHEETS,
    MAX_XLSX_TOTAL_CELLS, MAX_XLSX_TOTAL_ROWS, MAX_ZIP_ENTRIES, OoxmlPatchHint,
};
use crate::sandbox_posture::{SandboxPostureManager, SandboxSecurityConfig};
use crate::state::DesktopAppState;

/// Default maximum editable document payload size (32 MiB).
pub const DEFAULT_MAX_EDITOR_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum automatic crash restarts before failing closed.
pub const DEFAULT_MAX_EDITOR_RESTARTS: u32 = 3;

/// Default base backoff delay in milliseconds between crash recovery attempts.
pub const DEFAULT_RESTART_BACKOFF_MS: u64 = 25;

/// Maximum permitted worksheet or slide parts in a single OOXML archive
/// (reserves 4 entries for `[Content_Types].xml`, `_rels/.rels`, main XML, and part `.rels`).
const MAX_OOXML_PARTS_PER_ARCHIVE: usize = MAX_ZIP_ENTRIES - 4;

/// Maximum permitted length for an OS IPC channel name.
const MAX_IPC_CHANNEL_NAME_LEN: usize = 128;

// ---------------------------------------------------------------------------
// Bind Configuration & Fail-Closed Transport Validation
// ---------------------------------------------------------------------------

/// Isolated local transport endpoint managed exclusively by the Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorBindEndpoint {
    /// Loopback-only TCP socket (e.g., `127.0.0.1:0` or `[::1]:0`).
    LoopbackTcp {
        /// Must satisfy `bind_addr.is_loopback() == true`.
        bind_addr: IpAddr,
        /// TCP port (`0` requests an ephemeral OS-assigned loopback port).
        port: u16,
    },
    /// OS-native local IPC channel name (e.g., `LibreOffice` `--accept=pipe,name=...`
    /// or Wave 3 / Phase 3 anonymous/named pipe channel).
    OsIpcChannel {
        /// Safe channel identifier containing only `[A-Za-z0-9._-]`.
        name: String,
    },
}

/// Fail-closed transport and network-isolation configuration for the editor runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorBindConfig {
    /// Loopback TCP or OS IPC channel binding.
    pub endpoint: EditorBindEndpoint,
    /// Must be `true`; any configuration permitting external networking is rejected fail-closed.
    pub external_network_disabled: bool,
}

impl EditorBindConfig {
    /// Constructs the default ephemeral IPv4 loopback binding (`127.0.0.1:0`) with
    /// external networking disabled.
    #[must_use]
    pub const fn loopback_ephemeral() -> Self {
        Self {
            endpoint: EditorBindEndpoint::LoopbackTcp {
                bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
            external_network_disabled: true,
        }
    }

    /// Constructs a local OS IPC channel binding with external networking disabled.
    #[must_use]
    pub fn os_ipc(name: impl Into<String>) -> Self {
        Self {
            endpoint: EditorBindEndpoint::OsIpcChannel { name: name.into() },
            external_network_disabled: true,
        }
    }

    /// Validates that the binding strictly enforces loopback/OS-IPC-only transport
    /// and disables external network access fail-closed.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if !self.external_network_disabled {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor runtime requires `external_network_disabled = true`".to_owned(),
            ));
        }

        match &self.endpoint {
            EditorBindEndpoint::LoopbackTcp { bind_addr, .. } => {
                if !bind_addr.is_loopback() {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "editor runtime bind address `{bind_addr}` is not loopback; \
                         only 127.0.0.1 / ::1 are permitted"
                    )));
                }
            }
            EditorBindEndpoint::OsIpcChannel { name } => {
                validate_ipc_channel_name(name)?;
            }
        }

        Ok(())
    }
}

fn validate_ipc_channel_name(name: &str) -> Result<(), DesktopError> {
    if name.is_empty() || name.len() > MAX_IPC_CHANNEL_NAME_LEN {
        return Err(DesktopError::SecurityPolicyViolation(
            "editor OS IPC channel name must be 1..=128 characters".to_owned(),
        ));
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(DesktopError::SecurityPolicyViolation(
            "editor OS IPC channel name must not contain path separators or traversal (`..`)"
                .to_owned(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "editor OS IPC channel name may contain only ASCII `[A-Za-z0-9._-]`".to_owned(),
        ));
    }
    if name.starts_with('.') {
        return Err(DesktopError::SecurityPolicyViolation(
            "editor OS IPC channel name must not start with `.`".to_owned(),
        ));
    }
    Ok(())
}

/// Explicit fail-closed persistence hardening policy disabling editor auto-save,
/// backup files, lockfiles (`.~lock.*`), crash-recovery disk dumps, and recent-files
/// disk persistence (Issue #37; HLR §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct EditorPersistenceHardening {
    /// Disable editor auto-save / timed document snapshots to disk.
    pub disable_autosave: bool,
    /// Disable backup copy creation (`.bak` / `AlwaysCreateBackupCopy=false`).
    pub disable_backups: bool,
    /// Disable filesystem lockfiles (`.~lock.*` / `--nolockcheck`).
    pub disable_lockfiles: bool,
    /// Disable crash-recovery disk dumps (`--norestore` / `SAL_DISABLE_RECOVERY=1`).
    pub disable_crash_recovery_dumps: bool,
    /// Disable recent-files / MRU history persistence on disk (`PickListSize=0`).
    pub disable_recent_files: bool,
}

impl EditorPersistenceHardening {
    /// Returns the mandatory hardened configuration disabling every disk-persistence vector.
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            disable_autosave: true,
            disable_backups: true,
            disable_lockfiles: true,
            disable_crash_recovery_dumps: true,
            disable_recent_files: true,
        }
    }

    /// Validates fail-closed that all five persistence-hardening controls are enabled.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if !self.disable_autosave {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor persistence hardening requires `disable_autosave = true`".to_owned(),
            ));
        }
        if !self.disable_backups {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor persistence hardening requires `disable_backups = true`".to_owned(),
            ));
        }
        if !self.disable_lockfiles {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor persistence hardening requires `disable_lockfiles = true`".to_owned(),
            ));
        }
        if !self.disable_crash_recovery_dumps {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor persistence hardening requires `disable_crash_recovery_dumps = true`"
                    .to_owned(),
            ));
        }
        if !self.disable_recent_files {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor persistence hardening requires `disable_recent_files = true`".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns explicit sanitized environment variables disabling disk persistence
    /// for local headless editor worker subprocesses after `Command::env_clear()`.
    #[must_use]
    pub fn env_vars(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("VEIL_EDITOR_DISK_PERSISTENCE", "0"),
            (
                "VEIL_EDITOR_AUTOSAVE_DISABLED",
                if self.disable_autosave { "1" } else { "0" },
            ),
            (
                "VEIL_EDITOR_BACKUPS_DISABLED",
                if self.disable_backups { "1" } else { "0" },
            ),
            (
                "VEIL_EDITOR_LOCKFILES_DISABLED",
                if self.disable_lockfiles { "1" } else { "0" },
            ),
            (
                "VEIL_EDITOR_CRASH_RECOVERY_DISABLED",
                if self.disable_crash_recovery_dumps {
                    "1"
                } else {
                    "0"
                },
            ),
            (
                "VEIL_EDITOR_RECENT_FILES_DISABLED",
                if self.disable_recent_files { "1" } else { "0" },
            ),
            ("SAL_DISABLE_RECOVERY", "1"),
            ("OOO_DISABLE_RECOVERY", "1"),
            ("SAL_ENABLE_FILE_LOCKING", "0"),
            ("VEIL_EDITOR_EPHEMERAL_MEMORY_ONLY", "1"),
        ]
    }
}

impl Default for EditorPersistenceHardening {
    fn default() -> Self {
        Self::hardened()
    }
}

/// Runtime supervision and security policy configuration for [`EditorRuntimeManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorRuntimeConfig {
    /// Local loopback or OS IPC transport binding.
    pub bind: EditorBindConfig,
    /// Maximum automatic crash restarts before transitioning fail-closed to `Failed`.
    pub max_restarts: u32,
    /// Base backoff delay (ms) between automatic crash recovery attempts.
    pub restart_backoff_ms: u64,
    /// Maximum permitted serialized plaintext size in bytes.
    pub max_document_bytes: usize,
    /// Must be `true`; disables editor auto-save, backups, lockfiles, and recent files.
    pub disable_disk_persistence: bool,
    /// Explicit per-vector persistence hardening flags enforced fail-closed on all backends.
    pub persistence_hardening: EditorPersistenceHardening,
}

impl Default for EditorRuntimeConfig {
    fn default() -> Self {
        Self {
            bind: EditorBindConfig::loopback_ephemeral(),
            max_restarts: DEFAULT_MAX_EDITOR_RESTARTS,
            restart_backoff_ms: DEFAULT_RESTART_BACKOFF_MS,
            max_document_bytes: DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            disable_disk_persistence: true,
            persistence_hardening: EditorPersistenceHardening::hardened(),
        }
    }
}

impl EditorRuntimeConfig {
    /// Validates all runtime security invariants fail-closed.
    pub fn validate(&self) -> Result<(), DesktopError> {
        self.bind.validate()?;
        if !self.disable_disk_persistence {
            return Err(DesktopError::SecurityPolicyViolation(
                "editor runtime requires `disable_disk_persistence = true`".to_owned(),
            ));
        }
        self.persistence_hardening.validate()?;
        if self.max_document_bytes == 0 {
            return Err(DesktopError::InvalidInput(
                "editor `max_document_bytes` must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Editable Document Format Routing & Structured Models
// ---------------------------------------------------------------------------

/// Editable document formats supported by the Veil embedded editor runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditableDocumentFormat {
    /// Plain UTF-8 text document (`.txt`).
    Txt,
    /// Collectives-compatible UTF-8 Markdown document (`.md`, `.markdown`).
    Markdown,
    /// OOXML `WordprocessingML` document (`.docx`).
    Docx,
    /// OOXML `SpreadsheetML` workbook (`.xlsx`).
    Xlsx,
    /// OOXML `PresentationML` deck (`.pptx`).
    Pptx,
}

impl EditableDocumentFormat {
    /// Canonical lowercase file extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Markdown => "md",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
        }
    }

    /// Canonical MIME type for this editable format.
    #[must_use]
    pub const fn canonical_mime(self) -> &'static str {
        match self {
            Self::Txt => "text/plain",
            Self::Markdown => "text/markdown",
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
        }
    }

    /// Strictly detects an editable format from filename and MIME hint, rejecting
    /// view-only formats (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.webp`), mismatched MIMEs,
    /// and unsupported extensions fail-closed.
    pub fn detect(filename: &str, mime_hint: &str) -> Result<Self, DesktopError> {
        let normalized_mime = mime_hint
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if is_view_only_mime(&normalized_mime) {
            return Err(DesktopError::CapabilityDenied(format!(
                "MIME type `{normalized_mime}` is view-only and cannot be opened in the document editor"
            )));
        }

        let ext = extract_editable_extension(filename).unwrap_or_default();

        if is_view_only_extension(&ext) {
            return Err(DesktopError::CapabilityDenied(format!(
                "file extension `.{ext}` is view-only and must be rendered in the isolated view-only viewer"
            )));
        }

        let format = match ext.as_str() {
            "txt" | "csv" | "json" => Self::Txt,
            "md" | "markdown" => Self::Markdown,
            "docx" => Self::Docx,
            "xlsx" => Self::Xlsx,
            "pptx" => Self::Pptx,
            "" => {
                return Err(DesktopError::InvalidInput(
                    "document filename has no recognized editable extension (.txt, .md, .markdown, .csv, .json, .docx, .xlsx, .pptx)"
                        .to_owned(),
                ));
            }
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unsupported editable document extension `.{other}`; supported formats are .txt, .md, .markdown, .csv, .json, .docx, .xlsx, .pptx"
                )));
            }
        };

        if !normalized_mime.is_empty() && !is_compatible_mime(&ext, format, &normalized_mime) {
            return Err(DesktopError::InvalidInput(format!(
                "MIME hint `{normalized_mime}` does not match editable format `.{ext}`"
            )));
        }

        Ok(format)
    }
}

fn extract_editable_extension(filename: &str) -> Option<String> {
    if filename.chars().any(char::is_control) {
        return None;
    }
    let trimmed = filename.trim();
    let leaf = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    if leaf.is_empty() {
        return None;
    }
    let (stem, ext) = leaf.rsplit_once('.')?;
    if stem
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
        || ext.is_empty()
    {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn is_view_only_extension(ext: &str) -> bool {
    matches!(ext, "pdf" | "png" | "jpg" | "jpeg" | "webp")
}

fn is_view_only_mime(mime: &str) -> bool {
    matches!(
        mime,
        "application/pdf" | "image/png" | "image/jpeg" | "image/jpg" | "image/webp"
    )
}

fn is_compatible_mime(ext: &str, format: EditableDocumentFormat, mime: &str) -> bool {
    if mime == "application/octet-stream" {
        return true;
    }
    match format {
        EditableDocumentFormat::Txt => match ext {
            "csv" => matches!(mime, "text/csv" | "text/plain"),
            "json" => matches!(mime, "application/json" | "text/plain"),
            _ => mime == "text/plain",
        },
        EditableDocumentFormat::Markdown => {
            matches!(mime, "text/markdown" | "text/x-markdown" | "text/plain")
        }
        EditableDocumentFormat::Docx => {
            mime == EditableDocumentFormat::Docx.canonical_mime() || mime == "application/zip"
        }
        EditableDocumentFormat::Xlsx => {
            mime == EditableDocumentFormat::Xlsx.canonical_mime() || mime == "application/zip"
        }
        EditableDocumentFormat::Pptx => {
            mime == EditableDocumentFormat::Pptx.canonical_mime() || mime == "application/zip"
        }
    }
}

/// Structured in-memory `.docx` `WordprocessingML` model.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocxDocument {
    /// Ordered paragraphs extracted from `word/document.xml`.
    pub paragraphs: Vec<String>,
}

impl DocxDocument {
    /// Zeroizes all in-memory paragraph strings.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for DocxDocument {
    fn zeroize(&mut self) {
        for p in &mut self.paragraphs {
            p.zeroize();
        }
        self.paragraphs.clear();
    }
}

impl Drop for DocxDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for DocxDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocxDocument")
            .field("paragraph_count", &self.paragraphs.len())
            .field("paragraphs", &"[REDACTED]")
            .finish()
    }
}

/// Single worksheet inside an in-memory `.xlsx` `SpreadsheetML` workbook.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxSheet {
    /// Worksheet display name.
    pub name: String,
    /// Two-dimensional grid of cell values (`rows[row_idx][col_idx]`).
    pub rows: Vec<Vec<String>>,
}

impl XlsxSheet {
    /// Zeroizes sheet name and all cell strings.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for XlsxSheet {
    fn zeroize(&mut self) {
        self.name.zeroize();
        for row in &mut self.rows {
            for cell in row.iter_mut() {
                cell.zeroize();
            }
            row.clear();
        }
        self.rows.clear();
    }
}

impl Drop for XlsxSheet {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for XlsxSheet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XlsxSheet")
            .field("name", &"[REDACTED]")
            .field("row_count", &self.rows.len())
            .field("cells", &"[REDACTED]")
            .finish()
    }
}

/// Structured in-memory `.xlsx` `SpreadsheetML` workbook model.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxDocument {
    /// Ordered worksheets in the workbook.
    pub sheets: Vec<XlsxSheet>,
}

impl XlsxDocument {
    /// Zeroizes all worksheets and cells in place.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for XlsxDocument {
    fn zeroize(&mut self) {
        for sheet in &mut self.sheets {
            sheet.zeroize();
        }
        self.sheets.clear();
    }
}

impl Drop for XlsxDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for XlsxDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XlsxDocument")
            .field("sheet_count", &self.sheets.len())
            .field("sheets", &"[REDACTED]")
            .finish()
    }
}

/// Single slide inside an in-memory `.pptx` `PresentationML` deck.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PptxSlide {
    /// Slide headline text.
    pub title: String,
    /// Slide body text (newline-delimited paragraphs).
    pub body: String,
}

impl PptxSlide {
    /// Zeroizes slide title and body strings.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for PptxSlide {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.body.zeroize();
    }
}

impl Drop for PptxSlide {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for PptxSlide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PptxSlide")
            .field("title", &"[REDACTED]")
            .field("body", &"[REDACTED]")
            .finish()
    }
}

/// Structured in-memory `.pptx` `PresentationML` slide deck model.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PptxDocument {
    /// Ordered slides in the deck.
    pub slides: Vec<PptxSlide>,
}

impl PptxDocument {
    /// Zeroizes all slides in place.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for PptxDocument {
    fn zeroize(&mut self) {
        for slide in &mut self.slides {
            slide.zeroize();
        }
        self.slides.clear();
    }
}

impl Drop for PptxDocument {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for PptxDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PptxDocument")
            .field("slide_count", &self.slides.len())
            .field("slides", &"[REDACTED]")
            .finish()
    }
}

/// Structured in-memory editable document representation exchanged over Tauri IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum EditableDocumentContent {
    /// Plain UTF-8 text content.
    Txt {
        /// Document UTF-8 text body.
        text: String,
    },
    /// Collectives-compatible UTF-8 Markdown content.
    Markdown {
        /// Raw UTF-8 Markdown source body.
        text: String,
    },
    /// `WordprocessingML` structured paragraphs.
    Docx(DocxDocument),
    /// `SpreadsheetML` structured worksheets and cells.
    Xlsx(XlsxDocument),
    /// `PresentationML` structured slides.
    Pptx(PptxDocument),
}

impl EditableDocumentContent {
    /// Returns the matching [`EditableDocumentFormat`].
    #[must_use]
    pub const fn format(&self) -> EditableDocumentFormat {
        match self {
            Self::Txt { .. } => EditableDocumentFormat::Txt,
            Self::Markdown { .. } => EditableDocumentFormat::Markdown,
            Self::Docx(_) => EditableDocumentFormat::Docx,
            Self::Xlsx(_) => EditableDocumentFormat::Xlsx,
            Self::Pptx(_) => EditableDocumentFormat::Pptx,
        }
    }

    /// Deterministically zeroizes all in-memory text buffers inside this content value.
    pub fn zeroize_contents(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for EditableDocumentContent {
    fn zeroize(&mut self) {
        match self {
            Self::Txt { text } | Self::Markdown { text } => text.zeroize(),
            Self::Docx(doc) => doc.zeroize(),
            Self::Xlsx(wb) => wb.zeroize(),
            Self::Pptx(deck) => deck.zeroize(),
        }
    }
}

impl Drop for EditableDocumentContent {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for EditableDocumentContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Txt { text } => f
                .debug_struct("EditableDocumentContent::Txt")
                .field("bytes", &text.len())
                .field("text", &"[REDACTED]")
                .finish(),
            Self::Markdown { text } => f
                .debug_struct("EditableDocumentContent::Markdown")
                .field("bytes", &text.len())
                .field("text", &"[REDACTED]")
                .finish(),
            Self::Docx(doc) => f
                .debug_tuple("EditableDocumentContent::Docx")
                .field(doc)
                .finish(),
            Self::Xlsx(wb) => f
                .debug_tuple("EditableDocumentContent::Xlsx")
                .field(wb)
                .finish(),
            Self::Pptx(deck) => f
                .debug_tuple("EditableDocumentContent::Pptx")
                .field(deck)
                .finish(),
        }
    }
}

/// Typed structured mutation applied to an active in-memory editor session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EditorEditOperation {
    /// Replaces full text of a `.txt` document.
    ReplaceText {
        /// Replacement UTF-8 document text.
        text: String,
    },
    /// Replaces the entire paragraph list of a `.docx` document.
    SetDocxParagraphs {
        /// Replacement paragraph list.
        paragraphs: Vec<String>,
    },
    /// Updates a single paragraph by zero-based index in a `.docx` document.
    UpdateDocxParagraph {
        /// Zero-based paragraph index.
        index: usize,
        /// Replacement paragraph text.
        text: String,
    },
    /// Appends a new paragraph to a `.docx` document.
    AppendDocxParagraph {
        /// New paragraph text.
        text: String,
    },
    /// Removes a paragraph by zero-based index in a `.docx` document.
    DeleteDocxParagraph {
        /// Zero-based paragraph index.
        index: usize,
    },
    /// Updates (or grows the grid to set) a cell value in an `.xlsx` worksheet.
    SetXlsxCell {
        /// Zero-based worksheet index.
        sheet_index: usize,
        /// Zero-based row index.
        row: usize,
        /// Zero-based column index.
        col: usize,
        /// New cell display value.
        value: String,
    },
    /// Adds a new worksheet to an `.xlsx` workbook.
    AddXlsxSheet {
        /// Display name of the new worksheet.
        name: String,
    },
    /// Updates a slide's title and body by zero-based index in a `.pptx` deck.
    SetPptxSlide {
        /// Zero-based slide index.
        slide_index: usize,
        /// Updated slide title.
        title: String,
        /// Updated slide body.
        body: String,
    },
    /// Appends a new slide to a `.pptx` deck.
    AddPptxSlide {
        /// New slide title.
        title: String,
        /// New slide body.
        body: String,
    },
    /// Removes a slide by zero-based index in a `.pptx` deck.
    DeletePptxSlide {
        /// Zero-based slide index.
        slide_index: usize,
    },
}

impl Zeroize for EditorEditOperation {
    fn zeroize(&mut self) {
        match self {
            Self::ReplaceText { text }
            | Self::UpdateDocxParagraph { text, .. }
            | Self::AppendDocxParagraph { text } => text.zeroize(),
            Self::SetDocxParagraphs { paragraphs } => {
                for p in paragraphs.iter_mut() {
                    p.zeroize();
                }
                paragraphs.clear();
            }
            Self::SetXlsxCell { value, .. } => value.zeroize(),
            Self::AddXlsxSheet { name } => name.zeroize(),
            Self::SetPptxSlide { title, body, .. } | Self::AddPptxSlide { title, body } => {
                title.zeroize();
                body.zeroize();
            }
            Self::DeleteDocxParagraph { .. } | Self::DeletePptxSlide { .. } => {}
        }
    }
}

impl Drop for EditorEditOperation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for EditorEditOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplaceText { text } => f
                .debug_struct("ReplaceText")
                .field("bytes", &text.len())
                .field("text", &"[REDACTED]")
                .finish(),
            Self::SetDocxParagraphs { paragraphs } => f
                .debug_struct("SetDocxParagraphs")
                .field("count", &paragraphs.len())
                .finish(),
            Self::UpdateDocxParagraph { index, .. } => f
                .debug_struct("UpdateDocxParagraph")
                .field("index", index)
                .field("text", &"[REDACTED]")
                .finish(),
            Self::AppendDocxParagraph { .. } => f
                .debug_struct("AppendDocxParagraph")
                .field("text", &"[REDACTED]")
                .finish(),
            Self::DeleteDocxParagraph { index } => f
                .debug_struct("DeleteDocxParagraph")
                .field("index", index)
                .finish(),
            Self::SetXlsxCell {
                sheet_index,
                row,
                col,
                ..
            } => f
                .debug_struct("SetXlsxCell")
                .field("sheet_index", sheet_index)
                .field("row", row)
                .field("col", col)
                .field("value", &"[REDACTED]")
                .finish(),
            Self::AddXlsxSheet { .. } => f
                .debug_struct("AddXlsxSheet")
                .field("name", &"[REDACTED]")
                .finish(),
            Self::SetPptxSlide { slide_index, .. } => f
                .debug_struct("SetPptxSlide")
                .field("slide_index", slide_index)
                .field("content", &"[REDACTED]")
                .finish(),
            Self::AddPptxSlide { .. } => f
                .debug_struct("AddPptxSlide")
                .field("content", &"[REDACTED]")
                .finish(),
            Self::DeletePptxSlide { slide_index } => f
                .debug_struct("DeletePptxSlide")
                .field("slide_index", slide_index)
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime Health & Backend Trait
// ---------------------------------------------------------------------------

/// Lifecycle health state of the supervised embedded editor runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorRuntimeHealth {
    /// Runtime is cleanly stopped (zero child processes, zero open buffers).
    Stopped,
    /// Runtime is starting up and binding its local endpoint.
    Starting,
    /// Runtime is active, bound strictly to loopback/OS IPC, and passing health checks.
    Healthy,
    /// Runtime failed a health check or its worker exited unexpectedly; awaiting recovery.
    Degraded,
    /// Runtime is performing bounded crash recovery.
    Recovering,
    /// Runtime exceeded `max_restarts` and failed closed.
    Failed,
}

/// Backend-reported runtime posture snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorBackendStatus {
    /// Backend adapter identifier (e.g., `local_headless`, `simulated`).
    pub backend_kind: String,
    /// Current backend health state.
    pub health: EditorRuntimeHealth,
    /// Bound loopback socket address or OS IPC channel URI when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_endpoint: Option<String>,
    /// Supervised child process PID if an external headless process is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Always `true` for hardened Veil runtimes.
    pub external_network_disabled: bool,
    /// Non-secret human-readable runtime detail.
    pub detail: String,
}

/// Abstract process/runtime backend supervised by [`EditorRuntimeManager`].
pub trait EditorRuntimeBackend: Send + Sync + fmt::Debug {
    /// Stable identifier for this backend implementation.
    fn backend_kind(&self) -> &'static str;

    /// Validates `config`, binds the isolated loopback/IPC channel, and starts the runtime.
    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError>;

    /// Probes current runtime and child process liveness without mutating sessions.
    fn health_check(&self) -> EditorBackendStatus;

    /// Deterministically terminates any supervised child process and releases local sockets.
    fn stop(&self, reason: &str) -> Result<(), DesktopError>;
}

// ---------------------------------------------------------------------------
// Hardened Ephemeral LibreOffice Profile & Cross-Platform `file://` URI
// ---------------------------------------------------------------------------

/// Locked-down `LibreOffice` `user/registrymodifications.xcu` configuration seeded into every
/// per-session ephemeral `-env:UserInstallation` profile (Story #91 AC4).
///
/// Disables `AutoRecovery`, `AutoSave`, `.bak` backups, MRU/`PickList` history, macro execution,
/// online update checks, usage telemetry, crash reporting, lockfiles, and external link updates.
pub const HARDENED_LIBREOFFICE_REGISTRY_XCU: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <item oor:path="/org.openoffice.Office.Recovery/AutoSave"><prop oor:name="Enabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/AutoSave"><prop oor:name="UserAutoSaveEnabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/RecoveryInfo"><prop oor:name="Enabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/RecoveryInfo"><prop oor:name="SessionData" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="AutoSave" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="AutoSavePrompt" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="CreateBackup" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/History"><prop oor:name="PickListSize" oor:op="fuse"><value>0</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/History"><prop oor:name="Size" oor:op="fuse"><value>0</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableMacrosExecution" oor:op="fuse"><value>true</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="BlockUntrustedRefererLinks" oor:op="fuse"><value>true</value></prop></item>
  <item oor:path="/org.openoffice.Office.Jobs/Jobs/org.openoffice.Office.Jobs:Job['UpdateCheck']/Arguments"><prop oor:name="AutoCheckEnabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="CollectUsageInformation" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="CrashReport" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="UseLocking" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Calc/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
  <item oor:path="/org.openoffice.Office.Writer/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
</oor:items>
"#;

/// Formats an absolute OS filesystem path as an RFC 3986 / RFC 8089 `file://` URI suitable for
/// `LibreOffice` `-env:UserInstallation=<file://...>`, handling Unix paths, Windows drive
/// letters (`C:\...`), Windows extended-length prefixes (`\\?\C:\...`), and percent-encoding.
pub fn path_to_file_uri(path: &Path) -> Result<String, DesktopError> {
    let raw = path.to_str().ok_or_else(|| {
        DesktopError::InvalidInput("ephemeral profile path is not valid UTF-8".to_owned())
    })?;
    format_absolute_path_str_to_file_uri(raw)
}

fn is_windows_absolute_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

fn is_windows_drive_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn push_percent_encoded_uri_segment(encoded: &mut String, seg: &str, allow_drive_colon: bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in seg.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (allow_drive_colon && byte == b':');
        if unreserved {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
}

fn format_unc_str_to_file_uri(unc_rest: &str, raw: &str) -> Result<String, DesktopError> {
    let normalized = unc_rest.replace('\\', "/");
    let Some((host, path_part)) = normalized.split_once('/') else {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "ephemeral profile UNC path `{raw}` must specify both server and share"
        )));
    };
    if host.is_empty()
        || host == "."
        || host == ".."
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "ephemeral profile UNC path `{raw}` has an invalid host"
        )));
    }
    let first_share_seg = path_part.split('/').next().unwrap_or("");
    if first_share_seg.is_empty() {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "ephemeral profile UNC path `{raw}` must include a non-empty share name"
        )));
    }

    let mut encoded = String::with_capacity(7 + host.len() + path_part.len() + 16);
    encoded.push_str("file://");
    encoded.push_str(host);
    for seg in path_part.split('/') {
        encoded.push('/');
        if !seg.is_empty() {
            push_percent_encoded_uri_segment(&mut encoded, seg, false);
        }
    }
    Ok(encoded)
}

fn format_absolute_path_str_to_file_uri(raw: &str) -> Result<String, DesktopError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(DesktopError::InvalidInput(
            "ephemeral profile path must be non-empty and free of ASCII control characters"
                .to_owned(),
        ));
    }

    let (is_windows_drive, slash_prefixed) = if let Some(after_ext) = raw.strip_prefix(r"\\?\") {
        if after_ext.as_bytes().get(..4).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case(br"UNC\") || prefix.eq_ignore_ascii_case(b"UNC/")
        }) {
            return format_unc_str_to_file_uri(&after_ext[4..], raw);
        }
        let normalized = after_ext.replace('\\', "/");
        if is_windows_absolute_drive_path(&normalized) {
            (true, format!("/{normalized}"))
        } else {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "ephemeral profile path `{raw}` must be absolute"
            )));
        }
    } else if let Some(after_unc) = raw.strip_prefix(r"\\") {
        return format_unc_str_to_file_uri(after_unc, raw);
    } else if let Some(after_slash) = raw.strip_prefix('/') {
        if after_slash.starts_with('/') {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "ephemeral profile path `{raw}` must not start with `//`"
            )));
        }
        (is_windows_absolute_drive_path(after_slash), raw.to_owned())
    } else {
        let normalized = raw.replace('\\', "/");
        if is_windows_absolute_drive_path(&normalized) {
            (true, format!("/{normalized}"))
        } else {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "ephemeral profile path `{raw}` must be absolute"
            )));
        }
    };

    let mut encoded = String::from("file://");
    let mut non_empty_segment_index = 0usize;
    for (idx, seg) in slash_prefixed.split('/').enumerate() {
        if idx > 0 {
            encoded.push('/');
        }
        if seg.is_empty() {
            continue;
        }
        let allow_drive_colon =
            is_windows_drive && non_empty_segment_index == 0 && is_windows_drive_segment(seg);
        non_empty_segment_index += 1;
        push_percent_encoded_uri_segment(&mut encoded, seg, allow_drive_colon);
    }

    Ok(encoded)
}

fn create_owner_only_dir(path: &Path) -> Result<(), DesktopError> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| {
        DesktopError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "failed to create owner-only ephemeral profile directory `{}`: {err}",
                path.display()
            ),
        ))
    })?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "ephemeral profile path `{}` is not a real directory",
            path.display()
        )));
    }
    Ok(())
}

fn write_owner_only_file(path: &Path, contents: &[u8]) -> Result<(), DesktopError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents)?;
    file.flush()?;
    Ok(())
}

fn make_real_dir_owner_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    // NEVER follow or modify permissions through symlinks.
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            // On Windows, `set_readonly(false)` clears only the DOS `FILE_ATTRIBUTE_READONLY`
            // attribute on this ephemeral profile directory so recursive cleanup can remove it;
            // it does not grant world-writable ACLs. Unix platforms explicitly enforce
            // owner-only `0o700` modes via `PermissionsExt` above.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn make_real_file_owner_writable(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    // NEVER follow or modify permissions through symlinks.
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            // On Windows, `set_readonly(false)` clears only the DOS `FILE_ATTRIBUTE_READONLY`
            // attribute on this ephemeral profile file so zero-overwrite and unlink can proceed;
            // it does not grant world-writable ACLs. Unix platforms explicitly enforce
            // owner-only `0o600` modes via `PermissionsExt` above.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn zero_overwrite_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    make_real_file_owner_writable(path);
    let len = meta.len();
    if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
        let zeros = vec![0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let chunk_len =
                usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(zeros.len());
            if file.write_all(&zeros[..chunk_len]).is_err() {
                break;
            }
            remaining = remaining.saturating_sub(chunk_len as u64);
        }
        let _ = file.flush();
    }
}

fn wipe_and_remove_ephemeral_dir(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        let _ = fs::remove_file(dir);
        return;
    }
    if file_type.is_file() {
        zero_overwrite_file(dir);
        let _ = fs::remove_file(dir);
        return;
    }
    if file_type.is_dir() {
        make_real_dir_owner_writable(dir);
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let child_path = entry.path();
                if let Ok(child_meta) = fs::symlink_metadata(&child_path) {
                    let child_type = child_meta.file_type();
                    if child_type.is_symlink() {
                        let _ = fs::remove_file(&child_path);
                    } else if child_type.is_dir() {
                        wipe_and_remove_ephemeral_dir(&child_path);
                    } else if child_type.is_file() {
                        zero_overwrite_file(&child_path);
                        let _ = fs::remove_file(&child_path);
                    } else {
                        // Unlink special files (e.g., LibreOffice `OSL_PIPE_*` Unix domain
                        // sockets or FIFOs) without opening or blocking on them.
                        let _ = fs::remove_file(&child_path);
                    }
                }
            }
        }
        let _ = fs::remove_dir(dir);
    } else {
        // Fallback for non-regular special files at top level (sockets, FIFOs).
        let _ = fs::remove_file(dir);
    }
}

fn select_ephemeral_profile_base_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let dev_shm = Path::new("/dev/shm");
        if dev_shm.is_dir()
            && fs::symlink_metadata(dev_shm).is_ok_and(|m| !m.file_type().is_symlink())
        {
            return dev_shm.to_path_buf();
        }
    }
    #[cfg(target_os = "macos")]
    {
        // On macOS, `std::env::temp_dir()` is `/var/folders/<2>/<30+>/T/` (~50 bytes), leaving
        // insufficient headroom beneath `SUN_LEN` (104 bytes) for LibreOffice's
        // `OSL_PIPE_<uid>_SingleOfficeIPC_<32-hex>` Unix domain socket inside `<root>/tmp`.
        // Prefer the real `/private/tmp` directory (12 bytes, non-symlink) while still
        // enforcing atomic owner-only `0o700` creation in `create_owner_only_dir`.
        let private_tmp = Path::new("/private/tmp");
        if private_tmp.is_dir()
            && fs::symlink_metadata(private_tmp).is_ok_and(|m| !m.file_type().is_symlink())
        {
            return private_tmp.to_path_buf();
        }
    }
    std::env::temp_dir()
}

/// Ephemeral per-session `-env:UserInstallation` profile directory for external
/// headless editor workers (`VEIL_EDITOR_BINARY`), seeded with locked-down
/// `user/registrymodifications.xcu` and zero-overwritten + removed recursively on `Drop`.
#[derive(Debug)]
pub struct EphemeralLibreOfficeProfile {
    root: PathBuf,
    user_dir: PathBuf,
    tmp_dir: PathBuf,
    cache_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    file_uri: String,
}

impl EphemeralLibreOfficeProfile {
    /// Provisions a unique owner-only ephemeral profile directory, preferring `/dev/shm`
    /// `tmpfs` on Linux, `/private/tmp` on macOS (to keep `OSL_PIPE_*` sockets beneath
    /// `SUN_LEN = 104`), and falling back to the OS temporary directory.
    pub fn create() -> Result<Self, DesktopError> {
        let preferred = select_ephemeral_profile_base_dir();
        match Self::create_in_base(&preferred) {
            Ok(profile) => Ok(profile),
            Err(primary_err) => {
                let fallback = std::env::temp_dir();
                if fallback == preferred {
                    Err(primary_err)
                } else {
                    Self::create_in_base(&fallback)
                }
            }
        }
    }

    /// Provisions a unique owner-only ephemeral profile inside `base_dir`.
    pub fn create_in_base(base_dir: &Path) -> Result<Self, DesktopError> {
        if !base_dir.is_absolute() {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "ephemeral profile base directory `{}` must be absolute",
                base_dir.display()
            )));
        }
        // Keep the directory name compact (`vlo-<16-hex>`, 20 bytes, 64 pure CSPRNG bits
        // from non-version/variant UUIDv4 bytes) so LibreOffice's
        // `<root>/tmp/OSL_PIPE_<uid>_SingleOfficeIPC_<32-hex>` Unix domain socket stays
        // beneath `SUN_LEN` on both macOS (104 bytes: 33 + 5 + 61 = 99 bytes) and Linux
        // (108 bytes: 29 + 5 + 62 = 96 bytes).
        let uuid_bytes = Uuid::new_v4().into_bytes();
        let rand_u64 = u64::from_be_bytes([
            uuid_bytes[0],
            uuid_bytes[1],
            uuid_bytes[2],
            uuid_bytes[3],
            uuid_bytes[4],
            uuid_bytes[5],
            uuid_bytes[9],
            uuid_bytes[10],
        ]);
        let root = base_dir.join(format!("vlo-{rand_u64:016x}"));
        create_owner_only_dir(&root)?;

        let user_dir = root.join("user");
        let tmp_dir = root.join("tmp");
        let cache_dir = root.join("cache");
        let config_dir = root.join("config");
        let data_dir = root.join("data");

        let init_res = (|| -> Result<String, DesktopError> {
            for sub in [&user_dir, &tmp_dir, &cache_dir, &config_dir, &data_dir] {
                create_owner_only_dir(sub)?;
            }
            let xcu_path = user_dir.join("registrymodifications.xcu");
            write_owner_only_file(&xcu_path, HARDENED_LIBREOFFICE_REGISTRY_XCU.as_bytes())?;
            path_to_file_uri(&root)
        })();

        match init_res {
            Ok(file_uri) => Ok(Self {
                root,
                user_dir,
                tmp_dir,
                cache_dir,
                config_dir,
                data_dir,
                file_uri,
            }),
            Err(err) => {
                wipe_and_remove_ephemeral_dir(&root);
                Err(err)
            }
        }
    }

    /// Returns the absolute root directory of this ephemeral profile.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    /// Returns the path to the seeded hardened `user/registrymodifications.xcu`.
    #[must_use]
    pub fn registry_xcu_path(&self) -> PathBuf {
        self.user_dir.join("registrymodifications.xcu")
    }

    /// Returns the RFC 8089 `file://...` URI for `-env:UserInstallation=...`.
    #[must_use]
    pub fn file_uri(&self) -> &str {
        &self.file_uri
    }

    /// Returns isolated `HOME`, `XDG_*`, and temporary directory environment variables pointing
    /// strictly inside this ephemeral profile so the child never touches user home directories.
    #[must_use]
    pub fn isolated_env_vars(&self) -> Vec<(String, String)> {
        #[allow(unused_mut)]
        let mut vars = vec![
            ("HOME".to_owned(), self.root.to_string_lossy().into_owned()),
            (
                "XDG_CONFIG_HOME".to_owned(),
                self.config_dir.to_string_lossy().into_owned(),
            ),
            (
                "XDG_CACHE_HOME".to_owned(),
                self.cache_dir.to_string_lossy().into_owned(),
            ),
            (
                "XDG_DATA_HOME".to_owned(),
                self.data_dir.to_string_lossy().into_owned(),
            ),
            (
                "TMPDIR".to_owned(),
                self.tmp_dir.to_string_lossy().into_owned(),
            ),
        ];
        #[cfg(windows)]
        {
            vars.push((
                "TEMP".to_owned(),
                self.tmp_dir.to_string_lossy().into_owned(),
            ));
            vars.push((
                "TMP".to_owned(),
                self.tmp_dir.to_string_lossy().into_owned(),
            ));
            vars.push((
                "USERPROFILE".to_owned(),
                self.root.to_string_lossy().into_owned(),
            ));
            vars.push((
                "APPDATA".to_owned(),
                self.config_dir.to_string_lossy().into_owned(),
            ));
            vars.push((
                "LOCALAPPDATA".to_owned(),
                self.cache_dir.to_string_lossy().into_owned(),
            ));
        }
        vars
    }
}

impl Drop for EphemeralLibreOfficeProfile {
    fn drop(&mut self) {
        wipe_and_remove_ephemeral_dir(&self.root);
    }
}

// ---------------------------------------------------------------------------
// LocalHeadlessEditorBackend (veil-sandbox Executor + Persistent Supervisor)
// ---------------------------------------------------------------------------

/// Configuration for [`LocalHeadlessEditorBackend`].
#[derive(Debug, Clone)]
pub struct LocalHeadlessEditorConfig {
    /// Optional path to a local headless editor executable (e.g., `LibreOffice` `soffice`
    /// or a test helper binary). When `None`, runs the pure-Rust embedded in-memory
    /// engine while still binding and verifying the isolated loopback/IPC endpoint.
    pub executable: Option<PathBuf>,
    /// Optional additional CLI arguments passed to `executable`.
    pub extra_args: Vec<String>,
    /// When `true` (default for `LibreOffice` `soffice`), passes hardened headless flags
    /// (`--headless --norestore --nolockcheck --nodefault --nofirststartwizard --nologo`
    /// plus `-env:UserInstallation=file://...`) with zero unauthenticated UNO TCP ports.
    pub use_libreoffice_flags: bool,
}

impl LocalHeadlessEditorConfig {
    /// Validates that any configured external editor binary path is strictly absolute
    /// (failing closed on relative paths per ADR-001 §4) and that `extra_args` cannot
    /// inject `--accept` UNO ports or override `-env:UserInstallation` when `LibreOffice`
    /// hardening flags are enabled.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if let Some(exe) = &self.executable
            && !exe.is_absolute()
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "editor executable path `{}` must be an absolute path",
                exe.display()
            )));
        }
        if self.use_libreoffice_flags {
            for arg in &self.extra_args {
                let lower = arg.trim().to_ascii_lowercase();
                if lower.starts_with("--accept")
                    || lower.starts_with("-accept")
                    || lower.starts_with("-env:userinstallation")
                    || lower.starts_with("--env:userinstallation")
                {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "extra_args may not supply `--accept` or `-env:UserInstallation` when LibreOffice hardening is enabled"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Default for LocalHeadlessEditorConfig {
    fn default() -> Self {
        let executable = std::env::var_os("VEIL_EDITOR_BINARY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            executable,
            extra_args: Vec::new(),
            use_libreoffice_flags: true,
        }
    }
}

struct SupervisorSpawnRequest {
    executor: Arc<dyn SandboxExecutor>,
    adaptive_fallback_allowed: bool,
    spec: SandboxSpawnSpec,
    policy: SandboxPolicy,
    purge_registry: PurgeRegistry,
    reply: mpsc::Sender<Result<Option<u32>, DesktopError>>,
}

enum SupervisorCommand {
    Spawn(Box<SupervisorSpawnRequest>),
    HealthCheck {
        reply: mpsc::Sender<(bool, Option<u32>, Option<String>)>,
    },
    Stop {
        reply: mpsc::Sender<()>,
    },
    Shutdown,
}

/// Persistent supervisor thread that owns `Box<dyn SandboxProcess>` so Linux
/// `PR_SET_PDEATHSIG(SIGKILL)` never kills a running editor worker when a short-lived
/// caller thread (such as a Tokio blocking-pool thread or concurrent test thread) exits.
struct SandboxProcessSupervisor {
    tx: mpsc::Sender<SupervisorCommand>,
    join: Option<JoinHandle<()>>,
}

impl SandboxProcessSupervisor {
    fn start() -> Result<Self, DesktopError> {
        let (tx, rx) = mpsc::channel::<SupervisorCommand>();
        let join = thread::Builder::new()
            .name("veil-editor-sandbox-supervisor".to_owned())
            .spawn(move || {
                let mut active_process: Option<Box<dyn SandboxProcess>> = None;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        SupervisorCommand::Spawn(req) => {
                            let SupervisorSpawnRequest {
                                executor,
                                adaptive_fallback_allowed,
                                spec,
                                policy,
                                purge_registry,
                                reply,
                            } = *req;
                            if let Some(mut old) = active_process.take() {
                                let _ = old.terminate_and_reap();
                            }
                            let spawn_result = spawn_sandboxed_editor_worker(
                                &executor,
                                adaptive_fallback_allowed,
                                spec,
                                &policy,
                                &purge_registry,
                            );
                            match spawn_result {
                                Ok(proc_handle) => {
                                    let pid = proc_handle.pid();
                                    active_process = Some(proc_handle);
                                    let _ = reply.send(Ok(pid));
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(err));
                                }
                            }
                        }
                        SupervisorCommand::HealthCheck { reply } => {
                            let res = if let Some(proc_handle) = active_process.as_mut() {
                                match proc_handle.is_alive() {
                                    Ok(true) => (true, proc_handle.pid(), None),
                                    Ok(false) => {
                                        let _ = proc_handle.terminate_and_reap();
                                        active_process = None;
                                        (
                                            false,
                                            None,
                                            Some(
                                                "sandboxed headless editor worker exited unexpectedly"
                                                    .to_owned(),
                                            ),
                                        )
                                    }
                                    Err(err) => (
                                        false,
                                        proc_handle.pid(),
                                        Some(format!(
                                            "sandboxed headless editor process probe failed: {err}"
                                        )),
                                    ),
                                }
                            } else {
                                (false, None, None)
                            };
                            let _ = reply.send(res);
                        }
                        SupervisorCommand::Stop { reply } => {
                            if let Some(mut proc_handle) = active_process.take() {
                                let _ = proc_handle.terminate_and_reap();
                            }
                            let _ = reply.send(());
                        }
                        SupervisorCommand::Shutdown => {
                            if let Some(mut proc_handle) = active_process.take() {
                                let _ = proc_handle.terminate_and_reap();
                            }
                            break;
                        }
                    }
                }
                if let Some(mut proc_handle) = active_process.take() {
                    let _ = proc_handle.terminate_and_reap();
                }
            })
            .map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to spawn editor sandbox supervisor thread: {err}"
                ))
            })?;
        Ok(Self {
            tx,
            join: Some(join),
        })
    }

    fn spawn_worker(
        &self,
        executor: Arc<dyn SandboxExecutor>,
        adaptive_fallback_allowed: bool,
        spec: SandboxSpawnSpec,
        policy: SandboxPolicy,
        purge_registry: PurgeRegistry,
    ) -> Result<Option<u32>, DesktopError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(SupervisorCommand::Spawn(Box::new(SupervisorSpawnRequest {
                executor,
                adaptive_fallback_allowed,
                spec,
                policy,
                purge_registry,
                reply: reply_tx,
            })))
            .map_err(|_| {
                DesktopError::Runtime("editor sandbox supervisor thread is unavailable".to_owned())
            })?;
        reply_rx.recv().map_err(|_| {
            DesktopError::Runtime("editor sandbox supervisor dropped spawn reply".to_owned())
        })?
    }

    fn health_check(&self) -> (bool, Option<u32>, Option<String>) {
        let (reply_tx, reply_rx) = mpsc::channel();
        if self
            .tx
            .send(SupervisorCommand::HealthCheck { reply: reply_tx })
            .is_err()
        {
            return (
                false,
                None,
                Some("editor sandbox supervisor thread unavailable".to_owned()),
            );
        }
        reply_rx.recv().unwrap_or_else(|_| {
            (
                false,
                None,
                Some("editor sandbox supervisor dropped health reply".to_owned()),
            )
        })
    }

    fn stop_worker(&self) {
        let (reply_tx, reply_rx) = mpsc::channel();
        if self
            .tx
            .send(SupervisorCommand::Stop { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.recv();
        }
    }
}

impl Drop for SandboxProcessSupervisor {
    fn drop(&mut self) {
        let _ = self.tx.send(SupervisorCommand::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Validates that a configured absolute external editor executable exists, resolves to a
/// regular file, and (on Unix) carries at least one execute permission bit before invoking
/// any real OS sandbox executor (including wrapper launchers such as macOS
/// `/usr/bin/sandbox-exec`).
fn validate_external_editor_executable(exe: &Path) -> Result<(), DesktopError> {
    let metadata = fs::metadata(exe).map_err(|err| {
        DesktopError::Runtime(format!(
            "configured headless editor executable `{}` is not accessible: {err}",
            exe.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(DesktopError::Runtime(format!(
            "configured headless editor executable `{}` is not a regular file",
            exe.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(DesktopError::Runtime(format!(
                "configured headless editor executable `{}` does not have execute permission bits set",
                exe.display()
            )));
        }
    }
    Ok(())
}

fn spawn_sandboxed_editor_worker(
    executor: &Arc<dyn SandboxExecutor>,
    adaptive_fallback_allowed: bool,
    spec: SandboxSpawnSpec,
    policy: &SandboxPolicy,
    purge_registry: &PurgeRegistry,
) -> Result<Box<dyn SandboxProcess>, DesktopError> {
    let try_spawn = |exec: &dyn SandboxExecutor,
                     spawn_spec: SandboxSpawnSpec|
     -> Result<Box<dyn SandboxProcess>, DesktopError> {
        let mut proc_handle = exec
            .spawn(spawn_spec, policy, purge_registry)
            .map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to spawn sandboxed headless editor process via `{}`: {err}",
                    exec.name()
                ))
            })?;
        match proc_handle.is_alive() {
            Ok(true) => Ok(proc_handle),
            Ok(false) => {
                let _ = proc_handle.terminate_and_reap();
                Err(DesktopError::Runtime(
                    "sandboxed headless editor process exited immediately after launch".to_owned(),
                ))
            }
            Err(err) => {
                let _ = proc_handle.terminate_and_reap();
                Err(DesktopError::Runtime(format!(
                    "failed to probe sandboxed headless editor process liveness: {err}"
                )))
            }
        }
    };

    match try_spawn(executor.as_ref(), spec.clone()) {
        Ok(proc_handle) => Ok(proc_handle),
        Err(primary_err) if adaptive_fallback_allowed && executor.name() != "os-anonymous-pipe" => {
            tracing::warn!(
                primary_executor = executor.name(),
                error = %primary_err,
                "native OS sandbox could not execute external headless binary in PlatformAdaptive mode; falling back to veil-sandbox OsPipeSandboxExecutor"
            );
            let pipe_exec = OsPipeSandboxExecutor::new();
            try_spawn(&pipe_exec, spec)
        }
        Err(err) => Err(err),
    }
}

enum ExecutorSource {
    Posture(Arc<SandboxPostureManager>),
    Explicit(Arc<dyn SandboxExecutor>),
}

impl fmt::Debug for ExecutorSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Posture(p) => f.debug_tuple("Posture").field(p).finish(),
            Self::Explicit(e) => f.debug_tuple("Explicit").field(&e.name()).finish(),
        }
    }
}

struct LocalHeadlessState {
    health: EditorRuntimeHealth,
    listener: Option<TcpListener>,
    bound_endpoint: Option<String>,
    pid: Option<u32>,
    has_external_worker: bool,
    ephemeral_profile: Option<EphemeralLibreOfficeProfile>,
    worker_purge_registry: Option<PurgeRegistry>,
    detail: String,
}

impl LocalHeadlessState {
    fn stopped(detail: impl Into<String>) -> Self {
        Self {
            health: EditorRuntimeHealth::Stopped,
            listener: None,
            bound_endpoint: None,
            pid: None,
            has_external_worker: false,
            ephemeral_profile: None,
            worker_purge_registry: None,
            detail: detail.into(),
        }
    }
}

/// Real local headless editor runtime adapter supporting:
/// - Sandboxed external worker execution strictly via `veil-sandbox::SandboxExecutor`
///   (zero raw unsandboxed `Command::new` spawns, zero unauthenticated loopback UNO TCP ports),
/// - Per-session ephemeral `-env:UserInstallation=file://...` profile with hardened
///   `user/registrymodifications.xcu` zero-overwritten and removed on teardown,
/// - Persistent supervisor thread preserving Linux `PR_SET_PDEATHSIG(SIGKILL)` semantics
///   across short-lived caller threads, and
/// - Deterministic child + grandchild process-tree teardown (cgroups / `killpg` on Unix,
///   Job Object `TerminateJobObject` + `KILL_ON_JOB_CLOSE` on Windows).
pub struct LocalHeadlessEditorBackend {
    cfg: LocalHeadlessEditorConfig,
    executor_source: ExecutorSource,
    lifecycle_lock: Mutex<()>,
    stop_epoch: AtomicU64,
    supervisor: Mutex<Option<SandboxProcessSupervisor>>,
    state: Mutex<LocalHeadlessState>,
}

impl fmt::Debug for LocalHeadlessEditorBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock_unpoisoned(&self.state);
        f.debug_struct("LocalHeadlessEditorBackend")
            .field("executable_configured", &self.cfg.executable.is_some())
            .field("use_libreoffice_flags", &self.cfg.use_libreoffice_flags)
            .field("health", &guard.health)
            .field("bound_endpoint", &guard.bound_endpoint)
            .field("pid", &guard.pid)
            .finish_non_exhaustive()
    }
}

impl LocalHeadlessEditorBackend {
    /// Creates a new [`LocalHeadlessEditorBackend`] from `cfg` using the default
    /// platform-adaptive [`SandboxPostureManager`].
    #[must_use]
    pub fn new(cfg: LocalHeadlessEditorConfig) -> Self {
        let posture = Arc::new(SandboxPostureManager::new(SandboxSecurityConfig::default()));
        Self::with_sandbox_posture(cfg, posture)
    }

    /// Creates a new [`LocalHeadlessEditorBackend`] governed by an explicit
    /// [`SandboxPostureManager`] (enforcing `StrictFailClosed` vs `PlatformAdaptive`).
    #[must_use]
    pub fn with_sandbox_posture(
        cfg: LocalHeadlessEditorConfig,
        posture: Arc<SandboxPostureManager>,
    ) -> Self {
        Self {
            cfg,
            executor_source: ExecutorSource::Posture(posture),
            lifecycle_lock: Mutex::new(()),
            stop_epoch: AtomicU64::new(0),
            supervisor: Mutex::new(None),
            state: Mutex::new(LocalHeadlessState::stopped("initialized (not started)")),
        }
    }

    /// Creates a new [`LocalHeadlessEditorBackend`] using an explicit `veil-sandbox`
    /// [`SandboxExecutor`] (useful for deterministic testing or custom confinement policies).
    #[must_use]
    pub fn with_sandbox_executor(
        cfg: LocalHeadlessEditorConfig,
        executor: Arc<dyn SandboxExecutor>,
    ) -> Self {
        Self {
            cfg,
            executor_source: ExecutorSource::Explicit(executor),
            lifecycle_lock: Mutex::new(()),
            stop_epoch: AtomicU64::new(0),
            supervisor: Mutex::new(None),
            state: Mutex::new(LocalHeadlessState::stopped("initialized (not started)")),
        }
    }

    /// Creates a [`LocalHeadlessEditorBackend`] running in embedded in-memory mode
    /// with real loopback socket verification and zero external binary requirement.
    #[must_use]
    pub fn embedded_only() -> Self {
        Self::new(LocalHeadlessEditorConfig {
            executable: None,
            extra_args: Vec::new(),
            use_libreoffice_flags: true,
        })
    }

    /// Builds hardened command-line arguments for a `LibreOffice` headless invocation using
    /// an ephemeral `-env:UserInstallation=<file://...>` profile and ZERO loopback UNO TCP ports.
    #[must_use]
    pub fn build_libreoffice_args(user_installation_uri: &str) -> Vec<String> {
        vec![
            "--headless".to_owned(),
            "--invisible".to_owned(),
            "--norestore".to_owned(),
            "--nolockcheck".to_owned(),
            "--nodefault".to_owned(),
            "--nofirststartwizard".to_owned(),
            "--nologo".to_owned(),
            "-env:SAL_ENABLE_FILE_LOCKING=0".to_owned(),
            "-env:SAL_DISABLE_RECOVERY=1".to_owned(),
            format!("-env:UserInstallation={user_installation_uri}"),
        ]
    }

    /// Validates `hardening` and `user_installation_uri` fail-closed, then builds hardened
    /// `LibreOffice` CLI arguments that disable auto-save, lockfiles, crash-recovery dumps,
    /// backups, recent files, and unauthenticated loopback UNO sockets.
    pub fn build_libreoffice_hardening_args(
        user_installation_uri: &str,
        hardening: &EditorPersistenceHardening,
    ) -> Result<Vec<String>, DesktopError> {
        hardening.validate()?;
        if !user_installation_uri.starts_with("file://")
            || user_installation_uri
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "LibreOffice UserInstallation must be a valid whitespace-free `file://` URI"
                    .to_owned(),
            ));
        }
        Ok(Self::build_libreoffice_args(user_installation_uri))
    }

    fn resolve_executor(&self) -> Result<(Arc<dyn SandboxExecutor>, bool), DesktopError> {
        match &self.executor_source {
            ExecutorSource::Posture(posture) => {
                let exec = posture.executor()?;
                let adaptive =
                    posture.config().enforcement == SandboxEnforcementMode::PlatformAdaptive;
                if adaptive && self.cfg.use_libreoffice_flags {
                    // Legacy external `soffice` requires writable access to its ephemeral
                    // `-env:UserInstallation` profile and spawns `soffice.bin`, which strict
                    // single-process read-only OS sandboxes (`linux-namespaces`, `macos-app-sandbox`,
                    // `windows-appcontainer`) forbid. In `PlatformAdaptive` mode run it via
                    // `veil-sandbox::OsPipeSandboxExecutor` (retaining `env_clear`, `RLIMIT_CORE=0`,
                    // `PR_SET_PDEATHSIG`, Unix `setpgid`+`killpg`, and Win32 Job Object teardown).
                    // `StrictFailClosed` NEVER degrades and keeps `exec` unmodified.
                    return Ok((Arc::new(OsPipeSandboxExecutor::new()), false));
                }
                Ok((exec, adaptive))
            }
            ExecutorSource::Explicit(exec) => Ok((Arc::clone(exec), false)),
        }
    }

    fn stop_active_worker_and_profile(&self) {
        if let Some(sup) = lock_unpoisoned(&self.supervisor).as_ref() {
            sup.stop_worker();
        }
        let (purge_reg, profile) = {
            let mut guard = lock_unpoisoned(&self.state);
            guard.pid = None;
            guard.has_external_worker = false;
            (
                guard.worker_purge_registry.take(),
                guard.ephemeral_profile.take(),
            )
        };
        if let Some(reg) = purge_reg {
            let _ = reg.on_file_close();
        }
        // Drop and zero-wipe ephemeral profile strictly AFTER child+grandchild process tree is reaped.
        drop(profile);
    }
}

impl EditorRuntimeBackend for LocalHeadlessEditorBackend {
    fn backend_kind(&self) -> &'static str {
        if self.cfg.executable.is_some() {
            "local_headless_process"
        } else {
            "local_embedded_in_memory"
        }
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;
        self.cfg.validate()?;

        // Enforce sandbox posture policy before starting external or embedded runtime.
        let (executor, adaptive_fallback_allowed) = self.resolve_executor()?;

        // Serialize `start()` and `stop()` transitions so concurrent starts never
        // overwrite or orphan a live sandboxed worker.
        let _lifecycle = lock_unpoisoned(&self.lifecycle_lock);
        let start_stop_epoch = self.stop_epoch.load(Ordering::SeqCst);

        // Deterministically reap any prior worker and wipe prior ephemeral profile first.
        self.stop_active_worker_and_profile();
        {
            let mut guard = lock_unpoisoned(&self.state);
            guard.listener = None;
            guard.bound_endpoint = None;
            guard.health = EditorRuntimeHealth::Starting;
            "starting local headless editor backend".clone_into(&mut guard.detail);
        }

        if self.stop_epoch.load(Ordering::SeqCst) != start_stop_epoch {
            let mut guard = lock_unpoisoned(&self.state);
            guard.health = EditorRuntimeHealth::Stopped;
            "start preempted by stop".clone_into(&mut guard.detail);
            return Err(DesktopError::SessionLocked(
                "editor backend start preempted by forced teardown".to_owned(),
            ));
        }

        let (listener, bound_endpoint) = if self.cfg.executable.is_some() {
            // External worker mode NEVER opens an unauthenticated loopback TCP port or
            // performs a bind-then-drop TOCTOU port probe (Story #91 AC4 + Comment #1).
            let endpoint = match &config.bind.endpoint {
                EditorBindEndpoint::OsIpcChannel { name } => format!("ipc://{name}"),
                EditorBindEndpoint::LoopbackTcp { .. } => {
                    format!("sandbox-pipe://veil-editor-{}", Uuid::new_v4().simple())
                }
            };
            (None, endpoint)
        } else {
            match &config.bind.endpoint {
                EditorBindEndpoint::LoopbackTcp { bind_addr, port } => {
                    let probe_listener = TcpListener::bind((*bind_addr, *port)).map_err(|err| {
                        DesktopError::Runtime(format!(
                            "failed to bind editor loopback socket on {bind_addr}:{port}: {err}"
                        ))
                    })?;
                    let local_addr = probe_listener.local_addr().map_err(|err| {
                        DesktopError::Runtime(format!(
                            "failed to inspect bound editor loopback socket: {err}"
                        ))
                    })?;
                    if !local_addr.ip().is_loopback() {
                        return Err(DesktopError::SecurityPolicyViolation(format!(
                            "OS bound non-loopback address `{local_addr}` for editor runtime"
                        )));
                    }
                    (Some(probe_listener), local_addr.to_string())
                }
                EditorBindEndpoint::OsIpcChannel { name } => (None, format!("ipc://{name}")),
            }
        };

        let mut spawned_pid: Option<u32> = None;
        let mut ephemeral_profile: Option<EphemeralLibreOfficeProfile> = None;
        let mut worker_purge_registry: Option<PurgeRegistry> = None;

        if let Some(exe) = &self.cfg.executable {
            if executor.platform() != SandboxPlatform::Mock {
                validate_external_editor_executable(exe)?;
            }
            let profile = EphemeralLibreOfficeProfile::create()?;
            let mut args: Vec<String> = Vec::new();
            if self.cfg.use_libreoffice_flags {
                let lo_args = Self::build_libreoffice_hardening_args(
                    profile.file_uri(),
                    &config.persistence_hardening,
                )?;
                args.extend(lo_args);
            }
            if !self.cfg.extra_args.is_empty() {
                args.extend(self.cfg.extra_args.iter().cloned());
            }

            let mut spec = SandboxSpawnSpec::new(exe.clone(), "veil-headless-editor")
                .with_args(args)
                .with_env("VEIL_EDITOR_NETWORK_DISABLED", "1")
                .with_env("VEIL_EDITOR_ENDPOINT", &bound_endpoint);
            for (k, v) in config.persistence_hardening.env_vars() {
                spec = spec.with_env(k, v);
            }
            for (k, v) in profile.isolated_env_vars() {
                spec = spec.with_env(k, v);
            }
            #[cfg(windows)]
            {
                if let Some(sysroot) = std::env::var_os("SYSTEMROOT") {
                    spec = spec.with_env("SYSTEMROOT", sysroot.to_string_lossy().into_owned());
                }
            }

            let mut policy = SandboxPolicy::hardened_default();
            if self.cfg.use_libreoffice_flags {
                // `soffice` launcher spawns grandchild `soffice.bin`; deterministic teardown
                // is enforced via Unix process-group `killpg`/cgroups and Windows Job Object.
                policy.mitigations.disallow_child_process_creation = false;
            }

            let purge_reg = PurgeRegistry::new();
            let pid = {
                let mut sup_slot = lock_unpoisoned(&self.supervisor);
                if sup_slot.is_none() {
                    *sup_slot = Some(SandboxProcessSupervisor::start()?);
                }
                let sup = sup_slot.as_ref().ok_or_else(|| {
                    DesktopError::Runtime("editor sandbox supervisor unavailable".to_owned())
                })?;
                sup.spawn_worker(
                    executor,
                    adaptive_fallback_allowed,
                    spec,
                    policy,
                    purge_reg.clone(),
                )?
            };

            spawned_pid = pid;
            ephemeral_profile = Some(profile);
            worker_purge_registry = Some(purge_reg);
        }

        // If `stop()` arrived while binding/spawning, immediately kill+reap the newly
        // spawned process tree and zero-wipe the ephemeral profile without marking `Healthy`.
        if self.stop_epoch.load(Ordering::SeqCst) != start_stop_epoch {
            if let Some(sup) = lock_unpoisoned(&self.supervisor).as_ref() {
                sup.stop_worker();
            }
            if let Some(reg) = worker_purge_registry {
                let _ = reg.on_file_close();
            }
            drop(ephemeral_profile);
            drop(listener);
            let mut guard = lock_unpoisoned(&self.state);
            guard.listener = None;
            guard.bound_endpoint = None;
            guard.pid = None;
            guard.has_external_worker = false;
            guard.ephemeral_profile = None;
            guard.worker_purge_registry = None;
            guard.health = EditorRuntimeHealth::Stopped;
            "start preempted by stop".clone_into(&mut guard.detail);
            return Err(DesktopError::SessionLocked(
                "editor backend start preempted by forced teardown".to_owned(),
            ));
        }

        let has_external_worker = self.cfg.executable.is_some();
        let detail = if has_external_worker {
            format!("sandboxed headless process active on {bound_endpoint} (network disabled)")
        } else {
            format!("in-memory embedded engine bound to {bound_endpoint} (network disabled)")
        };

        let mut guard = lock_unpoisoned(&self.state);
        guard.health = EditorRuntimeHealth::Healthy;
        guard.listener = listener;
        guard.bound_endpoint = Some(bound_endpoint.clone());
        guard.pid = spawned_pid;
        guard.has_external_worker = has_external_worker;
        guard.ephemeral_profile = ephemeral_profile;
        guard.worker_purge_registry = worker_purge_registry;
        guard.detail.clone_from(&detail);
        drop(guard);

        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some(bound_endpoint),
            pid: spawned_pid,
            external_network_disabled: true,
            detail,
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        let should_probe_worker = {
            let guard = lock_unpoisoned(&self.state);
            if guard.health == EditorRuntimeHealth::Stopped {
                return EditorBackendStatus {
                    backend_kind: self.backend_kind().to_owned(),
                    health: EditorRuntimeHealth::Stopped,
                    bound_endpoint: None,
                    pid: None,
                    external_network_disabled: true,
                    detail: guard.detail.clone(),
                };
            }
            guard.has_external_worker
        };

        if should_probe_worker {
            let probe = {
                let sup_guard = lock_unpoisoned(&self.supervisor);
                sup_guard
                    .as_ref()
                    .map(SandboxProcessSupervisor::health_check)
            };
            if let Some((alive, pid, err_detail)) = probe {
                let mut guard = lock_unpoisoned(&self.state);
                if guard.health != EditorRuntimeHealth::Stopped {
                    if alive {
                        guard.pid = pid;
                    } else {
                        guard.pid = None;
                        guard.has_external_worker = false;
                        guard.health = EditorRuntimeHealth::Degraded;
                        guard.detail = err_detail.unwrap_or_else(|| {
                            "sandboxed headless editor worker exited unexpectedly".to_owned()
                        });
                    }
                }
            }
        }

        let guard = lock_unpoisoned(&self.state);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: guard.health,
            bound_endpoint: guard.bound_endpoint.clone(),
            pid: guard.pid,
            external_network_disabled: true,
            detail: guard.detail.clone(),
        }
    }

    fn stop(&self, reason: &str) -> Result<(), DesktopError> {
        // Bump `stop_epoch` BEFORE acquiring `lifecycle_lock` so any in-flight `start()`
        // immediately observes preemption and reaps its worker before releasing the lock.
        self.stop_epoch.fetch_add(1, Ordering::SeqCst);
        let _lifecycle = lock_unpoisoned(&self.lifecycle_lock);
        self.stop_active_worker_and_profile();
        let mut guard = lock_unpoisoned(&self.state);
        guard.listener = None;
        guard.bound_endpoint = None;
        guard.health = EditorRuntimeHealth::Stopped;
        guard.detail = format!("stopped ({reason})");
        Ok(())
    }
}

impl Drop for LocalHeadlessEditorBackend {
    fn drop(&mut self) {
        let _ = self.stop("drop");
        // Drop supervisor thread cleanly after reaping active worker.
        drop(lock_unpoisoned(&self.supervisor).take());
    }
}

// ---------------------------------------------------------------------------
// SimulatedEditorBackend (Deterministic CI & Crash-Recovery Backend)
// ---------------------------------------------------------------------------

/// Observable counters for [`SimulatedEditorBackend`] verification in tests/CI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedBackendMetrics {
    /// Total number of successful starts performed.
    pub start_count: u32,
    /// Total number of `stop` calls executed.
    pub stop_count: u32,
    /// Whether the simulated runtime is currently marked running.
    pub running: bool,
    /// Last teardown reason supplied to `stop`.
    pub last_stop_reason: Option<String>,
}

struct SimulatedBackendState {
    health: EditorRuntimeHealth,
    listener: Option<TcpListener>,
    bound_endpoint: Option<String>,
    start_count: u32,
    stop_count: u32,
    fail_next_starts: u32,
    last_stop_reason: Option<String>,
    last_persistence_hardening: Option<EditorPersistenceHardening>,
    detail: String,
}

/// Deterministic [`EditorRuntimeBackend`] for headless CI and crash-recovery verification.
///
/// Still enforces `EditorRuntimeConfig::validate()` and binds real ephemeral loopback
/// TCP sockets when configured with `LoopbackTcp`, while providing deterministic crash
/// and start-failure injection hooks.
pub struct SimulatedEditorBackend {
    state: Mutex<SimulatedBackendState>,
}

impl fmt::Debug for SimulatedEditorBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock_unpoisoned(&self.state);
        f.debug_struct("SimulatedEditorBackend")
            .field("health", &guard.health)
            .field("bound_endpoint", &guard.bound_endpoint)
            .field("start_count", &guard.start_count)
            .field("stop_count", &guard.stop_count)
            .finish()
    }
}

impl Default for SimulatedEditorBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SimulatedEditorBackend {
    /// Constructs a new stopped [`SimulatedEditorBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SimulatedBackendState {
                health: EditorRuntimeHealth::Stopped,
                listener: None,
                bound_endpoint: None,
                start_count: 0,
                stop_count: 0,
                fail_next_starts: 0,
                last_stop_reason: None,
                last_persistence_hardening: None,
                detail: "simulated runtime initialized".to_owned(),
            }),
        }
    }

    /// Simulates an unexpected worker crash so the next health check reports `Degraded`.
    pub fn inject_crash(&self, reason: &str) {
        let mut guard = lock_unpoisoned(&self.state);
        guard.health = EditorRuntimeHealth::Degraded;
        guard.detail = format!("simulated crash: {reason}");
    }

    /// Forces the next `count` calls to `start()` to fail with `DesktopError::Runtime`.
    pub fn fail_next_starts(&self, count: u32) {
        let mut guard = lock_unpoisoned(&self.state);
        guard.fail_next_starts = count;
    }

    /// Returns deterministic backend lifecycle metrics.
    #[must_use]
    pub fn metrics(&self) -> SimulatedBackendMetrics {
        let guard = lock_unpoisoned(&self.state);
        SimulatedBackendMetrics {
            start_count: guard.start_count,
            stop_count: guard.stop_count,
            running: guard.health == EditorRuntimeHealth::Healthy,
            last_stop_reason: guard.last_stop_reason.clone(),
        }
    }

    /// Returns the most recent validated [`EditorPersistenceHardening`] applied on `start()`.
    #[must_use]
    pub fn last_persistence_hardening(&self) -> Option<EditorPersistenceHardening> {
        lock_unpoisoned(&self.state)
            .last_persistence_hardening
            .clone()
    }
}

impl EditorRuntimeBackend for SimulatedEditorBackend {
    fn backend_kind(&self) -> &'static str {
        "simulated_ci_runtime"
    }

    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;

        let mut guard = lock_unpoisoned(&self.state);
        if guard.fail_next_starts > 0 {
            guard.fail_next_starts -= 1;
            guard.health = EditorRuntimeHealth::Degraded;
            "simulated start failure".clone_into(&mut guard.detail);
            return Err(DesktopError::Runtime(
                "simulated editor runtime start failure".to_owned(),
            ));
        }

        let (listener, bound_endpoint) = match &config.bind.endpoint {
            EditorBindEndpoint::LoopbackTcp { bind_addr, port } => {
                let listener = TcpListener::bind((*bind_addr, *port)).map_err(|err| {
                    DesktopError::Runtime(format!(
                        "failed to bind simulated loopback socket on {bind_addr}:{port}: {err}"
                    ))
                })?;
                let local_addr = listener.local_addr().map_err(|err| {
                    DesktopError::Runtime(format!("failed to read loopback local_addr: {err}"))
                })?;
                (Some(listener), local_addr.to_string())
            }
            EditorBindEndpoint::OsIpcChannel { name } => (None, format!("ipc://{name}")),
        };

        guard.listener = listener;
        guard.bound_endpoint = Some(bound_endpoint.clone());
        guard.health = EditorRuntimeHealth::Healthy;
        guard.start_count = guard.start_count.saturating_add(1);
        guard.last_persistence_hardening = Some(config.persistence_hardening.clone());
        guard.detail = format!("simulated editor active on {bound_endpoint} (network disabled)");

        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some(bound_endpoint),
            pid: None,
            external_network_disabled: true,
            detail: guard.detail.clone(),
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        let guard = lock_unpoisoned(&self.state);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: guard.health,
            bound_endpoint: guard.bound_endpoint.clone(),
            pid: None,
            external_network_disabled: true,
            detail: guard.detail.clone(),
        }
    }

    fn stop(&self, reason: &str) -> Result<(), DesktopError> {
        let mut guard = lock_unpoisoned(&self.state);
        guard.listener = None;
        guard.bound_endpoint = None;
        guard.health = EditorRuntimeHealth::Stopped;
        guard.stop_count = guard.stop_count.saturating_add(1);
        guard.last_stop_reason = Some(reason.to_owned());
        guard.detail = format!("stopped ({reason})");
        Ok(())
    }
}

impl Drop for SimulatedEditorBackend {
    fn drop(&mut self) {
        let _ = self.stop("drop");
    }
}

// ---------------------------------------------------------------------------
// IPC DTOs for Embedded Editor Runtime
// ---------------------------------------------------------------------------

/// Request payload for `editor_open_session`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct EditorOpenSessionRequest {
    /// Active Rust-side document session ID returned by `open_document_session`.
    pub document_session_id: Uuid,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional explicit read-only posture (`M-10`). When `true`, allows opening an
    /// authenticated `ViewOnly` document session strictly in read-only mode (mutations
    /// remain rejected fail-closed). When `false` (default), `ViewOnly` sessions fail closed.
    #[serde(default)]
    pub read_only: bool,
}

/// Request payload for `editor_get_buffer`.
#[derive(Debug, Clone, Deserialize)]
pub struct EditorGetBufferRequest {
    /// Active editor / document session identifier.
    pub document_session_id: Uuid,
}

/// Request payload for `editor_apply_edit`.
#[derive(Debug, Clone, Deserialize)]
pub struct EditorApplyEditRequest {
    /// Active editor / document session identifier.
    pub document_session_id: Uuid,
    /// Structured mutation to apply to the in-memory document buffer.
    pub operation: EditorEditOperation,
}

/// Request payload for `editor_close_session`.
#[derive(Debug, Clone, Deserialize)]
pub struct EditorCloseSessionRequest {
    /// Active editor / document session identifier to close and zeroize.
    pub document_session_id: Uuid,
}

/// Non-secret health and transport posture snapshot returned by `editor_health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorHealthDto {
    /// Active runtime backend adapter identifier.
    pub backend_kind: String,
    /// Current supervised runtime health status.
    pub health: EditorRuntimeHealth,
    /// Bound loopback socket address or OS IPC channel URI when running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_endpoint: Option<String>,
    /// Supervised child process PID if an external headless process is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Always `true` — external network access is strictly disabled.
    pub external_network_disabled: bool,
    /// Always `true` — editor auto-save/backup/lockfile disk persistence is disabled.
    pub disk_persistence_disabled: bool,
    /// Active per-vector persistence hardening flags enforced by the runtime.
    #[serde(default)]
    pub persistence_hardening: EditorPersistenceHardening,
    /// Number of automatic crash restarts performed since last start/teardown.
    pub restart_count: u32,
    /// Maximum automatic crash restarts permitted before failing closed.
    pub max_restarts: u32,
    /// Number of currently open in-memory editor sessions.
    pub active_editor_sessions: usize,
    /// Human-readable non-secret status detail.
    pub detail: String,
    /// Last teardown trigger reason, if a teardown occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_teardown_reason: Option<String>,
}

/// Structured buffer and metadata snapshot returned by `editor_open_session`,
/// `editor_get_buffer`, and `editor_apply_edit`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorBufferDto {
    /// Associated Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Original document filename.
    pub original_filename: String,
    /// Virtual document path.
    pub virtual_path: String,
    /// Canonical editable document format (`.txt`, `.docx`, `.xlsx`, `.pptx`).
    pub format: EditableDocumentFormat,
    /// Monotonic in-memory editor revision counter (starts at `1`).
    pub revision: u64,
    /// Whether in-memory edits have been applied since open.
    pub dirty: bool,
    /// Serialized plaintext size in bytes (held strictly in Rust `SecretBuffer`).
    pub plaintext_bytes: usize,
    /// Lowercase hex SHA-256 digest of the current serialized plaintext bytes.
    pub plaintext_sha256: String,
    /// UTC timestamp when the editor session was opened.
    pub opened_at: DateTime<Utc>,
    /// UTC timestamp of the last edit or open.
    pub modified_at: DateTime<Utc>,
    /// Current runtime health posture.
    pub runtime: EditorHealthDto,
    /// Structured editable document content for the Tauri viewport.
    pub content: EditableDocumentContent,
}

impl Zeroize for EditorBufferDto {
    fn zeroize(&mut self) {
        self.content.zeroize();
        self.original_filename.zeroize();
        self.virtual_path.zeroize();
        self.plaintext_sha256.zeroize();
        self.plaintext_bytes = 0;
    }
}

impl Drop for EditorBufferDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for EditorBufferDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorBufferDto")
            .field("document_session_id", &self.document_session_id)
            .field("format", &self.format)
            .field("revision", &self.revision)
            .field("dirty", &self.dirty)
            .field("plaintext_bytes", &self.plaintext_bytes)
            .field("content", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Non-secret summary returned by `editor_close_session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorCloseSessionResponseDto {
    /// Closed editor / document session identifier.
    pub document_session_id: Uuid,
    /// Always `true` when the session was found and scrubbed.
    pub closed: bool,
    /// Number of registered [`veil_crypto::Purgeable`] targets zeroized.
    pub purged_targets: usize,
    /// Remaining open in-memory editor sessions.
    pub remaining_editor_sessions: usize,
}

/// Summary returned by forced runtime teardown (`shutdown_all_for_purge`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorTeardownSummary {
    /// Number of active editor sessions closed and zeroized.
    pub closed_editor_sessions: usize,
    /// Total number of `PurgeRegistry` targets scrubbed.
    pub purged_secret_targets: usize,
    /// Lifecycle trigger reason.
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Active Editor Session & Manager State
// ---------------------------------------------------------------------------

/// Host-side zero-IPC snapshot of an active Basic or Markdown Wiki editor buffer
/// captured into a swap-pinned [`SecretBuffer`] registered in the caller's [`PurgeRegistry`].
pub(crate) struct EditorDraftSnapshot {
    pub(crate) plaintext_handle: SharedSecretHandle<SecretBuffer>,
    pub(crate) editor_kind: DraftEditorKind,
    pub(crate) dirty: bool,
    pub(crate) revision: u64,
    pub(crate) format: EditableDocumentFormat,
}

impl fmt::Debug for EditorDraftSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorDraftSnapshot")
            .field("editor_kind", &self.editor_kind)
            .field("dirty", &self.dirty)
            .field("revision", &self.revision)
            .field("format", &self.format)
            .field("plaintext", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

struct ActiveEditorSession {
    document_session_id: Uuid,
    owner_session_id: Uuid,
    workspace_id: String,
    resource_id: String,
    original_filename: String,
    virtual_path: String,
    format: EditableDocumentFormat,
    read_only: bool,
    revision: u64,
    dirty: bool,
    opened_at: DateTime<Utc>,
    modified_at: DateTime<Utc>,
    plaintext_bytes: usize,
    plaintext_sha256: String,
    doc_purge_registry: PurgeRegistry,
    plaintext_handle: SharedSecretHandle<SecretBuffer>,
    content: EditableDocumentContent,
}

impl ActiveEditorSession {
    fn purge_and_zeroize(&mut self) -> usize {
        self.content.zeroize_contents();
        self.doc_purge_registry.on_file_close().purged_targets
    }

    fn to_dto(&self, runtime: EditorHealthDto) -> EditorBufferDto {
        EditorBufferDto {
            document_session_id: self.document_session_id,
            workspace_id: self.workspace_id.clone(),
            resource_id: self.resource_id.clone(),
            original_filename: self.original_filename.clone(),
            virtual_path: self.virtual_path.clone(),
            format: self.format,
            revision: self.revision,
            dirty: self.dirty,
            plaintext_bytes: self.plaintext_bytes,
            plaintext_sha256: self.plaintext_sha256.clone(),
            opened_at: self.opened_at,
            modified_at: self.modified_at,
            runtime,
            content: self.content.clone(),
        }
    }
}

impl Drop for ActiveEditorSession {
    fn drop(&mut self) {
        let _ = self.purge_and_zeroize();
    }
}

struct EditorManagerState {
    health: EditorRuntimeHealth,
    bound_endpoint: Option<String>,
    backend_pid: Option<u32>,
    restart_count: u32,
    detail: String,
    last_teardown_reason: Option<String>,
    teardown_epoch: u64,
    active_owner_session_id: Option<Uuid>,
    sessions: BTreeMap<Uuid, ActiveEditorSession>,
    registered_doc_hooks: BTreeMap<Uuid, Arc<AtomicBool>>,
}

/// Supervised Rust-core embedded document editor runtime manager.
///
/// Manages backend lifecycle (spawn, health probes, bounded crash recovery, forced
/// deterministic teardown), format routing, and zeroized in-memory document buffers
/// without ever writing plaintext to disk or relaxing Tauri's strict CSP.
pub struct EditorRuntimeManager {
    config: EditorRuntimeConfig,
    backend: Arc<dyn EditorRuntimeBackend>,
    runtime_purge_registry: PurgeRegistry,
    lifecycle_lock: Mutex<()>,
    teardown_cv: Condvar,
    inner: Mutex<EditorManagerState>,
}

impl fmt::Debug for EditorRuntimeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock_unpoisoned(&self.inner);
        f.debug_struct("EditorRuntimeManager")
            .field("backend_kind", &self.backend.backend_kind())
            .field("health", &guard.health)
            .field("bound_endpoint", &guard.bound_endpoint)
            .field("restart_count", &guard.restart_count)
            .field("active_editor_sessions", &guard.sessions.len())
            .finish_non_exhaustive()
    }
}

impl EditorRuntimeManager {
    /// Constructs a validated [`EditorRuntimeManager`] with a custom backend.
    ///
    /// Fails closed immediately if `config` violates loopback/IPC or disk-persistence invariants.
    pub fn new(
        config: EditorRuntimeConfig,
        backend: Arc<dyn EditorRuntimeBackend>,
    ) -> Result<Self, DesktopError> {
        config.validate()?;
        Ok(Self {
            config,
            backend,
            runtime_purge_registry: PurgeRegistry::new(),
            lifecycle_lock: Mutex::new(()),
            teardown_cv: Condvar::new(),
            inner: Mutex::new(EditorManagerState {
                health: EditorRuntimeHealth::Stopped,
                bound_endpoint: None,
                backend_pid: None,
                restart_count: 0,
                detail: "editor runtime ready (stopped)".to_owned(),
                last_teardown_reason: None,
                teardown_epoch: 0,
                active_owner_session_id: None,
                sessions: BTreeMap::new(),
                registered_doc_hooks: BTreeMap::new(),
            }),
        })
    }

    /// Constructs the default production [`EditorRuntimeManager`] using
    /// [`LocalHeadlessEditorBackend`] governed by the default [`SandboxPostureManager`].
    pub fn new_default() -> Result<Self, DesktopError> {
        let posture = Arc::new(SandboxPostureManager::new(SandboxSecurityConfig::default()));
        Self::new_with_sandbox_posture(posture)
    }

    /// Constructs the production [`EditorRuntimeManager`] governed by `sandbox_posture`
    /// so strict OS sandbox enforcement applies uniformly to external editor workers.
    pub fn new_with_sandbox_posture(
        sandbox_posture: Arc<SandboxPostureManager>,
    ) -> Result<Self, DesktopError> {
        let config = EditorRuntimeConfig::default();
        let local_cfg = LocalHeadlessEditorConfig::default();
        local_cfg.validate()?;
        let backend = Arc::new(LocalHeadlessEditorBackend::with_sandbox_posture(
            local_cfg,
            sandbox_posture,
        ));
        Self::new(config, backend)
    }

    /// Attaches `Weak` lifecycle cleanup hooks to ALL desktop security registries:
    /// 1. `state.session_purge_registry()` (`lock_session`, `logout`, login switch,
    ///    `WindowEvent::CloseRequested`/`Destroyed`, `RunEvent::ExitRequested`/`Exit`, token expiry)
    /// 2. `state.register_document_close_hook(...)` (explicit close, workspace switch, claim expiry)
    /// 3. `state.register_document_loss_hook(...)` (OS display-capture protection loss)
    /// 4. `state.watermark_state().register_fail_closed_hook(...)` (`#44` watermark tamper/fail-closed)
    ///
    /// Deterministically tears down the editor runtime / affected session and zeroizes all
    /// editor buffers without creating an `Arc` reference cycle.
    pub fn attach_to_desktop_state(self: &Arc<Self>, state: &DesktopAppState) -> u64 {
        let weak_session = Arc::downgrade(self);
        let hook_id = state.session_purge_registry().register_hook(move |reason| {
            if let Some(manager) = weak_session.upgrade() {
                let _ = manager.shutdown_all_for_purge(&format!("session_purge:{reason:?}"));
            }
        });

        let weak_doc_close = Arc::downgrade(self);
        state.register_document_close_hook(move |doc_id| {
            weak_doc_close.upgrade().map_or(0, |manager| {
                manager
                    .close_session(doc_id)
                    .map_or(0, |resp| resp.purged_targets)
            })
        });

        let weak_doc_path_sync = Arc::downgrade(self);
        state.register_document_path_sync_hook(move |doc_id, virtual_path, original_filename| {
            weak_doc_path_sync.upgrade().is_some_and(|manager| {
                manager.sync_session_path(doc_id, virtual_path, original_filename)
            })
        });

        let weak_loss = Arc::downgrade(self);
        state.register_document_loss_hook(move || {
            weak_loss.upgrade().map_or(0, |manager| {
                manager
                    .shutdown_all_for_purge("display_protection_loss")
                    .purged_secret_targets
            })
        });

        let weak_wm = Arc::downgrade(self);
        state
            .watermark_state()
            .register_fail_closed_hook(move |doc_id, reason| {
                if let Some(manager) = weak_wm.upgrade()
                    && manager.close_session(doc_id).is_ok()
                {
                    tracing::warn!(
                        document_session_id = %doc_id,
                        reason = reason,
                        "closed and zeroized embedded editor session on watermark fail-closed"
                    );
                }
            });

        hook_id
    }

    /// Synchronizes `virtual_path` and `original_filename` on an open in-memory editor
    /// session after a workspace rename or move so `get_buffer`, edit buffers, and UI headers
    /// stay aligned with the authoritative `WorkspaceManifest` path.
    pub fn sync_session_path(
        &self,
        document_session_id: Uuid,
        virtual_path: &str,
        original_filename: &str,
    ) -> bool {
        let mut guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get_mut(&document_session_id) else {
            return false;
        };
        virtual_path.clone_into(&mut session.virtual_path);
        original_filename.clone_into(&mut session.original_filename);
        true
    }

    /// Returns the active [`EditorRuntimeConfig`].
    #[must_use]
    pub const fn config(&self) -> &EditorRuntimeConfig {
        &self.config
    }

    /// Returns the number of currently open in-memory editor sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        lock_unpoisoned(&self.inner).sessions.len()
    }

    fn probe_health_with_epoch(&self) -> (EditorHealthDto, u64) {
        let start_epoch = lock_unpoisoned(&self.inner).teardown_epoch;
        let backend_status = self.backend.health_check();
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.teardown_epoch == start_epoch && guard.health != EditorRuntimeHealth::Failed {
            guard.health = backend_status.health;
            guard.bound_endpoint = backend_status.bound_endpoint;
            guard.backend_pid = backend_status.pid;
            guard.detail = backend_status.detail;
        }
        (self.build_health_dto_locked(&guard), start_epoch)
    }

    /// Probes backend liveness without triggering automatic crash recovery.
    /// Useful for deterministic health inspection and crash-detection assertions.
    #[must_use]
    pub fn probe_health(&self) -> EditorHealthDto {
        self.probe_health_with_epoch().0
    }

    /// Ensures the editor runtime is running and healthy, performing bounded automatic
    /// crash recovery (`max_restarts`, bounded backoff) if the backend transitioned to
    /// `Degraded`. Transitions fail-closed to `Failed` once `max_restarts` is exhausted.
    pub fn ensure_healthy(&self) -> Result<EditorHealthDto, DesktopError> {
        let start_epoch = lock_unpoisoned(&self.inner).teardown_epoch;
        self.ensure_healthy_internal(start_epoch, None)
    }

    fn ensure_healthy_internal(
        &self,
        start_epoch: u64,
        expected_owner_session_id: Option<Uuid>,
    ) -> Result<EditorHealthDto, DesktopError> {
        // Serialize concurrent start/recovery transitions without ever holding
        // `lifecycle_lock` across `DesktopAppState` calls or blocking `shutdown_all_for_purge()`.
        let _lifecycle = lock_unpoisoned(&self.lifecycle_lock);

        let owner_switched = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                return Err(DesktopError::SessionLocked(
                    "editor runtime teardown preempted startup".to_owned(),
                ));
            }
            if guard.health == EditorRuntimeHealth::Failed {
                return Err(DesktopError::Runtime(
                    "editor runtime is in Failed state after exhausting max crash restarts; \
                     forced teardown required before restart"
                        .to_owned(),
                ));
            }
            if let Some(owner) = expected_owner_session_id {
                if guard
                    .active_owner_session_id
                    .is_some_and(|prev| prev != owner)
                {
                    // Belt-and-suspenders isolation on direct user switch: stop prior
                    // owner's backend instance before starting a fresh one for the new owner.
                    guard.health = EditorRuntimeHealth::Stopped;
                    guard.bound_endpoint = None;
                    guard.backend_pid = None;
                    guard.restart_count = 0;
                    guard.active_owner_session_id = Some(owner);
                    true
                } else {
                    guard.active_owner_session_id = Some(owner);
                    false
                }
            } else {
                false
            }
        };

        if owner_switched {
            let _ = self.backend.stop("owner_session_changed");
        }

        let probed = self.backend.health_check();
        match probed.health {
            EditorRuntimeHealth::Healthy => {
                let mut guard = lock_unpoisoned(&self.inner);
                if guard.teardown_epoch != start_epoch {
                    drop(guard);
                    let _ = self.backend.stop("teardown_preempted");
                    return Err(DesktopError::SessionLocked(
                        "editor runtime teardown preempted health verification".to_owned(),
                    ));
                }
                guard.health = EditorRuntimeHealth::Healthy;
                guard.bound_endpoint = probed.bound_endpoint;
                guard.backend_pid = probed.pid;
                guard.detail = probed.detail;
                return Ok(self.build_health_dto_locked(&guard));
            }
            EditorRuntimeHealth::Stopped => {
                if let Some(healthy) = self.try_initial_start(start_epoch)? {
                    return Ok(healthy);
                }
            }
            EditorRuntimeHealth::Degraded
            | EditorRuntimeHealth::Recovering
            | EditorRuntimeHealth::Starting
            | EditorRuntimeHealth::Failed => {}
        }

        self.run_bounded_crash_recovery(start_epoch)
    }

    fn try_initial_start(&self, start_epoch: u64) -> Result<Option<EditorHealthDto>, DesktopError> {
        {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                return Err(DesktopError::SessionLocked(
                    "editor runtime teardown preempted initial start".to_owned(),
                ));
            }
            guard.health = EditorRuntimeHealth::Starting;
            "starting editor runtime".clone_into(&mut guard.detail);
        }

        match self.backend.start(&self.config) {
            Ok(status) => {
                let mut guard = lock_unpoisoned(&self.inner);
                if guard.teardown_epoch != start_epoch {
                    drop(guard);
                    let _ = self.backend.stop("teardown_preempted");
                    return Err(DesktopError::SessionLocked(
                        "editor runtime teardown preempted initial start".to_owned(),
                    ));
                }
                guard.health = status.health;
                guard.bound_endpoint = status.bound_endpoint;
                guard.backend_pid = status.pid;
                guard.detail = status.detail;
                Ok(Some(self.build_health_dto_locked(&guard)))
            }
            Err(err) => {
                let mut guard = lock_unpoisoned(&self.inner);
                if guard.teardown_epoch != start_epoch {
                    drop(guard);
                    let _ = self.backend.stop("teardown_preempted");
                    return Err(DesktopError::SessionLocked(
                        "editor runtime teardown preempted initial start".to_owned(),
                    ));
                }
                guard.health = EditorRuntimeHealth::Degraded;
                guard.detail = format!("initial start failed: {err}");
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run_bounded_crash_recovery(
        &self,
        start_epoch: u64,
    ) -> Result<EditorHealthDto, DesktopError> {
        loop {
            let attempt = {
                let mut guard = lock_unpoisoned(&self.inner);
                if guard.teardown_epoch != start_epoch {
                    drop(guard);
                    let _ = self.backend.stop("teardown_preempted");
                    return Err(DesktopError::SessionLocked(
                        "editor runtime teardown preempted crash recovery".to_owned(),
                    ));
                }
                if guard.restart_count >= self.config.max_restarts {
                    guard.health = EditorRuntimeHealth::Failed;
                    guard.bound_endpoint = None;
                    guard.backend_pid = None;
                    guard.detail = format!(
                        "failed closed after exhausting {} crash restart(s)",
                        self.config.max_restarts
                    );
                    drop(guard);
                    let _ = self.backend.stop("max_restarts_exceeded");
                    return Err(DesktopError::Runtime(format!(
                        "editor runtime exceeded max crash restarts ({}) and failed closed",
                        self.config.max_restarts
                    )));
                }
                guard.restart_count = guard.restart_count.saturating_add(1);
                guard.health = EditorRuntimeHealth::Recovering;
                guard.detail = format!(
                    "recovering editor runtime (attempt {}/{})",
                    guard.restart_count, self.config.max_restarts
                );
                guard.restart_count
            };

            let _ = self.backend.stop("crash_recovery");
            if self.config.restart_backoff_ms > 0 {
                let delay_ms = self
                    .config
                    .restart_backoff_ms
                    .saturating_mul(u64::from(attempt))
                    .min(1000);
                // Interruptible condvar wait: `shutdown_all_for_purge()` increments
                // `teardown_epoch` and calls `notify_all()` to abort recovery immediately.
                let guard = lock_unpoisoned(&self.inner);
                let (guard, _wait_result) = wait_timeout_while_unpoisoned(
                    &self.teardown_cv,
                    guard,
                    Duration::from_millis(delay_ms),
                    |state| state.teardown_epoch == start_epoch,
                );
                if guard.teardown_epoch != start_epoch {
                    drop(guard);
                    let _ = self.backend.stop("teardown_preempted");
                    return Err(DesktopError::SessionLocked(
                        "editor runtime teardown aborted crash recovery backoff".to_owned(),
                    ));
                }
            } else if lock_unpoisoned(&self.inner).teardown_epoch != start_epoch {
                let _ = self.backend.stop("teardown_preempted");
                return Err(DesktopError::SessionLocked(
                    "editor runtime teardown aborted crash recovery".to_owned(),
                ));
            }

            match self.backend.start(&self.config) {
                Ok(status) if status.health == EditorRuntimeHealth::Healthy => {
                    let mut guard = lock_unpoisoned(&self.inner);
                    if guard.teardown_epoch != start_epoch {
                        drop(guard);
                        let _ = self.backend.stop("teardown_preempted");
                        return Err(DesktopError::SessionLocked(
                            "editor runtime teardown preempted crash recovery start".to_owned(),
                        ));
                    }
                    guard.health = EditorRuntimeHealth::Healthy;
                    guard.bound_endpoint = status.bound_endpoint;
                    guard.backend_pid = status.pid;
                    guard.detail = format!(
                        "recovered healthy after restart #{attempt}: {}",
                        status.detail
                    );
                    tracing::warn!(
                        restart_attempt = attempt,
                        backend = self.backend.backend_kind(),
                        "embedded editor runtime recovered after crash"
                    );
                    return Ok(self.build_health_dto_locked(&guard));
                }
                Ok(status) => {
                    let mut guard = lock_unpoisoned(&self.inner);
                    if guard.teardown_epoch != start_epoch {
                        drop(guard);
                        let _ = self.backend.stop("teardown_preempted");
                        return Err(DesktopError::SessionLocked(
                            "editor runtime teardown preempted crash recovery".to_owned(),
                        ));
                    }
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!(
                        "restart #{attempt} did not reach healthy state: {}",
                        status.detail
                    );
                }
                Err(err) => {
                    let mut guard = lock_unpoisoned(&self.inner);
                    if guard.teardown_epoch != start_epoch {
                        drop(guard);
                        let _ = self.backend.stop("teardown_preempted");
                        return Err(DesktopError::SessionLocked(
                            "editor runtime teardown preempted crash recovery".to_owned(),
                        ));
                    }
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!("restart #{attempt} failed: {err}");
                }
            }
        }
    }

    /// Probes runtime health and executes bounded crash recovery if the runtime was
    /// started and subsequently crashed (`editor_health`).
    pub fn health_status(&self) -> Result<EditorHealthDto, DesktopError> {
        let (probed, start_epoch) = self.probe_health_with_epoch();
        match probed.health {
            EditorRuntimeHealth::Degraded | EditorRuntimeHealth::Recovering => {
                match self.ensure_healthy_internal(start_epoch, None) {
                    Ok(healthy) => Ok(healthy),
                    Err(_) => Ok(self.current_health_dto()),
                }
            }
            _ => Ok(probed),
        }
    }

    /// Opens an authenticated, capability-verified `Editable` document session in the
    /// embedded editor runtime (`editor_open_session`).
    ///
    /// Lock ordering: accesses `DesktopAppState` first and drops all `DesktopAppState`
    /// locks BEFORE mutating `EditorRuntimeManager` internal state. Enforces TOCTOU
    /// session-continuity and `teardown_epoch` validation before inserting plaintext.
    #[allow(clippy::too_many_lines)]
    pub fn open_session(
        self: &Arc<Self>,
        state: &DesktopAppState,
        request: EditorOpenSessionRequest,
    ) -> Result<EditorBufferDto, DesktopError> {
        // Capture teardown epoch BEFORE reading plaintext so any concurrent lock,
        // logout, window close, or exit invalidates this open attempt fail-closed.
        let start_epoch = lock_unpoisoned(&self.inner).teardown_epoch;

        // Step 1: Verify display-capture protection, active authenticated session,
        // capability continuity, editable format, AND mandatory `#44` server-verified
        // watermark BEFORE copying any plaintext into a zeroizing staging buffer.
        state.ensure_display_capture_protection_for_document_access()?;
        let precheck_session_id = match request.expected_session_id {
            Some(expected) => expected,
            None => state.active_authenticated_session_id()?,
        };
        state.verify_authenticated_document_session_continuity(
            precheck_session_id,
            Some(request.document_session_id),
            !request.read_only,
        )?;
        let (_, precheck_summary) = state.document_session_summary(request.document_session_id)?;
        let _ = EditableDocumentFormat::detect(
            &precheck_summary.original_filename,
            &precheck_summary.mime_hint,
        )?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            request.document_session_id,
            Some(precheck_session_id),
            true,
        )?;
        state.ensure_sandbox_allowed()?;

        let (summary, owner_session_id, doc_registry, (format, staged_bytes)) = state
            .with_document_plaintext_for_editor(
                request.document_session_id,
                request.expected_session_id,
                request.read_only,
                |summary, plaintext| {
                    let format = EditableDocumentFormat::detect(
                        &summary.original_filename,
                        &summary.mime_hint,
                    )?;
                    if plaintext.len() > self.config.max_document_bytes {
                        return Err(DesktopError::InvalidInput(format!(
                            "document exceeds maximum editable size of {} bytes",
                            self.config.max_document_bytes
                        )));
                    }
                    Ok((format, Zeroizing::new(plaintext.to_vec())))
                },
            )?;

        let is_read_only =
            request.read_only || summary.access_mode != veil_cli::CapabilityAccessMode::Editable;

        // Re-verify mandatory `#44` server-verified watermark & fail-closed state after
        // staging copy in case a tamper latch raced with plaintext extraction.
        state.watermark_state().ensure_document_watermark_verified(
            state,
            request.document_session_id,
            Some(owner_session_id),
            true,
        )?;

        // Step 2: Parse/validate document payload strictly in memory (zero disk I/O).
        let (content, canonical_bytes) = parse_and_canonicalize_with_limit(
            format,
            &staged_bytes,
            self.config.max_document_bytes,
        )?;
        if canonical_bytes.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "canonicalized document exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        // Step 3: Ensure supervised editor runtime is healthy (with bounded recovery)
        // and verify teardown did not preempt startup.
        let runtime_health = self.ensure_healthy_internal(start_epoch, Some(owner_session_id))?;

        // Step 4: Store plaintext strictly inside a `SecretBuffer` tracked by a per-session
        // `PurgeRegistry`, register the per-document cleanup hook, and re-verify session +
        // document continuity AND `teardown_epoch` before committing to `guard.sessions`.
        let doc_purge_registry = PurgeRegistry::new();
        let secret_buf = SecretBuffer::with_policy(&canonical_bytes, MemoryLockPolicy::NoLock)?;
        let plaintext_bytes = canonical_bytes.len();
        let plaintext_sha256 = hex::encode(Sha256::digest(&canonical_bytes));
        let plaintext_handle = doc_purge_registry.register_secret(secret_buf);
        let now = Utc::now();

        let mut editor_session = ActiveEditorSession {
            document_session_id: summary.document_session_id,
            owner_session_id,
            workspace_id: summary.workspace_id,
            resource_id: summary.resource_id,
            original_filename: summary.original_filename,
            virtual_path: summary.virtual_path,
            format,
            read_only: is_read_only,
            revision: 1,
            dirty: false,
            opened_at: now,
            modified_at: now,
            plaintext_bytes,
            plaintext_sha256,
            doc_purge_registry,
            plaintext_handle,
            content,
        };

        let doc_id = summary.document_session_id;
        let doc_hook_fired = self.ensure_doc_close_hook_registered(doc_id, &doc_registry);

        // Re-verify `DesktopAppState` authenticated session, document continuity,
        // and mandatory `#44` watermark state AFTER `ensure_healthy()` and hook registration
        // to close the TOCTOU window.
        if let Err(err) = state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(doc_id),
            !is_read_only,
        ) {
            let _ = editor_session.purge_and_zeroize();
            return Err(err);
        }
        if let Err(err) = state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(owner_session_id),
            true,
        ) {
            let _ = editor_session.purge_and_zeroize();
            return Err(err);
        }

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                drop(guard);
                let _ = editor_session.purge_and_zeroize();
                return Err(DesktopError::SessionLocked(
                    "editor runtime was torn down before session could be committed".to_owned(),
                ));
            }
            if doc_hook_fired.load(Ordering::SeqCst) {
                drop(guard);
                let _ = editor_session.purge_and_zeroize();
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            }
            if let Some(mut existing) = guard.sessions.insert(doc_id, editor_session) {
                let _ = existing.purge_and_zeroize();
            }
            let mut updated_health = runtime_health;
            updated_health.active_editor_sessions = guard.sessions.len();
            guard
                .sessions
                .get(&doc_id)
                .map(|s| s.to_dto(updated_health))
                .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?
        };

        tracing::info!(
            document_session_id = %doc_id,
            format = format.extension(),
            bytes = plaintext_bytes,
            "opened verified editable document session in embedded editor runtime"
        );

        Ok(dto)
    }

    /// Returns the current structured editor buffer for `document_session_id` after
    /// verifying authenticated session continuity (`editor_get_buffer`).
    pub fn get_buffer(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
    ) -> Result<EditorBufferDto, DesktopError> {
        self.get_buffer_for_session(state, document_session_id, None)
    }

    /// Returns the current structured editor buffer for `document_session_id` after
    /// atomically verifying `expected_session_id` against the buffer's `owner_session_id`,
    /// authenticated session continuity, and mandatory `#44` watermark state.
    pub fn get_buffer_for_session(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
    ) -> Result<EditorBufferDto, DesktopError> {
        if let Some(reason) = state
            .watermark_state()
            .fail_closed_reason(document_session_id)
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        let (owner_session_id, is_read_only) = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&document_session_id) else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            if let Some(expected_sid) = expected_session_id
                && session.owner_session_id != expected_sid
            {
                return Err(DesktopError::SessionLocked(
                    "active desktop session changed; editor buffer access denied".to_owned(),
                ));
            }
            (session.owner_session_id, session.read_only)
        };

        // Verify `DesktopAppState` session continuity, document presence, and `#44`
        // watermark state without holding `EditorRuntimeManager` lock (prevents lock-order inversion).
        state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(document_session_id),
            !is_read_only,
        )?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            false,
        )?;

        let runtime = self.probe_health();
        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if session.owner_session_id != owner_session_id
            || expected_session_id
                .is_some_and(|expected_sid| session.owner_session_id != expected_sid)
        {
            return Err(DesktopError::SessionLocked(
                "editor session ownership changed".to_owned(),
            ));
        }
        Ok(session.to_dto(runtime))
    }

    /// Applies a typed structured edit to an open in-memory editor session (`editor_apply_edit`),
    /// re-serializing valid `.txt`/OOXML bytes strictly in memory with zero disk writes.
    #[allow(clippy::too_many_lines)]
    pub fn apply_edit(
        &self,
        state: &DesktopAppState,
        request: EditorApplyEditRequest,
    ) -> Result<EditorBufferDto, DesktopError> {
        let doc_id = request.document_session_id;
        if let Some(reason) = state.watermark_state().fail_closed_reason(doc_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }
        let (start_epoch, owner_session_id) = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };
            if session.read_only {
                return Err(DesktopError::CapabilityDenied(
                    "document session is view-only; editing is forbidden".to_owned(),
                ));
            }
            (guard.teardown_epoch, session.owner_session_id)
        };

        // Step 1: Verify active authenticated session, Editable document continuity, and
        // `#44` watermark enforcement first.
        state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(owner_session_id),
            false,
        )?;

        // Step 2: Ensure supervised editor runtime is healthy (triggers bounded recovery if crashed).
        let runtime_health = self.ensure_healthy_internal(start_epoch, Some(owner_session_id))?;

        // Step 3: Clone content + scoped original archive bytes, apply mutation, and
        // re-serialize strictly in memory while preserving untouched OOXML parts & formatting.
        let (mut next_content, original_archive_snapshot) = {
            let guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                return Err(DesktopError::SessionLocked(
                    "editor runtime was torn down during edit".to_owned(),
                ));
            }
            let Some(session) = guard.sessions.get(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };
            let orig_bytes = if matches!(
                session.format,
                EditableDocumentFormat::Txt | EditableDocumentFormat::Markdown
            ) {
                None
            } else {
                let raw = session.plaintext_handle.with_lock(|buf| {
                    buf.try_as_slice()
                        .map(|slice| Zeroizing::new(slice.to_vec()))
                        .map_err(DesktopError::from)
                })?;
                Some(raw)
            };
            (session.content.clone(), orig_bytes)
        };

        let patch_hint = match &request.operation {
            EditorEditOperation::DeleteDocxParagraph { index } => {
                Some(OoxmlPatchHint::DeleteDocxParagraph(*index))
            }
            EditorEditOperation::DeletePptxSlide { slide_index } => {
                Some(OoxmlPatchHint::DeletePptxSlide(*slide_index))
            }
            _ => None,
        };
        apply_edit_operation(&mut next_content, request.operation)?;
        let serialized = if let Some(orig_bytes) = original_archive_snapshot.as_ref() {
            ooxml::reserialize_document_content_preserving_package(
                orig_bytes,
                &next_content,
                patch_hint,
                self.config.max_document_bytes,
            )?
        } else {
            serialize_document_content(&next_content)?
        };
        drop(original_archive_snapshot);

        if serialized.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "edited document exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        let next_secret = SecretBuffer::with_policy(&serialized, MemoryLockPolicy::NoLock)?;
        let next_bytes = serialized.len();
        let next_sha256 = hex::encode(Sha256::digest(&serialized));
        let now = Utc::now();

        // Step 4: Re-verify session continuity and `#44` watermark state before committing mutation.
        state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(owner_session_id),
            false,
        )?;

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                return Err(DesktopError::SessionLocked(
                    "editor runtime was torn down before edit could be committed".to_owned(),
                ));
            }
            let active_editor_sessions = guard.sessions.len();
            let Some(session) = guard.sessions.get_mut(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };

            // Purge superseded plaintext buffer & content before installing new revision.
            session.plaintext_handle.purge_now();
            session.content.zeroize_contents();

            session.plaintext_handle = session.doc_purge_registry.register_secret(next_secret);
            session.content = next_content;
            session.plaintext_bytes = next_bytes;
            session.plaintext_sha256 = next_sha256;
            session.revision = session.revision.saturating_add(1);
            session.dirty = true;
            session.modified_at = now;

            let mut updated_health = runtime_health;
            updated_health.active_editor_sessions = active_editor_sessions;
            session.to_dto(updated_health)
        };

        tracing::info!(
            document_session_id = %doc_id,
            revision = dto.revision,
            bytes = dto.plaintext_bytes,
            "applied in-memory structured edit to embedded editor session"
        );

        Ok(dto)
    }

    /// Opens an editable document session from plaintext bytes delivered strictly through
    /// an in-memory pipe (`#37`), enforcing `CapabilityAccessMode::Editable`, format allowlist,
    /// `expected_session_id` continuity, and `teardown_epoch` checks before committing.
    #[allow(clippy::too_many_lines)]
    pub fn open_session_from_streamed_bytes(
        self: &Arc<Self>,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        streamed_plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<EditorBufferDto, DesktopError> {
        self.open_session_from_streamed_bytes_with_mode(
            state,
            document_session_id,
            expected_session_id,
            streamed_plaintext,
            false,
        )
    }

    /// Variant of [`Self::open_session_from_streamed_bytes`] that supports verified
    /// `ViewOnly` read-only sessions when `allow_view_only == true` (storing `read_only`
    /// strictly from the server-signed capability `access_mode`).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn open_session_from_streamed_bytes_with_mode(
        self: &Arc<Self>,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        streamed_plaintext: Zeroizing<Vec<u8>>,
        allow_view_only: bool,
    ) -> Result<EditorBufferDto, DesktopError> {
        let start_epoch = lock_unpoisoned(&self.inner).teardown_epoch;
        state.ensure_sandbox_allowed()?;

        let (summary, owner_session_id, doc_registry, format) = state
            .with_document_plaintext_for_editor(
                document_session_id,
                expected_session_id,
                allow_view_only,
                |summary, _| {
                    let format = EditableDocumentFormat::detect(
                        &summary.original_filename,
                        &summary.mime_hint,
                    )?;
                    if streamed_plaintext.len() > self.config.max_document_bytes {
                        return Err(DesktopError::InvalidInput(format!(
                            "document exceeds maximum editable size of {} bytes",
                            self.config.max_document_bytes
                        )));
                    }
                    Ok(format)
                },
            )?;

        let is_read_only = summary.access_mode != veil_cli::CapabilityAccessMode::Editable;

        state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            true,
        )?;

        let (content, canonical_bytes) = parse_and_canonicalize_with_limit(
            format,
            &streamed_plaintext,
            self.config.max_document_bytes,
        )?;
        drop(streamed_plaintext);

        if canonical_bytes.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "canonicalized document exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        let runtime_health = self.ensure_healthy_internal(start_epoch, Some(owner_session_id))?;

        let doc_purge_registry = PurgeRegistry::new();
        let secret_buf = SecretBuffer::with_policy(&canonical_bytes, MemoryLockPolicy::NoLock)?;
        let plaintext_bytes = canonical_bytes.len();
        let plaintext_sha256 = hex::encode(Sha256::digest(&canonical_bytes));
        let plaintext_handle = doc_purge_registry.register_secret(secret_buf);
        let now = Utc::now();

        let mut editor_session = ActiveEditorSession {
            document_session_id: summary.document_session_id,
            owner_session_id,
            workspace_id: summary.workspace_id,
            resource_id: summary.resource_id,
            original_filename: summary.original_filename,
            virtual_path: summary.virtual_path,
            format,
            read_only: is_read_only,
            revision: 1,
            dirty: false,
            opened_at: now,
            modified_at: now,
            plaintext_bytes,
            plaintext_sha256,
            doc_purge_registry,
            plaintext_handle,
            content,
        };

        let doc_id = summary.document_session_id;
        let doc_hook_fired = self.ensure_doc_close_hook_registered(doc_id, &doc_registry);

        if let Err(err) = state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(doc_id),
            !is_read_only,
        ) {
            let _ = editor_session.purge_and_zeroize();
            return Err(err);
        }
        if let Err(err) = state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(owner_session_id),
            true,
        ) {
            let _ = editor_session.purge_and_zeroize();
            return Err(err);
        }

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                drop(guard);
                let _ = editor_session.purge_and_zeroize();
                return Err(DesktopError::SessionLocked(
                    "editor runtime was torn down before streamed session could be committed"
                        .to_owned(),
                ));
            }
            if doc_hook_fired.load(Ordering::SeqCst) {
                drop(guard);
                let _ = editor_session.purge_and_zeroize();
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            }
            if let Some(mut existing) = guard.sessions.insert(doc_id, editor_session) {
                let _ = existing.purge_and_zeroize();
            }
            let mut updated_health = runtime_health;
            updated_health.active_editor_sessions = guard.sessions.len();
            guard
                .sessions
                .get(&doc_id)
                .map(|s| s.to_dto(updated_health))
                .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?
        };

        Ok(dto)
    }

    /// Snapshots the current serialized plaintext bytes (`.txt` UTF-8 or valid OOXML ZIP)
    /// into a `Zeroizing<Vec<u8>>` for Wave 3 (`#38`) atomic in-memory re-encryption & save.
    pub fn snapshot_plaintext_bytes(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
    ) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
        let (bytes, _, _) =
            self.snapshot_plaintext_bytes_with_revision(state, document_session_id, None)?;
        Ok(bytes)
    }

    /// Snapshots serialized plaintext bytes, current editor revision, and owning server
    /// `session_id` while enforcing optional `expected_session_id` continuity.
    pub fn snapshot_plaintext_bytes_with_revision(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
    ) -> Result<(Zeroizing<Vec<u8>>, u64, Uuid), DesktopError> {
        if let Some(reason) = state
            .watermark_state()
            .fail_closed_reason(document_session_id)
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        let owner_session_id = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&document_session_id) else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            if session.read_only {
                return Err(DesktopError::CapabilityDenied(
                    "document session is view-only; saving is forbidden".to_owned(),
                ));
            }
            session.owner_session_id
        };

        if let Some(expected) = expected_session_id
            && expected != owner_session_id
        {
            return Err(DesktopError::SessionLocked(
                "editor session ownership does not match expected_session_id".to_owned(),
            ));
        }

        state
            .verify_authenticated_session_continuity(owner_session_id, Some(document_session_id))?;

        state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            false,
        )?;

        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if session.owner_session_id != owner_session_id {
            return Err(DesktopError::SessionLocked(
                "editor session ownership changed before snapshot".to_owned(),
            ));
        }
        let revision = session.revision;
        let bytes = session.plaintext_handle.with_lock(|buf| {
            let slice = buf.try_as_slice().map_err(DesktopError::from)?;
            Ok::<Zeroizing<Vec<u8>>, DesktopError>(Zeroizing::new(slice.to_vec()))
        })?;
        Ok((bytes, revision, owner_session_id))
    }

    /// Marks an open editor session clean (`dirty = false`) after atomic save commit if and
    /// only if its in-memory revision still matches `saved_revision` and owner matches
    /// `expected_owner_session_id`.
    pub fn mark_session_saved(
        &self,
        document_session_id: Uuid,
        expected_owner_session_id: Uuid,
        saved_revision: u64,
        modified_at: DateTime<Utc>,
    ) -> Result<Option<EditorBufferDto>, DesktopError> {
        let runtime = self.probe_health();
        let mut guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get_mut(&document_session_id) else {
            return Ok(None);
        };
        if session.owner_session_id != expected_owner_session_id {
            return Err(DesktopError::SessionLocked(
                "editor session ownership changed during save".to_owned(),
            ));
        }
        if session.revision == saved_revision {
            session.dirty = false;
            session.modified_at = modified_at;
        }
        Ok(Some(session.to_dto(runtime)))
    }

    /// Returns `true` if `document_session_id` currently has an open editor session.
    #[must_use]
    pub fn is_session_open(&self, document_session_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .sessions
            .contains_key(&document_session_id)
    }

    /// Returns `true` if `document_session_id` has an open editor session with unsaved edits.
    #[must_use]
    pub(crate) fn is_session_dirty(&self, document_session_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&document_session_id)
            .is_some_and(|session| session.dirty)
    }

    /// Returns the [`EditableDocumentFormat`] of an open editor session, if present.
    #[must_use]
    pub(crate) fn session_format(
        &self,
        document_session_id: Uuid,
    ) -> Option<EditableDocumentFormat> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&document_session_id)
            .map(|session| session.format)
    }

    /// Returns `(dirty, revision, format)` for an open editor session without cloning its
    /// plaintext buffer (`M-1`, `M-4`).
    #[must_use]
    pub(crate) fn session_dirty_and_revision(
        &self,
        document_session_id: Uuid,
    ) -> Option<(bool, u64, EditableDocumentFormat)> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&document_session_id)
            .map(|session| (session.dirty, session.revision, session.format))
    }

    /// Verifies that `document_session_id` is open in this editor runtime and owned by
    /// `expected_owner_session_id` (`M-4`).
    pub(crate) fn verify_session_owner(
        &self,
        document_session_id: Uuid,
        expected_owner_session_id: Uuid,
    ) -> Result<(), DesktopError> {
        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if session.owner_session_id != expected_owner_session_id {
            return Err(DesktopError::SessionLocked(
                "editor session ownership does not match expected_session_id".to_owned(),
            ));
        }
        Ok(())
    }

    /// Registers at most ONE close hook on `doc_registry` for `doc_id` so repeated in-place
    /// Basic/Markdown draft restores never accumulate duplicate hooks (`Low`).
    fn ensure_doc_close_hook_registered(
        self: &Arc<Self>,
        doc_id: Uuid,
        doc_registry: &PurgeRegistry,
    ) -> Arc<AtomicBool> {
        let (flag, needs_register) = {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(existing) = guard.registered_doc_hooks.get(&doc_id) {
                (Arc::clone(existing), false)
            } else {
                let flag = Arc::new(AtomicBool::new(false));
                guard.registered_doc_hooks.insert(doc_id, Arc::clone(&flag));
                (flag, true)
            }
        };
        if needs_register {
            let hook_fired_flag = Arc::clone(&flag);
            let weak_mgr = Arc::downgrade(self);
            doc_registry.register_hook(move |_reason| {
                hook_fired_flag.store(true, Ordering::SeqCst);
                if let Some(mgr) = weak_mgr.upgrade() {
                    lock_unpoisoned(&mgr.inner)
                        .registered_doc_hooks
                        .remove(&doc_id);
                    let _ = mgr.close_session(doc_id);
                }
            });
        }
        flag
    }

    /// Exports the current in-RAM Basic / Markdown Wiki editor buffer strictly inside Rust
    /// memory into a swap-pinned [`SecretBuffer`] registered in `registry` (zero IPC crossing).
    ///
    /// Enforces persistence hardening, display-capture protection, OS sandbox posture, `#44`
    /// watermark fail-closed latch & verification, `expected_session_id`, and authenticated
    /// session continuity.
    pub(crate) fn export_draft_secret_buffer(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        registry: &PurgeRegistry,
    ) -> Result<EditorDraftSnapshot, DesktopError> {
        self.config.validate()?;
        state.ensure_display_capture_protection_for_document_access()?;
        state.ensure_sandbox_allowed()?;

        if let Some(reason) = state
            .watermark_state()
            .fail_closed_reason(document_session_id)
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        let owner_session_id = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&document_session_id) else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            if session.read_only {
                return Err(DesktopError::CapabilityDenied(
                    "document session is view-only; draft autosave is forbidden".to_owned(),
                ));
            }
            session.owner_session_id
        };

        if let Some(expected) = expected_session_id
            && expected != owner_session_id
        {
            return Err(DesktopError::SessionLocked(
                "editor session ownership does not match expected_session_id".to_owned(),
            ));
        }

        state
            .verify_authenticated_session_continuity(owner_session_id, Some(document_session_id))?;

        state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            false,
        )?;

        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if session.owner_session_id != owner_session_id {
            return Err(DesktopError::SessionLocked(
                "editor session ownership changed before draft export".to_owned(),
            ));
        }

        let editor_kind = match session.format {
            EditableDocumentFormat::Markdown => DraftEditorKind::MarkdownWiki,
            EditableDocumentFormat::Txt
            | EditableDocumentFormat::Docx
            | EditableDocumentFormat::Xlsx
            | EditableDocumentFormat::Pptx => DraftEditorKind::Basic,
        };
        let dirty = session.dirty;
        let revision = session.revision;
        let format = session.format;

        let secret_buf = session.plaintext_handle.with_lock(|buf| {
            let slice = buf.try_as_slice().map_err(DesktopError::from)?;
            if slice.len() > self.config.max_document_bytes {
                return Err(DesktopError::InvalidInput(format!(
                    "editor buffer exceeds maximum editable size of {} bytes",
                    self.config.max_document_bytes
                )));
            }
            SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)
                .map_err(DesktopError::from)
        })?;
        let plaintext_handle = registry.register_secret(secret_buf);

        Ok(EditorDraftSnapshot {
            plaintext_handle,
            editor_kind,
            dirty,
            revision,
            format,
        })
    }

    /// Loads decrypted draft bytes strictly inside Rust memory into an active Basic or Markdown
    /// Wiki editor session marked `dirty = true` (requiring explicit user Save to publish).
    ///
    /// Supports both post-crash opening (installing a new `ActiveEditorSession` bound to
    /// `document_session_id`) and in-place reload of an already-open editor session.
    pub(crate) fn load_recovered_draft_buffer(
        self: &Arc<Self>,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        recovered_plaintext: &SecretBuffer,
    ) -> Result<EditorBufferDto, DesktopError> {
        self.reload_buffer_internal(
            state,
            document_session_id,
            expected_session_id,
            recovered_plaintext,
            true,
            None,
        )
    }

    /// Pre-validates and canonicalizes freshly fetched live plaintext bytes for `format`
    /// strictly BEFORE `commit_reloaded_document_state` or live buffer mutation so corrupt,
    /// malformed, or oversized remote payloads leave the active document and dirty editor
    /// session 100% untouched. Immediately zeroizes temporary parsed content before returning.
    pub(crate) fn prevalidate_live_reload_buffer(
        &self,
        format: EditableDocumentFormat,
        incoming_plaintext: &SecretBuffer,
    ) -> Result<(), DesktopError> {
        self.config.validate()?;
        let incoming_slice = incoming_plaintext.try_as_slice()?;
        if incoming_slice.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "document payload exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }
        let (mut content, canonical_bytes) = parse_and_canonicalize_with_limit(
            format,
            incoming_slice,
            self.config.max_document_bytes,
        )?;
        let canonical_len = canonical_bytes.len();
        content.zeroize();
        drop(content);
        drop(canonical_bytes);
        if canonical_len > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "canonicalized document payload exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }
        Ok(())
    }

    /// Reloads freshly fetched live server document bytes strictly inside Rust memory into an
    /// active Basic or Markdown Wiki editor session marked `dirty = false`, synchronizing the
    /// live `(virtual_path, original_filename, modified_at)` metadata atomically.
    ///
    /// Parses and canonicalizes `live_plaintext` strictly BEFORE mutating the active session
    /// table so any validation or parse error leaves the prior session untouched.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reload_live_document_buffer(
        self: &Arc<Self>,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        live_plaintext: &SecretBuffer,
        live_virtual_path: String,
        live_original_filename: String,
        live_modified_at: DateTime<Utc>,
    ) -> Result<EditorBufferDto, DesktopError> {
        self.reload_buffer_internal(
            state,
            document_session_id,
            expected_session_id,
            live_plaintext,
            false,
            Some((live_virtual_path, live_original_filename, live_modified_at)),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn reload_buffer_internal(
        self: &Arc<Self>,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        incoming_plaintext: &SecretBuffer,
        mark_dirty: bool,
        live_meta_override: Option<(String, String, DateTime<Utc>)>,
    ) -> Result<EditorBufferDto, DesktopError> {
        self.config.validate()?;
        let start_epoch = lock_unpoisoned(&self.inner).teardown_epoch;
        state.ensure_display_capture_protection_for_document_access()?;
        state.ensure_sandbox_allowed()?;

        if let Some(reason) = state
            .watermark_state()
            .fail_closed_reason(document_session_id)
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        let incoming_slice = incoming_plaintext.try_as_slice()?;
        if incoming_slice.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "document payload exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        let (summary, owner_session_id, doc_registry, format) = state
            .with_editable_document_plaintext(
                document_session_id,
                expected_session_id,
                |summary, _| {
                    let filename = live_meta_override
                        .as_ref()
                        .map_or(summary.original_filename.as_str(), |(_, f, _)| f.as_str());
                    let format = EditableDocumentFormat::detect(filename, &summary.mime_hint)?;
                    Ok(format)
                },
            )?;

        state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            true,
        )?;

        let (content, canonical_bytes) = parse_and_canonicalize_with_limit(
            format,
            incoming_slice,
            self.config.max_document_bytes,
        )?;

        if canonical_bytes.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "canonicalized document payload exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        let runtime_health = self.ensure_healthy_internal(start_epoch, Some(owner_session_id))?;

        let next_bytes = canonical_bytes.len();
        let next_sha256 = hex::encode(Sha256::digest(&canonical_bytes));
        let now = Utc::now();
        let (effective_virtual_path, effective_filename, effective_modified_at) =
            match live_meta_override {
                Some((vp, fname, mod_at)) => (vp, fname, mod_at),
                None => (summary.virtual_path, summary.original_filename, now),
            };

        let doc_purge_registry = PurgeRegistry::new();
        let secret_buf = SecretBuffer::with_policy(&canonical_bytes, MemoryLockPolicy::NoLock)?;
        let plaintext_handle = doc_purge_registry.register_secret(secret_buf);
        drop(canonical_bytes);

        let mut candidate_session = ActiveEditorSession {
            document_session_id: summary.document_session_id,
            owner_session_id,
            workspace_id: summary.workspace_id,
            resource_id: summary.resource_id,
            original_filename: effective_filename,
            virtual_path: effective_virtual_path,
            format,
            read_only: false,
            revision: 2,
            dirty: mark_dirty,
            opened_at: now,
            modified_at: effective_modified_at,
            plaintext_bytes: next_bytes,
            plaintext_sha256: next_sha256,
            doc_purge_registry,
            plaintext_handle,
            content,
        };

        let doc_id = summary.document_session_id;
        let doc_hook_fired = self.ensure_doc_close_hook_registered(doc_id, &doc_registry);

        if let Err(err) = state
            .ensure_display_capture_protection_for_document_access()
            .and_then(|()| {
                state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))
            })
            .and_then(|()| {
                state.watermark_state().ensure_document_watermark_verified(
                    state,
                    doc_id,
                    Some(owner_session_id),
                    true,
                )
            })
        {
            let _ = candidate_session.purge_and_zeroize();
            return Err(err);
        }

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.teardown_epoch != start_epoch {
                drop(guard);
                let _ = candidate_session.purge_and_zeroize();
                return Err(DesktopError::SessionLocked(
                    "editor runtime was torn down before document buffer could be committed"
                        .to_owned(),
                ));
            }
            if doc_hook_fired.load(Ordering::SeqCst) {
                drop(guard);
                let _ = candidate_session.purge_and_zeroize();
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            }
            if let Some(mut existing) = guard.sessions.remove(&doc_id) {
                candidate_session.revision = existing.revision.saturating_add(1).max(2);
                candidate_session.opened_at = existing.opened_at;
                let _ = existing.purge_and_zeroize();
            }
            guard.sessions.insert(doc_id, candidate_session);
            let mut updated_health = runtime_health;
            updated_health.active_editor_sessions = guard.sessions.len();
            guard
                .sessions
                .get(&doc_id)
                .map(|s| s.to_dto(updated_health))
                .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?
        };

        Ok(dto)
    }

    /// Returns all currently open editor session identifiers.
    #[must_use]
    pub fn active_session_ids(&self) -> Vec<Uuid> {
        lock_unpoisoned(&self.inner)
            .sessions
            .keys()
            .copied()
            .collect()
    }

    /// Closes a single in-memory editor session and immediately zeroizes its `SecretBuffer`
    /// and structured document content (`editor_close_session`).
    pub fn close_session(
        &self,
        document_session_id: Uuid,
    ) -> Result<EditorCloseSessionResponseDto, DesktopError> {
        let (removed, remaining_editor_sessions) = {
            let mut guard = lock_unpoisoned(&self.inner);
            let removed = guard.sessions.remove(&document_session_id);
            (removed, guard.sessions.len())
        };

        let Some(mut session) = removed else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };

        let purged_targets = session.purge_and_zeroize();
        drop(session);

        tracing::info!(
            document_session_id = %document_session_id,
            purged_targets = purged_targets,
            remaining_editor_sessions = remaining_editor_sessions,
            "closed and zeroized embedded editor session"
        );

        Ok(EditorCloseSessionResponseDto {
            document_session_id,
            closed: true,
            purged_targets,
            remaining_editor_sessions,
        })
    }

    /// Forces deterministic teardown of all active editor sessions, zeroizes every
    /// plaintext buffer, stops and reaps any supervised child process, and resets runtime
    /// health to `Stopped`. Invoked automatically on `lock_session`, `logout`, window close,
    /// application exit, and `Drop`.
    #[must_use]
    pub fn shutdown_all_for_purge(&self, reason: &str) -> EditorTeardownSummary {
        let drained: Vec<ActiveEditorSession> = {
            let mut guard = lock_unpoisoned(&self.inner);
            let keys: Vec<Uuid> = guard.sessions.keys().copied().collect();
            let mut removed = Vec::with_capacity(keys.len());
            for id in keys {
                if let Some(session) = guard.sessions.remove(&id) {
                    removed.push(session);
                }
            }
            guard.registered_doc_hooks.clear();
            guard.teardown_epoch = guard.teardown_epoch.wrapping_add(1);
            guard.active_owner_session_id = None;
            guard.health = EditorRuntimeHealth::Stopped;
            guard.bound_endpoint = None;
            guard.backend_pid = None;
            guard.restart_count = 0;
            guard.last_teardown_reason = Some(reason.to_owned());
            guard.detail = format!("forced teardown complete ({reason})");
            self.teardown_cv.notify_all();
            removed
        };

        let closed_editor_sessions = drained.len();
        let mut purged_secret_targets = 0usize;
        for mut session in drained {
            purged_secret_targets =
                purged_secret_targets.saturating_add(session.purge_and_zeroize());
        }

        let runtime_report = self.runtime_purge_registry.on_file_close();
        purged_secret_targets = purged_secret_targets.saturating_add(runtime_report.purged_targets);

        let _ = self.backend.stop(reason);

        tracing::info!(
            reason = reason,
            closed_editor_sessions = closed_editor_sessions,
            purged_secret_targets = purged_secret_targets,
            "completed forced embedded editor runtime teardown"
        );

        EditorTeardownSummary {
            closed_editor_sessions,
            purged_secret_targets,
            reason: reason.to_owned(),
        }
    }

    fn current_health_dto(&self) -> EditorHealthDto {
        let guard = lock_unpoisoned(&self.inner);
        self.build_health_dto_locked(&guard)
    }

    fn build_health_dto_locked(&self, guard: &EditorManagerState) -> EditorHealthDto {
        EditorHealthDto {
            backend_kind: self.backend.backend_kind().to_owned(),
            health: guard.health,
            bound_endpoint: guard.bound_endpoint.clone(),
            pid: guard.backend_pid,
            external_network_disabled: self.config.bind.external_network_disabled,
            disk_persistence_disabled: self.config.disable_disk_persistence,
            persistence_hardening: self.config.persistence_hardening.clone(),
            restart_count: guard.restart_count,
            max_restarts: self.config.max_restarts,
            active_editor_sessions: guard.sessions.len(),
            detail: guard.detail.clone(),
            last_teardown_reason: guard.last_teardown_reason.clone(),
        }
    }
}

impl Drop for EditorRuntimeManager {
    fn drop(&mut self) {
        let _ = self.shutdown_all_for_purge("manager_drop");
    }
}

// ---------------------------------------------------------------------------
// Typed Tauri v2 IPC Command Handlers
// ---------------------------------------------------------------------------

/// Opens an authenticated `Editable` document session in the embedded editor runtime.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn editor_open_session(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorOpenSessionRequest,
) -> Result<EditorBufferDto, DesktopError> {
    let state = Arc::clone(&state);
    let editor = Arc::clone(&editor);
    tokio::task::spawn_blocking(move || editor.open_session(&state, request))
        .await
        .map_err(|err| DesktopError::Runtime(format!("editor open task failed: {err}")))?
}

/// Returns the supervised embedded editor runtime health, transport isolation, and restart status.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn editor_health(
    editor: State<'_, Arc<EditorRuntimeManager>>,
) -> Result<EditorHealthDto, DesktopError> {
    let editor = Arc::clone(&editor);
    tokio::task::spawn_blocking(move || editor.health_status())
        .await
        .map_err(|err| DesktopError::Runtime(format!("editor health task failed: {err}")))?
}

/// Returns the current structured buffer of an active embedded editor session.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn editor_get_buffer(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorGetBufferRequest,
) -> Result<EditorBufferDto, DesktopError> {
    editor.get_buffer(&state, request.document_session_id)
}

/// Applies a typed structured edit to an active embedded editor session in memory.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn editor_apply_edit(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorApplyEditRequest,
) -> Result<EditorBufferDto, DesktopError> {
    let state = Arc::clone(&state);
    let editor = Arc::clone(&editor);
    tokio::task::spawn_blocking(move || editor.apply_edit(&state, request))
        .await
        .map_err(|err| DesktopError::Runtime(format!("editor apply-edit task failed: {err}")))?
}

/// Closes an active embedded editor session and immediately zeroizes its in-memory buffers.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn editor_close_session(
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorCloseSessionRequest,
) -> Result<EditorCloseSessionResponseDto, DesktopError> {
    editor.close_session(request.document_session_id)
}

// ---------------------------------------------------------------------------
// Structured Edit Application
// ---------------------------------------------------------------------------

fn apply_edit_operation(
    content: &mut EditableDocumentContent,
    mut op: EditorEditOperation,
) -> Result<(), DesktopError> {
    match content {
        EditableDocumentContent::Txt { text } => match &mut op {
            EditorEditOperation::ReplaceText { text: next } => {
                text.zeroize();
                *text = std::mem::take(next);
                Ok(())
            }
            _ => Err(mismatched_format_error(EditableDocumentFormat::Txt)),
        },
        EditableDocumentContent::Markdown { text } => match &mut op {
            EditorEditOperation::ReplaceText { text: next } => {
                if next.as_bytes().contains(&0) {
                    return Err(DesktopError::InvalidInput(
                        "markdown document cannot contain NUL bytes".to_owned(),
                    ));
                }
                text.zeroize();
                *text = std::mem::take(next);
                Ok(())
            }
            _ => Err(mismatched_format_error(EditableDocumentFormat::Markdown)),
        },
        EditableDocumentContent::Docx(doc) => apply_docx_edit(doc, &mut op),
        EditableDocumentContent::Xlsx(wb) => apply_xlsx_edit(wb, &mut op),
        EditableDocumentContent::Pptx(deck) => apply_pptx_edit(deck, &mut op),
    }
}

fn mismatched_format_error(format: EditableDocumentFormat) -> DesktopError {
    DesktopError::InvalidInput(format!(
        "edit operation does not match active document format `.{}`",
        format.extension()
    ))
}

fn apply_docx_edit(
    doc: &mut DocxDocument,
    op: &mut EditorEditOperation,
) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetDocxParagraphs { paragraphs } => {
            if paragraphs.len() > MAX_DOCX_PARAGRAPHS {
                return Err(DesktopError::InvalidInput(format!(
                    "docx document exceeds maximum paragraph count ({MAX_DOCX_PARAGRAPHS})"
                )));
            }
            doc.zeroize_contents();
            doc.paragraphs = std::mem::take(paragraphs);
            Ok(())
        }
        EditorEditOperation::UpdateDocxParagraph { index, text } => {
            let idx = *index;
            let Some(slot) = doc.paragraphs.get_mut(idx) else {
                return Err(DesktopError::InvalidInput(format!(
                    "docx paragraph index {idx} out of bounds (len={})",
                    doc.paragraphs.len()
                )));
            };
            slot.zeroize();
            *slot = std::mem::take(text);
            Ok(())
        }
        EditorEditOperation::AppendDocxParagraph { text } => {
            if doc.paragraphs.len() >= MAX_DOCX_PARAGRAPHS {
                return Err(DesktopError::InvalidInput(format!(
                    "docx document exceeds maximum paragraph count ({MAX_DOCX_PARAGRAPHS})"
                )));
            }
            doc.paragraphs.push(std::mem::take(text));
            Ok(())
        }
        EditorEditOperation::DeleteDocxParagraph { index } => {
            let idx = *index;
            if idx >= doc.paragraphs.len() {
                return Err(DesktopError::InvalidInput(format!(
                    "docx paragraph index {idx} out of bounds (len={})",
                    doc.paragraphs.len()
                )));
            }
            let mut removed = doc.paragraphs.remove(idx);
            removed.zeroize();
            Ok(())
        }
        _ => Err(mismatched_format_error(EditableDocumentFormat::Docx)),
    }
}

fn apply_xlsx_edit(
    wb: &mut XlsxDocument,
    op: &mut EditorEditOperation,
) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetXlsxCell {
            sheet_index,
            row,
            col,
            value,
        } => {
            let sheet_idx = *sheet_index;
            let row_idx = *row;
            let col_idx = *col;
            if row_idx >= MAX_XLSX_ROWS || col_idx >= MAX_XLSX_COLS {
                return Err(DesktopError::InvalidInput(
                    "xlsx cell coordinates exceed supported in-memory grid bounds".to_owned(),
                ));
            }
            let existing_total_rows: usize = wb.sheets.iter().map(|s| s.rows.len()).sum();
            let existing_total_cells: usize = wb
                .sheets
                .iter()
                .flat_map(|s| s.rows.iter())
                .map(Vec::len)
                .sum();
            let Some(sheet) = wb.sheets.get_mut(sheet_idx) else {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx sheet index {sheet_idx} out of bounds (len={})",
                    wb.sheets.len()
                )));
            };
            let added_rows = (row_idx + 1).saturating_sub(sheet.rows.len());
            if existing_total_rows.saturating_add(added_rows) > MAX_XLSX_TOTAL_ROWS {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx workbook exceeds maximum in-memory row budget ({MAX_XLSX_TOTAL_ROWS})"
                )));
            }
            let existing_row_len = sheet.rows.get(row_idx).map_or(0, Vec::len);
            let added_cells = (col_idx + 1).saturating_sub(existing_row_len);
            if existing_total_cells.saturating_add(added_cells) > MAX_XLSX_TOTAL_CELLS {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx workbook exceeds maximum in-memory cell budget ({MAX_XLSX_TOTAL_CELLS})"
                )));
            }
            if sheet.rows.len() <= row_idx {
                sheet.rows.resize_with(row_idx + 1, Vec::new);
            }
            let target_row = &mut sheet.rows[row_idx];
            if target_row.len() <= col_idx {
                target_row.resize_with(col_idx + 1, String::new);
            }
            target_row[col_idx].zeroize();
            target_row[col_idx] = std::mem::take(value);
            Ok(())
        }
        EditorEditOperation::AddXlsxSheet { name } => {
            let max_sheets = MAX_XLSX_SHEETS.min(MAX_OOXML_PARTS_PER_ARCHIVE);
            if wb.sheets.len() >= max_sheets {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx workbook exceeds maximum worksheet count ({max_sheets})"
                )));
            }
            let existing_total_rows: usize = wb.sheets.iter().map(|s| s.rows.len()).sum();
            if existing_total_rows.saturating_add(1) > MAX_XLSX_TOTAL_ROWS {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx workbook exceeds maximum in-memory row budget ({MAX_XLSX_TOTAL_ROWS})"
                )));
            }
            let existing_total_cells: usize = wb
                .sheets
                .iter()
                .flat_map(|s| s.rows.iter())
                .map(Vec::len)
                .sum();
            if existing_total_cells.saturating_add(1) > MAX_XLSX_TOTAL_CELLS {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx workbook exceeds maximum in-memory cell budget ({MAX_XLSX_TOTAL_CELLS})"
                )));
            }
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.len() > 31 {
                return Err(DesktopError::InvalidInput(
                    "xlsx worksheet name must be 1..=31 non-empty characters".to_owned(),
                ));
            }
            wb.sheets.push(XlsxSheet {
                name: trimmed.to_owned(),
                rows: vec![vec![String::new()]],
            });
            Ok(())
        }
        _ => Err(mismatched_format_error(EditableDocumentFormat::Xlsx)),
    }
}

fn apply_pptx_edit(
    deck: &mut PptxDocument,
    op: &mut EditorEditOperation,
) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetPptxSlide {
            slide_index,
            title,
            body,
        } => {
            let idx = *slide_index;
            let Some(slide) = deck.slides.get_mut(idx) else {
                return Err(DesktopError::InvalidInput(format!(
                    "pptx slide index {idx} out of bounds (len={})",
                    deck.slides.len()
                )));
            };
            slide.zeroize_contents();
            slide.title = std::mem::take(title);
            slide.body = std::mem::take(body);
            Ok(())
        }
        EditorEditOperation::AddPptxSlide { title, body } => {
            let max_slides = MAX_PPTX_SLIDES.min(MAX_OOXML_PARTS_PER_ARCHIVE);
            if deck.slides.len() >= max_slides {
                return Err(DesktopError::InvalidInput(format!(
                    "pptx deck exceeds maximum slide count ({max_slides})"
                )));
            }
            deck.slides.push(PptxSlide {
                title: std::mem::take(title),
                body: std::mem::take(body),
            });
            Ok(())
        }
        EditorEditOperation::DeletePptxSlide { slide_index } => {
            let idx = *slide_index;
            if idx >= deck.slides.len() {
                return Err(DesktopError::InvalidInput(format!(
                    "pptx slide index {idx} out of bounds (len={})",
                    deck.slides.len()
                )));
            }
            let mut removed = deck.slides.remove(idx);
            removed.zeroize_contents();
            Ok(())
        }
        _ => Err(mismatched_format_error(EditableDocumentFormat::Pptx)),
    }
}

// ---------------------------------------------------------------------------
// Pure-Safe In-Memory OOXML (ZIP Store + Deflate + XML) Delegation
// ---------------------------------------------------------------------------

/// Serializes an [`EditableDocumentContent`] strictly in memory into UTF-8 bytes (`.txt`)
/// or a valid spec-compliant OOXML ZIP archive (`.docx`, `.xlsx`, `.pptx`) with IEEE 802.3
/// CRC-32 checksums, local file headers, central directory, and EOCD.
pub fn serialize_document_content(
    content: &EditableDocumentContent,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    ooxml::serialize_document_content(content)
}

/// Re-serializes an edited [`EditableDocumentContent`] while preserving all untouched archive
/// entries, original compression methods (Deflate Method 8 or Store Method 0), styles, themes,
/// relationships, media, and XML formatting from `original_bytes`.
pub fn reserialize_document_content_preserving_package(
    original_bytes: &[u8],
    content: &EditableDocumentContent,
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    ooxml::reserialize_document_content_preserving_package(
        original_bytes,
        content,
        None,
        max_total_bytes,
    )
}

/// Parses raw plaintext bytes strictly in memory according to `format`, supporting both
/// Stored (Method 0) and Deflate (Method 8) OOXML archives with decompression-bomb bounds.
pub fn parse_document_bytes(
    format: EditableDocumentFormat,
    bytes: &[u8],
) -> Result<EditableDocumentContent, DesktopError> {
    ooxml::parse_document_bytes_with_limit(format, bytes, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
}

fn parse_and_canonicalize_with_limit(
    format: EditableDocumentFormat,
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<(EditableDocumentContent, Zeroizing<Vec<u8>>), DesktopError> {
    ooxml::parse_and_canonicalize_with_limit(format, bytes, max_total_bytes)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_timeout_while_unpoisoned<'a, T, F>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
    condition: F,
) -> (MutexGuard<'a, T>, std::sync::WaitTimeoutResult)
where
    F: FnMut(&mut T) -> bool,
{
    match cv.wait_timeout_while(guard, dur, condition) {
        Ok(res) => res,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ooxml::{
        ZIP_CENTRAL_DIR_HEADER_SIG, ZIP_EOCD_SIG, ZIP_LOCAL_FILE_HEADER_SIG, ZIP_METHOD_STORE,
        build_zip_archive, crc32_ieee, parse_zip_archive as parse_zip_entries, read_u16_le,
        read_u32_le,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bind_config_enforces_loopback_and_safe_ipc_fail_closed() {
        assert!(EditorBindConfig::loopback_ephemeral().validate().is_ok());
        assert!(
            EditorBindConfig {
                endpoint: EditorBindEndpoint::LoopbackTcp {
                    bind_addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: 0,
                },
                external_network_disabled: true,
            }
            .validate()
            .is_ok()
        );
        assert!(
            EditorBindConfig::os_ipc("veil_editor_01")
                .validate()
                .is_ok()
        );

        for bad_ip in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ] {
            let cfg = EditorBindConfig {
                endpoint: EditorBindEndpoint::LoopbackTcp {
                    bind_addr: bad_ip,
                    port: 0,
                },
                external_network_disabled: true,
            };
            assert!(matches!(
                cfg.validate(),
                Err(DesktopError::SecurityPolicyViolation(_))
            ));
        }

        let net_enabled = EditorBindConfig {
            endpoint: EditorBindEndpoint::LoopbackTcp {
                bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
            external_network_disabled: false,
        };
        assert!(matches!(
            net_enabled.validate(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        for bad_ipc in [
            "",
            "../escape",
            "/tmp/sock",
            "bad\\pipe",
            "has space",
            ".hidden",
        ] {
            assert!(matches!(
                EditorBindConfig::os_ipc(bad_ipc).validate(),
                Err(DesktopError::SecurityPolicyViolation(_))
            ));
        }
    }

    #[test]
    fn format_router_allows_only_editable_formats_and_rejects_view_only() {
        assert_eq!(
            EditableDocumentFormat::detect("notes.txt", "text/plain").unwrap(),
            EditableDocumentFormat::Txt
        );
        assert_eq!(
            EditableDocumentFormat::detect(
                "Memo.DOCX",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            )
            .unwrap(),
            EditableDocumentFormat::Docx
        );
        assert_eq!(
            EditableDocumentFormat::detect("budget.xlsx", "application/octet-stream").unwrap(),
            EditableDocumentFormat::Xlsx
        );
        assert_eq!(
            EditableDocumentFormat::detect("deck.pptx", "").unwrap(),
            EditableDocumentFormat::Pptx
        );

        for (file, mime) in [
            ("board.pdf", "application/pdf"),
            ("scan.png", "image/png"),
            ("photo.jpg", "image/jpeg"),
            ("photo.jpeg", "image/jpeg"),
            ("diagram.webp", "image/webp"),
            ("spoofed.txt", "application/pdf"),
        ] {
            assert!(matches!(
                EditableDocumentFormat::detect(file, mime),
                Err(DesktopError::CapabilityDenied(_))
            ));
        }

        assert!(matches!(
            EditableDocumentFormat::detect("archive.tar.gz", "application/gzip"),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn format_router_aligns_with_workspace_browser_edit_extensions() {
        use crate::workspace_browser::{EffectivePermission, classify_virtual_file};

        let cases = [
            ("/Team/notes.txt", "text/plain", EditableDocumentFormat::Txt),
            (
                "/Docs/README.md",
                "text/markdown",
                EditableDocumentFormat::Markdown,
            ),
            (
                "/Docs/Guide.markdown",
                "text/markdown",
                EditableDocumentFormat::Markdown,
            ),
            (
                "/Docs/Legacy.md",
                "text/x-markdown",
                EditableDocumentFormat::Markdown,
            ),
            (
                "/Docs/PlainHint.markdown",
                "text/plain",
                EditableDocumentFormat::Markdown,
            ),
            ("/Data/ledger.csv", "text/csv", EditableDocumentFormat::Txt),
            (
                "/Config/settings.json",
                "application/json",
                EditableDocumentFormat::Txt,
            ),
            (
                "/Board/Proposal.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                EditableDocumentFormat::Docx,
            ),
            (
                "/Finance/Budget.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                EditableDocumentFormat::Xlsx,
            ),
            (
                "/Slides/Deck.pptx",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                EditableDocumentFormat::Pptx,
            ),
        ];

        for (virtual_path, mime, expected_format) in cases {
            let class =
                classify_virtual_file(virtual_path, veil_cli::CapabilityAccessMode::Editable);
            assert_eq!(
                class.effective_permission,
                EffectivePermission::Edit,
                "workspace_browser must classify {virtual_path} as Edit"
            );
            let filename = virtual_path.rsplit('/').next().unwrap();
            assert_eq!(
                EditableDocumentFormat::detect(filename, mime).unwrap(),
                expected_format,
                "EditableDocumentFormat::detect must accept {filename} ({mime})"
            );
        }

        // Mismatched MIME hints must still fail closed.
        assert!(matches!(
            EditableDocumentFormat::detect("notes.txt", "application/json"),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            EditableDocumentFormat::detect("README.md", "application/pdf"),
            Err(DesktopError::CapabilityDenied(_))
        ));
        assert!(matches!(
            EditableDocumentFormat::detect("README.md", "text/html"),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            EditableDocumentFormat::detect("Guide.markdown", "image/png"),
            Err(DesktopError::CapabilityDenied(_))
        ));
        assert!(matches!(
            EditableDocumentFormat::detect("ledger.csv", "application/json"),
            Err(DesktopError::InvalidInput(_))
        ));

        // 1-to-1 parity on adversarial paths: dotfiles, control chars/NUL, leading/trailing
        // control whitespace, C1 control chars, backslash dotfiles, and whitespace-only stems
        // MUST fail closed in both classify_virtual_file and EditableDocumentFormat::detect.
        for bad_path in [
            "/.md",
            "/.markdown",
            "/.txt",
            "/.json",
            "/.csv",
            "/.docx",
            "/..txt",
            "/..markdown",
            "/folder/.md",
            "/folder/.markdown",
            "/Docs/\0notes.txt",
            "/Docs/\0notes.md",
            "/Board/Report.pdf\0.docx",
            "/Docs/ .txt",
            "/Docs/. .md",
            "/Docs/. .markdown",
            "/Docs/\tnotes.txt",
            "\tnotes.txt",
            "notes.txt\n",
            "\rnotes.txt",
            "/Docs/notes.txt\t",
            "/Docs/notes.txt\n",
            "/Docs/notes.txt\r",
            "/Docs/sub\\.txt",
            "/Docs/sub\\.md",
            "/Docs/sub\\ .txt",
            "/Docs/notes.txt\u{0085}",
            "/Docs/\u{0085}notes.txt",
        ] {
            let class = classify_virtual_file(bad_path, veil_cli::CapabilityAccessMode::Editable);
            assert_eq!(
                class.effective_permission,
                EffectivePermission::ViewOnly,
                "classify_virtual_file must treat `{bad_path}` as ViewOnly"
            );
            let leaf = bad_path.rsplit('/').next().unwrap();
            assert!(
                matches!(
                    EditableDocumentFormat::detect(leaf, &class.mime_hint),
                    Err(DesktopError::InvalidInput(_))
                ),
                "EditableDocumentFormat::detect must reject leaf `{leaf}` (mime `{}`) to match classify_virtual_file",
                class.mime_hint
            );
            assert!(
                matches!(
                    EditableDocumentFormat::detect(bad_path, &class.mime_hint),
                    Err(DesktopError::InvalidInput(_))
                ),
                "EditableDocumentFormat::detect must reject path `{bad_path}` (mime `{}`) to match classify_virtual_file",
                class.mime_hint
            );
        }

        // Regular ASCII spaces and valid backslash paths must match 1-to-1 (`Edit` + `Ok(Txt)`).
        for ok_path in [
            "/Docs/notes.txt ",
            "/Docs/ notes.txt",
            "/Docs/sub\\notes.txt",
        ] {
            let ok_class = classify_virtual_file(ok_path, veil_cli::CapabilityAccessMode::Editable);
            assert_eq!(
                ok_class.effective_permission,
                EffectivePermission::Edit,
                "classify_virtual_file must classify `{ok_path}` as Edit"
            );
            let leaf = ok_path.rsplit('/').next().unwrap();
            assert_eq!(
                EditableDocumentFormat::detect(leaf, &ok_class.mime_hint).unwrap(),
                EditableDocumentFormat::Txt
            );
            assert_eq!(
                EditableDocumentFormat::detect(ok_path, &ok_class.mime_hint).unwrap(),
                EditableDocumentFormat::Txt
            );
        }
    }

    #[test]
    fn ooxml_round_trip_preserves_docx_xlsx_pptx_and_rejects_spoofed_pdf() {
        let docx = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec![
                "Q4 Board Memo <Confidential> & \"Urgent\"".to_owned(),
                "Line 2".to_owned(),
            ],
        });
        let docx_bytes = serialize_document_content(&docx).unwrap();
        assert_eq!(&docx_bytes[..4], b"PK\x03\x04");
        assert_eq!(
            parse_document_bytes(EditableDocumentFormat::Docx, &docx_bytes).unwrap(),
            docx
        );

        let xlsx = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: vec![XlsxSheet {
                name: "Revenue".to_owned(),
                rows: vec![
                    vec!["Quarter".to_owned(), "ARR".to_owned()],
                    vec!["Q4".to_owned(), "$4.2M".to_owned()],
                ],
            }],
        });
        let xlsx_bytes = serialize_document_content(&xlsx).unwrap();
        assert_eq!(
            parse_document_bytes(EditableDocumentFormat::Xlsx, &xlsx_bytes).unwrap(),
            xlsx
        );

        let pptx = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![PptxSlide {
                title: "Veil Architecture".to_owned(),
                body: "Zero-knowledge\nRAM-only".to_owned(),
            }],
        });
        let pptx_bytes = serialize_document_content(&pptx).unwrap();
        assert_eq!(
            parse_document_bytes(EditableDocumentFormat::Pptx, &pptx_bytes).unwrap(),
            pptx
        );

        // Disguised PDF bytes named `.docx` must fail closed.
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, b"%PDF-1.7\nspoofed"),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    fn debug_implementations_redact_plaintext_document_contents() {
        let content = EditableDocumentContent::Txt {
            text: "TOP_SECRET_EDITOR_SENTINEL".to_owned(),
        };
        let dbg = format!("{content:?}");
        assert!(!dbg.contains("TOP_SECRET_EDITOR_SENTINEL"));
        assert!(dbg.contains("[REDACTED]"));

        let op = EditorEditOperation::ReplaceText {
            text: "ANOTHER_SECRET_TEXT".to_owned(),
        };
        let op_dbg = format!("{op:?}");
        assert!(!op_dbg.contains("ANOTHER_SECRET_TEXT"));
        assert!(op_dbg.contains("[REDACTED]"));
    }

    fn build_crafted_store_zip(
        local_entries: &[(&str, &[u8])],
        cd_entries: &[(&str, u32, &[u8])],
        disk_num: u16,
        trailing_comment: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, data) in local_entries {
            let crc = crc32_ieee(data);
            let data_len = u32::try_from(data.len()).unwrap();
            let name_len = u16::try_from(name.len()).unwrap();
            out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }

        let cd_offset = u32::try_from(out.len()).unwrap();
        let mut cd = Vec::new();
        for &(name, local_offset, data) in cd_entries {
            let crc = crc32_ieee(data);
            let data_len = u32::try_from(data.len()).unwrap();
            let name_len = u16::try_from(name.len()).unwrap();
            cd.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_size = u32::try_from(cd.len()).unwrap();
        let count = u16::try_from(cd_entries.len()).unwrap();
        out.extend_from_slice(&cd);

        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&disk_num.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // intentionally 0 comment len for mismatch test
        out.extend_from_slice(trailing_comment);
        out
    }

    #[test]
    fn overlapping_store_zip_bomb_and_malformed_entries_rejected_fail_closed() {
        // 1) Overlapping-entry STORE ZIP bomb: 50 CD entries aliasing 1 local entry (F3 / PROBE-A1)
        let wb_xml = br#"<?xml version="1.0"?><workbook><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#;
        let sheet_xml = br#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>"#;
        let wb_local_len = 30 + "xl/workbook.xml".len() + wb_xml.len();
        let sheet_offset = u32::try_from(wb_local_len).unwrap();
        let mut cd_entries: Vec<(String, u32, &[u8])> =
            vec![("xl/workbook.xml".to_owned(), 0, wb_xml.as_slice())];
        for i in 1..=50 {
            cd_entries.push((
                format!("xl/worksheets/sheet{i}.xml"),
                sheet_offset,
                sheet_xml.as_slice(),
            ));
        }
        let cd_refs: Vec<(&str, u32, &[u8])> = cd_entries
            .iter()
            .map(|(n, o, d)| (n.as_str(), *o, *d))
            .collect();
        let overlapping_zip = build_crafted_store_zip(
            &[
                ("xl/workbook.xml", wb_xml),
                ("xl/worksheets/sheet1.xml", sheet_xml),
            ],
            &cd_refs,
            0,
            &[],
        );
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Xlsx, &overlapping_zip),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 2) Duplicate entry name pointing to two distinct local headers -> fail closed
        let dup_xml =
            b"<w:document><w:body><w:p><w:r><w:t>dup</w:t></w:r></w:p></w:body></w:document>";
        let second_off = u32::try_from(30 + "word/document.xml".len() + dup_xml.len()).unwrap();
        let dup_zip = build_crafted_store_zip(
            &[
                ("word/document.xml", dup_xml),
                ("word/document.xml", dup_xml),
            ],
            &[
                ("word/document.xml", 0, dup_xml),
                ("word/document.xml", second_off, dup_xml),
            ],
            0,
            &[],
        );
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, &dup_zip),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 3) Internal backslash and NUL byte in ZIP entry names -> fail closed (F8)
        let bs_zip = build_zip_archive(&[("word\\document.xml", dup_xml)]).unwrap();
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, &bs_zip),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        let nul_zip = build_zip_archive(&[("word/doc\0.xml", dup_xml)]).unwrap();
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, &nul_zip),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 4) Multi-disk EOCD & mismatched EOCD comment length -> fail closed (Low #9)
        let multi_disk_zip = build_crafted_store_zip(
            &[("word/document.xml", dup_xml)],
            &[("word/document.xml", 0, dup_xml)],
            1,
            &[],
        );
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, &multi_disk_zip),
            Err(DesktopError::InvalidInput(_))
        ));
        let bad_comment_zip = build_crafted_store_zip(
            &[("word/document.xml", dup_xml)],
            &[("word/document.xml", 0, dup_xml)],
            0,
            b"TRAILING_GARBAGE",
        );
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Docx, &bad_comment_zip),
            Err(DesktopError::InvalidInput(_))
        ));

        // 5) checked_add prevents overflow in read_u16_le / read_u32_le
        assert!(matches!(
            read_u16_le(&[0, 1, 2, 3], usize::MAX),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            read_u32_le(&[0, 1, 2, 3], usize::MAX),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    fn xlsx_row_col_total_cell_and_part_count_caps_fail_closed() {
        let wb_xml = br#"<?xml version="1.0"?><workbook><sheets><sheet name="S1" sheetId="1"/></sheets></workbook>"#;

        // 1) Row count exceeding MAX_XLSX_ROWS (10_000) -> SecurityPolicyViolation
        let mut too_many_rows = String::from("<worksheet><sheetData>");
        for _ in 0..=MAX_XLSX_ROWS {
            too_many_rows.push_str("<row><c r=\"A1\"><v>1</v></c></row>");
        }
        too_many_rows.push_str("</sheetData></worksheet>");
        let row_bomb = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml),
            ("xl/worksheets/sheet1.xml", too_many_rows.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Xlsx, &row_bomb),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 2) Un-attributed cells exceeding MAX_XLSX_COLS (256) -> SecurityPolicyViolation
        let mut too_many_cols = String::from("<worksheet><sheetData><row>");
        for _ in 0..=MAX_XLSX_COLS {
            too_many_cols.push_str("<c><v>1</v></c>");
        }
        too_many_cols.push_str("</row></sheetData></worksheet>");
        let col_bomb = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml),
            ("xl/worksheets/sheet1.xml", too_many_cols.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Xlsx, &col_bomb),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 3) Cumulative cell budget exceeding MAX_XLSX_TOTAL_CELLS (200_000):
        //    800 rows * 256 cols (r="IV1" -> col_idx 255 -> 256 cells/row = 204,800 cells)
        let mut cell_bomb_xml = String::from("<worksheet><sheetData>");
        for _ in 0..800 {
            cell_bomb_xml.push_str("<row><c r=\"IV1\"><v>x</v></c></row>");
        }
        cell_bomb_xml.push_str("</sheetData></worksheet>");
        let cell_bomb = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml),
            ("xl/worksheets/sheet1.xml", cell_bomb_xml.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            parse_document_bytes(EditableDocumentFormat::Xlsx, &cell_bomb),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 4) AddXlsxSheet and AddPptxSlide enforce MAX_OOXML_PARTS_PER_ARCHIVE (252) (Low #8)
        let mut xlsx_content = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: (0..MAX_OOXML_PARTS_PER_ARCHIVE)
                .map(|i| XlsxSheet {
                    name: format!("S{i}"),
                    rows: Vec::new(),
                })
                .collect(),
        });
        assert!(matches!(
            apply_edit_operation(
                &mut xlsx_content,
                EditorEditOperation::AddXlsxSheet {
                    name: "Overflow".to_owned()
                }
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        let mut pptx_content = EditableDocumentContent::Pptx(PptxDocument {
            slides: (0..MAX_OOXML_PARTS_PER_ARCHIVE)
                .map(|i| PptxSlide {
                    title: format!("T{i}"),
                    body: String::new(),
                })
                .collect(),
        });
        assert!(matches!(
            apply_edit_operation(
                &mut pptx_content,
                EditorEditOperation::AddPptxSlide {
                    title: "Overflow".to_owned(),
                    body: String::new(),
                }
            ),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    fn live_edit_operations_enforce_ooxml_structural_cap_parity() {
        // Live edit parity with ooxml.rs structural limits (MAX_XLSX_SHEETS, MAX_XLSX_TOTAL_ROWS, MAX_DOCX_PARAGRAPHS)
        let mut xlsx_sheet_cap = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: (0..MAX_XLSX_SHEETS)
                .map(|i| XlsxSheet {
                    name: format!("S{i}"),
                    rows: Vec::new(),
                })
                .collect(),
        });
        assert!(matches!(
            apply_edit_operation(
                &mut xlsx_sheet_cap,
                EditorEditOperation::AddXlsxSheet {
                    name: "Over128".to_owned()
                }
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        let mut xlsx_row_cap = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: (0..6)
                .map(|i| XlsxSheet {
                    name: format!("R{i}"),
                    rows: if i < 5 {
                        vec![Vec::new(); MAX_XLSX_ROWS]
                    } else {
                        Vec::new()
                    },
                })
                .collect(),
        });
        assert!(matches!(
            apply_edit_operation(
                &mut xlsx_row_cap,
                EditorEditOperation::SetXlsxCell {
                    sheet_index: 5,
                    row: 0,
                    col: 0,
                    value: "x".to_owned(),
                }
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        let mut docx_para_cap = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec![String::new(); MAX_DOCX_PARAGRAPHS],
        });
        assert!(matches!(
            apply_edit_operation(
                &mut docx_para_cap,
                EditorEditOperation::AppendDocxParagraph {
                    text: "overflow".to_owned()
                }
            ),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    fn xml_attr_boundary_single_quotes_numeric_entities_and_control_bytes_handled_safely() {
        // 1) Colliding attribute suffixes & single-quoted XML attributes (Medium #7 / F5)
        let wb_xml = br#"<?xml version="1.0"?><workbook><sheets><sheet xname="WRONG" other=' name="DECOY"' name="RealSheet" sheetId="1"/></sheets></workbook>"#;
        let sheet_xml = br#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c custom_attr="E1" fmt="s" r='A1' t='inlineStr'><is><t>CRITICAL_DATA</t></is></c></row></sheetData></worksheet>"#;
        let xlsx_zip = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml),
            ("xl/worksheets/sheet1.xml", sheet_xml),
        ])
        .unwrap();
        let parsed_xlsx = parse_document_bytes(EditableDocumentFormat::Xlsx, &xlsx_zip).unwrap();
        match &parsed_xlsx {
            EditableDocumentContent::Xlsx(wb) => {
                assert_eq!(wb.sheets.len(), 1);
                assert_eq!(wb.sheets[0].name, "RealSheet");
                assert_eq!(wb.sheets[0].rows, vec![vec!["CRITICAL_DATA".to_owned()]]);
            }
            other => panic!("expected Xlsx, got {other:?}"),
        }

        // 2) Numeric character references (decimal + hex) round-trip without double escaping (F8)
        let docx_xml = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Hello&#38;World&#x20;Line&#10;Next&#X21;</w:t></w:r></w:p></w:body></w:document>"#;
        let docx_zip = build_zip_archive(&[("word/document.xml", docx_xml)]).unwrap();
        let parsed_docx = parse_document_bytes(EditableDocumentFormat::Docx, &docx_zip).unwrap();
        match &parsed_docx {
            EditableDocumentContent::Docx(doc) => {
                assert_eq!(doc.paragraphs, vec!["Hello&World Line\nNext!".to_owned()]);
            }
            other => panic!("expected Docx, got {other:?}"),
        }
        let reserialized = serialize_document_content(&parsed_docx).unwrap();
        assert_eq!(
            parse_document_bytes(EditableDocumentFormat::Docx, &reserialized).unwrap(),
            parsed_docx
        );

        // 3) Illegal XML 1.0 control bytes (\0, \x07) stripped on serialize while preserving \t, \n, \r (F8)
        let ctrl_docx = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["Safe\tTab\nNewline\rCR\0Nul\x07Bell".to_owned()],
        });
        let ctrl_bytes = serialize_document_content(&ctrl_docx).unwrap();
        let entries = parse_zip_entries(&ctrl_bytes, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let raw_doc_xml = entries.get("word/document.xml").unwrap();
        assert!(!raw_doc_xml.contains(&0u8));
        assert!(!raw_doc_xml.contains(&0x07u8));
        let reparsed = parse_document_bytes(EditableDocumentFormat::Docx, &ctrl_bytes).unwrap();
        match &reparsed {
            EditableDocumentContent::Docx(doc) => {
                assert_eq!(
                    doc.paragraphs,
                    vec!["Safe\tTab\nNewline\rCRNulBell".to_owned()]
                );
            }
            other => panic!("expected Docx, got {other:?}"),
        }
    }

    #[test]
    fn structured_content_edits_and_dto_implement_zeroize_and_drop() {
        let mut docx = DocxDocument {
            paragraphs: vec!["TOP_SECRET_DOCX".to_owned()],
        };
        docx.zeroize();
        assert_eq!(docx.paragraphs.len(), 0);

        let mut sheet = XlsxSheet {
            name: "SECRET_SHEET".to_owned(),
            rows: vec![vec!["CELL_SECRET".to_owned()]],
        };
        sheet.zeroize();
        assert_eq!(sheet.name, "");
        assert_eq!(sheet.rows.len(), 0);

        let mut wb = XlsxDocument {
            sheets: vec![XlsxSheet {
                name: "S1".to_owned(),
                rows: vec![vec!["V1".to_owned()]],
            }],
        };
        wb.zeroize();
        assert_eq!(wb.sheets.len(), 0);

        let mut slide = PptxSlide {
            title: "SECRET_TITLE".to_owned(),
            body: "SECRET_BODY".to_owned(),
        };
        slide.zeroize();
        assert_eq!(slide.title, "");
        assert_eq!(slide.body, "");

        let mut deck = PptxDocument {
            slides: vec![PptxSlide {
                title: "T".to_owned(),
                body: "B".to_owned(),
            }],
        };
        deck.zeroize();
        assert_eq!(deck.slides.len(), 0);

        let mut content = EditableDocumentContent::Txt {
            text: "PLAIN_SECRET".to_owned(),
        };
        content.zeroize();
        assert!(matches!(&content, EditableDocumentContent::Txt { text } if text.is_empty()));

        let mut op = EditorEditOperation::SetPptxSlide {
            slide_index: 0,
            title: "SLIDE_T".to_owned(),
            body: "SLIDE_B".to_owned(),
        };
        op.zeroize();
        assert!(
            matches!(&op, EditorEditOperation::SetPptxSlide { title, body, .. } if title.is_empty() && body.is_empty())
        );

        let now = Utc::now();
        let mut dto = EditorBufferDto {
            document_session_id: Uuid::new_v4(),
            workspace_id: "ws_1".to_owned(),
            resource_id: "res_1".to_owned(),
            original_filename: "secret.txt".to_owned(),
            virtual_path: "/secret.txt".to_owned(),
            format: EditableDocumentFormat::Txt,
            revision: 1,
            dirty: true,
            plaintext_bytes: 12,
            plaintext_sha256: "deadbeef".to_owned(),
            opened_at: now,
            modified_at: now,
            runtime: EditorHealthDto {
                backend_kind: "simulated".to_owned(),
                health: EditorRuntimeHealth::Healthy,
                bound_endpoint: None,
                pid: None,
                external_network_disabled: true,
                disk_persistence_disabled: true,
                persistence_hardening: EditorPersistenceHardening::hardened(),
                restart_count: 0,
                max_restarts: 3,
                active_editor_sessions: 1,
                detail: "ok".to_owned(),
                last_teardown_reason: None,
            },
            content: EditableDocumentContent::Txt {
                text: "DTO_SECRET_BODY".to_owned(),
            },
        };
        dto.zeroize();
        assert_eq!(dto.plaintext_bytes, 0);
        assert_eq!(dto.original_filename, "");
        assert_eq!(dto.virtual_path, "");
        assert_eq!(dto.plaintext_sha256, "");
        assert!(matches!(&dto.content, EditableDocumentContent::Txt { text } if text.is_empty()));
    }

    #[test]
    fn local_headless_config_rejects_relative_executable_path_fail_closed() {
        let rel_cfg = LocalHeadlessEditorConfig {
            executable: Some(PathBuf::from("soffice")),
            extra_args: Vec::new(),
            use_libreoffice_flags: true,
        };
        assert!(matches!(
            rel_cfg.validate(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let backend = LocalHeadlessEditorBackend::new(rel_cfg);
        assert!(matches!(
            backend.start(&EditorRuntimeConfig::default()),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    fn path_to_file_uri_handles_unix_windows_extended_prefix_and_percent_encoding() {
        assert_eq!(
            format_absolute_path_str_to_file_uri("/dev/shm/veil-lo-profile-123").unwrap(),
            "file:///dev/shm/veil-lo-profile-123"
        );
        assert_eq!(
            format_absolute_path_str_to_file_uri("/tmp/My Profile #1/a%b?c;d").unwrap(),
            "file:///tmp/My%20Profile%20%231/a%25b%3Fc%3Bd"
        );
        assert_eq!(
            format_absolute_path_str_to_file_uri(r"C:\Users\Alice Smith\AppData\Local\Temp\p1")
                .unwrap(),
            "file:///C:/Users/Alice%20Smith/AppData/Local/Temp/p1"
        );
        assert_eq!(
            format_absolute_path_str_to_file_uri(r"\\?\C:\Temp\veil profile").unwrap(),
            "file:///C:/Temp/veil%20profile"
        );
        assert!(matches!(
            format_absolute_path_str_to_file_uri("relative/path"),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        // Windows drive-relative (non-absolute) paths must be rejected fail-closed.
        for non_abs in [r"C:relative\dir", "C:", r"\\?\C:relative", r"\\?\C:"] {
            assert!(
                matches!(
                    format_absolute_path_str_to_file_uri(non_abs),
                    Err(DesktopError::SecurityPolicyViolation(_))
                ),
                "expected drive-relative path `{non_abs}` to be rejected"
            );
        }
        // Windows UNC and extended UNC paths must format as RFC 8089 `file://server/share/...`.
        assert_eq!(
            format_absolute_path_str_to_file_uri(r"\\server\share\dir").unwrap(),
            "file://server/share/dir"
        );
        assert_eq!(
            format_absolute_path_str_to_file_uri(r"\\server\share\my dir").unwrap(),
            "file://server/share/my%20dir"
        );
        assert_eq!(
            format_absolute_path_str_to_file_uri(r"\\?\UNC\server\share\dir").unwrap(),
            "file://server/share/dir"
        );
        assert!(matches!(
            format_absolute_path_str_to_file_uri(r"\\server"),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    fn ephemeral_libreoffice_profile_seeds_hardened_xcu_and_wipes_safely_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let outside_file = tmp.path().join("outside-do-not-delete.txt");
        fs::write(&outside_file, b"KEEP_ME_INTACT").unwrap();

        let profile_root;
        let xcu_path;
        let readonly_subdir;
        let readonly_file;
        {
            let profile = EphemeralLibreOfficeProfile::create_in_base(tmp.path()).unwrap();
            profile_root = profile.root_dir().to_path_buf();
            xcu_path = profile.registry_xcu_path();

            assert!(profile.file_uri().starts_with("file:///"));
            let xcu = fs::read_to_string(&xcu_path).unwrap();
            assert!(xcu.contains("/org.openoffice.Office.Recovery/AutoSave"));
            assert!(xcu.contains("CreateBackup"));
            assert!(xcu.contains("PickListSize"));
            assert!(xcu.contains("MacroSecurityLevel"));
            assert!(xcu.contains("DisableMacrosExecution"));
            assert!(xcu.contains("AutoCheckEnabled"));
            assert!(xcu.contains("CrashReport"));
            assert!(xcu.contains("UseLocking"));

            // Verify hardened CLI args never include `--accept=socket` and include `-env:UserInstallation=...`.
            let args = LocalHeadlessEditorBackend::build_libreoffice_hardening_args(
                profile.file_uri(),
                &EditorPersistenceHardening::hardened(),
            )
            .unwrap();
            assert!(
                !args.iter().any(|a| a.contains("--accept=socket")),
                "loopback UNO TCP accept flag must be completely eliminated"
            );
            assert!(
                args.iter()
                    .any(|a| a == &format!("-env:UserInstallation={}", profile.file_uri()))
            );

            // Plant a read-only subdirectory (`0o500`) and read-only file (`0o400`) inside the
            // profile to verify `Drop` restores owner permissions, zero-overwrites, and deletes
            // them deterministically while still leaving external symlink targets untouched.
            readonly_subdir = profile_root.join("tmp").join("ro_subdir");
            fs::create_dir(&readonly_subdir).unwrap();
            readonly_file = readonly_subdir.join("ro_secret.dat");
            fs::write(&readonly_file, b"SECRET_READONLY_PLAIN").unwrap();

            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt as _, symlink};
                fs::set_permissions(&readonly_file, fs::Permissions::from_mode(0o400)).unwrap();
                fs::set_permissions(&readonly_subdir, fs::Permissions::from_mode(0o500)).unwrap();
                symlink(&outside_file, profile_root.join("tmp").join("escape_link")).unwrap();
            }
            #[cfg(not(unix))]
            {
                let mut perms = fs::metadata(&readonly_file).unwrap().permissions();
                perms.set_readonly(true);
                fs::set_permissions(&readonly_file, perms).unwrap();
            }
        }

        assert!(
            !readonly_file.exists(),
            "read-only file inside ephemeral profile must be zeroed and removed on Drop"
        );
        assert!(
            !readonly_subdir.exists(),
            "read-only subdir inside ephemeral profile must be removed on Drop"
        );
        assert!(
            !profile_root.exists(),
            "ephemeral profile root must be removed on Drop"
        );
        assert!(
            !xcu_path.exists(),
            "registrymodifications.xcu must be removed on Drop"
        );
        assert_eq!(
            fs::read(&outside_file).unwrap(),
            b"KEEP_ME_INTACT",
            "symlink target outside profile must never be overwritten or removed"
        );
    }

    #[test]
    fn path_to_file_uri_rejects_non_ascii_extended_prefix_relative_backslash_double_slash_and_controls()
     {
        // Multi-byte UTF-8 after `\\?\` must return Err without panicking on a char boundary.
        assert!(matches!(
            path_to_file_uri(Path::new(r"\\?\ab日本")),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            path_to_file_uri(Path::new(r"\\?\日本語")),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        // Backslash-prefixed relative / drive-relative paths must be rejected fail-closed.
        assert!(matches!(
            path_to_file_uri(Path::new(r"\foo\bar")),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        // Double-slash paths must not emit `file:////...`.
        assert!(matches!(
            path_to_file_uri(Path::new("//server/share")),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        // Win32 device namespace / dot-only UNC hosts must fail closed.
        for bad_unc in [
            r"\\.\C:\foo",
            r"\\..\share\dir",
            r"\\?\UNC\.\share\dir",
            r"\\?\UNC\..\share\dir",
            r"\\...\share\dir",
        ] {
            assert!(
                matches!(
                    path_to_file_uri(Path::new(bad_unc)),
                    Err(DesktopError::SecurityPolicyViolation(_))
                ),
                "expected dot-only UNC path `{bad_unc}` to be rejected"
            );
        }
        // ASCII control characters must be rejected fail-closed.
        for ctrl in [
            "/tmp/foo\nbar",
            "/tmp/foo\rbar",
            "/tmp/foo\tbar",
            "/tmp/foo\x7fbar",
            "/tmp/foo\0bar",
        ] {
            assert!(
                matches!(
                    path_to_file_uri(Path::new(ctrl)),
                    Err(DesktopError::InvalidInput(_))
                ),
                "expected control-char path `{ctrl:?}` to be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ephemeral_libreoffice_profile_drop_unlinks_unix_domain_socket_and_removes_root() {
        use std::os::unix::net::UnixListener;

        // Use a short base directory on Unix (`/tmp`, falling back to `tempdir()` only if
        // `/tmp` is unavailable) and a short socket filename (`OSL_PIPE_test`) so the full
        // socket path stays comfortably `< 80` bytes (well beneath macOS `SUN_LEN = 104`),
        // even under `/private/tmp` (`23 + 21 + 18 = 62` bytes).
        let tmp = tempfile::tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let profile_root;
        let sock_path;
        {
            let profile = EphemeralLibreOfficeProfile::create_in_base(tmp.path()).unwrap();
            profile_root = profile.root_dir().to_path_buf();
            sock_path = profile_root.join("tmp").join("OSL_PIPE_test");
            if tmp.path().starts_with("/tmp") {
                assert!(
                    sock_path.as_os_str().len() < 80,
                    "Unix domain socket path `{}` ({} bytes) must stay comfortably under macOS SUN_LEN (104)",
                    sock_path.display(),
                    sock_path.as_os_str().len()
                );
            }
            let listener = UnixListener::bind(&sock_path).unwrap();
            drop(listener);
            assert!(fs::symlink_metadata(&sock_path).is_ok());
        }

        assert!(
            fs::symlink_metadata(&sock_path).is_err(),
            "Unix domain socket inside ephemeral profile tmp/ must be unlinked on Drop"
        );
        assert!(
            !profile_root.exists(),
            "ephemeral profile root must be completely removed on Drop even after socket residue"
        );
    }

    #[test]
    fn local_headless_editor_config_validate_rejects_libreoffice_hardening_overrides() {
        let exe = if cfg!(windows) {
            PathBuf::from(r"C:\Program Files\LibreOffice\program\soffice.exe")
        } else {
            PathBuf::from("/usr/bin/soffice")
        };

        for forbidden_arg in [
            "--accept=socket,host=127.0.0.1,port=2002;urp;",
            "-ACCEPT=socket,host=127.0.0.1,port=2002;urp;",
            "  --Accept=pipe,name=evil;urp;",
            "-env:UserInstallation=file:///tmp/evil-profile",
            "-ENV:USERINSTALLATION=file:///tmp/evil-profile",
            "--env:UserInstallation=file:///tmp/evil-profile",
        ] {
            let cfg = LocalHeadlessEditorConfig {
                executable: Some(exe.clone()),
                extra_args: vec![forbidden_arg.to_owned()],
                use_libreoffice_flags: true,
            };
            assert!(
                matches!(
                    cfg.validate(),
                    Err(DesktopError::SecurityPolicyViolation(_))
                ),
                "expected forbidden extra_arg `{forbidden_arg}` to be rejected"
            );
        }

        // Benign extra args with `use_libreoffice_flags == true` remain allowed.
        let benign = LocalHeadlessEditorConfig {
            executable: Some(exe.clone()),
            extra_args: vec!["--invisible".to_owned()],
            use_libreoffice_flags: true,
        };
        assert!(benign.validate().is_ok());

        // Non-LibreOffice test helpers (`use_libreoffice_flags == false`) are unaffected.
        let helper = LocalHeadlessEditorConfig {
            executable: Some(exe),
            extra_args: vec!["--accept=custom".to_owned()],
            use_libreoffice_flags: false,
        };
        assert!(helper.validate().is_ok());
    }

    #[test]
    fn local_headless_backend_pre_spawn_validates_executable_and_allows_mock_executor() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Missing binary fails closed with `DesktopError::Runtime`.
        let missing = tmp.path().join("veil-missing-editor-binary");
        let missing_backend = LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
            executable: Some(missing.clone()),
            extra_args: Vec::new(),
            use_libreoffice_flags: false,
        });
        assert!(matches!(
            missing_backend.start(&EditorRuntimeConfig::default()),
            Err(DesktopError::Runtime(_))
        ));
        assert!(matches!(
            validate_external_editor_executable(&missing),
            Err(DesktopError::Runtime(_))
        ));

        // 2. Directory path fails closed with `DesktopError::Runtime`.
        let dir_backend = LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
            executable: Some(tmp.path().to_path_buf()),
            extra_args: Vec::new(),
            use_libreoffice_flags: false,
        });
        assert!(matches!(
            dir_backend.start(&EditorRuntimeConfig::default()),
            Err(DesktopError::Runtime(_))
        ));

        // 3. Regular file permissions & symlink handling.
        let candidate = tmp.path().join("editor_helper");
        fs::write(&candidate, b"#!/bin/sh\nexit 0\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};

            fs::set_permissions(&candidate, fs::Permissions::from_mode(0o644)).unwrap();
            let non_exec_backend = LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
                executable: Some(candidate.clone()),
                extra_args: Vec::new(),
                use_libreoffice_flags: false,
            });
            assert!(matches!(
                non_exec_backend.start(&EditorRuntimeConfig::default()),
                Err(DesktopError::Runtime(_))
            ));

            let dangling = tmp.path().join("dangling_editor_link");
            symlink(&missing, &dangling).unwrap();
            assert!(matches!(
                validate_external_editor_executable(&dangling),
                Err(DesktopError::Runtime(_))
            ));

            fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(validate_external_editor_executable(&candidate).is_ok());

            let valid_link = tmp.path().join("valid_editor_link");
            symlink(&candidate, &valid_link).unwrap();
            assert!(validate_external_editor_executable(&valid_link).is_ok());
        }

        #[cfg(not(unix))]
        {
            assert!(validate_external_editor_executable(&candidate).is_ok());
        }

        // 4. Explicit `MockSandboxExecutor` remains usable with synthetic absolute paths.
        let synthetic_exe = if cfg!(windows) {
            PathBuf::from(r"C:\mock\veil-synthetic-editor.exe")
        } else {
            PathBuf::from("/mock/veil-synthetic-editor")
        };
        let mock_exec = Arc::new(veil_sandbox::MockSandboxExecutor::new_echo());
        let mock_backend = LocalHeadlessEditorBackend::with_sandbox_executor(
            LocalHeadlessEditorConfig {
                executable: Some(synthetic_exe),
                extra_args: Vec::new(),
                use_libreoffice_flags: false,
            },
            mock_exec,
        );
        let status = mock_backend.start(&EditorRuntimeConfig::default()).unwrap();
        assert_eq!(status.health, EditorRuntimeHealth::Healthy);
        assert!(status.pid.is_some());
        mock_backend.stop("mock_done").unwrap();
    }

    #[test]
    fn ensure_doc_close_hook_registered_is_idempotent_and_clears_on_purge() {
        let mgr = Arc::new(
            EditorRuntimeManager::new(
                EditorRuntimeConfig::default(),
                Arc::new(SimulatedEditorBackend::new()),
            )
            .unwrap(),
        );
        let doc_registry = PurgeRegistry::new();
        let doc_id = Uuid::new_v4();

        let first = mgr.ensure_doc_close_hook_registered(doc_id, &doc_registry);
        for _ in 0..5 {
            let next = mgr.ensure_doc_close_hook_registered(doc_id, &doc_registry);
            assert!(
                Arc::ptr_eq(&first, &next),
                "repeated in-place restores must reuse the single registered close hook"
            );
        }
        assert_eq!(
            lock_unpoisoned(&mgr.inner).registered_doc_hooks.len(),
            1,
            "doc_registry must never accumulate duplicate close hooks"
        );
        assert!(!first.load(Ordering::SeqCst));

        let _ = doc_registry.on_file_close();
        assert!(
            first.load(Ordering::SeqCst),
            "registered close hook must fire on document purge"
        );
        assert!(
            lock_unpoisoned(&mgr.inner).registered_doc_hooks.is_empty(),
            "hook tracking entry must be cleaned up when document purges"
        );
    }
}
