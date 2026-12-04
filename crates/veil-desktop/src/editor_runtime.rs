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

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tauri::State;
use uuid::Uuid;
use veil_crypto::{MemoryLockPolicy, PurgeRegistry, SecretBuffer, SharedSecretHandle};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::DesktopError;
use crate::state::DesktopAppState;

/// Default maximum editable document payload size (32 MiB).
pub const DEFAULT_MAX_EDITOR_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum automatic crash restarts before failing closed.
pub const DEFAULT_MAX_EDITOR_RESTARTS: u32 = 3;

/// Default base backoff delay in milliseconds between crash recovery attempts.
pub const DEFAULT_RESTART_BACKOFF_MS: u64 = 25;

/// Maximum permitted ZIP archive entry count for OOXML documents (zip-bomb guard).
const MAX_ZIP_ENTRIES: usize = 256;

/// Maximum permitted length for an OS IPC channel name.
const MAX_IPC_CHANNEL_NAME_LEN: usize = 128;

// ZIP format signatures & compression method constants.
const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_METHOD_STORE: u16 = 0;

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
}

impl Default for EditorRuntimeConfig {
    fn default() -> Self {
        Self {
            bind: EditorBindConfig::loopback_ephemeral(),
            max_restarts: DEFAULT_MAX_EDITOR_RESTARTS,
            restart_backoff_ms: DEFAULT_RESTART_BACKOFF_MS,
            max_document_bytes: DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            disable_disk_persistence: true,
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

        let ext = filename
            .rsplit('.')
            .next()
            .filter(|_| filename.contains('.'))
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        if is_view_only_extension(&ext) {
            return Err(DesktopError::CapabilityDenied(format!(
                "file extension `.{ext}` is view-only and must be rendered in the isolated view-only viewer"
            )));
        }

        let format = match ext.as_str() {
            "txt" => Self::Txt,
            "docx" => Self::Docx,
            "xlsx" => Self::Xlsx,
            "pptx" => Self::Pptx,
            "" => {
                return Err(DesktopError::InvalidInput(
                    "document filename has no recognized editable extension (.txt, .docx, .xlsx, .pptx)"
                        .to_owned(),
                ));
            }
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unsupported editable document extension `.{other}`; supported formats are .txt, .docx, .xlsx, .pptx"
                )));
            }
        };

        if !normalized_mime.is_empty() && !is_compatible_mime(format, &normalized_mime) {
            return Err(DesktopError::InvalidInput(format!(
                "MIME hint `{normalized_mime}` does not match editable format `.{}`",
                format.extension()
            )));
        }

        Ok(format)
    }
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

fn is_compatible_mime(format: EditableDocumentFormat, mime: &str) -> bool {
    if mime == "application/octet-stream" {
        return true;
    }
    match format {
        EditableDocumentFormat::Txt => mime == "text/plain",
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
        for p in &mut self.paragraphs {
            p.zeroize();
        }
        self.paragraphs.clear();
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
        for sheet in &mut self.sheets {
            sheet.zeroize_contents();
        }
        self.sheets.clear();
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
        self.title.zeroize();
        self.body.zeroize();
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
        for slide in &mut self.slides {
            slide.zeroize_contents();
        }
        self.slides.clear();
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
            Self::Docx(_) => EditableDocumentFormat::Docx,
            Self::Xlsx(_) => EditableDocumentFormat::Xlsx,
            Self::Pptx(_) => EditableDocumentFormat::Pptx,
        }
    }

    /// Deterministically zeroizes all in-memory text buffers inside this content value.
    pub fn zeroize_contents(&mut self) {
        match self {
            Self::Txt { text } => text.zeroize(),
            Self::Docx(doc) => doc.zeroize_contents(),
            Self::Xlsx(wb) => wb.zeroize_contents(),
            Self::Pptx(deck) => deck.zeroize_contents(),
        }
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
// LocalHeadlessEditorBackend (Real Loopback Binding + Child Process Supervision)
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
    /// plus `--accept=...`) to disable disk persistence and restrict IPC to loopback/pipe.
    pub use_libreoffice_flags: bool,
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

struct LocalHeadlessState {
    health: EditorRuntimeHealth,
    listener: Option<TcpListener>,
    bound_endpoint: Option<String>,
    child: Option<Child>,
    detail: String,
}

impl LocalHeadlessState {
    fn stopped(detail: impl Into<String>) -> Self {
        Self {
            health: EditorRuntimeHealth::Stopped,
            listener: None,
            bound_endpoint: None,
            child: None,
            detail: detail.into(),
        }
    }
}

/// Real local headless editor runtime adapter supporting:
/// - Fail-closed loopback TCP socket reservation (`std::net::TcpListener::bind`) or
///   validated OS IPC channel naming,
/// - Sanitized child process spawning (`Command::env_clear()`, null stdio, `LibreOffice`
///   no-disk-persistence flags),
/// - Process liveness monitoring (`Child::try_wait()`), and
/// - Deterministic forced `kill()` + `wait()` reaping on teardown and `Drop`.
pub struct LocalHeadlessEditorBackend {
    cfg: LocalHeadlessEditorConfig,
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
            .field("pid", &guard.child.as_ref().map(Child::id))
            .finish()
    }
}

impl LocalHeadlessEditorBackend {
    /// Creates a new [`LocalHeadlessEditorBackend`] from `cfg`.
    #[must_use]
    pub fn new(cfg: LocalHeadlessEditorConfig) -> Self {
        Self {
            cfg,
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

    /// Builds hardened command-line arguments for a `LibreOffice` headless invocation
    /// given the resolved loopback/IPC endpoint.
    #[must_use]
    pub fn build_libreoffice_args(
        endpoint: &EditorBindEndpoint,
        resolved_port: u16,
    ) -> Vec<String> {
        let accept = match endpoint {
            EditorBindEndpoint::LoopbackTcp { bind_addr, .. } => {
                format!(
                    "--accept=socket,host={bind_addr},port={resolved_port};urp;StarOffice.ServiceManager"
                )
            }
            EditorBindEndpoint::OsIpcChannel { name } => {
                format!("--accept=pipe,name={name};urp;StarOffice.ServiceManager")
            }
        };
        vec![
            "--headless".to_owned(),
            "--norestore".to_owned(),
            "--nolockcheck".to_owned(),
            "--nodefault".to_owned(),
            "--nofirststartwizard".to_owned(),
            "--nologo".to_owned(),
            accept,
        ]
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

    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;

        // Clean up any prior child process/listener before binding anew.
        self.stop("restart_before_start")?;

        let (listener, bound_endpoint, resolved_port) = match &config.bind.endpoint {
            EditorBindEndpoint::LoopbackTcp { bind_addr, port } => {
                let listener = TcpListener::bind((*bind_addr, *port)).map_err(|err| {
                    DesktopError::Runtime(format!(
                        "failed to bind editor loopback socket on {bind_addr}:{port}: {err}"
                    ))
                })?;
                let local_addr = listener.local_addr().map_err(|err| {
                    DesktopError::Runtime(format!(
                        "failed to inspect bound editor loopback socket: {err}"
                    ))
                })?;
                if !local_addr.ip().is_loopback() {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "OS bound non-loopback address `{local_addr}` for editor runtime"
                    )));
                }
                (Some(listener), local_addr.to_string(), local_addr.port())
            }
            EditorBindEndpoint::OsIpcChannel { name } => (None, format!("ipc://{name}"), 0),
        };

        let mut spawned_child: Option<Child> = None;
        if let Some(exe) = &self.cfg.executable {
            let mut cmd = Command::new(exe);
            // Strip all ambient environment variables (proxies, tokens, cloud creds).
            cmd.env_clear();
            cmd.env("VEIL_EDITOR_NETWORK_DISABLED", "1");
            cmd.env("VEIL_EDITOR_DISK_PERSISTENCE", "0");
            cmd.env("VEIL_EDITOR_ENDPOINT", &bound_endpoint);
            #[cfg(windows)]
            {
                if let Some(sysroot) = std::env::var_os("SYSTEMROOT") {
                    cmd.env("SYSTEMROOT", sysroot);
                }
            }
            if self.cfg.use_libreoffice_flags {
                cmd.args(Self::build_libreoffice_args(
                    &config.bind.endpoint,
                    resolved_port,
                ));
            }
            if !self.cfg.extra_args.is_empty() {
                cmd.args(&self.cfg.extra_args);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            let mut child = cmd.spawn().map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to spawn local headless editor process: {err}"
                ))
            })?;

            // Immediate liveness probe: fail fast if child died immediately upon launch.
            if let Some(exit_status) = child.try_wait().map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to probe local headless editor process liveness: {err}"
                ))
            })? {
                return Err(DesktopError::Runtime(format!(
                    "local headless editor process exited immediately with status `{exit_status}`"
                )));
            }
            spawned_child = Some(child);
        }

        let pid = spawned_child.as_ref().map(Child::id);
        let detail = if pid.is_some() {
            format!("local headless process active on {bound_endpoint} (network disabled)")
        } else {
            format!("in-memory embedded engine bound to {bound_endpoint} (network disabled)")
        };

        let mut guard = lock_unpoisoned(&self.state);
        guard.health = EditorRuntimeHealth::Healthy;
        guard.listener = listener;
        guard.bound_endpoint = Some(bound_endpoint.clone());
        guard.child = spawned_child;
        guard.detail.clone_from(&detail);
        drop(guard);

        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some(bound_endpoint),
            pid,
            external_network_disabled: true,
            detail,
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        let mut guard = lock_unpoisoned(&self.state);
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

        if let Some(child) = guard.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    guard.child = None;
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!("headless editor worker exited unexpectedly ({status})");
                }
                Err(err) => {
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!("headless editor process probe failed: {err}");
                }
            }
        }

        let pid = guard.child.as_ref().map(Child::id);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: guard.health,
            bound_endpoint: guard.bound_endpoint.clone(),
            pid,
            external_network_disabled: true,
            detail: guard.detail.clone(),
        }
    }

    fn stop(&self, reason: &str) -> Result<(), DesktopError> {
        let mut guard = lock_unpoisoned(&self.state);
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

struct ActiveEditorSession {
    document_session_id: Uuid,
    owner_session_id: Uuid,
    workspace_id: String,
    resource_id: String,
    original_filename: String,
    virtual_path: String,
    format: EditableDocumentFormat,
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
    sessions: BTreeMap<Uuid, ActiveEditorSession>,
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
            inner: Mutex::new(EditorManagerState {
                health: EditorRuntimeHealth::Stopped,
                bound_endpoint: None,
                backend_pid: None,
                restart_count: 0,
                detail: "editor runtime ready (stopped)".to_owned(),
                last_teardown_reason: None,
                sessions: BTreeMap::new(),
            }),
        })
    }

    /// Constructs the default production [`EditorRuntimeManager`] using
    /// [`LocalHeadlessEditorBackend`] bound to ephemeral loopback (`127.0.0.1:0`).
    pub fn new_default() -> Result<Self, DesktopError> {
        let config = EditorRuntimeConfig::default();
        let backend = Arc::new(LocalHeadlessEditorBackend::new(
            LocalHeadlessEditorConfig::default(),
        ));
        Self::new(config, backend)
    }

    /// Attaches a `Weak` lifecycle cleanup hook to `state.session_purge_registry()` so
    /// `lock_session`, `logout`, `WindowEvent::CloseRequested`/`Destroyed`, and
    /// `RunEvent::ExitRequested`/`Exit` deterministically tear down the editor runtime
    /// and zeroize all editor buffers without creating an `Arc` reference cycle.
    pub fn attach_to_desktop_state(self: &Arc<Self>, state: &DesktopAppState) -> u64 {
        let weak = Arc::downgrade(self);
        state.session_purge_registry().register_hook(move |reason| {
            if let Some(manager) = weak.upgrade() {
                let _ = manager.shutdown_all_for_purge(&format!("session_purge:{reason:?}"));
            }
        })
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

    /// Probes backend liveness without triggering automatic crash recovery.
    /// Useful for deterministic health inspection and crash-detection assertions.
    #[must_use]
    pub fn probe_health(&self) -> EditorHealthDto {
        let backend_status = self.backend.health_check();
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.health != EditorRuntimeHealth::Failed {
            guard.health = backend_status.health;
            guard.bound_endpoint = backend_status.bound_endpoint;
            guard.backend_pid = backend_status.pid;
            guard.detail = backend_status.detail;
        }
        self.build_health_dto_locked(&guard)
    }

    /// Ensures the editor runtime is running and healthy, performing bounded automatic
    /// crash recovery (`max_restarts`, bounded backoff) if the backend transitioned to
    /// `Degraded`. Transitions fail-closed to `Failed` once `max_restarts` is exhausted.
    pub fn ensure_healthy(&self) -> Result<EditorHealthDto, DesktopError> {
        {
            let guard = lock_unpoisoned(&self.inner);
            if guard.health == EditorRuntimeHealth::Failed {
                return Err(DesktopError::Runtime(
                    "editor runtime is in Failed state after exhausting max crash restarts; \
                     forced teardown required before restart"
                        .to_owned(),
                ));
            }
        }

        let probed = self.backend.health_check();
        match probed.health {
            EditorRuntimeHealth::Healthy => {
                let mut guard = lock_unpoisoned(&self.inner);
                guard.health = EditorRuntimeHealth::Healthy;
                guard.bound_endpoint = probed.bound_endpoint;
                guard.backend_pid = probed.pid;
                guard.detail = probed.detail;
                return Ok(self.build_health_dto_locked(&guard));
            }
            EditorRuntimeHealth::Stopped => {
                if let Some(healthy) = self.try_initial_start() {
                    return Ok(healthy);
                }
            }
            EditorRuntimeHealth::Degraded
            | EditorRuntimeHealth::Recovering
            | EditorRuntimeHealth::Starting
            | EditorRuntimeHealth::Failed => {}
        }

        self.run_bounded_crash_recovery()
    }

    fn try_initial_start(&self) -> Option<EditorHealthDto> {
        {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.health = EditorRuntimeHealth::Starting;
            "starting editor runtime".clone_into(&mut guard.detail);
        }
        match self.backend.start(&self.config) {
            Ok(status) => {
                let mut guard = lock_unpoisoned(&self.inner);
                guard.health = status.health;
                guard.bound_endpoint = status.bound_endpoint;
                guard.backend_pid = status.pid;
                guard.detail = status.detail;
                Some(self.build_health_dto_locked(&guard))
            }
            Err(err) => {
                let mut guard = lock_unpoisoned(&self.inner);
                guard.health = EditorRuntimeHealth::Degraded;
                guard.detail = format!("initial start failed: {err}");
                None
            }
        }
    }

    fn run_bounded_crash_recovery(&self) -> Result<EditorHealthDto, DesktopError> {
        loop {
            let attempt = {
                let mut guard = lock_unpoisoned(&self.inner);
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
                std::thread::sleep(Duration::from_millis(delay_ms));
            }

            match self.backend.start(&self.config) {
                Ok(status) if status.health == EditorRuntimeHealth::Healthy => {
                    let mut guard = lock_unpoisoned(&self.inner);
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
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!(
                        "restart #{attempt} did not reach healthy state: {}",
                        status.detail
                    );
                }
                Err(err) => {
                    let mut guard = lock_unpoisoned(&self.inner);
                    guard.health = EditorRuntimeHealth::Degraded;
                    guard.detail = format!("restart #{attempt} failed: {err}");
                }
            }
        }
    }

    /// Probes runtime health and executes bounded crash recovery if the runtime was
    /// started and subsequently crashed (`editor_health`).
    pub fn health_status(&self) -> Result<EditorHealthDto, DesktopError> {
        let probed = self.probe_health();
        match probed.health {
            EditorRuntimeHealth::Degraded | EditorRuntimeHealth::Recovering => {
                match self.ensure_healthy() {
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
    /// locks BEFORE mutating `EditorRuntimeManager` internal state.
    pub fn open_session(
        self: &Arc<Self>,
        state: &DesktopAppState,
        request: EditorOpenSessionRequest,
    ) -> Result<EditorBufferDto, DesktopError> {
        // Step 1: Verify active authenticated session, session continuity, and
        // `CapabilityAccessMode::Editable` on `DesktopAppState`, copying plaintext
        // into a zeroizing staging buffer before releasing `DesktopAppState` locks.
        let (summary, owner_session_id, doc_registry, (format, staged_bytes)) = state
            .with_editable_document_plaintext(
                request.document_session_id,
                request.expected_session_id,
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

        // Step 2: Parse/validate document payload strictly in memory (zero disk I/O).
        let (content, canonical_bytes) = parse_and_canonicalize(format, &staged_bytes)?;
        if canonical_bytes.len() > self.config.max_document_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "canonicalized document exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        // Step 3: Ensure supervised editor runtime is healthy (with bounded recovery).
        let runtime_health = self.ensure_healthy()?;

        // Step 4: Store plaintext strictly inside a `SecretBuffer` tracked by a per-session
        // `PurgeRegistry`, and attach a per-document cleanup hook so closing the document
        // on `DesktopAppState` also zeroizes this editor session.
        let doc_purge_registry = PurgeRegistry::new();
        let secret_buf = SecretBuffer::with_policy(&canonical_bytes, MemoryLockPolicy::BestEffort)?;
        let plaintext_bytes = canonical_bytes.len();
        let plaintext_sha256 = hex::encode(Sha256::digest(&canonical_bytes));
        let plaintext_handle = doc_purge_registry.register_secret(secret_buf);
        let now = Utc::now();

        let editor_session = ActiveEditorSession {
            document_session_id: summary.document_session_id,
            owner_session_id,
            workspace_id: summary.workspace_id,
            resource_id: summary.resource_id,
            original_filename: summary.original_filename,
            virtual_path: summary.virtual_path,
            format,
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

        let weak_mgr = Arc::downgrade(self);
        let doc_id = summary.document_session_id;
        doc_registry.register_hook(move |_reason| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let _ = mgr.close_session(doc_id);
            }
        });

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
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
        let owner_session_id = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&document_session_id) else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            session.owner_session_id
        };

        // Verify `DesktopAppState` session continuity & document presence without holding
        // `EditorRuntimeManager` lock (prevents lock-order inversion).
        state
            .verify_authenticated_session_continuity(owner_session_id, Some(document_session_id))?;

        let runtime = self.probe_health();
        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if session.owner_session_id != owner_session_id {
            return Err(DesktopError::SessionLocked(
                "editor session ownership changed".to_owned(),
            ));
        }
        Ok(session.to_dto(runtime))
    }

    /// Applies a typed structured edit to an open in-memory editor session (`editor_apply_edit`),
    /// re-serializing valid `.txt`/OOXML bytes strictly in memory with zero disk writes.
    pub fn apply_edit(
        &self,
        state: &DesktopAppState,
        request: EditorApplyEditRequest,
    ) -> Result<EditorBufferDto, DesktopError> {
        let doc_id = request.document_session_id;
        let owner_session_id = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };
            session.owner_session_id
        };

        // Step 1: Verify active authenticated session & Editable document continuity first.
        state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))?;

        // Step 2: Ensure supervised editor runtime is healthy (triggers bounded recovery if crashed).
        let runtime_health = self.ensure_healthy()?;

        // Step 3: Clone content, apply mutation, and re-serialize strictly in memory.
        let mut next_content = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };
            session.content.clone()
        };

        if let Err(err) = apply_edit_operation(&mut next_content, request.operation) {
            next_content.zeroize_contents();
            return Err(err);
        }

        let serialized = match serialize_document_content(&next_content) {
            Ok(bytes) => bytes,
            Err(err) => {
                next_content.zeroize_contents();
                return Err(err);
            }
        };

        if serialized.len() > self.config.max_document_bytes {
            next_content.zeroize_contents();
            return Err(DesktopError::InvalidInput(format!(
                "edited document exceeds maximum editable size of {} bytes",
                self.config.max_document_bytes
            )));
        }

        let next_secret = SecretBuffer::with_policy(&serialized, MemoryLockPolicy::BestEffort)?;
        let next_bytes = serialized.len();
        let next_sha256 = hex::encode(Sha256::digest(&serialized));
        let now = Utc::now();

        // Step 4: Re-verify session continuity before committing mutation.
        state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))?;

        let dto = {
            let mut guard = lock_unpoisoned(&self.inner);
            let active_editor_sessions = guard.sessions.len();
            let Some(session) = guard.sessions.get_mut(&doc_id) else {
                next_content.zeroize_contents();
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

    /// Snapshots the current serialized plaintext bytes (`.txt` UTF-8 or valid OOXML ZIP)
    /// into a `Zeroizing<Vec<u8>>` for Wave 3 (`#38`) atomic in-memory re-encryption & save.
    pub fn snapshot_plaintext_bytes(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
    ) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
        let owner_session_id = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard.sessions.get(&document_session_id) else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            session.owner_session_id
        };

        state
            .verify_authenticated_session_continuity(owner_session_id, Some(document_session_id))?;

        let guard = lock_unpoisoned(&self.inner);
        let Some(session) = guard.sessions.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        let bytes = session.plaintext_handle.with_lock(|buf| {
            let slice = buf.try_as_slice().map_err(DesktopError::from)?;
            Ok::<Zeroizing<Vec<u8>>, DesktopError>(Zeroizing::new(slice.to_vec()))
        })?;
        Ok(bytes)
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
            guard.health = EditorRuntimeHealth::Stopped;
            guard.bound_endpoint = None;
            guard.backend_pid = None;
            guard.restart_count = 0;
            guard.last_teardown_reason = Some(reason.to_owned());
            guard.detail = format!("forced teardown complete ({reason})");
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
pub fn editor_open_session(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorOpenSessionRequest,
) -> Result<EditorBufferDto, DesktopError> {
    editor.open_session(&state, request)
}

/// Returns the supervised embedded editor runtime health, transport isolation, and restart status.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn editor_health(
    editor: State<'_, Arc<EditorRuntimeManager>>,
) -> Result<EditorHealthDto, DesktopError> {
    editor.health_status()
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
pub fn editor_apply_edit(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: EditorApplyEditRequest,
) -> Result<EditorBufferDto, DesktopError> {
    editor.apply_edit(&state, request)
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
    op: EditorEditOperation,
) -> Result<(), DesktopError> {
    match content {
        EditableDocumentContent::Txt { text } => match op {
            EditorEditOperation::ReplaceText { text: next } => {
                text.zeroize();
                *text = next;
                Ok(())
            }
            _ => Err(mismatched_format_error(EditableDocumentFormat::Txt)),
        },
        EditableDocumentContent::Docx(doc) => apply_docx_edit(doc, op),
        EditableDocumentContent::Xlsx(wb) => apply_xlsx_edit(wb, op),
        EditableDocumentContent::Pptx(deck) => apply_pptx_edit(deck, op),
    }
}

fn mismatched_format_error(format: EditableDocumentFormat) -> DesktopError {
    DesktopError::InvalidInput(format!(
        "edit operation does not match active document format `.{}`",
        format.extension()
    ))
}

fn apply_docx_edit(doc: &mut DocxDocument, op: EditorEditOperation) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetDocxParagraphs { paragraphs } => {
            doc.zeroize_contents();
            doc.paragraphs = paragraphs;
            Ok(())
        }
        EditorEditOperation::UpdateDocxParagraph { index, text } => {
            let Some(slot) = doc.paragraphs.get_mut(index) else {
                return Err(DesktopError::InvalidInput(format!(
                    "docx paragraph index {index} out of bounds (len={})",
                    doc.paragraphs.len()
                )));
            };
            slot.zeroize();
            *slot = text;
            Ok(())
        }
        EditorEditOperation::AppendDocxParagraph { text } => {
            doc.paragraphs.push(text);
            Ok(())
        }
        EditorEditOperation::DeleteDocxParagraph { index } => {
            if index >= doc.paragraphs.len() {
                return Err(DesktopError::InvalidInput(format!(
                    "docx paragraph index {index} out of bounds (len={})",
                    doc.paragraphs.len()
                )));
            }
            let mut removed = doc.paragraphs.remove(index);
            removed.zeroize();
            Ok(())
        }
        _ => Err(mismatched_format_error(EditableDocumentFormat::Docx)),
    }
}

fn apply_xlsx_edit(wb: &mut XlsxDocument, op: EditorEditOperation) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetXlsxCell {
            sheet_index,
            row,
            col,
            value,
        } => {
            if row > 10_000 || col > 256 {
                return Err(DesktopError::InvalidInput(
                    "xlsx cell coordinates exceed supported in-memory grid bounds".to_owned(),
                ));
            }
            let Some(sheet) = wb.sheets.get_mut(sheet_index) else {
                return Err(DesktopError::InvalidInput(format!(
                    "xlsx sheet index {sheet_index} out of bounds (len={})",
                    wb.sheets.len()
                )));
            };
            if sheet.rows.len() <= row {
                sheet.rows.resize_with(row + 1, Vec::new);
            }
            let target_row = &mut sheet.rows[row];
            if target_row.len() <= col {
                target_row.resize_with(col + 1, String::new);
            }
            target_row[col].zeroize();
            target_row[col] = value;
            Ok(())
        }
        EditorEditOperation::AddXlsxSheet { name } => {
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

fn apply_pptx_edit(deck: &mut PptxDocument, op: EditorEditOperation) -> Result<(), DesktopError> {
    match op {
        EditorEditOperation::SetPptxSlide {
            slide_index,
            title,
            body,
        } => {
            let Some(slide) = deck.slides.get_mut(slide_index) else {
                return Err(DesktopError::InvalidInput(format!(
                    "pptx slide index {slide_index} out of bounds (len={})",
                    deck.slides.len()
                )));
            };
            slide.zeroize_contents();
            slide.title = title;
            slide.body = body;
            Ok(())
        }
        EditorEditOperation::AddPptxSlide { title, body } => {
            deck.slides.push(PptxSlide { title, body });
            Ok(())
        }
        EditorEditOperation::DeletePptxSlide { slide_index } => {
            if slide_index >= deck.slides.len() {
                return Err(DesktopError::InvalidInput(format!(
                    "pptx slide index {slide_index} out of bounds (len={})",
                    deck.slides.len()
                )));
            }
            let mut removed = deck.slides.remove(slide_index);
            removed.zeroize_contents();
            Ok(())
        }
        _ => Err(mismatched_format_error(EditableDocumentFormat::Pptx)),
    }
}

// ---------------------------------------------------------------------------
// Pure-Safe In-Memory OOXML (ZIP + XML) Parser & Serializer
// ---------------------------------------------------------------------------

/// Serializes an [`EditableDocumentContent`] strictly in memory into UTF-8 bytes (`.txt`)
/// or a valid spec-compliant OOXML ZIP archive (`.docx`, `.xlsx`, `.pptx`) with IEEE 802.3
/// CRC-32 checksums, local file headers, central directory, and EOCD.
pub fn serialize_document_content(
    content: &EditableDocumentContent,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    match content {
        EditableDocumentContent::Txt { text } => Ok(Zeroizing::new(text.as_bytes().to_vec())),
        EditableDocumentContent::Docx(doc) => serialize_docx(doc),
        EditableDocumentContent::Xlsx(wb) => serialize_xlsx(wb),
        EditableDocumentContent::Pptx(deck) => serialize_pptx(deck),
    }
}

/// Parses raw plaintext bytes strictly in memory according to `format`, validating
/// UTF-8 or ZIP/OOXML structure and rejecting disguised binary formats fail-closed.
pub fn parse_document_bytes(
    format: EditableDocumentFormat,
    bytes: &[u8],
) -> Result<EditableDocumentContent, DesktopError> {
    match format {
        EditableDocumentFormat::Txt => {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                DesktopError::InvalidInput("`.txt` document is not valid UTF-8".to_owned())
            })?;
            Ok(EditableDocumentContent::Txt {
                text: text.to_owned(),
            })
        }
        EditableDocumentFormat::Docx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Docx(DocxDocument {
                    paragraphs: vec![String::new()],
                }));
            }
            let entries = parse_zip_entries(bytes)?;
            let doc_xml = entries.get("word/document.xml").ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.docx` archive missing required `word/document.xml` entry".to_owned(),
                )
            })?;
            let xml_str = std::str::from_utf8(doc_xml).map_err(|_| {
                DesktopError::InvalidInput("`word/document.xml` is not valid UTF-8".to_owned())
            })?;
            Ok(EditableDocumentContent::Docx(parse_docx_xml(xml_str)))
        }
        EditableDocumentFormat::Xlsx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Xlsx(XlsxDocument {
                    sheets: vec![XlsxSheet {
                        name: "Sheet1".to_owned(),
                        rows: vec![vec![String::new()]],
                    }],
                }));
            }
            let entries = parse_zip_entries(bytes)?;
            let wb_xml = entries.get("xl/workbook.xml").ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.xlsx` archive missing required `xl/workbook.xml` entry".to_owned(),
                )
            })?;
            let wb_str = std::str::from_utf8(wb_xml).map_err(|_| {
                DesktopError::InvalidInput("`xl/workbook.xml` is not valid UTF-8".to_owned())
            })?;
            let shared_strings = entries
                .get("xl/sharedStrings.xml")
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .map(parse_xlsx_shared_strings)
                .unwrap_or_default();
            Ok(EditableDocumentContent::Xlsx(parse_xlsx_entries(
                wb_str,
                &entries,
                &shared_strings,
            )?))
        }
        EditableDocumentFormat::Pptx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Pptx(PptxDocument {
                    slides: vec![PptxSlide {
                        title: String::new(),
                        body: String::new(),
                    }],
                }));
            }
            let entries = parse_zip_entries(bytes)?;
            if !entries.contains_key("ppt/presentation.xml") {
                return Err(DesktopError::InvalidInput(
                    "`.pptx` archive missing required `ppt/presentation.xml` entry".to_owned(),
                ));
            }
            Ok(EditableDocumentContent::Pptx(parse_pptx_entries(&entries)?))
        }
    }
}

fn parse_and_canonicalize(
    format: EditableDocumentFormat,
    bytes: &[u8],
) -> Result<(EditableDocumentContent, Zeroizing<Vec<u8>>), DesktopError> {
    let content = parse_document_bytes(format, bytes)?;
    let canonical = if bytes.is_empty() {
        serialize_document_content(&content)?
    } else {
        Zeroizing::new(bytes.to_vec())
    };
    Ok((content, canonical))
}

fn serialize_docx(doc: &DocxDocument) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut body = String::new();
    for para in &doc.paragraphs {
        body.push_str("<w:p><w:r><w:t xml:space=\"preserve\">");
        push_xml_escaped(&mut body, para);
        body.push_str("</w:t></w:r></w:p>");
    }
    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:body>{body}</w:body></w:document>"
    );
    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
        </Types>";
    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
        </Relationships>";

    build_zip_archive(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("word/document.xml", document_xml.as_bytes()),
    ])
}

fn serialize_xlsx(wb: &XlsxDocument) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let sheets: Vec<XlsxSheet> = if wb.sheets.is_empty() {
        vec![XlsxSheet {
            name: "Sheet1".to_owned(),
            rows: Vec::new(),
        }]
    } else {
        wb.sheets.clone()
    };

    let mut content_overrides = String::new();
    let mut wb_sheets_xml = String::new();
    let mut wb_rels_xml = String::new();
    let mut owned_entries: Vec<(String, Vec<u8>)> = Vec::new();

    for (idx, sheet) in sheets.iter().enumerate() {
        let sheet_num = idx + 1;
        let part_path = format!("xl/worksheets/sheet{sheet_num}.xml");
        let _ = write!(
            content_overrides,
            "<Override PartName=\"/{part_path}\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        );
        let mut escaped_name = String::new();
        push_xml_escaped(&mut escaped_name, &sheet.name);
        let _ = write!(
            wb_sheets_xml,
            "<sheet name=\"{escaped_name}\" sheetId=\"{sheet_num}\" r:id=\"rId{sheet_num}\"/>"
        );
        let _ = write!(
            wb_rels_xml,
            "<Relationship Id=\"rId{sheet_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{sheet_num}.xml\"/>"
        );

        let mut rows_xml = String::new();
        for (row_idx, row) in sheet.rows.iter().enumerate() {
            let row_num = row_idx + 1;
            let _ = write!(rows_xml, "<row r=\"{row_num}\">");
            for (col_idx, cell) in row.iter().enumerate() {
                let col_ref = format!("{}{row_num}", column_index_to_letters(col_idx));
                let _ = write!(
                    rows_xml,
                    "<c r=\"{col_ref}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">"
                );
                push_xml_escaped(&mut rows_xml, cell);
                rows_xml.push_str("</t></is></c>");
            }
            rows_xml.push_str("</row>");
        }
        let sheet_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
             <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
             <sheetData>{rows_xml}</sheetData></worksheet>"
        );
        owned_entries.push((part_path, sheet_xml.into_bytes()));
    }

    let content_types = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         {content_overrides}</Types>"
    );
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
        </Relationships>";
    let workbook_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <sheets>{wb_sheets_xml}</sheets></workbook>"
    );
    let workbook_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         {wb_rels_xml}</Relationships>"
    );

    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
    ];
    for (path, data) in &owned_entries {
        entries.push((path.as_str(), data.as_slice()));
    }
    build_zip_archive(&entries)
}

fn serialize_pptx(deck: &PptxDocument) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut content_overrides = String::new();
    let mut sld_id_list = String::new();
    let mut pres_rels = String::new();
    let mut owned_slides: Vec<(String, Vec<u8>)> = Vec::new();

    for (idx, slide) in deck.slides.iter().enumerate() {
        let slide_num = idx + 1;
        let slide_id = 256 + idx;
        let part_path = format!("ppt/slides/slide{slide_num}.xml");
        let _ = write!(
            content_overrides,
            "<Override PartName=\"/{part_path}\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>"
        );
        let _ = write!(
            sld_id_list,
            "<p:sldId id=\"{slide_id}\" r:id=\"rId{slide_num}\"/>"
        );
        let _ = write!(
            pres_rels,
            "<Relationship Id=\"rId{slide_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide{slide_num}.xml\"/>"
        );

        let mut title_escaped = String::new();
        push_xml_escaped(&mut title_escaped, &slide.title);
        let mut body_paragraphs = String::new();
        for line in slide.body.split('\n') {
            body_paragraphs.push_str("<a:p><a:r><a:t>");
            push_xml_escaped(&mut body_paragraphs, line);
            body_paragraphs.push_str("</a:t></a:r></a:p>");
        }
        let slide_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
             <p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
             xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
             <p:cSld><p:spTree>\
             <p:sp><p:txBody><a:p><a:r><a:t>{title_escaped}</a:t></a:r></a:p></p:txBody></p:sp>\
             <p:sp><p:txBody>{body_paragraphs}</p:txBody></p:sp>\
             </p:spTree></p:cSld></p:sld>"
        );
        owned_slides.push((part_path, slide_xml.into_bytes()));
    }

    let content_types = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
         {content_overrides}</Types>"
    );
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/>\
        </Relationships>";
    let presentation_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <p:sldIdLst>{sld_id_list}</p:sldIdLst></p:presentation>"
    );
    let presentation_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         {pres_rels}</Relationships>"
    );

    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("ppt/presentation.xml", presentation_xml.as_bytes()),
        (
            "ppt/_rels/presentation.xml.rels",
            presentation_rels.as_bytes(),
        ),
    ];
    for (path, data) in &owned_slides {
        entries.push((path.as_str(), data.as_slice()));
    }
    build_zip_archive(&entries)
}

fn parse_docx_xml(xml: &str) -> DocxDocument {
    let mut paragraphs = Vec::new();
    for para_block in extract_element_blocks(xml, "w:p") {
        let mut combined = String::new();
        for run_text in extract_element_blocks(para_block, "w:t") {
            combined.push_str(&unescape_xml(run_text));
        }
        paragraphs.push(combined);
    }
    DocxDocument { paragraphs }
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut strings = Vec::new();
    for si in extract_element_blocks(xml, "si") {
        let mut combined = String::new();
        for t in extract_element_blocks(si, "t") {
            combined.push_str(&unescape_xml(t));
        }
        strings.push(combined);
    }
    strings
}

fn parse_xlsx_entries(
    workbook_xml: &str,
    entries: &BTreeMap<String, Vec<u8>>,
    shared_strings: &[String],
) -> Result<XlsxDocument, DesktopError> {
    let mut sheet_names = Vec::new();
    let mut rest = workbook_xml;
    while let Some(pos) = rest.find("<sheet ") {
        let after = &rest[pos..];
        let Some(end) = after.find('>') else {
            break;
        };
        let tag = &after[..=end];
        if let Some(name) = extract_xml_attr(tag, "name") {
            sheet_names.push(unescape_xml(name));
        }
        rest = &after[end + 1..];
    }

    let mut numbered_sheets: Vec<(usize, &Vec<u8>)> = entries
        .iter()
        .filter_map(|(path, bytes)| {
            let suffix = path.strip_prefix("xl/worksheets/sheet")?;
            let num_str = suffix.strip_suffix(".xml")?;
            let num = num_str.parse::<usize>().ok()?;
            Some((num, bytes))
        })
        .collect();
    numbered_sheets.sort_by_key(|(num, _)| *num);

    if numbered_sheets.is_empty() {
        return Err(DesktopError::InvalidInput(
            "`.xlsx` archive contains no worksheet XML entries under `xl/worksheets/`".to_owned(),
        ));
    }

    let mut sheets = Vec::with_capacity(numbered_sheets.len());
    for (idx, (_, raw_xml)) in numbered_sheets.into_iter().enumerate() {
        let xml_str = std::str::from_utf8(raw_xml).map_err(|_| {
            DesktopError::InvalidInput("`.xlsx` worksheet XML is not valid UTF-8".to_owned())
        })?;
        let name = sheet_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("Sheet{}", idx + 1));
        let rows = parse_xlsx_worksheet_rows(xml_str, shared_strings);
        sheets.push(XlsxSheet { name, rows });
    }

    Ok(XlsxDocument { sheets })
}

fn parse_xlsx_worksheet_rows(xml: &str, shared_strings: &[String]) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for row_block in extract_element_blocks(xml, "row") {
        let mut current_row: Vec<String> = Vec::new();
        let mut scan = row_block;
        while let Some(c_pos) = scan.find("<c") {
            let after_c = &scan[c_pos..];
            let next_char = after_c.as_bytes().get(2).copied();
            if !matches!(next_char, Some(b' ' | b'>' | b'/')) {
                scan = &after_c[2..];
                continue;
            }
            let Some(open_end) = after_c.find('>') else {
                break;
            };
            let open_tag = &after_c[..=open_end];
            let is_self_closing = open_tag.ends_with("/>");
            let cell_body = if is_self_closing {
                scan = &after_c[open_end + 1..];
                ""
            } else if let Some(close_rel) = after_c[open_end + 1..].find("</c>") {
                let body = &after_c[open_end + 1..open_end + 1 + close_rel];
                scan = &after_c[open_end + 1 + close_rel + 4..];
                body
            } else {
                break;
            };

            let cell_type = extract_xml_attr(open_tag, "t").unwrap_or("");
            let value = if cell_type == "inlineStr" {
                let mut text = String::new();
                for t in extract_element_blocks(cell_body, "t") {
                    text.push_str(&unescape_xml(t));
                }
                text
            } else if cell_type == "s" {
                extract_element_blocks(cell_body, "v")
                    .into_iter()
                    .next()
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .and_then(|idx| shared_strings.get(idx))
                    .cloned()
                    .unwrap_or_default()
            } else {
                extract_element_blocks(cell_body, "v")
                    .into_iter()
                    .next()
                    .map(unescape_xml)
                    .unwrap_or_default()
            };

            if let Some(cell_ref) = extract_xml_attr(open_tag, "r")
                && let Some(col_idx) = parse_cell_ref_col(cell_ref)
                && col_idx <= 256
            {
                if current_row.len() <= col_idx {
                    current_row.resize_with(col_idx + 1, String::new);
                }
                current_row[col_idx] = value;
            } else {
                current_row.push(value);
            }
        }
        rows.push(current_row);
    }
    rows
}

fn parse_pptx_entries(entries: &BTreeMap<String, Vec<u8>>) -> Result<PptxDocument, DesktopError> {
    let mut numbered_slides: Vec<(usize, &Vec<u8>)> = entries
        .iter()
        .filter_map(|(path, bytes)| {
            let suffix = path.strip_prefix("ppt/slides/slide")?;
            let num_str = suffix.strip_suffix(".xml")?;
            let num = num_str.parse::<usize>().ok()?;
            Some((num, bytes))
        })
        .collect();
    numbered_slides.sort_by_key(|(num, _)| *num);

    let mut slides = Vec::with_capacity(numbered_slides.len());
    for (_, raw_xml) in numbered_slides {
        let xml_str = std::str::from_utf8(raw_xml).map_err(|_| {
            DesktopError::InvalidInput("`.pptx` slide XML is not valid UTF-8".to_owned())
        })?;
        let mut paragraphs = Vec::new();
        for p_block in extract_element_blocks(xml_str, "a:p") {
            let mut line = String::new();
            for t in extract_element_blocks(p_block, "a:t") {
                line.push_str(&unescape_xml(t));
            }
            paragraphs.push(line);
        }
        let mut iter = paragraphs.into_iter();
        let title = iter.next().unwrap_or_default();
        let body = iter.collect::<Vec<_>>().join("\n");
        slides.push(PptxSlide { title, body });
    }

    Ok(PptxDocument { slides })
}

fn column_index_to_letters(mut index: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = u8::try_from(index % 26).unwrap_or(0);
        chars.push((b'A' + rem) as char);
        if index < 26 {
            break;
        }
        index = (index / 26) - 1;
    }
    chars.reverse();
    chars.into_iter().collect()
}

fn parse_cell_ref_col(cell_ref: &str) -> Option<usize> {
    let letters: String = cell_ref
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect();
    if letters.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for ch in letters.bytes() {
        let upper = ch.to_ascii_uppercase();
        if !upper.is_ascii_uppercase() {
            return None;
        }
        let val = usize::from(upper - b'A') + 1;
        acc = acc.checked_mul(26)?.checked_add(val)?;
    }
    acc.checked_sub(1)
}

fn extract_element_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open_prefix) {
        let after_prefix = &rest[start + open_prefix.len()..];
        let next = after_prefix.as_bytes().first().copied();
        if !matches!(next, Some(b'>' | b' ' | b'/' | b'\t' | b'\r' | b'\n')) {
            rest = after_prefix;
            continue;
        }
        let Some(open_end) = after_prefix.find('>') else {
            break;
        };
        if after_prefix[..open_end].ends_with('/') {
            rest = &after_prefix[open_end + 1..];
            continue;
        }
        let body_start = &after_prefix[open_end + 1..];
        let Some(close_pos) = body_start.find(&close_tag) else {
            break;
        };
        out.push(&body_start[..close_pos]);
        rest = &body_start[close_pos + close_tag.len()..];
    }
    out
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let pos = tag.find(&needle)?;
    let after = &tag[pos + needle.len()..];
    let end = after.find('"')?;
    Some(&after[..end])
}

fn push_xml_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
}

fn unescape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(semi) = after.find(';') {
            let entity = &after[1..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push_str(after);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Pure-Safe ZIP Reader & Writer (STORE Method 0 + IEEE 802.3 CRC-32)
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_zip_archive(entries: &[(&str, &[u8])]) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut central_dir = Vec::new();
    let entry_count = u16::try_from(entries.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML archive contains too many entries".to_owned())
    })?;

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML entry name exceeds ZIP limit".to_owned())
        })?;
        let data_len = u32::try_from(data.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML entry payload exceeds ZIP32 limit".to_owned())
        })?;
        let local_offset = u32::try_from(out.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML archive exceeds ZIP32 size limit".to_owned())
        })?;
        let crc = crc32_ieee(data);

        // Local File Header (30 bytes + name + data)
        out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central Directory File Header (46 bytes + name)
        central_dir.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML archive exceeds ZIP32 offset limit".to_owned())
    })?;
    let cd_size = u32::try_from(central_dir.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory exceeds ZIP32 limit".to_owned())
    })?;
    out.extend_from_slice(&central_dir);

    // End of Central Directory Record (22 bytes)
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn parse_zip_entries(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, DesktopError> {
    let (entry_count, cd_offset, cd_end) = locate_zip_central_directory(bytes)?;
    let mut entries = BTreeMap::new();
    let mut cursor = cd_offset;
    for _ in 0..entry_count {
        let (name, data, next_cursor) = parse_single_zip_entry(bytes, cursor, cd_offset, cd_end)?;
        entries.insert(name, data);
        cursor = next_cursor;
    }
    Ok(entries)
}

fn locate_zip_central_directory(bytes: &[u8]) -> Result<(usize, usize, usize), DesktopError> {
    if bytes.len() < 22 || read_u32_le(bytes, 0)? != ZIP_LOCAL_FILE_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "OOXML payload does not start with a valid ZIP local file header (`PK\\x03\\x04`)"
                .to_owned(),
        ));
    }

    let search_floor = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for pos in (search_floor..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos)? == ZIP_EOCD_SIG {
            eocd_pos = Some(pos);
            break;
        }
    }
    let eocd_offset = eocd_pos.ok_or_else(|| {
        DesktopError::InvalidInput("OOXML archive missing ZIP End of Central Directory".to_owned())
    })?;

    let entry_count = usize::from(read_u16_le(bytes, eocd_offset + 10)?);
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "OOXML archive entry count {entry_count} exceeds safety limit ({MAX_ZIP_ENTRIES})"
        )));
    }
    let cd_size = usize::try_from(read_u32_le(bytes, eocd_offset + 12)?).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory size overflow".to_owned())
    })?;
    let cd_offset = usize::try_from(read_u32_le(bytes, eocd_offset + 16)?).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory offset overflow".to_owned())
    })?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_offset)
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML central directory bounds invalid".to_owned())
        })?;
    Ok((entry_count, cd_offset, cd_end))
}

fn parse_single_zip_entry(
    bytes: &[u8],
    cursor: usize,
    cd_offset: usize,
    cd_end: usize,
) -> Result<(String, Vec<u8>, usize), DesktopError> {
    if cursor.checked_add(46).is_none_or(|end| end > cd_end) {
        return Err(DesktopError::InvalidInput(
            "truncated OOXML central directory header".to_owned(),
        ));
    }
    if read_u32_le(bytes, cursor)? != ZIP_CENTRAL_DIR_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "invalid OOXML central directory header signature".to_owned(),
        ));
    }
    let method = read_u16_le(bytes, cursor + 10)?;
    let expected_crc = read_u32_le(bytes, cursor + 16)?;
    let comp_size = usize::try_from(read_u32_le(bytes, cursor + 20)?)
        .map_err(|_| DesktopError::InvalidInput("ZIP compressed size overflow".to_owned()))?;
    let uncomp_size = usize::try_from(read_u32_le(bytes, cursor + 24)?)
        .map_err(|_| DesktopError::InvalidInput("ZIP uncompressed size overflow".to_owned()))?;
    let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
    let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
    let comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
    let local_offset = usize::try_from(read_u32_le(bytes, cursor + 42)?)
        .map_err(|_| DesktopError::InvalidInput("ZIP local header offset overflow".to_owned()))?;

    let name_start = cursor + 46;
    let name_end = name_start
        .checked_add(name_len)
        .filter(|&end| end <= cd_end)
        .ok_or_else(|| DesktopError::InvalidInput("truncated OOXML entry filename".to_owned()))?;
    let name = std::str::from_utf8(&bytes[name_start..name_end])
        .map_err(|_| DesktopError::InvalidInput("OOXML entry name is not UTF-8".to_owned()))?;

    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML archive contains unsafe path traversal entry".to_owned(),
        ));
    }
    if method != ZIP_METHOD_STORE {
        return Err(DesktopError::InvalidInput(format!(
            "unsupported ZIP compression method `{method}` in pure-safe in-memory OOXML parser (only STORE method 0 is supported without external decompression)"
        )));
    }
    if comp_size != uncomp_size {
        return Err(DesktopError::InvalidInput(
            "STORED OOXML ZIP entry has mismatched compressed/uncompressed lengths".to_owned(),
        ));
    }

    let entry_data = extract_stored_local_entry(bytes, local_offset, cd_offset, comp_size)?;
    if crc32_ieee(entry_data) != expected_crc {
        return Err(DesktopError::InvalidInput(format!(
            "OOXML entry `{name}` failed CRC-32 integrity check"
        )));
    }

    let next_cursor = name_end
        .checked_add(extra_len)
        .and_then(|v| v.checked_add(comment_len))
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML central directory cursor overflow".to_owned())
        })?;
    Ok((name.to_owned(), entry_data.to_vec(), next_cursor))
}

fn extract_stored_local_entry(
    bytes: &[u8],
    local_offset: usize,
    cd_offset: usize,
    comp_size: usize,
) -> Result<&[u8], DesktopError> {
    if local_offset
        .checked_add(30)
        .is_none_or(|end| end > cd_offset)
    {
        return Err(DesktopError::InvalidInput(
            "OOXML local file header offset out of bounds".to_owned(),
        ));
    }
    if read_u32_le(bytes, local_offset)? != ZIP_LOCAL_FILE_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "invalid OOXML local file header signature".to_owned(),
        ));
    }
    let local_name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let local_extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
    let data_start = local_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(local_name_len))
        .and_then(|v| v.checked_add(local_extra_len))
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML local header length overflow".to_owned())
        })?;
    let data_end = data_start
        .checked_add(comp_size)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML entry data exceeds archive bounds".to_owned())
        })?;
    Ok(&bytes[data_start..data_end])
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, DesktopError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| DesktopError::InvalidInput("unexpected EOF reading ZIP u16".to_owned()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| DesktopError::InvalidInput("invalid ZIP u16 slice".to_owned()))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, DesktopError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| DesktopError::InvalidInput("unexpected EOF reading ZIP u32".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| DesktopError::InvalidInput("invalid ZIP u32 slice".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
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
}
