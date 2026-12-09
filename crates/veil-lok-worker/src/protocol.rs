//! Bounded hybrid binary IPC protocol exchanged between `veil-desktop`
//! (`#97`) and `veil-lok-worker` (`#96`) over `veil-sandbox::MemoryPipeChannel`.
//!
//! # Wire Layout inside `veil_sandbox::IpcFrame`
//! ```text
//! [kind_tag: 1 byte][meta_len: 4 bytes BE][json_meta: meta_len bytes][raw_binary_tail: remaining bytes]
//! ```
//! - `kind_tag = 0x01`: Host -> Worker request (`RequestEnvelope`)
//! - `kind_tag = 0x02`: Worker -> Host response (`ResponseEnvelope`)
//! - `kind_tag = 0x03`: Worker -> Host async callback event (`LokCallbackEvent`)
//!
//! Bulk binary payloads (`OpenDocument` file bytes, `TileRgba` pixels,
//! `SavedDocumentBytes` output) travel directly in `raw_binary_tail` with zero
//! base64 or JSON-array overhead and unpack straight into `Zeroizing<Vec<u8>>`.

use core::fmt;

use serde::{Deserialize, Serialize};
use veil_sandbox::{
    ABSOLUTE_MAX_IPC_FRAME_BYTES, IPC_FLAG_CONTROL, IPC_FLAG_SENSITIVE_PAYLOAD, IpcFrame,
};
use zeroize::Zeroizing;

use crate::error::{LokError, LokResult};

/// Maximum framed IPC payload size used by `veil-lok-worker` (32 MiB),
/// strictly below `veil_sandbox::ABSOLUTE_MAX_IPC_FRAME_BYTES` (64 MiB).
pub const LOK_IPC_MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Maximum uncompressed/compressed office document size accepted over IPC (24 MiB).
pub const MAX_DOCUMENT_BYTES: usize = 24 * 1024 * 1024;

/// Maximum pixel width or height for a single rendered tile (`2048 px`).
pub const MAX_TILE_DIMENSION_PX: u32 = 2048;

/// Maximum RGBA byte size of a single rendered tile (`16 MiB` = `2048 * 2048 * 4`).
pub const MAX_TILE_RGBA_BYTES: usize = 16 * 1024 * 1024;

/// Maximum pixel width or height for a part/slide preview thumbnail (`1024 px`).
pub const MAX_PREVIEW_DIMENSION_PX: u32 = 1024;

/// Maximum JSON metadata header length inside a hybrid binary frame (`256 KiB`).
pub const MAX_JSON_META_BYTES: usize = 256 * 1024;

/// Maximum number of document parts (sheets/slides) accepted over IPC.
pub const MAX_PARTS: usize = 1024;

/// Maximum number of selection rectangles carried in a single callback event.
pub const MAX_SELECTION_RECTS: usize = 512;

const KIND_REQUEST: u8 = 0x01;
const KIND_RESPONSE: u8 = 0x02;
const KIND_EVENT: u8 = 0x03;
const HYBRID_HEADER_LEN: usize = 5;

const _: () = assert!(LOK_IPC_MAX_FRAME_BYTES <= ABSOLUTE_MAX_IPC_FRAME_BYTES);

/// Supported OOXML document formats processed by `veil-lok-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LokDocumentFormat {
    /// `WordprocessingML` (`.docx`).
    Docx,
    /// `SpreadsheetML` (`.xlsx`).
    Xlsx,
    /// `PresentationML` (`.pptx`).
    Pptx,
}

impl LokDocumentFormat {
    /// Canonical lowercase file extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
        }
    }

    /// `LibreOfficeKit` `saveAs` format identifier string.
    #[must_use]
    pub const fn lok_save_format(self) -> &'static str {
        self.extension()
    }

    /// Expected [`LokDocumentType`] returned by `LibreOfficeKit::getDocumentType`
    /// when loading a document of this OOXML format.
    #[must_use]
    pub const fn expected_document_type(self) -> LokDocumentType {
        match self {
            Self::Docx => LokDocumentType::Text,
            Self::Xlsx => LokDocumentType::Spreadsheet,
            Self::Pptx => LokDocumentType::Presentation,
        }
    }

    /// Parses a file extension (with or without leading dot, case-insensitive).
    pub fn from_extension(ext: &str) -> LokResult<Self> {
        let normalized = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        match normalized.as_str() {
            "docx" => Ok(Self::Docx),
            "xlsx" => Ok(Self::Xlsx),
            "pptx" => Ok(Self::Pptx),
            _ => Err(LokError::InvalidArgument(format!(
                "unsupported LOK document format `{normalized}`"
            ))),
        }
    }
}

/// `LibreOfficeKit` document class returned by `getDocumentType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LokDocumentType {
    /// Word / text document (`LOK_DOCTYPE_TEXT = 0`).
    Text,
    /// Calc spreadsheet (`LOK_DOCTYPE_SPREADSHEET = 1`).
    Spreadsheet,
    /// Impress presentation (`LOK_DOCTYPE_PRESENTATION = 2`).
    Presentation,
    /// Draw drawing (`LOK_DOCTYPE_DRAWING = 3`).
    Drawing,
    /// Other / unknown document type (`LOK_DOCTYPE_OTHER = 4`).
    Other,
}

/// Keyboard event type matching `LibreOfficeKitKeyEventType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LokKeyEventType {
    /// Key press / text input (`LOK_KEYEVENT_KEYINPUT = 0`).
    KeyInput,
    /// Key release (`LOK_KEYEVENT_KEYUP = 1`).
    KeyUp,
}

/// Mouse event type matching `LibreOfficeKitMouseEventType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LokMouseEventType {
    /// Button press (`LOK_MOUSEEVENT_MOUSEBUTTONDOWN = 0`).
    MouseButtonDown,
    /// Button release (`LOK_MOUSEEVENT_MOUSEBUTTONUP = 1`).
    MouseButtonUp,
    /// Pointer move (`LOK_MOUSEEVENT_MOUSEMOVE = 2`).
    MouseMove,
}

/// Text selection anchor adjustment matching `LibreOfficeKitSetTextSelectionType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LokTextSelectionType {
    /// Adjust selection start handle (`LOK_SETTEXTSELECTION_START = 0`).
    Start,
    /// Adjust selection end handle (`LOK_SETTEXTSELECTION_END = 1`).
    End,
    /// Reset both handles (`LOK_SETTEXTSELECTION_RESET = 2`).
    Reset,
}

/// Axis-aligned rectangle in `LibreOffice` twips (`1 inch = 1440 twips`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwipRect {
    /// Left coordinate in twips.
    pub x: i64,
    /// Top coordinate in twips.
    pub y: i64,
    /// Width in twips.
    pub width: i64,
    /// Height in twips.
    pub height: i64,
}

/// Metadata for a single document part (Calc sheet or Impress slide).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartInfo {
    /// Zero-based part index.
    pub index: i32,
    /// Human-readable part name (e.g. `"Sheet1"`, `"Slide 1"`).
    pub name: String,
    /// Optional content hash reported by `getPartHash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// Metadata returned when a document is opened or active part changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMetadata {
    /// Detected `LibreOffice` document type.
    pub doc_type: LokDocumentType,
    /// Total document/part width in twips.
    pub width_twips: i64,
    /// Total document/part height in twips.
    pub height_twips: i64,
    /// All parts (sheets/slides) in the document.
    pub parts: Vec<PartInfo>,
    /// Currently active 0-based part index.
    pub active_part: i32,
}

/// Rendered straight-RGBA pixel tile (`width * height * 4` bytes).
///
/// Pixel bytes are stored in [`Zeroizing<Vec<u8>>`] and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct TileRgba {
    /// Tile width in pixels (`1..=MAX_TILE_DIMENSION_PX`).
    pub width: u32,
    /// Tile height in pixels (`1..=MAX_TILE_DIMENSION_PX`).
    pub height: u32,
    /// Tightly packed RGBA8 pixel data (`width * height * 4` bytes).
    pub rgba_bytes: Zeroizing<Vec<u8>>,
}

impl TileRgba {
    /// Validates dimensions and byte length against protocol bounds.
    pub fn validate(&self) -> LokResult<()> {
        let expected = validate_tile_dimensions(self.width, self.height, MAX_TILE_DIMENSION_PX)?;
        if self.rgba_bytes.len() != expected {
            return Err(LokError::Protocol(format!(
                "tile RGBA buffer length {} does not match {}x{}x4 ({expected})",
                self.rgba_bytes.len(),
                self.width,
                self.height
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for TileRgba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TileRgba")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("rgba_len", &self.rgba_bytes.len())
            .field("rgba_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Validates tile pixel dimensions and returns exact RGBA byte length (`w * h * 4`).
pub fn validate_tile_dimensions(width: u32, height: u32, max_dim: u32) -> LokResult<usize> {
    if width == 0 || height == 0 {
        return Err(LokError::InvalidArgument(
            "tile width and height must be greater than zero".to_owned(),
        ));
    }
    if width > max_dim || height > max_dim {
        return Err(LokError::InvalidArgument(format!(
            "tile dimensions {width}x{height} exceed maximum {max_dim}x{max_dim}"
        )));
    }
    let pixels = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or_else(|| LokError::Protocol("tile pixel count overflow".to_owned()))?;
    let bytes = pixels
        .checked_mul(4)
        .ok_or_else(|| LokError::Protocol("tile RGBA byte size overflow".to_owned()))?;
    if bytes > MAX_TILE_RGBA_BYTES {
        return Err(LokError::Protocol(format!(
            "tile RGBA byte size {bytes} exceeds maximum {MAX_TILE_RGBA_BYTES}"
        )));
    }
    Ok(bytes)
}

/// Host -> Worker request command.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkerRequest {
    /// Open an office document from memory-only bytes.
    OpenDocument {
        /// Office document format hint.
        format: LokDocumentFormat,
        /// Decrypted document bytes (`Zeroizing`).
        bytes: Zeroizing<Vec<u8>>,
    },
    /// Render a cropped viewport tile in straight RGBA8 pixels.
    RenderTile {
        /// Target part index (sheet/slide, `0` for Writer).
        part: i32,
        /// Output pixel width.
        canvas_width_px: u32,
        /// Output pixel height.
        canvas_height_px: u32,
        /// Source X origin in twips.
        tile_pos_x_twips: i32,
        /// Source Y origin in twips.
        tile_pos_y_twips: i32,
        /// Source width in twips.
        tile_width_twips: i32,
        /// Source height in twips.
        tile_height_twips: i32,
    },
    /// Render an aspect-ratio-preserving preview thumbnail for a part/slide.
    RenderPartPreview {
        /// Target part index.
        part: i32,
        /// Maximum output width in pixels.
        max_width_px: u32,
        /// Maximum output height in pixels.
        max_height_px: u32,
    },
    /// Dispatch a keyboard event to the open document.
    PostKeyEvent {
        /// Key press or release.
        event_type: LokKeyEventType,
        /// Unicode character codepoint (or `0` for non-character keys).
        char_code: i32,
        /// `LibreOffice` key code.
        key_code: i32,
    },
    /// Dispatch a mouse event in twip coordinates.
    PostMouseEvent {
        /// Button down, button up, or move.
        event_type: LokMouseEventType,
        /// Pointer X in twips.
        x_twips: i32,
        /// Pointer Y in twips.
        y_twips: i32,
        /// Click count (`1` single, `2` double).
        count: i32,
        /// Mouse button bitmask (`1` left, `2` middle, `4` right).
        buttons: i32,
        /// Keyboard modifier bitmask.
        modifier: i32,
    },
    /// Dispatch a validated `.uno:*` command.
    PostUnoCommand {
        /// UNO command name (validated fail-closed by `uno_guard`).
        command: String,
        /// Optional JSON arguments object (redacted in `Debug`).
        arguments_json: Option<Zeroizing<String>>,
    },
    /// Query a read-only allowlisted `.uno:*` command value.
    GetCommandValues {
        /// UNO command query name.
        command: String,
    },
    /// Switch active part (Calc sheet or Impress slide) and return refreshed metadata.
    SetPart {
        /// Target 0-based part index.
        part: i32,
    },
    /// Query all parts and active part index.
    GetParts,
    /// Inform LOK of the client's tile zoom level.
    SetClientZoom {
        /// Tile pixel width.
        tile_pixel_width: i32,
        /// Tile pixel height.
        tile_pixel_height: i32,
        /// Tile twip width.
        tile_twip_width: i32,
        /// Tile twip height.
        tile_twip_height: i32,
    },
    /// Adjust text selection handle in twips.
    SelectText {
        /// Start, end, or reset selection handle.
        selection_type: LokTextSelectionType,
        /// Coordinate X in twips.
        x_twips: i32,
        /// Coordinate Y in twips.
        y_twips: i32,
    },
    /// Clear active text/graphic selection.
    ResetSelection,
    /// Set a Calc cell's value or formula (e.g. `=SUM(A1:A2)`).
    SetCellFormula {
        /// Optional cell reference (e.g. `"A3"`); uses active cell if `None`.
        cell_address: Option<String>,
        /// Formula or text value (`Zeroizing`).
        formula: Zeroizing<String>,
    },
    /// Save the open document into memory-only bytes.
    SaveDocument {
        /// Target OOXML format.
        target_format: LokDocumentFormat,
    },
    /// Flush any queued asynchronous worker callback events.
    PollEvents,
    /// Destroy the open document and scrub its ephemeral scratch file.
    CloseDocument,
    /// Close any open document, wipe ephemeral workspace, and exit cleanly.
    Shutdown,
}

impl WorkerRequest {
    const fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Self::OpenDocument { .. }
                | Self::PostKeyEvent { .. }
                | Self::PostUnoCommand { .. }
                | Self::SetCellFormula { .. }
        )
    }
}

impl fmt::Debug for WorkerRequest {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDocument { format, bytes } => f
                .debug_struct("OpenDocument")
                .field("format", format)
                .field("bytes_len", &bytes.len())
                .field("bytes", &"[REDACTED]")
                .finish(),
            Self::RenderTile {
                part,
                canvas_width_px,
                canvas_height_px,
                tile_pos_x_twips,
                tile_pos_y_twips,
                tile_width_twips,
                tile_height_twips,
            } => f
                .debug_struct("RenderTile")
                .field("part", part)
                .field("canvas_width_px", canvas_width_px)
                .field("canvas_height_px", canvas_height_px)
                .field("tile_pos_x_twips", tile_pos_x_twips)
                .field("tile_pos_y_twips", tile_pos_y_twips)
                .field("tile_width_twips", tile_width_twips)
                .field("tile_height_twips", tile_height_twips)
                .finish(),
            Self::RenderPartPreview {
                part,
                max_width_px,
                max_height_px,
            } => f
                .debug_struct("RenderPartPreview")
                .field("part", part)
                .field("max_width_px", max_width_px)
                .field("max_height_px", max_height_px)
                .finish(),
            Self::PostKeyEvent { event_type, .. } => f
                .debug_struct("PostKeyEvent")
                .field("event_type", event_type)
                .field("char_code", &"[REDACTED]")
                .field("key_code", &"[REDACTED]")
                .finish(),
            Self::PostMouseEvent {
                event_type,
                x_twips,
                y_twips,
                count,
                buttons,
                modifier,
            } => f
                .debug_struct("PostMouseEvent")
                .field("event_type", event_type)
                .field("x_twips", x_twips)
                .field("y_twips", y_twips)
                .field("count", count)
                .field("buttons", buttons)
                .field("modifier", modifier)
                .finish(),
            Self::PostUnoCommand {
                command,
                arguments_json,
            } => f
                .debug_struct("PostUnoCommand")
                .field("command", command)
                .field("has_arguments", &arguments_json.is_some())
                .field("arguments_json", &"[REDACTED]")
                .finish(),
            Self::GetCommandValues { command } => f
                .debug_struct("GetCommandValues")
                .field("command", command)
                .finish(),
            Self::SetPart { part } => f.debug_struct("SetPart").field("part", part).finish(),
            Self::GetParts => f.write_str("GetParts"),
            Self::SetClientZoom {
                tile_pixel_width,
                tile_pixel_height,
                tile_twip_width,
                tile_twip_height,
            } => f
                .debug_struct("SetClientZoom")
                .field("tile_pixel_width", tile_pixel_width)
                .field("tile_pixel_height", tile_pixel_height)
                .field("tile_twip_width", tile_twip_width)
                .field("tile_twip_height", tile_twip_height)
                .finish(),
            Self::SelectText {
                selection_type,
                x_twips,
                y_twips,
            } => f
                .debug_struct("SelectText")
                .field("selection_type", selection_type)
                .field("x_twips", x_twips)
                .field("y_twips", y_twips)
                .finish(),
            Self::ResetSelection => f.write_str("ResetSelection"),
            Self::SetCellFormula { cell_address, .. } => f
                .debug_struct("SetCellFormula")
                .field("cell_address", cell_address)
                .field("formula", &"[REDACTED]")
                .finish(),
            Self::SaveDocument { target_format } => f
                .debug_struct("SaveDocument")
                .field("target_format", target_format)
                .finish(),
            Self::PollEvents => f.write_str("PollEvents"),
            Self::CloseDocument => f.write_str("CloseDocument"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Correlated Host -> Worker request envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestEnvelope {
    /// Monotonic correlation ID echoed in the corresponding [`ResponseEnvelope`].
    pub request_id: u64,
    /// Request command payload.
    pub request: WorkerRequest,
}

/// Worker -> Host response payload.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkerResponse {
    /// Simple acknowledgement for state-mutating requests.
    Ack,
    /// Document metadata returned by `OpenDocument` or `SetPart`.
    DocumentMetadata(DocumentMetadata),
    /// Rendered straight-RGBA pixel tile or preview thumbnail.
    Tile(TileRgba),
    /// Parts list and active part returned by `GetParts`.
    Parts {
        /// All document parts.
        parts: Vec<PartInfo>,
        /// Currently active 0-based part index.
        active_part: i32,
    },
    /// Read-only JSON result from `GetCommandValues`.
    CommandValues {
        /// Returned JSON string (`Zeroizing`, redacted in `Debug`).
        json: Zeroizing<String>,
    },
    /// Saved office document bytes returned by `SaveDocument`.
    SavedDocumentBytes {
        /// Saved document bytes (`Zeroizing`, redacted in `Debug`).
        bytes: Zeroizing<Vec<u8>>,
    },
    /// Structured error returned when a request fails or is rejected.
    Error {
        /// Stable machine-readable error code.
        code: WorkerErrorCode,
        /// Non-sensitive diagnostic message.
        message: String,
    },
}

impl WorkerResponse {
    const fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Tile(_) | Self::CommandValues { .. } | Self::SavedDocumentBytes { .. }
        )
    }
}

impl fmt::Debug for WorkerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ack => f.write_str("Ack"),
            Self::DocumentMetadata(meta) => f.debug_tuple("DocumentMetadata").field(meta).finish(),
            Self::Tile(tile) => f.debug_tuple("Tile").field(tile).finish(),
            Self::Parts { parts, active_part } => f
                .debug_struct("Parts")
                .field("parts", parts)
                .field("active_part", active_part)
                .finish(),
            Self::CommandValues { json } => f
                .debug_struct("CommandValues")
                .field("json_len", &json.len())
                .field("json", &"[REDACTED]")
                .finish(),
            Self::SavedDocumentBytes { bytes } => f
                .debug_struct("SavedDocumentBytes")
                .field("bytes_len", &bytes.len())
                .field("bytes", &"[REDACTED]")
                .finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

/// Machine-readable error categories returned across the worker IPC boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerErrorCode {
    /// UNO command or argument violated `uno_guard`.
    UnoCommandRejected,
    /// Invalid request argument or dimension.
    InvalidArgument,
    /// No document is currently open.
    NoDocumentOpen,
    /// Protocol or framing violation.
    Protocol,
    /// Underlying LOK runtime unavailable or unsupported API.
    RuntimeUnavailable,
    /// `LibreOfficeKit` engine operation failed.
    EngineFailure,
}

impl WorkerErrorCode {
    /// Maps a [`LokError`] to a wire [`WorkerErrorCode`].
    #[must_use]
    pub const fn from_lok_error(err: &LokError) -> Self {
        match err {
            LokError::UnoCommandRejected(_) => Self::UnoCommandRejected,
            LokError::InvalidArgument(_) | LokError::InvalidPath(_) => Self::InvalidArgument,
            LokError::NoDocumentOpen => Self::NoDocumentOpen,
            LokError::Protocol(_) => Self::Protocol,
            LokError::RuntimeUnavailable(_)
            | LokError::LibraryLoad(_)
            | LokError::UnsupportedApi(_) => Self::RuntimeUnavailable,
            LokError::InitializationFailed(_)
            | LokError::EngineFailure(_)
            | LokError::Sandbox(_)
            | LokError::Io(_) => Self::EngineFailure,
        }
    }
}

/// Correlated Worker -> Host response envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseEnvelope {
    /// Echoed correlation ID from the matching [`RequestEnvelope`].
    pub request_id: u64,
    /// Response payload.
    pub response: WorkerResponse,
}

/// Asynchronous `LibreOfficeKit` callback event forwarded from worker to host.
#[derive(Clone, PartialEq, Eq)]
pub enum LokCallbackEvent {
    /// Tile region invalidated (`rect_twips = None` means `"EMPTY"` / full redraw).
    InvalidateTiles {
        /// Optional 0-based part index (`LOK_FEATURE_PART_IN_INVALIDATION_CALLBACK`).
        part: Option<i32>,
        /// Invalidated twip rectangle, or `None` for full invalidation.
        rect_twips: Option<TwipRect>,
    },
    /// Visible caret rectangle changed (`None` when hidden/empty).
    InvalidateVisibleCursor {
        /// Caret rectangle in twips.
        rect_twips: Option<TwipRect>,
    },
    /// Text selection highlight rectangles changed.
    TextSelection {
        /// Selection rectangles in twips.
        rects_twips: Vec<TwipRect>,
    },
    /// UNO ribbon state changed (e.g. `.uno:Bold` -> `"true"`).
    StateChanged {
        /// UNO command identifier.
        command: String,
        /// Active state value string.
        value: String,
    },
    /// Active Calc cell formula bar text changed.
    CellFormula {
        /// Formula or value string (`Zeroizing`, redacted in `Debug`).
        formula: Zeroizing<String>,
    },
    /// Active Calc cell address changed (e.g. `"A3"`).
    CellAddress {
        /// Cell reference string.
        address: String,
    },
    /// Document/part dimensions changed in twips.
    DocumentSizeChanged {
        /// New width in twips.
        width_twips: i64,
        /// New height in twips.
        height_twips: i64,
    },
    /// Part count, names, or active part changed (sheets/slides).
    PartsChanged {
        /// Updated list of parts.
        parts: Vec<PartInfo>,
        /// Currently active 0-based part index.
        active_part: i32,
    },
}

impl LokCallbackEvent {
    const fn is_sensitive(&self) -> bool {
        matches!(self, Self::CellFormula { .. } | Self::TextSelection { .. })
    }

    /// Returns a conservative estimate of decoded in-memory heap + struct bytes
    /// retained by this asynchronous callback event, used to enforce hard byte
    /// budgets in [`crate::LokWorkerClient`].
    #[must_use]
    pub fn estimated_decoded_bytes(&self) -> usize {
        let base = core::mem::size_of::<Self>();
        let heap = match self {
            Self::InvalidateTiles { .. }
            | Self::InvalidateVisibleCursor { .. }
            | Self::DocumentSizeChanged { .. } => 0,
            Self::TextSelection { rects_twips } => rects_twips
                .len()
                .saturating_mul(core::mem::size_of::<TwipRect>()),
            Self::StateChanged { command, value } => command.len().saturating_add(value.len()),
            Self::CellFormula { formula } => formula.len(),
            Self::CellAddress { address } => address.len(),
            Self::PartsChanged { parts, .. } => {
                let mut total = parts.len().saturating_mul(core::mem::size_of::<PartInfo>());
                for part in parts {
                    total = total.saturating_add(part.name.len());
                    if let Some(hash) = &part.hash {
                        total = total.saturating_add(hash.len());
                    }
                }
                total
            }
        };
        base.saturating_add(heap)
    }
}

impl fmt::Debug for LokCallbackEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidateTiles { part, rect_twips } => f
                .debug_struct("InvalidateTiles")
                .field("part", part)
                .field("rect_twips", rect_twips)
                .finish(),
            Self::InvalidateVisibleCursor { rect_twips } => f
                .debug_struct("InvalidateVisibleCursor")
                .field("rect_twips", rect_twips)
                .finish(),
            Self::TextSelection { rects_twips } => f
                .debug_struct("TextSelection")
                .field("rect_count", &rects_twips.len())
                .finish(),
            Self::StateChanged { command, value } => f
                .debug_struct("StateChanged")
                .field("command", command)
                .field("value", value)
                .finish(),
            Self::CellFormula { formula } => f
                .debug_struct("CellFormula")
                .field("formula_len", &formula.len())
                .field("formula", &"[REDACTED]")
                .finish(),
            Self::CellAddress { address } => f
                .debug_struct("CellAddress")
                .field("address", address)
                .finish(),
            Self::DocumentSizeChanged {
                width_twips,
                height_twips,
            } => f
                .debug_struct("DocumentSizeChanged")
                .field("width_twips", width_twips)
                .field("height_twips", height_twips)
                .finish(),
            Self::PartsChanged { parts, active_part } => f
                .debug_struct("PartsChanged")
                .field("parts_len", &parts.len())
                .field("active_part", active_part)
                .finish(),
        }
    }
}

/// Top-level message emitted by the worker over `stdout` / `MemoryPipeChannel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerMessage {
    /// Correlated response to a host request.
    Response(ResponseEnvelope),
    /// Asynchronous LOK callback event.
    Event(LokCallbackEvent),
}

// --- Internal JSON header DTOs (binary blobs travel in raw tail) ---
//
// Borrowed `*Ref<'a>` DTOs are used exclusively for serialization so sensitive
// strings (`arguments_json`, `formula`, `json`) are never cloned into temporary
// unzeroized `String` heap allocations during encoding.

#[derive(Serialize)]
struct WireRequestMetaRef<'a> {
    request_id: u64,
    kind: WireRequestKindRef<'a>,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WireRequestKindRef<'a> {
    OpenDocument {
        format: LokDocumentFormat,
    },
    RenderTile {
        part: i32,
        canvas_width_px: u32,
        canvas_height_px: u32,
        tile_pos_x_twips: i32,
        tile_pos_y_twips: i32,
        tile_width_twips: i32,
        tile_height_twips: i32,
    },
    RenderPartPreview {
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    },
    PostKeyEvent {
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    },
    PostMouseEvent {
        event_type: LokMouseEventType,
        x_twips: i32,
        y_twips: i32,
        count: i32,
        buttons: i32,
        modifier: i32,
    },
    PostUnoCommand {
        command: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        arguments_json: Option<&'a str>,
    },
    GetCommandValues {
        command: &'a str,
    },
    SetPart {
        part: i32,
    },
    GetParts,
    SetClientZoom {
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    },
    SelectText {
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    },
    ResetSelection,
    SetCellFormula {
        #[serde(skip_serializing_if = "Option::is_none")]
        cell_address: Option<&'a str>,
        formula: &'a str,
    },
    SaveDocument {
        target_format: LokDocumentFormat,
    },
    PollEvents,
    CloseDocument,
    Shutdown,
}

#[derive(Deserialize)]
struct WireRequestMeta {
    request_id: u64,
    kind: WireRequestKind,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WireRequestKind {
    OpenDocument {
        format: LokDocumentFormat,
    },
    RenderTile {
        part: i32,
        canvas_width_px: u32,
        canvas_height_px: u32,
        tile_pos_x_twips: i32,
        tile_pos_y_twips: i32,
        tile_width_twips: i32,
        tile_height_twips: i32,
    },
    RenderPartPreview {
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    },
    PostKeyEvent {
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    },
    PostMouseEvent {
        event_type: LokMouseEventType,
        x_twips: i32,
        y_twips: i32,
        count: i32,
        buttons: i32,
        modifier: i32,
    },
    PostUnoCommand {
        command: String,
        #[serde(default)]
        arguments_json: Option<String>,
    },
    GetCommandValues {
        command: String,
    },
    SetPart {
        part: i32,
    },
    GetParts,
    SetClientZoom {
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    },
    SelectText {
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    },
    ResetSelection,
    SetCellFormula {
        #[serde(default)]
        cell_address: Option<String>,
        formula: String,
    },
    SaveDocument {
        target_format: LokDocumentFormat,
    },
    PollEvents,
    CloseDocument,
    Shutdown,
}

#[derive(Serialize)]
struct WireResponseMetaRef<'a> {
    request_id: u64,
    kind: WireResponseKindRef<'a>,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WireResponseKindRef<'a> {
    Ack,
    DocumentMetadata(&'a DocumentMetadata),
    Tile {
        width: u32,
        height: u32,
    },
    Parts {
        parts: &'a [PartInfo],
        active_part: i32,
    },
    CommandValues {
        json: &'a str,
    },
    SavedDocumentBytes,
    Error {
        code: WorkerErrorCode,
        message: &'a str,
    },
}

#[derive(Deserialize)]
struct WireResponseMeta {
    request_id: u64,
    kind: WireResponseKind,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WireResponseKind {
    Ack,
    DocumentMetadata(DocumentMetadata),
    Tile {
        width: u32,
        height: u32,
    },
    Parts {
        parts: Vec<PartInfo>,
        active_part: i32,
    },
    CommandValues {
        json: String,
    },
    SavedDocumentBytes,
    Error {
        code: WorkerErrorCode,
        message: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum WireEventMetaRef<'a> {
    InvalidateTiles {
        part: Option<i32>,
        rect_twips: Option<TwipRect>,
    },
    InvalidateVisibleCursor {
        rect_twips: Option<TwipRect>,
    },
    TextSelection {
        rects_twips: &'a [TwipRect],
    },
    StateChanged {
        command: &'a str,
        value: &'a str,
    },
    CellFormula {
        formula: &'a str,
    },
    CellAddress {
        address: &'a str,
    },
    DocumentSizeChanged {
        width_twips: i64,
        height_twips: i64,
    },
    PartsChanged {
        parts: &'a [PartInfo],
        active_part: i32,
    },
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum WireEventMeta {
    InvalidateTiles {
        part: Option<i32>,
        rect_twips: Option<TwipRect>,
    },
    InvalidateVisibleCursor {
        rect_twips: Option<TwipRect>,
    },
    TextSelection {
        rects_twips: Vec<TwipRect>,
    },
    StateChanged {
        command: String,
        value: String,
    },
    CellFormula {
        formula: String,
    },
    CellAddress {
        address: String,
    },
    DocumentSizeChanged {
        width_twips: i64,
        height_twips: i64,
    },
    PartsChanged {
        parts: Vec<PartInfo>,
        active_part: i32,
    },
}

/// Encodes a [`RequestEnvelope`] into a bounded [`IpcFrame`].
#[allow(clippy::too_many_lines)]
pub fn encode_request_frame(
    envelope: &RequestEnvelope,
    max_frame_bytes: usize,
) -> LokResult<IpcFrame> {
    let flags = if envelope.request.is_sensitive() {
        IPC_FLAG_SENSITIVE_PAYLOAD
    } else {
        IPC_FLAG_CONTROL
    };

    let (kind, binary_tail): (WireRequestKindRef<'_>, &[u8]) = match &envelope.request {
        WorkerRequest::OpenDocument { format, bytes } => {
            if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
                return Err(LokError::Protocol(format!(
                    "document payload length {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                    bytes.len()
                )));
            }
            (
                WireRequestKindRef::OpenDocument { format: *format },
                bytes.as_slice(),
            )
        }
        WorkerRequest::RenderTile {
            part,
            canvas_width_px,
            canvas_height_px,
            tile_pos_x_twips,
            tile_pos_y_twips,
            tile_width_twips,
            tile_height_twips,
        } => {
            let _ = validate_tile_dimensions(
                *canvas_width_px,
                *canvas_height_px,
                MAX_TILE_DIMENSION_PX,
            )?;
            (
                WireRequestKindRef::RenderTile {
                    part: *part,
                    canvas_width_px: *canvas_width_px,
                    canvas_height_px: *canvas_height_px,
                    tile_pos_x_twips: *tile_pos_x_twips,
                    tile_pos_y_twips: *tile_pos_y_twips,
                    tile_width_twips: *tile_width_twips,
                    tile_height_twips: *tile_height_twips,
                },
                &[],
            )
        }
        WorkerRequest::RenderPartPreview {
            part,
            max_width_px,
            max_height_px,
        } => {
            let _ =
                validate_tile_dimensions(*max_width_px, *max_height_px, MAX_PREVIEW_DIMENSION_PX)?;
            (
                WireRequestKindRef::RenderPartPreview {
                    part: *part,
                    max_width_px: *max_width_px,
                    max_height_px: *max_height_px,
                },
                &[],
            )
        }
        WorkerRequest::PostKeyEvent {
            event_type,
            char_code,
            key_code,
        } => (
            WireRequestKindRef::PostKeyEvent {
                event_type: *event_type,
                char_code: *char_code,
                key_code: *key_code,
            },
            &[],
        ),
        WorkerRequest::PostMouseEvent {
            event_type,
            x_twips,
            y_twips,
            count,
            buttons,
            modifier,
        } => (
            WireRequestKindRef::PostMouseEvent {
                event_type: *event_type,
                x_twips: *x_twips,
                y_twips: *y_twips,
                count: *count,
                buttons: *buttons,
                modifier: *modifier,
            },
            &[],
        ),
        WorkerRequest::PostUnoCommand {
            command,
            arguments_json,
        } => (
            WireRequestKindRef::PostUnoCommand {
                command: command.as_str(),
                arguments_json: arguments_json.as_deref().map(String::as_str),
            },
            &[],
        ),
        WorkerRequest::GetCommandValues { command } => (
            WireRequestKindRef::GetCommandValues {
                command: command.as_str(),
            },
            &[],
        ),
        WorkerRequest::SetPart { part } => (WireRequestKindRef::SetPart { part: *part }, &[]),
        WorkerRequest::GetParts => (WireRequestKindRef::GetParts, &[]),
        WorkerRequest::SetClientZoom {
            tile_pixel_width,
            tile_pixel_height,
            tile_twip_width,
            tile_twip_height,
        } => (
            WireRequestKindRef::SetClientZoom {
                tile_pixel_width: *tile_pixel_width,
                tile_pixel_height: *tile_pixel_height,
                tile_twip_width: *tile_twip_width,
                tile_twip_height: *tile_twip_height,
            },
            &[],
        ),
        WorkerRequest::SelectText {
            selection_type,
            x_twips,
            y_twips,
        } => (
            WireRequestKindRef::SelectText {
                selection_type: *selection_type,
                x_twips: *x_twips,
                y_twips: *y_twips,
            },
            &[],
        ),
        WorkerRequest::ResetSelection => (WireRequestKindRef::ResetSelection, &[]),
        WorkerRequest::SetCellFormula {
            cell_address,
            formula,
        } => (
            WireRequestKindRef::SetCellFormula {
                cell_address: cell_address.as_deref(),
                formula: formula.as_str(),
            },
            &[],
        ),
        WorkerRequest::SaveDocument { target_format } => (
            WireRequestKindRef::SaveDocument {
                target_format: *target_format,
            },
            &[],
        ),
        WorkerRequest::PollEvents => (WireRequestKindRef::PollEvents, &[]),
        WorkerRequest::CloseDocument => (WireRequestKindRef::CloseDocument, &[]),
        WorkerRequest::Shutdown => (WireRequestKindRef::Shutdown, &[]),
    };

    let meta = WireRequestMetaRef {
        request_id: envelope.request_id,
        kind,
    };
    encode_hybrid_frame(KIND_REQUEST, flags, &meta, binary_tail, max_frame_bytes)
}

/// Decodes a Host -> Worker [`RequestEnvelope`] from a received [`IpcFrame`].
#[allow(clippy::too_many_lines)]
pub fn decode_request_frame(frame: &IpcFrame) -> LokResult<RequestEnvelope> {
    let (kind_tag, meta_bytes, tail) = split_hybrid_payload(frame.payload())?;
    if kind_tag != KIND_REQUEST {
        return Err(LokError::Protocol(format!(
            "expected request frame tag 0x{KIND_REQUEST:02x}, got 0x{kind_tag:02x}"
        )));
    }
    let meta: WireRequestMeta = serde_json::from_slice(meta_bytes)
        .map_err(|err| LokError::Protocol(format!("invalid request JSON header: {err}")))?;

    let request = match meta.kind {
        WireRequestKind::OpenDocument { format } => {
            if tail.is_empty() || tail.len() > MAX_DOCUMENT_BYTES {
                return Err(LokError::Protocol(format!(
                    "OpenDocument binary payload length {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                    tail.len()
                )));
            }
            WorkerRequest::OpenDocument {
                format,
                bytes: Zeroizing::new(tail.to_vec()),
            }
        }
        WireRequestKind::RenderTile {
            part,
            canvas_width_px,
            canvas_height_px,
            tile_pos_x_twips,
            tile_pos_y_twips,
            tile_width_twips,
            tile_height_twips,
        } => {
            ensure_empty_tail(tail)?;
            let _ =
                validate_tile_dimensions(canvas_width_px, canvas_height_px, MAX_TILE_DIMENSION_PX)?;
            WorkerRequest::RenderTile {
                part,
                canvas_width_px,
                canvas_height_px,
                tile_pos_x_twips,
                tile_pos_y_twips,
                tile_width_twips,
                tile_height_twips,
            }
        }
        WireRequestKind::RenderPartPreview {
            part,
            max_width_px,
            max_height_px,
        } => {
            ensure_empty_tail(tail)?;
            let _ =
                validate_tile_dimensions(max_width_px, max_height_px, MAX_PREVIEW_DIMENSION_PX)?;
            WorkerRequest::RenderPartPreview {
                part,
                max_width_px,
                max_height_px,
            }
        }
        WireRequestKind::PostKeyEvent {
            event_type,
            char_code,
            key_code,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::PostKeyEvent {
                event_type,
                char_code,
                key_code,
            }
        }
        WireRequestKind::PostMouseEvent {
            event_type,
            x_twips,
            y_twips,
            count,
            buttons,
            modifier,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::PostMouseEvent {
                event_type,
                x_twips,
                y_twips,
                count,
                buttons,
                modifier,
            }
        }
        WireRequestKind::PostUnoCommand {
            command,
            arguments_json,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::PostUnoCommand {
                command,
                arguments_json: arguments_json.map(Zeroizing::new),
            }
        }
        WireRequestKind::GetCommandValues { command } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::GetCommandValues { command }
        }
        WireRequestKind::SetPart { part } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::SetPart { part }
        }
        WireRequestKind::GetParts => {
            ensure_empty_tail(tail)?;
            WorkerRequest::GetParts
        }
        WireRequestKind::SetClientZoom {
            tile_pixel_width,
            tile_pixel_height,
            tile_twip_width,
            tile_twip_height,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::SetClientZoom {
                tile_pixel_width,
                tile_pixel_height,
                tile_twip_width,
                tile_twip_height,
            }
        }
        WireRequestKind::SelectText {
            selection_type,
            x_twips,
            y_twips,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::SelectText {
                selection_type,
                x_twips,
                y_twips,
            }
        }
        WireRequestKind::ResetSelection => {
            ensure_empty_tail(tail)?;
            WorkerRequest::ResetSelection
        }
        WireRequestKind::SetCellFormula {
            cell_address,
            formula,
        } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::SetCellFormula {
                cell_address,
                formula: Zeroizing::new(formula),
            }
        }
        WireRequestKind::SaveDocument { target_format } => {
            ensure_empty_tail(tail)?;
            WorkerRequest::SaveDocument { target_format }
        }
        WireRequestKind::PollEvents => {
            ensure_empty_tail(tail)?;
            WorkerRequest::PollEvents
        }
        WireRequestKind::CloseDocument => {
            ensure_empty_tail(tail)?;
            WorkerRequest::CloseDocument
        }
        WireRequestKind::Shutdown => {
            ensure_empty_tail(tail)?;
            WorkerRequest::Shutdown
        }
    };

    Ok(RequestEnvelope {
        request_id: meta.request_id,
        request,
    })
}

/// Encodes a Worker -> Host [`WorkerMessage`] (response or async event) into
/// a bounded [`IpcFrame`].
#[allow(clippy::too_many_lines)]
pub fn encode_worker_message_frame(
    msg: &WorkerMessage,
    max_frame_bytes: usize,
) -> LokResult<IpcFrame> {
    match msg {
        WorkerMessage::Response(env) => {
            let flags = if env.response.is_sensitive() {
                IPC_FLAG_SENSITIVE_PAYLOAD
            } else {
                IPC_FLAG_CONTROL
            };
            let (kind, binary_tail): (WireResponseKindRef<'_>, &[u8]) = match &env.response {
                WorkerResponse::Ack => (WireResponseKindRef::Ack, &[]),
                WorkerResponse::DocumentMetadata(meta) => {
                    if meta.parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            meta.parts.len()
                        )));
                    }
                    (WireResponseKindRef::DocumentMetadata(meta), &[])
                }
                WorkerResponse::Tile(tile) => {
                    tile.validate()?;
                    (
                        WireResponseKindRef::Tile {
                            width: tile.width,
                            height: tile.height,
                        },
                        tile.rgba_bytes.as_slice(),
                    )
                }
                WorkerResponse::Parts { parts, active_part } => {
                    if parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            parts.len()
                        )));
                    }
                    (
                        WireResponseKindRef::Parts {
                            parts: parts.as_slice(),
                            active_part: *active_part,
                        },
                        &[],
                    )
                }
                WorkerResponse::CommandValues { json } => (
                    WireResponseKindRef::CommandValues {
                        json: json.as_str(),
                    },
                    &[],
                ),
                WorkerResponse::SavedDocumentBytes { bytes } => {
                    if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
                        return Err(LokError::Protocol(format!(
                            "saved document length {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                            bytes.len()
                        )));
                    }
                    (WireResponseKindRef::SavedDocumentBytes, bytes.as_slice())
                }
                WorkerResponse::Error { code, message } => (
                    WireResponseKindRef::Error {
                        code: *code,
                        message: message.as_str(),
                    },
                    &[],
                ),
            };
            let meta = WireResponseMetaRef {
                request_id: env.request_id,
                kind,
            };
            encode_hybrid_frame(KIND_RESPONSE, flags, &meta, binary_tail, max_frame_bytes)
        }
        WorkerMessage::Event(event) => {
            let flags = if event.is_sensitive() {
                IPC_FLAG_SENSITIVE_PAYLOAD
            } else {
                IPC_FLAG_CONTROL
            };
            let wire_event = match event {
                LokCallbackEvent::InvalidateTiles { part, rect_twips } => {
                    WireEventMetaRef::InvalidateTiles {
                        part: *part,
                        rect_twips: *rect_twips,
                    }
                }
                LokCallbackEvent::InvalidateVisibleCursor { rect_twips } => {
                    WireEventMetaRef::InvalidateVisibleCursor {
                        rect_twips: *rect_twips,
                    }
                }
                LokCallbackEvent::TextSelection { rects_twips } => {
                    if rects_twips.len() > MAX_SELECTION_RECTS {
                        return Err(LokError::Protocol(format!(
                            "selection rect count {} exceeds maximum {MAX_SELECTION_RECTS}",
                            rects_twips.len()
                        )));
                    }
                    WireEventMetaRef::TextSelection {
                        rects_twips: rects_twips.as_slice(),
                    }
                }
                LokCallbackEvent::StateChanged { command, value } => {
                    WireEventMetaRef::StateChanged {
                        command: command.as_str(),
                        value: value.as_str(),
                    }
                }
                LokCallbackEvent::CellFormula { formula } => WireEventMetaRef::CellFormula {
                    formula: formula.as_str(),
                },
                LokCallbackEvent::CellAddress { address } => WireEventMetaRef::CellAddress {
                    address: address.as_str(),
                },
                LokCallbackEvent::DocumentSizeChanged {
                    width_twips,
                    height_twips,
                } => WireEventMetaRef::DocumentSizeChanged {
                    width_twips: *width_twips,
                    height_twips: *height_twips,
                },
                LokCallbackEvent::PartsChanged { parts, active_part } => {
                    if parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            parts.len()
                        )));
                    }
                    WireEventMetaRef::PartsChanged {
                        parts: parts.as_slice(),
                        active_part: *active_part,
                    }
                }
            };
            encode_hybrid_frame(KIND_EVENT, flags, &wire_event, &[], max_frame_bytes)
        }
    }
}

/// Decodes a Worker -> Host [`WorkerMessage`] from a received [`IpcFrame`].
#[allow(clippy::too_many_lines)]
pub fn decode_worker_message_frame(frame: &IpcFrame) -> LokResult<WorkerMessage> {
    let (kind_tag, meta_bytes, tail) = split_hybrid_payload(frame.payload())?;
    match kind_tag {
        KIND_RESPONSE => {
            let meta: WireResponseMeta = serde_json::from_slice(meta_bytes).map_err(|err| {
                LokError::Protocol(format!("invalid response JSON header: {err}"))
            })?;
            let response = match meta.kind {
                WireResponseKind::Ack => {
                    ensure_empty_tail(tail)?;
                    WorkerResponse::Ack
                }
                WireResponseKind::DocumentMetadata(doc_meta) => {
                    ensure_empty_tail(tail)?;
                    if doc_meta.parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            doc_meta.parts.len()
                        )));
                    }
                    WorkerResponse::DocumentMetadata(doc_meta)
                }
                WireResponseKind::Tile { width, height } => {
                    let expected = validate_tile_dimensions(width, height, MAX_TILE_DIMENSION_PX)?;
                    if tail.len() != expected {
                        return Err(LokError::Protocol(format!(
                            "tile RGBA byte length {} does not match {width}x{height}x4 ({expected})",
                            tail.len()
                        )));
                    }
                    WorkerResponse::Tile(TileRgba {
                        width,
                        height,
                        rgba_bytes: Zeroizing::new(tail.to_vec()),
                    })
                }
                WireResponseKind::Parts { parts, active_part } => {
                    ensure_empty_tail(tail)?;
                    if parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            parts.len()
                        )));
                    }
                    WorkerResponse::Parts { parts, active_part }
                }
                WireResponseKind::CommandValues { json } => {
                    ensure_empty_tail(tail)?;
                    WorkerResponse::CommandValues {
                        json: Zeroizing::new(json),
                    }
                }
                WireResponseKind::SavedDocumentBytes => {
                    if tail.is_empty() || tail.len() > MAX_DOCUMENT_BYTES {
                        return Err(LokError::Protocol(format!(
                            "SavedDocumentBytes length {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                            tail.len()
                        )));
                    }
                    WorkerResponse::SavedDocumentBytes {
                        bytes: Zeroizing::new(tail.to_vec()),
                    }
                }
                WireResponseKind::Error { code, message } => {
                    ensure_empty_tail(tail)?;
                    WorkerResponse::Error { code, message }
                }
            };
            Ok(WorkerMessage::Response(ResponseEnvelope {
                request_id: meta.request_id,
                response,
            }))
        }
        KIND_EVENT => {
            ensure_empty_tail(tail)?;
            let wire_event: WireEventMeta = serde_json::from_slice(meta_bytes)
                .map_err(|err| LokError::Protocol(format!("invalid event JSON header: {err}")))?;
            let event = match wire_event {
                WireEventMeta::InvalidateTiles { part, rect_twips } => {
                    LokCallbackEvent::InvalidateTiles { part, rect_twips }
                }
                WireEventMeta::InvalidateVisibleCursor { rect_twips } => {
                    LokCallbackEvent::InvalidateVisibleCursor { rect_twips }
                }
                WireEventMeta::TextSelection { rects_twips } => {
                    if rects_twips.len() > MAX_SELECTION_RECTS {
                        return Err(LokError::Protocol(format!(
                            "selection rect count {} exceeds maximum {MAX_SELECTION_RECTS}",
                            rects_twips.len()
                        )));
                    }
                    LokCallbackEvent::TextSelection { rects_twips }
                }
                WireEventMeta::StateChanged { command, value } => {
                    LokCallbackEvent::StateChanged { command, value }
                }
                WireEventMeta::CellFormula { formula } => LokCallbackEvent::CellFormula {
                    formula: Zeroizing::new(formula),
                },
                WireEventMeta::CellAddress { address } => LokCallbackEvent::CellAddress { address },
                WireEventMeta::DocumentSizeChanged {
                    width_twips,
                    height_twips,
                } => LokCallbackEvent::DocumentSizeChanged {
                    width_twips,
                    height_twips,
                },
                WireEventMeta::PartsChanged { parts, active_part } => {
                    if parts.len() > MAX_PARTS {
                        return Err(LokError::Protocol(format!(
                            "parts count {} exceeds maximum {MAX_PARTS}",
                            parts.len()
                        )));
                    }
                    LokCallbackEvent::PartsChanged { parts, active_part }
                }
            };
            Ok(WorkerMessage::Event(event))
        }
        other => Err(LokError::Protocol(format!(
            "unexpected worker message tag 0x{other:02x}"
        ))),
    }
}

fn encode_hybrid_frame<T: Serialize>(
    kind_tag: u8,
    flags: u16,
    meta: &T,
    binary_tail: &[u8],
    max_frame_bytes: usize,
) -> LokResult<IpcFrame> {
    let effective_max = max_frame_bytes.min(LOK_IPC_MAX_FRAME_BYTES);
    let meta_bytes = Zeroizing::new(
        serde_json::to_vec(meta)
            .map_err(|err| LokError::Protocol(format!("failed to encode JSON metadata: {err}")))?,
    );
    if meta_bytes.len() > MAX_JSON_META_BYTES {
        return Err(LokError::Protocol(format!(
            "JSON metadata length {} exceeds maximum {MAX_JSON_META_BYTES}",
            meta_bytes.len()
        )));
    }
    let meta_len_u32 = u32::try_from(meta_bytes.len())
        .map_err(|_| LokError::Protocol("JSON metadata length overflows u32".to_owned()))?;

    let total_len = HYBRID_HEADER_LEN
        .checked_add(meta_bytes.len())
        .and_then(|n| n.checked_add(binary_tail.len()))
        .ok_or_else(|| LokError::Protocol("IPC frame length overflow".to_owned()))?;
    if total_len > effective_max {
        return Err(LokError::Protocol(format!(
            "encoded frame length {total_len} exceeds limit {effective_max}"
        )));
    }

    let mut payload = Vec::with_capacity(total_len);
    payload.push(kind_tag);
    payload.extend_from_slice(&meta_len_u32.to_be_bytes());
    payload.extend_from_slice(meta_bytes.as_slice());
    payload.extend_from_slice(binary_tail);

    Ok(IpcFrame::new(flags, payload))
}

fn split_hybrid_payload(payload: &[u8]) -> LokResult<(u8, &[u8], &[u8])> {
    if payload.len() < HYBRID_HEADER_LEN {
        return Err(LokError::Protocol(
            "hybrid frame payload shorter than 5-byte header".to_owned(),
        ));
    }
    let kind_tag = payload[0];
    let meta_len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let meta_len_usize = usize::try_from(meta_len)
        .map_err(|_| LokError::Protocol("JSON metadata length overflows usize".to_owned()))?;
    if meta_len_usize > MAX_JSON_META_BYTES {
        return Err(LokError::Protocol(format!(
            "JSON metadata length {meta_len_usize} exceeds maximum {MAX_JSON_META_BYTES}"
        )));
    }
    let meta_end = HYBRID_HEADER_LEN
        .checked_add(meta_len_usize)
        .ok_or_else(|| LokError::Protocol("JSON metadata range overflow".to_owned()))?;
    if meta_end > payload.len() {
        return Err(LokError::Protocol(
            "hybrid frame truncated inside JSON metadata".to_owned(),
        ));
    }
    Ok((
        kind_tag,
        &payload[HYBRID_HEADER_LEN..meta_end],
        &payload[meta_end..],
    ))
}

fn ensure_empty_tail(tail: &[u8]) -> LokResult<()> {
    if !tail.is_empty() {
        return Err(LokError::Protocol(format!(
            "unexpected {} trailing binary bytes on non-binary message",
            tail.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_open_document_and_redacts_debug() -> Result<(), Box<dyn std::error::Error>> {
        let req = RequestEnvelope {
            request_id: 7,
            request: WorkerRequest::OpenDocument {
                format: LokDocumentFormat::Docx,
                bytes: Zeroizing::new(b"SECRET_DOC_PAYLOAD".to_vec()),
            },
        };
        let debug_repr = format!("{req:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(!debug_repr.contains("SECRET_DOC_PAYLOAD"));

        let frame = encode_request_frame(&req, LOK_IPC_MAX_FRAME_BYTES)?;
        assert_eq!(
            frame.flags() & IPC_FLAG_SENSITIVE_PAYLOAD,
            IPC_FLAG_SENSITIVE_PAYLOAD
        );
        let decoded = decode_request_frame(&frame)?;
        assert_eq!(decoded, req);
        Ok(())
    }

    #[test]
    fn round_trips_tile_response_and_rejects_oversized_tile()
    -> Result<(), Box<dyn std::error::Error>> {
        let tile = TileRgba {
            width: 4,
            height: 4,
            rgba_bytes: Zeroizing::new(vec![0xAAu8; 64]),
        };
        assert!(format!("{tile:?}").contains("[REDACTED]"));

        let msg = WorkerMessage::Response(ResponseEnvelope {
            request_id: 42,
            response: WorkerResponse::Tile(tile),
        });
        let frame = encode_worker_message_frame(&msg, LOK_IPC_MAX_FRAME_BYTES)?;
        assert_eq!(
            frame.flags() & IPC_FLAG_SENSITIVE_PAYLOAD,
            IPC_FLAG_SENSITIVE_PAYLOAD
        );
        let decoded = decode_worker_message_frame(&frame)?;
        assert_eq!(decoded, msg);

        let oversized = RequestEnvelope {
            request_id: 43,
            request: WorkerRequest::RenderTile {
                part: 0,
                canvas_width_px: MAX_TILE_DIMENSION_PX + 1,
                canvas_height_px: 256,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 3840,
                tile_height_twips: 3840,
            },
        };
        assert!(encode_request_frame(&oversized, LOK_IPC_MAX_FRAME_BYTES).is_err());
        Ok(())
    }

    #[test]
    fn round_trips_all_callback_event_variants() -> Result<(), Box<dyn std::error::Error>> {
        let events = [
            LokCallbackEvent::InvalidateTiles {
                part: Some(1),
                rect_twips: Some(TwipRect {
                    x: 0,
                    y: 0,
                    width: 1000,
                    height: 500,
                }),
            },
            LokCallbackEvent::InvalidateVisibleCursor { rect_twips: None },
            LokCallbackEvent::TextSelection {
                rects_twips: vec![TwipRect {
                    x: 10,
                    y: 20,
                    width: 30,
                    height: 40,
                }],
            },
            LokCallbackEvent::StateChanged {
                command: ".uno:Bold".to_owned(),
                value: "true".to_owned(),
            },
            LokCallbackEvent::CellFormula {
                formula: Zeroizing::new("=SUM(A1:A2)".to_owned()),
            },
            LokCallbackEvent::CellAddress {
                address: "A3".to_owned(),
            },
            LokCallbackEvent::DocumentSizeChanged {
                width_twips: 12240,
                height_twips: 15840,
            },
            LokCallbackEvent::PartsChanged {
                parts: vec![PartInfo {
                    index: 0,
                    name: "Sheet1".to_owned(),
                    hash: None,
                }],
                active_part: 0,
            },
        ];

        for event in events {
            let msg = WorkerMessage::Event(event);
            let frame = encode_worker_message_frame(&msg, LOK_IPC_MAX_FRAME_BYTES)?;
            let decoded = decode_worker_message_frame(&frame)?;
            assert_eq!(decoded, msg);
        }
        Ok(())
    }

    #[test]
    fn decode_tile_rejects_mismatched_tail_before_allocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let meta = WireResponseMetaRef {
            request_id: 99,
            kind: WireResponseKindRef::Tile {
                width: 4,
                height: 4,
            },
        };
        // Expects 4*4*4 = 64 bytes, provide only 8 bytes.
        let malformed = encode_hybrid_frame(
            KIND_RESPONSE,
            IPC_FLAG_SENSITIVE_PAYLOAD,
            &meta,
            &[0u8; 8],
            LOK_IPC_MAX_FRAME_BYTES,
        )?;
        assert!(matches!(
            decode_worker_message_frame(&malformed),
            Err(LokError::Protocol(_))
        ));
        Ok(())
    }
}
