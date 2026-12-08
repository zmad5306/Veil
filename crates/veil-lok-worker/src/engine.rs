//! `LibreOfficeKit` engine trait, BGRA->RGBA conversion, callback parsing, and
//! single-threaded [`RealLokEngine`] implementation.

use core::ffi::c_int;
use core::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::discovery::{
    LokDiscoverySource, LokRuntimeDiscovery, discover_libreoffice_program_path,
    validate_libreoffice_program_dir,
};
use crate::error::{LokError, LokResult};
#[cfg(target_os = "macos")]
use crate::ffi::macos_pdf_render::{MacOsPdfSurface, PdfPagePlacement, PdfTileViewport};
#[cfg(windows)]
use crate::ffi::windows_pdf_render::WindowsPdfSurface;
use crate::ffi::{
    LOK_CALLBACK_CELL_ADDRESS, LOK_CALLBACK_CELL_FORMULA, LOK_CALLBACK_DOCUMENT_SIZE_CHANGED,
    LOK_CALLBACK_HYPERLINK_CLICKED, LOK_CALLBACK_INVALIDATE_TILES,
    LOK_CALLBACK_INVALIDATE_VISIBLE_CURSOR, LOK_CALLBACK_SET_PART, LOK_CALLBACK_STATE_CHANGED,
    LOK_CALLBACK_TEXT_SELECTION, LOK_DOCTYPE_DRAWING, LOK_DOCTYPE_PRESENTATION,
    LOK_DOCTYPE_SPREADSHEET, LOK_DOCTYPE_TEXT, LOK_KEYEVENT_KEYINPUT, LOK_KEYEVENT_KEYUP,
    LOK_MOUSEEVENT_MOUSEBUTTONDOWN, LOK_MOUSEEVENT_MOUSEBUTTONUP, LOK_MOUSEEVENT_MOUSEMOVE,
    LOK_PARTMODE_SLIDES, LOK_SETTEXTSELECTION_END, LOK_SETTEXTSELECTION_RESET,
    LOK_SETTEXTSELECTION_START, LOK_TILEMODE_BGRA, LokDocument, LokInstance, RawLokCallback,
    apply_single_threaded_process_env,
};
use crate::ooxml_validate::validate_ooxml_archive;
use crate::profile::EphemeralLokWorkspace;
use crate::protocol::{
    DocumentMetadata, LokCallbackEvent, LokDocumentFormat, LokDocumentType, LokKeyEventType,
    LokMouseEventType, LokTextSelectionType, MAX_DOCUMENT_BYTES, MAX_PARTS,
    MAX_PREVIEW_DIMENSION_PX, MAX_SELECTION_RECTS, MAX_TILE_DIMENSION_PX, PartInfo, TileRgba,
    TwipRect, validate_tile_dimensions,
};
use crate::uno_guard::{
    validate_cell_address, validate_command_values_query, validate_uno_command,
};

/// Tile rendering request parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderTileParams {
    /// Target part index (sheet/slide, `0` for Writer).
    pub part: i32,
    /// Output width in pixels.
    pub canvas_width_px: u32,
    /// Output height in pixels.
    pub canvas_height_px: u32,
    /// Source X origin in twips.
    pub tile_pos_x_twips: i32,
    /// Source Y origin in twips.
    pub tile_pos_y_twips: i32,
    /// Source width in twips.
    pub tile_width_twips: i32,
    /// Source height in twips.
    pub tile_height_twips: i32,
}

/// Mouse event parameters in twips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseEventParams {
    /// Button down, up, or move.
    pub event_type: LokMouseEventType,
    /// Pointer X in twips.
    pub x_twips: i32,
    /// Pointer Y in twips.
    pub y_twips: i32,
    /// Click count (`1` single, `2` double).
    pub count: i32,
    /// Mouse button bitmask.
    pub buttons: i32,
    /// Keyboard modifier bitmask.
    pub modifier: i32,
}

/// Abstract `LibreOfficeKit` document engine implemented by [`RealLokEngine`] and
/// [`crate::mock::MockLokEngine`].
pub trait LokEngine {
    /// Opens an office document from memory-only bytes.
    fn open_document(
        &mut self,
        format: LokDocumentFormat,
        bytes: &[u8],
    ) -> LokResult<DocumentMetadata>;

    /// Renders a cropped tile in straight RGBA8 pixels.
    fn render_tile(&mut self, params: RenderTileParams) -> LokResult<TileRgba>;

    /// Renders an aspect-ratio-preserving preview thumbnail for a part/slide.
    fn render_part_preview(
        &mut self,
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    ) -> LokResult<TileRgba>;

    /// Dispatches a keyboard event.
    fn post_key_event(
        &mut self,
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    ) -> LokResult<()>;

    /// Dispatches a mouse event.
    fn post_mouse_event(&mut self, params: MouseEventParams) -> LokResult<()>;

    /// Dispatches a fail-closed validated `.uno:*` command.
    fn post_uno_command(&mut self, command: &str, arguments_json: Option<&str>) -> LokResult<()>;

    /// Queries an allowlisted read-only `.uno:*` command value.
    fn get_command_values(&mut self, command: &str) -> LokResult<Zeroizing<String>>;

    /// Switches active part and returns refreshed document metadata.
    fn set_part(&mut self, part: i32) -> LokResult<DocumentMetadata>;

    /// Queries all document parts and the currently active part index.
    fn get_parts(&mut self) -> LokResult<(Vec<PartInfo>, i32)>;

    /// Sets the client tile zoom level.
    fn set_client_zoom(
        &mut self,
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    ) -> LokResult<()>;

    /// Adjusts the active text selection handle.
    fn select_text(
        &mut self,
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    ) -> LokResult<()>;

    /// Resets any active selection.
    fn reset_selection(&mut self) -> LokResult<()>;

    /// Sets a Calc cell formula or value (optionally navigating to `cell_address`).
    fn set_cell_formula(&mut self, cell_address: Option<&str>, formula: &str) -> LokResult<()>;

    /// Saves the open document to memory-only bytes.
    fn save_document(&mut self, target_format: LokDocumentFormat) -> LokResult<Zeroizing<Vec<u8>>>;

    /// Closes the active document and scrubs any ephemeral scratch files.
    fn close_document(&mut self) -> LokResult<()>;

    /// Deterministically closes any active document, tears down the runtime
    /// instance, and wipes all ephemeral workspace files BEFORE the worker
    /// acknowledges `Shutdown`.
    fn shutdown(&mut self) -> LokResult<()> {
        self.close_document()
    }

    /// Flushes any pending asynchronous input/UNO events in the underlying
    /// engine so subsequent queries, renders, or saves observe committed state.
    fn flush_pending_events(&mut self) -> LokResult<()> {
        Ok(())
    }

    /// Drains any pending asynchronous callback events emitted by the engine.
    fn drain_events(&mut self) -> Vec<LokCallbackEvent>;
}

/// Bounded wait timeout for `LibreOffice`'s VCL `PostUserEvent` queue drain
/// barrier (typically completes in <5 ms on Writer/Calc/Impress).
const VCL_EVENT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

struct ActiveRealDocument {
    doc: LokDocument,
    open_scratch_path: PathBuf,
    doc_type: LokDocumentType,
    active_part: i32,
    dirty_async_events: bool,
    input_dispatch_event_seq: u64,
    #[cfg(target_os = "macos")]
    macos_pdf_surface: Option<MacOsPdfSurface>,
    #[cfg(target_os = "macos")]
    macos_pdf_dirty: bool,
    #[cfg(target_os = "macos")]
    macos_synth_invalidate_pending: bool,
    #[cfg(windows)]
    windows_calc_pdf_surface: Option<WindowsPdfSurface>,
    #[cfg(windows)]
    windows_calc_pdf_dirty: bool,
    #[cfg(windows)]
    windows_calc_pdf_fallback: Option<bool>,
}

// Rust drops struct fields strictly in declaration order, guaranteeing:
// 1. `active` (`LokDocument::drop` -> unregister callback -> destroy doc -> reclaim Arc)
// 2. `instance` (`LokInstance::drop` -> destroy kit)
// 3. `workspace` (`EphemeralLokWorkspace::drop` -> zero-overwrite & remove vlok-*)
struct OrderedRealLokState {
    active: Option<ActiveRealDocument>,
    instance: Option<Arc<LokInstance>>,
    workspace: EphemeralLokWorkspace,
    #[cfg(target_os = "macos")]
    native_paint_tile_supported: Option<bool>,
}

/// Real `LibreOfficeKit` engine backed by dynamically loaded `libsofficeapp` /
/// `libmergedlo`, single-threaded serialized access, and an ephemeral RAM-backed
/// workspace.
pub struct RealLokEngine {
    discovery: LokRuntimeDiscovery,
    state: Mutex<OrderedRealLokState>,
}

impl fmt::Debug for RealLokEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealLokEngine")
            .field("program_dir", &self.discovery.program_dir)
            .field("source", &self.discovery.source)
            .finish_non_exhaustive()
    }
}

impl RealLokEngine {
    /// Initializes a real `LibreOfficeKit` engine using automatic `ADR-002`
    /// discovery (`VEIL_LOK_PROGRAM_PATH` -> `<app_resources>/libreoffice/program`
    /// -> verified OS system paths).
    pub fn discover_and_init(app_resources_dir: Option<&Path>) -> LokResult<Self> {
        let discovery = discover_libreoffice_program_path(app_resources_dir)?;
        Self::init_with_discovery(discovery)
    }

    /// Initializes a real `LibreOfficeKit` engine from an explicit validated
    /// `program` directory path.
    pub fn init_from_program_dir(program_dir: &Path) -> LokResult<Self> {
        let library_path = validate_libreoffice_program_dir(program_dir)?;
        let discovery = LokRuntimeDiscovery {
            program_dir: program_dir.to_path_buf(),
            library_path,
            source: LokDiscoverySource::ExplicitPath,
        };
        Self::init_with_discovery(discovery)
    }

    fn init_with_discovery(discovery: LokRuntimeDiscovery) -> LokResult<Self> {
        let workspace = EphemeralLokWorkspace::create()?;
        let env_vars = workspace.isolated_env_vars();
        apply_single_threaded_process_env(&env_vars)?;

        let instance = Arc::new(LokInstance::init(
            &discovery.program_dir,
            workspace.user_profile_uri(),
        )?);
        Ok(Self {
            discovery,
            state: Mutex::new(OrderedRealLokState {
                active: None,
                instance: Some(instance),
                workspace,
                #[cfg(target_os = "macos")]
                native_paint_tile_supported: None,
            }),
        })
    }

    /// Returns metadata describing the discovered `LibreOfficeKit` runtime.
    #[must_use]
    pub fn discovery(&self) -> &LokRuntimeDiscovery {
        &self.discovery
    }

    /// Returns whether the ephemeral workspace resides on RAM-backed storage.
    #[must_use]
    pub fn is_ram_backed(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|guard| guard.workspace.is_ram_backed())
    }

    fn lock_state(&self) -> LokResult<std::sync::MutexGuard<'_, OrderedRealLokState>> {
        self.state
            .lock()
            .map_err(|_| LokError::EngineFailure("LOK engine mutex poisoned".to_owned()))
    }
}

impl LokEngine for RealLokEngine {
    fn open_document(
        &mut self,
        format: LokDocumentFormat,
        bytes: &[u8],
    ) -> LokResult<DocumentMetadata> {
        if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(LokError::InvalidArgument(format!(
                "document size {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                bytes.len()
            )));
        }

        // Fail closed on corrupt/truncated/mismatched OOXML payloads BEFORE
        // writing anything to `<root>/work/` or invoking LibreOfficeKit.
        validate_ooxml_archive(format, bytes)?;

        let mut guard = self.lock_state()?;
        // Cleanly close and scrub any prior document before opening a new one.
        close_active_document_locked(&mut guard);

        let (scratch_path, file_uri) =
            guard
                .workspace
                .write_work_file("open", format.extension(), bytes)?;

        let load_res = guard
            .instance
            .as_ref()
            .ok_or_else(|| LokError::EngineFailure("LOK engine already shut down".to_owned()))
            .and_then(|instance| instance.load_document(&file_uri));

        let doc = match load_res {
            Ok(doc) => doc,
            Err(err) => {
                let _ = guard.workspace.scrub_and_remove_file(&scratch_path);
                return Err(err);
            }
        };

        let expected_doc_type = format.expected_document_type();
        let init_res: LokResult<(LokDocumentType, DocumentMetadata)> = (|| {
            let doc_type = map_lok_doc_type(doc.document_type()?);
            if doc_type != expected_doc_type {
                return Err(LokError::InvalidArgument(format!(
                    "loaded document type {doc_type:?} does not match requested format {format:?} (expected {expected_doc_type:?})"
                )));
            }
            let active_part = doc.get_part().unwrap_or(0).max(0);
            let metadata = collect_document_metadata(&doc, doc_type, active_part)?;
            Ok((doc_type, metadata))
        })();

        let (doc_type, metadata) = match init_res {
            Ok(val) => val,
            Err(err) => {
                // Drop `LokDocument` strictly BEFORE scrubbing the open scratch file.
                drop(doc);
                let _ = guard.workspace.scrub_and_remove_file(&scratch_path);
                return Err(err);
            }
        };

        let initial_event_seq = doc.event_seq();
        guard.active = Some(ActiveRealDocument {
            doc,
            open_scratch_path: scratch_path,
            doc_type,
            active_part: metadata.active_part,
            dirty_async_events: false,
            input_dispatch_event_seq: initial_event_seq,
            #[cfg(target_os = "macos")]
            macos_pdf_surface: None,
            #[cfg(target_os = "macos")]
            macos_pdf_dirty: true,
            #[cfg(target_os = "macos")]
            macos_synth_invalidate_pending: false,
            #[cfg(windows)]
            windows_calc_pdf_surface: None,
            #[cfg(windows)]
            windows_calc_pdf_dirty: true,
            #[cfg(windows)]
            windows_calc_pdf_fallback: None,
        });

        Ok(metadata)
    }

    fn render_tile(&mut self, params: RenderTileParams) -> LokResult<TileRgba> {
        let byte_len = validate_tile_dimensions(
            params.canvas_width_px,
            params.canvas_height_px,
            MAX_TILE_DIMENSION_PX,
        )?;
        if params.part < 0 {
            return Err(LokError::InvalidArgument(
                "part index must be non-negative".to_owned(),
            ));
        }
        if params.tile_width_twips <= 0 || params.tile_height_twips <= 0 {
            return Err(LokError::InvalidArgument(
                "tile twip width and height must be positive".to_owned(),
            ));
        }

        let mut guard = self.lock_state()?;
        let OrderedRealLokState {
            active,
            workspace,
            #[cfg(target_os = "macos")]
            native_paint_tile_supported,
            ..
        } = &mut *guard;
        let active = active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        flush_if_dirty(active)?;

        let total_parts = active.doc.get_parts()?.max(1);
        if params.part >= total_parts {
            return Err(LokError::InvalidArgument(format!(
                "part index {} out of range (0..{total_parts})",
                params.part
            )));
        }

        let canvas_w = c_int::try_from(params.canvas_width_px)
            .map_err(|_| LokError::InvalidArgument("canvas_width_px overflows c_int".to_owned()))?;
        let canvas_h = c_int::try_from(params.canvas_height_px).map_err(|_| {
            LokError::InvalidArgument("canvas_height_px overflows c_int".to_owned())
        })?;

        let mut buffer = Zeroizing::new(vec![0u8; byte_len]);
        let painted_via_pdf = paint_with_macos_pdf_fallback(
            active,
            workspace,
            #[cfg(windows)]
            &self.discovery.program_dir,
            #[cfg(target_os = "macos")]
            native_paint_tile_supported,
            buffer.as_mut_slice(),
            params.part,
            params.canvas_width_px,
            params.canvas_height_px,
            params.tile_pos_x_twips,
            params.tile_pos_y_twips,
            params.tile_width_twips,
            params.tile_height_twips,
            |doc_active, buf| {
                paint_tile_native_into_buffer(doc_active, &params, canvas_w, canvas_h, buf)
            },
        )?;

        if !painted_via_pdf && active.doc.get_tile_mode() == LOK_TILEMODE_BGRA {
            bgra_to_rgba_in_place(buffer.as_mut_slice());
        }

        Ok(TileRgba {
            width: params.canvas_width_px,
            height: params.canvas_height_px,
            rgba_bytes: buffer,
        })
    }

    fn render_part_preview(
        &mut self,
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    ) -> LokResult<TileRgba> {
        let _ = validate_tile_dimensions(max_width_px, max_height_px, MAX_PREVIEW_DIMENSION_PX)?;
        if part < 0 {
            return Err(LokError::InvalidArgument(
                "part index must be non-negative".to_owned(),
            ));
        }

        let mut guard = self.lock_state()?;
        let OrderedRealLokState {
            active,
            workspace,
            #[cfg(target_os = "macos")]
            native_paint_tile_supported,
            ..
        } = &mut *guard;
        let active = active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        flush_if_dirty(active)?;

        let total_parts = active.doc.get_parts()?.max(1);
        if part >= total_parts {
            return Err(LokError::InvalidArgument(format!(
                "part index {part} out of range (0..{total_parts})"
            )));
        }

        let prev_part = active.active_part;
        if part != prev_part {
            active.doc.set_part(part)?;
            active.active_part = part;
        }

        let (doc_width_twips, doc_height_twips) = active.doc.get_document_size()?;
        let clamped_width = doc_width_twips.max(1);
        let clamped_height = doc_height_twips.max(1);
        let (preview_width, preview_height) =
            compute_preview_dimensions(clamped_width, clamped_height, max_width_px, max_height_px);
        let byte_len =
            validate_tile_dimensions(preview_width, preview_height, MAX_PREVIEW_DIMENSION_PX)?;

        let canvas_width = c_int::try_from(preview_width)
            .map_err(|_| LokError::InvalidArgument("preview width overflows c_int".to_owned()))?;
        let canvas_height = c_int::try_from(preview_height)
            .map_err(|_| LokError::InvalidArgument("preview height overflows c_int".to_owned()))?;
        let src_width_twips =
            c_int::try_from(clamped_width.min(i64::from(c_int::MAX))).unwrap_or(c_int::MAX);
        let src_height_twips =
            c_int::try_from(clamped_height.min(i64::from(c_int::MAX))).unwrap_or(c_int::MAX);

        let mut buffer = Zeroizing::new(vec![0u8; byte_len]);
        let paint_res = paint_with_macos_pdf_fallback(
            active,
            workspace,
            #[cfg(windows)]
            &self.discovery.program_dir,
            #[cfg(target_os = "macos")]
            native_paint_tile_supported,
            buffer.as_mut_slice(),
            part,
            preview_width,
            preview_height,
            0,
            0,
            src_width_twips,
            src_height_twips,
            |doc_active, buf| {
                if doc_active
                    .doc
                    .paint_part_tile(
                        buf,
                        part,
                        LOK_PARTMODE_SLIDES,
                        canvas_width,
                        canvas_height,
                        0,
                        0,
                        src_width_twips,
                        src_height_twips,
                    )
                    .is_err()
                {
                    doc_active.doc.paint_tile(
                        buf,
                        canvas_width,
                        canvas_height,
                        0,
                        0,
                        src_width_twips,
                        src_height_twips,
                    )?;
                }
                Ok(())
            },
        );
        restore_active_part(active, prev_part, part, total_parts);
        let painted_via_pdf = paint_res?;

        if !painted_via_pdf && active.doc.get_tile_mode() == LOK_TILEMODE_BGRA {
            bgra_to_rgba_in_place(buffer.as_mut_slice());
        }

        Ok(TileRgba {
            width: preview_width,
            height: preview_height,
            rgba_bytes: buffer,
        })
    }

    fn post_key_event(
        &mut self,
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    ) -> LokResult<()> {
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        let c_type = match event_type {
            LokKeyEventType::KeyInput => LOK_KEYEVENT_KEYINPUT,
            LokKeyEventType::KeyUp => LOK_KEYEVENT_KEYUP,
        };
        if !active.dirty_async_events {
            active.input_dispatch_event_seq = active.doc.event_seq();
        }
        active.doc.post_key_event(c_type, char_code, key_code)?;
        active.dirty_async_events = true;
        #[cfg(target_os = "macos")]
        if event_type == LokKeyEventType::KeyInput {
            active.macos_pdf_dirty = true;
            active.macos_synth_invalidate_pending = true;
        }
        #[cfg(windows)]
        if event_type == LokKeyEventType::KeyInput
            && active.doc_type == LokDocumentType::Spreadsheet
        {
            active.windows_calc_pdf_dirty = true;
        }
        Ok(())
    }

    fn post_mouse_event(&mut self, params: MouseEventParams) -> LokResult<()> {
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        let c_type = match params.event_type {
            LokMouseEventType::MouseButtonDown => LOK_MOUSEEVENT_MOUSEBUTTONDOWN,
            LokMouseEventType::MouseButtonUp => LOK_MOUSEEVENT_MOUSEBUTTONUP,
            LokMouseEventType::MouseMove => LOK_MOUSEEVENT_MOUSEMOVE,
        };
        if !active.dirty_async_events {
            active.input_dispatch_event_seq = active.doc.event_seq();
        }
        active.doc.post_mouse_event(
            c_type,
            params.x_twips,
            params.y_twips,
            params.count,
            params.buttons,
            params.modifier,
        )?;
        active.dirty_async_events = true;
        #[cfg(target_os = "macos")]
        if params.event_type != LokMouseEventType::MouseMove {
            active.macos_pdf_dirty = true;
        }
        Ok(())
    }

    fn post_uno_command(&mut self, command: &str, arguments_json: Option<&str>) -> LokResult<()> {
        validate_uno_command(command, arguments_json)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        if !active.dirty_async_events {
            active.input_dispatch_event_seq = active.doc.event_seq();
        }
        active.doc.post_uno_command(command, arguments_json, true)?;
        active.dirty_async_events = true;
        #[cfg(target_os = "macos")]
        {
            active.macos_pdf_dirty = true;
            active.macos_synth_invalidate_pending = true;
        }
        #[cfg(windows)]
        if active.doc_type == LokDocumentType::Spreadsheet {
            active.windows_calc_pdf_dirty = true;
        }
        Ok(())
    }

    fn get_command_values(&mut self, command: &str) -> LokResult<Zeroizing<String>> {
        validate_command_values_query(command)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        flush_if_dirty(active)?;
        active.doc.get_command_values(command)
    }

    fn set_part(&mut self, part: i32) -> LokResult<DocumentMetadata> {
        if part < 0 {
            return Err(LokError::InvalidArgument(
                "part index must be non-negative".to_owned(),
            ));
        }
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        flush_if_dirty(active)?;
        let total = active.doc.get_parts()?.max(1);
        if part >= total {
            return Err(LokError::InvalidArgument(format!(
                "part index {part} out of range (0..{total})"
            )));
        }
        active.doc.set_part(part)?;
        active.active_part = part;
        collect_document_metadata(&active.doc, active.doc_type, part)
    }

    fn get_parts(&mut self) -> LokResult<(Vec<PartInfo>, i32)> {
        let mut guard = self.lock_state()?;
        let active = guard.active.as_mut().ok_or(LokError::NoDocumentOpen)?;
        flush_if_dirty(active)?;
        let parts = collect_parts(&active.doc)?;
        let current = active.doc.get_part().unwrap_or(active.active_part).max(0);
        Ok((parts, current))
    }

    fn set_client_zoom(
        &mut self,
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    ) -> LokResult<()> {
        if tile_pixel_width <= 0
            || tile_pixel_height <= 0
            || tile_twip_width <= 0
            || tile_twip_height <= 0
        {
            return Err(LokError::InvalidArgument(
                "client zoom parameters must be positive".to_owned(),
            ));
        }
        let guard = self.lock_state()?;
        let active = guard.active.as_ref().ok_or(LokError::NoDocumentOpen)?;
        active.doc.set_client_zoom(
            tile_pixel_width,
            tile_pixel_height,
            tile_twip_width,
            tile_twip_height,
        )
    }

    fn select_text(
        &mut self,
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    ) -> LokResult<()> {
        let guard = self.lock_state()?;
        let active = guard.active.as_ref().ok_or(LokError::NoDocumentOpen)?;
        let c_type = match selection_type {
            LokTextSelectionType::Start => LOK_SETTEXTSELECTION_START,
            LokTextSelectionType::End => LOK_SETTEXTSELECTION_END,
            LokTextSelectionType::Reset => LOK_SETTEXTSELECTION_RESET,
        };
        active.doc.set_text_selection(c_type, x_twips, y_twips)
    }

    fn reset_selection(&mut self) -> LokResult<()> {
        let guard = self.lock_state()?;
        let active = guard.active.as_ref().ok_or(LokError::NoDocumentOpen)?;
        active.doc.reset_selection()
    }

    fn set_cell_formula(&mut self, cell_address: Option<&str>, formula: &str) -> LokResult<()> {
        if formula.len() > 8192 || formula.contains('\0') {
            return Err(LokError::InvalidArgument(
                "cell formula length out of bounds or contains NUL".to_owned(),
            ));
        }

        if let Some(addr) = cell_address {
            validate_cell_address(addr)
                .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
            let goto_args = serde_json::json!({
                "ToPoint": { "type": "string", "value": addr }
            })
            .to_string();
            self.post_uno_command(".uno:GoToCell", Some(&goto_args))?;
        }

        let enter_args = Zeroizing::new(
            serde_json::json!({
                "StringName": { "type": "string", "value": formula },
                "DontCommit": { "type": "boolean", "value": false }
            })
            .to_string(),
        );
        self.post_uno_command(".uno:EnterString", Some(enter_args.as_str()))?;
        // Trigger immediate formula recalculation so saved sheets carry updated values.
        let _ = self.post_uno_command(".uno:Calculate", None);
        Ok(())
    }

    fn save_document(&mut self, target_format: LokDocumentFormat) -> LokResult<Zeroizing<Vec<u8>>> {
        let mut guard = self.lock_state()?;
        let OrderedRealLokState {
            active, workspace, ..
        } = &mut *guard;
        let active = active.as_mut().ok_or(LokError::NoDocumentOpen)?;

        // Deterministically drain LibreOffice's FIFO VCL `PostUserEvent` queue
        // so all prior asynchronous keystrokes, mouse events, and UNO edits are
        // committed to the document model before `saveAs` serializes to OOXML.
        flush_if_dirty(active)?;

        let (save_path, save_uri) =
            workspace.allocate_work_target("save", target_format.extension())?;

        let save_res = active
            .doc
            .save_as(&save_uri, target_format.lok_save_format());

        let read_res = save_res.and_then(|()| read_bounded_file_zeroizing(&save_path));

        // Unconditionally zero-overwrite and unlink the saved scratch file
        // BEFORE returning bytes or propagating any error!
        let _ = workspace.scrub_and_remove_file(&save_path);

        read_res
    }

    fn close_document(&mut self) -> LokResult<()> {
        let mut guard = self.lock_state()?;
        close_active_document_locked(&mut guard);
        Ok(())
    }

    fn shutdown(&mut self) -> LokResult<()> {
        let mut guard = self.lock_state()?;
        // Strict teardown ordering BEFORE returning `Shutdown` Ack:
        // 1. Destroy active document & scrub open scratch file
        close_active_document_locked(&mut guard);
        // 2. Destroy LibreOfficeKit instance so all profile locks/pipes close
        let _ = guard.instance.take();
        // 3. Zero-overwrite and recursively remove the entire vlok-* workspace
        guard.workspace.cleanup()
    }

    fn flush_pending_events(&mut self) -> LokResult<()> {
        let mut guard = self.lock_state()?;
        if let Some(active) = guard.active.as_mut() {
            flush_if_dirty(active)?;
        }
        Ok(())
    }

    fn drain_events(&mut self) -> Vec<LokCallbackEvent> {
        let Ok(mut guard) = self.lock_state() else {
            return Vec::new();
        };
        let Some(active) = guard.active.as_mut() else {
            return Vec::new();
        };
        #[cfg(target_os = "macos")]
        let _ = flush_if_dirty(active);
        let raw_events = active.doc.drain_raw_callbacks();
        let mut out = Vec::with_capacity(raw_events.len());
        #[cfg(target_os = "macos")]
        let mut saw_invalidate = false;
        for raw in raw_events {
            if raw.n_type == LOK_CALLBACK_SET_PART
                && let Ok(new_part) = raw.payload.trim().parse::<i32>()
            {
                active.active_part = new_part;
                if let Ok(parts) = collect_parts(&active.doc) {
                    out.push(LokCallbackEvent::PartsChanged {
                        parts,
                        active_part: new_part,
                    });
                }
                continue;
            }
            if let Some(parsed) = parse_lok_callback(&raw) {
                #[cfg(target_os = "macos")]
                if matches!(parsed, LokCallbackEvent::InvalidateTiles { .. }) {
                    saw_invalidate = true;
                }
                out.push(parsed);
            }
        }
        #[cfg(target_os = "macos")]
        if active.macos_synth_invalidate_pending {
            active.macos_synth_invalidate_pending = false;
            if !saw_invalidate {
                out.push(LokCallbackEvent::InvalidateTiles {
                    part: Some(active.active_part),
                    rect_twips: None,
                });
            }
        }
        out
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn paint_with_macos_pdf_fallback<F>(
    active: &mut ActiveRealDocument,
    workspace: &mut EphemeralLokWorkspace,
    #[cfg(windows)] program_dir: &Path,
    #[cfg(target_os = "macos")] native_paint_tile_supported: &mut Option<bool>,
    buffer: &mut [u8],
    part: i32,
    canvas_width_px: u32,
    canvas_height_px: u32,
    left_twips: i32,
    top_twips: i32,
    span_width_twips: i32,
    span_height_twips: i32,
    paint_native: F,
) -> LokResult<bool>
where
    F: FnOnce(&mut ActiveRealDocument, &mut [u8]) -> LokResult<()>,
{
    #[cfg(target_os = "macos")]
    {
        let viewport = PdfTileViewport {
            canvas_width: canvas_width_px,
            canvas_height: canvas_height_px,
            origin_x_twips: f64::from(left_twips),
            origin_y_twips: f64::from(top_twips),
            span_width_twips: f64::from(span_width_twips),
            span_height_twips: f64::from(span_height_twips),
        };
        if *native_paint_tile_supported == Some(false) {
            render_macos_pdf_tile(active, workspace, buffer, part, viewport)?;
            return Ok(true);
        }
        let probing = native_paint_tile_supported.is_none();
        if probing {
            buffer.fill(MACOS_PAINT_PROBE_SENTINEL);
        }
        paint_native(active, buffer)?;
        if probing {
            let wrote = buffer.iter().any(|&b| b != MACOS_PAINT_PROBE_SENTINEL);
            *native_paint_tile_supported = Some(wrote);
            if !wrote {
                buffer.fill(0);
                render_macos_pdf_tile(active, workspace, buffer, part, viewport)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(windows)]
    {
        if active.doc_type == LokDocumentType::Spreadsheet {
            if active.windows_calc_pdf_fallback == Some(true) {
                render_windows_calc_pdf_tile(
                    active,
                    workspace,
                    program_dir,
                    buffer,
                    part,
                    canvas_width_px,
                    canvas_height_px,
                    left_twips,
                    top_twips,
                    span_width_twips,
                    span_height_twips,
                )?;
                return Ok(true);
            }
            paint_native(active, buffer)?;
            if active.windows_calc_pdf_fallback.is_none() {
                let degenerate = is_windows_calc_degenerate_black_tile(buffer);
                active.windows_calc_pdf_fallback = Some(degenerate);
                if degenerate {
                    render_windows_calc_pdf_tile(
                        active,
                        workspace,
                        program_dir,
                        buffer,
                        part,
                        canvas_width_px,
                        canvas_height_px,
                        left_twips,
                        top_twips,
                        span_width_twips,
                        span_height_twips,
                    )?;
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let _ = (
            workspace,
            program_dir,
            part,
            canvas_width_px,
            canvas_height_px,
            left_twips,
            top_twips,
            span_width_twips,
            span_height_twips,
        );
        paint_native(active, buffer)?;
        Ok(false)
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (
            workspace,
            part,
            canvas_width_px,
            canvas_height_px,
            left_twips,
            top_twips,
            span_width_twips,
            span_height_twips,
        );
        paint_native(active, buffer)?;
        Ok(false)
    }
}

#[cfg(windows)]
fn is_windows_calc_degenerate_black_tile(buffer: &[u8]) -> bool {
    let mut non_black = 0usize;
    for px in buffer.chunks_exact(4) {
        if px[0] != 0 || px[1] != 0 || px[2] != 0 {
            non_black += 1;
            if non_black > 4 {
                return false;
            }
        }
    }
    true
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn render_windows_calc_pdf_tile(
    active: &mut ActiveRealDocument,
    workspace: &mut EphemeralLokWorkspace,
    program_dir: &Path,
    buffer: &mut [u8],
    part: i32,
    canvas_width_px: u32,
    canvas_height_px: u32,
    left_twips: i32,
    top_twips: i32,
    span_width_twips: i32,
    span_height_twips: i32,
) -> LokResult<()> {
    if active.windows_calc_pdf_dirty || active.windows_calc_pdf_surface.is_none() {
        let (pdf_path, pdf_uri) = workspace.allocate_work_target("render", "pdf")?;
        let calc_opts = Some(r#"{"SinglePageSheets":{"type":"boolean","value":true}}"#);
        let save_res = active
            .doc
            .save_as_with_options(&pdf_uri, "pdf", calc_opts)
            .or_else(|_| active.doc.save_as(&pdf_uri, "pdf"));
        let bytes_res = save_res.and_then(|()| read_bounded_file_zeroizing(&pdf_path));
        // Security invariant: unconditionally zero-overwrite and unlink the
        // ephemeral PDF file BEFORE parsing into memory or returning any error.
        let _ = workspace.scrub_and_remove_file(&pdf_path);
        let pdf_bytes = bytes_res?;
        let surface = WindowsPdfSurface::from_pdf_bytes(program_dir, pdf_bytes)?;
        active.windows_calc_pdf_surface = Some(surface);
        active.windows_calc_pdf_dirty = false;
    }

    let surface = active.windows_calc_pdf_surface.as_ref().ok_or_else(|| {
        LokError::EngineFailure("Windows Calc PDF tile surface cache unexpectedly empty".to_owned())
    })?;
    let page_idx = usize::try_from(part.max(0)).unwrap_or(0);
    if page_idx >= surface.page_count() {
        buffer.fill(255);
        return Ok(());
    }
    surface.render_page_tile_rgba(
        buffer,
        page_idx,
        canvas_width_px,
        canvas_height_px,
        f64::from(left_twips),
        f64::from(top_twips),
        f64::from(span_width_twips),
        f64::from(span_height_twips),
    )
}

fn paint_tile_native_into_buffer(
    active: &mut ActiveRealDocument,
    params: &RenderTileParams,
    canvas_w: c_int,
    canvas_h: c_int,
    buffer: &mut [u8],
) -> LokResult<()> {
    let painted_via_part = if params.part == active.active_part {
        false
    } else {
        active
            .doc
            .paint_part_tile(
                buffer,
                params.part,
                LOK_PARTMODE_SLIDES,
                canvas_w,
                canvas_h,
                params.tile_pos_x_twips,
                params.tile_pos_y_twips,
                params.tile_width_twips,
                params.tile_height_twips,
            )
            .is_ok()
    };

    if !painted_via_part {
        if params.part != active.active_part {
            active.doc.set_part(params.part)?;
            active.active_part = params.part;
        }
        active.doc.paint_tile(
            buffer,
            canvas_w,
            canvas_h,
            params.tile_pos_x_twips,
            params.tile_pos_y_twips,
            params.tile_width_twips,
            params.tile_height_twips,
        )?;
    }
    Ok(())
}

fn restore_active_part(
    active: &mut ActiveRealDocument,
    prev_part: i32,
    part: i32,
    total_parts: i32,
) {
    if prev_part != part && prev_part >= 0 && prev_part < total_parts {
        let _ = active.doc.set_part(prev_part);
        active.active_part = prev_part;
    }
}

#[cfg(target_os = "macos")]
const MACOS_PAINT_PROBE_SENTINEL: u8 = 0xA5;

/// Parses `LibreOfficeKit`'s `getPartPageRectangles()` payload
/// (`"x, y, w, h; x2, y2, w2, h2; ..."`) into `(x, y, w, h)` twip tuples.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_page_rectangles_twips(raw: &str) -> Vec<(f64, f64, f64, f64)> {
    let mut out = Vec::new();
    for entry in raw.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut nums = trimmed.split(',').map(|tok| tok.trim().parse::<i32>());
        if let (Some(Ok(x)), Some(Ok(y)), Some(Ok(w)), Some(Ok(h))) =
            (nums.next(), nums.next(), nums.next(), nums.next())
            && w > 0
            && h > 0
        {
            out.push((f64::from(x), f64::from(y), f64::from(w), f64::from(h)));
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn twips_i64_to_f64(value: i64) -> f64 {
    let clamped = i32::try_from(value.clamp(0, i64::from(i32::MAX))).unwrap_or(i32::MAX);
    f64::from(clamped)
}

#[cfg(target_os = "macos")]
fn ensure_macos_pdf_surface<'a>(
    active: &'a mut ActiveRealDocument,
    workspace: &mut EphemeralLokWorkspace,
) -> LokResult<&'a MacOsPdfSurface> {
    if active.macos_pdf_dirty || active.macos_pdf_surface.is_none() {
        let (pdf_path, pdf_uri) = workspace.allocate_work_target("render", "pdf")?;
        let calc_opts = if active.doc_type == LokDocumentType::Spreadsheet {
            Some(r#"{"SinglePageSheets":{"type":"boolean","value":true}}"#)
        } else {
            None
        };
        let save_res = active
            .doc
            .save_as_with_options(&pdf_uri, "pdf", calc_opts)
            .or_else(|_| active.doc.save_as(&pdf_uri, "pdf"));
        let bytes_res = save_res.and_then(|()| read_bounded_file_zeroizing(&pdf_path));
        // Security invariant: unconditionally zero-overwrite and unlink the
        // ephemeral PDF file BEFORE parsing into memory or returning any error.
        let _ = workspace.scrub_and_remove_file(&pdf_path);
        let pdf_bytes = bytes_res?;
        let surface = MacOsPdfSurface::from_pdf_bytes(pdf_bytes)?;
        active.macos_pdf_surface = Some(surface);
        active.macos_pdf_dirty = false;
    }

    active.macos_pdf_surface.as_ref().ok_or_else(|| {
        LokError::EngineFailure("macOS PDF tile surface cache unexpectedly empty".to_owned())
    })
}

#[cfg(target_os = "macos")]
fn render_macos_pdf_tile(
    active: &mut ActiveRealDocument,
    workspace: &mut EphemeralLokWorkspace,
    buffer: &mut [u8],
    part: i32,
    viewport: PdfTileViewport,
) -> LokResult<()> {
    let doc_type = active.doc_type;
    let page_rects_raw = if doc_type == LokDocumentType::Text {
        active.doc.get_part_page_rectangles()
    } else {
        None
    };
    let doc_size = active.doc.get_document_size().unwrap_or((12_240, 15_840));
    let surface = ensure_macos_pdf_surface(active, workspace)?;
    let page_count = surface.page_count();

    let (backdrop_rgb, draw_page_border, placements) = match doc_type {
        LokDocumentType::Text => {
            let parsed = page_rects_raw
                .as_deref()
                .map(parse_page_rectangles_twips)
                .unwrap_or_default();
            let mut list = Vec::new();
            if !parsed.is_empty() {
                for (page_idx, (left, top, width, height)) in parsed.into_iter().enumerate() {
                    if page_idx >= page_count {
                        break;
                    }
                    list.push(PdfPagePlacement {
                        page_index: page_idx,
                        left_twips: left,
                        top_twips: top,
                        width_twips: width,
                        height_twips: height,
                    });
                }
            } else if page_count > 0 {
                let (width, height) = surface.page_size_twips(0).unwrap_or_else(|| {
                    (
                        twips_i64_to_f64(doc_size.0.max(1)),
                        twips_i64_to_f64(doc_size.1.max(1)),
                    )
                });
                list.push(PdfPagePlacement {
                    page_index: 0,
                    left_twips: 0.0,
                    top_twips: 0.0,
                    width_twips: width,
                    height_twips: height,
                });
            }
            // Writer page gutter backdrop (#dfdfde) with subtle page border.
            ((0.8745, 0.8745, 0.8706), true, list)
        }
        LokDocumentType::Presentation | LokDocumentType::Drawing => {
            let page_idx = usize::try_from(part.max(0)).unwrap_or(0);
            let mut list = Vec::new();
            if page_idx < page_count {
                let (width, height) = if doc_size.0 > 0 && doc_size.1 > 0 {
                    (twips_i64_to_f64(doc_size.0), twips_i64_to_f64(doc_size.1))
                } else {
                    surface
                        .page_size_twips(page_idx)
                        .unwrap_or((14_400.0, 10_800.0))
                };
                list.push(PdfPagePlacement {
                    page_index: page_idx,
                    left_twips: 0.0,
                    top_twips: 0.0,
                    width_twips: width,
                    height_twips: height,
                });
            }
            ((1.0, 1.0, 1.0), false, list)
        }
        LokDocumentType::Spreadsheet | LokDocumentType::Other => {
            let page_idx = usize::try_from(part.max(0)).unwrap_or(0);
            let mut list = Vec::new();
            if page_idx < page_count {
                let (width, height) = surface.page_size_twips(page_idx).unwrap_or_else(|| {
                    (
                        twips_i64_to_f64(doc_size.0.max(1)),
                        twips_i64_to_f64(doc_size.1.max(1)),
                    )
                });
                list.push(PdfPagePlacement {
                    page_index: page_idx,
                    left_twips: 0.0,
                    top_twips: 0.0,
                    width_twips: width,
                    height_twips: height,
                });
            }
            ((1.0, 1.0, 1.0), false, list)
        }
    };

    surface.render_tile_rgba(
        buffer,
        viewport,
        backdrop_rgb,
        &placements,
        draw_page_border,
    )
}

fn flush_if_dirty(active: &mut ActiveRealDocument) -> LokResult<()> {
    if active.dirty_async_events {
        let _ = active
            .doc
            .flush_pending_input_events(active.input_dispatch_event_seq, VCL_EVENT_FLUSH_TIMEOUT)?;
        active.dirty_async_events = false;
    }
    Ok(())
}

fn close_active_document_locked(guard: &mut OrderedRealLokState) {
    if let Some(active) = guard.active.take() {
        let scratch_path = active.open_scratch_path.clone();
        // Drop `LokDocument` strictly BEFORE scrubbing the open scratch file.
        drop(active);
        let _ = guard.workspace.scrub_and_remove_file(&scratch_path);
    }
}

fn read_bounded_file_zeroizing(path: &Path) -> LokResult<Zeroizing<Vec<u8>>> {
    let file = File::open(path)?;
    let cap_plus_one = u64::try_from(MAX_DOCUMENT_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = file.take(cap_plus_one);
    let mut bytes = Zeroizing::new(Vec::new());
    limited.read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Err(LokError::EngineFailure(
            "saved LibreOfficeKit output file was empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(LokError::Protocol(format!(
            "saved document exceeds maximum size of {MAX_DOCUMENT_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

fn collect_document_metadata(
    doc: &LokDocument,
    doc_type: LokDocumentType,
    active_part: i32,
) -> LokResult<DocumentMetadata> {
    let (width_twips, height_twips) = doc.get_document_size()?;
    let parts = collect_parts(doc)?;
    Ok(DocumentMetadata {
        doc_type,
        width_twips: width_twips.max(0),
        height_twips: height_twips.max(0),
        parts,
        active_part,
    })
}

fn collect_parts(doc: &LokDocument) -> LokResult<Vec<PartInfo>> {
    let raw_count = doc.get_parts()?;
    let count = usize::try_from(raw_count.max(1))
        .unwrap_or(1)
        .min(MAX_PARTS);
    let mut parts = Vec::with_capacity(count);
    for idx in 0..count {
        let part_i32 = i32::try_from(idx).unwrap_or(0);
        let name = doc
            .get_part_name(part_i32)
            .unwrap_or_else(|_| format!("Part {}", idx + 1));
        let hash = doc.get_part_hash(part_i32);
        parts.push(PartInfo {
            index: part_i32,
            name,
            hash,
        });
    }
    Ok(parts)
}

const fn map_lok_doc_type(raw: c_int) -> LokDocumentType {
    match raw {
        LOK_DOCTYPE_TEXT => LokDocumentType::Text,
        LOK_DOCTYPE_SPREADSHEET => LokDocumentType::Spreadsheet,
        LOK_DOCTYPE_PRESENTATION => LokDocumentType::Presentation,
        LOK_DOCTYPE_DRAWING => LokDocumentType::Drawing,
        _ => LokDocumentType::Other,
    }
}

/// Converts premultiplied `BGRA` pixels (`LOK_TILEMODE_BGRA`) in-place into
/// straight `RGBA` suitable for HTML `<canvas>` `putImageData`.
pub fn bgra_to_rgba_in_place(pixels: &mut [u8]) {
    for chunk in pixels.chunks_exact_mut(4) {
        let b = chunk[0];
        let g = chunk[1];
        let r = chunk[2];
        let a = chunk[3];

        if a == 0 {
            chunk[0] = 0;
            chunk[1] = 0;
            chunk[2] = 0;
            chunk[3] = 0;
        } else if a == 255 {
            chunk[0] = r;
            chunk[1] = g;
            chunk[2] = b;
            chunk[3] = 255;
        } else {
            let a_u16 = u16::from(a);
            let half = a_u16 / 2;
            let unpremul = |c: u8| -> u8 {
                let scaled = (u16::from(c) * 255 + half) / a_u16;
                u8::try_from(scaled.min(255)).unwrap_or(255)
            };
            chunk[0] = unpremul(r);
            chunk[1] = unpremul(g);
            chunk[2] = unpremul(b);
            chunk[3] = a;
        }
    }
}

/// Computes aspect-ratio-preserving preview pixel dimensions strictly bounded
/// by `(1..=max_width_px, 1..=max_height_px)`.
#[must_use]
pub fn compute_preview_dimensions(
    doc_width_twips: i64,
    doc_height_twips: i64,
    max_width_px: u32,
    max_height_px: u32,
) -> (u32, u32) {
    let w = u128::try_from(doc_width_twips.max(1)).unwrap_or(1);
    let h = u128::try_from(doc_height_twips.max(1)).unwrap_or(1);
    let mw = u128::from(max_width_px.max(1));
    let mh = u128::from(max_height_px.max(1));

    // Compare aspect ratios without floating point:
    // if w / h >= mw / mh  <=>  w * mh >= mw * h  => width-constrained
    let (out_w, out_h) = if w.saturating_mul(mh) >= mw.saturating_mul(h) {
        let scaled_h = mw.saturating_mul(h) / w;
        (mw, scaled_h.clamp(1, mh))
    } else {
        let scaled_w = mh.saturating_mul(w) / h;
        (scaled_w.clamp(1, mw), mh)
    };

    (
        u32::try_from(out_w).unwrap_or(max_width_px).max(1),
        u32::try_from(out_h).unwrap_or(max_height_px).max(1),
    )
}

/// Parses a raw `LibreOfficeKit` callback payload into a typed [`LokCallbackEvent`].
///
/// Security: `LOK_CALLBACK_HYPERLINK_CLICKED` is unconditionally dropped
/// (returns `None`) so hyperlinks can never trigger external navigation.
pub(crate) fn parse_lok_callback(raw: &RawLokCallback) -> Option<LokCallbackEvent> {
    parse_lok_callback_parts(raw.n_type, raw.payload.as_str())
}

/// Pure parsing core for `LibreOfficeKit` callback `(n_type, payload)` tuples.
///
/// Supports both legacy `"x, y, w, h"` and `LibreOffice` 24.2 JSON
/// `{"rectangle":"x, y, w, h", ...}` cursor payloads.
#[must_use]
pub fn parse_lok_callback_parts(n_type: i32, payload: &str) -> Option<LokCallbackEvent> {
    // Fail closed: NEVER forward or act on external hyperlink click events.
    if n_type == LOK_CALLBACK_HYPERLINK_CLICKED {
        return None;
    }
    let trimmed = payload.trim();
    match n_type {
        LOK_CALLBACK_INVALIDATE_TILES => {
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("EMPTY") {
                return Some(LokCallbackEvent::InvalidateTiles {
                    part: None,
                    rect_twips: None,
                });
            }
            let nums: Vec<i64> = trimmed
                .split(',')
                .filter_map(|part| part.trim().parse::<i64>().ok())
                .collect();
            if nums.len() >= 4 {
                let part = nums.get(4).and_then(|&v| i32::try_from(v).ok());
                Some(LokCallbackEvent::InvalidateTiles {
                    part,
                    rect_twips: Some(TwipRect {
                        x: nums[0],
                        y: nums[1],
                        width: nums[2],
                        height: nums[3],
                    }),
                })
            } else {
                Some(LokCallbackEvent::InvalidateTiles {
                    part: None,
                    rect_twips: None,
                })
            }
        }
        LOK_CALLBACK_INVALIDATE_VISIBLE_CURSOR => {
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("EMPTY") {
                return Some(LokCallbackEvent::InvalidateVisibleCursor { rect_twips: None });
            }
            if trimmed.starts_with('{') {
                let rect = serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|v| {
                        v.get("rectangle")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .and_then(|s| parse_single_twip_rect(&s));
                return Some(LokCallbackEvent::InvalidateVisibleCursor { rect_twips: rect });
            }
            Some(LokCallbackEvent::InvalidateVisibleCursor {
                rect_twips: parse_single_twip_rect(trimmed),
            })
        }
        LOK_CALLBACK_TEXT_SELECTION => {
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("EMPTY") {
                return Some(LokCallbackEvent::TextSelection {
                    rects_twips: Vec::new(),
                });
            }
            let rects: Vec<TwipRect> = trimmed
                .split(';')
                .filter_map(parse_single_twip_rect)
                .take(MAX_SELECTION_RECTS)
                .collect();
            Some(LokCallbackEvent::TextSelection { rects_twips: rects })
        }
        LOK_CALLBACK_STATE_CHANGED => {
            let (cmd, val) = trimmed.split_once('=').unwrap_or((trimmed, ""));
            if cmd.is_empty() {
                return None;
            }
            Some(LokCallbackEvent::StateChanged {
                command: cmd.trim().to_owned(),
                value: val.trim().to_owned(),
            })
        }
        LOK_CALLBACK_DOCUMENT_SIZE_CHANGED => {
            let mut nums = trimmed
                .split(',')
                .filter_map(|p| p.trim().parse::<i64>().ok());
            let width_twips = nums.next()?;
            let height_twips = nums.next()?;
            Some(LokCallbackEvent::DocumentSizeChanged {
                width_twips: width_twips.max(0),
                height_twips: height_twips.max(0),
            })
        }
        LOK_CALLBACK_CELL_FORMULA => Some(LokCallbackEvent::CellFormula {
            formula: Zeroizing::new(payload.to_owned()),
        }),
        LOK_CALLBACK_CELL_ADDRESS => Some(LokCallbackEvent::CellAddress {
            address: trimmed.to_owned(),
        }),
        _ => None,
    }
}

fn parse_single_twip_rect(s: &str) -> Option<TwipRect> {
    let mut nums = s.split(',').filter_map(|p| p.trim().parse::<i64>().ok());
    Some(TwipRect {
        x: nums.next()?,
        y: nums.next()?,
        width: nums.next()?,
        height: nums.next()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgra_to_rgba_swaps_channels_and_unpremultiplies_translucent_pixels() {
        let mut buf = vec![
            10, 20, 30, 255, // opaque BGRA(10,20,30,255) -> RGBA(30,20,10,255)
            0, 64, 128, 128, // premultiplied 50% alpha -> R~255, G~128, B=0, A=128
            99, 88, 77, 0, // fully transparent -> 0,0,0,0
        ];
        bgra_to_rgba_in_place(&mut buf);
        assert_eq!(&buf[0..4], &[30, 20, 10, 255]);
        assert_eq!(buf[4], 255);
        assert!((127..=128).contains(&buf[5]));
        assert_eq!(buf[6], 0);
        assert_eq!(buf[7], 128);
        assert_eq!(&buf[8..12], &[0, 0, 0, 0]);
    }

    #[test]
    fn compute_preview_dimensions_preserves_aspect_ratio() {
        // 16:9 presentation inside 320x320 box -> 320x180
        assert_eq!(
            compute_preview_dimensions(16000, 9000, 320, 320),
            (320, 180)
        );
        // Portrait page inside 300x300 box -> 225x300
        assert_eq!(
            compute_preview_dimensions(9000, 12000, 300, 300),
            (225, 300)
        );
    }

    #[test]
    fn callback_parser_handles_legacy_json_and_drops_hyperlinks() {
        assert_eq!(
            parse_lok_callback_parts(LOK_CALLBACK_INVALIDATE_TILES, "10, 20, 300, 400, 2"),
            Some(LokCallbackEvent::InvalidateTiles {
                part: Some(2),
                rect_twips: Some(TwipRect {
                    x: 10,
                    y: 20,
                    width: 300,
                    height: 400,
                }),
            })
        );

        assert_eq!(
            parse_lok_callback_parts(
                LOK_CALLBACK_INVALIDATE_VISIBLE_CURSOR,
                r#"{"viewId":"0","rectangle":"1440, 2880, 15, 240","mispelledWord":0}"#
            ),
            Some(LokCallbackEvent::InvalidateVisibleCursor {
                rect_twips: Some(TwipRect {
                    x: 1440,
                    y: 2880,
                    width: 15,
                    height: 240,
                }),
            })
        );

        assert_eq!(
            parse_lok_callback_parts(LOK_CALLBACK_STATE_CHANGED, ".uno:Bold=true"),
            Some(LokCallbackEvent::StateChanged {
                command: ".uno:Bold".to_owned(),
                value: "true".to_owned(),
            })
        );

        assert_eq!(
            parse_lok_callback_parts(LOK_CALLBACK_CELL_ADDRESS, "A3"),
            Some(LokCallbackEvent::CellAddress {
                address: "A3".to_owned(),
            })
        );

        assert_eq!(
            parse_lok_callback_parts(LOK_CALLBACK_CELL_FORMULA, "=SUM(A1:A2)"),
            Some(LokCallbackEvent::CellFormula {
                formula: Zeroizing::new("=SUM(A1:A2)".to_owned()),
            })
        );

        assert_eq!(
            parse_lok_callback_parts(LOK_CALLBACK_HYPERLINK_CLICKED, "https://evil.example"),
            None
        );
    }

    #[test]
    fn parse_page_rectangles_twips_handles_single_multi_and_malformed_entries() {
        assert_eq!(
            parse_page_rectangles_twips("284, 284, 12240, 15840"),
            vec![(284.0, 284.0, 12_240.0, 15_840.0)]
        );
        assert_eq!(
            parse_page_rectangles_twips(
                "284, 284, 12240, 15840; 284, 16408, 12240, 15840; bad; 0,0,0,100; "
            ),
            vec![
                (284.0, 284.0, 12_240.0, 15_840.0),
                (284.0, 16_408.0, 12_240.0, 15_840.0),
            ]
        );
        assert_eq!(parse_page_rectangles_twips(""), Vec::new());
    }
}
