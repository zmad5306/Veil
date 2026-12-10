//! Framed IPC worker event loop serving any [`LokEngine`] over `stdin`/`stdout`
//! or `veil-sandbox::MemoryPipeChannel`.

use core::fmt;
use std::io::{Read, Write};

use veil_sandbox::{
    IPC_FLAG_END_OF_STREAM, IpcFrame, MemoryPipeChannel, SandboxError, read_frame_from_reader,
    write_frame_to_writer,
};
use zeroize::Zeroizing;

use crate::engine::{LokEngine, MouseEventParams, RenderTileParams};
use crate::error::{LokError, LokResult};
use crate::protocol::{
    LOK_IPC_MAX_FRAME_BYTES, LokCallbackEvent, MAX_JSON_META_BYTES, MAX_SELECTION_RECTS, PartInfo,
    RequestEnvelope, ResponseEnvelope, WorkerErrorCode, WorkerMessage, WorkerRequest,
    WorkerResponse, decode_request_frame, encode_worker_message_frame,
};

/// Maximum UTF-8 byte length for serialized `WorkerResponse::Error::message`.
const MAX_ERROR_MESSAGE_BYTES: usize = 512;

/// Single-threaded request/response & callback-flushing server loop for a
/// [`LokEngine`].
pub struct WorkerLoop<E: LokEngine> {
    engine: E,
    max_frame_bytes: usize,
}

impl<E: LokEngine + fmt::Debug> fmt::Debug for WorkerLoop<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerLoop")
            .field("engine", &self.engine)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish()
    }
}

impl<E: LokEngine> WorkerLoop<E> {
    /// Constructs a new worker loop capped at `max_frame_bytes` (clamped to
    /// `1024..=LOK_IPC_MAX_FRAME_BYTES`).
    #[must_use]
    pub fn new(engine: E, max_frame_bytes: usize) -> Self {
        let clamped = max_frame_bytes.clamp(1024, LOK_IPC_MAX_FRAME_BYTES);
        Self {
            engine,
            max_frame_bytes: clamped,
        }
    }

    /// Runs the framed worker loop over blocking `reader`/`writer` streams
    /// (typically `std::io::stdin()` and the duplicated private IPC `stdout`
    /// handle) until `Shutdown`, `IPC_FLAG_END_OF_STREAM`, or clean EOF.
    pub fn run_stdio<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> LokResult<()> {
        loop {
            let frame = match read_frame_from_reader(reader, self.max_frame_bytes) {
                Ok(frame) => frame,
                Err(SandboxError::IpcClosed) => {
                    let _ = self.engine.shutdown();
                    return Ok(());
                }
                Err(err) => {
                    let _ = self.engine.shutdown();
                    return Err(LokError::Sandbox(err));
                }
            };

            if (frame.flags() & IPC_FLAG_END_OF_STREAM) != 0 {
                let _ = self.engine.shutdown();
                return Ok(());
            }

            let envelope = match decode_request_frame(&frame) {
                Ok(env) => env,
                Err(err) => {
                    let resp = ResponseEnvelope {
                        request_id: 0,
                        response: WorkerResponse::Error {
                            code: WorkerErrorCode::Protocol,
                            message: sanitize_worker_error_message(&err),
                        },
                    };
                    let out_frame = encode_response_frame_resilient(resp, self.max_frame_bytes)?;
                    write_frame_to_writer(writer, &out_frame, self.max_frame_bytes)?;
                    continue;
                }
            };

            let (response, should_shutdown) = self.dispatch(envelope);

            // Emit any pending async callback events before the correlated response
            // so the host receives state updates promptly alongside acks.
            for event in self.engine.drain_events() {
                if let Some(ev_frame) = encode_event_frame_resilient(event, self.max_frame_bytes) {
                    write_frame_to_writer(writer, &ev_frame, self.max_frame_bytes)?;
                }
            }

            let resp_frame = encode_response_frame_resilient(response, self.max_frame_bytes)?;
            write_frame_to_writer(writer, &resp_frame, self.max_frame_bytes)?;

            if should_shutdown {
                return Ok(());
            }
        }
    }

    /// Runs the framed worker loop directly over a [`MemoryPipeChannel`]
    /// (ideal for in-process `MemoryPipePair::new_os_pair` integration tests).
    pub fn run_channel(&mut self, channel: &mut MemoryPipeChannel) -> LokResult<()> {
        loop {
            let frame = match channel.recv_frame() {
                Ok(frame) => frame,
                Err(SandboxError::IpcClosed) => {
                    let _ = self.engine.shutdown();
                    return Ok(());
                }
                Err(err) => {
                    let _ = self.engine.shutdown();
                    return Err(LokError::Sandbox(err));
                }
            };

            if (frame.flags() & IPC_FLAG_END_OF_STREAM) != 0 {
                let _ = self.engine.shutdown();
                return Ok(());
            }

            let envelope = match decode_request_frame(&frame) {
                Ok(env) => env,
                Err(err) => {
                    let resp = ResponseEnvelope {
                        request_id: 0,
                        response: WorkerResponse::Error {
                            code: WorkerErrorCode::Protocol,
                            message: sanitize_worker_error_message(&err),
                        },
                    };
                    let out_frame = encode_response_frame_resilient(resp, self.max_frame_bytes)?;
                    channel.send_frame(&out_frame)?;
                    continue;
                }
            };

            let (response, should_shutdown) = self.dispatch(envelope);

            for event in self.engine.drain_events() {
                if let Some(ev_frame) = encode_event_frame_resilient(event, self.max_frame_bytes) {
                    channel.send_frame(&ev_frame)?;
                }
            }

            let resp_frame = encode_response_frame_resilient(response, self.max_frame_bytes)?;
            channel.send_frame(&resp_frame)?;

            if should_shutdown {
                return Ok(());
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch(&mut self, envelope: RequestEnvelope) -> (ResponseEnvelope, bool) {
        let request_id = envelope.request_id;
        let mut shutdown = false;

        let result: LokResult<WorkerResponse> = match envelope.request {
            WorkerRequest::OpenDocument { format, bytes } => self
                .engine
                .open_document(format, bytes.as_slice())
                .map(WorkerResponse::DocumentMetadata),
            WorkerRequest::RenderTile {
                part,
                canvas_width_px,
                canvas_height_px,
                tile_pos_x_twips,
                tile_pos_y_twips,
                tile_width_twips,
                tile_height_twips,
            } => self
                .engine
                .render_tile(RenderTileParams {
                    part,
                    canvas_width_px,
                    canvas_height_px,
                    tile_pos_x_twips,
                    tile_pos_y_twips,
                    tile_width_twips,
                    tile_height_twips,
                })
                .map(WorkerResponse::Tile),
            WorkerRequest::RenderPartPreview {
                part,
                max_width_px,
                max_height_px,
            } => self
                .engine
                .render_part_preview(part, max_width_px, max_height_px)
                .map(WorkerResponse::Tile),
            WorkerRequest::PostKeyEvent {
                event_type,
                char_code,
                key_code,
            } => self
                .engine
                .post_key_event(event_type, char_code, key_code)
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::PostMouseEvent {
                event_type,
                x_twips,
                y_twips,
                count,
                buttons,
                modifier,
            } => self
                .engine
                .post_mouse_event(MouseEventParams {
                    event_type,
                    x_twips,
                    y_twips,
                    count,
                    buttons,
                    modifier,
                })
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::PostUnoCommand {
                command,
                arguments_json,
            } => self
                .engine
                .post_uno_command(&command, arguments_json.as_deref().map(String::as_str))
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::GetCommandValues { command } => self
                .engine
                .get_command_values(&command)
                .map(|json| WorkerResponse::CommandValues { json }),
            WorkerRequest::SetPart { part } => self
                .engine
                .set_part(part)
                .map(WorkerResponse::DocumentMetadata),
            WorkerRequest::GetParts => self
                .engine
                .get_parts()
                .map(|(parts, active_part)| WorkerResponse::Parts { parts, active_part }),
            WorkerRequest::SetClientZoom {
                tile_pixel_width,
                tile_pixel_height,
                tile_twip_width,
                tile_twip_height,
            } => self
                .engine
                .set_client_zoom(
                    tile_pixel_width,
                    tile_pixel_height,
                    tile_twip_width,
                    tile_twip_height,
                )
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::SelectText {
                selection_type,
                x_twips,
                y_twips,
            } => self
                .engine
                .select_text(selection_type, x_twips, y_twips)
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::ResetSelection => {
                self.engine.reset_selection().map(|()| WorkerResponse::Ack)
            }
            WorkerRequest::SetCellFormula {
                cell_address,
                formula,
            } => self
                .engine
                .set_cell_formula(cell_address.as_deref(), formula.as_str())
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::SaveDocument { target_format } => self
                .engine
                .save_document(target_format)
                .map(|bytes| WorkerResponse::SavedDocumentBytes { bytes }),
            WorkerRequest::PollEvents => self
                .engine
                .flush_pending_events()
                .map(|()| WorkerResponse::Ack),
            WorkerRequest::CloseDocument => {
                self.engine.close_document().map(|()| WorkerResponse::Ack)
            }
            WorkerRequest::Shutdown => {
                shutdown = true;
                self.engine.shutdown().map(|()| WorkerResponse::Ack)
            }
        };

        let response = match result {
            Ok(resp) => resp,
            Err(err) => WorkerResponse::Error {
                code: WorkerErrorCode::from_lok_error(&err),
                message: sanitize_worker_error_message(&err),
            },
        };

        (
            ResponseEnvelope {
                request_id,
                response,
            },
            shutdown,
        )
    }
}

/// Returns a bounded, opaque diagnostic string for `WorkerResponse::Error` so
/// decrypted OOXML part names, XML element/attribute tokens, scratch paths, and
/// raw native C++ `LibreOfficeKit::getError()` strings never cross IPC.
fn sanitize_worker_error_message(err: &LokError) -> String {
    let fixed = match err {
        LokError::UnoCommandRejected(_) => "UNO command rejected by worker security policy",
        LokError::InvalidArgument(_) | LokError::InvalidPath(_) => {
            "worker rejected invalid document or request argument"
        }
        LokError::NoDocumentOpen => "no document is currently open in worker",
        LokError::Protocol(_) => "worker IPC protocol violation",
        LokError::RuntimeUnavailable(_)
        | LokError::LibraryLoad(_)
        | LokError::UnsupportedApi(_) => "LibreOfficeKit runtime unavailable in worker",
        LokError::InitializationFailed(_) => "LibreOfficeKit worker initialization failed",
        LokError::EngineFailure(_) | LokError::Sandbox(_) | LokError::Io(_) => {
            "LibreOfficeKit engine operation failed"
        }
    };
    truncate_utf8_to_max_bytes(fixed, MAX_ERROR_MESSAGE_BYTES)
}

/// Truncates `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
fn truncate_utf8_to_max_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Encodes a [`ResponseEnvelope`] into an [`IpcFrame`], falling back to a bounded
/// correlated [`WorkerResponse::Error`] if the response payload (e.g. oversized
/// `CommandValues` or `Parts` JSON after escaping) exceeds frame metadata bounds.
fn encode_response_frame_resilient(
    response: ResponseEnvelope,
    max_frame_bytes: usize,
) -> LokResult<IpcFrame> {
    let request_id = response.request_id;
    match encode_worker_message_frame(&WorkerMessage::Response(response), max_frame_bytes) {
        Ok(frame) => Ok(frame),
        Err(err) => {
            let fallback = WorkerMessage::Response(ResponseEnvelope {
                request_id,
                response: WorkerResponse::Error {
                    code: WorkerErrorCode::from_lok_error(&err),
                    message: sanitize_worker_error_message(&err),
                },
            });
            encode_worker_message_frame(&fallback, max_frame_bytes)
        }
    }
}

/// Encodes an async [`LokCallbackEvent`] into an [`IpcFrame`]. If the serialized
/// JSON metadata exceeds `MAX_JSON_META_BYTES` or `max_frame_bytes` (for example
/// due to worst-case 6x JSON control-character escaping or oversized `PartsChanged`),
/// safely truncates the event on valid UTF-8 boundaries and retries rather than
/// aborting the worker loop.
fn encode_event_frame_resilient(
    event: LokCallbackEvent,
    max_frame_bytes: usize,
) -> Option<IpcFrame> {
    let msg = WorkerMessage::Event(event);
    if let Ok(frame) = encode_worker_message_frame(&msg, max_frame_bytes) {
        return Some(frame);
    }

    let WorkerMessage::Event(original) = msg else {
        return None;
    };

    let meta_cap = max_frame_bytes.min(MAX_JSON_META_BYTES).saturating_sub(256);
    let mut budget = (meta_cap / 6).max(32);

    for _ in 0..10 {
        let truncated = truncate_event_to_budget(&original, budget);
        if let Ok(frame) =
            encode_worker_message_frame(&WorkerMessage::Event(truncated), max_frame_bytes)
        {
            return Some(frame);
        }
        if budget <= 16 {
            break;
        }
        budget /= 2;
    }

    None
}

fn truncate_event_to_budget(event: &LokCallbackEvent, budget: usize) -> LokCallbackEvent {
    match event {
        LokCallbackEvent::CellFormula { formula } => LokCallbackEvent::CellFormula {
            formula: Zeroizing::new(truncate_utf8_to_max_bytes(formula.as_str(), budget)),
        },
        LokCallbackEvent::StateChanged { command, value } => {
            let cmd_cap = budget.min(256);
            let val_cap = budget.saturating_sub(cmd_cap / 2).max(16);
            LokCallbackEvent::StateChanged {
                command: truncate_utf8_to_max_bytes(command, cmd_cap),
                value: truncate_utf8_to_max_bytes(value, val_cap),
            }
        }
        LokCallbackEvent::CellAddress { address } => LokCallbackEvent::CellAddress {
            address: truncate_utf8_to_max_bytes(address, budget.min(256)),
        },
        LokCallbackEvent::TextSelection { rects_twips } => {
            let max_rects = (budget / 32).min(MAX_SELECTION_RECTS);
            LokCallbackEvent::TextSelection {
                rects_twips: rects_twips.iter().take(max_rects).copied().collect(),
            }
        }
        LokCallbackEvent::PartsChanged { parts, active_part } => {
            let name_cap = budget.min(64);
            let max_parts = (budget / 64).max(1).min(parts.len());
            let mut trimmed: Vec<PartInfo> = parts
                .iter()
                .take(max_parts)
                .map(|part| PartInfo {
                    index: part.index,
                    name: truncate_utf8_to_max_bytes(&part.name, name_cap),
                    hash: part
                        .hash
                        .as_deref()
                        .map(|h| truncate_utf8_to_max_bytes(h, 64)),
                })
                .collect();
            if !trimmed.iter().any(|p| p.index == *active_part)
                && let Some(active) = parts.iter().find(|p| p.index == *active_part)
                && let Some(last) = trimmed.last_mut()
            {
                *last = PartInfo {
                    index: active.index,
                    name: truncate_utf8_to_max_bytes(&active.name, name_cap),
                    hash: active
                        .hash
                        .as_deref()
                        .map(|h| truncate_utf8_to_max_bytes(h, 64)),
                };
            }
            LokCallbackEvent::PartsChanged {
                parts: trimmed,
                active_part: *active_part,
            }
        }
        LokCallbackEvent::InvalidateTiles { part, rect_twips } => {
            LokCallbackEvent::InvalidateTiles {
                part: *part,
                rect_twips: *rect_twips,
            }
        }
        LokCallbackEvent::InvalidateVisibleCursor { rect_twips } => {
            LokCallbackEvent::InvalidateVisibleCursor {
                rect_twips: *rect_twips,
            }
        }
        LokCallbackEvent::DocumentSizeChanged {
            width_twips,
            height_twips,
        } => LokCallbackEvent::DocumentSizeChanged {
            width_twips: *width_twips,
            height_twips: *height_twips,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use veil_sandbox::{MemoryPipeConfig, MemoryPipePair};

    use super::*;
    use crate::protocol::{
        DocumentMetadata, LokDocumentFormat, LokDocumentType, LokKeyEventType,
        LokTextSelectionType, TileRgba, decode_worker_message_frame, encode_request_frame,
    };

    struct OversizedPayloadEngine {
        pending_events: Vec<LokCallbackEvent>,
        oversized_command_values: bool,
        oversized_parts: bool,
    }

    impl OversizedPayloadEngine {
        fn new() -> Self {
            Self {
                pending_events: Vec::new(),
                oversized_command_values: false,
                oversized_parts: false,
            }
        }
    }

    impl LokEngine for OversizedPayloadEngine {
        fn open_document(
            &mut self,
            _format: LokDocumentFormat,
            _bytes: &[u8],
        ) -> LokResult<DocumentMetadata> {
            Ok(DocumentMetadata {
                doc_type: LokDocumentType::Spreadsheet,
                width_twips: 1000,
                height_twips: 1000,
                parts: vec![PartInfo {
                    index: 0,
                    name: "Sheet1".to_owned(),
                    hash: None,
                }],
                active_part: 0,
            })
        }

        fn render_tile(&mut self, _params: RenderTileParams) -> LokResult<TileRgba> {
            Ok(TileRgba {
                width: 1,
                height: 1,
                rgba_bytes: Zeroizing::new(vec![0, 0, 0, 255]),
            })
        }

        fn render_part_preview(
            &mut self,
            _part: i32,
            _max_width_px: u32,
            _max_height_px: u32,
        ) -> LokResult<TileRgba> {
            Ok(TileRgba {
                width: 1,
                height: 1,
                rgba_bytes: Zeroizing::new(vec![0, 0, 0, 255]),
            })
        }

        fn post_key_event(
            &mut self,
            _event_type: LokKeyEventType,
            _char_code: i32,
            _key_code: i32,
        ) -> LokResult<()> {
            Ok(())
        }

        fn post_mouse_event(&mut self, _params: MouseEventParams) -> LokResult<()> {
            Ok(())
        }

        fn post_uno_command(
            &mut self,
            _command: &str,
            _arguments_json: Option<&str>,
        ) -> LokResult<()> {
            Ok(())
        }

        fn get_command_values(&mut self, _command: &str) -> LokResult<Zeroizing<String>> {
            if self.oversized_command_values {
                // 60 KiB of ASCII control chars expands to 360 KiB after JSON `\u00xx` escaping
                // (> MAX_JSON_META_BYTES = 256 KiB).
                Ok(Zeroizing::new("\x01".repeat(60 * 1024)))
            } else {
                Ok(Zeroizing::new("{\"ok\":true}".to_owned()))
            }
        }

        fn set_part(&mut self, _part: i32) -> LokResult<DocumentMetadata> {
            self.open_document(LokDocumentFormat::Xlsx, b"")
        }

        fn get_parts(&mut self) -> LokResult<(Vec<PartInfo>, i32)> {
            if self.oversized_parts {
                let parts = (0..256)
                    .map(|idx| PartInfo {
                        index: idx,
                        name: "S".repeat(2048),
                        hash: None,
                    })
                    .collect();
                Ok((parts, 0))
            } else {
                Ok((
                    vec![PartInfo {
                        index: 0,
                        name: "Sheet1".to_owned(),
                        hash: None,
                    }],
                    0,
                ))
            }
        }

        fn set_client_zoom(&mut self, _: i32, _: i32, _: i32, _: i32) -> LokResult<()> {
            Ok(())
        }

        fn select_text(&mut self, _: LokTextSelectionType, _: i32, _: i32) -> LokResult<()> {
            Ok(())
        }

        fn reset_selection(&mut self) -> LokResult<()> {
            Ok(())
        }

        fn set_cell_formula(&mut self, _: Option<&str>, _: &str) -> LokResult<()> {
            Ok(())
        }

        fn save_document(&mut self, _: LokDocumentFormat) -> LokResult<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(b"PK".to_vec()))
        }

        fn close_document(&mut self) -> LokResult<()> {
            Ok(())
        }

        fn drain_events(&mut self) -> Vec<LokCallbackEvent> {
            std::mem::take(&mut self.pending_events)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn worker_loop_survives_oversized_callbacks_and_responses_and_stays_responsive()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = OversizedPayloadEngine::new();
        // 1. Oversized CellFormula with multi-byte UTF-8 + 6x-expanding control chars
        let mut huge_formula = "é😀".repeat(20_000);
        huge_formula.push_str(&"\x02".repeat(60_000));
        engine.pending_events.push(LokCallbackEvent::CellFormula {
            formula: Zeroizing::new(huge_formula),
        });
        // 2. Oversized PartsChanged callback (> 256 KiB JSON)
        let huge_parts: Vec<PartInfo> = (0..300)
            .map(|idx| PartInfo {
                index: idx,
                name: format!("Sheet-{idx}-{}", "x".repeat(1500)),
                hash: None,
            })
            .collect();
        engine.pending_events.push(LokCallbackEvent::PartsChanged {
            parts: huge_parts,
            active_part: 250,
        });
        engine.oversized_command_values = true;
        engine.oversized_parts = true;

        let pair = MemoryPipePair::new_os_pair(MemoryPipeConfig {
            max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
            ..MemoryPipeConfig::default()
        })?;
        let MemoryPipePair {
            mut parent,
            mut child,
        } = pair;

        let handle = std::thread::spawn(move || {
            let mut worker = WorkerLoop::new(engine, LOK_IPC_MAX_FRAME_BYTES);
            worker.run_channel(&mut child)
        });

        // Request 1: PollEvents triggers draining the two oversized callbacks, then returns Ack.
        let req1 = encode_request_frame(
            &RequestEnvelope {
                request_id: 1,
                request: WorkerRequest::PollEvents,
            },
            LOK_IPC_MAX_FRAME_BYTES,
        )?;
        parent.send_frame(&req1)?;

        let mut saw_formula_event = false;
        let mut saw_parts_event = false;
        let mut saw_ack_1 = false;
        for _ in 0..4 {
            let frame = parent.recv_frame()?;
            match decode_worker_message_frame(&frame)? {
                WorkerMessage::Event(LokCallbackEvent::CellFormula { formula }) => {
                    assert_ne!(formula.len(), 0);
                    saw_formula_event = true;
                }
                WorkerMessage::Event(LokCallbackEvent::PartsChanged { parts, active_part }) => {
                    assert_ne!(parts.len(), 0);
                    assert_eq!(active_part, 250);
                    assert!(parts.iter().any(|p| p.index == 250));
                    saw_parts_event = true;
                }
                WorkerMessage::Response(env) if env.request_id == 1 => {
                    assert_eq!(env.response, WorkerResponse::Ack);
                    saw_ack_1 = true;
                    break;
                }
                other => return Err(format!("unexpected message: {other:?}").into()),
            }
        }
        assert!(saw_formula_event && saw_parts_event && saw_ack_1);

        // Request 2: Oversized GetCommandValues returns correlated Protocol Error (worker stays alive!).
        let req2 = encode_request_frame(
            &RequestEnvelope {
                request_id: 2,
                request: WorkerRequest::GetCommandValues {
                    command: ".uno:CharFontName".to_owned(),
                },
            },
            LOK_IPC_MAX_FRAME_BYTES,
        )?;
        parent.send_frame(&req2)?;
        let resp2 = decode_worker_message_frame(&parent.recv_frame()?)?;
        assert!(
            matches!(
                resp2,
                WorkerMessage::Response(ResponseEnvelope {
                    request_id: 2,
                    response: WorkerResponse::Error {
                        code: WorkerErrorCode::Protocol,
                        ..
                    }
                })
            ),
            "expected correlated Protocol error for oversized CommandValues, got {resp2:?}"
        );

        // Request 3: Oversized GetParts returns correlated Protocol Error (worker stays alive!).
        let req3 = encode_request_frame(
            &RequestEnvelope {
                request_id: 3,
                request: WorkerRequest::GetParts,
            },
            LOK_IPC_MAX_FRAME_BYTES,
        )?;
        parent.send_frame(&req3)?;
        let resp3 = decode_worker_message_frame(&parent.recv_frame()?)?;
        assert!(
            matches!(
                resp3,
                WorkerMessage::Response(ResponseEnvelope {
                    request_id: 3,
                    response: WorkerResponse::Error {
                        code: WorkerErrorCode::Protocol,
                        ..
                    }
                })
            ),
            "expected correlated Protocol error for oversized Parts, got {resp3:?}"
        );

        // Request 4: Worker is STILL healthy and cleanly responds to Shutdown!
        let req4 = encode_request_frame(
            &RequestEnvelope {
                request_id: 4,
                request: WorkerRequest::Shutdown,
            },
            LOK_IPC_MAX_FRAME_BYTES,
        )?;
        parent.send_frame(&req4)?;
        let resp4 = decode_worker_message_frame(&parent.recv_frame()?)?;
        assert_eq!(
            resp4,
            WorkerMessage::Response(ResponseEnvelope {
                request_id: 4,
                response: WorkerResponse::Ack,
            })
        );

        let worker_res = handle
            .join()
            .map_err(|_| "worker thread panicked".to_owned())?;
        assert!(
            worker_res.is_ok(),
            "worker loop must exit cleanly: {worker_res:?}"
        );
        Ok(())
    }

    #[test]
    fn run_stdio_survives_oversized_response_and_processes_follow_up_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = OversizedPayloadEngine::new();
        engine.oversized_command_values = true;

        let mut input_bytes = Vec::new();
        for req in [
            RequestEnvelope {
                request_id: 10,
                request: WorkerRequest::GetCommandValues {
                    command: ".uno:CharFontName".to_owned(),
                },
            },
            RequestEnvelope {
                request_id: 11,
                request: WorkerRequest::Shutdown,
            },
        ] {
            let frame = encode_request_frame(&req, LOK_IPC_MAX_FRAME_BYTES)?;
            write_frame_to_writer(&mut input_bytes, &frame, LOK_IPC_MAX_FRAME_BYTES)?;
        }

        let mut reader = Cursor::new(input_bytes);
        let mut output_bytes = Vec::new();
        let mut worker = WorkerLoop::new(engine, LOK_IPC_MAX_FRAME_BYTES);
        worker.run_stdio(&mut reader, &mut output_bytes)?;

        let mut out_cursor = Cursor::new(output_bytes);
        let f1 = read_frame_from_reader(&mut out_cursor, LOK_IPC_MAX_FRAME_BYTES)?;
        let m1 = decode_worker_message_frame(&f1)?;
        assert!(matches!(
            m1,
            WorkerMessage::Response(ResponseEnvelope {
                request_id: 10,
                response: WorkerResponse::Error {
                    code: WorkerErrorCode::Protocol,
                    ..
                }
            })
        ));

        let f2 = read_frame_from_reader(&mut out_cursor, LOK_IPC_MAX_FRAME_BYTES)?;
        let m2 = decode_worker_message_frame(&f2)?;
        assert_eq!(
            m2,
            WorkerMessage::Response(ResponseEnvelope {
                request_id: 11,
                response: WorkerResponse::Ack,
            })
        );
        Ok(())
    }
}
