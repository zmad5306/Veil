//! Framed IPC worker event loop serving any [`LokEngine`] over `stdin`/`stdout`
//! or `veil-sandbox::MemoryPipeChannel`.

use core::fmt;
use std::io::{Read, Write};

use veil_sandbox::{
    IPC_FLAG_END_OF_STREAM, MemoryPipeChannel, SandboxError, read_frame_from_reader,
    write_frame_to_writer,
};

use crate::engine::{LokEngine, MouseEventParams, RenderTileParams};
use crate::error::{LokError, LokResult};
use crate::protocol::{
    LOK_IPC_MAX_FRAME_BYTES, RequestEnvelope, ResponseEnvelope, WorkerErrorCode, WorkerMessage,
    WorkerRequest, WorkerResponse, decode_request_frame, encode_worker_message_frame,
};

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
    /// `1..=LOK_IPC_MAX_FRAME_BYTES`).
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
                    let resp = WorkerMessage::Response(ResponseEnvelope {
                        request_id: 0,
                        response: WorkerResponse::Error {
                            code: WorkerErrorCode::Protocol,
                            message: err.to_string(),
                        },
                    });
                    let out_frame = encode_worker_message_frame(&resp, self.max_frame_bytes)?;
                    write_frame_to_writer(writer, &out_frame, self.max_frame_bytes)?;
                    continue;
                }
            };

            let (response, should_shutdown) = self.dispatch(envelope);

            // Emit any pending async callback events before the correlated response
            // so the host receives state updates promptly alongside acks.
            for event in self.engine.drain_events() {
                let ev_frame = encode_worker_message_frame(
                    &WorkerMessage::Event(event),
                    self.max_frame_bytes,
                )?;
                write_frame_to_writer(writer, &ev_frame, self.max_frame_bytes)?;
            }

            let resp_frame = encode_worker_message_frame(
                &WorkerMessage::Response(response),
                self.max_frame_bytes,
            )?;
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
                    let resp = WorkerMessage::Response(ResponseEnvelope {
                        request_id: 0,
                        response: WorkerResponse::Error {
                            code: WorkerErrorCode::Protocol,
                            message: err.to_string(),
                        },
                    });
                    let out_frame = encode_worker_message_frame(&resp, self.max_frame_bytes)?;
                    channel.send_frame(&out_frame)?;
                    continue;
                }
            };

            let (response, should_shutdown) = self.dispatch(envelope);

            for event in self.engine.drain_events() {
                let ev_frame = encode_worker_message_frame(
                    &WorkerMessage::Event(event),
                    self.max_frame_bytes,
                )?;
                channel.send_frame(&ev_frame)?;
            }

            let resp_frame = encode_worker_message_frame(
                &WorkerMessage::Response(response),
                self.max_frame_bytes,
            )?;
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
                message: err.to_string(),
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
