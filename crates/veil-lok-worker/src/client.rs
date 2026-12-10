//! Host-side typed client speaking the `veil-lok-worker` binary protocol over
//! `veil-sandbox::MemoryPipeChannel` or a spawned `Box<dyn SandboxProcess>`
//! (designed for direct consumption by PR F `#97` `crates/veil-desktop/src/lok_bridge.rs`).

use core::fmt;
use std::collections::VecDeque;

use veil_sandbox::{MemoryPipeChannel, SandboxExitStatus, SandboxPolicy, SandboxProcess};
use zeroize::Zeroizing;

use crate::engine::{MouseEventParams, RenderTileParams};
use crate::error::{LokError, LokResult};
use crate::protocol::{
    DocumentMetadata, LOK_IPC_MAX_FRAME_BYTES, LokCallbackEvent, LokDocumentFormat,
    LokKeyEventType, LokTextSelectionType, PartInfo, RequestEnvelope, TileRgba, WorkerErrorCode,
    WorkerMessage, WorkerRequest, WorkerResponse, decode_worker_message_frame,
    encode_request_frame,
};
use crate::uno_guard::{
    validate_cell_address, validate_command_values_query, validate_uno_command,
};

/// Maximum interleaved async event frames buffered while awaiting a single
/// correlated response before failing closed.
const MAX_INTERLEAVED_EVENTS_PER_CALL: usize = 8192;

/// Maximum cumulative decoded bytes across interleaved async event frames
/// received while awaiting a single correlated response before failing closed.
const MAX_INTERLEAVED_EVENT_BYTES_PER_CALL: usize = 8 * 1024 * 1024;

/// Maximum total asynchronous [`LokCallbackEvent`] items retained inside
/// [`LokWorkerClient`] across calls before evicting the oldest event.
pub const MAX_PENDING_CLIENT_EVENTS: usize = 8192;

/// Maximum cumulative decoded bytes retained across pending asynchronous
/// [`LokCallbackEvent`] items inside [`LokWorkerClient`].
pub const MAX_PENDING_CLIENT_EVENT_BYTES: usize = 4 * 1024 * 1024;

/// Returns a hardened [`SandboxPolicy`] sized for `veil-lok-worker` (32 MiB
/// IPC frame cap, network disabled, clipboard disabled, swap disabled).
#[must_use]
pub fn lok_default_sandbox_policy() -> SandboxPolicy {
    let mut policy = SandboxPolicy::hardened_default();
    policy.ipc_max_frame_bytes = LOK_IPC_MAX_FRAME_BYTES;
    policy.memory_limit_bytes = 1024 * 1024 * 1024;
    policy.max_pids = 64;
    policy
}

/// Transport abstraction allowing [`LokWorkerClient`] to operate directly over
/// an owned [`MemoryPipeChannel`], a mutable borrow `&mut MemoryPipeChannel`,
/// or a spawned `Box<dyn SandboxProcess>`.
pub trait LokPipeTransport {
    /// Returns a mutable reference to the underlying framed [`MemoryPipeChannel`].
    fn channel_mut(&mut self) -> &mut MemoryPipeChannel;
}

impl LokPipeTransport for MemoryPipeChannel {
    fn channel_mut(&mut self) -> &mut MemoryPipeChannel {
        self
    }
}

impl LokPipeTransport for &mut MemoryPipeChannel {
    fn channel_mut(&mut self) -> &mut MemoryPipeChannel {
        self
    }
}

impl LokPipeTransport for Box<dyn SandboxProcess> {
    fn channel_mut(&mut self) -> &mut MemoryPipeChannel {
        self.as_mut().channel()
    }
}

/// Typed host client for communicating with a sandboxed `veil-lok-worker`
/// over a [`MemoryPipeChannel`] or `Box<dyn SandboxProcess>`.
///
/// Automatically buffers interleaved asynchronous [`LokCallbackEvent`] frames
/// while awaiting correlated [`WorkerResponse`] envelopes, and enforces the
/// identical fail-closed UNO guard on the host side before transmitting.
pub struct LokWorkerClient<T: LokPipeTransport = MemoryPipeChannel> {
    transport: T,
    max_frame_bytes: usize,
    next_request_id: u64,
    pending_events: VecDeque<LokCallbackEvent>,
    pending_event_bytes: usize,
}

impl<T: LokPipeTransport> fmt::Debug for LokWorkerClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokWorkerClient")
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("next_request_id", &self.next_request_id)
            .field("pending_events", &self.pending_events.len())
            .field("pending_event_bytes", &self.pending_event_bytes)
            .finish_non_exhaustive()
    }
}

impl LokWorkerClient<MemoryPipeChannel> {
    /// Wraps an already-established [`MemoryPipeChannel`] (e.g. from
    /// `MemoryPipePair::new_os_pair()`).
    #[must_use]
    pub fn new(channel: MemoryPipeChannel) -> Self {
        Self::with_transport(channel)
    }
}

impl LokWorkerClient<Box<dyn SandboxProcess>> {
    /// Wraps a spawned sandboxed worker process returned by
    /// `SandboxExecutor::spawn(...)`.
    #[must_use]
    pub fn from_process(process: Box<dyn SandboxProcess>) -> Self {
        Self::with_transport(process)
    }

    /// Returns a reference to the underlying [`SandboxProcess`].
    #[must_use]
    pub fn process(&self) -> &dyn SandboxProcess {
        self.transport.as_ref()
    }

    /// Returns a mutable reference to the underlying [`SandboxProcess`].
    pub fn process_mut(&mut self) -> &mut dyn SandboxProcess {
        self.transport.as_mut()
    }

    /// Sends graceful `Shutdown` (best-effort) and deterministically terminates
    /// and reaps the sandboxed worker process.
    pub fn shutdown_and_reap(&mut self) -> LokResult<SandboxExitStatus> {
        let _ = self.shutdown();
        let status = self.transport.terminate_and_reap()?;
        Ok(status)
    }
}

impl<T: LokPipeTransport> LokWorkerClient<T> {
    /// Wraps any [`LokPipeTransport`] (`MemoryPipeChannel`, `&mut MemoryPipeChannel`,
    /// or `Box<dyn SandboxProcess>`).
    #[must_use]
    pub fn with_transport(mut transport: T) -> Self {
        let max_frame_bytes = transport
            .channel_mut()
            .config()
            .max_frame_bytes
            .min(LOK_IPC_MAX_FRAME_BYTES);
        Self {
            transport,
            max_frame_bytes,
            next_request_id: 1,
            pending_events: VecDeque::new(),
            pending_event_bytes: 0,
        }
    }

    /// Consumes the client and returns its underlying transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Returns the estimated cumulative decoded byte footprint of currently
    /// buffered asynchronous [`LokCallbackEvent`] items.
    #[must_use]
    pub const fn pending_event_bytes(&self) -> usize {
        self.pending_event_bytes
    }

    /// Drains all buffered asynchronous [`LokCallbackEvent`]s received so far.
    pub fn drain_events(&mut self) -> Vec<LokCallbackEvent> {
        self.pending_event_bytes = 0;
        self.pending_events.drain(..).collect()
    }

    /// Sends a `PollEvents` request to flush any queued worker callbacks and
    /// drains all buffered events.
    pub fn poll_and_drain_events(&mut self) -> LokResult<Vec<LokCallbackEvent>> {
        let resp = self.send_request(WorkerRequest::PollEvents)?;
        expect_ack(resp)?;
        Ok(self.drain_events())
    }

    /// Opens an office document from memory-only bytes.
    pub fn open_document(
        &mut self,
        format: LokDocumentFormat,
        bytes: Vec<u8>,
    ) -> LokResult<DocumentMetadata> {
        let resp = self.send_request(WorkerRequest::OpenDocument {
            format,
            bytes: Zeroizing::new(bytes),
        })?;
        match resp {
            WorkerResponse::DocumentMetadata(meta) => Ok(meta),
            other => unexpected_response(other),
        }
    }

    /// Renders a cropped RGBA8 tile.
    pub fn render_tile(&mut self, params: RenderTileParams) -> LokResult<TileRgba> {
        let resp = self.send_request(WorkerRequest::RenderTile {
            part: params.part,
            canvas_width_px: params.canvas_width_px,
            canvas_height_px: params.canvas_height_px,
            tile_pos_x_twips: params.tile_pos_x_twips,
            tile_pos_y_twips: params.tile_pos_y_twips,
            tile_width_twips: params.tile_width_twips,
            tile_height_twips: params.tile_height_twips,
        })?;
        match resp {
            WorkerResponse::Tile(tile) => Ok(tile),
            other => unexpected_response(other),
        }
    }

    /// Renders an aspect-ratio-preserving part/slide preview thumbnail.
    pub fn render_part_preview(
        &mut self,
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    ) -> LokResult<TileRgba> {
        let resp = self.send_request(WorkerRequest::RenderPartPreview {
            part,
            max_width_px,
            max_height_px,
        })?;
        match resp {
            WorkerResponse::Tile(tile) => Ok(tile),
            other => unexpected_response(other),
        }
    }

    /// Dispatches a keyboard event.
    pub fn post_key_event(
        &mut self,
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    ) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::PostKeyEvent {
            event_type,
            char_code,
            key_code,
        })?;
        expect_ack(resp)
    }

    /// Dispatches a mouse event.
    pub fn post_mouse_event(&mut self, params: MouseEventParams) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::PostMouseEvent {
            event_type: params.event_type,
            x_twips: params.x_twips,
            y_twips: params.y_twips,
            count: params.count,
            buttons: params.buttons,
            modifier: params.modifier,
        })?;
        expect_ack(resp)
    }

    /// Validates a `.uno:*` command locally via `uno_guard` and dispatches it
    /// to the worker (which validates it a second time independently).
    pub fn post_uno_command(
        &mut self,
        command: &str,
        arguments_json: Option<&str>,
    ) -> LokResult<()> {
        validate_uno_command(command, arguments_json)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        self.post_uno_command_raw(command, arguments_json)
    }

    /// Dispatches a raw UNO command without local pre-filtering (intended for
    /// security tests proving the worker independently enforces `uno_guard`).
    pub fn post_uno_command_raw(
        &mut self,
        command: &str,
        arguments_json: Option<&str>,
    ) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::PostUnoCommand {
            command: command.to_owned(),
            arguments_json: arguments_json.map(|s| Zeroizing::new(s.to_owned())),
        })?;
        expect_ack(resp)
    }

    /// Queries an allowlisted read-only `.uno:*` command value.
    pub fn get_command_values(&mut self, command: &str) -> LokResult<Zeroizing<String>> {
        validate_command_values_query(command)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let resp = self.send_request(WorkerRequest::GetCommandValues {
            command: command.to_owned(),
        })?;
        match resp {
            WorkerResponse::CommandValues { json } => Ok(json),
            other => unexpected_response(other),
        }
    }

    /// Switches active part (sheet/slide) and returns updated metadata.
    pub fn set_part(&mut self, part: i32) -> LokResult<DocumentMetadata> {
        let resp = self.send_request(WorkerRequest::SetPart { part })?;
        match resp {
            WorkerResponse::DocumentMetadata(meta) => Ok(meta),
            other => unexpected_response(other),
        }
    }

    /// Retrieves all document parts and the active part index.
    pub fn get_parts(&mut self) -> LokResult<(Vec<PartInfo>, i32)> {
        let resp = self.send_request(WorkerRequest::GetParts)?;
        match resp {
            WorkerResponse::Parts { parts, active_part } => Ok((parts, active_part)),
            other => unexpected_response(other),
        }
    }

    /// Sets the client's tile zoom level.
    pub fn set_client_zoom(
        &mut self,
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    ) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::SetClientZoom {
            tile_pixel_width,
            tile_pixel_height,
            tile_twip_width,
            tile_twip_height,
        })?;
        expect_ack(resp)
    }

    /// Adjusts text selection handle.
    pub fn select_text(
        &mut self,
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    ) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::SelectText {
            selection_type,
            x_twips,
            y_twips,
        })?;
        expect_ack(resp)
    }

    /// Resets any active selection.
    pub fn reset_selection(&mut self) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::ResetSelection)?;
        expect_ack(resp)
    }

    /// Sets a Calc cell formula or value.
    pub fn set_cell_formula(&mut self, cell_address: Option<&str>, formula: &str) -> LokResult<()> {
        if let Some(addr) = cell_address {
            validate_cell_address(addr)
                .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        }
        let resp = self.send_request(WorkerRequest::SetCellFormula {
            cell_address: cell_address.map(str::to_owned),
            formula: Zeroizing::new(formula.to_owned()),
        })?;
        expect_ack(resp)
    }

    /// Saves the active document into memory-only bytes.
    pub fn save_document(
        &mut self,
        target_format: LokDocumentFormat,
    ) -> LokResult<Zeroizing<Vec<u8>>> {
        let resp = self.send_request(WorkerRequest::SaveDocument { target_format })?;
        match resp {
            WorkerResponse::SavedDocumentBytes { bytes } => Ok(bytes),
            other => unexpected_response(other),
        }
    }

    /// Closes the active document and scrubs its scratch files.
    pub fn close_document(&mut self) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::CloseDocument)?;
        expect_ack(resp)
    }

    /// Cleanly shuts down the worker process and closes the pipe channel.
    pub fn shutdown(&mut self) -> LokResult<()> {
        let resp = self.send_request(WorkerRequest::Shutdown)?;
        let res = expect_ack(resp);
        self.transport.channel_mut().close();
        res
    }

    /// Sends a single request envelope and reads frames until the matching
    /// correlated response arrives, buffering interleaved async events.
    pub fn send_request(&mut self, request: WorkerRequest) -> LokResult<WorkerResponse> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);

        let envelope = RequestEnvelope {
            request_id,
            request,
        };
        let frame = encode_request_frame(&envelope, self.max_frame_bytes)?;
        self.transport.channel_mut().send_frame(&frame)?;

        let mut interleaved_bytes: usize = 0;
        for _ in 0..=MAX_INTERLEAVED_EVENTS_PER_CALL {
            let incoming = self.transport.channel_mut().recv_frame()?;
            match decode_worker_message_frame(&incoming)? {
                WorkerMessage::Event(event) => {
                    let event_bytes = event.estimated_decoded_bytes();
                    interleaved_bytes = interleaved_bytes.saturating_add(event_bytes);
                    if interleaved_bytes > MAX_INTERLEAVED_EVENT_BYTES_PER_CALL {
                        return Err(LokError::Protocol(
                            "exceeded maximum interleaved async event byte budget while waiting for response"
                                .to_owned(),
                        ));
                    }
                    self.push_pending_event(event)?;
                }
                WorkerMessage::Response(resp_env) => {
                    if resp_env.request_id != request_id {
                        return Err(LokError::Protocol(format!(
                            "mismatched response request_id {} (expected {request_id})",
                            resp_env.request_id
                        )));
                    }
                    return Ok(resp_env.response);
                }
            }
        }

        Err(LokError::Protocol(
            "exceeded maximum interleaved async events while waiting for response".to_owned(),
        ))
    }

    fn push_pending_event(&mut self, event: LokCallbackEvent) -> LokResult<()> {
        let event_bytes = event.estimated_decoded_bytes();
        if event_bytes > MAX_PENDING_CLIENT_EVENT_BYTES {
            return Err(LokError::Protocol(
                "single asynchronous callback event exceeds pending client byte budget".to_owned(),
            ));
        }
        while self.pending_events.len() >= MAX_PENDING_CLIENT_EVENTS
            || self.pending_event_bytes.saturating_add(event_bytes) > MAX_PENDING_CLIENT_EVENT_BYTES
        {
            let Some(evicted) = self.pending_events.pop_front() else {
                self.pending_event_bytes = 0;
                break;
            };
            self.pending_event_bytes = self
                .pending_event_bytes
                .saturating_sub(evicted.estimated_decoded_bytes());
        }
        self.pending_event_bytes = self.pending_event_bytes.saturating_add(event_bytes);
        self.pending_events.push_back(event);
        Ok(())
    }
}

fn expect_ack(response: WorkerResponse) -> LokResult<()> {
    match response {
        WorkerResponse::Ack => Ok(()),
        other => unexpected_response(other),
    }
}

fn unexpected_response<T>(response: WorkerResponse) -> LokResult<T> {
    match response {
        WorkerResponse::Error { code, message } => Err(map_worker_error(code, message)),
        other => Err(LokError::Protocol(format!(
            "unexpected worker response variant: {other:?}"
        ))),
    }
}

fn map_worker_error(code: WorkerErrorCode, message: String) -> LokError {
    match code {
        WorkerErrorCode::UnoCommandRejected => LokError::UnoCommandRejected(message),
        WorkerErrorCode::InvalidArgument => LokError::InvalidArgument(message),
        WorkerErrorCode::NoDocumentOpen => LokError::NoDocumentOpen,
        WorkerErrorCode::Protocol => LokError::Protocol(message),
        WorkerErrorCode::RuntimeUnavailable => LokError::RuntimeUnavailable(message),
        WorkerErrorCode::EngineFailure => LokError::EngineFailure(message),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use veil_sandbox::{MemoryPipeConfig, MemoryPipePair};

    use super::*;

    #[test]
    fn pending_events_queue_caps_at_max_and_evicts_oldest() -> Result<(), Box<dyn std::error::Error>>
    {
        let config = MemoryPipeConfig {
            max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
            queue_depth: 16,
            io_timeout: Duration::from_secs(5),
        };
        let pair = MemoryPipePair::new_os_pair(config)?;
        let _worker_channel = pair.child;
        let mut client = LokWorkerClient::new(pair.parent);

        let total = MAX_PENDING_CLIENT_EVENTS + 5;
        for idx in 0..total {
            client.push_pending_event(LokCallbackEvent::CellAddress {
                address: format!("A{}", idx + 1),
            })?;
        }

        let drained = client.drain_events();
        assert_eq!(drained.len(), MAX_PENDING_CLIENT_EVENTS);
        assert_eq!(client.pending_event_bytes(), 0);
        assert_eq!(
            drained.first(),
            Some(&LokCallbackEvent::CellAddress {
                address: "A6".to_owned(),
            })
        );
        assert_eq!(
            drained.last(),
            Some(&LokCallbackEvent::CellAddress {
                address: format!("A{total}"),
            })
        );
        Ok(())
    }

    #[test]
    fn pending_events_enforces_cumulative_byte_cap_and_reclaims_on_drain()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = MemoryPipeConfig {
            max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
            queue_depth: 16,
            io_timeout: Duration::from_secs(5),
        };
        let pair = MemoryPipePair::new_os_pair(config)?;
        let _worker_channel = pair.child;
        let mut client = LokWorkerClient::new(pair.parent);

        // Push 100 events of ~64 KiB each (~6.4 MiB total, exceeding 4 MiB byte cap
        // while staying far below MAX_PENDING_CLIENT_EVENTS = 8192).
        for idx in 0..100usize {
            let payload = format!("{idx:04}:{}", "X".repeat(64 * 1024));
            client.push_pending_event(LokCallbackEvent::StateChanged {
                command: ".uno:State".to_owned(),
                value: payload,
            })?;
            assert!(
                client.pending_event_bytes() <= MAX_PENDING_CLIENT_EVENT_BYTES,
                "pending_event_bytes {} exceeded cap {}",
                client.pending_event_bytes(),
                MAX_PENDING_CLIENT_EVENT_BYTES
            );
        }

        let buffered_before_drain = client.pending_event_bytes();
        assert!(buffered_before_drain > 0);
        assert!(buffered_before_drain <= MAX_PENDING_CLIENT_EVENT_BYTES);

        let drained = client.drain_events();
        assert!(
            drained.len() < 100,
            "byte cap must evict oldest large events"
        );
        assert!(
            matches!(
                drained.last(),
                Some(LokCallbackEvent::StateChanged { value, .. }) if value.starts_with("0099:")
            ),
            "most recent event must be retained after byte-budget eviction"
        );
        assert_eq!(client.pending_event_bytes(), 0);
        Ok(())
    }

    #[test]
    fn send_request_fails_closed_when_interleaved_callback_bytes_exceed_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::protocol::encode_worker_message_frame;

        let config = MemoryPipeConfig {
            max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
            queue_depth: 16,
            io_timeout: Duration::from_secs(5),
        };
        let pair = MemoryPipePair::new_os_pair(config)?;
        let mut child = pair.child;
        let mut client = LokWorkerClient::new(pair.parent);

        let worker = std::thread::spawn(move || {
            let _req = child.recv_frame();
            let big_event = LokCallbackEvent::StateChanged {
                command: ".uno:Flood".to_owned(),
                value: "A".repeat(128 * 1024),
            };
            let Ok(frame) = encode_worker_message_frame(
                &WorkerMessage::Event(big_event),
                LOK_IPC_MAX_FRAME_BYTES,
            ) else {
                return;
            };
            // Send > 8 MiB of interleaved events without ever sending a correlated response.
            for _ in 0..80 {
                if child.send_frame(&frame).is_err() {
                    break;
                }
            }
        });

        let err = client
            .send_request(WorkerRequest::PollEvents)
            .expect_err("interleaved callback flood must fail closed");
        assert!(
            matches!(err, LokError::Protocol(_)),
            "expected Protocol error on interleaved callback byte flood, got {err:?}"
        );
        drop(client);
        let _ = worker.join();
        Ok(())
    }
}
