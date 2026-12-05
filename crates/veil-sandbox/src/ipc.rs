//! Zero-disk framed memory-pipe IPC transport and anonymous [`SharedMemoryRegion`].
//!
//! # Security & Memory Hygiene Invariants (HLR §4, §5; Phase 3 Story #50)
//! - Framed wire protocol: `[magic: 4B][version: 2B][flags: 2B][len: 4B][payload: len B]`
//!   with strict `max_frame_bytes` validation before allocating payload buffers.
//! - Backed by OS-native anonymous pipes / Unix `AF_UNIX` `socketpair` / Windows
//!   `CreatePipe` anonymous pipes — **zero** temporary files or disk buffering.
//! - Bounded backpressure via queue depth gating + timeout-bounded I/O prevents
//!   parent/worker deadlocks.
//! - [`SharedMemoryRegion`] allocates anonymous memory (`memfd_create` / anonymous
//!   `mmap` on Unix, pagefile-backed `CreateFileMappingW` on Windows), implements
//!   [`veil_crypto::Purgeable`] + [`zeroize::ZeroizeOnDrop`], redacts [`fmt::Debug`],
//!   and deterministically scrubs the entire mapped capacity on purge or drop.
//!
//! # Audited Unsafe Boundary
//! All `unsafe` blocks are restricted to small private OS FFI helper functions with
//! single-operation blocks and explicit `// SAFETY:` proofs (matching
//! `crates/veil-crypto/src/memory.rs`).

use core::fmt;
use core::ptr::NonNull;
use core::sync::atomic::{Ordering, compiler_fence};
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use veil_crypto::{PurgeRegistry, Purgeable, SharedSecretHandle};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::SandboxError;
use crate::policy::{
    ABSOLUTE_MAX_IPC_FRAME_BYTES, ABSOLUTE_MAX_IPC_QUEUE_DEPTH, DEFAULT_IPC_MAX_FRAME_BYTES,
    DEFAULT_IPC_QUEUE_DEPTH, DEFAULT_IPC_TIMEOUT_MS, SandboxPolicy,
};

/// 4-byte framing magic header (`"VSPC"` — Veil Sandbox Pipe Channel).
pub const IPC_FRAME_MAGIC: [u8; 4] = *b"VSPC";

/// Wire protocol version for framed sandbox IPC messages.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Fixed byte length of the IPC frame header (`4 + 2 + 2 + 4 = 12` bytes).
pub const IPC_FRAME_HEADER_LEN: usize = 12;

/// No special frame flags.
pub const IPC_FLAG_NONE: u16 = 0x0000;

/// Control / lifecycle message frame.
pub const IPC_FLAG_CONTROL: u16 = 0x0001;

/// Frame carries sensitive decrypted document or cryptographic material.
pub const IPC_FLAG_SENSITIVE_PAYLOAD: u16 = 0x0002;

/// Signals graceful end-of-stream from sender to receiver.
pub const IPC_FLAG_END_OF_STREAM: u16 = 0x0004;

/// Fallback OS page size (4 KiB) when OS query returns an unexpected value.
const FALLBACK_PAGE_SIZE: usize = 4096;

/// Framed payload exchanged over a [`MemoryPipeChannel`].
///
/// Payload bytes are stored in [`Zeroizing<Vec<u8>>`] so sensitive document data
/// transferred over IPC is wiped from heap memory on drop. [`fmt::Debug`] never
/// prints payload contents.
#[derive(Clone, PartialEq, Eq)]
pub struct IpcFrame {
    flags: u16,
    payload: Zeroizing<Vec<u8>>,
}

impl IpcFrame {
    /// Constructs a new frame with explicit protocol `flags` and `payload`.
    #[must_use]
    pub fn new(flags: u16, payload: Vec<u8>) -> Self {
        Self {
            flags,
            payload: Zeroizing::new(payload),
        }
    }

    /// Constructs a sensitive data payload frame (`IPC_FLAG_SENSITIVE_PAYLOAD`).
    #[must_use]
    pub fn sensitive_data(payload: Vec<u8>) -> Self {
        Self::new(IPC_FLAG_SENSITIVE_PAYLOAD, payload)
    }

    /// Constructs a control frame (`IPC_FLAG_CONTROL`).
    #[must_use]
    pub fn control(payload: Vec<u8>) -> Self {
        Self::new(IPC_FLAG_CONTROL, payload)
    }

    /// Constructs an end-of-stream frame (`IPC_FLAG_END_OF_STREAM`).
    #[must_use]
    pub fn end_of_stream() -> Self {
        Self::new(IPC_FLAG_END_OF_STREAM, Vec::new())
    }

    /// Returns the 16-bit protocol flag bitmask.
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Returns the raw payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    /// Consumes the frame and returns its zeroizing payload buffer.
    #[must_use]
    pub fn into_zeroizing_payload(self) -> Zeroizing<Vec<u8>> {
        self.payload
    }
}

impl fmt::Debug for IpcFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcFrame")
            .field("flags", &format_args!("0x{:04x}", self.flags))
            .field("payload_len", &self.payload.len())
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

/// Encodes a 12-byte big-endian IPC frame header after enforcing `max_frame_bytes`.
pub fn encode_frame_header(
    flags: u16,
    payload_len: usize,
    max_frame_bytes: usize,
) -> Result<[u8; IPC_FRAME_HEADER_LEN], SandboxError> {
    if payload_len > max_frame_bytes {
        return Err(SandboxError::IpcFrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        });
    }
    let len_u32 = u32::try_from(payload_len).map_err(|_| SandboxError::IpcFrameTooLarge {
        len: payload_len,
        max: max_frame_bytes,
    })?;
    let mut header = [0u8; IPC_FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&IPC_FRAME_MAGIC);
    header[4..6].copy_from_slice(&IPC_PROTOCOL_VERSION.to_be_bytes());
    header[6..8].copy_from_slice(&flags.to_be_bytes());
    header[8..12].copy_from_slice(&len_u32.to_be_bytes());
    Ok(header)
}

/// Validates and decodes a 12-byte IPC frame header, returning `(flags, payload_len)`.
pub fn decode_frame_header(
    header: &[u8; IPC_FRAME_HEADER_LEN],
    max_frame_bytes: usize,
) -> Result<(u16, usize), SandboxError> {
    if header[0..4] != IPC_FRAME_MAGIC {
        return Err(SandboxError::IpcProtocolViolation(
            "invalid IPC frame magic header".to_owned(),
        ));
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    if version != IPC_PROTOCOL_VERSION {
        return Err(SandboxError::IpcProtocolViolation(format!(
            "unsupported IPC protocol version {version} (expected {IPC_PROTOCOL_VERSION})"
        )));
    }
    let flags = u16::from_be_bytes([header[6], header[7]]);
    let len_u32 = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let payload_len = usize::try_from(len_u32).map_err(|_| {
        SandboxError::IpcProtocolViolation("frame payload length overflows usize".to_owned())
    })?;
    if payload_len > max_frame_bytes {
        return Err(SandboxError::IpcFrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        });
    }
    Ok((flags, payload_len))
}

/// Writes a single framed message to any blocking [`Write`] sink (e.g. child `stdout`).
pub fn write_frame_to_writer<W: Write>(
    writer: &mut W,
    frame: &IpcFrame,
    max_frame_bytes: usize,
) -> Result<(), SandboxError> {
    let header = encode_frame_header(frame.flags(), frame.payload().len(), max_frame_bytes)?;
    writer.write_all(&header).map_err(|e| map_io_err(&e))?;
    if !frame.payload().is_empty() {
        writer
            .write_all(frame.payload())
            .map_err(|e| map_io_err(&e))?;
    }
    writer.flush().map_err(|e| map_io_err(&e))?;
    Ok(())
}

/// Reads a single framed message from any blocking [`Read`] source (e.g. child `stdin`).
pub fn read_frame_from_reader<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<IpcFrame, SandboxError> {
    let mut header = [0u8; IPC_FRAME_HEADER_LEN];
    read_exact_header_or_eof(reader, &mut header)?;
    let (flags, payload_len) = decode_frame_header(&header, max_frame_bytes)?;
    let mut payload = Zeroizing::new(vec![0u8; payload_len]);
    if payload_len > 0 {
        reader.read_exact(payload.as_mut_slice()).map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                SandboxError::IpcProtocolViolation(
                    "truncated IPC frame payload before advertised length".to_owned(),
                )
            } else {
                map_io_err(&err)
            }
        })?;
    }
    Ok(IpcFrame { flags, payload })
}

fn read_exact_header_or_eof<R: Read>(
    reader: &mut R,
    header: &mut [u8; IPC_FRAME_HEADER_LEN],
) -> Result<(), SandboxError> {
    let mut read_total = 0usize;
    while read_total < header.len() {
        match reader.read(&mut header[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Err(SandboxError::IpcClosed);
                }
                return Err(SandboxError::IpcProtocolViolation(format!(
                    "truncated IPC frame header ({read_total} of {IPC_FRAME_HEADER_LEN} bytes)"
                )));
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(map_io_err(&err)),
        }
    }
    Ok(())
}

fn map_io_err(err: &io::Error) -> SandboxError {
    match err.kind() {
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => SandboxError::IpcClosed,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            SandboxError::IpcBackpressureTimeout { timeout_ms: 0 }
        }
        _ => SandboxError::IpcIo(err.to_string()),
    }
}

/// Configuration for [`MemoryPipeChannel`] framing, backpressure, and I/O timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPipeConfig {
    /// Maximum payload length per frame in bytes.
    pub max_frame_bytes: usize,
    /// Maximum number of unread in-flight frames permitted before backpressure engages.
    pub queue_depth: usize,
    /// Timeout for bounded send/receive operations before returning [`SandboxError::IpcBackpressureTimeout`].
    pub io_timeout: Duration,
}

impl Default for MemoryPipeConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_IPC_MAX_FRAME_BYTES,
            queue_depth: DEFAULT_IPC_QUEUE_DEPTH,
            io_timeout: Duration::from_millis(DEFAULT_IPC_TIMEOUT_MS),
        }
    }
}

impl MemoryPipeConfig {
    /// Derives a validated [`MemoryPipeConfig`] from a [`SandboxPolicy`].
    pub fn from_policy(policy: &SandboxPolicy) -> Result<Self, SandboxError> {
        policy.validate_hardened()?;
        Ok(Self {
            max_frame_bytes: policy.ipc_max_frame_bytes,
            queue_depth: policy.ipc_queue_depth,
            io_timeout: Duration::from_millis(DEFAULT_IPC_TIMEOUT_MS),
        })
    }

    /// Validates framing and queue bounds.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > ABSOLUTE_MAX_IPC_FRAME_BYTES {
            return Err(SandboxError::InvalidPolicy(format!(
                "max_frame_bytes must be in 1..={ABSOLUTE_MAX_IPC_FRAME_BYTES}, got {}",
                self.max_frame_bytes
            )));
        }
        if self.queue_depth == 0 || self.queue_depth > ABSOLUTE_MAX_IPC_QUEUE_DEPTH {
            return Err(SandboxError::InvalidPolicy(format!(
                "queue_depth must be in 1..={ABSOLUTE_MAX_IPC_QUEUE_DEPTH}, got {}",
                self.queue_depth
            )));
        }
        if self.io_timeout.is_zero() {
            return Err(SandboxError::InvalidPolicy(
                "io_timeout must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }

    fn timeout_ms(&self) -> u64 {
        u64::try_from(self.io_timeout.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Shared directional backpressure gate limiting unread in-flight frames to `queue_depth`.
#[derive(Debug)]
struct QueueBackpressureGate {
    limit: usize,
    state: Mutex<QueueGateState>,
    changed: Condvar,
}

#[derive(Debug)]
struct QueueGateState {
    in_flight: usize,
    closed: bool,
}

impl QueueBackpressureGate {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            state: Mutex::new(QueueGateState {
                in_flight: 0,
                closed: false,
            }),
            changed: Condvar::new(),
        })
    }

    fn acquire_send_slot(&self, timeout: Duration) -> Result<(), SandboxError> {
        let deadline = Instant::now() + timeout;
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if guard.closed {
                return Err(SandboxError::IpcClosed);
            }
            if guard.in_flight < self.limit {
                guard.in_flight += 1;
                return Ok(());
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(SandboxError::IpcBackpressureTimeout {
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                });
            };
            let (next_guard, wait_res) = match self.changed.wait_timeout(guard, remaining) {
                Ok(pair) => pair,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard = next_guard;
            if wait_res.timed_out() && guard.in_flight >= self.limit && !guard.closed {
                return Err(SandboxError::IpcBackpressureTimeout {
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                });
            }
        }
    }

    fn rollback_send_slot(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    fn release_recv_slot(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    fn mark_closed(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.closed = true;
        self.changed.notify_all();
    }
}

/// Internal transport I/O error indicating whether partial bytes were already transferred.
struct TransportIoError {
    error: SandboxError,
    partial: bool,
}

/// Internal transport abstraction backing [`MemoryPipeChannel`].
trait RawPipeTransport: Send + fmt::Debug {
    fn write_all_bounded(&mut self, buf: &[u8], timeout: Duration) -> Result<(), TransportIoError>;
    fn read_exact_bounded(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
        allow_clean_eof_at_zero: bool,
    ) -> Result<(), TransportIoError>;
    fn close(&mut self);
}

/// Blocking generic [`Write`]+[`Read`] transport (used for [`MemoryPipeChannel::from_io`]
/// and fallback non-Unix/non-Windows targets).
struct StdIoTransport {
    writer: Option<Box<dyn Write + Send>>,
    reader: Option<Box<dyn Read + Send>>,
}

impl fmt::Debug for StdIoTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdIoTransport")
            .field("writer_open", &self.writer.is_some())
            .field("reader_open", &self.reader.is_some())
            .finish()
    }
}

impl RawPipeTransport for StdIoTransport {
    fn write_all_bounded(
        &mut self,
        buf: &[u8],
        _timeout: Duration,
    ) -> Result<(), TransportIoError> {
        let writer = self.writer.as_mut().ok_or(TransportIoError {
            error: SandboxError::IpcClosed,
            partial: false,
        })?;
        let mut total = 0usize;
        while total < buf.len() {
            match writer.write(&buf[total..]) {
                Ok(0) => {
                    return Err(TransportIoError {
                        error: SandboxError::IpcClosed,
                        partial: total > 0,
                    });
                }
                Ok(n) => total += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    return Err(TransportIoError {
                        error: map_io_err(&err),
                        partial: total > 0,
                    });
                }
            }
        }
        writer.flush().map_err(|err| TransportIoError {
            error: map_io_err(&err),
            partial: !buf.is_empty(),
        })?;
        Ok(())
    }

    fn read_exact_bounded(
        &mut self,
        buf: &mut [u8],
        _timeout: Duration,
        allow_clean_eof_at_zero: bool,
    ) -> Result<(), TransportIoError> {
        let reader = self.reader.as_mut().ok_or(TransportIoError {
            error: SandboxError::IpcClosed,
            partial: false,
        })?;
        let mut total = 0usize;
        while total < buf.len() {
            match reader.read(&mut buf[total..]) {
                Ok(0) => {
                    if allow_clean_eof_at_zero && total == 0 {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: false,
                        });
                    }
                    return Err(TransportIoError {
                        error: SandboxError::IpcProtocolViolation(format!(
                            "truncated IPC stream ({total} of {} bytes read)",
                            buf.len()
                        )),
                        partial: total > 0,
                    });
                }
                Ok(n) => total += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    return Err(TransportIoError {
                        error: map_io_err(&err),
                        partial: total > 0,
                    });
                }
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        self.writer = None;
        self.reader = None;
    }
}

#[cfg(unix)]
mod unix_pipe {
    use core::fmt;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::{Duration, Instant};

    use crate::error::SandboxError;

    use super::{RawPipeTransport, TransportIoError};

    /// Non-blocking, `poll()`-bounded Unix anonymous pipe or `AF_UNIX` `socketpair` transport.
    pub(super) struct UnixFdTransport {
        read: Option<OwnedFd>,
        write: Option<OwnedFd>,
        /// When read and write share a single full-duplex `socketpair` fd,
        /// we store the owned fd in `duplex` so it is closed exactly once.
        duplex: Option<OwnedFd>,
    }

    impl fmt::Debug for UnixFdTransport {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("UnixFdTransport")
                .field("has_duplex", &self.duplex.is_some())
                .field("has_read", &self.read.is_some())
                .field("has_write", &self.write.is_some())
                .finish()
        }
    }

    impl UnixFdTransport {
        pub(super) fn from_duplex_socket(fd: OwnedFd) -> Result<Self, SandboxError> {
            set_nonblocking(fd.as_raw_fd())?;
            Ok(Self {
                read: None,
                write: None,
                duplex: Some(fd),
            })
        }

        pub(super) fn from_pipe_pair(read: OwnedFd, write: OwnedFd) -> Result<Self, SandboxError> {
            set_nonblocking(read.as_raw_fd())?;
            set_nonblocking(write.as_raw_fd())?;
            Ok(Self {
                read: Some(read),
                write: Some(write),
                duplex: None,
            })
        }

        fn active_read_fd(&self) -> Option<RawFd> {
            self.duplex
                .as_ref()
                .or(self.read.as_ref())
                .map(AsRawFd::as_raw_fd)
        }

        fn active_write_fd(&self) -> Option<RawFd> {
            self.duplex
                .as_ref()
                .or(self.write.as_ref())
                .map(AsRawFd::as_raw_fd)
        }
    }

    impl RawPipeTransport for UnixFdTransport {
        fn write_all_bounded(
            &mut self,
            buf: &[u8],
            timeout: Duration,
        ) -> Result<(), TransportIoError> {
            let fd = self.active_write_fd().ok_or(TransportIoError {
                error: SandboxError::IpcClosed,
                partial: false,
            })?;
            let deadline = Instant::now() + timeout;
            let mut offset = 0usize;
            while offset < buf.len() {
                let n = os_write_fd(fd, &buf[offset..], self.duplex.is_some());
                if n > 0 {
                    offset += usize::try_from(n).unwrap_or(0);
                    continue;
                }
                if n == 0 {
                    return Err(TransportIoError {
                        error: SandboxError::IpcClosed,
                        partial: offset > 0,
                    });
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(code) if code == libc::EINTR => {}
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        poll_fd_until(fd, libc::POLLOUT, deadline, timeout).map_err(|error| {
                            TransportIoError {
                                error,
                                partial: offset > 0,
                            }
                        })?;
                    }
                    Some(code) if code == libc::EPIPE || code == libc::ECONNRESET => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: offset > 0,
                        });
                    }
                    _ => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcIo(err.to_string()),
                            partial: offset > 0,
                        });
                    }
                }
            }
            Ok(())
        }

        fn read_exact_bounded(
            &mut self,
            buf: &mut [u8],
            timeout: Duration,
            allow_clean_eof_at_zero: bool,
        ) -> Result<(), TransportIoError> {
            let fd = self.active_read_fd().ok_or(TransportIoError {
                error: SandboxError::IpcClosed,
                partial: false,
            })?;
            let deadline = Instant::now() + timeout;
            let mut offset = 0usize;
            while offset < buf.len() {
                let n = os_read_fd(fd, &mut buf[offset..]);
                if n > 0 {
                    offset += usize::try_from(n).unwrap_or(0);
                    continue;
                }
                if n == 0 {
                    if allow_clean_eof_at_zero && offset == 0 {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: false,
                        });
                    }
                    return Err(TransportIoError {
                        error: SandboxError::IpcProtocolViolation(format!(
                            "truncated IPC stream ({offset} of {} bytes read)",
                            buf.len()
                        )),
                        partial: offset > 0,
                    });
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(code) if code == libc::EINTR => {}
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        poll_fd_until(fd, libc::POLLIN, deadline, timeout).map_err(|error| {
                            TransportIoError {
                                error,
                                partial: offset > 0,
                            }
                        })?;
                    }
                    Some(code) if code == libc::ECONNRESET => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: offset > 0,
                        });
                    }
                    _ => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcIo(err.to_string()),
                            partial: offset > 0,
                        });
                    }
                }
            }
            Ok(())
        }

        fn close(&mut self) {
            self.duplex = None;
            self.read = None;
            self.write = None;
        }
    }

    /// Creates an anonymous `AF_UNIX` `SOCK_STREAM` socketpair with `FD_CLOEXEC`,
    /// `O_NONBLOCK`, and zero filesystem entries.
    pub(super) fn create_anonymous_socketpair() -> Result<(OwnedFd, OwnedFd), SandboxError> {
        let (raw_a, raw_b) = os_socketpair()?;
        let fd_a = wrap_owned_fd(raw_a);
        let fd_b = wrap_owned_fd(raw_b);
        set_cloexec(fd_a.as_raw_fd())?;
        set_cloexec(fd_b.as_raw_fd())?;
        configure_nosigpipe(fd_a.as_raw_fd());
        configure_nosigpipe(fd_b.as_raw_fd());
        Ok((fd_a, fd_b))
    }

    #[allow(unsafe_code)]
    fn os_socketpair() -> Result<(RawFd, RawFd), SandboxError> {
        let mut fds = [-1 as libc::c_int; 2];
        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_STREAM;

        let fds_ptr = fds.as_mut_ptr();
        // SAFETY: `fds_ptr` points to a valid 2-element `c_int` array writable by `socketpair`.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds_ptr) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("socketpair failed: {err}")));
        }
        Ok((fds[0], fds[1]))
    }

    #[allow(unsafe_code)]
    fn wrap_owned_fd(fd: RawFd) -> OwnedFd {
        // SAFETY: `fd` is a freshly created, exclusively owned file descriptor from `socketpair`.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[allow(unsafe_code)]
    fn set_cloexec(fd: RawFd) -> Result<(), SandboxError> {
        // SAFETY: `fd` is an open file descriptor owned by the caller; `F_GETFD` takes no pointers.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("fcntl(F_GETFD) failed: {err}")));
        }
        // SAFETY: `fd` is an open file descriptor; setting `FD_CLOEXEC` is thread-safe.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("fcntl(F_SETFD) failed: {err}")));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn set_nonblocking(fd: RawFd) -> Result<(), SandboxError> {
        // SAFETY: `fd` is an open file descriptor owned by the caller; `F_GETFL` takes no pointers.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("fcntl(F_GETFL) failed: {err}")));
        }
        // SAFETY: `fd` is an open file descriptor; enabling `O_NONBLOCK` is thread-safe.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("fcntl(F_SETFL) failed: {err}")));
        }
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    #[allow(unsafe_code)]
    fn configure_nosigpipe(fd: RawFd) {
        let on: libc::c_int = 1;
        let ptr = (&raw const on).cast::<libc::c_void>();
        let len = u32::try_from(core::mem::size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `fd` is a valid socket descriptor and `ptr` points to a valid `c_int` of size `len`.
        let _ = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, ptr, len) };
    }

    #[cfg(not(target_vendor = "apple"))]
    fn configure_nosigpipe(_fd: RawFd) {}

    #[allow(unsafe_code)]
    fn os_write_fd(fd: RawFd, data: &[u8], is_socket: bool) -> isize {
        let ptr = data.as_ptr().cast::<libc::c_void>();
        let len = data.len();
        #[cfg(target_os = "linux")]
        if is_socket {
            // SAFETY: `ptr` is valid for `len` readable bytes; `MSG_NOSIGNAL` avoids SIGPIPE.
            return unsafe { libc::send(fd, ptr, len, libc::MSG_NOSIGNAL) };
        }
        #[cfg(not(target_os = "linux"))]
        let _ = is_socket;
        // SAFETY: `ptr` is valid for `len` readable bytes and `fd` is a live owned descriptor.
        unsafe { libc::write(fd, ptr, len) }
    }

    #[allow(unsafe_code)]
    fn os_read_fd(fd: RawFd, buf: &mut [u8]) -> isize {
        let ptr = buf.as_mut_ptr().cast::<libc::c_void>();
        let len = buf.len();
        // SAFETY: `ptr` is valid for `len` writable bytes and `fd` is a live owned descriptor.
        unsafe { libc::read(fd, ptr, len) }
    }

    #[allow(unsafe_code)]
    fn poll_fd_until(
        fd: RawFd,
        events: libc::c_short,
        deadline: Instant,
        timeout: Duration,
    ) -> Result<(), SandboxError> {
        let timeout_ms_total = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(SandboxError::IpcBackpressureTimeout {
                    timeout_ms: timeout_ms_total,
                });
            };
            let wait_ms = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
            let mut pfd = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let pfd_ptr = &raw mut pfd;
            // SAFETY: `pfd_ptr` points to a single valid `libc::pollfd` entry.
            let rc = unsafe { libc::poll(pfd_ptr, 1, wait_ms) };
            if rc > 0 {
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    return Err(SandboxError::IpcClosed);
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP)) != 0
                    && (pfd.revents & events) == 0
                {
                    return Err(SandboxError::IpcClosed);
                }
                return Ok(());
            }
            if rc == 0 {
                return Err(SandboxError::IpcBackpressureTimeout {
                    timeout_ms: timeout_ms_total,
                });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(SandboxError::IpcIo(format!("poll failed: {err}")));
        }
    }
}

#[cfg(windows)]
mod windows_pipe {
    use core::fmt;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, HANDLE};
    use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};

    use crate::error::SandboxError;

    use super::{RawPipeTransport, TransportIoError, map_io_err};

    /// `PeekNamedPipe`-bounded Win32 anonymous pipe transport so idle or hung child/peer
    /// reads enforce `io_timeout` deterministically without deadlocking.
    pub(super) struct WindowsPipeTransport {
        writer: Option<File>,
        reader: Option<File>,
    }

    impl fmt::Debug for WindowsPipeTransport {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WindowsPipeTransport")
                .field("writer_open", &self.writer.is_some())
                .field("reader_open", &self.reader.is_some())
                .finish()
        }
    }

    impl WindowsPipeTransport {
        pub(super) const fn from_files(reader: File, writer: File) -> Self {
            Self {
                writer: Some(writer),
                reader: Some(reader),
            }
        }

        pub(super) fn from_owned_handles(
            read_handle: OwnedHandle,
            write_handle: OwnedHandle,
        ) -> Self {
            Self::from_files(File::from(read_handle), File::from(write_handle))
        }
    }

    impl RawPipeTransport for WindowsPipeTransport {
        fn write_all_bounded(
            &mut self,
            buf: &[u8],
            _timeout: Duration,
        ) -> Result<(), TransportIoError> {
            let writer = self.writer.as_mut().ok_or(TransportIoError {
                error: SandboxError::IpcClosed,
                partial: false,
            })?;
            let mut total = 0usize;
            while total < buf.len() {
                match writer.write(&buf[total..]) {
                    Ok(0) => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: total > 0,
                        });
                    }
                    Ok(n) => total += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) if is_broken_pipe(&err) => {
                        return Err(TransportIoError {
                            error: SandboxError::IpcClosed,
                            partial: total > 0,
                        });
                    }
                    Err(err) => {
                        return Err(TransportIoError {
                            error: map_io_err(&err),
                            partial: total > 0,
                        });
                    }
                }
            }
            writer.flush().map_err(|err| TransportIoError {
                error: if is_broken_pipe(&err) {
                    SandboxError::IpcClosed
                } else {
                    map_io_err(&err)
                },
                partial: !buf.is_empty(),
            })?;
            Ok(())
        }

        fn read_exact_bounded(
            &mut self,
            buf: &mut [u8],
            timeout: Duration,
            allow_clean_eof_at_zero: bool,
        ) -> Result<(), TransportIoError> {
            let reader = self.reader.as_mut().ok_or(TransportIoError {
                error: SandboxError::IpcClosed,
                partial: false,
            })?;
            let deadline = Instant::now() + timeout;
            let timeout_ms_total = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            let mut total = 0usize;

            while total < buf.len() {
                let handle: HANDLE = reader.as_raw_handle().cast();
                let avail_usize = wait_for_pipe_bytes(
                    handle,
                    deadline,
                    timeout_ms_total,
                    total,
                    buf.len(),
                    allow_clean_eof_at_zero,
                )?;
                let to_read = (buf.len() - total).min(avail_usize);
                match reader.read(&mut buf[total..total + to_read]) {
                    Ok(0) => {
                        return Err(pipe_eof_error(allow_clean_eof_at_zero, total, buf.len()));
                    }
                    Ok(n) => total += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) if is_broken_pipe(&err) => {
                        return Err(pipe_eof_error(allow_clean_eof_at_zero, total, buf.len()));
                    }
                    Err(err) => {
                        return Err(TransportIoError {
                            error: map_io_err(&err),
                            partial: total > 0,
                        });
                    }
                }
            }
            Ok(())
        }

        fn close(&mut self) {
            self.writer = None;
            self.reader = None;
        }
    }

    fn pipe_eof_error(
        allow_clean_eof_at_zero: bool,
        total: usize,
        expected_len: usize,
    ) -> TransportIoError {
        if allow_clean_eof_at_zero && total == 0 {
            TransportIoError {
                error: SandboxError::IpcClosed,
                partial: false,
            }
        } else {
            TransportIoError {
                error: SandboxError::IpcProtocolViolation(format!(
                    "truncated IPC stream ({total} of {expected_len} bytes read)"
                )),
                partial: total > 0,
            }
        }
    }

    fn wait_for_pipe_bytes(
        handle: HANDLE,
        deadline: Instant,
        timeout_ms_total: u64,
        total: usize,
        expected_len: usize,
        allow_clean_eof_at_zero: bool,
    ) -> Result<usize, TransportIoError> {
        loop {
            match os_peek_named_pipe(handle) {
                Ok(avail) if avail > 0 => {
                    return Ok(usize::try_from(avail).unwrap_or(expected_len - total));
                }
                Ok(_) => {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return Err(TransportIoError {
                            error: SandboxError::IpcBackpressureTimeout {
                                timeout_ms: timeout_ms_total,
                            },
                            partial: total > 0,
                        });
                    };
                    thread::sleep(remaining.min(Duration::from_millis(2)));
                }
                Err(err) if is_broken_pipe(&err) => {
                    return Err(pipe_eof_error(allow_clean_eof_at_zero, total, expected_len));
                }
                Err(err) => {
                    return Err(TransportIoError {
                        error: map_io_err(&err),
                        partial: total > 0,
                    });
                }
            }
        }
    }

    fn is_broken_pipe(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::BrokenPipe
            || err.raw_os_error().and_then(|code| u32::try_from(code).ok())
                == Some(ERROR_BROKEN_PIPE)
    }

    #[allow(unsafe_code)]
    fn os_peek_named_pipe(handle: HANDLE) -> Result<u32, io::Error> {
        let mut total_bytes_avail: u32 = 0;
        let avail_ptr = &raw mut total_bytes_avail;
        // SAFETY: `handle` is a live owned Win32 anonymous pipe read handle; `avail_ptr`
        // points to a valid writable `u32` and all other optional out-pointers are null.
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                avail_ptr,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(total_bytes_avail)
        }
    }

    /// Creates a pair of Win32 anonymous pipes (`(read_file, write_file)`) with zero disk backing.
    pub(super) fn create_anonymous_pipe(buffer_size: u32) -> Result<(File, File), SandboxError> {
        let (read_raw, write_raw) = os_create_pipe(buffer_size)?;
        let read_file = wrap_raw_file(read_raw);
        let write_file = wrap_raw_file(write_raw);
        Ok((read_file, write_file))
    }

    #[allow(unsafe_code)]
    fn os_create_pipe(buffer_size: u32) -> Result<(HANDLE, HANDLE), SandboxError> {
        let mut read_handle: HANDLE = ptr::null_mut();
        let mut write_handle: HANDLE = ptr::null_mut();
        let read_ptr = &raw mut read_handle;
        let write_ptr = &raw mut write_handle;
        // SAFETY: `read_ptr` and `write_ptr` point to valid writable `HANDLE` slots;
        // passing null `SECURITY_ATTRIBUTES` creates non-inheritable anonymous pipes.
        let ok = unsafe { CreatePipe(read_ptr, write_ptr, ptr::null(), buffer_size) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::IpcIo(format!("CreatePipe failed: {err}")));
        }
        Ok((read_handle, write_handle))
    }

    #[allow(unsafe_code)]
    fn wrap_raw_file(handle: HANDLE) -> File {
        // SAFETY: `handle` is a freshly created, exclusively owned Win32 pipe handle from `CreatePipe`.
        unsafe { File::from_raw_handle(handle.cast()) }
    }
}

/// Framed, backpressured, zero-disk IPC channel connecting the Tauri core to an
/// isolated child process (or test peer).
pub struct MemoryPipeChannel {
    config: MemoryPipeConfig,
    transport: Box<dyn RawPipeTransport>,
    send_gate: Option<Arc<QueueBackpressureGate>>,
    recv_gate: Option<Arc<QueueBackpressureGate>>,
    closed: bool,
}

impl fmt::Debug for MemoryPipeChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryPipeChannel")
            .field("config", &self.config)
            .field("transport", &self.transport)
            .field("has_send_gate", &self.send_gate.is_some())
            .field("has_recv_gate", &self.recv_gate.is_some())
            .field("closed", &self.closed)
            .finish()
    }
}

impl MemoryPipeChannel {
    /// Creates a [`MemoryPipeChannel`] over explicit child process `stdin`/`stdout` pipes.
    ///
    /// On Unix, wraps the underlying pipe file descriptors with non-blocking `poll()`
    /// deadline enforcement so hung child processes never deadlock parent I/O.
    pub fn from_child_stdio(
        stdin: std::process::ChildStdin,
        stdout: std::process::ChildStdout,
        config: MemoryPipeConfig,
    ) -> Result<Self, SandboxError> {
        config.validate()?;
        #[cfg(unix)]
        {
            use std::os::fd::OwnedFd;
            let write_fd: OwnedFd = stdin.into();
            let read_fd: OwnedFd = stdout.into();
            let transport = unix_pipe::UnixFdTransport::from_pipe_pair(read_fd, write_fd)?;
            Ok(Self {
                config,
                transport: Box::new(transport),
                send_gate: None,
                recv_gate: None,
                closed: false,
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::OwnedHandle;
            let write_handle: OwnedHandle = stdin.into();
            let read_handle: OwnedHandle = stdout.into();
            let transport =
                windows_pipe::WindowsPipeTransport::from_owned_handles(read_handle, write_handle);
            Ok(Self {
                config,
                transport: Box::new(transport),
                send_gate: None,
                recv_gate: None,
                closed: false,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {
                config,
                transport: Box::new(StdIoTransport {
                    writer: Some(Box::new(stdin)),
                    reader: Some(Box::new(stdout)),
                }),
                send_gate: None,
                recv_gate: None,
                closed: false,
            })
        }
    }

    /// Creates a [`MemoryPipeChannel`] over arbitrary blocking [`Write`]/[`Read`] streams.
    pub fn from_io(
        writer: Box<dyn Write + Send>,
        reader: Box<dyn Read + Send>,
        config: MemoryPipeConfig,
    ) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self {
            config,
            transport: Box::new(StdIoTransport {
                writer: Some(writer),
                reader: Some(reader),
            }),
            send_gate: None,
            recv_gate: None,
            closed: false,
        })
    }

    /// Returns the active [`MemoryPipeConfig`].
    #[must_use]
    pub const fn config(&self) -> MemoryPipeConfig {
        self.config
    }

    /// Returns `true` if [`Self::close`] has been invoked.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Sends a single framed message, enforcing `max_frame_bytes` and bounded backpressure.
    pub fn send_frame(&mut self, frame: &IpcFrame) -> Result<(), SandboxError> {
        if self.closed {
            return Err(SandboxError::IpcClosed);
        }
        let header = encode_frame_header(
            frame.flags(),
            frame.payload().len(),
            self.config.max_frame_bytes,
        )?;

        let deadline = Instant::now() + self.config.io_timeout;
        let configured_timeout_ms = self.config.timeout_ms();

        if let Some(gate) = &self.send_gate {
            gate.acquire_send_slot(self.config.io_timeout)?;
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            if let Some(gate) = &self.send_gate {
                gate.rollback_send_slot();
            }
            return Err(SandboxError::IpcBackpressureTimeout {
                timeout_ms: configured_timeout_ms,
            });
        };

        let mut wire_buf = Zeroizing::new(Vec::with_capacity(
            IPC_FRAME_HEADER_LEN.saturating_add(frame.payload().len()),
        ));
        wire_buf.extend_from_slice(&header);
        wire_buf.extend_from_slice(frame.payload());

        let write_result = self
            .transport
            .write_all_bounded(wire_buf.as_slice(), remaining);

        if let Err(io_err) = write_result {
            if let Some(gate) = &self.send_gate {
                gate.rollback_send_slot();
            }
            let normalized = normalize_timeout_error(io_err.error, configured_timeout_ms);
            if io_err.partial || !matches!(normalized, SandboxError::IpcBackpressureTimeout { .. })
            {
                self.close();
            }
            return Err(normalized);
        }
        Ok(())
    }

    /// Sends raw bytes directly to the underlying pipe (test helper / protocol fuzzing hook).
    pub fn send_raw_bytes(&mut self, raw: &[u8]) -> Result<(), SandboxError> {
        if self.closed {
            return Err(SandboxError::IpcClosed);
        }
        self.transport
            .write_all_bounded(raw, self.config.io_timeout)
            .map_err(|io_err| {
                let normalized = normalize_timeout_error(io_err.error, self.config.timeout_ms());
                if io_err.partial
                    || !matches!(normalized, SandboxError::IpcBackpressureTimeout { .. })
                {
                    self.close();
                }
                normalized
            })
    }

    /// Receives and validates the next framed message within `io_timeout`.
    pub fn recv_frame(&mut self) -> Result<IpcFrame, SandboxError> {
        let deadline = Instant::now() + self.config.io_timeout;
        self.recv_frame_inner(self.config.io_timeout, Some(deadline))
    }

    /// Polls for the next frame header with `poll_timeout`, then uses the full configured
    /// `io_timeout` once header bytes arrive so idle workers react promptly to purge signals.
    pub(crate) fn recv_frame_poll(
        &mut self,
        poll_timeout: Duration,
    ) -> Result<IpcFrame, SandboxError> {
        self.recv_frame_inner(poll_timeout, None)
    }

    fn recv_frame_inner(
        &mut self,
        header_timeout: Duration,
        shared_deadline: Option<Instant>,
    ) -> Result<IpcFrame, SandboxError> {
        if self.closed {
            return Err(SandboxError::IpcClosed);
        }
        let header_timeout_ms = u64::try_from(header_timeout.as_millis()).unwrap_or(u64::MAX);
        let configured_timeout_ms = self.config.timeout_ms();

        let mut header = [0u8; IPC_FRAME_HEADER_LEN];
        if let Err(io_err) = self
            .transport
            .read_exact_bounded(&mut header, header_timeout, true)
        {
            let normalized = normalize_timeout_error(io_err.error, header_timeout_ms);
            if io_err.partial || !matches!(normalized, SandboxError::IpcBackpressureTimeout { .. })
            {
                self.close();
            }
            return Err(normalized);
        }

        let (flags, payload_len) = match decode_frame_header(&header, self.config.max_frame_bytes) {
            Ok(decoded) => decoded,
            Err(err) => {
                self.close();
                return Err(err);
            }
        };

        let mut payload = Zeroizing::new(vec![0u8; payload_len]);
        if payload_len > 0 {
            let payload_timeout = if let Some(deadline) = shared_deadline {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    self.close();
                    return Err(SandboxError::IpcBackpressureTimeout {
                        timeout_ms: configured_timeout_ms,
                    });
                };
                remaining
            } else {
                self.config.io_timeout
            };

            if let Err(io_err) =
                self.transport
                    .read_exact_bounded(payload.as_mut_slice(), payload_timeout, false)
            {
                self.close();
                return Err(normalize_timeout_error(io_err.error, configured_timeout_ms));
            }
        }
        if let Some(gate) = &self.recv_gate {
            gate.release_recv_slot();
        }
        Ok(IpcFrame { flags, payload })
    }

    /// Closes this channel endpoint and releases any waiting backpressure gates.
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.transport.close();
            if let Some(gate) = &self.send_gate {
                gate.mark_closed();
            }
            if let Some(gate) = &self.recv_gate {
                gate.mark_closed();
            }
        }
    }
}

impl Drop for MemoryPipeChannel {
    fn drop(&mut self) {
        self.close();
    }
}

fn normalize_timeout_error(err: SandboxError, configured_ms: u64) -> SandboxError {
    match err {
        SandboxError::IpcBackpressureTimeout { timeout_ms: 0 } => {
            SandboxError::IpcBackpressureTimeout {
                timeout_ms: configured_ms,
            }
        }
        other => other,
    }
}

/// Connected bidirectional pair of OS-native anonymous [`MemoryPipeChannel`] endpoints
/// with bounded backpressure and zero disk buffering.
#[derive(Debug)]
pub struct MemoryPipePair {
    /// Parent / host side endpoint.
    pub parent: MemoryPipeChannel,
    /// Worker / peer side endpoint.
    pub child: MemoryPipeChannel,
}

impl MemoryPipePair {
    /// Allocates a connected bidirectional OS-native anonymous pipe/socket pair.
    ///
    /// - Unix (Linux & macOS): anonymous `AF_UNIX` `SOCK_STREAM` `socketpair` with `FD_CLOEXEC`.
    /// - Windows: dual Win32 `CreatePipe` anonymous pipes.
    /// - Enforces bounded `config.queue_depth` backpressure in both directions.
    pub fn new_os_pair(config: MemoryPipeConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        let parent_to_child_gate = QueueBackpressureGate::new(config.queue_depth);
        let child_to_parent_gate = QueueBackpressureGate::new(config.queue_depth);

        #[cfg(unix)]
        {
            let (fd_a, fd_b) = unix_pipe::create_anonymous_socketpair()?;
            let transport_a = unix_pipe::UnixFdTransport::from_duplex_socket(fd_a)?;
            let transport_b = unix_pipe::UnixFdTransport::from_duplex_socket(fd_b)?;
            Ok(Self {
                parent: MemoryPipeChannel {
                    config,
                    transport: Box::new(transport_a),
                    send_gate: Some(Arc::clone(&parent_to_child_gate)),
                    recv_gate: Some(Arc::clone(&child_to_parent_gate)),
                    closed: false,
                },
                child: MemoryPipeChannel {
                    config,
                    transport: Box::new(transport_b),
                    send_gate: Some(child_to_parent_gate),
                    recv_gate: Some(parent_to_child_gate),
                    closed: false,
                },
            })
        }

        #[cfg(windows)]
        {
            let pipe_buf = u32::try_from(
                config
                    .max_frame_bytes
                    .saturating_add(IPC_FRAME_HEADER_LEN)
                    .min(64 * 1024),
            )
            .unwrap_or(64 * 1024);
            let (child_read, parent_write) = windows_pipe::create_anonymous_pipe(pipe_buf)?;
            let (parent_read, child_write) = windows_pipe::create_anonymous_pipe(pipe_buf)?;
            Ok(Self {
                parent: MemoryPipeChannel {
                    config,
                    transport: Box::new(windows_pipe::WindowsPipeTransport::from_files(
                        parent_read,
                        parent_write,
                    )),
                    send_gate: Some(Arc::clone(&parent_to_child_gate)),
                    recv_gate: Some(Arc::clone(&child_to_parent_gate)),
                    closed: false,
                },
                child: MemoryPipeChannel {
                    config,
                    transport: Box::new(windows_pipe::WindowsPipeTransport::from_files(
                        child_read,
                        child_write,
                    )),
                    send_gate: Some(child_to_parent_gate),
                    recv_gate: Some(parent_to_child_gate),
                    closed: false,
                },
            })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (parent_to_child_gate, child_to_parent_gate);
            Err(SandboxError::UnsupportedPlatform(
                "OS anonymous memory pipes require Unix or Windows".to_owned(),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Anonymous SharedMemoryRegion (Zero Disk Backing + ZeroizeOnDrop + Purgeable)
// ---------------------------------------------------------------------------

/// Underlying OS memory backing used by a [`SharedMemoryRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedMemoryBacking {
    /// Linux anonymous `memfd_create` + `mmap(MAP_SHARED)` (zero filesystem paths).
    LinuxMemfd,
    /// POSIX anonymous `mmap(MAP_SHARED | MAP_ANONYMOUS)` (zero filesystem paths).
    UnixAnonymousMmap,
    /// Windows pagefile-backed `CreateFileMappingW(INVALID_HANDLE_VALUE)` + `MapViewOfFile`.
    WindowsAnonymousMapping,
}

/// Anonymous OS-backed shared-memory segment for zero-disk plaintext / IPC transfer.
///
/// Implements [`Zeroize`], [`ZeroizeOnDrop`], and [`veil_crypto::Purgeable`], omits
/// `Serialize` and `Display`, redacts [`fmt::Debug`], and deterministically scrubs
/// the entire page-aligned mapped capacity on [`Purgeable::purge`] or [`Drop`].
pub struct SharedMemoryRegion {
    ptr: NonNull<u8>,
    capacity: usize,
    mapped_len: usize,
    backing: SharedMemoryBacking,
    locked: bool,
    core_dump_excluded: bool,
    purged: bool,
    #[cfg(target_os = "linux")]
    memfd: Option<std::os::fd::OwnedFd>,
    #[cfg(windows)]
    mapping_handle: Option<std::os::windows::io::OwnedHandle>,
}

// SAFETY: `SharedMemoryRegion` holds exclusive ownership of its mapped address range
// and OS descriptor/handle (`OwnedFd`/`OwnedHandle`); transferring ownership across
// threads preserves aliasing and drop invariants.
#[allow(unsafe_code)]
unsafe impl Send for SharedMemoryRegion {}

impl SharedMemoryRegion {
    /// Allocates an anonymous, zero-initialized shared-memory region of at least
    /// `capacity` bytes with zero filesystem backing.
    pub fn allocate(capacity: usize) -> Result<Self, SandboxError> {
        if capacity == 0 {
            return Err(SandboxError::SharedMemoryAllocationFailed(
                "shared memory capacity must be greater than zero".to_owned(),
            ));
        }
        let page_size = os_page_size();
        let mapped_len = round_up_to_page(capacity, page_size)?;
        allocate_os_shared_memory(capacity, mapped_len)
    }

    /// Registers this shared-memory region with `registry` so any lifecycle purge
    /// (`on_file_close`, `on_document_transition`, `on_idle_timeout`, `on_app_termination`)
    /// immediately scrubs the entire mapped memory segment.
    #[must_use]
    pub fn register_with_purge_registry(
        self,
        registry: &PurgeRegistry,
    ) -> SharedSecretHandle<Self> {
        registry.register_secret(self)
    }

    /// Returns the requested logical capacity in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the actual page-rounded mapped capacity in bytes.
    #[must_use]
    pub const fn mapped_len(&self) -> usize {
        self.mapped_len
    }

    /// Returns the OS backing mechanism used by this segment.
    #[must_use]
    pub const fn backing(&self) -> SharedMemoryBacking {
        self.backing
    }

    /// Returns `true` if the backing pages were pinned against swap (`mlock` / `VirtualLock`).
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns `true` if core-dump exclusion (`MADV_DONTDUMP` / `MADV_ZERO_WIRED_PAGES`) succeeded.
    #[must_use]
    pub const fn is_core_dump_excluded(&self) -> bool {
        self.core_dump_excluded
    }

    /// Returns `true` once [`Self::scrub`] / [`Purgeable::purge`] has zeroized this segment.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.purged
    }

    /// On Linux, returns the raw `memfd` descriptor if backed by `memfd_create`.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn memfd_raw_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.memfd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Writes `data` at byte `offset` within the region.
    pub fn write_at(&mut self, offset: usize, data: &[u8]) -> Result<(), SandboxError> {
        if self.purged {
            return Err(SandboxError::SharedMemoryPurged);
        }
        let end =
            offset
                .checked_add(data.len())
                .ok_or(SandboxError::SharedMemoryBoundsExceeded {
                    offset,
                    len: data.len(),
                    capacity: self.capacity,
                })?;
        if end > self.capacity {
            return Err(SandboxError::SharedMemoryBoundsExceeded {
                offset,
                len: data.len(),
                capacity: self.capacity,
            });
        }
        let slice = self.raw_slice_mut();
        slice[offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Reads `len` bytes starting at `offset` into a zeroizing buffer.
    pub fn read_at(&self, offset: usize, len: usize) -> Result<Zeroizing<Vec<u8>>, SandboxError> {
        if self.purged {
            return Err(SandboxError::SharedMemoryPurged);
        }
        let end = offset
            .checked_add(len)
            .ok_or(SandboxError::SharedMemoryBoundsExceeded {
                offset,
                len,
                capacity: self.capacity,
            })?;
        if end > self.capacity {
            return Err(SandboxError::SharedMemoryBoundsExceeded {
                offset,
                len,
                capacity: self.capacity,
            });
        }
        let slice = self.raw_slice();
        Ok(Zeroizing::new(slice[offset..end].to_vec()))
    }

    /// Returns an immutable view of the logical region bytes while not purged.
    pub fn as_slice(&self) -> Result<&[u8], SandboxError> {
        if self.purged {
            return Err(SandboxError::SharedMemoryPurged);
        }
        Ok(&self.raw_slice()[..self.capacity])
    }

    /// Returns a mutable view of the logical region bytes while not purged.
    pub fn as_mut_slice(&mut self) -> Result<&mut [u8], SandboxError> {
        if self.purged {
            return Err(SandboxError::SharedMemoryPurged);
        }
        let cap = self.capacity;
        Ok(&mut self.raw_slice_mut()[..cap])
    }

    /// Deterministically overwrites the entire mapped capacity (`0..mapped_len`)
    /// with zeros and marks the segment purged.
    pub fn scrub(&mut self) {
        self.zeroize_entire_mapping();
        self.purged = true;
    }

    /// Verifies whether every byte across the entire mapped capacity is currently `0x00`.
    ///
    /// Returns only a boolean so callers/tests can assert scrubbing without exposing bytes.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.raw_slice().iter().all(|&b| b == 0)
    }

    #[allow(unsafe_code)]
    fn raw_slice(&self) -> &[u8] {
        let ptr = self.ptr.as_ptr();
        let len = self.mapped_len;
        // SAFETY: `self.ptr` points to a valid live OS mapping of `self.mapped_len` bytes
        // owned exclusively by `self` until `Drop`.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }

    #[allow(unsafe_code)]
    fn raw_slice_mut(&mut self) -> &mut [u8] {
        let ptr = self.ptr.as_ptr();
        let len = self.mapped_len;
        // SAFETY: `self.ptr` points to a valid live writable OS mapping of `self.mapped_len` bytes
        // owned exclusively by `&mut self` until `Drop`.
        unsafe { core::slice::from_raw_parts_mut(ptr, len) }
    }

    fn zeroize_entire_mapping(&mut self) {
        self.raw_slice_mut().zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for SharedMemoryRegion {
    fn zeroize(&mut self) {
        self.scrub();
    }
}

impl ZeroizeOnDrop for SharedMemoryRegion {}

impl Purgeable for SharedMemoryRegion {
    fn purge(&mut self) {
        self.scrub();
    }

    fn is_purged(&self) -> bool {
        self.purged
    }
}

impl Drop for SharedMemoryRegion {
    fn drop(&mut self) {
        self.zeroize_entire_mapping();
        self.purged = true;
        if self.locked {
            os_unlock_mapping(self.ptr, self.mapped_len);
            self.locked = false;
        }
        os_unmap_shared_memory(self.ptr, self.mapped_len);
        #[cfg(target_os = "linux")]
        drop(self.memfd.take());
        #[cfg(windows)]
        drop(self.mapping_handle.take());
    }
}

impl fmt::Debug for SharedMemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedMemoryRegion")
            .field("capacity", &self.capacity)
            .field("mapped_len", &self.mapped_len)
            .field("backing", &self.backing)
            .field("locked", &self.locked)
            .field("core_dump_excluded", &self.core_dump_excluded)
            .field("purged", &self.purged)
            .field("contents", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn os_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let detected = detect_os_page_size();
        if detected >= 512 && detected.is_power_of_two() {
            detected
        } else {
            FALLBACK_PAGE_SIZE
        }
    })
}

fn round_up_to_page(size: usize, page_size: usize) -> Result<usize, SandboxError> {
    let rem = size % page_size;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(page_size - rem).ok_or_else(|| {
            SandboxError::SharedMemoryAllocationFailed("requested capacity overflows usize".into())
        })
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn detect_os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query taking no pointers.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw).unwrap_or(FALLBACK_PAGE_SIZE)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn detect_os_page_size() -> usize {
    use core::mem::MaybeUninit;
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    let mut info = MaybeUninit::<SYSTEM_INFO>::zeroed();
    let info_ptr = info.as_mut_ptr();
    // SAFETY: `info_ptr` points to writable `SYSTEM_INFO` storage.
    unsafe { GetSystemInfo(info_ptr) };
    // SAFETY: `GetSystemInfo` initializes all fields of `SYSTEM_INFO`.
    let initialized = unsafe { info.assume_init() };
    usize::try_from(initialized.dwPageSize).unwrap_or(FALLBACK_PAGE_SIZE)
}

#[cfg(not(any(unix, windows)))]
fn detect_os_page_size() -> usize {
    FALLBACK_PAGE_SIZE
}

#[cfg(unix)]
fn allocate_os_shared_memory(
    capacity: usize,
    mapped_len: usize,
) -> Result<SharedMemoryRegion, SandboxError> {
    #[cfg(target_os = "linux")]
    if let Some((ptr, fd)) = try_allocate_linux_memfd(mapped_len)? {
        let core_dump_excluded = os_exclude_core_dump(ptr, mapped_len);
        let locked = os_lock_mapping(ptr, mapped_len);
        return Ok(SharedMemoryRegion {
            ptr,
            capacity,
            mapped_len,
            backing: SharedMemoryBacking::LinuxMemfd,
            locked,
            core_dump_excluded,
            purged: false,
            memfd: Some(fd),
        });
    }

    let ptr = os_mmap_anonymous(mapped_len)?;
    let core_dump_excluded = os_exclude_core_dump(ptr, mapped_len);
    let locked = os_lock_mapping(ptr, mapped_len);
    Ok(SharedMemoryRegion {
        ptr,
        capacity,
        mapped_len,
        backing: SharedMemoryBacking::UnixAnonymousMmap,
        locked,
        core_dump_excluded,
        purged: false,
        #[cfg(target_os = "linux")]
        memfd: None,
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn try_allocate_linux_memfd(
    mapped_len: usize,
) -> Result<Option<(NonNull<u8>, std::os::fd::OwnedFd)>, SandboxError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let name = c"veil-sandbox-shm";
    let name_ptr = name.as_ptr();
    // SAFETY: `name_ptr` is a valid NUL-terminated static C string; `MFD_CLOEXEC` is a valid flag.
    let raw_fd = unsafe { libc::memfd_create(name_ptr, libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            return Ok(None);
        }
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "memfd_create failed: {err}"
        )));
    }
    // SAFETY: `raw_fd` is a freshly created, exclusively owned descriptor from `memfd_create`.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let off_len = libc::off_t::try_from(mapped_len).map_err(|_| {
        SandboxError::SharedMemoryAllocationFailed("mapped_len exceeds off_t".to_owned())
    })?;
    let fd_num = owned_fd.as_raw_fd();
    // SAFETY: `fd_num` is a live `memfd` descriptor owned exclusively by `owned_fd`.
    let trunc_rc = unsafe { libc::ftruncate(fd_num, off_len) };
    if trunc_rc != 0 {
        let err = io::Error::last_os_error();
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "ftruncate(memfd, {mapped_len}) failed: {err}"
        )));
    }
    // SAFETY: `fd_num` is sized to `mapped_len` bytes; `MAP_SHARED` maps the anonymous memfd.
    let raw_ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd_num,
            0,
        )
    };
    if raw_ptr == libc::MAP_FAILED || raw_ptr.is_null() {
        let err = io::Error::last_os_error();
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "mmap(memfd, {mapped_len}) failed: {err}"
        )));
    }
    let ptr = NonNull::new(raw_ptr.cast::<u8>()).ok_or_else(|| {
        SandboxError::SharedMemoryAllocationFailed("mmap returned null pointer".to_owned())
    })?;
    Ok(Some((ptr, owned_fd)))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_mmap_anonymous(mapped_len: usize) -> Result<NonNull<u8>, SandboxError> {
    // SAFETY: Anonymous `MAP_SHARED | MAP_ANONYMOUS` mapping of `mapped_len` zeroed bytes
    // with `fd = -1` and `offset = 0` touches no files and requires no input pointer.
    let raw_ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw_ptr == libc::MAP_FAILED || raw_ptr.is_null() {
        let err = io::Error::last_os_error();
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "mmap(MAP_ANONYMOUS, {mapped_len}) failed: {err}"
        )));
    }
    NonNull::new(raw_ptr.cast::<u8>()).ok_or_else(|| {
        SandboxError::SharedMemoryAllocationFailed("mmap returned null pointer".to_owned())
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn allocate_os_shared_memory(
    capacity: usize,
    mapped_len: usize,
) -> Result<SharedMemoryRegion, SandboxError> {
    use core::ptr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE,
    };

    let len_u64 = u64::try_from(mapped_len).map_err(|_| {
        SandboxError::SharedMemoryAllocationFailed("mapped_len exceeds u64".to_owned())
    })?;
    let size_high = u32::try_from(len_u64 >> 32).unwrap_or(0);
    let size_low = u32::try_from(len_u64 & 0xFFFF_FFFF).unwrap_or(0);

    // SAFETY: Passing `INVALID_HANDLE_VALUE` and null name creates a private, unnamed,
    // pagefile-backed anonymous section with zero disk files.
    let raw_handle = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            ptr::null(),
            PAGE_READWRITE,
            size_high,
            size_low,
            ptr::null(),
        )
    };
    if raw_handle.is_null() {
        let err = io::Error::last_os_error();
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "CreateFileMappingW failed: {err}"
        )));
    }
    // SAFETY: `raw_handle` is a newly created, non-null, exclusively owned Win32 section handle.
    let owned_handle = unsafe { OwnedHandle::from_raw_handle(raw_handle.cast()) };
    let handle_raw = owned_handle.as_raw_handle().cast();
    // SAFETY: `handle_raw` is a live section handle of size `mapped_len` bytes.
    let view = unsafe { MapViewOfFile(handle_raw, FILE_MAP_ALL_ACCESS, 0, 0, mapped_len) };
    let Some(ptr) = NonNull::new(view.Value.cast::<u8>()) else {
        let err = io::Error::last_os_error();
        return Err(SandboxError::SharedMemoryAllocationFailed(format!(
            "MapViewOfFile failed: {err}"
        )));
    };
    let locked = os_lock_mapping(ptr, mapped_len);
    Ok(SharedMemoryRegion {
        ptr,
        capacity,
        mapped_len,
        backing: SharedMemoryBacking::WindowsAnonymousMapping,
        locked,
        core_dump_excluded: false,
        purged: false,
        mapping_handle: Some(owned_handle),
    })
}

#[cfg(not(any(unix, windows)))]
fn allocate_os_shared_memory(
    _capacity: usize,
    _mapped_len: usize,
) -> Result<SharedMemoryRegion, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "anonymous shared memory requires Unix or Windows".to_owned(),
    ))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_lock_mapping(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` identify a live, page-aligned, exclusively owned mapping.
    unsafe { libc::mlock(addr, len) == 0 }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_lock_mapping(ptr: NonNull<u8>, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::VirtualLock;
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` identify a live, page-aligned, exclusively owned mapping.
    unsafe { VirtualLock(addr, len) != 0 }
}

#[cfg(not(any(unix, windows)))]
fn os_lock_mapping(_ptr: NonNull<u8>, _len: usize) -> bool {
    false
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_unlock_mapping(ptr: NonNull<u8>, len: usize) {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` match the page-aligned mapping previously passed to `mlock`.
    let _ = unsafe { libc::munlock(addr, len) };
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_unlock_mapping(ptr: NonNull<u8>, len: usize) {
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` match the page-aligned mapping previously passed to `VirtualLock`.
    let _ = unsafe { VirtualUnlock(addr, len) };
}

#[cfg(not(any(unix, windows)))]
fn os_unlock_mapping(_ptr: NonNull<u8>, _len: usize) {}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn os_exclude_core_dump(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` describe a live page-aligned mapping owned exclusively by caller.
    unsafe { libc::madvise(addr, len, libc::MADV_DONTDUMP) == 0 }
}

#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn os_exclude_core_dump(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` describe a live page-aligned mapping owned exclusively by caller.
    unsafe { libc::madvise(addr, len, libc::MADV_ZERO_WIRED_PAGES) == 0 }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
#[allow(dead_code)]
fn os_exclude_core_dump(_ptr: NonNull<u8>, _len: usize) -> bool {
    false
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_unmap_shared_memory(ptr: NonNull<u8>, len: usize) {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` match the live `mmap` region owned exclusively by `SharedMemoryRegion`.
    let _ = unsafe { libc::munmap(addr, len) };
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_unmap_shared_memory(ptr: NonNull<u8>, _len: usize) {
    use windows_sys::Win32::System::Memory::{MEMORY_MAPPED_VIEW_ADDRESS, UnmapViewOfFile};
    let view = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: ptr.as_ptr().cast::<core::ffi::c_void>(),
    };
    // SAFETY: `view` matches the live `MapViewOfFile` base address owned exclusively by `SharedMemoryRegion`.
    let _ = unsafe { UnmapViewOfFile(view) };
}

#[cfg(not(any(unix, windows)))]
fn os_unmap_shared_memory(_ptr: NonNull<u8>, _len: usize) {}
