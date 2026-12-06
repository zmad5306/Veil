//! Comprehensive integration test suite for `veil-sandbox` (Phase 3 Story #50).
//!
//! Covers:
//! - `SandboxPolicy::validate_hardened()` and `SandboxSpawnSpec::validate()` + redacted `Debug`
//! - `IpcFrame` framing, magic/version checks, pre-allocation size rejection, truncated stream errors
//! - `MemoryPipePair::new_os_pair`: bidirectional round-trip, bounded backpressure, idle timeout,
//!   fail-closed framing poisoning, peer close, and zero disk temp files
//! - `SharedMemoryRegion`: read/write, bounds/overflow checks, `PurgeRegistry` zeroization,
//!   post-purge rejection, redacted `Debug`, and Linux `memfd` verification
//! - `MockSandboxExecutor`: spawn, echo, early-exit/crash scrubbing, RAII `Drop` reaping, and
//!   prompt `PurgeRegistry::trigger()` worker stop + scrubbing
//! - `HardwareIsolationPosture`, `MockHardwareKeyProvider`, and `DisplayCaptureProtector` stub

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::io::Cursor;
use std::path::PathBuf;
use std::ptr::NonNull;
use std::str::FromStr;
use std::time::{Duration, Instant};

use raw_window_handle::{RawWindowHandle, Win32WindowHandle};
use veil_crypto::{PurgeReason, PurgeRegistry};
use veil_sandbox::display_capture::apply_display_capture_protection_raw;
use veil_sandbox::{
    ABSOLUTE_MAX_INHERITED_FDS, ABSOLUTE_MAX_IPC_FRAME_BYTES, ABSOLUTE_MAX_IPC_QUEUE_DEPTH,
    ABSOLUTE_MAX_IPC_TIMEOUT, DisplayCaptureMode, DisplayCaptureStatus, HardwareIsolationPosture,
    HardwareKeyProvider, IPC_FLAG_CONTROL, IPC_FLAG_END_OF_STREAM, IPC_FLAG_SENSITIVE_PAYLOAD,
    IPC_FRAME_HEADER_LEN, IPC_FRAME_MAGIC, IPC_PROTOCOL_VERSION, IpcFrame, MemoryPipeConfig,
    MemoryPipePair, MockHardwareKeyProvider, MockSandboxExecutor, OsPipeSandboxExecutor,
    SandboxError, SandboxExecutor, SandboxFallbackPolicy, SandboxPlatform, SandboxPolicy,
    SandboxSpawnSpec, SharedMemoryBacking, SharedMemoryRegion, decode_frame_header,
    encode_frame_header, read_frame_from_reader, write_frame_to_writer,
};

#[allow(unsafe_code)]
fn apply_synthetic_win32_handle_for_test(
    raw_handle: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    // SAFETY: Caller passes a synthetic `RawWindowHandle::Win32` (never an `AppKit`
    // pointer). On Windows `user32` validates `HWND` safely without dereferencing user
    // pointers, on macOS non-`AppKit` handles are rejected before touching `AppKit`,
    // and on Linux/other platforms the stub returns `UnsupportedOnPlatform`.
    unsafe { apply_display_capture_protection_raw(raw_handle, mode) }
}

#[test]
fn sandbox_policy_hardened_validation_and_bounds() {
    let default_policy = SandboxPolicy::hardened_default();
    assert_eq!(default_policy, SandboxPolicy::default());
    assert!(default_policy.validate_hardened().is_ok());
    assert!(!default_policy.allow_network);
    assert!(!default_policy.allow_clipboard);
    assert!(default_policy.disable_swap);
    assert_eq!(default_policy.fallback, SandboxFallbackPolicy::FailClosed);

    // Serde round-trip preserves all hardened fields.
    let serialized = serde_json::to_string(&default_policy).expect("serialize SandboxPolicy");
    let round_tripped: SandboxPolicy =
        serde_json::from_str(&serialized).expect("deserialize SandboxPolicy");
    assert_eq!(round_tripped, default_policy);

    // Network enabled MUST fail closed.
    let mut bad_net = default_policy.clone();
    bad_net.allow_network = true;
    assert!(matches!(
        bad_net.validate_hardened(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Clipboard enabled MUST fail closed.
    let mut bad_clip = default_policy.clone();
    bad_clip.allow_clipboard = true;
    assert!(matches!(
        bad_clip.validate_hardened(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Zero memory or zero PIDs MUST fail.
    let mut zero_mem = default_policy.clone();
    zero_mem.memory_limit_bytes = 0;
    assert!(matches!(
        zero_mem.validate_hardened(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let mut zero_pids = default_policy.clone();
    zero_pids.max_pids = 0;
    assert!(matches!(
        zero_pids.validate_hardened(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // CPU quota bounds: None, Some(1), Some(100) valid; Some(0), Some(101) rejected.
    for valid_quota in [None, Some(1), Some(100)] {
        let mut p = default_policy.clone();
        p.cpu_quota_percent = valid_quota;
        assert!(p.validate_hardened().is_ok());
    }
    for invalid_quota in [Some(0), Some(101)] {
        let mut p = default_policy.clone();
        p.cpu_quota_percent = invalid_quota;
        assert!(matches!(
            p.validate_hardened(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    // IPC max frame bytes and queue depth bounds.
    for bad_frame in [0, ABSOLUTE_MAX_IPC_FRAME_BYTES + 1] {
        let mut p = default_policy.clone();
        p.ipc_max_frame_bytes = bad_frame;
        assert!(matches!(
            p.validate_hardened(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }
    for bad_queue in [0, ABSOLUTE_MAX_IPC_QUEUE_DEPTH + 1] {
        let mut p = default_policy.clone();
        p.ipc_queue_depth = bad_queue;
        assert!(matches!(
            p.validate_hardened(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    // allowed_inherited_fds bounds: 0, > ABSOLUTE_MAX_INHERITED_FDS, usize::MAX rejected;
    // 1 and ABSOLUTE_MAX_INHERITED_FDS accepted by policy validation.
    for bad_fds in [0, ABSOLUTE_MAX_INHERITED_FDS + 1, usize::MAX] {
        let mut p = default_policy.clone();
        p.allowed_inherited_fds = bad_fds;
        assert!(matches!(
            p.validate_hardened(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }
    for ok_fds in [1, 2, ABSOLUTE_MAX_INHERITED_FDS] {
        let mut p = default_policy.clone();
        p.allowed_inherited_fds = ok_fds;
        assert!(p.validate_hardened().is_ok());
    }

    // Empty, whitespace-only, NUL-containing, relative, and parent-traversing readonly_mounts MUST be rejected.
    #[cfg(unix)]
    let abs_traversal = PathBuf::from("/opt/veil/../../etc/shadow");
    #[cfg(windows)]
    let abs_traversal = PathBuf::from(r"C:\veil\..\..\Windows\System32");

    for bad_mount in [
        PathBuf::new(),
        PathBuf::from("   "),
        PathBuf::from("/opt/\0bad"),
        PathBuf::from("relative/path"),
        PathBuf::from("../../etc/shadow"),
        abs_traversal,
    ] {
        let mut p = default_policy.clone();
        p.readonly_mounts.push(bad_mount);
        assert!(matches!(
            p.validate_hardened(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    // Clean absolute readonly_mounts path passes validation.
    #[cfg(unix)]
    let clean_abs = PathBuf::from("/opt/veil/runtime");
    #[cfg(windows)]
    let clean_abs = PathBuf::from(r"C:\veil\runtime");
    let mut good_mount = default_policy;
    good_mount.readonly_mounts.push(clean_abs);
    assert!(good_mount.validate_hardened().is_ok());
}

#[test]
fn sandbox_spawn_spec_validation_and_redacted_debug() {
    let valid = SandboxSpawnSpec::new("/usr/bin/veil-worker", "doc-worker-1")
        .with_args(["--mode", "SUPER_SECRET_ARG_VALUE"])
        .with_env("VEIL_SESSION_HINT", "SUPER_SECRET_ENV_VALUE")
        .with_working_dir("/tmp");
    assert!(valid.validate().is_ok());

    // Redacted Debug MUST NOT leak env values or positional argument contents.
    let debug_text = format!("{valid:?}");
    assert!(debug_text.contains("doc-worker-1"));
    assert!(debug_text.contains("VEIL_SESSION_HINT"));
    assert!(!debug_text.contains("SUPER_SECRET_ARG_VALUE"));
    assert!(!debug_text.contains("SUPER_SECRET_ENV_VALUE"));

    // Invalid program / label / args / env / working_dir cases.
    assert!(matches!(
        SandboxSpawnSpec::new("", "lbl").validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
    assert!(matches!(
        SandboxSpawnSpec::new("/bin/\0evil", "lbl").validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
    assert!(matches!(
        SandboxSpawnSpec::new("/bin/true", "   ").validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
    assert!(matches!(
        SandboxSpawnSpec::new("/bin/true", "lbl")
            .with_args(["ok", "bad\0arg"])
            .validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
    for (k, v) in [
        ("", "val"),
        ("A=B", "val"),
        ("KEY\0BAD", "val"),
        ("KEY", "VAL\0BAD"),
    ] {
        assert!(matches!(
            SandboxSpawnSpec::new("/bin/true", "lbl")
                .with_env(k, v)
                .validate(),
            Err(SandboxError::InvalidSpawnSpec(_))
        ));
    }
    assert!(matches!(
        SandboxSpawnSpec::new("/bin/true", "lbl")
            .with_working_dir("")
            .validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
    assert!(matches!(
        SandboxSpawnSpec::new("/bin/true", "lbl")
            .with_working_dir("/tmp/\0bad")
            .validate(),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
}

#[test]
fn ipc_frame_header_validation_oversized_rejection_and_redacted_debug() {
    let secret_bytes = b"DECRYPTED_CONFIDENTIAL_DOCUMENT_BYTES".to_vec();
    let frame = IpcFrame::sensitive_data(secret_bytes.clone());
    assert_eq!(frame.flags(), IPC_FLAG_SENSITIVE_PAYLOAD);
    assert_eq!(frame.payload(), secret_bytes.as_slice());

    // Redacted Debug MUST NEVER include plaintext payload contents.
    let debug_str = format!("{frame:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("DECRYPTED_CONFIDENTIAL_DOCUMENT_BYTES"));

    // Control and end-of-stream constructors.
    let ctrl = IpcFrame::control(b"ping".to_vec());
    assert_eq!(ctrl.flags(), IPC_FLAG_CONTROL);
    let eos = IpcFrame::end_of_stream();
    assert_eq!(eos.flags(), IPC_FLAG_END_OF_STREAM);
    assert_eq!(eos.payload(), b"");

    // Header encode/decode round-trip.
    let hdr = encode_frame_header(IPC_FLAG_SENSITIVE_PAYLOAD, 512, 1024).expect("encode header");
    assert_eq!(&hdr[0..4], &IPC_FRAME_MAGIC);
    let (flags, len) = decode_frame_header(&hdr, 1024).expect("decode header");
    assert_eq!(flags, IPC_FLAG_SENSITIVE_PAYLOAD);
    assert_eq!(len, 512);

    // Oversized encode rejected.
    assert!(matches!(
        encode_frame_header(IPC_FLAG_CONTROL, 2048, 1024),
        Err(SandboxError::IpcFrameTooLarge {
            len: 2048,
            max: 1024
        })
    ));

    // Invalid magic rejected.
    let mut bad_magic = hdr;
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_frame_header(&bad_magic, 1024),
        Err(SandboxError::IpcProtocolViolation(_))
    ));

    // Unsupported version rejected.
    let mut bad_ver = hdr;
    bad_ver[4..6].copy_from_slice(&(IPC_PROTOCOL_VERSION + 1).to_be_bytes());
    assert!(matches!(
        decode_frame_header(&bad_ver, 1024),
        Err(SandboxError::IpcProtocolViolation(_))
    ));

    // Oversized frame header (`u32::MAX` bytes) MUST be rejected BEFORE allocating payload.
    let mut huge_hdr = [0u8; IPC_FRAME_HEADER_LEN];
    huge_hdr[0..4].copy_from_slice(&IPC_FRAME_MAGIC);
    huge_hdr[4..6].copy_from_slice(&IPC_PROTOCOL_VERSION.to_be_bytes());
    huge_hdr[6..8].copy_from_slice(&IPC_FLAG_SENSITIVE_PAYLOAD.to_be_bytes());
    huge_hdr[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut huge_cursor = Cursor::new(huge_hdr.to_vec());
    assert!(matches!(
        read_frame_from_reader(&mut huge_cursor, 4096),
        Err(SandboxError::IpcFrameTooLarge { max: 4096, .. })
    ));

    // Stream write/read round-trip + EOF + truncated header + truncated payload.
    let mut wire = Vec::new();
    write_frame_to_writer(&mut wire, &frame, 4096).expect("write frame");
    let mut reader = Cursor::new(wire.clone());
    let decoded = read_frame_from_reader(&mut reader, 4096).expect("read frame");
    assert_eq!(decoded, frame);
    assert!(matches!(
        read_frame_from_reader(&mut reader, 4096),
        Err(SandboxError::IpcClosed)
    ));

    let mut trunc_hdr = Cursor::new(wire[..5].to_vec());
    assert!(matches!(
        read_frame_from_reader(&mut trunc_hdr, 4096),
        Err(SandboxError::IpcProtocolViolation(_))
    ));

    let mut trunc_payload = Cursor::new(wire[..wire.len() - 3].to_vec());
    assert!(matches!(
        read_frame_from_reader(&mut trunc_payload, 4096),
        Err(SandboxError::IpcProtocolViolation(_))
    ));

    let zeroizing_payload = frame.into_zeroizing_payload();
    assert_eq!(zeroizing_payload.as_slice(), secret_bytes.as_slice());
}

#[test]
fn memory_pipe_pair_bidirectional_backpressure_timeout_close_and_zero_disk_files() {
    let monitored_dir = tempfile::tempdir().expect("create monitored dir");
    let before_entries = std::fs::read_dir(monitored_dir.path())
        .expect("read dir before")
        .count();
    assert_eq!(before_entries, 0);

    let cfg = MemoryPipeConfig {
        max_frame_bytes: 4096,
        queue_depth: 2,
        io_timeout: Duration::from_millis(80),
    };
    let mut pair = MemoryPipePair::new_os_pair(cfg).expect("allocate OS memory pipe pair");

    // Idle recv_frame MUST time out without poisoning/closing the channel.
    let timeout_err = pair
        .child
        .recv_frame()
        .expect_err("idle recv should time out");
    assert!(matches!(
        timeout_err,
        SandboxError::IpcBackpressureTimeout { .. }
    ));
    assert!(!pair.child.is_closed());

    // Bidirectional round-trip works cleanly after idle timeout.
    let req = IpcFrame::sensitive_data(b"hello-from-parent".to_vec());
    pair.parent.send_frame(&req).expect("parent send");
    let got_req = pair.child.recv_frame().expect("child recv");
    assert_eq!(got_req, req);

    let resp = IpcFrame::control(b"ack-from-child".to_vec());
    pair.child.send_frame(&resp).expect("child send");
    let got_resp = pair.parent.recv_frame().expect("parent recv");
    assert_eq!(got_resp, resp);

    // Bounded queue_depth = 2 backpressure enforcement: 2 queued sends succeed, 3rd times out.
    let f1 = IpcFrame::control(b"frame-1".to_vec());
    let f2 = IpcFrame::control(b"frame-2".to_vec());
    let f3 = IpcFrame::control(b"frame-3".to_vec());
    pair.parent.send_frame(&f1).expect("send 1 within queue");
    pair.parent.send_frame(&f2).expect("send 2 within queue");

    let bp_err = pair
        .parent
        .send_frame(&f3)
        .expect_err("3rd frame must hit bounded backpressure");
    assert!(matches!(
        bp_err,
        SandboxError::IpcBackpressureTimeout { .. }
    ));
    assert!(
        !pair.parent.is_closed(),
        "queue backpressure timeout before writing bytes must not poison channel"
    );

    // Once peer drains one frame, sender unblocks and delivers frame 3.
    assert_eq!(pair.child.recv_frame().expect("drain 1"), f1);
    pair.parent
        .send_frame(&f3)
        .expect("send 3 succeeds after peer drains");
    assert_eq!(pair.child.recv_frame().expect("drain 2"), f2);
    assert_eq!(pair.child.recv_frame().expect("drain 3"), f3);

    // Peer close produces clean IpcClosed.
    pair.parent.close();
    assert!(pair.parent.is_closed());
    assert!(matches!(
        pair.child.recv_frame(),
        Err(SandboxError::IpcClosed)
    ));

    // Malformed raw bytes poison/close the receiver fail-closed so framing cannot desync.
    let mut bad_pair = MemoryPipePair::new_os_pair(cfg).expect("allocate second pair");
    bad_pair
        .parent
        .send_raw_bytes(b"BAD!_GARBAGE_HEADER")
        .expect("write raw bad bytes");
    assert!(matches!(
        bad_pair.child.recv_frame(),
        Err(SandboxError::IpcProtocolViolation(_))
    ));
    assert!(bad_pair.child.is_closed());
    assert!(matches!(
        bad_pair.child.recv_frame(),
        Err(SandboxError::IpcClosed)
    ));

    let after_entries = std::fs::read_dir(monitored_dir.path())
        .expect("read dir after")
        .count();
    assert_eq!(after_entries, 0, "memory pipe IPC must create zero files");
}

#[test]
fn memory_pipe_config_rejects_excessive_and_max_io_timeout_without_panic() {
    let valid_at_max = MemoryPipeConfig {
        max_frame_bytes: 4096,
        queue_depth: 4,
        io_timeout: ABSOLUTE_MAX_IPC_TIMEOUT,
    };
    assert!(valid_at_max.validate().is_ok());

    for bad_timeout in [
        Duration::ZERO,
        ABSOLUTE_MAX_IPC_TIMEOUT + Duration::from_millis(1),
        Duration::MAX,
    ] {
        let cfg = MemoryPipeConfig {
            max_frame_bytes: 4096,
            queue_depth: 4,
            io_timeout: bad_timeout,
        };
        assert!(matches!(
            cfg.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));
        assert!(matches!(
            MemoryPipePair::new_os_pair(cfg),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let policy = SandboxPolicy::hardened_default();
        let spec = SandboxSpawnSpec::new("/nonexistent/worker", "bad-timeout-worker");
        let reg = PurgeRegistry::new();
        let mock_exec = MockSandboxExecutor::new_echo().with_io_timeout(bad_timeout);
        assert!(matches!(
            mock_exec.spawn(spec.clone(), &policy, &reg),
            Err(SandboxError::InvalidPolicy(_))
        ));
        let os_exec = OsPipeSandboxExecutor::new().with_io_timeout(bad_timeout);
        assert!(matches!(
            os_exec.spawn(spec, &policy, &reg),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }
}

#[test]
fn memory_pipe_pair_large_frame_write_timeout_against_non_reading_peer() {
    // 1 MiB exceeds the Win32 64 KiB overlapped named-pipe buffer, macOS socketpair buffer,
    // and Linux AF_UNIX socketpair buffer in a single write.
    let cfg = MemoryPipeConfig {
        max_frame_bytes: 2 * 1024 * 1024,
        queue_depth: 2,
        io_timeout: Duration::from_millis(150),
    };
    let mut pair = MemoryPipePair::new_os_pair(cfg).expect("allocate OS pair for write timeout");

    let large_frame = IpcFrame::sensitive_data(vec![0xCDu8; 1024 * 1024]);
    let start = Instant::now();
    let err = pair
        .parent
        .send_frame(&large_frame)
        .expect_err("large write to non-reading peer MUST time out cleanly");
    assert!(
        matches!(err, SandboxError::IpcBackpressureTimeout { .. }),
        "expected IpcBackpressureTimeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "write timeout must bound parent send promptly"
    );
    assert!(
        pair.parent.is_closed(),
        "partial write timeout MUST poison/close the channel fail-closed"
    );
}

#[test]
fn shared_memory_region_rw_bounds_purge_redaction_and_linux_backing() {
    assert!(matches!(
        SharedMemoryRegion::allocate(0),
        Err(SandboxError::SharedMemoryAllocationFailed(_))
    ));
    assert!(matches!(
        SharedMemoryRegion::allocate(usize::MAX),
        Err(SandboxError::SharedMemoryAllocationFailed(_))
    ));
    let over_isize_max = usize::try_from(isize::MAX)
        .expect("isize::MAX fits in usize")
        .saturating_add(1);
    assert!(matches!(
        SharedMemoryRegion::allocate(over_isize_max),
        Err(SandboxError::SharedMemoryAllocationFailed(_))
    ));

    let mut shm = SharedMemoryRegion::allocate(100).expect("allocate shared memory");
    assert_eq!(shm.capacity(), 100);
    assert!(shm.mapped_len() >= 100);
    assert!(shm.is_all_zero());
    assert!(!shm.is_purged());

    #[cfg(target_os = "linux")]
    {
        assert_eq!(shm.backing(), SharedMemoryBacking::LinuxMemfd);
        assert!(shm.memfd_raw_fd().is_some());
    }
    #[cfg(target_os = "macos")]
    {
        assert_eq!(shm.backing(), SharedMemoryBacking::UnixAnonymousMmap);
    }
    #[cfg(windows)]
    {
        assert_eq!(shm.backing(), SharedMemoryBacking::WindowsAnonymousMapping);
    }

    let secret = b"TOP_SECRET_SHM_DOCUMENT_PAYLOAD";
    shm.write_at(16, secret).expect("write into shm");
    assert!(!shm.is_all_zero());
    let read_back = shm.read_at(16, secret.len()).expect("read back from shm");
    assert_eq!(read_back.as_slice(), secret);
    assert_eq!(
        &shm.as_slice().expect("slice")[16..16 + secret.len()],
        secret
    );

    // Redacted Debug MUST NOT leak memory contents.
    let debug_out = format!("{shm:?}");
    assert!(debug_out.contains("[REDACTED]"));
    assert!(!debug_out.contains("TOP_SECRET_SHM_DOCUMENT_PAYLOAD"));

    // Out-of-bounds and arithmetic overflow checks.
    assert!(matches!(
        shm.write_at(95, b"123456"),
        Err(SandboxError::SharedMemoryBoundsExceeded { .. })
    ));
    assert!(matches!(
        shm.write_at(usize::MAX, b"x"),
        Err(SandboxError::SharedMemoryBoundsExceeded { .. })
    ));
    assert!(matches!(
        shm.read_at(90, 20),
        Err(SandboxError::SharedMemoryBoundsExceeded { .. })
    ));
    assert!(matches!(
        shm.read_at(usize::MAX, 1),
        Err(SandboxError::SharedMemoryBoundsExceeded { .. })
    ));

    // Register with PurgeRegistry and verify trigger scrubs entire mapped region.
    let registry = PurgeRegistry::new();
    let handle = shm.register_with_purge_registry(&registry);
    registry.trigger(PurgeReason::FileClose);

    handle.with_lock(|region| {
        assert!(region.is_purged());
        assert!(region.is_all_zero());
        assert!(matches!(
            region.read_at(0, 4),
            Err(SandboxError::SharedMemoryPurged)
        ));
        assert!(matches!(
            region.write_at(0, b"nope"),
            Err(SandboxError::SharedMemoryPurged)
        ));
        assert!(matches!(
            region.as_slice(),
            Err(SandboxError::SharedMemoryPurged)
        ));
        assert!(matches!(
            region.as_mut_slice(),
            Err(SandboxError::SharedMemoryPurged)
        ));
    });
}

#[test]
fn mock_sandbox_executor_echo_crash_scrub_reap_and_purge() {
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new("mock-worker", "mock-doc-worker");

    // 1. Fail-closed on unhardened policy.
    let exec = MockSandboxExecutor::new_echo()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_millis(500));
    assert_eq!(exec.name(), "mock-sandbox-executor");
    assert_eq!(exec.platform(), SandboxPlatform::Mock);
    assert!(exec.capabilities().anonymous_memory_pipe);

    let mut bad_policy = policy.clone();
    bad_policy.allow_network = true;
    let reg = PurgeRegistry::new();
    assert!(matches!(
        exec.spawn(spec.clone(), &bad_policy, &reg),
        Err(SandboxError::InvalidPolicy(_))
    ));
    assert_eq!(exec.spawn_count(), 0);

    // 2. Echo round-trip + explicit idempotent terminate_and_reap + shared-memory scrub.
    let mut proc_handle = exec.spawn(spec.clone(), &policy, &reg).expect("spawn mock");
    assert!(proc_handle.pid().is_some());
    assert!(proc_handle.is_alive().expect("alive check"));
    assert_eq!(exec.spawn_count(), 1);
    assert_eq!(exec.reap_count(), 0);

    let shm = proc_handle
        .shared_memory()
        .expect("mock exposes shared memory")
        .clone();
    shm.with_lock(|r| r.write_at(0, b"PLAINTEXT_IN_MOCK_SHM").expect("write shm"));
    assert!(!shm.with_lock(|r| r.is_all_zero()));

    let msg = IpcFrame::sensitive_data(b"mock-roundtrip-payload".to_vec());
    proc_handle.channel().send_frame(&msg).expect("send echo");
    let echoed = proc_handle.channel().recv_frame().expect("recv echo");
    assert_eq!(echoed, msg);

    let exit1 = proc_handle.terminate_and_reap().expect("terminate 1");
    assert!(exit1.reaped);
    assert!(exit1.forced_termination);
    assert!(!proc_handle.is_alive().expect("dead after reap"));
    assert_eq!(exec.reap_count(), 1);
    assert!(shm.with_lock(|r| r.is_all_zero()));
    assert!(shm.with_lock(|r| r.is_purged()));

    // Idempotent second terminate_and_reap returns the exact cached status and does not double-count.
    let exit2 = proc_handle.terminate_and_reap().expect("terminate 2");
    assert_eq!(exit1, exit2);
    assert_eq!(exec.reap_count(), 1);
    drop(proc_handle);
    assert_eq!(exec.reap_count(), 1);

    // 3. RAII Drop deterministically reaps and scrubs shared memory.
    let shm_drop = {
        let drop_proc = exec.spawn(spec.clone(), &policy, &reg).expect("spawn drop");
        let shm_ref = drop_proc.shared_memory().expect("shm").clone();
        shm_ref.with_lock(|r| r.write_at(0, b"DROP_MUST_SCRUB").expect("write"));
        assert_eq!(exec.spawn_count(), 2);
        assert_eq!(exec.reap_count(), 1);
        shm_ref
    };
    assert_eq!(exec.reap_count(), exec.spawn_count());
    assert!(shm_drop.with_lock(|r| r.is_all_zero()));

    // 4. Simulated worker crash (handler returns None) immediately scrubs shared memory.
    let crash_exec = MockSandboxExecutor::with_handler(|frame| {
        if frame.payload() == b"CRASH" {
            None
        } else {
            Some(frame)
        }
    })
    .with_io_timeout(Duration::from_millis(500));
    let mut crash_proc = crash_exec
        .spawn(spec.clone(), &policy, &reg)
        .expect("spawn crash mock");
    let crash_shm = crash_proc.shared_memory().expect("shm").clone();
    crash_shm.with_lock(|r| r.write_at(0, b"CRASH_SCRUB_SENTINEL").expect("write"));

    crash_proc
        .channel()
        .send_frame(&IpcFrame::control(b"CRASH".to_vec()))
        .expect("send crash trigger");

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while crash_proc.is_alive().expect("is_alive") && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !crash_proc.is_alive().expect("is_alive after crash"),
        "mock worker should exit immediately on simulated crash"
    );
    assert!(
        crash_shm.with_lock(|r| r.is_all_zero()),
        "shared memory MUST be scrubbed immediately upon worker crash"
    );
    drop(crash_proc);
    assert_eq!(crash_exec.reap_count(), crash_exec.spawn_count());

    // 5. PurgeRegistry::trigger() scrubs shared memory immediately and stops idle worker promptly.
    let purge_reg = PurgeRegistry::new();
    let mut purge_proc = exec
        .spawn(spec, &policy, &purge_reg)
        .expect("spawn purge mock");
    let purge_shm = purge_proc.shared_memory().expect("shm").clone();
    purge_shm.with_lock(|r| r.write_at(0, b"PURGE_SCRUB_SENTINEL").expect("write"));

    let trigger_start = Instant::now();
    purge_reg.trigger(PurgeReason::AppTermination);

    assert!(purge_shm.with_lock(|r| r.is_all_zero()));
    assert!(purge_shm.with_lock(|r| r.is_purged()));

    let stop_deadline = Instant::now() + Duration::from_secs(2);
    while purge_proc.is_alive().expect("poll alive") && Instant::now() < stop_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !purge_proc.is_alive().expect("alive after purge"),
        "idle mock worker must stop promptly on PurgeRegistry::trigger()"
    );
    assert!(
        trigger_start.elapsed() < Duration::from_secs(2),
        "purge worker teardown should not block for the full 5s default io_timeout"
    );

    // 6. PurgeRegistry::trigger() immediately wakes a mock worker blocked in `send_frame()`
    // on a saturated backpressure gate without waiting for the long `io_timeout`.
    let mut blocked_policy = policy;
    blocked_policy.ipc_queue_depth = 1;
    let blocked_exec = MockSandboxExecutor::new_echo()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(3));
    let blocked_reg = PurgeRegistry::new();
    let blocked_spec = SandboxSpawnSpec::new("mock-worker", "mock-blocked-send-purge");
    let mut blocked_proc = blocked_exec
        .spawn(blocked_spec, &blocked_policy, &blocked_reg)
        .expect("spawn blocked-send mock");
    // Send two frames without reading replies: reply #1 fills the single child->parent slot,
    // and reply #2 blocks the mock worker inside `child_channel.send_frame(&reply)`.
    blocked_proc
        .channel()
        .send_frame(&IpcFrame::control(b"fill-slot-1".to_vec()))
        .expect("send frame 1");
    std::thread::sleep(Duration::from_millis(40));
    blocked_proc
        .channel()
        .send_frame(&IpcFrame::control(b"block-worker-2".to_vec()))
        .expect("send frame 2");
    std::thread::sleep(Duration::from_millis(40));

    let wake_start = Instant::now();
    blocked_reg.trigger(PurgeReason::AppTermination);
    let wake_deadline = Instant::now() + Duration::from_secs(1);
    while blocked_proc.is_alive().expect("poll blocked alive") && Instant::now() < wake_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !blocked_proc.is_alive().expect("blocked worker stopped"),
        "PurgeRegistry::trigger() MUST wake QueueBackpressureGate immediately"
    );
    assert!(
        wake_start.elapsed() < Duration::from_secs(1),
        "blocked mock worker should wake well before 3s io_timeout"
    );
}

#[test]
fn os_pipe_sandbox_executor_rejects_invalid_policy_and_spec() {
    let exec = OsPipeSandboxExecutor::new();
    assert_eq!(exec.name(), "os-anonymous-pipe");
    assert!(exec.capabilities().anonymous_memory_pipe);

    let reg = PurgeRegistry::new();
    let mut bad_policy = SandboxPolicy::hardened_default();
    bad_policy.allow_network = true;
    let spec = SandboxSpawnSpec::new("/nonexistent/binary", "bad-policy-test");
    assert!(matches!(
        exec.spawn(spec.clone(), &bad_policy, &reg),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // OsPipeSandboxExecutor requires at least 2 inherited stdio pipe FDs (`stdin`/`stdout`).
    let mut single_fd_policy = SandboxPolicy::hardened_default();
    single_fd_policy.allowed_inherited_fds = 1;
    assert!(single_fd_policy.validate_hardened().is_ok());
    assert!(matches!(
        exec.spawn(spec, &single_fd_policy, &reg),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let good_policy = SandboxPolicy::hardened_default();
    let bad_spec = SandboxSpawnSpec::new("", "empty-program");
    assert!(matches!(
        exec.spawn(bad_spec, &good_policy, &reg),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
}

#[test]
fn hardware_isolation_posture_mock_provider_and_display_capture_stub() {
    // Canonical posture string / FromStr / Display / serde / is_hardware_backed checks.
    let all_postures = [
        (
            HardwareIsolationPosture::SoftwareOnly,
            "software_only",
            false,
        ),
        (
            HardwareIsolationPosture::WindowsVbsEnclave,
            "windows_vbs_enclave",
            true,
        ),
        (
            HardwareIsolationPosture::AppleSecureEnclave,
            "apple_secure_enclave",
            true,
        ),
        (
            HardwareIsolationPosture::LinuxKernelHardened,
            "linux_kernel_hardened",
            false,
        ),
    ];
    for (posture, expected_str, expected_hw) in all_postures {
        assert_eq!(posture.as_str(), expected_str);
        assert_eq!(posture.to_string(), expected_str);
        assert_eq!(
            HardwareIsolationPosture::from_str(expected_str).expect("parse posture"),
            posture
        );
        assert_eq!(posture.is_hardware_backed(), expected_hw);

        let json = serde_json::to_string(&posture).expect("serialize posture");
        assert_eq!(json, format!("\"{expected_str}\""));
        let parsed: HardwareIsolationPosture =
            serde_json::from_str(&json).expect("deserialize posture");
        assert_eq!(parsed, posture);
    }
    assert!(matches!(
        HardwareIsolationPosture::from_str("unknown_tier"),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Available hardware key provider flow.
    let provider = MockHardwareKeyProvider::new(HardwareIsolationPosture::WindowsVbsEnclave);
    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::WindowsVbsEnclave
    );
    assert!(provider.is_hardware_backed());
    let report = provider.posture_report();
    assert_eq!(report.posture, HardwareIsolationPosture::WindowsVbsEnclave);
    assert!(report.verified);

    let key_handle = provider
        .generate_device_key("dev-hw-key-1")
        .expect("generate device key");
    assert_eq!(key_handle.key_id, "dev-hw-key-1");
    assert_eq!(key_handle.public_key_bytes.len(), 32);
    assert!(key_handle.hardware_backed);
    assert_eq!(provider.key_count(), 1);

    let peer_a = [0x11u8; 32];
    let peer_b = [0x22u8; 32];
    let shared_a1 = provider
        .derive_shared_secret("dev-hw-key-1", &peer_a)
        .expect("derive shared secret A1");
    let shared_a2 = provider
        .derive_shared_secret("dev-hw-key-1", &peer_a)
        .expect("derive shared secret A2");
    let shared_b = provider
        .derive_shared_secret("dev-hw-key-1", &peer_b)
        .expect("derive shared secret B");
    assert_eq!(shared_a1.as_slice(), shared_a2.as_slice());
    assert_ne!(shared_a1.as_slice(), shared_b.as_slice());

    // Negative validations on MockHardwareKeyProvider.
    assert!(matches!(
        provider.generate_device_key("   "),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));
    assert!(matches!(
        provider.derive_shared_secret("dev-hw-key-1", &[0u8; 16]),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));
    assert!(matches!(
        provider.derive_shared_secret("missing-key", &peer_a),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));

    let sig1 = provider
        .sign_challenge("dev-hw-key-1", b"attestation-nonce-1")
        .expect("sign challenge");
    let sig2 = provider
        .sign_challenge("dev-hw-key-1", b"attestation-nonce-2")
        .expect("sign second challenge");
    assert_eq!(sig1.len(), 32);
    assert_ne!(sig1, sig2);
    assert!(matches!(
        provider.sign_challenge("dev-hw-key-1", b""),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));

    // Debug format exposes metadata/key_count only.
    let dbg_provider = format!("{provider:?}");
    assert!(dbg_provider.contains("key_count: 1"));

    // Unavailable provider degrades cleanly to SoftwareOnly and rejects key ops.
    let unavailable =
        MockHardwareKeyProvider::unavailable(HardwareIsolationPosture::AppleSecureEnclave);
    assert_eq!(
        unavailable.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!unavailable.is_hardware_backed());
    let unavail_report = unavailable.posture_report();
    assert_eq!(
        unavail_report.posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!unavail_report.verified);
    assert!(matches!(
        unavailable.generate_device_key("k1"),
        Err(SandboxError::HardwareKeyUnavailable(_))
    ));

    // Native display-capture protection rejects synthetic/mismatched handles on Windows
    // (`ERROR_INVALID_WINDOW_HANDLE`) and macOS (mismatched `Win32` handle), while
    // platforms without a native affinity API return `UnsupportedOnPlatform`.
    let non_zero_hwnd = std::num::NonZeroIsize::new(1).expect("non-zero synthetic hwnd");
    let raw_handle = RawWindowHandle::Win32(Win32WindowHandle::new(non_zero_hwnd));
    let _ = NonNull::<u8>::dangling();
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let err = apply_synthetic_win32_handle_for_test(
            raw_handle,
            DisplayCaptureMode::ExcludeFromCapture,
        )
        .expect_err("synthetic Win32 HWND(1) must fail closed on Windows and macOS");
        assert!(matches!(
            err,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let status = apply_synthetic_win32_handle_for_test(
            raw_handle,
            DisplayCaptureMode::ExcludeFromCapture,
        )
        .expect("stub returns Ok(UnsupportedOnPlatform)");
        assert_eq!(
            status,
            DisplayCaptureStatus::UnsupportedOnPlatform {
                platform: std::env::consts::OS.to_owned(),
            }
        );
    }

    let sample_status = DisplayCaptureStatus::Protected {
        mode: DisplayCaptureMode::MonitorOnly,
        verified_readback: true,
    };
    let status_json =
        serde_json::to_string(&sample_status).expect("serialize DisplayCaptureStatus");
    let status_parsed: DisplayCaptureStatus =
        serde_json::from_str(&status_json).expect("deserialize DisplayCaptureStatus");
    assert_eq!(status_parsed, sample_status);
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_pid_is_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs only an existence/permission probe without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn wait_for_pid_file(path: &std::path::Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            if let Ok(pid) = trimmed.parse::<u32>()
                && pid > 1
            {
                return pid;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for grandchild pid file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !unix_pid_is_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !unix_pid_is_alive(pid)
}

#[cfg(unix)]
#[test]
fn os_pipe_executor_kills_child_and_grandchild_process_tree_on_terminate_and_drop() {
    let temp = tempfile::tempdir().expect("create tempdir for grandchild pid files");
    let executor = OsPipeSandboxExecutor::new();
    let mut policy = SandboxPolicy::hardened_default();
    policy.mitigations.disallow_child_process_creation = false;

    for explicit_terminate in [true, false] {
        let pid_file = temp.path().join(if explicit_terminate {
            "grandchild-explicit.pid"
        } else {
            "grandchild-drop.pid"
        });
        let script = format!(
            "sleep 30 & echo $! > '{}'; exec sleep 30",
            pid_file.display()
        );
        let spec = SandboxSpawnSpec::new("/bin/sh", "grandchild-tree-worker")
            .with_args(["-c", &script])
            .with_env("PATH", "/usr/bin:/bin");
        let registry = PurgeRegistry::new();
        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn sh worker with sleep grandchild");

        let child_pid = proc.pid().expect("child pid present");
        let grandchild_pid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
        assert_ne!(child_pid, grandchild_pid);
        assert!(
            unix_pid_is_alive(grandchild_pid),
            "grandchild pid {grandchild_pid} should be running before teardown"
        );

        if explicit_terminate {
            let status = proc
                .terminate_and_reap()
                .expect("terminate_and_reap succeeds");
            assert!(status.reaped);
            assert!(status.forced_termination);
        } else {
            drop(proc);
        }

        assert!(
            wait_for_pid_exit(child_pid, Duration::from_secs(3)),
            "child pid {child_pid} must be terminated (explicit={explicit_terminate})"
        );
        assert!(
            wait_for_pid_exit(grandchild_pid, Duration::from_secs(3)),
            "grandchild pid {grandchild_pid} must NOT survive teardown (explicit={explicit_terminate})"
        );
    }
}
