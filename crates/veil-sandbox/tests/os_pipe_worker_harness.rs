//! Real OS child-process integration test harness for [`OsPipeSandboxExecutor`].
//!
//! Configured with `harness = false` in `crates/veil-sandbox/Cargo.toml` so that when
//! spawned by [`OsPipeSandboxExecutor`] with `VEIL_SANDBOX_CHILD_MODE` in `env_allowlist`,
//! this binary speaks pure binary framed IPC on `stdin`/`stdout` with ZERO `libtest`
//! stdout banner contamination across Linux, macOS, and Windows.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veil_crypto::{PurgeReason, PurgeRegistry};
use veil_sandbox::{
    IPC_FLAG_END_OF_STREAM, IPC_FLAG_SENSITIVE_PAYLOAD, IpcFrame, OsPipeSandboxExecutor,
    SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec, SharedMemoryRegion,
    encode_frame_header, read_frame_from_reader, write_frame_to_writer,
};

const CHILD_MODE_ENV: &str = "VEIL_SANDBOX_CHILD_MODE";
const ALLOWED_ENV_KEY: &str = "VEIL_ALLOWED_TOKEN";
const ALLOWED_ENV_VAL: &str = "allowlist-ok-50";
const MAX_FRAME_BYTES: usize = 256 * 1024;

fn main() -> ExitCode {
    if let Ok(mode) = std::env::var(CHILD_MODE_ENV) {
        return run_child_worker(&mode);
    }

    test_real_child_clear_env_and_bidirectional_ipc_zero_disk_files();
    test_real_child_unix_rlimit_core_is_zero_across_exec();
    test_real_child_crash_detected_reaped_and_scrubbed();
    test_real_child_drop_deterministically_kills_reaps_and_scrubs();
    test_real_child_purge_registry_kills_reaps_and_scrubs_after_kill();
    test_real_child_fast_exit_race_reaping_is_deterministic_and_idempotent();
    test_real_child_mid_frame_truncation_reports_protocol_violation();
    test_real_child_write_timeout_against_non_reading_child();

    ExitCode::SUCCESS
}

fn run_child_worker(mode: &str) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    match mode {
        "echo_env" => loop {
            match read_frame_from_reader(&mut stdin, MAX_FRAME_BYTES) {
                Ok(frame) => {
                    if (frame.flags() & IPC_FLAG_END_OF_STREAM) != 0 {
                        return ExitCode::SUCCESS;
                    }
                    let reply = if frame.payload() == b"CHECK_ENV" {
                        let parent_var_stripped = std::env::var_os("CARGO_MANIFEST_DIR").is_none();
                        let allowed_val = std::env::var(ALLOWED_ENV_KEY).unwrap_or_default();
                        let summary =
                            format!("parent_stripped={parent_var_stripped};allowed={allowed_val}");
                        IpcFrame::control(summary.into_bytes())
                    } else if frame.payload() == b"CHECK_RLIMIT_CORE" {
                        IpcFrame::control(query_child_rlimit_core().into_bytes())
                    } else {
                        frame
                    };
                    if write_frame_to_writer(&mut stdout, &reply, MAX_FRAME_BYTES).is_err() {
                        return ExitCode::from(2);
                    }
                }
                Err(SandboxError::IpcClosed) => return ExitCode::SUCCESS,
                Err(_) => return ExitCode::from(3),
            }
        },
        "crash_after_one" => {
            if let Ok(frame) = read_frame_from_reader(&mut stdin, MAX_FRAME_BYTES) {
                let _ = write_frame_to_writer(&mut stdout, &frame, MAX_FRAME_BYTES);
            }
            ExitCode::from(42)
        }
        "fast_exit" => ExitCode::SUCCESS,
        "sleep_forever" => {
            let ready = IpcFrame::control(b"READY".to_vec());
            if write_frame_to_writer(&mut stdout, &ready, MAX_FRAME_BYTES).is_err() {
                return ExitCode::from(4);
            }
            // Wait indefinitely until parent terminates the child process without reading stdin.
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        "trunc_header_delay" => {
            let header = encode_frame_header(IPC_FLAG_SENSITIVE_PAYLOAD, 64, MAX_FRAME_BYTES)
                .expect("encode header");
            let _ = stdout.write_all(&header[..5]);
            let _ = stdout.flush();
            // Sleep briefly so parent drains the 5 bytes and blocks waiting for the remainder
            // before observing peer EOF / POLLHUP.
            std::thread::sleep(Duration::from_millis(35));
            ExitCode::SUCCESS
        }
        "trunc_payload_delay" => {
            let header = encode_frame_header(IPC_FLAG_SENSITIVE_PAYLOAD, 100, MAX_FRAME_BYTES)
                .expect("encode header");
            let _ = stdout.write_all(&header);
            let _ = stdout.write_all(&[0xABu8; 20]);
            let _ = stdout.flush();
            std::thread::sleep(Duration::from_millis(35));
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(5),
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn query_child_rlimit_core() -> String {
    let mut lim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    let lim_ptr = &raw mut lim;
    // SAFETY: `lim_ptr` points to a valid stack-allocated `libc::rlimit` writable by `getrlimit`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, lim_ptr) };
    format!(
        "rc={rc};rlim_cur={};rlim_max={}",
        lim.rlim_cur, lim.rlim_max
    )
}

#[cfg(not(unix))]
fn query_child_rlimit_core() -> String {
    "unsupported".to_owned()
}

fn current_harness_exe() -> std::path::PathBuf {
    std::env::current_exe().expect("resolve current test harness executable")
}

fn test_real_child_clear_env_and_bidirectional_ipc_zero_disk_files() {
    // Cargo always injects `CARGO_MANIFEST_DIR` into test parent processes; confirm it exists
    // in the parent so verifying its absence in the child proves `env_clear()` genuinely ran.
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "expected CARGO_MANIFEST_DIR in parent test environment"
    );

    let work_dir = tempfile::tempdir().expect("create monitored working dir");
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(8192)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-echo-env")
        .with_env(CHILD_MODE_ENV, "echo_env")
        .with_env(ALLOWED_ENV_KEY, ALLOWED_ENV_VAL)
        .with_working_dir(work_dir.path());

    let mut proc_handle = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn real echo_env child");
    assert!(proc_handle.pid().is_some());
    assert!(proc_handle.is_alive().expect("child alive"));

    // 1. Verify clear-env isolation and env_allowlist forwarding.
    proc_handle
        .channel()
        .send_frame(&IpcFrame::control(b"CHECK_ENV".to_vec()))
        .expect("send CHECK_ENV");
    let env_reply = proc_handle
        .channel()
        .recv_frame()
        .expect("recv CHECK_ENV reply");
    let env_text = String::from_utf8(env_reply.payload().to_vec()).expect("utf8 env reply");
    assert_eq!(
        env_text,
        format!("parent_stripped=true;allowed={ALLOWED_ENV_VAL}")
    );

    // 2. Exchange sensitive binary payload (64 KiB) over OS anonymous pipes.
    let payload: Vec<u8> = (0..65_536usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let sensitive_frame = IpcFrame::sensitive_data(payload.clone());
    proc_handle
        .channel()
        .send_frame(&sensitive_frame)
        .expect("send 64 KiB sensitive frame");
    let echoed = proc_handle
        .channel()
        .recv_frame()
        .expect("recv 64 KiB sensitive frame");
    assert_eq!(echoed.flags(), sensitive_frame.flags());
    assert_eq!(echoed.payload(), payload.as_slice());

    // 3. Write sentinel to shared memory, send EOS, terminate & reap, confirm zeroization.
    let shm = proc_handle
        .shared_memory()
        .expect("os pipe process exposes shared memory")
        .clone();
    shm.with_lock(|r| r.write_at(0, b"REAL_CHILD_SHM_SECRET").expect("write shm"));
    assert!(!shm.with_lock(|r| r.is_all_zero()));

    proc_handle
        .channel()
        .send_frame(&IpcFrame::end_of_stream())
        .expect("send EOS");
    let exit_status = proc_handle
        .terminate_and_reap()
        .expect("terminate and reap child");
    assert!(exit_status.reaped);
    assert!(!proc_handle.is_alive().expect("alive after reap"));
    assert!(shm.with_lock(|r| r.is_all_zero()));
    assert!(shm.with_lock(|r| r.is_purged()));

    // 4. Confirm zero temp files were created in the monitored directory.
    let dir_entries = std::fs::read_dir(work_dir.path())
        .expect("read monitored work dir")
        .count();
    assert_eq!(
        dir_entries, 0,
        "OS pipe IPC must never create temporary files on disk"
    );
}

fn test_real_child_crash_detected_reaped_and_scrubbed() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-crash")
        .with_env(CHILD_MODE_ENV, "crash_after_one");

    let mut proc_handle = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn crash_after_one child");
    let shm = proc_handle.shared_memory().expect("shm").clone();
    shm.with_lock(|r| r.write_at(0, b"CHILD_CRASH_SHM_SECRET").expect("write shm"));

    let trigger = IpcFrame::control(b"trigger-crash".to_vec());
    proc_handle
        .channel()
        .send_frame(&trigger)
        .expect("send trigger");
    let reply = proc_handle.channel().recv_frame().expect("recv reply");
    assert_eq!(reply, trigger);

    // Wait for child exit detection via `is_alive()`.
    let deadline = Instant::now() + Duration::from_secs(5);
    while proc_handle.is_alive().expect("poll is_alive") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !proc_handle.is_alive().expect("is_alive after exit"),
        "child crash must be detected and reaped"
    );
    assert!(
        shm.with_lock(|r| r.is_all_zero()),
        "shared memory MUST be scrubbed automatically when child exit/crash is detected"
    );
    assert!(shm.with_lock(|r| r.is_purged()));

    let exit_status = proc_handle
        .terminate_and_reap()
        .expect("idempotent terminate_and_reap");
    assert!(exit_status.reaped);
    assert_eq!(exit_status.code, Some(42));
}

fn test_real_child_drop_deterministically_kills_reaps_and_scrubs() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-drop")
        .with_env(CHILD_MODE_ENV, "sleep_forever");

    let mut proc_handle = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn sleep_forever child for drop test");
    let child_pid = proc_handle.pid().expect("child pid");
    let ready = proc_handle
        .channel()
        .recv_frame()
        .expect("recv READY from child");
    assert_eq!(ready.payload(), b"READY");
    assert!(proc_handle.is_alive().expect("child running"));

    let shm = proc_handle.shared_memory().expect("shm").clone();
    shm.with_lock(|r| r.write_at(0, b"DROP_REAP_SHM_SECRET").expect("write shm"));

    // Drop without calling terminate_and_reap: RAII Drop MUST kill, reap, and scrub.
    drop(proc_handle);

    assert!(shm.with_lock(|r| r.is_all_zero()));
    assert!(shm.with_lock(|r| r.is_purged()));
    assert_linux_pid_reaped(child_pid);
}

fn test_real_child_unix_rlimit_core_is_zero_across_exec() {
    #[cfg(unix)]
    {
        let executor = OsPipeSandboxExecutor::new()
            .with_shared_memory_bytes(4096)
            .with_io_timeout(Duration::from_secs(5));
        let policy = SandboxPolicy::hardened_default();
        assert!(policy.mitigations.disable_core_dumps);
        let registry = PurgeRegistry::new();

        let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-rlimit-core")
            .with_env(CHILD_MODE_ENV, "echo_env");

        let mut proc_handle = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn child for RLIMIT_CORE verification");

        proc_handle
            .channel()
            .send_frame(&IpcFrame::control(b"CHECK_RLIMIT_CORE".to_vec()))
            .expect("send CHECK_RLIMIT_CORE");
        let reply = proc_handle
            .channel()
            .recv_frame()
            .expect("recv CHECK_RLIMIT_CORE reply");
        let text = String::from_utf8(reply.payload().to_vec()).expect("utf8 rlimit reply");
        assert_eq!(
            text, "rc=0;rlim_cur=0;rlim_max=0",
            "RLIMIT_CORE MUST remain (0, 0) after execve(2) on Unix"
        );

        let _ = proc_handle.channel().send_frame(&IpcFrame::end_of_stream());
        let exit = proc_handle.terminate_and_reap().expect("reap rlimit child");
        assert!(exit.reaped);
    }
}

fn test_real_child_purge_registry_kills_reaps_and_scrubs_after_kill() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    // Register a hook BEFORE `spawn()` that simulates a still-running child dirtying shared
    // memory AFTER `Purgeable::purge()` runs and BEFORE `OsPipeSandboxExecutor`'s purge hook
    // kills and reaps the child. On Linux we write directly through `/proc/self/fd/<memfd>`
    // to prove the executor's post-kill scrub wipes bytes written during that race window.
    let shared_slot: Arc<Mutex<Option<veil_crypto::SharedSecretHandle<SharedMemoryRegion>>>> =
        Arc::new(Mutex::new(None));
    let pre_hook_slot = Arc::clone(&shared_slot);
    let pre_hook_id = registry.register_hook(move |_reason| {
        #[cfg(target_os = "linux")]
        if let Some(shm_handle) = pre_hook_slot.lock().expect("lock shm slot").as_ref() {
            let maybe_fd = shm_handle.with_lock(|r| r.memfd_raw_fd());
            if let Some(fd) = maybe_fd {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(format!("/proc/self/fd/{fd}"))
                    .expect("open memfd via /proc/self/fd for post-purge dirty simulation");
                f.write_all(b"DIRTIED_BEFORE_CHILD_KILL")
                    .expect("dirty memfd before kill");
                f.flush().expect("flush dirty memfd");
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &pre_hook_slot;
    });

    let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-purge")
        .with_env(CHILD_MODE_ENV, "sleep_forever");

    let mut proc_handle = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn sleep_forever child for purge test");
    let child_pid = proc_handle.pid().expect("child pid");
    let ready = proc_handle
        .channel()
        .recv_frame()
        .expect("recv READY from child");
    assert_eq!(ready.payload(), b"READY");

    let shm = proc_handle.shared_memory().expect("shm").clone();
    *shared_slot.lock().expect("store shm handle") = Some(shm.clone());
    shm.with_lock(|r| r.write_at(0, b"PURGE_REAP_SHM_SECRET").expect("write shm"));

    // Triggering PurgeRegistry MUST kill + reap child AND scrub shm strictly AFTER child death.
    registry.trigger(PurgeReason::AppTermination);
    registry.unregister_hook(pre_hook_id);

    assert!(
        shm.with_lock(|r| r.is_all_zero()),
        "shared memory MUST be scrubbed AFTER child kill in PurgeRegistry::trigger()"
    );
    assert!(shm.with_lock(|r| r.is_purged()));
    assert!(!proc_handle.is_alive().expect("child reaped by purge hook"));
    assert_linux_pid_reaped(child_pid);
}

fn test_real_child_fast_exit_race_reaping_is_deterministic_and_idempotent() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    for i in 0..10 {
        let spec = SandboxSpawnSpec::new(current_harness_exe(), format!("fast-exit-race-{i}"))
            .with_env(CHILD_MODE_ENV, "fast_exit");
        let mut proc_handle = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn fast_exit child");
        let status1 = proc_handle
            .terminate_and_reap()
            .expect("terminate_and_reap must tolerate concurrent child exit");
        assert!(status1.reaped);
        assert!(!proc_handle.is_alive().expect("dead after reap"));
        let status2 = proc_handle
            .terminate_and_reap()
            .expect("second terminate_and_reap must be idempotent");
        assert_eq!(status1, status2);
    }
}

fn test_real_child_mid_frame_truncation_reports_protocol_violation() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(2));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    for mode in ["trunc_header_delay", "trunc_payload_delay"] {
        let spec = SandboxSpawnSpec::new(current_harness_exe(), format!("real-child-{mode}"))
            .with_env(CHILD_MODE_ENV, mode);
        let mut proc_handle = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn truncated-frame child");

        let recv_err = proc_handle
            .channel()
            .recv_frame()
            .expect_err("mid-frame truncation MUST fail with IpcProtocolViolation");
        assert!(
            matches!(recv_err, SandboxError::IpcProtocolViolation(_)),
            "mode `{mode}` expected IpcProtocolViolation, got {recv_err:?}"
        );
        assert!(
            proc_handle.channel().is_closed(),
            "mode `{mode}` MUST poison/close channel fail-closed"
        );
        let exit = proc_handle.terminate_and_reap().expect("reap trunc child");
        assert!(exit.reaped);
    }
}

fn test_real_child_write_timeout_against_non_reading_child() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_millis(150));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    let spec = SandboxSpawnSpec::new(current_harness_exe(), "real-child-write-timeout")
        .with_env(CHILD_MODE_ENV, "sleep_forever");
    let mut proc_handle = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn sleep_forever child for write timeout");

    let ready = proc_handle
        .channel()
        .recv_frame()
        .expect("recv READY from non-reading child");
    assert_eq!(ready.payload(), b"READY");

    // 256 KiB exceeds OS pipe buffers on Linux (64 KiB), macOS (64 KiB), and Windows (64 KiB).
    let oversized_for_pipe = IpcFrame::sensitive_data(vec![0x5Au8; 256 * 1024]);
    let start = Instant::now();
    let err = proc_handle
        .channel()
        .send_frame(&oversized_for_pipe)
        .expect_err("write to non-reading child MUST time out cleanly");
    assert!(
        matches!(err, SandboxError::IpcBackpressureTimeout { .. }),
        "expected IpcBackpressureTimeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "bounded pipe write must not hang past io_timeout"
    );
    assert!(
        proc_handle.channel().is_closed(),
        "partial write timeout MUST poison/close the channel fail-closed"
    );

    let exit = proc_handle.terminate_and_reap().expect("reap hung child");
    assert!(exit.reaped);
}

#[cfg(target_os = "linux")]
fn assert_linux_pid_reaped(pid: u32) {
    let proc_path = std::path::PathBuf::from(format!("/proc/{pid}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while proc_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !proc_path.exists(),
        "child pid {pid} must be completely reaped with zero zombie process in /proc"
    );
}

#[cfg(not(target_os = "linux"))]
fn assert_linux_pid_reaped(_pid: u32) {}
