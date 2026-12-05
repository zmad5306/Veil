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

use std::io;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use veil_crypto::{PurgeReason, PurgeRegistry};
use veil_sandbox::{
    IPC_FLAG_END_OF_STREAM, IpcFrame, OsPipeSandboxExecutor, SandboxError, SandboxExecutor,
    SandboxPolicy, SandboxSpawnSpec, read_frame_from_reader, write_frame_to_writer,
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
    test_real_child_crash_detected_reaped_and_scrubbed();
    test_real_child_drop_deterministically_kills_reaps_and_scrubs();
    test_real_child_purge_registry_kills_reaps_and_scrubs();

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
        "sleep_forever" => {
            let ready = IpcFrame::control(b"READY".to_vec());
            if write_frame_to_writer(&mut stdout, &ready, MAX_FRAME_BYTES).is_err() {
                return ExitCode::from(4);
            }
            // Wait indefinitely until parent terminates the child process.
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        _ => ExitCode::from(5),
    }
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

fn test_real_child_purge_registry_kills_reaps_and_scrubs() {
    let executor = OsPipeSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_io_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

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
    shm.with_lock(|r| r.write_at(0, b"PURGE_REAP_SHM_SECRET").expect("write shm"));

    // Triggering PurgeRegistry MUST deterministically kill + reap child and scrub shm.
    registry.trigger(PurgeReason::AppTermination);

    assert!(shm.with_lock(|r| r.is_all_zero()));
    assert!(shm.with_lock(|r| r.is_purged()));
    assert!(!proc_handle.is_alive().expect("child reaped by purge hook"));
    assert_linux_pid_reaped(child_pid);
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
