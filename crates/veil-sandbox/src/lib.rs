//! Cross-platform OS sandbox executor traits, zero-disk framed memory-pipe IPC,
//! anonymous zeroizing shared-memory segments, hardware isolation posture contracts,
//! and audited OS FFI modules for Veil (HLR §5, §7; Phase 3).
//!
//! # Safety Policy
//! This crate inherits workspace-wide `unsafe_code = "deny"`,
//! `undocumented_unsafe_blocks = "deny"`, and `multiple_unsafe_ops_per_block = "deny"`.
//! Only explicitly scoped private OS FFI helpers may use function-level
//! `#[allow(unsafe_code)]` with explicit `// SAFETY:` proofs.

pub mod display_capture;
pub mod error;
pub mod executor;
pub mod ipc;
pub mod linux;
pub mod macos;
pub mod policy;
pub mod posture;
pub mod windows;

pub use display_capture::{
    DisplayCaptureMode, DisplayCaptureProtector, DisplayCaptureStatus,
    apply_display_capture_protection,
};
pub use error::SandboxError;
pub use executor::{
    DEFAULT_WORKER_SHM_BYTES, MockSandboxExecutor, MockSandboxProcess, OsPipeProcess,
    OsPipeSandboxExecutor, SandboxCapabilities, SandboxExecutor, SandboxExitStatus,
    SandboxPlatform, SandboxProcess,
};
pub use ipc::{
    ABSOLUTE_MAX_IPC_TIMEOUT, IPC_FLAG_CONTROL, IPC_FLAG_END_OF_STREAM, IPC_FLAG_NONE,
    IPC_FLAG_SENSITIVE_PAYLOAD, IPC_FRAME_HEADER_LEN, IPC_FRAME_MAGIC, IPC_PROTOCOL_VERSION,
    IpcFrame, MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair, SharedMemoryBacking,
    SharedMemoryRegion, decode_frame_header, encode_frame_header, read_frame_from_reader,
    write_frame_to_writer,
};
pub use policy::{
    ABSOLUTE_MAX_INHERITED_FDS, ABSOLUTE_MAX_IPC_FRAME_BYTES, ABSOLUTE_MAX_IPC_QUEUE_DEPTH,
    DEFAULT_ALLOWED_INHERITED_FDS, DEFAULT_IPC_MAX_FRAME_BYTES, DEFAULT_IPC_QUEUE_DEPTH,
    DEFAULT_IPC_TIMEOUT_MS, DEFAULT_MAX_PIDS, DEFAULT_MEMORY_LIMIT_BYTES, ProcessMitigationPolicy,
    SandboxFallbackPolicy, SandboxPolicy, SandboxSpawnSpec,
};
pub use posture::{
    HardwareAttestationReport, HardwareIsolationPosture, HardwareKeyHandle, HardwareKeyProvider,
    MockHardwareKeyProvider, SandboxConfinementTier, SandboxEnforcementMode, SandboxHostPosture,
    create_platform_sandbox_executor, probe_platform_sandbox_posture,
};
