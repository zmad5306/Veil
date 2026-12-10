//! Windows sandbox isolation primitives (`AppContainer`, ephemeral Windows Sandbox `.wsb`,
//! and Windows VBS Enclave key isolation — Phase 3 Stories `#52`, `#53`, `#54`).

pub mod appcontainer;
pub mod vbs_enclave;
pub mod wsb;

pub use appcontainer::{
    AppContainerIpcBinding, AppContainerSandboxExecutor, AppContainerTokenInfo,
    MAX_APPCONTAINER_PROFILE_NAME_LEN, MAX_WINDOWS_COMMAND_LINE_UTF16,
    MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON, MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON,
    MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON, MITIGATION_HEAP_TERMINATE_ALWAYS_ON,
    MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON, MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON, MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON,
    MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON, WindowsDaclSnapshot,
    apply_owner_only_protected_dacl, build_unicode_environment_block, build_windows_command_line,
    compute_mitigation_flags, current_process_user_sid_string, generate_appcontainer_profile_name,
    grant_all_app_packages_read_execute, inspect_path_dacl,
    query_current_process_appcontainer_status,
};
#[cfg(target_os = "windows")]
pub use appcontainer::{AppContainerProcess, apply_owner_only_protected_dacl_handle};
#[cfg(target_os = "windows")]
pub use vbs_enclave::Win32VbsEnclaveHandle;
pub use vbs_enclave::{
    DEFAULT_VBS_ENCLAVE_SIZE_BYTES, DEFAULT_VBS_INITIAL_COMMIT_BYTES, ENCLAVE_TYPE_VBS_ID,
    ENCLAVE_VBS_FLAG_DEBUG_BIT, EnclaveCreateInfoVbs, EnclaveInitInfoVbs,
    MAX_ATTESTATION_REFERENCE_LEN, ServerHardwarePostureUpdatePayload, SimulatedVbsEnclaveBackend,
    VBS_ENCLAVE_PAGE_SIZE, VbsCapabilityProbe, VbsEnclaveBackend, VbsEnclaveConfig,
    VbsEnclaveKeyProvider, Win32VbsEnclaveBackend, posture_report_from_probe,
    probe_vbs_enclave_support,
};
pub use wsb::{
    DEFAULT_MIN_WSB_MEMORY_MB, MAX_VALID_WSB_MEMORY_MB, MIN_VALID_WSB_MEMORY_MB, MockWsbHostProbe,
    MockWsbLauncher, OsWsbHostProbe, OsWsbLauncher, RecordedWsbLaunch, WindowsSandboxExecutor,
    WsbAvailability, WsbConfig, WsbHostProbe, WsbInstanceController, WsbLaunchRequest,
    WsbLaunchedInstance, WsbLauncher, WsbMappedFolder, WsbSandboxProcess,
    validate_hardened_wsb_xml,
};

// Safe compile-time type anchor keeping the pre-pinned Wave 2 `windows` dependency
// referenced on Windows targets with zero `unsafe` code or runtime overhead.
#[cfg(target_os = "windows")]
const _: usize = core::mem::size_of::<windows::Win32::Foundation::HANDLE>();
