//! macOS sandbox primitives: App Sandbox entitlements auditing, hardened Seatbelt (SBPL)
//! container isolation (`#56`), and Apple Secure Enclave hardware key binding (`#57`).

pub mod app_sandbox;
pub mod secure_enclave;

pub use app_sandbox::{
    DEFAULT_DESKTOP_ENTITLEMENTS, DEFAULT_HELPER_ENTITLEMENTS, DEFAULT_HELPER_SEATBELT_PROFILE,
    EntitlementValue, EntitlementViolation, EntitlementViolationKind, EntitlementsManifest,
    EntitlementsRole, MacOsAppSandboxExecutor, MacOsSandboxEnvironment, MacOsSandboxMode,
    ParentEntitlementState, SeatbeltProfileBuilder, audit_entitlements_xml, is_inside_app_sandbox,
    parent_entitlements_deny_outbound_network, parse_entitlements_plist, validate_entitlements,
    validate_sbpl_path, validate_seatbelt_profile, validate_seatbelt_target_executable,
    verify_binary_entitlements_via_codesign,
};
pub use secure_enclave::{
    AppleSecureEnclaveProvider, AuthenticatedEphemeralExchange, MAX_ATTESTATION_REFERENCE_LEN,
    P256_UNCOMPRESSED_POINT_PREFIX, P256_UNCOMPRESSED_PUBLIC_KEY_LEN, SEALED_KEY_VERSION,
    SECURE_ENCLAVE_KEY_ALGORITHM, SOFTWARE_MOCK_KEY_ALGORITHM, SecureEnclaveAccessPolicy,
    SecureEnclaveAttestationPayload, SecureEnclaveBackend, SecureEnclaveKeyConfig,
    SecureEnclaveProbeResult, SecureEnclaveSealedKey, build_attestation_reference,
    probe_hardware_secure_enclave, validate_attestation_reference,
    validate_p256_uncompressed_public_key,
};

// Safe compile-time type anchors keeping pre-pinned Wave 2 macOS FFI dependencies
// referenced on macOS targets regardless of PR merge order with `#46+#47`.
#[cfg(target_os = "macos")]
const _: (usize, usize, usize, usize) = (
    core::mem::size_of::<core_foundation::base::CFType>(),
    core::mem::size_of::<*const objc2::runtime::AnyObject>(),
    core::mem::size_of::<objc2_app_kit::NSWindowSharingType>(),
    core::mem::size_of::<*const objc2_foundation::NSString>(),
);
