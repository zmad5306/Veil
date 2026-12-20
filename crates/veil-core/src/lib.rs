//! Shared cross-platform Rust core for Veil.
//!
//! `veil-core` compiles cleanly for Windows, macOS, and Linux targets without
//! any OS-specific UI or windowing dependencies so that both the Phase 1 CLI
//! and the Phase 2 Tauri desktop client share one audited core runtime.

#![forbid(unsafe_code)]

pub mod config;
pub mod domain;
pub mod dpop;
pub mod error;

pub use config::ClientEnvironmentConfig;
pub use domain::{
    DEFAULT_EDIT_LEASE_TTL_SECS, DEVICE_KEY_ALGORITHM_X25519, DEVICE_KEY_ALGORITHM_X25519_MLKEM768,
    DeviceId, DeviceKeyAlgorithm, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, MAX_EDIT_LEASE_TTL_SECS,
    MIN_EDIT_LEASE_TTL_SECS, ResourceId, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
    WorkspaceWrappedDekDescriptor, WrappedKeyEnvelopeDescriptor, is_workspace_manifest_resource_id,
};
pub use dpop::{
    DEVICE_ID_HEADER, DEVICE_SELF_POP_FORMAT_VERSION, DEVICE_SELF_POP_KEM_ALG_X25519,
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, DEVICE_SELF_POP_SIGNING_DOMAIN, DPOP_HEADER,
    DPOP_HEADER_VERSION, DPOP_NONCE_B64URL_LEN, DPOP_NONCE_LEN, DPOP_SIGNATURE_B64URL_LEN,
    EMPTY_SHA256_HEX, HTTP_DPOP_SIGNING_DOMAIN, ParsedDpopProof, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query, canonicalize_dpop_query_pairs,
    decode_b64url_nopad_exact, device_self_pop_kem_alg_id, encode_b64url_nopad,
    format_dpop_proof_header, parse_canonical_dpop_timestamp, parse_dpop_proof_header,
};
pub use error::CoreError;
pub use veil_crypto as crypto;
pub use veil_storage as storage;
pub use veil_storage::BlobAddress;

/// Returns the workspace crate version string.
#[must_use]
pub const fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
