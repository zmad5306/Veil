//! Apple Secure Enclave hardware key binding (`Security.framework` FFI), P-256 ↔ X25519
//! envelope sealing & ephemeral key-exchange authentication, and ABAC posture reporting
//! (HLR §5, §7; Story `#57`).
//!
//! # Architecture & Cryptographic Binding
//! Apple Secure Enclave hardware natively generates and isolates non-exportable NIST P-256
//! (`kSecAttrKeyTypeECSECPrimeRandom`, 256-bit) keys, whereas Veil's Orchestration Server
//! wraps workspace and document keys to device X25519 public keys. This module implements:
//! 1. **Hardware P-256 Key Lifecycle (`#[cfg(target_os = "macos")]`):** Real `Security.framework`
//!    FFI using `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`,
//!    `SecAccessControlCreateWithFlags`, `SecKeyCopyAttributes`, `SecKeyCopyPublicKey`,
//!    `SecKeyCopyExternalRepresentation` (including non-exportability verification on private
//!    keys), `SecKeyCreateWithData`, `SecKeyCreateSignature`, `SecKeyVerifySignature`,
//!    `SecKeyCopyKeyExchangeResult` (`kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256`),
//!    `SecItemCopyMatching`, and `SecItemDelete`.
//! 2. **P-256 ↔ X25519 Envelope Binding:** Seals device 32-byte X25519 secret keys (or
//!    document DEKs) under the non-exportable Secure Enclave P-256 key via ECDH, HKDF-SHA256,
//!    and AES-256-GCM (`SecureEnclaveSealedKey`), unwrapping directly into swap-pinned
//!    [`SecretBuffer`]s to unlock server `WrappedKeyEnvelope`s (`veil_crypto::unwrap_key`),
//!    and signs ephemeral X25519 key-exchange transcripts via ECDSA-P256-SHA256.
//! 3. **Honest Software/Mock Test Backend:** [`AppleSecureEnclaveProvider::software_mock`]
//!    exercises genuine `veil-crypto` cryptographic primitives on Linux, Windows, and
//!    virtualized macOS CI runners while **always** honestly reporting
//!    [`HardwareIsolationPosture::SoftwareOnly`], `is_hardware_backed() == false`, and
//!    `verified == false`.

use core::fmt;
use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use veil_crypto::{
    CipherSuite, ClientKeyPair, MemoryLockPolicy, PayloadKey, SecretBuffer, WrappedKeyEnvelope,
    X25519_SECRET_KEY_LEN, X25519PublicKey, X25519SecretKey, decrypt_bytes, derive_subkey,
    encrypt_bytes, generate_symmetric_key, unwrap_key_with_policy, wrap_key,
};

use crate::error::SandboxError;
use crate::posture::{
    HardwareAttestationReport, HardwareIsolationPosture, HardwareKeyHandle, HardwareKeyProvider,
};

/// Byte length of an ANSI X9.63 uncompressed NIST P-256 public key (`0x04 || X(32) || Y(32)`).
pub const P256_UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 65;

/// Leading tag byte for an uncompressed ANSI X9.63 elliptic-curve point.
pub const P256_UNCOMPRESSED_POINT_PREFIX: u8 = 0x04;

/// Canonical algorithm identifier for hardware-backed Apple Secure Enclave P-256 keys.
pub const SECURE_ENCLAVE_KEY_ALGORITHM: &str = "p256-secure-enclave";

/// Canonical algorithm identifier for the non-hardware-backed software mock test backend.
pub const SOFTWARE_MOCK_KEY_ALGORITHM: &str = "software-mock-p256-ecdh";

/// Maximum length of `attestation_reference` accepted by `veil-server`'s
/// `PUT /v1/admin/devices/{device_id}/hardware-posture` endpoint.
pub const MAX_ATTESTATION_REFERENCE_LEN: usize = 64;

/// Wire schema version for [`SecureEnclaveSealedKey`].
pub const SEALED_KEY_VERSION: u16 = 1;

const SEALED_MOCK_ALG: &str = "software-mock-x25519-aes256gcm";
const X25519_SEAL_AAD_PREFIX: &[u8] = b"veil-se-x25519-binding-v1|";
const EXCHANGE_TRANSCRIPT_DOMAIN: &[u8] = b"veil-se-ephemeral-x25519-exchange-v1";
const MOCK_PUBKEY_TAG_INFO: &[u8] = b"veil-mock-se-verify-pub-v1";
const MOCK_SHARED_SECRET_INFO: &[u8] = b"veil-mock-se-ecdh-shared-v1";
const MOCK_SIGNATURE_INFO: &[u8] = b"veil-mock-se-ecdsa-sig-v1";
const DEFAULT_KEY_TAG_PREFIX: &str = "io.veil.secure-enclave.";
const MAX_KEY_ID_LEN: usize = 96;
const MAX_TAG_PREFIX_LEN: usize = 64;

/// Known canonical Curve25519 low-order u-coordinates (RFC 7748 / `SafeCurves`),
/// matching `crates/veil-server/src/keys.rs`.
const CURVE25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0 (order 4 / identity)
    [0u8; 32],
    // 1 (order 4)
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (non-canonical 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 (non-canonical 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Access-control policy applied when generating keys in Apple Secure Enclave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecureEnclaveAccessPolicy {
    /// Require Secure Enclave private-key usage (`kSecAccessControlPrivateKeyUsage`) only.
    #[default]
    PrivateKeyUsageOnly,
    /// Require user presence (Touch ID / Apple Watch / device passcode) in addition to
    /// `kSecAccessControlPrivateKeyUsage`.
    PrivateKeyWithUserPresence,
    /// Require current enrolled biometry (`kSecAccessControlBiometryCurrentSet`) in addition
    /// to `kSecAccessControlPrivateKeyUsage`.
    PrivateKeyWithBiometryCurrentSet,
}

/// Configuration controlling Secure Enclave key persistence, Keychain application tag prefix,
/// and access-control flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureEnclaveKeyConfig {
    /// Whether generated keys are persisted in the macOS Keychain (`kSecAttrIsPermanent`).
    pub is_permanent: bool,
    /// Access-control flags enforced by Apple Secure Enclave (`SecAccessControlCreateWithFlags`).
    pub access_policy: SecureEnclaveAccessPolicy,
    /// Reverse-DNS prefix prepended to `key_id` when forming `kSecAttrApplicationTag`.
    pub tag_prefix: String,
}

impl SecureEnclaveKeyConfig {
    /// Returns the production Keychain-backed Secure Enclave configuration.
    #[must_use]
    pub fn permanent_default() -> Self {
        Self {
            is_permanent: true,
            access_policy: SecureEnclaveAccessPolicy::PrivateKeyUsageOnly,
            tag_prefix: DEFAULT_KEY_TAG_PREFIX.to_owned(),
        }
    }

    /// Returns an ephemeral (`kSecAttrIsPermanent = false`) configuration suitable for
    /// hardware self-tests that leave zero Keychain residue.
    #[must_use]
    pub fn ephemeral_default() -> Self {
        Self {
            is_permanent: false,
            access_policy: SecureEnclaveAccessPolicy::PrivateKeyUsageOnly,
            tag_prefix: DEFAULT_KEY_TAG_PREFIX.to_owned(),
        }
    }
}

impl Default for SecureEnclaveKeyConfig {
    fn default() -> Self {
        Self::ephemeral_default()
    }
}

/// Non-secret result of probing Apple Secure Enclave availability on the current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureEnclaveProbeResult {
    /// Whether physical Apple Secure Enclave hardware key creation & non-exportability succeeded.
    pub available: bool,
    /// Resulting canonical [`HardwareIsolationPosture`].
    pub posture: HardwareIsolationPosture,
    /// Whether the hardware posture was verified by an active Secure Enclave probe.
    pub verified: bool,
    /// Key algorithm reported for this host posture.
    pub key_algorithm: String,
    /// Non-secret diagnostic summary (never contains key material or secrets).
    pub details: String,
}

/// Authenticated ciphertext sealing secret key material (such as a 32-byte X25519 private key
/// scalar or document DEK) to a Secure Enclave device key.
///
/// Strictly contains public key material, algorithm metadata, and AEAD ciphertext — never raw
/// private keys or plaintext secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureEnclaveSealedKey {
    /// Wire schema version ([`SEALED_KEY_VERSION`]).
    pub version: u16,
    /// Logical identifier of the Secure Enclave key required to unwrap this payload.
    pub key_id: String,
    /// Cryptographic sealing algorithm identifier.
    pub algorithm: String,
    /// 65-byte ANSI X9.63 uncompressed ephemeral public key bound into the KEK and AAD.
    pub ephemeral_public_key: Vec<u8>,
    /// Optional X25519-wrapped KEK used exclusively by the software mock test backend
    /// (`None` for hardware P-256 Secure Enclave ECDH).
    pub wrapped_kek: Option<WrappedKeyEnvelope>,
    /// Authenticated AES-256-GCM ciphertext produced by `veil_crypto::encrypt_bytes`.
    pub ciphertext: Vec<u8>,
}

/// Hardware-authenticated ephemeral X25519 key-exchange bundle binding a device's X25519
/// public key and fresh exchange nonce to its non-exportable Secure Enclave P-256 key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedEphemeralExchange {
    /// Device identifier bound into the signed transcript.
    pub device_id: String,
    /// Logical identifier of the signing Secure Enclave key.
    pub key_id: String,
    /// Ephemeral or device X25519 public key being authenticated.
    pub ephemeral_x25519_public_key: X25519PublicKey,
    /// Caller-supplied freshness nonce (at least 16 bytes).
    pub exchange_nonce: Vec<u8>,
    /// ECDSA-P256-SHA256 (or software mock keyed) signature over the canonical transcript.
    pub signature: Vec<u8>,
    /// 65-byte ANSI X9.63 public key of the signing Secure Enclave key.
    pub signer_public_key: Vec<u8>,
}

/// Wire-ready ABAC hardware isolation posture payload matching `veil-server`'s
/// `PUT /v1/admin/devices/{device_id}/hardware-posture` contract and
/// `AbacCondition::HardwareIsolationIn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureEnclaveAttestationPayload {
    /// Canonical `snake_case` posture (`"apple_secure_enclave"` or `"software_only"`).
    pub hardware_isolation_posture: HardwareIsolationPosture,
    /// Bounded (`<= 64` UTF-8 bytes), non-secret attestation reference safe for server audit logs.
    pub attestation_reference: Option<String>,
    /// Key algorithm identifier (`"p256-secure-enclave"` or `"software-mock-p256-ecdh"`).
    pub key_algorithm: String,
    /// Whether private keys are physically isolated inside Apple Secure Enclave hardware.
    pub hardware_backed: bool,
    /// Whether the hardware isolation posture was actively verified.
    pub verified: bool,
}

impl SecureEnclaveAttestationPayload {
    /// Builds a validated [`SecureEnclaveAttestationPayload`] from a [`HardwareAttestationReport`].
    ///
    /// # Fail-Closed No-Escalation Invariant
    /// Only emits [`HardwareIsolationPosture::AppleSecureEnclave`] with `hardware_backed = true`
    /// and `verified = true` when **all** of the following hold:
    /// - `report.posture == HardwareIsolationPosture::AppleSecureEnclave`
    /// - `report.verified == true`
    /// - `report.platform == "macos"`
    /// - `report.key_algorithm == SECURE_ENCLAVE_KEY_ALGORITHM`
    ///
    /// Any unverified, non-macOS, wrong-algorithm, degraded, or software report always emits
    /// [`HardwareIsolationPosture::SoftwareOnly`] with `hardware_backed = false` and
    /// `verified = false`.
    pub fn from_report(
        report: &HardwareAttestationReport,
        attestation_reference: Option<&str>,
    ) -> Result<Self, SandboxError> {
        let validated_ref = match attestation_reference {
            Some(raw) => {
                validate_attestation_reference(raw)?;
                Some(raw.to_owned())
            }
            None => None,
        };

        let is_verified_se = report.posture == HardwareIsolationPosture::AppleSecureEnclave
            && report.verified
            && report.platform == "macos"
            && report.key_algorithm == SECURE_ENCLAVE_KEY_ALGORITHM;

        Ok(Self {
            hardware_isolation_posture: if is_verified_se {
                HardwareIsolationPosture::AppleSecureEnclave
            } else {
                HardwareIsolationPosture::SoftwareOnly
            },
            attestation_reference: validated_ref,
            key_algorithm: report.key_algorithm.clone(),
            hardware_backed: is_verified_se,
            verified: is_verified_se,
        })
    }
}

/// Performs structural ANSI X9.63 framing validation for an uncompressed 65-byte NIST P-256
/// public key (`0x04 || X(32) || Y(32)`).
///
/// Rejects incorrect lengths, non-`0x04` point prefixes, and all-zero X or Y coordinates.
/// On macOS hardware, `SecKeyCreateWithData` additionally enforces full NIST P-256 curve
/// membership and prime-field range checks when importing the key.
pub fn validate_p256_uncompressed_public_key(public_key: &[u8]) -> Result<(), SandboxError> {
    if public_key.len() != P256_UNCOMPRESSED_PUBLIC_KEY_LEN {
        return Err(SandboxError::HardwareKeyOperationFailed(format!(
            "expected {P256_UNCOMPRESSED_PUBLIC_KEY_LEN}-byte ANSI X9.63 uncompressed P-256 public key, got {} bytes",
            public_key.len()
        )));
    }
    if public_key[0] != P256_UNCOMPRESSED_POINT_PREFIX {
        return Err(SandboxError::HardwareKeyOperationFailed(format!(
            "expected uncompressed ANSI X9.63 point prefix 0x{P256_UNCOMPRESSED_POINT_PREFIX:02x}, got 0x{:02x}",
            public_key[0]
        )));
    }
    let x_coord = &public_key[1..33];
    let y_coord = &public_key[33..65];
    if x_coord.iter().all(|&b| b == 0) || y_coord.iter().all(|&b| b == 0) {
        return Err(SandboxError::HardwareKeyOperationFailed(
            "P-256 public key coordinates must not be all-zero".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an ABAC `attestation_reference` string against `veil-server` bounds
/// (non-empty, no leading/trailing whitespace, `<= 64` UTF-8 bytes, free of control characters).
pub fn validate_attestation_reference(reference: &str) -> Result<(), SandboxError> {
    if reference.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "attestation_reference must not be empty or whitespace-only".to_owned(),
        ));
    }
    if reference != reference.trim() {
        return Err(SandboxError::InvalidPolicy(
            "attestation_reference must not contain leading or trailing whitespace".to_owned(),
        ));
    }
    if reference.len() > MAX_ATTESTATION_REFERENCE_LEN {
        return Err(SandboxError::InvalidPolicy(format!(
            "attestation_reference exceeds maximum length of {MAX_ATTESTATION_REFERENCE_LEN} UTF-8 bytes"
        )));
    }
    if reference.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "attestation_reference must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Derives a deterministic, non-secret, `<= 64` UTF-8 bytes ABAC `attestation_reference`
/// from a validated public key and logical `key_id` (contains zero secret key material).
pub fn build_attestation_reference(
    key_id: &str,
    public_key: &[u8],
) -> Result<String, SandboxError> {
    validate_key_id(key_id)?;
    validate_p256_uncompressed_public_key(public_key)?;

    // Use HKDF-SHA256 over strictly PUBLIC inputs to compute a compact 16-byte public fingerprint.
    let pub_buf = SecretBuffer::with_policy(public_key, MemoryLockPolicy::NoLock)?;
    let digest = derive_subkey(
        &pub_buf,
        Some(key_id.as_bytes()),
        b"veil-se-public-attestation-ref-v1",
        16,
        MemoryLockPolicy::NoLock,
    )?;

    let mut hex = String::with_capacity(32);
    for byte in digest.try_as_slice()? {
        use core::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }

    let reference = format!("se-p256-{hex}");
    validate_attestation_reference(&reference)?;
    Ok(reference)
}

/// Probes whether physical Apple Secure Enclave hardware key creation and non-exportability
/// enforcement are available on the current host.
///
/// Never panics on virtualized macOS CI runners, unsigned binaries, older Intel Macs without
/// T2/Secure Enclave, or non-macOS hosts — gracefully degrades to
/// [`HardwareIsolationPosture::SoftwareOnly`] with `verified = false`.
#[must_use]
pub fn probe_hardware_secure_enclave() -> SecureEnclaveProbeResult {
    #[cfg(target_os = "macos")]
    {
        macos_ffi::probe_secure_enclave_hardware()
    }

    #[cfg(not(target_os = "macos"))]
    {
        SecureEnclaveProbeResult {
            available: false,
            posture: HardwareIsolationPosture::SoftwareOnly,
            verified: false,
            key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
            details: "Apple Secure Enclave hardware is only available on macOS hosts".to_owned(),
        }
    }
}

/// Backend abstraction separating physical macOS `Security.framework` Secure Enclave FFI
/// from the deterministic cross-platform software/mock test backend.
pub trait SecureEnclaveBackend: Send + Sync + fmt::Debug {
    /// Probes runtime hardware isolation availability.
    fn probe(&self) -> SecureEnclaveProbeResult;

    /// Returns `true` strictly when private keys are isolated inside physical Secure Enclave silicon.
    fn is_hardware_backed(&self) -> bool;

    /// Generates (or loads) a non-exportable key under `key_id` using `config`.
    fn generate_key(
        &self,
        key_id: &str,
        config: &SecureEnclaveKeyConfig,
    ) -> Result<HardwareKeyHandle, SandboxError>;

    /// Returns the public key handle for an existing `key_id`.
    fn public_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError>;

    /// Attempts to export the raw private key bytes for `key_id`.
    ///
    /// MUST always fail with [`SandboxError::HardwareKeyOperationFailed`] for non-exportable keys.
    fn attempt_export_private_key(&self, key_id: &str) -> Result<Vec<u8>, SandboxError>;

    /// Verifies that `key_id`'s private key cannot be exported and satisfies hardware/policy attributes.
    fn verify_non_exportable(&self, key_id: &str) -> Result<bool, SandboxError>;

    /// Derives a shared secret via ECDH against a 65-byte ANSI X9.63 `peer_public_key`.
    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError>;

    /// Seals arbitrary secret key material (`secret`) to `key_id` with authenticated `aad`.
    fn seal_key_material(
        &self,
        key_id: &str,
        secret: &SecretBuffer,
        aad: &[u8],
    ) -> Result<SecureEnclaveSealedKey, SandboxError>;

    /// Unwraps a [`SecureEnclaveSealedKey`] using `key_id`, verifying `aad`, and returning
    /// the recovered secret inside a swap-pinned [`SecretBuffer`].
    fn unwrap_key_material(
        &self,
        sealed: &SecureEnclaveSealedKey,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError>;

    /// Signs `challenge` using the private key identified by `key_id`.
    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError>;

    /// Verifies `signature` over `challenge` against `public_key` (and `key_id`).
    fn verify_challenge_signature(
        &self,
        key_id: &str,
        public_key: &[u8],
        challenge: &[u8],
        signature: &[u8],
    ) -> Result<bool, SandboxError>;

    /// Deletes a managed key from Keychain / backend storage.
    fn delete_key(&self, key_id: &str) -> Result<(), SandboxError>;
}

/// Primary Apple Secure Enclave [`HardwareKeyProvider`] supporting both real macOS
/// `Security.framework` hardware operations and an honest software/mock test backend.
pub struct AppleSecureEnclaveProvider {
    backend: Box<dyn SecureEnclaveBackend>,
    default_key_config: SecureEnclaveKeyConfig,
}

impl fmt::Debug for AppleSecureEnclaveProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleSecureEnclaveProvider")
            .field("backend", &self.backend)
            .field("default_key_config", &self.default_key_config)
            .finish()
    }
}

impl AppleSecureEnclaveProvider {
    /// Creates a provider backed by real macOS `Security.framework` Secure Enclave FFI
    /// (or an honest unavailable stub backend on non-macOS hosts).
    #[must_use]
    pub fn new() -> Self {
        #[cfg(target_os = "macos")]
        let backend: Box<dyn SecureEnclaveBackend> =
            Box::new(macos_ffi::MacOsHardwareSecureEnclaveBackend::new());

        #[cfg(not(target_os = "macos"))]
        let backend: Box<dyn SecureEnclaveBackend> = Box::new(UnsupportedPlatformBackend);

        Self {
            backend,
            default_key_config: SecureEnclaveKeyConfig::ephemeral_default(),
        }
    }

    /// Creates a deterministic cross-platform software/mock provider for CI and unit testing.
    ///
    /// # Integrity Guarantee
    /// This backend **always** honestly reports [`HardwareIsolationPosture::SoftwareOnly`],
    /// `is_hardware_backed() == false`, `verified == false`, and
    /// `HardwareKeyHandle.hardware_backed == false`. It never impersonates hardware silicon.
    #[must_use]
    pub fn software_mock() -> Self {
        Self {
            backend: Box::new(SoftwareMockSecureEnclaveBackend::new()),
            default_key_config: SecureEnclaveKeyConfig::ephemeral_default(),
        }
    }

    /// Creates a provider wrapping a custom [`SecureEnclaveBackend`] implementation.
    #[must_use]
    pub fn with_backend(backend: Box<dyn SecureEnclaveBackend>) -> Self {
        Self {
            backend,
            default_key_config: SecureEnclaveKeyConfig::ephemeral_default(),
        }
    }

    /// Overrides the default [`SecureEnclaveKeyConfig`] used by [`HardwareKeyProvider::generate_device_key`].
    #[must_use]
    pub fn with_key_config(mut self, config: SecureEnclaveKeyConfig) -> Self {
        self.default_key_config = config;
        self
    }

    /// Generates a key with an explicit [`SecureEnclaveKeyConfig`].
    pub fn generate_key_with_config(
        &self,
        key_id: &str,
        config: &SecureEnclaveKeyConfig,
    ) -> Result<HardwareKeyHandle, SandboxError> {
        validate_key_id(key_id)?;
        validate_tag_prefix(&config.tag_prefix)?;
        self.backend.generate_key(key_id, config)
    }

    /// Retrieves the public key handle for `key_id`.
    pub fn public_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        validate_key_id(key_id)?;
        self.backend.public_key(key_id)
    }

    /// Attempts to export the private key material for `key_id` — MUST fail for non-exportable keys.
    pub fn attempt_export_private_key(&self, key_id: &str) -> Result<Vec<u8>, SandboxError> {
        validate_key_id(key_id)?;
        self.backend.attempt_export_private_key(key_id)
    }

    /// Verifies that `key_id` is genuinely non-exportable.
    pub fn verify_non_exportable(&self, key_id: &str) -> Result<bool, SandboxError> {
        validate_key_id(key_id)?;
        self.backend.verify_non_exportable(key_id)
    }

    /// Seals secret key material (e.g., a 32-byte document DEK) under `key_id` with `aad`.
    pub fn seal_key_material(
        &self,
        key_id: &str,
        secret: &SecretBuffer,
        aad: &[u8],
    ) -> Result<SecureEnclaveSealedKey, SandboxError> {
        validate_key_id(key_id)?;
        let raw = secret.try_as_slice()?;
        if raw.is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "secret key material to seal must not be empty".to_owned(),
            ));
        }
        self.backend.seal_key_material(key_id, secret, aad)
    }

    /// Unwraps a [`SecureEnclaveSealedKey`] into a swap-pinned [`SecretBuffer`].
    pub fn unwrap_key_material(
        &self,
        sealed: &SecureEnclaveSealedKey,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        validate_key_id(&sealed.key_id)?;
        if sealed.version != SEALED_KEY_VERSION {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "unsupported sealed key version {} (expected {SEALED_KEY_VERSION})",
                sealed.version
            )));
        }
        validate_p256_uncompressed_public_key(&sealed.ephemeral_public_key)?;
        self.backend.unwrap_key_material(sealed, aad)
    }

    /// Seals a 32-byte device X25519 private key scalar under Secure Enclave P-256 key `key_id`
    /// with domain-separated AAD (`P-256 ↔ X25519` hybrid binding).
    pub fn seal_x25519_secret_key(
        &self,
        key_id: &str,
        x25519_scalar: &SecretBuffer,
        aad: &[u8],
    ) -> Result<SecureEnclaveSealedKey, SandboxError> {
        let _ = x25519_scalar.try_as_array::<X25519_SECRET_KEY_LEN>()?;
        let bound_aad = build_x25519_binding_aad(aad);
        self.seal_key_material(key_id, x25519_scalar, &bound_aad)
    }

    /// Unwraps a Secure Enclave-sealed 32-byte X25519 private key scalar directly into a
    /// swap-pinned [`X25519SecretKey`] suitable for `veil_crypto::unwrap_key`.
    pub fn unwrap_x25519_secret_key(
        &self,
        sealed: &SecureEnclaveSealedKey,
        aad: &[u8],
    ) -> Result<X25519SecretKey, SandboxError> {
        let bound_aad = build_x25519_binding_aad(aad);
        let recovered = self.unwrap_key_material(sealed, &bound_aad)?;
        let secret_key = X25519SecretKey::from_secret_buffer(recovered)?;
        Ok(secret_key)
    }

    /// Verifies a signature over `challenge` produced by [`HardwareKeyProvider::sign_challenge`].
    pub fn verify_challenge_signature(
        &self,
        key_id: &str,
        public_key: &[u8],
        challenge: &[u8],
        signature: &[u8],
    ) -> Result<bool, SandboxError> {
        validate_key_id(key_id)?;
        validate_p256_uncompressed_public_key(public_key)?;
        if challenge.is_empty() || signature.is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "challenge and signature must not be empty".to_owned(),
            ));
        }
        self.backend
            .verify_challenge_signature(key_id, public_key, challenge, signature)
    }

    /// Authenticates an ephemeral X25519 key-exchange public key and nonce using the
    /// non-exportable Secure Enclave P-256 key `key_id`.
    pub fn authenticate_ephemeral_x25519_exchange(
        &self,
        key_id: &str,
        device_id: &str,
        ephemeral_x25519_public_key: X25519PublicKey,
        exchange_nonce: &[u8],
    ) -> Result<AuthenticatedEphemeralExchange, SandboxError> {
        validate_key_id(key_id)?;
        validate_x25519_public_key(&ephemeral_x25519_public_key)?;
        if device_id.trim().is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "device_id must not be empty".to_owned(),
            ));
        }
        if exchange_nonce.len() < 16 {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "exchange_nonce must be at least 16 bytes".to_owned(),
            ));
        }

        let handle = self.backend.public_key(key_id)?;
        let transcript = build_ephemeral_exchange_transcript(
            device_id,
            key_id,
            &ephemeral_x25519_public_key,
            exchange_nonce,
        );
        let signature = self.backend.sign_challenge(key_id, &transcript)?;

        Ok(AuthenticatedEphemeralExchange {
            device_id: device_id.to_owned(),
            key_id: key_id.to_owned(),
            ephemeral_x25519_public_key,
            exchange_nonce: exchange_nonce.to_vec(),
            signature,
            signer_public_key: handle.public_key_bytes,
        })
    }

    /// Verifies an [`AuthenticatedEphemeralExchange`] transcript signature and enforces that
    /// `exchange.signer_public_key` matches the managed Secure Enclave key for `exchange.key_id`.
    pub fn verify_ephemeral_x25519_exchange(
        &self,
        exchange: &AuthenticatedEphemeralExchange,
    ) -> Result<bool, SandboxError> {
        validate_x25519_public_key(&exchange.ephemeral_x25519_public_key)?;
        if exchange.device_id.trim().is_empty() || exchange.exchange_nonce.len() < 16 {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "invalid ephemeral exchange device_id or nonce length".to_owned(),
            ));
        }
        let transcript = build_ephemeral_exchange_transcript(
            &exchange.device_id,
            &exchange.key_id,
            &exchange.ephemeral_x25519_public_key,
            &exchange.exchange_nonce,
        );
        self.verify_challenge_signature(
            &exchange.key_id,
            &exchange.signer_public_key,
            &transcript,
            &exchange.signature,
        )
    }

    /// Produces a server-ready [`SecureEnclaveAttestationPayload`] for ABAC device posture
    /// reporting (`PUT /v1/admin/devices/{device_id}/hardware-posture`).
    pub fn attestation_payload(
        &self,
        key_id: Option<&str>,
    ) -> Result<SecureEnclaveAttestationPayload, SandboxError> {
        let report = self.posture_report();
        let reference = match key_id {
            Some(id) => {
                let handle = self.public_key(id)?;
                Some(build_attestation_reference(id, &handle.public_key_bytes)?)
            }
            None => None,
        };
        SecureEnclaveAttestationPayload::from_report(&report, reference.as_deref())
    }

    /// Deletes a managed key from the backend.
    pub fn delete_key(&self, key_id: &str) -> Result<(), SandboxError> {
        validate_key_id(key_id)?;
        self.backend.delete_key(key_id)
    }
}

impl Default for AppleSecureEnclaveProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareKeyProvider for AppleSecureEnclaveProvider {
    fn detect_capability(&self) -> HardwareIsolationPosture {
        self.backend.probe().posture
    }

    fn posture_report(&self) -> HardwareAttestationReport {
        let probe = self.backend.probe();
        HardwareAttestationReport {
            posture: probe.posture,
            verified: probe.verified,
            platform: "macos".to_owned(),
            key_algorithm: probe.key_algorithm,
            details: probe.details,
        }
    }

    fn generate_device_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        self.generate_key_with_config(key_id, &self.default_key_config)
    }

    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        validate_key_id(key_id)?;
        validate_p256_uncompressed_public_key(peer_public_key)?;
        self.backend.derive_shared_secret(key_id, peer_public_key)
    }

    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        validate_key_id(key_id)?;
        if challenge.is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "challenge must not be empty".to_owned(),
            ));
        }
        self.backend.sign_challenge(key_id, challenge)
    }

    fn is_hardware_backed(&self) -> bool {
        self.backend.is_hardware_backed()
    }
}

fn validate_key_id(key_id: &str) -> Result<(), SandboxError> {
    if key_id.trim().is_empty() {
        return Err(SandboxError::HardwareKeyOperationFailed(
            "key_id must not be empty".to_owned(),
        ));
    }
    if key_id.len() > MAX_KEY_ID_LEN {
        return Err(SandboxError::HardwareKeyOperationFailed(format!(
            "key_id exceeds maximum length of {MAX_KEY_ID_LEN} bytes"
        )));
    }
    if !key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::HardwareKeyOperationFailed(
            "key_id must contain only ASCII alphanumeric characters, `-`, `_`, or `.`".to_owned(),
        ));
    }
    Ok(())
}

fn validate_tag_prefix(tag_prefix: &str) -> Result<(), SandboxError> {
    if tag_prefix.is_empty() || tag_prefix.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "SecureEnclaveKeyConfig.tag_prefix must not be empty".to_owned(),
        ));
    }
    if tag_prefix != tag_prefix.trim() {
        return Err(SandboxError::InvalidPolicy(
            "SecureEnclaveKeyConfig.tag_prefix must not contain leading or trailing whitespace"
                .to_owned(),
        ));
    }
    if tag_prefix.len() > MAX_TAG_PREFIX_LEN {
        return Err(SandboxError::InvalidPolicy(format!(
            "SecureEnclaveKeyConfig.tag_prefix exceeds maximum length of {MAX_TAG_PREFIX_LEN} bytes"
        )));
    }
    if tag_prefix.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "SecureEnclaveKeyConfig.tag_prefix must not contain NUL or control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_x25519_public_key(public_key: &X25519PublicKey) -> Result<(), SandboxError> {
    let raw = *public_key.as_bytes();
    let mut masked = raw;
    masked[31] &= 0x7f;
    if CURVE25519_LOW_ORDER_POINTS
        .iter()
        .any(|low| *low == raw || *low == masked)
    {
        return Err(SandboxError::HardwareKeyOperationFailed(
            "X25519 public key is a low-order Curve25519 point".to_owned(),
        ));
    }
    Ok(())
}

fn build_x25519_binding_aad(aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(X25519_SEAL_AAD_PREFIX.len() + aad.len());
    out.extend_from_slice(X25519_SEAL_AAD_PREFIX);
    out.extend_from_slice(aad);
    out
}

fn build_sealed_key_aad(
    version: u16,
    key_id: &str,
    algorithm: &str,
    ephemeral_public_key: &[u8],
    caller_aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        32 + key_id.len() + algorithm.len() + ephemeral_public_key.len() + caller_aad.len(),
    );
    out.extend_from_slice(b"veil-se-sealed-key-aad-v1");
    out.extend_from_slice(&version.to_be_bytes());
    append_len_prefixed(&mut out, key_id.as_bytes());
    append_len_prefixed(&mut out, algorithm.as_bytes());
    append_len_prefixed(&mut out, ephemeral_public_key);
    append_len_prefixed(&mut out, caller_aad);
    out
}

fn build_ephemeral_exchange_transcript(
    device_id: &str,
    key_id: &str,
    ephemeral_x25519_public_key: &X25519PublicKey,
    exchange_nonce: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        EXCHANGE_TRANSCRIPT_DOMAIN.len()
            + 32
            + device_id.len()
            + key_id.len()
            + exchange_nonce.len(),
    );
    out.extend_from_slice(EXCHANGE_TRANSCRIPT_DOMAIN);
    append_len_prefixed(&mut out, device_id.as_bytes());
    append_len_prefixed(&mut out, key_id.as_bytes());
    append_len_prefixed(&mut out, ephemeral_x25519_public_key.as_bytes());
    append_len_prefixed(&mut out, exchange_nonce);
    out
}

fn append_len_prefixed(dst: &mut Vec<u8>, bytes: &[u8]) {
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    dst.extend_from_slice(&len_u64.to_be_bytes());
    dst.extend_from_slice(bytes);
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// Cross-Platform Honest Software/Mock Test Backend
// ============================================================================

struct MockKeyEntry {
    x25519_pair: ClientKeyPair,
    ecdh_seed: SecretBuffer,
    signing_secret: SecretBuffer,
    framed_public_key: Vec<u8>,
}

/// Deterministic cross-platform software/mock Secure Enclave backend for CI and unit tests.
///
/// Always honestly reports [`HardwareIsolationPosture::SoftwareOnly`], `verified == false`,
/// and `is_hardware_backed() == false`.
struct SoftwareMockSecureEnclaveBackend {
    keys: Mutex<HashMap<String, MockKeyEntry>>,
}

impl fmt::Debug for SoftwareMockSecureEnclaveBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = match self.keys.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        f.debug_struct("SoftwareMockSecureEnclaveBackend")
            .field("hardware_backed", &false)
            .field("key_count", &count)
            .finish()
    }
}

impl SoftwareMockSecureEnclaveBackend {
    fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
        }
    }
}

impl SecureEnclaveBackend for SoftwareMockSecureEnclaveBackend {
    fn probe(&self) -> SecureEnclaveProbeResult {
        SecureEnclaveProbeResult {
            available: false,
            posture: HardwareIsolationPosture::SoftwareOnly,
            verified: false,
            key_algorithm: SOFTWARE_MOCK_KEY_ALGORITHM.to_owned(),
            details: "non-hardware-backed software/mock test backend active (SoftwareOnly; never backed by Apple Secure Enclave silicon)".to_owned(),
        }
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }

    fn generate_key(
        &self,
        key_id: &str,
        config: &SecureEnclaveKeyConfig,
    ) -> Result<HardwareKeyHandle, SandboxError> {
        validate_tag_prefix(&config.tag_prefix)?;
        let x25519_pair = ClientKeyPair::generate(MemoryLockPolicy::NoLock)?;
        let ecdh_seed = generate_symmetric_key(MemoryLockPolicy::NoLock)?;
        let signing_secret = generate_symmetric_key(MemoryLockPolicy::NoLock)?;

        let pub_tag = derive_subkey(
            &signing_secret,
            Some(key_id.as_bytes()),
            MOCK_PUBKEY_TAG_INFO,
            32,
            MemoryLockPolicy::NoLock,
        )?;

        let mut framed_public_key = Vec::with_capacity(P256_UNCOMPRESSED_PUBLIC_KEY_LEN);
        framed_public_key.push(P256_UNCOMPRESSED_POINT_PREFIX);
        framed_public_key.extend_from_slice(x25519_pair.public_key().as_bytes());
        framed_public_key.extend_from_slice(pub_tag.try_as_slice()?);
        validate_p256_uncompressed_public_key(&framed_public_key)?;

        let handle = HardwareKeyHandle {
            key_id: key_id.to_owned(),
            algorithm: SOFTWARE_MOCK_KEY_ALGORITHM.to_owned(),
            public_key_bytes: framed_public_key.clone(),
            hardware_backed: false,
        };

        let mut guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(
            key_id.to_owned(),
            MockKeyEntry {
                x25519_pair,
                ecdh_seed,
                signing_secret,
                framed_public_key,
            },
        );

        Ok(handle)
    }

    fn public_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;
        Ok(HardwareKeyHandle {
            key_id: key_id.to_owned(),
            algorithm: SOFTWARE_MOCK_KEY_ALGORITHM.to_owned(),
            public_key_bytes: entry.framed_public_key.clone(),
            hardware_backed: false,
        })
    }

    fn attempt_export_private_key(&self, key_id: &str) -> Result<Vec<u8>, SandboxError> {
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.contains_key(key_id) {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "unknown key_id `{key_id}`"
            )));
        }
        Err(SandboxError::HardwareKeyOperationFailed(format!(
            "private key `{key_id}` is non-exportable and cannot leave key isolation boundary"
        )))
    }

    fn verify_non_exportable(&self, key_id: &str) -> Result<bool, SandboxError> {
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !guard.contains_key(key_id) {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "unknown key_id `{key_id}`"
            )));
        }
        drop(guard);
        Ok(self.attempt_export_private_key(key_id).is_err())
    }

    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        validate_p256_uncompressed_public_key(peer_public_key)?;
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;
        let derived = derive_subkey(
            &entry.ecdh_seed,
            Some(peer_public_key),
            MOCK_SHARED_SECRET_INFO,
            32,
            MemoryLockPolicy::BestEffort,
        )?;
        Ok(derived)
    }

    fn seal_key_material(
        &self,
        key_id: &str,
        secret: &SecretBuffer,
        aad: &[u8],
    ) -> Result<SecureEnclaveSealedKey, SandboxError> {
        let recipient_x25519 = {
            let guard = match self.keys.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let entry = guard.get(key_id).ok_or_else(|| {
                SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
            })?;
            *entry.x25519_pair.public_key()
        };

        let kek = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let wrapped_kek = wrap_key(&kek, &recipient_x25519, aad)?;

        // Frame the ephemeral X25519 public key into a valid 65-byte ANSI X9.63 envelope so
        // cross-platform validators exercise identical public-key framing checks.
        let mut ephemeral_public_key = Vec::with_capacity(P256_UNCOMPRESSED_PUBLIC_KEY_LEN);
        ephemeral_public_key.push(P256_UNCOMPRESSED_POINT_PREFIX);
        ephemeral_public_key.extend_from_slice(&wrapped_kek.ephemeral_public_key);
        let eph_tag = derive_subkey(
            &kek,
            Some(&wrapped_kek.ephemeral_public_key),
            b"veil-mock-se-eph-tag-v1",
            32,
            MemoryLockPolicy::NoLock,
        )?;
        ephemeral_public_key.extend_from_slice(eph_tag.try_as_slice()?);
        validate_p256_uncompressed_public_key(&ephemeral_public_key)?;

        let canonical_aad = build_sealed_key_aad(
            SEALED_KEY_VERSION,
            key_id,
            SEALED_MOCK_ALG,
            &ephemeral_public_key,
            aad,
        );
        let payload_key = PayloadKey::from_secret_buffer(kek)?;
        let ciphertext = encrypt_bytes(
            CipherSuite::Aes256Gcm,
            &payload_key,
            &canonical_aad,
            secret.try_as_slice()?,
        )?;

        Ok(SecureEnclaveSealedKey {
            version: SEALED_KEY_VERSION,
            key_id: key_id.to_owned(),
            algorithm: SEALED_MOCK_ALG.to_owned(),
            ephemeral_public_key,
            wrapped_kek: Some(wrapped_kek),
            ciphertext,
        })
    }

    fn unwrap_key_material(
        &self,
        sealed: &SecureEnclaveSealedKey,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        if sealed.algorithm != SEALED_MOCK_ALG {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "sealed key algorithm `{}` does not match software mock backend",
                sealed.algorithm
            )));
        }
        let wrapped_kek = sealed.wrapped_kek.as_ref().ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(
                "missing wrapped_kek envelope for software mock sealed key".to_owned(),
            )
        })?;

        let kek = {
            let guard = match self.keys.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let entry = guard.get(&sealed.key_id).ok_or_else(|| {
                SandboxError::HardwareKeyOperationFailed(format!(
                    "unknown key_id `{}`",
                    sealed.key_id
                ))
            })?;
            unwrap_key_with_policy(
                wrapped_kek,
                entry.x25519_pair.secret_key(),
                aad,
                MemoryLockPolicy::BestEffort,
            )?
        };

        let canonical_aad = build_sealed_key_aad(
            sealed.version,
            &sealed.key_id,
            &sealed.algorithm,
            &sealed.ephemeral_public_key,
            aad,
        );
        let payload_key = PayloadKey::from_secret_buffer(kek)?;
        let plaintext = decrypt_bytes(&payload_key, &canonical_aad, &sealed.ciphertext)?;
        let pinned =
            SecretBuffer::with_policy(plaintext.try_as_slice()?, MemoryLockPolicy::BestEffort)?;
        Ok(pinned)
    }

    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;
        let sig = derive_subkey(
            &entry.signing_secret,
            Some(challenge),
            MOCK_SIGNATURE_INFO,
            32,
            MemoryLockPolicy::NoLock,
        )?;
        Ok(sig.try_as_slice()?.to_vec())
    }

    fn verify_challenge_signature(
        &self,
        key_id: &str,
        public_key: &[u8],
        challenge: &[u8],
        signature: &[u8],
    ) -> Result<bool, SandboxError> {
        validate_p256_uncompressed_public_key(public_key)?;
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;
        if !constant_time_eq(&entry.framed_public_key, public_key) {
            return Ok(false);
        }
        let expected = derive_subkey(
            &entry.signing_secret,
            Some(challenge),
            MOCK_SIGNATURE_INFO,
            32,
            MemoryLockPolicy::NoLock,
        )?;
        Ok(constant_time_eq(expected.try_as_slice()?, signature))
    }

    fn delete_key(&self, key_id: &str) -> Result<(), SandboxError> {
        let mut guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.remove(key_id).is_none() {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "unknown key_id `{key_id}`"
            )));
        }
        Ok(())
    }
}

// ============================================================================
// Non-macOS Graceful Unavailable Backend
// ============================================================================

#[cfg(not(target_os = "macos"))]
#[derive(Debug)]
struct UnsupportedPlatformBackend;

#[cfg(not(target_os = "macos"))]
impl SecureEnclaveBackend for UnsupportedPlatformBackend {
    fn probe(&self) -> SecureEnclaveProbeResult {
        probe_hardware_secure_enclave()
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }

    fn generate_key(
        &self,
        _key_id: &str,
        _config: &SecureEnclaveKeyConfig,
    ) -> Result<HardwareKeyHandle, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn public_key(&self, _key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn attempt_export_private_key(&self, _key_id: &str) -> Result<Vec<u8>, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn verify_non_exportable(&self, _key_id: &str) -> Result<bool, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn derive_shared_secret(
        &self,
        _key_id: &str,
        _peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn seal_key_material(
        &self,
        _key_id: &str,
        _secret: &SecretBuffer,
        _aad: &[u8],
    ) -> Result<SecureEnclaveSealedKey, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn unwrap_key_material(
        &self,
        _sealed: &SecureEnclaveSealedKey,
        _aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn sign_challenge(&self, _key_id: &str, _challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn verify_challenge_signature(
        &self,
        _key_id: &str,
        _public_key: &[u8],
        _challenge: &[u8],
        _signature: &[u8],
    ) -> Result<bool, SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }

    fn delete_key(&self, _key_id: &str) -> Result<(), SandboxError> {
        Err(SandboxError::UnsupportedPlatform(
            "Apple Secure Enclave hardware keys are only supported on macOS".to_owned(),
        ))
    }
}

// ============================================================================
// Real macOS Security.framework FFI Backend (`#[cfg(target_os = "macos")]`)
// ============================================================================

#[cfg(target_os = "macos")]
mod macos_ffi {
    use core::ffi::c_void;
    use core::fmt;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use core_foundation::base::{
        Boolean, CFAllocatorRef, CFEqual, CFOptionFlags, CFRelease, CFTypeRef, OSStatus, TCFType,
        kCFAllocatorDefault,
    };
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::{CFData, CFDataRef};
    use core_foundation::dictionary::{
        CFDictionary, CFDictionaryGetValueIfPresent, CFDictionaryRef, CFMutableDictionary,
    };
    use core_foundation::error::{CFError, CFErrorRef};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFStringRef;
    use veil_crypto::{
        CipherSuite, MemoryLockPolicy, PayloadKey, SecretBuffer, decrypt_bytes, derive_subkey,
        encrypt_bytes,
    };

    use super::{
        DEFAULT_KEY_TAG_PREFIX, SEALED_KEY_VERSION, SECURE_ENCLAVE_KEY_ALGORITHM,
        SecureEnclaveAccessPolicy, SecureEnclaveBackend, SecureEnclaveKeyConfig,
        SecureEnclaveProbeResult, SecureEnclaveSealedKey, build_sealed_key_aad, constant_time_eq,
        validate_p256_uncompressed_public_key, validate_tag_prefix,
    };
    use crate::error::SandboxError;
    use crate::posture::{HardwareIsolationPosture, HardwareKeyHandle};

    const SEALED_HARDWARE_ALG: &str = "p256-ecdh-x963-sha256-aes256gcm";
    const SEAL_KEK_HKDF_INFO: &[u8] = b"veil-se-seal-kek-v1";
    const K_SEC_ACCESS_CONTROL_USER_PRESENCE: CFOptionFlags = 1usize << 0;
    const K_SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET: CFOptionFlags = 1usize << 3;
    const K_SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE: CFOptionFlags = 1usize << 30;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ECDH_SHARED_INFO: &[u8] = b"veil-secure-enclave-ecdh-x963-v1";

    #[repr(C)]
    struct __SecKey {
        _private: [u8; 0],
    }
    type SecKeyRef = *mut __SecKey;

    #[repr(C)]
    struct __SecAccessControl {
        _private: [u8; 0],
    }
    type SecAccessControlRef = *mut __SecAccessControl;

    #[link(name = "Security", kind = "framework")]
    #[allow(unsafe_code)]
    unsafe extern "C" {
        static kSecAttrKeyType: CFStringRef;
        static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
        static kSecAttrKeySizeInBits: CFStringRef;
        static kSecAttrKeyClass: CFStringRef;
        static kSecAttrKeyClassPublic: CFStringRef;
        static kSecAttrKeyClassPrivate: CFStringRef;
        static kSecAttrTokenID: CFStringRef;
        static kSecAttrTokenIDSecureEnclave: CFStringRef;
        static kSecPrivateKeyAttrs: CFStringRef;
        static kSecAttrIsPermanent: CFStringRef;
        static kSecAttrApplicationTag: CFStringRef;
        static kSecAttrAccessControl: CFStringRef;
        static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
        static kSecUseDataProtectionKeychain: CFStringRef;
        static kSecClass: CFStringRef;
        static kSecClassKey: CFStringRef;
        static kSecReturnRef: CFStringRef;
        static kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256: CFStringRef;
        static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: CFStringRef;
        static kSecKeyKeyExchangeParameterRequestedSize: CFStringRef;
        static kSecKeyKeyExchangeParameterSharedInfo: CFStringRef;

        fn SecAccessControlCreateWithFlags(
            allocator: CFAllocatorRef,
            protection: CFTypeRef,
            flags: CFOptionFlags,
            error: *mut CFErrorRef,
        ) -> SecAccessControlRef;

        fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;

        fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;

        fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;

        fn SecKeyCreateWithData(
            key_data: CFDataRef,
            attributes: CFDictionaryRef,
            error: *mut CFErrorRef,
        ) -> SecKeyRef;

        fn SecKeyCopyKeyExchangeResult(
            private_key: SecKeyRef,
            algorithm: CFStringRef,
            public_key: SecKeyRef,
            parameters: CFDictionaryRef,
            error: *mut CFErrorRef,
        ) -> CFDataRef;

        fn SecKeyCreateSignature(
            key: SecKeyRef,
            algorithm: CFStringRef,
            data_to_sign: CFDataRef,
            error: *mut CFErrorRef,
        ) -> CFDataRef;

        fn SecKeyVerifySignature(
            key: SecKeyRef,
            algorithm: CFStringRef,
            signed_data: CFDataRef,
            signature: CFDataRef,
            error: *mut CFErrorRef,
        ) -> Boolean;

        fn SecKeyCopyAttributes(key: SecKeyRef) -> CFDictionaryRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;

        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
    }

    // Single-op `extern static` accessors so every unsafe block contains strictly ONE unsafe op.

    #[allow(unsafe_code)]
    fn cf_allocator_default() -> CFAllocatorRef {
        // SAFETY: `kCFAllocatorDefault` is an immutable CoreFoundation global constant.
        unsafe { kCFAllocatorDefault }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_type() -> CFStringRef {
        // SAFETY: `kSecAttrKeyType` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeyType }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_type_ec() -> CFStringRef {
        // SAFETY: `kSecAttrKeyTypeECSECPrimeRandom` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeyTypeECSECPrimeRandom }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_size_in_bits() -> CFStringRef {
        // SAFETY: `kSecAttrKeySizeInBits` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeySizeInBits }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_class() -> CFStringRef {
        // SAFETY: `kSecAttrKeyClass` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeyClass }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_class_public() -> CFStringRef {
        // SAFETY: `kSecAttrKeyClassPublic` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeyClassPublic }
    }

    #[allow(unsafe_code)]
    fn sec_attr_key_class_private() -> CFStringRef {
        // SAFETY: `kSecAttrKeyClassPrivate` is an immutable Security.framework global constant.
        unsafe { kSecAttrKeyClassPrivate }
    }

    #[allow(unsafe_code)]
    fn sec_attr_token_id() -> CFStringRef {
        // SAFETY: `kSecAttrTokenID` is an immutable Security.framework global constant.
        unsafe { kSecAttrTokenID }
    }

    #[allow(unsafe_code)]
    fn sec_attr_token_id_secure_enclave() -> CFStringRef {
        // SAFETY: `kSecAttrTokenIDSecureEnclave` is an immutable Security.framework global constant.
        unsafe { kSecAttrTokenIDSecureEnclave }
    }

    #[allow(unsafe_code)]
    fn sec_private_key_attrs() -> CFStringRef {
        // SAFETY: `kSecPrivateKeyAttrs` is an immutable Security.framework global constant.
        unsafe { kSecPrivateKeyAttrs }
    }

    #[allow(unsafe_code)]
    fn sec_attr_is_permanent() -> CFStringRef {
        // SAFETY: `kSecAttrIsPermanent` is an immutable Security.framework global constant.
        unsafe { kSecAttrIsPermanent }
    }

    #[allow(unsafe_code)]
    fn sec_attr_application_tag() -> CFStringRef {
        // SAFETY: `kSecAttrApplicationTag` is an immutable Security.framework global constant.
        unsafe { kSecAttrApplicationTag }
    }

    #[allow(unsafe_code)]
    fn sec_attr_access_control() -> CFStringRef {
        // SAFETY: `kSecAttrAccessControl` is an immutable Security.framework global constant.
        unsafe { kSecAttrAccessControl }
    }

    #[allow(unsafe_code)]
    fn sec_attr_accessible_after_first_unlock_this_device_only() -> CFStringRef {
        // SAFETY: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` is an immutable Security.framework constant.
        unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }
    }

    #[allow(unsafe_code)]
    fn sec_use_data_protection_keychain() -> CFStringRef {
        // SAFETY: `kSecUseDataProtectionKeychain` is an immutable Security.framework global constant.
        unsafe { kSecUseDataProtectionKeychain }
    }

    #[allow(unsafe_code)]
    fn sec_class() -> CFStringRef {
        // SAFETY: `kSecClass` is an immutable Security.framework global constant.
        unsafe { kSecClass }
    }

    #[allow(unsafe_code)]
    fn sec_class_key() -> CFStringRef {
        // SAFETY: `kSecClassKey` is an immutable Security.framework global constant.
        unsafe { kSecClassKey }
    }

    #[allow(unsafe_code)]
    fn sec_return_ref() -> CFStringRef {
        // SAFETY: `kSecReturnRef` is an immutable Security.framework global constant.
        unsafe { kSecReturnRef }
    }

    #[allow(unsafe_code)]
    fn sec_alg_ecdh_x963_sha256() -> CFStringRef {
        // SAFETY: `kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256` is an immutable Security.framework constant.
        unsafe { kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256 }
    }

    #[allow(unsafe_code)]
    fn sec_alg_ecdsa_x962_sha256() -> CFStringRef {
        // SAFETY: `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` is an immutable Security.framework constant.
        unsafe { kSecKeyAlgorithmECDSASignatureMessageX962SHA256 }
    }

    #[allow(unsafe_code)]
    fn sec_kex_param_requested_size() -> CFStringRef {
        // SAFETY: `kSecKeyKeyExchangeParameterRequestedSize` is an immutable Security.framework constant.
        unsafe { kSecKeyKeyExchangeParameterRequestedSize }
    }

    #[allow(unsafe_code)]
    fn sec_kex_param_shared_info() -> CFStringRef {
        // SAFETY: `kSecKeyKeyExchangeParameterSharedInfo` is an immutable Security.framework constant.
        unsafe { kSecKeyKeyExchangeParameterSharedInfo }
    }

    struct OwnedSecKey(SecKeyRef);

    // SAFETY: Per Apple Security.framework documentation, `SecKeyRef` is an immutable,
    // thread-safe Core Foundation reference-counted handle; access is additionally serialized
    // by a `Mutex` whenever cached in `MacOsHardwareSecureEnclaveBackend`.
    #[allow(unsafe_code)]
    unsafe impl Send for OwnedSecKey {}

    impl OwnedSecKey {
        const fn as_ptr(&self) -> SecKeyRef {
            self.0
        }
    }

    impl Drop for OwnedSecKey {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let raw: CFTypeRef = self.0.cast::<c_void>().cast_const();
            // SAFETY: `self.0` is a valid non-null `SecKeyRef` owned under the Core Foundation
            // Create/Copy Rule and is released exactly once on drop.
            unsafe { CFRelease(raw) };
        }
    }

    struct OwnedSecAccessControl(SecAccessControlRef);

    impl OwnedSecAccessControl {
        const fn as_cf_type_ref(&self) -> CFTypeRef {
            self.0.cast::<c_void>().cast_const()
        }
    }

    impl Drop for OwnedSecAccessControl {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let raw: CFTypeRef = self.0.cast::<c_void>().cast_const();
            // SAFETY: `self.0` is a valid non-null `SecAccessControlRef` owned under the
            // Core Foundation Create Rule and is released exactly once on drop.
            unsafe { CFRelease(raw) };
        }
    }

    #[allow(unsafe_code)]
    fn format_and_release_cf_error(err_ptr: CFErrorRef) -> String {
        if err_ptr.is_null() {
            return "unknown Security.framework error (null CFError)".to_owned();
        }
        // SAFETY: `err_ptr` is non-null and was created by a Security.framework out-parameter
        // following the Create Rule; wrapping transfers ownership to `CFError` which releases it on drop.
        let cf_err = unsafe { CFError::wrap_under_create_rule(err_ptr) };
        format!("domain={}, code={}", cf_err.domain(), cf_err.code())
    }

    #[allow(unsafe_code)]
    fn create_access_control(
        policy: SecureEnclaveAccessPolicy,
    ) -> Result<OwnedSecAccessControl, SandboxError> {
        let mut flags = K_SEC_ACCESS_CONTROL_PRIVATE_KEY_USAGE;
        match policy {
            SecureEnclaveAccessPolicy::PrivateKeyUsageOnly => {}
            SecureEnclaveAccessPolicy::PrivateKeyWithUserPresence => {
                flags |= K_SEC_ACCESS_CONTROL_USER_PRESENCE;
            }
            SecureEnclaveAccessPolicy::PrivateKeyWithBiometryCurrentSet => {
                flags |= K_SEC_ACCESS_CONTROL_BIOMETRY_CURRENT_SET;
            }
        }

        let allocator = cf_allocator_default();
        let protection: CFTypeRef =
            sec_attr_accessible_after_first_unlock_this_device_only().cast::<c_void>();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: All pointers are valid CoreFoundation/Security.framework references and
        // `error` points to an initialized local `CFErrorRef` out-parameter.
        let ac_ref = unsafe {
            SecAccessControlCreateWithFlags(allocator, protection, flags, &raw mut error)
        };
        if ac_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "SecAccessControlCreateWithFlags failed ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        Ok(OwnedSecAccessControl(ac_ref))
    }

    #[allow(unsafe_code)]
    fn create_random_sec_key(
        params: &CFMutableDictionary<*const c_void, *const c_void>,
    ) -> Result<OwnedSecKey, SandboxError> {
        let params_ref: CFDictionaryRef = params.as_concrete_TypeRef().cast_const();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: `params_ref` is a valid immutable view of `params`, and `error` is a valid
        // stack-allocated out-parameter initialized to null.
        let key_ref = unsafe { SecKeyCreateRandomKey(params_ref, &raw mut error) };
        if key_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "SecKeyCreateRandomKey failed ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        Ok(OwnedSecKey(key_ref))
    }

    fn create_secure_enclave_p256_key(
        tag: &[u8],
        config: &SecureEnclaveKeyConfig,
    ) -> Result<OwnedSecKey, SandboxError> {
        let access_control = create_access_control(config.access_policy)?;
        let key_size = CFNumber::from(256_i32);
        let tag_data = CFData::from_buffer(tag);
        let is_permanent = if config.is_permanent {
            CFBoolean::true_value()
        } else {
            CFBoolean::false_value()
        };
        let use_dp_keychain = CFBoolean::true_value();

        let mut private_attrs = CFMutableDictionary::<*const c_void, *const c_void>::new();
        private_attrs.set(
            sec_attr_is_permanent().cast::<c_void>(),
            is_permanent.as_CFTypeRef(),
        );
        private_attrs.set(
            sec_attr_application_tag().cast::<c_void>(),
            tag_data.as_CFTypeRef(),
        );
        private_attrs.set(
            sec_attr_access_control().cast::<c_void>(),
            access_control.as_cf_type_ref(),
        );

        let mut attrs = CFMutableDictionary::<*const c_void, *const c_void>::new();
        attrs.set(
            sec_attr_token_id().cast::<c_void>(),
            sec_attr_token_id_secure_enclave().cast::<c_void>(),
        );
        attrs.set(
            sec_attr_key_type().cast::<c_void>(),
            sec_attr_key_type_ec().cast::<c_void>(),
        );
        attrs.set(
            sec_attr_key_size_in_bits().cast::<c_void>(),
            key_size.as_CFTypeRef(),
        );
        attrs.set(
            sec_private_key_attrs().cast::<c_void>(),
            private_attrs.as_CFTypeRef(),
        );
        if config.is_permanent {
            attrs.set(
                sec_use_data_protection_keychain().cast::<c_void>(),
                use_dp_keychain.as_CFTypeRef(),
            );
        }

        create_random_sec_key(&attrs)
    }

    fn create_ephemeral_software_p256_key() -> Result<OwnedSecKey, SandboxError> {
        let key_size = CFNumber::from(256_i32);
        let is_permanent = CFBoolean::false_value();

        let mut private_attrs = CFMutableDictionary::<*const c_void, *const c_void>::new();
        private_attrs.set(
            sec_attr_is_permanent().cast::<c_void>(),
            is_permanent.as_CFTypeRef(),
        );

        let mut attrs = CFMutableDictionary::<*const c_void, *const c_void>::new();
        attrs.set(
            sec_attr_key_type().cast::<c_void>(),
            sec_attr_key_type_ec().cast::<c_void>(),
        );
        attrs.set(
            sec_attr_key_size_in_bits().cast::<c_void>(),
            key_size.as_CFTypeRef(),
        );
        attrs.set(
            sec_private_key_attrs().cast::<c_void>(),
            private_attrs.as_CFTypeRef(),
        );

        create_random_sec_key(&attrs)
    }

    #[allow(unsafe_code)]
    fn copy_public_key(private_key: &OwnedSecKey) -> Result<OwnedSecKey, SandboxError> {
        let priv_ptr = private_key.as_ptr();
        // SAFETY: `priv_ptr` is a valid non-null `SecKeyRef` owned by `private_key`.
        let pub_ptr = unsafe { SecKeyCopyPublicKey(priv_ptr) };
        if pub_ptr.is_null() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "SecKeyCopyPublicKey returned null".to_owned(),
            ));
        }
        Ok(OwnedSecKey(pub_ptr))
    }

    #[allow(unsafe_code)]
    fn export_external_representation(key: &OwnedSecKey) -> Result<Vec<u8>, SandboxError> {
        let key_ptr = key.as_ptr();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: `key_ptr` is a valid non-null `SecKeyRef` and `error` is a valid out-parameter.
        let data_ref = unsafe { SecKeyCopyExternalRepresentation(key_ptr, &raw mut error) };
        if data_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecKeyCopyExternalRepresentation refused key export ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        // SAFETY: `data_ref` is non-null and owned under the Core Foundation Copy Rule.
        let cf_data = unsafe { CFData::wrap_under_create_rule(data_ref) };
        Ok(cf_data.bytes().to_vec())
    }

    #[allow(unsafe_code)]
    fn import_p256_public_key(public_key_bytes: &[u8]) -> Result<OwnedSecKey, SandboxError> {
        validate_p256_uncompressed_public_key(public_key_bytes)?;
        let key_data = CFData::from_buffer(public_key_bytes);
        let key_size = CFNumber::from(256_i32);

        let mut attrs = CFMutableDictionary::<*const c_void, *const c_void>::new();
        attrs.set(
            sec_attr_key_type().cast::<c_void>(),
            sec_attr_key_type_ec().cast::<c_void>(),
        );
        attrs.set(
            sec_attr_key_class().cast::<c_void>(),
            sec_attr_key_class_public().cast::<c_void>(),
        );
        attrs.set(
            sec_attr_key_size_in_bits().cast::<c_void>(),
            key_size.as_CFTypeRef(),
        );

        let data_ref = key_data.as_concrete_TypeRef();
        let attrs_ref: CFDictionaryRef = attrs.as_concrete_TypeRef().cast_const();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: `data_ref` and `attrs_ref` are valid Core Foundation objects and `error`
        // points to an initialized local out-parameter.
        let pub_ref = unsafe { SecKeyCreateWithData(data_ref, attrs_ref, &raw mut error) };
        if pub_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecKeyCreateWithData failed to import P-256 public key ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        Ok(OwnedSecKey(pub_ref))
    }

    #[allow(unsafe_code)]
    fn verify_key_is_secure_enclave_backed(
        private_key: &OwnedSecKey,
    ) -> Result<bool, SandboxError> {
        let key_ptr = private_key.as_ptr();
        // SAFETY: `key_ptr` is a valid non-null `SecKeyRef`.
        let attrs_ref = unsafe { SecKeyCopyAttributes(key_ptr) };
        if attrs_ref.is_null() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "SecKeyCopyAttributes returned null".to_owned(),
            ));
        }
        // SAFETY: `attrs_ref` is non-null and owned under the Core Foundation Copy Rule.
        let attrs: CFDictionary<*const c_void, *const c_void> =
            unsafe { CFDictionary::wrap_under_create_rule(attrs_ref) };

        let token_key = sec_attr_token_id().cast::<c_void>();
        let mut token_val: *const c_void = core::ptr::null();
        let dict_ref = attrs.as_concrete_TypeRef();
        // SAFETY: `dict_ref` is a valid `CFDictionaryRef`, `token_key` is a valid `CFStringRef`,
        // and `token_val` is a valid initialized out-pointer.
        let found =
            unsafe { CFDictionaryGetValueIfPresent(dict_ref, token_key, &raw mut token_val) };
        if found == 0 || token_val.is_null() {
            return Ok(false);
        }

        let expected_token: CFTypeRef = sec_attr_token_id_secure_enclave().cast::<c_void>();
        // SAFETY: Both `token_val` (borrowed from live `attrs`) and `expected_token` are valid
        // non-null `CFTypeRef` pointers.
        let matches_se = unsafe { CFEqual(token_val, expected_token) } != 0;
        Ok(matches_se)
    }

    #[allow(unsafe_code)]
    fn ecdh_x963_sha256(
        private_key: &OwnedSecKey,
        peer_public_key: &OwnedSecKey,
    ) -> Result<SecretBuffer, SandboxError> {
        let req_size = CFNumber::from(32_i32);
        let shared_info = CFData::from_buffer(ECDH_SHARED_INFO);

        let mut params = CFMutableDictionary::<*const c_void, *const c_void>::new();
        params.set(
            sec_kex_param_requested_size().cast::<c_void>(),
            req_size.as_CFTypeRef(),
        );
        params.set(
            sec_kex_param_shared_info().cast::<c_void>(),
            shared_info.as_CFTypeRef(),
        );

        let priv_ptr = private_key.as_ptr();
        let alg = sec_alg_ecdh_x963_sha256();
        let peer_ptr = peer_public_key.as_ptr();
        let params_ref: CFDictionaryRef = params.as_concrete_TypeRef().cast_const();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: All `SecKeyRef`, `CFStringRef`, and `CFDictionaryRef` arguments are valid
        // non-null Core Foundation objects and `error` is a valid local out-parameter.
        let data_ref = unsafe {
            SecKeyCopyKeyExchangeResult(priv_ptr, alg, peer_ptr, params_ref, &raw mut error)
        };
        if data_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecKeyCopyKeyExchangeResult failed ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        // SAFETY: `data_ref` is non-null and owned under the Core Foundation Copy Rule.
        let cf_data = unsafe { CFData::wrap_under_create_rule(data_ref) };
        let shared_bytes = cf_data.bytes();
        if shared_bytes.len() != 32 {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecKeyCopyKeyExchangeResult returned {} bytes, expected 32",
                shared_bytes.len()
            )));
        }
        let secret = SecretBuffer::with_policy(shared_bytes, MemoryLockPolicy::BestEffort)?;
        drop(cf_data);
        Ok(secret)
    }

    #[allow(unsafe_code)]
    fn sign_ecdsa_sha256(
        private_key: &OwnedSecKey,
        message: &[u8],
    ) -> Result<Vec<u8>, SandboxError> {
        let data = CFData::from_buffer(message);
        let key_ptr = private_key.as_ptr();
        let alg = sec_alg_ecdsa_x962_sha256();
        let data_ref = data.as_concrete_TypeRef();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: `key_ptr`, `alg`, and `data_ref` are valid non-null Core Foundation objects
        // and `error` points to an initialized local out-parameter.
        let sig_ref = unsafe { SecKeyCreateSignature(key_ptr, alg, data_ref, &raw mut error) };
        if sig_ref.is_null() {
            let detail = format_and_release_cf_error(error);
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecKeyCreateSignature failed ({detail})"
            )));
        }
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        // SAFETY: `sig_ref` is non-null and owned under the Core Foundation Copy Rule.
        let cf_sig = unsafe { CFData::wrap_under_create_rule(sig_ref) };
        Ok(cf_sig.bytes().to_vec())
    }

    #[allow(unsafe_code)]
    fn verify_ecdsa_sha256(public_key: &OwnedSecKey, message: &[u8], signature: &[u8]) -> bool {
        let data = CFData::from_buffer(message);
        let sig = CFData::from_buffer(signature);
        let key_ptr = public_key.as_ptr();
        let alg = sec_alg_ecdsa_x962_sha256();
        let data_ref = data.as_concrete_TypeRef();
        let sig_ref = sig.as_concrete_TypeRef();
        let mut error: CFErrorRef = core::ptr::null_mut();

        // SAFETY: `key_ptr`, `alg`, `data_ref`, and `sig_ref` are valid Core Foundation objects
        // and `error` points to an initialized local out-parameter.
        let verified =
            unsafe { SecKeyVerifySignature(key_ptr, alg, data_ref, sig_ref, &raw mut error) };
        if !error.is_null() {
            let _ = format_and_release_cf_error(error);
        }
        verified != 0
    }

    fn build_keychain_tag(tag_prefix: &str, key_id: &str) -> Vec<u8> {
        let mut tag = Vec::with_capacity(tag_prefix.len() + key_id.len());
        tag.extend_from_slice(tag_prefix.as_bytes());
        tag.extend_from_slice(key_id.as_bytes());
        tag
    }

    #[allow(unsafe_code)]
    fn lookup_keychain_key(tag: &[u8]) -> Result<Option<OwnedSecKey>, SandboxError> {
        let tag_data = CFData::from_buffer(tag);
        let return_ref = CFBoolean::true_value();
        let use_dp_keychain = CFBoolean::true_value();

        let mut query = CFMutableDictionary::<*const c_void, *const c_void>::new();
        query.set(
            sec_class().cast::<c_void>(),
            sec_class_key().cast::<c_void>(),
        );
        query.set(
            sec_use_data_protection_keychain().cast::<c_void>(),
            use_dp_keychain.as_CFTypeRef(),
        );
        query.set(
            sec_attr_token_id().cast::<c_void>(),
            sec_attr_token_id_secure_enclave().cast::<c_void>(),
        );
        query.set(
            sec_attr_key_class().cast::<c_void>(),
            sec_attr_key_class_private().cast::<c_void>(),
        );
        query.set(
            sec_attr_application_tag().cast::<c_void>(),
            tag_data.as_CFTypeRef(),
        );
        query.set(
            sec_attr_key_type().cast::<c_void>(),
            sec_attr_key_type_ec().cast::<c_void>(),
        );
        query.set(sec_return_ref().cast::<c_void>(), return_ref.as_CFTypeRef());

        let query_ref: CFDictionaryRef = query.as_concrete_TypeRef().cast_const();
        let mut result: CFTypeRef = core::ptr::null();

        // SAFETY: `query_ref` is a valid `CFDictionaryRef` and `result` is an initialized local
        // out-parameter populated on `ERR_SEC_SUCCESS` under the Core Foundation Copy Rule.
        let status = unsafe { SecItemCopyMatching(query_ref, &raw mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != ERR_SEC_SUCCESS || result.is_null() {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecItemCopyMatching failed with OSStatus {status}"
            )));
        }
        Ok(Some(OwnedSecKey(result.cast_mut().cast::<__SecKey>())))
    }

    #[allow(unsafe_code)]
    fn delete_keychain_key(tag: &[u8]) -> Result<bool, SandboxError> {
        let tag_data = CFData::from_buffer(tag);
        let use_dp_keychain = CFBoolean::true_value();

        let mut query = CFMutableDictionary::<*const c_void, *const c_void>::new();
        query.set(
            sec_class().cast::<c_void>(),
            sec_class_key().cast::<c_void>(),
        );
        query.set(
            sec_use_data_protection_keychain().cast::<c_void>(),
            use_dp_keychain.as_CFTypeRef(),
        );
        query.set(
            sec_attr_token_id().cast::<c_void>(),
            sec_attr_token_id_secure_enclave().cast::<c_void>(),
        );
        query.set(
            sec_attr_key_class().cast::<c_void>(),
            sec_attr_key_class_private().cast::<c_void>(),
        );
        query.set(
            sec_attr_application_tag().cast::<c_void>(),
            tag_data.as_CFTypeRef(),
        );
        query.set(
            sec_attr_key_type().cast::<c_void>(),
            sec_attr_key_type_ec().cast::<c_void>(),
        );

        let query_ref: CFDictionaryRef = query.as_concrete_TypeRef().cast_const();
        // SAFETY: `query_ref` is a valid `CFDictionaryRef` describing the Keychain key to remove.
        let status = unsafe { SecItemDelete(query_ref) };
        if status == ERR_SEC_SUCCESS {
            Ok(true)
        } else if status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(false)
        } else {
            Err(SandboxError::HardwareKeyOperationFailed(format!(
                "SecItemDelete failed with OSStatus {status}"
            )))
        }
    }

    pub(super) fn probe_secure_enclave_hardware() -> SecureEnclaveProbeResult {
        let probe_config = SecureEnclaveKeyConfig::ephemeral_default();
        let probe_tag = b"io.veil.secure-enclave.capability-probe";
        match create_secure_enclave_p256_key(probe_tag, &probe_config) {
            Ok(temp_key) => {
                let is_se_token = verify_key_is_secure_enclave_backed(&temp_key).unwrap_or(false);
                let is_non_exportable = export_external_representation(&temp_key).is_err();
                drop(temp_key);

                if is_se_token && is_non_exportable {
                    SecureEnclaveProbeResult {
                        available: true,
                        posture: HardwareIsolationPosture::AppleSecureEnclave,
                        verified: true,
                        key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
                        details: "Apple Secure Enclave P-256 hardware key probe and non-exportability check succeeded".to_owned(),
                    }
                } else {
                    SecureEnclaveProbeResult {
                        available: false,
                        posture: HardwareIsolationPosture::SoftwareOnly,
                        verified: false,
                        key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
                        details: format!(
                            "Apple Secure Enclave probe key failed verification (se_token={is_se_token}, non_exportable={is_non_exportable}); degraded to software_only"
                        ),
                    }
                }
            }
            Err(err) => SecureEnclaveProbeResult {
                available: false,
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
                details: format!(
                    "Apple Secure Enclave unavailable on this host ({err}); degraded to software_only"
                ),
            },
        }
    }

    pub(super) struct MacOsHardwareSecureEnclaveBackend {
        ephemeral_keys: Mutex<HashMap<String, OwnedSecKey>>,
        tag_prefixes: Mutex<HashMap<String, String>>,
        default_tag_prefix: String,
    }

    impl fmt::Debug for MacOsHardwareSecureEnclaveBackend {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let ephemeral_count = match self.ephemeral_keys.lock() {
                Ok(g) => g.len(),
                Err(poisoned) => poisoned.into_inner().len(),
            };
            let tag_prefix_count = match self.tag_prefixes.lock() {
                Ok(g) => g.len(),
                Err(poisoned) => poisoned.into_inner().len(),
            };
            f.debug_struct("MacOsHardwareSecureEnclaveBackend")
                .field("default_tag_prefix", &self.default_tag_prefix)
                .field("ephemeral_key_count", &ephemeral_count)
                .field("tag_prefix_count", &tag_prefix_count)
                .finish_non_exhaustive()
        }
    }

    impl MacOsHardwareSecureEnclaveBackend {
        pub(super) fn new() -> Self {
            Self {
                ephemeral_keys: Mutex::new(HashMap::new()),
                tag_prefixes: Mutex::new(HashMap::new()),
                default_tag_prefix: DEFAULT_KEY_TAG_PREFIX.to_owned(),
            }
        }

        fn tag_for_key(&self, key_id: &str) -> Vec<u8> {
            let prefix = {
                let guard = match self.tag_prefixes.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard
                    .get(key_id)
                    .cloned()
                    .unwrap_or_else(|| self.default_tag_prefix.clone())
            };
            build_keychain_tag(&prefix, key_id)
        }

        fn with_private_key<T, F>(&self, key_id: &str, op: F) -> Result<T, SandboxError>
        where
            F: FnOnce(&OwnedSecKey) -> Result<T, SandboxError>,
        {
            {
                let guard = match self.ephemeral_keys.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if let Some(key) = guard.get(key_id) {
                    return op(key);
                }
            }

            let tag = self.tag_for_key(key_id);
            let Some(keychain_key) = lookup_keychain_key(&tag)? else {
                return Err(SandboxError::HardwareKeyOperationFailed(format!(
                    "Secure Enclave key `{key_id}` not found"
                )));
            };
            let is_se = verify_key_is_secure_enclave_backed(&keychain_key)?;
            if !is_se {
                return Err(SandboxError::HardwareKeyUnavailable(format!(
                    "Keychain key `{key_id}` is not backed by kSecAttrTokenIDSecureEnclave"
                )));
            }
            op(&keychain_key)
        }
    }

    impl SecureEnclaveBackend for MacOsHardwareSecureEnclaveBackend {
        fn probe(&self) -> SecureEnclaveProbeResult {
            probe_secure_enclave_hardware()
        }

        fn is_hardware_backed(&self) -> bool {
            let probe = self.probe();
            probe.available
                && probe.verified
                && probe.posture == HardwareIsolationPosture::AppleSecureEnclave
        }

        fn generate_key(
            &self,
            key_id: &str,
            config: &SecureEnclaveKeyConfig,
        ) -> Result<HardwareKeyHandle, SandboxError> {
            validate_tag_prefix(&config.tag_prefix)?;
            let tag = build_keychain_tag(&config.tag_prefix, key_id);

            if config.is_permanent {
                {
                    let mut guard = match self.ephemeral_keys.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    let _ = guard.remove(key_id);
                }
                let previous_tag = self.tag_for_key(key_id);
                if previous_tag != tag {
                    let _ = delete_keychain_key(&previous_tag);
                }
                let _ = delete_keychain_key(&tag);
            }

            let private_key = create_secure_enclave_p256_key(&tag, config)?;

            let verified_pub = (|| -> Result<Vec<u8>, SandboxError> {
                let is_se = verify_key_is_secure_enclave_backed(&private_key)?;
                if !is_se {
                    return Err(SandboxError::HardwareKeyUnavailable(
                        "generated key did not report kSecAttrTokenIDSecureEnclave".to_owned(),
                    ));
                }
                if export_external_representation(&private_key).is_ok() {
                    return Err(SandboxError::HardwareKeyOperationFailed(
                        "generated Secure Enclave private key unexpectedly permitted raw export"
                            .to_owned(),
                    ));
                }

                let public_key = copy_public_key(&private_key)?;
                let public_key_bytes = export_external_representation(&public_key)?;
                validate_p256_uncompressed_public_key(&public_key_bytes)?;
                Ok(public_key_bytes)
            })();

            let public_key_bytes = match verified_pub {
                Ok(bytes) => bytes,
                Err(err) => {
                    if config.is_permanent {
                        let _ = delete_keychain_key(&tag);
                    }
                    return Err(err);
                }
            };

            {
                let mut prefix_guard = match self.tag_prefixes.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                prefix_guard.insert(key_id.to_owned(), config.tag_prefix.clone());
            }

            if !config.is_permanent {
                let mut guard = match self.ephemeral_keys.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.insert(key_id.to_owned(), private_key);
            }

            Ok(HardwareKeyHandle {
                key_id: key_id.to_owned(),
                algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
                public_key_bytes,
                hardware_backed: true,
            })
        }

        fn public_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
            self.with_private_key(key_id, |priv_key| {
                let pub_key = copy_public_key(priv_key)?;
                let public_key_bytes = export_external_representation(&pub_key)?;
                validate_p256_uncompressed_public_key(&public_key_bytes)?;
                Ok(HardwareKeyHandle {
                    key_id: key_id.to_owned(),
                    algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
                    public_key_bytes,
                    hardware_backed: true,
                })
            })
        }

        fn attempt_export_private_key(&self, key_id: &str) -> Result<Vec<u8>, SandboxError> {
            self.with_private_key(key_id, export_external_representation)
        }

        fn verify_non_exportable(&self, key_id: &str) -> Result<bool, SandboxError> {
            self.with_private_key(key_id, |priv_key| {
                let is_se = verify_key_is_secure_enclave_backed(priv_key)?;
                let export_denied = export_external_representation(priv_key).is_err();
                Ok(is_se && export_denied)
            })
        }

        fn derive_shared_secret(
            &self,
            key_id: &str,
            peer_public_key: &[u8],
        ) -> Result<SecretBuffer, SandboxError> {
            let peer_pub = import_p256_public_key(peer_public_key)?;
            self.with_private_key(key_id, |priv_key| ecdh_x963_sha256(priv_key, &peer_pub))
        }

        fn seal_key_material(
            &self,
            key_id: &str,
            secret: &SecretBuffer,
            aad: &[u8],
        ) -> Result<SecureEnclaveSealedKey, SandboxError> {
            let recipient_handle = self.public_key(key_id)?;
            let recipient_pub = import_p256_public_key(&recipient_handle.public_key_bytes)?;

            let eph_priv = create_ephemeral_software_p256_key()?;
            let eph_pub = copy_public_key(&eph_priv)?;
            let ephemeral_public_key = export_external_representation(&eph_pub)?;
            validate_p256_uncompressed_public_key(&ephemeral_public_key)?;

            let shared = ecdh_x963_sha256(&eph_priv, &recipient_pub)?;
            let kek = derive_subkey(
                &shared,
                Some(&ephemeral_public_key),
                SEAL_KEK_HKDF_INFO,
                32,
                MemoryLockPolicy::BestEffort,
            )?;

            let canonical_aad = build_sealed_key_aad(
                SEALED_KEY_VERSION,
                key_id,
                SEALED_HARDWARE_ALG,
                &ephemeral_public_key,
                aad,
            );
            let payload_key = PayloadKey::from_secret_buffer(kek)?;
            let ciphertext = encrypt_bytes(
                CipherSuite::Aes256Gcm,
                &payload_key,
                &canonical_aad,
                secret.try_as_slice()?,
            )?;

            Ok(SecureEnclaveSealedKey {
                version: SEALED_KEY_VERSION,
                key_id: key_id.to_owned(),
                algorithm: SEALED_HARDWARE_ALG.to_owned(),
                ephemeral_public_key,
                wrapped_kek: None,
                ciphertext,
            })
        }

        fn unwrap_key_material(
            &self,
            sealed: &SecureEnclaveSealedKey,
            aad: &[u8],
        ) -> Result<SecretBuffer, SandboxError> {
            if sealed.algorithm != SEALED_HARDWARE_ALG {
                return Err(SandboxError::HardwareKeyOperationFailed(format!(
                    "sealed key algorithm `{}` does not match Apple Secure Enclave hardware backend",
                    sealed.algorithm
                )));
            }
            if sealed.wrapped_kek.is_some() {
                return Err(SandboxError::HardwareKeyOperationFailed(
                    "hardware Secure Enclave sealed key must not carry a software wrapped_kek"
                        .to_owned(),
                ));
            }
            let eph_pub = import_p256_public_key(&sealed.ephemeral_public_key)?;
            let shared = self.with_private_key(&sealed.key_id, |priv_key| {
                ecdh_x963_sha256(priv_key, &eph_pub)
            })?;
            let kek = derive_subkey(
                &shared,
                Some(&sealed.ephemeral_public_key),
                SEAL_KEK_HKDF_INFO,
                32,
                MemoryLockPolicy::BestEffort,
            )?;

            let canonical_aad = build_sealed_key_aad(
                sealed.version,
                &sealed.key_id,
                &sealed.algorithm,
                &sealed.ephemeral_public_key,
                aad,
            );
            let payload_key = PayloadKey::from_secret_buffer(kek)?;
            let plaintext = decrypt_bytes(&payload_key, &canonical_aad, &sealed.ciphertext)?;
            let pinned =
                SecretBuffer::with_policy(plaintext.try_as_slice()?, MemoryLockPolicy::BestEffort)?;
            Ok(pinned)
        }

        fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
            self.with_private_key(key_id, |priv_key| sign_ecdsa_sha256(priv_key, challenge))
        }

        fn verify_challenge_signature(
            &self,
            key_id: &str,
            public_key: &[u8],
            challenge: &[u8],
            signature: &[u8],
        ) -> Result<bool, SandboxError> {
            let managed = self.public_key(key_id)?;
            if !constant_time_eq(&managed.public_key_bytes, public_key) {
                return Ok(false);
            }
            let pub_key = import_p256_public_key(public_key)?;
            Ok(verify_ecdsa_sha256(&pub_key, challenge, signature))
        }

        fn delete_key(&self, key_id: &str) -> Result<(), SandboxError> {
            let removed_ephemeral = {
                let mut guard = match self.ephemeral_keys.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.remove(key_id).is_some()
            };
            let tag = self.tag_for_key(key_id);
            let removed_keychain = if removed_ephemeral {
                // Ephemeral keys live strictly in memory and are never written to the
                // Data Protection Keychain; treat Keychain cleanup as best-effort so
                // binaries without Keychain entitlements do not fail with
                // `errSecMissingEntitlement (-34018)`.
                let _ = delete_keychain_key(&tag);
                false
            } else {
                delete_keychain_key(&tag)?
            };
            {
                let mut prefix_guard = match self.tag_prefixes.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let _ = prefix_guard.remove(key_id);
            }
            if removed_ephemeral || removed_keychain {
                Ok(())
            } else {
                Err(SandboxError::HardwareKeyOperationFailed(format!(
                    "Secure Enclave key `{key_id}` not found for deletion"
                )))
            }
        }
    }
}
