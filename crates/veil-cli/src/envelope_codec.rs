//! Bridge between `veil-crypto` versioned key envelopes ([`FileKeyEnvelope`],
//! [`WorkspaceKeyEnvelope`]) and the `veil-server` HTTP JSON wrapped-envelope wire contract.
//!
//! Supports both Post-Quantum Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) and legacy
//! classical `X25519` device wrapping while enforcing a strict **no-silent-downgrade**
//! invariant: any recipient device advertising `x25519-mlkem768` is ALWAYS wrapped with
//! Hybrid `X25519 + ML-KEM-768`.
//!
//! # Zero-Knowledge Invariant
//! Only wrapped key ciphertexts, ML-KEM-768 ciphertexts, ephemeral public keys, nonces,
//! AEAD tags, and opaque AAD contexts ever cross the wire; unwrapped DEKs and WKEKs remain
//! strictly inside swap-pinned [`SecretBuffer`] pages on the client.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
pub use veil_core::WORKSPACE_MANIFEST_RESOURCE_ID;
use veil_core::{DeviceId, DeviceKeyAlgorithm, ResourceId, WorkspaceId};
use veil_crypto::{
    CipherSuite, EncryptedWorkspaceManifest, EnvelopeScope, FileKeyEnvelope, HybridPublicKey,
    KEY_ENVELOPE_VERSION, KEY_LEN, KeyWrapAlgorithm, ML_KEM_768_CIPHERTEXT_LEN, MemoryLockPolicy,
    MlKem768PublicKey, NONCE_LEN, PayloadKey, PurgeRegistry, SecretBuffer, SharedSecretHandle,
    TAG_LEN, WkekEpochCommitment, WorkspaceKeyEnvelope, WorkspaceWrappedDek, WrappedKeyEnvelope,
    X25519_PUBLIC_KEY_LEN, X25519PublicKey, resolve_workspace_key_version,
};
use veil_storage::{BlobAddress, BlobId, StorageBackend};

use crate::capability::ephemeral_retrieve_verified;
use crate::client::{
    DeviceKeyDto, KeyEnvelopeAccessResponseDto, UserDevicePublicKeyDto, VeilApiClient,
    WorkspaceWrappedDekDto, WorkspaceWrappedDekInputDto, WrappedEnvelopeInputDto,
    WrappedKeyEnvelopeDto,
};
use crate::error::{CliError, ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED};
use crate::keystore::{EncryptedDeviceKeystore, UnlockedDeviceKeypair};
use crate::session::{LocalSession, SessionStore};

/// Canonical context AAD bound into `EncryptedWorkspaceManifest` sealing/opening.
pub const WORKSPACE_MANIFEST_AAD_CONTEXT: &[u8] = b"veil-cli-workspace-manifest-v1";

/// Validated recipient device public key parsed from server directory DTOs or local keystores.
///
/// Structurally enforces the no-silent-downgrade invariant:
/// - `algorithm == "x25519-mlkem768"` MUST carry a valid 1,184-byte FIPS 203 ML-KEM-768 public key
///   and ALWAYS produces [`Self::Hybrid`].
/// - `algorithm == "x25519"` MUST NOT carry an ML-KEM-768 public key and produces [`Self::Classical`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientDevicePublicKey {
    /// Legacy classical X25519 recipient device (32-byte public key).
    Classical(X25519PublicKey),
    /// Post-Quantum Hybrid `X25519 + ML-KEM-768` recipient device (32B X25519 + 1,184B ML-KEM-768).
    Hybrid(Box<HybridPublicKey>),
}

impl RecipientDevicePublicKey {
    /// Parses and validates a recipient device public key from raw server/keystore metadata,
    /// failing closed on unknown algorithms, missing ML-KEM-768 keys for hybrid devices,
    /// unexpected ML-KEM-768 keys on classical devices, or invalid FIPS 203 §7.2 encodings.
    pub fn parse(
        device_id: &str,
        algorithm: &str,
        public_key_b64: &str,
        public_key_mlkem768_b64: Option<&str>,
    ) -> Result<Self, CliError> {
        let parsed_alg = DeviceKeyAlgorithm::parse(algorithm).map_err(|_| {
            CliError::Serialization(format!(
                "device `{device_id}` advertises unsupported key algorithm `{algorithm}`"
            ))
        })?;
        let x25519 = decode_x25519_public_key_b64(public_key_b64)?;

        match parsed_alg {
            DeviceKeyAlgorithm::X25519 => {
                if public_key_mlkem768_b64.is_some() {
                    return Err(CliError::Serialization(format!(
                        "classical device `{device_id}` unexpectedly supplied public_key_mlkem768_b64"
                    )));
                }
                Ok(Self::Classical(x25519))
            }
            DeviceKeyAlgorithm::X25519MlKem768 => {
                let mlkem_b64 = public_key_mlkem768_b64.ok_or_else(|| {
                    CliError::Serialization(format!(
                        "hybrid device `{device_id}` (`x25519-mlkem768`) is missing public_key_mlkem768_b64"
                    ))
                })?;
                let ml_kem_768 = decode_mlkem768_public_key_b64(mlkem_b64)?;
                Ok(Self::Hybrid(Box::new(HybridPublicKey {
                    x25519,
                    ml_kem_768,
                })))
            }
        }
    }

    /// Parses a recipient device public key from a [`DeviceKeyDto`].
    pub fn from_device_key_dto(dto: &DeviceKeyDto) -> Result<Self, CliError> {
        Self::parse(
            &dto.device_id,
            &dto.algorithm,
            &dto.public_key_b64,
            dto.public_key_mlkem768_b64.as_deref(),
        )
    }

    /// Parses a recipient device public key from a [`UserDevicePublicKeyDto`].
    pub fn from_user_device_dto(dto: &UserDevicePublicKeyDto) -> Result<Self, CliError> {
        Self::parse(
            &dto.device_id,
            &dto.algorithm,
            &dto.public_key_b64,
            dto.public_key_mlkem768_b64.as_deref(),
        )
    }

    /// Parses a recipient device public key from an [`EncryptedDeviceKeystore`].
    pub fn from_keystore(keystore: &EncryptedDeviceKeystore) -> Result<Self, CliError> {
        Self::parse(
            &keystore.device_id,
            &keystore.algorithm,
            &keystore.public_key_b64,
            keystore.public_key_mlkem768_b64.as_deref(),
        )
    }

    /// Returns `true` if this recipient device supports Post-Quantum Hybrid `X25519 + ML-KEM-768`.
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }

    /// Returns the canonical [`DeviceKeyAlgorithm`] of this recipient device.
    #[must_use]
    pub const fn algorithm(&self) -> DeviceKeyAlgorithm {
        match self {
            Self::Classical(_) => DeviceKeyAlgorithm::X25519,
            Self::Hybrid(_) => DeviceKeyAlgorithm::X25519MlKem768,
        }
    }

    /// Returns the 32-byte X25519 public key component.
    #[must_use]
    pub fn x25519(&self) -> &X25519PublicKey {
        match self {
            Self::Classical(pk) => pk,
            Self::Hybrid(pk) => &pk.x25519,
        }
    }

    /// Returns the [`HybridPublicKey`] if this recipient device is PQ-hybrid capable.
    #[must_use]
    pub fn hybrid(&self) -> Option<&HybridPublicKey> {
        match self {
            Self::Classical(_) => None,
            Self::Hybrid(pk) => Some(pk.as_ref()),
        }
    }

    /// Fails closed when `require_pq` is `true` and this recipient device is classical-only.
    pub fn ensure_pq_if_required(&self, device_id: &str, require_pq: bool) -> Result<(), CliError> {
        if require_pq && !self.is_hybrid() {
            return Err(CliError::CapabilityDenied(format!(
                "recipient device `{device_id}` uses classical `x25519` which is rejected under `--require-pq`; enroll a Post-Quantum Hybrid `x25519-mlkem768` device"
            )));
        }
        Ok(())
    }
}

/// Parses a `veil-server` canonical `payload_cipher_suite` wire string.
pub fn parse_cipher_suite_str(raw: &str) -> Result<CipherSuite, CliError> {
    match raw.trim() {
        "aes-256-gcm" => Ok(CipherSuite::Aes256Gcm),
        "chacha20-poly1305" => Ok(CipherSuite::ChaCha20Poly1305),
        other => Err(CliError::Serialization(format!(
            "unsupported payload_cipher_suite `{other}`"
        ))),
    }
}

/// Parses a `veil-server` canonical `wrap_algorithm` wire string (classical or PQ hybrid).
pub fn parse_wrap_algorithm_str(raw: &str) -> Result<KeyWrapAlgorithm, CliError> {
    match raw.trim() {
        "x25519-hkdf-sha256-aes-256-gcm" => Ok(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm),
        "x25519-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        }
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm)
        }
        "x25519-mlkem768-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305)
        }
        other => Err(CliError::Serialization(format!(
            "unsupported wrap_algorithm `{other}`"
        ))),
    }
}

/// Returns `true` if `dto.wrap_algorithm` is a Post-Quantum Hybrid `x25519-mlkem768-*` suite.
pub fn envelope_is_pq_hybrid(dto: &WrappedKeyEnvelopeDto) -> Result<bool, CliError> {
    Ok(parse_wrap_algorithm_str(&dto.wrap_algorithm)?.is_hybrid())
}

/// Maps a payload [`CipherSuite`] to the corresponding classical asymmetric [`KeyWrapAlgorithm`].
#[must_use]
pub const fn wrap_algorithm_for_cipher(cipher: CipherSuite) -> KeyWrapAlgorithm {
    KeyWrapAlgorithm::classical_for_cipher_suite(cipher)
}

/// Maps a payload [`CipherSuite`] and [`RecipientDevicePublicKey`] to the mandatory
/// [`KeyWrapAlgorithm`], enforcing the **no-silent-downgrade** invariant:
/// hybrid recipients ALWAYS receive Hybrid `X25519 + ML-KEM-768` wrapping.
#[must_use]
pub const fn wrap_algorithm_for_recipient(
    cipher: CipherSuite,
    recipient: &RecipientDevicePublicKey,
) -> KeyWrapAlgorithm {
    match recipient {
        RecipientDevicePublicKey::Hybrid(_) => KeyWrapAlgorithm::hybrid_for_cipher_suite(cipher),
        RecipientDevicePublicKey::Classical(_) => {
            KeyWrapAlgorithm::classical_for_cipher_suite(cipher)
        }
    }
}

/// Verifies a server-returned [`DeviceKeyDto`] belonging to `expected_user_id` against any
/// matching AEAD-authenticated local [`EncryptedDeviceKeystore`] present on disk under `store`.
///
/// # Security Invariants (Stop Server-Driven Downgrade / Key Substitution)
/// - If `dto.user_id != expected_user_id`, fails closed with [`CliError::CapabilityDenied`].
/// - If `dto.device_id == active_device_id.as_str()`, the caller's active local keystore MUST
///   exist and belong to `expected_user_id`.
/// - If `dto.device_id` matches any other local device keystore on disk whose `user_id` equals
///   `expected_user_id`, that local keystore is also pinned and verified fail-closed.
/// - Whenever a matching local keystore exists, exact equality of `user_id`, `device_id`,
///   `algorithm`, `public_key_b64` (trimmed), `public_key_mlkem768_b64` (trimmed), and parsed
///   [`RecipientDevicePublicKey`] is enforced. Any server-driven downgrade (e.g., stripping
///   `public_key_mlkem768_b64` or advertising `"x25519"` for a local PQ v2 keystore) or key
///   substitution fails closed with [`CliError::CapabilityDenied`].
pub fn verify_server_device_against_local_keystore(
    store: &SessionStore,
    expected_user_id: &str,
    active_device_id: &DeviceId,
    dto: &DeviceKeyDto,
) -> Result<RecipientDevicePublicKey, CliError> {
    let parsed_dev_id = DeviceId::new(&dto.device_id).map_err(|_| {
        CliError::CapabilityDenied(format!(
            "server returned malformed device_id `{}` in device key directory",
            dto.device_id
        ))
    })?;
    if dto.user_id != expected_user_id {
        return Err(CliError::CapabilityDenied(format!(
            "server returned device `{}` belonging to unexpected user `{}` (expected `{expected_user_id}`)",
            dto.device_id, dto.user_id
        )));
    }
    let server_pk = RecipientDevicePublicKey::from_device_key_dto(dto)?;

    let local_keystore = if parsed_dev_id == *active_device_id {
        let path = store.device_keystore_path(active_device_id);
        let ks = EncryptedDeviceKeystore::load(&path).map_err(|err| {
            CliError::CapabilityDenied(format!(
                "failed to load local AEAD-authenticated keystore for active device `{active_device_id}` while verifying server key directory: {err}"
            ))
        })?;
        if ks.user_id != expected_user_id {
            return Err(CliError::CapabilityDenied(format!(
                "local keystore for active device `{active_device_id}` belongs to user `{}`, not `{expected_user_id}`",
                ks.user_id
            )));
        }
        Some(ks)
    } else {
        let path = store.device_keystore_path(&parsed_dev_id);
        if path.exists() {
            let ks = EncryptedDeviceKeystore::load(&path).map_err(|err| {
                CliError::CapabilityDenied(format!(
                    "failed to load local keystore for device `{parsed_dev_id}` while verifying server key directory: {err}"
                ))
            })?;
            (ks.user_id == expected_user_id).then_some(ks)
        } else {
            None
        }
    };

    if let Some(ks) = local_keystore {
        if ks.device_id != dto.device_id || ks.user_id != dto.user_id {
            return Err(CliError::CapabilityDenied(format!(
                "server device key directory identity mismatch for local device `{}`",
                ks.device_id
            )));
        }
        if ks.algorithm != dto.algorithm {
            return Err(CliError::CapabilityDenied(format!(
                "server attempted algorithm downgrade/mismatch for locally pinned device `{}`: local keystore expects `{}`, server advertised `{}`",
                ks.device_id, ks.algorithm, dto.algorithm
            )));
        }
        if ks.public_key_b64.trim() != dto.public_key_b64.trim() {
            return Err(CliError::CapabilityDenied(format!(
                "server X25519 public key mismatch for locally pinned device `{}` (possible key substitution)",
                ks.device_id
            )));
        }
        if ks.public_key_mlkem768_b64.as_deref().map(str::trim)
            != dto.public_key_mlkem768_b64.as_deref().map(str::trim)
        {
            return Err(CliError::CapabilityDenied(format!(
                "server ML-KEM-768 public key mismatch for locally pinned device `{}` (possible PQ downgrade or key substitution)",
                ks.device_id
            )));
        }
        if ks.has_signing_key()
            && ks.public_key_signing_b64.as_deref().map(str::trim)
                != dto.public_key_ed25519_b64.as_deref().map(str::trim)
        {
            return Err(CliError::CapabilityDenied(format!(
                "server Ed25519 DPoP public key mismatch for locally pinned v3 device `{}` (possible DPoP downgrade or key substitution)",
                ks.device_id
            )));
        }
        let local_pk = RecipientDevicePublicKey::from_keystore(&ks)?;
        if local_pk != server_pk {
            return Err(CliError::CapabilityDenied(format!(
                "server decoded public key mismatch for locally pinned device `{}`",
                ks.device_id
            )));
        }
    }

    Ok(server_pk)
}

/// Verifies and collects all `"active"` devices returned by `GET /v1/devices` for
/// `expected_user_id`, pinning every locally present AEAD-authenticated keystore AND
/// failing closed if `active_device_id` is omitted or marked non-active by the server.
pub fn collect_verified_caller_active_devices(
    store: &SessionStore,
    expected_user_id: &str,
    active_device_id: &DeviceId,
    devices: &[DeviceKeyDto],
    require_pq: bool,
) -> Result<Vec<(String, String, RecipientDevicePublicKey)>, CliError> {
    let mut seen_devices = std::collections::BTreeSet::new();
    let mut verified = Vec::new();
    let mut saw_active_caller_device = false;

    for dev in devices {
        if dev.status == "active" && seen_devices.insert(dev.device_id.clone()) {
            let pk = verify_server_device_against_local_keystore(
                store,
                expected_user_id,
                active_device_id,
                dev,
            )?;
            pk.ensure_pq_if_required(&dev.device_id, require_pq)?;
            if dev.device_id == active_device_id.as_str() {
                saw_active_caller_device = true;
            }
            verified.push((dev.user_id.clone(), dev.device_id.clone(), pk));
        }
    }

    if !saw_active_caller_device {
        return Err(CliError::CapabilityDenied(format!(
            "active caller device `{active_device_id}` was omitted or not active in server GET /v1/devices response (refusing to bypass local keystore pinning)"
        )));
    }

    Ok(verified)
}

/// Decodes a Base64-encoded 32-byte X25519 public key returned by the Orchestration Server.
pub fn decode_x25519_public_key_b64(encoded: &str) -> Result<X25519PublicKey, CliError> {
    let raw = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
        CliError::Serialization("X25519 public_key_b64 is invalid Base64".to_owned())
    })?;
    Ok(X25519PublicKey::try_from_slice(&raw)?)
}

/// Decodes and FIPS 203 §7.2 validates a Base64-encoded 1,184-byte ML-KEM-768 encapsulation key.
pub fn decode_mlkem768_public_key_b64(encoded: &str) -> Result<MlKem768PublicKey, CliError> {
    let raw = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
        CliError::Serialization("ML-KEM-768 public_key_mlkem768_b64 is invalid Base64".to_owned())
    })?;
    Ok(MlKem768PublicKey::try_from_slice(&raw)?)
}

/// Wraps a per-file 256-bit DEK (`SecretBuffer`) for `recipient_pubkey` and encodes it into
/// the `veil-server` [`WrappedEnvelopeInputDto`] wire format.
///
/// # Security Invariants
/// - Hybrid recipient devices ALWAYS use [`FileKeyEnvelope::wrap_hybrid`] (no silent downgrade).
/// - Classical recipient devices fail closed if `require_pq` is `true`.
#[allow(clippy::too_many_arguments)]
pub fn wrap_file_dek_for_server(
    dek: &SecretBuffer,
    workspace_id: &str,
    resource_id: &str,
    recipient_user_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    key_version: u32,
    recipient_pubkey: &RecipientDevicePublicKey,
    require_pq: bool,
) -> Result<WrappedEnvelopeInputDto, CliError> {
    recipient_pubkey.ensure_pq_if_required(recipient_device_id, require_pq)?;
    let wrap_algorithm = wrap_algorithm_for_recipient(payload_cipher_suite, recipient_pubkey);

    let envelope = match recipient_pubkey {
        RecipientDevicePublicKey::Hybrid(hybrid_pk) => FileKeyEnvelope::wrap_hybrid(
            dek,
            workspace_id,
            resource_id,
            recipient_device_id,
            payload_cipher_suite,
            key_version,
            wrap_algorithm,
            hybrid_pk,
        )?,
        RecipientDevicePublicKey::Classical(x25519_pk) => FileKeyEnvelope::wrap(
            dek,
            workspace_id,
            resource_id,
            recipient_device_id,
            payload_cipher_suite,
            key_version,
            wrap_algorithm,
            x25519_pk,
        )?,
    };

    let aad_context = format!(
        "veil-v1:file:{workspace_id}:{resource_id}:{recipient_device_id}:{key_version}:{}",
        payload_cipher_suite.as_str()
    );
    encode_wrapped_key_for_server(
        &envelope.wrapped_key,
        recipient_user_id,
        recipient_device_id,
        payload_cipher_suite,
        aad_context.as_bytes(),
    )
}

/// Reconstructs a [`FileKeyEnvelope`] from a server [`WrappedKeyEnvelopeDto`] and unwraps
/// the 256-bit DEK directly into a swap-pinned [`SecretBuffer`], dispatching seamlessly across
/// hybrid (`X25519 + ML-KEM-768`) and classical (`X25519`) envelopes.
///
/// Fails closed if `dto.key_version != expected_key_version`, if a hybrid envelope is presented
/// to a legacy classical v1 keystore, or if `kem_ciphertext_b64` is missing/tampered.
#[allow(clippy::too_many_arguments)]
pub fn unwrap_file_dek_from_server(
    dto: &WrappedKeyEnvelopeDto,
    client_keypair: &UnlockedDeviceKeypair,
    expected_workspace_id: &str,
    expected_resource_id: &str,
    expected_device_id: &str,
    expected_key_version: u32,
    policy: MemoryLockPolicy,
) -> Result<(SecretBuffer, CipherSuite), CliError> {
    if dto.key_version != expected_key_version {
        return Err(CliError::CapabilityDenied(format!(
            "file key envelope key_version mismatch: expected {expected_key_version}, got {}",
            dto.key_version
        )));
    }
    let payload_cipher_suite = parse_cipher_suite_str(&dto.payload_cipher_suite)?;
    let wrapped_key = decode_wrapped_key_from_server(dto, EnvelopeScope::File)?;

    let envelope = FileKeyEnvelope {
        format_version: KEY_ENVELOPE_VERSION,
        workspace_id: dto.workspace_id.clone(),
        resource_id: dto.resource_id.clone(),
        recipient_device_id: dto.recipient_device_id.clone(),
        payload_cipher_suite,
        file_key_version: dto.key_version,
        wrapped_key,
    };

    let dek = client_keypair.unwrap_file_envelope(
        &envelope,
        expected_workspace_id,
        expected_resource_id,
        expected_device_id,
        expected_key_version,
        policy,
    )?;
    Ok((dek, payload_cipher_suite))
}

/// Wraps a 256-bit Workspace Key (WKEK) for `recipient_pubkey` and encodes it into the
/// `veil-server` [`WrappedEnvelopeInputDto`] wire format.
///
/// # Security Invariants
/// - Hybrid recipient devices ALWAYS use [`WorkspaceKeyEnvelope::wrap_hybrid`] (no silent downgrade).
/// - Classical recipient devices fail closed if `require_pq` is `true`.
#[allow(clippy::too_many_arguments)]
pub fn wrap_workspace_key_for_server(
    workspace_key: &SecretBuffer,
    workspace_id: &str,
    recipient_user_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    workspace_key_version: u32,
    recipient_pubkey: &RecipientDevicePublicKey,
    require_pq: bool,
) -> Result<WrappedEnvelopeInputDto, CliError> {
    recipient_pubkey.ensure_pq_if_required(recipient_device_id, require_pq)?;
    let wrap_algorithm = wrap_algorithm_for_recipient(payload_cipher_suite, recipient_pubkey);

    let envelope = match recipient_pubkey {
        RecipientDevicePublicKey::Hybrid(hybrid_pk) => WorkspaceKeyEnvelope::wrap_hybrid(
            workspace_key,
            workspace_id,
            recipient_device_id,
            workspace_key_version,
            wrap_algorithm,
            hybrid_pk,
        )?,
        RecipientDevicePublicKey::Classical(x25519_pk) => WorkspaceKeyEnvelope::wrap(
            workspace_key,
            workspace_id,
            recipient_device_id,
            workspace_key_version,
            wrap_algorithm,
            x25519_pk,
        )?,
    };

    let aad_context =
        format!("veil-v1:workspace:{workspace_id}:{recipient_device_id}:{workspace_key_version}");
    encode_wrapped_key_for_server(
        &envelope.wrapped_key,
        recipient_user_id,
        recipient_device_id,
        payload_cipher_suite,
        aad_context.as_bytes(),
    )
}

/// Reconstructs a [`WorkspaceKeyEnvelope`] from a server [`WrappedKeyEnvelopeDto`] and unwraps
/// the 256-bit WKEK directly into a swap-pinned [`SecretBuffer`], dispatching seamlessly across
/// hybrid (`X25519 + ML-KEM-768`) and classical (`X25519`) envelopes.
///
/// Fails closed if `dto.key_version != expected_key_version`, if a hybrid envelope is presented
/// to a legacy classical v1 keystore, or if `kem_ciphertext_b64` is missing/tampered.
pub fn unwrap_workspace_key_from_server(
    dto: &WrappedKeyEnvelopeDto,
    client_keypair: &UnlockedDeviceKeypair,
    expected_workspace_id: &str,
    expected_device_id: &str,
    expected_key_version: u32,
    policy: MemoryLockPolicy,
) -> Result<(SecretBuffer, CipherSuite), CliError> {
    if dto.key_version != expected_key_version {
        return Err(CliError::CapabilityDenied(format!(
            "workspace key envelope key_version mismatch: expected {expected_key_version}, got {}",
            dto.key_version
        )));
    }
    let payload_cipher_suite = parse_cipher_suite_str(&dto.payload_cipher_suite)?;
    let wrapped_key = decode_wrapped_key_from_server(dto, EnvelopeScope::Workspace)?;

    let envelope = WorkspaceKeyEnvelope {
        format_version: KEY_ENVELOPE_VERSION,
        workspace_id: dto.workspace_id.clone(),
        recipient_device_id: dto.recipient_device_id.clone(),
        workspace_key_version: dto.key_version,
        wrapped_key,
    };

    let wkek = client_keypair.unwrap_workspace_envelope(
        &envelope,
        expected_workspace_id,
        expected_device_id,
        expected_key_version,
        policy,
    )?;
    Ok((wkek, payload_cipher_suite))
}

/// Symmetrically wraps a per-file 256-bit DEK (`SecretBuffer`) ONCE under the workspace key
/// (`WKEK`) via [`WorkspaceWrappedDek::wrap`] and encodes it into the `veil-server`
/// [`WorkspaceWrappedDekInputDto`] wire format (`O(1)` team-pool upload/rotation).
#[allow(clippy::too_many_arguments)]
pub fn wrap_dek_with_workspace_key_for_server(
    dek: &SecretBuffer,
    workspace_key: &SecretBuffer,
    workspace_id: &str,
    resource_id: &str,
    wrap_cipher_suite: CipherSuite,
    payload_cipher_suite: CipherSuite,
    wk_version: u32,
    key_version: u32,
) -> Result<WorkspaceWrappedDekInputDto, CliError> {
    let envelope = WorkspaceWrappedDek::wrap(
        dek,
        workspace_key,
        workspace_id,
        resource_id,
        wrap_cipher_suite,
        payload_cipher_suite,
        wk_version,
        key_version,
    )?;
    let (ct_body, tag) = envelope.split_ciphertext_and_tag()?;
    let canonical_aad = envelope.canonical_aad();

    Ok(WorkspaceWrappedDekInputDto {
        wrapped_dek_id: None,
        key_version,
        wk_version,
        wrap_algorithm: wrap_cipher_suite.as_str().to_owned(),
        payload_cipher_suite: payload_cipher_suite.as_str().to_owned(),
        nonce_b64: BASE64_STANDARD.encode(&envelope.nonce),
        wrapped_dek_ciphertext_b64: BASE64_STANDARD.encode(ct_body),
        integrity_tag_b64: BASE64_STANDARD.encode(tag),
        aad_context_b64: BASE64_STANDARD.encode(&canonical_aad),
    })
}

/// Reconstructs a [`WorkspaceWrappedDek`] from a server [`WorkspaceWrappedDekDto`],
/// verifies status, version pinning, and canonical AAD binding, and unwraps the 256-bit DEK
/// directly into a swap-pinned [`SecretBuffer`] via [`WorkspaceWrappedDek::unwrap_expected`].
#[allow(clippy::too_many_arguments)]
pub fn unwrap_dek_with_workspace_key_from_server(
    dto: &WorkspaceWrappedDekDto,
    workspace_key: &SecretBuffer,
    expected_workspace_id: &str,
    expected_resource_id: &str,
    expected_key_version: u32,
    expected_wk_version: u32,
    policy: MemoryLockPolicy,
) -> Result<(SecretBuffer, CipherSuite), CliError> {
    if dto.status != "active" {
        return Err(CliError::CapabilityDenied(format!(
            "workspace wrapped DEK is not active (status `{}`)",
            dto.status
        )));
    }
    if dto.key_version != expected_key_version {
        return Err(CliError::CapabilityDenied(format!(
            "workspace wrapped DEK key_version mismatch: expected {expected_key_version}, got {}",
            dto.key_version
        )));
    }
    if dto.wk_version != expected_wk_version {
        return Err(CliError::CapabilityDenied(format!(
            "workspace wrapped DEK wk_version mismatch: expected {expected_wk_version}, got {}",
            dto.wk_version
        )));
    }

    let wrap_cipher_suite = parse_cipher_suite_str(&dto.wrap_algorithm)?;
    let payload_cipher_suite = parse_cipher_suite_str(&dto.payload_cipher_suite)?;

    let nonce_vec = BASE64_STANDARD.decode(dto.nonce_b64.trim()).map_err(|_| {
        CliError::Serialization("wrapped DEK nonce_b64 is invalid Base64".to_owned())
    })?;
    let nonce: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| CliError::Serialization("wrapped DEK nonce length mismatch".to_owned()))?;

    let ct_body = BASE64_STANDARD
        .decode(dto.wrapped_dek_ciphertext_b64.trim())
        .map_err(|_| {
            CliError::Serialization(
                "wrapped DEK wrapped_dek_ciphertext_b64 is invalid Base64".to_owned(),
            )
        })?;
    let tag_vec = BASE64_STANDARD
        .decode(dto.integrity_tag_b64.trim())
        .map_err(|_| {
            CliError::Serialization("wrapped DEK integrity_tag_b64 is invalid Base64".to_owned())
        })?;
    let tag: [u8; TAG_LEN] = tag_vec.try_into().map_err(|_| {
        CliError::Serialization("wrapped DEK integrity_tag length mismatch".to_owned())
    })?;

    let aad_context = BASE64_STANDARD
        .decode(dto.aad_context_b64.trim())
        .map_err(|_| {
            CliError::Serialization("wrapped DEK aad_context_b64 is invalid Base64".to_owned())
        })?;

    let envelope = WorkspaceWrappedDek::from_detached_parts(
        dto.workspace_id.as_str(),
        dto.resource_id.as_str(),
        wrap_cipher_suite,
        payload_cipher_suite,
        dto.wk_version,
        dto.key_version,
        nonce,
        &ct_body,
        tag,
    )?;

    if aad_context != envelope.canonical_aad() {
        return Err(CliError::CapabilityDenied(
            "workspace wrapped DEK aad_context does not match canonical AEAD AAD".to_owned(),
        ));
    }

    let dek = envelope.unwrap_expected(
        workspace_key,
        expected_workspace_id,
        expected_resource_id,
        expected_wk_version,
        expected_key_version,
        policy,
    )?;
    Ok((dek, payload_cipher_suite))
}

/// Key-wrapping topology discovered when unwrapping a document DEK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DekWrappingMode {
    /// Team-pool `O(1)` `WKEK -> DEK` wrapped under workspace key version `wk_version`.
    WorkspaceWrapped {
        /// Workspace key (`WKEK`) version under which the active DEK is currently wrapped.
        wk_version: u32,
    },
    /// Legacy or `--restricted` per-device asymmetric [`FileKeyEnvelope`] wrapping.
    PerDeviceEnvelope,
}

impl DekWrappingMode {
    /// Returns `true` if this document uses team-pool `WKEK -> DEK` wrapping.
    #[must_use]
    pub const fn is_workspace_wrapped(self) -> bool {
        matches!(self, Self::WorkspaceWrapped { .. })
    }

    /// Returns the wrapping `wk_version` when `self` is [`Self::WorkspaceWrapped`].
    #[must_use]
    pub const fn wk_version(self) -> Option<u32> {
        match self {
            Self::WorkspaceWrapped { wk_version } => Some(wk_version),
            Self::PerDeviceEnvelope => None,
        }
    }

    /// Canonical non-secret wire/UI string label for this wrapping mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceWrapped { .. } => "workspace_wrapped",
            Self::PerDeviceEnvelope => "restricted_device_envelopes",
        }
    }
}

/// Result of dual-mode document DEK unwrapping (`workspace_wrapped_dek` or per-device envelope).
pub struct UnwrappedDocumentDek {
    /// Unwrapped 256-bit document DEK inside swap-pinned memory.
    pub dek: SecretBuffer,
    /// Payload AEAD cipher suite authenticated inside the wrapped envelope.
    pub cipher_suite: CipherSuite,
    /// Detected wrapping mode (`WorkspaceWrapped` vs `PerDeviceEnvelope`).
    pub mode: DekWrappingMode,
    /// Authoritative current workspace key (`WKEK`) version observed (if available).
    pub current_wk_version: Option<u32>,
}

impl core::fmt::Debug for UnwrappedDocumentDek {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnwrappedDocumentDek")
            .field("dek", &"[REDACTED]")
            .field("cipher_suite", &self.cipher_suite)
            .field("mode", &self.mode)
            .field("current_wk_version", &self.current_wk_version)
            .finish()
    }
}

/// Optional already-unlocked current workspace key context to avoid redundant manifest
/// retrieval round-trips when the caller has already unlocked `res_workspace_manifest`.
pub struct PreUnlockedWorkspaceKey {
    /// Current active 256-bit `WKEK` held in a [`PurgeRegistry`]-tracked [`SecretBuffer`].
    pub wkek_handle: SharedSecretHandle<SecretBuffer>,
    /// Version (`>= 1`) of `wkek_handle`.
    pub wk_version: u32,
    /// Opaque blob identifier of the encrypted `WorkspaceManifest` for historical chain lookups.
    pub manifest_blob_id: String,
    /// Optional already-verified manifest retrieve response for commitment verification.
    pub manifest_retrieved: Option<KeyEnvelopeAccessResponseDto>,
    /// Optional already-verified workspace authority chain to avoid redundant `/authority` calls.
    pub verified_authority: Option<crate::verification_gate::VerifiedWorkspaceAuthorityChain>,
    /// Optional `verification_gate.rs`-verified head `WkekEpochCommitment` for `wk_version`.
    pub verified_head_commitment: Option<WkekEpochCommitment>,
}

impl core::fmt::Debug for PreUnlockedWorkspaceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreUnlockedWorkspaceKey")
            .field("wkek_handle", &"[REDACTED]")
            .field("wk_version", &self.wk_version)
            .field("manifest_blob_id", &self.manifest_blob_id)
            .field("has_manifest_retrieved", &self.manifest_retrieved.is_some())
            .field("has_verified_authority", &self.verified_authority.is_some())
            .field(
                "has_verified_head_commitment",
                &self.verified_head_commitment.is_some(),
            )
            .finish()
    }
}

/// Dual-mode document DEK unwrapper shared across `veil-cli` and `veil-desktop`.
///
/// - When `retrieved.workspace_wrapped_dek` is `Some(wwd)`:
///   1. Reuses `pre_unlocked_wkek` if supplied, otherwise retrieves `res_workspace_manifest`
///      via [`ephemeral_retrieve_verified`] and unwraps current `WKEK(current_wk_version)`
///      into `op_registry`-tracked swap-pinned memory (supporting both hybrid PQ and legacy
///      classical WKEK envelopes).
///   2. If `wwd.wk_version == current_wk_version`, unwraps DEK directly under current `WKEK`.
///   3. If `wwd.wk_version < current_wk_version`, fetches and decrypts `EncryptedWorkspaceManifest`
///      from `backend`, walks the authenticated historical WKEK chain via
///      [`resolve_workspace_key_version`] in `O(1)` pinned pages, unwraps DEK, and immediately
///      scrubs the decrypted manifest and intermediate keys via `op_registry`.
///   4. Fails closed if `wwd.wk_version > current_wk_version` or if any authentication fails.
/// - When `retrieved.workspace_wrapped_dek` is `None`:
///   - Unwraps via per-device hybrid or classical [`FileKeyEnvelope`] (failing closed if the
///     caller does not hold an active device envelope, preserving strict `--restricted` isolation).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn unwrap_document_dek_dual_mode(
    api: &VeilApiClient,
    store: &SessionStore,
    session: &LocalSession,
    pinned_capability_key_fingerprint: Option<&str>,
    backend: &dyn StorageBackend,
    op_registry: &PurgeRegistry,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    pre_unlocked_wkek: Option<&PreUnlockedWorkspaceKey>,
    require_blob_commitments: bool,
    now: DateTime<Utc>,
    policy: MemoryLockPolicy,
) -> Result<UnwrappedDocumentDek, CliError> {
    if let Some(wwd) = &retrieved.workspace_wrapped_dek {
        if wwd.status != "active" {
            return Err(CliError::CapabilityDenied(format!(
                "workspace wrapped DEK is not active (status `{}`)",
                wwd.status
            )));
        }
        if wwd.key_version != retrieved.current_key_version {
            return Err(CliError::CapabilityDenied(format!(
                "workspace wrapped DEK key_version mismatch: expected {}, got {}",
                retrieved.current_key_version, wwd.key_version
            )));
        }

        // [H-5] Zero `.await` while `WKEK` is live:
        // - When `pre_unlocked_wkek` is `None`: prefetch manifest + authority + commitment inputs
        //   in Phase 1 BEFORE unwrapping WKEK, then run Phase 2 unwrap/decrypt synchronously and
        //   purge WKEK + manifest immediately before Phase 3 pin persistence.
        // - When `pre_unlocked_wkek` is `Some(pre)`: if `wwd.wk_version < pre.wk_version`, prefetch
        //   and verify the manifest ciphertext BEFORE touching `pre.wkek_handle`, then open + walk
        //   `key_chain` + unwrap synchronously with guaranteed purge on all exit paths.
        if let Some(pre) = pre_unlocked_wkek {
            let current_wk_version = pre.wk_version;
            let unwrap_res: Result<(SecretBuffer, CipherSuite), CliError> = match wwd
                .wk_version
                .cmp(&current_wk_version)
            {
                core::cmp::Ordering::Greater => Err(CliError::CapabilityDenied(format!(
                    "document wrapped under future wk_version {} exceeding caller's active wk_version {current_wk_version}",
                    wwd.wk_version
                ))),
                core::cmp::Ordering::Equal => pre.wkek_handle.with_lock(|wkek| {
                    unwrap_dek_with_workspace_key_from_server(
                        wwd,
                        wkek,
                        workspace_id.as_str(),
                        resource_id.as_str(),
                        retrieved.current_key_version,
                        wwd.wk_version,
                        policy,
                    )
                }),
                core::cmp::Ordering::Less => {
                    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
                    let manifest_retrieved_owned = match pre.manifest_retrieved.as_ref() {
                        Some(mr) => mr.clone(),
                        None => {
                            ephemeral_retrieve_verified(
                                api,
                                store,
                                session,
                                pinned_capability_key_fingerprint,
                                workspace_id,
                                &manifest_res_id,
                                device_id,
                                None,
                                now,
                            )
                            .await?
                        }
                    };
                    if manifest_retrieved_owned.current_key_version < current_wk_version {
                        return Err(CliError::security_code(
                            ERR_MANIFEST_ROLLBACK_DETECTED,
                            format!(
                                "workspace manifest key_version regressed during historical key-chain lookup ({} < verified epoch v{current_wk_version})",
                                manifest_retrieved_owned.current_key_version
                            ),
                        ));
                    }
                    if manifest_retrieved_owned.current_key_version > current_wk_version {
                        return Err(CliError::security_code(
                            ERR_COMMITMENT_CONFLICT,
                            format!(
                                "workspace manifest key_version advanced during historical key-chain lookup ({} > verified epoch v{current_wk_version}); re-run command to verify the new WKEK epoch",
                                manifest_retrieved_owned.current_key_version
                            ),
                        ));
                    }
                    let crypto_ws_id = workspace_id.to_crypto_id()?;
                    let storage_ws_id = workspace_id.to_storage_id()?;
                    let manifest_addr = BlobAddress::new(
                        storage_ws_id,
                        BlobId::new(&manifest_retrieved_owned.current_blob_id)?,
                    );
                    let (manifest_bytes, manifest_meta) = backend
                        .get_blob(&manifest_addr)
                        .await?
                        .into_bytes_bounded(crate::commands::MAX_MANIFEST_BLOB_BYTES)
                        .await?;
                    let fetched_outcome = crate::commitment::verify_fetched_blob_commitment(
                        api,
                        store,
                        session,
                        workspace_id,
                        &manifest_res_id,
                        &manifest_bytes,
                        &manifest_retrieved_owned.current_blob_id,
                        manifest_meta.id.as_str(),
                        &manifest_retrieved_owned,
                        pre.verified_authority.as_ref(),
                        pre.verified_head_commitment.as_ref(),
                        false,
                        require_blob_commitments,
                        now,
                    )
                    .await?;
                    let encrypted_manifest =
                        EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;

                    let manifest_key = pre.wkek_handle.with_lock(|wkek| {
                        let cloned = wkek.try_clone()?;
                        PayloadKey::from_secret_buffer(cloned)
                    })?;
                    let manifest_key_handle = op_registry.register_secret(manifest_key);
                    let opened_manifest = manifest_key_handle.with_lock(|key| {
                        encrypted_manifest.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
                    });
                    manifest_key_handle.purge_now();
                    let manifest = opened_manifest?;
                    let manifest_revision = manifest.revision;
                    let manifest_handle = op_registry.register_secret(manifest);

                    let pin_res = crate::commitment::verify_opened_manifest_commitment(
                        store,
                        workspace_id,
                        manifest_revision,
                        fetched_outcome.expected_server_revision,
                        &fetched_outcome.blob_sha256_hex,
                        fetched_outcome.commitment_authority_seq,
                        Some(current_wk_version),
                        Some(&manifest_retrieved_owned.current_blob_id),
                        now,
                    );
                    if let Err(err) = pin_res {
                        manifest_handle.purge_now();
                        return Err(err);
                    }

                    let resolved_wkek_res = manifest_handle.with_lock(|m| {
                        pre.wkek_handle.with_lock(|current_wkek| {
                            resolve_workspace_key_version(
                                current_wkek,
                                current_wk_version,
                                wwd.wk_version,
                                workspace_id.as_str(),
                                &m.key_chain,
                                policy,
                            )
                        })
                    });
                    manifest_handle.purge_now();

                    let historical_wkek = resolved_wkek_res?;
                    let historical_wkek_handle = op_registry.register_secret(historical_wkek);
                    let dek_res = historical_wkek_handle.with_lock(|hist_wkek| {
                        unwrap_dek_with_workspace_key_from_server(
                            wwd,
                            hist_wkek,
                            workspace_id.as_str(),
                            resource_id.as_str(),
                            retrieved.current_key_version,
                            wwd.wk_version,
                            policy,
                        )
                    });
                    historical_wkek_handle.purge_now();
                    dek_res
                }
            };

            let (dek, cipher_suite) = unwrap_res?;
            return Ok(UnwrappedDocumentDek {
                dek,
                cipher_suite,
                mode: DekWrappingMode::WorkspaceWrapped {
                    wk_version: wwd.wk_version,
                },
                current_wk_version: Some(current_wk_version),
            });
        }

        // `pre_unlocked_wkek` is `None`: strictly Phase 1 (async prefetch) -> Phase 2 (sync
        // WKEK unwrap + optional historical manifest walk + immediate purge) -> Phase 3 (pins).
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        let manifest_retrieved = ephemeral_retrieve_verified(
            api,
            store,
            session,
            pinned_capability_key_fingerprint,
            workspace_id,
            &manifest_res_id,
            device_id,
            None,
            now,
        )
        .await?;
        let ws_store = crate::workspace_state::WorkspaceStateStore::from_session_store(store);
        let local_ws = ws_store.load_optional_v2(workspace_id)?;
        let pin_store = crate::identity_pins::IdentityPinStore::from_session_store(store);
        let identity_pins = pin_store.load_snapshot()?;
        let prefetched = crate::verification_gate::prefetch_and_verify_workspace_epoch_metadata(
            api,
            session,
            workspace_id,
            manifest_retrieved,
            local_ws.as_ref(),
            identity_pins,
            Some(backend),
            crate::verification_gate::EpochVerificationMode::ReadOnlyUnwrap,
            now,
        )
        .await
        .map_err(CliError::from)?
        .with_require_blob_commitments(require_blob_commitments);

        // Phase 2: 100% synchronous, ZERO `.await` while WKEK or manifest is live!
        let unlocked = crate::verification_gate::verify_and_unwrap_prefetched_epoch(
            prefetched,
            device_id,
            keypair_handle,
            op_registry,
            policy,
        )
        .map_err(CliError::from)?;
        let current_wk_version = unlocked.wk_version;
        let pin_updates = unlocked.pin_updates.clone();

        let unwrap_res: Result<(SecretBuffer, CipherSuite), CliError> = match wwd
            .wk_version
            .cmp(&current_wk_version)
        {
            core::cmp::Ordering::Greater => Err(CliError::CapabilityDenied(format!(
                "document wrapped under future wk_version {} exceeding caller's active wk_version {current_wk_version}",
                wwd.wk_version
            ))),
            core::cmp::Ordering::Equal => unlocked.wkek_buf_handle.with_lock(|wkek| {
                unwrap_dek_with_workspace_key_from_server(
                    wwd,
                    wkek,
                    workspace_id.as_str(),
                    resource_id.as_str(),
                    retrieved.current_key_version,
                    wwd.wk_version,
                    policy,
                )
            }),
            core::cmp::Ordering::Less => {
                if let Some(ref manifest_handle) = unlocked.manifest_handle {
                    let resolved_wkek_res = manifest_handle.with_lock(|m| {
                        unlocked.wkek_buf_handle.with_lock(|current_wkek| {
                            resolve_workspace_key_version(
                                current_wkek,
                                current_wk_version,
                                wwd.wk_version,
                                workspace_id.as_str(),
                                &m.key_chain,
                                policy,
                            )
                        })
                    });
                    match resolved_wkek_res {
                        Ok(historical_wkek) => {
                            let historical_wkek_handle =
                                op_registry.register_secret(historical_wkek);
                            let dek_res = historical_wkek_handle.with_lock(|hist_wkek| {
                                unwrap_dek_with_workspace_key_from_server(
                                    wwd,
                                    hist_wkek,
                                    workspace_id.as_str(),
                                    resource_id.as_str(),
                                    retrieved.current_key_version,
                                    wwd.wk_version,
                                    policy,
                                )
                            });
                            historical_wkek_handle.purge_now();
                            dek_res
                        }
                        Err(err) => Err(err.into()),
                    }
                } else {
                    Err(CliError::CapabilityDenied(
                        "prefetched workspace manifest missing during historical key-chain lookup"
                            .to_owned(),
                    ))
                }
            }
        };

        // Immediately scrub WKEK + decrypted manifest BEFORE Phase 3 pin persistence or returning.
        unlocked.purge_secrets();

        crate::verification_gate::persist_verified_epoch_pins(
            store,
            workspace_id,
            &pin_updates,
            true,
            now,
        )?;

        let (dek, cipher_suite) = unwrap_res?;
        Ok(UnwrappedDocumentDek {
            dek,
            cipher_suite,
            mode: DekWrappingMode::WorkspaceWrapped {
                wk_version: wwd.wk_version,
            },
            current_wk_version: retrieved.current_wk_version.or(Some(current_wk_version)),
        })
    } else {
        let envelope_dto = find_active_device_envelope(
            &retrieved.envelopes,
            device_id.as_str(),
            retrieved.current_key_version,
        )?;
        let (dek, cipher_suite) = keypair_handle.with_lock(|kp| {
            unwrap_file_dek_from_server(
                envelope_dto,
                kp,
                workspace_id.as_str(),
                resource_id.as_str(),
                device_id.as_str(),
                retrieved.current_key_version,
                policy,
            )
        })?;
        Ok(UnwrappedDocumentDek {
            dek,
            cipher_suite,
            mode: DekWrappingMode::PerDeviceEnvelope,
            current_wk_version: retrieved.current_wk_version,
        })
    }
}

fn encode_wrapped_key_for_server(
    wrapped: &WrappedKeyEnvelope,
    recipient_user_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    aad_context: &[u8],
) -> Result<WrappedEnvelopeInputDto, CliError> {
    if wrapped.wrapped_key_ciphertext.len() != KEY_LEN + TAG_LEN {
        return Err(CliError::Serialization(
            "unexpected wrapped key ciphertext length".to_owned(),
        ));
    }
    let (ct_body, tag) = wrapped.wrapped_key_ciphertext.split_at(KEY_LEN);

    let kem_ciphertext_b64 = if wrapped.algorithm.is_hybrid() {
        let kem_ct = wrapped.kem_ciphertext.as_deref().ok_or_else(|| {
            CliError::Serialization("hybrid wrapped key envelope missing kem_ciphertext".to_owned())
        })?;
        if kem_ct.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(CliError::Serialization(format!(
                "hybrid wrapped key envelope kem_ciphertext length mismatch: expected {ML_KEM_768_CIPHERTEXT_LEN}, got {}",
                kem_ct.len()
            )));
        }
        Some(BASE64_STANDARD.encode(kem_ct))
    } else {
        if wrapped.kem_ciphertext.is_some() {
            return Err(CliError::Serialization(
                "classical wrapped key envelope must not contain kem_ciphertext".to_owned(),
            ));
        }
        None
    };

    Ok(WrappedEnvelopeInputDto {
        recipient_user_id: recipient_user_id.to_owned(),
        recipient_device_id: recipient_device_id.to_owned(),
        key_version: wrapped.key_version,
        wrap_algorithm: wrapped.algorithm.as_str().to_owned(),
        payload_cipher_suite: payload_cipher_suite.as_str().to_owned(),
        ephemeral_public_key_b64: BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
        kem_ciphertext_b64,
        nonce_b64: BASE64_STANDARD.encode(&wrapped.nonce),
        wrapped_key_ciphertext_b64: BASE64_STANDARD.encode(ct_body),
        integrity_tag_b64: BASE64_STANDARD.encode(tag),
        aad_context_b64: BASE64_STANDARD.encode(aad_context),
    })
}

fn decode_wrapped_key_from_server(
    dto: &WrappedKeyEnvelopeDto,
    scope: EnvelopeScope,
) -> Result<WrappedKeyEnvelope, CliError> {
    let algorithm = parse_wrap_algorithm_str(&dto.wrap_algorithm)?;
    let ephemeral_public_key = BASE64_STANDARD
        .decode(dto.ephemeral_public_key_b64.trim())
        .map_err(|_| {
            CliError::Serialization(
                "envelope ephemeral_public_key_b64 is invalid Base64".to_owned(),
            )
        })?;
    if ephemeral_public_key.len() != X25519_PUBLIC_KEY_LEN {
        return Err(CliError::Serialization(
            "envelope ephemeral_public_key length mismatch".to_owned(),
        ));
    }

    let kem_ciphertext = if algorithm.is_hybrid() {
        let encoded = dto.kem_ciphertext_b64.as_deref().ok_or_else(|| {
            CliError::Serialization(format!(
                "hybrid envelope `{}` is missing required kem_ciphertext_b64",
                dto.wrap_algorithm
            ))
        })?;
        let decoded = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
            CliError::Serialization("envelope kem_ciphertext_b64 is invalid Base64".to_owned())
        })?;
        if decoded.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(CliError::Serialization(format!(
                "envelope kem_ciphertext length mismatch: expected {ML_KEM_768_CIPHERTEXT_LEN}, got {}",
                decoded.len()
            )));
        }
        Some(decoded)
    } else {
        if dto.kem_ciphertext_b64.is_some() {
            return Err(CliError::Serialization(
                "classical envelope must not include kem_ciphertext_b64".to_owned(),
            ));
        }
        None
    };

    let nonce = BASE64_STANDARD
        .decode(dto.nonce_b64.trim())
        .map_err(|_| CliError::Serialization("envelope nonce_b64 is invalid Base64".to_owned()))?;
    if nonce.len() != NONCE_LEN {
        return Err(CliError::Serialization(
            "envelope nonce length mismatch".to_owned(),
        ));
    }

    let ct_body = BASE64_STANDARD
        .decode(dto.wrapped_key_ciphertext_b64.trim())
        .map_err(|_| {
            CliError::Serialization(
                "envelope wrapped_key_ciphertext_b64 is invalid Base64".to_owned(),
            )
        })?;
    let tag = BASE64_STANDARD
        .decode(dto.integrity_tag_b64.trim())
        .map_err(|_| {
            CliError::Serialization("envelope integrity_tag_b64 is invalid Base64".to_owned())
        })?;
    if tag.len() != TAG_LEN {
        return Err(CliError::Serialization(
            "envelope integrity_tag length mismatch".to_owned(),
        ));
    }

    let mut combined_ct = Vec::with_capacity(ct_body.len() + tag.len());
    combined_ct.extend_from_slice(&ct_body);
    combined_ct.extend_from_slice(&tag);

    Ok(WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm,
        scope,
        key_version: dto.key_version,
        ephemeral_public_key,
        kem_ciphertext,
        nonce,
        wrapped_key_ciphertext: combined_ct,
    })
}

/// Returns the canonical `WorkspaceManifest::custom_attributes` key mapping a
/// virtual document path to its opaque `resource_id`.
#[must_use]
pub fn manifest_resource_attr_key(virtual_path: &str) -> String {
    format!("res:{virtual_path}")
}

/// Selects the active wrapped key envelope targeting `device_id` whose `key_version`
/// matches `expected_key_version`, failing closed on any mismatch.
pub fn find_active_device_envelope<'a>(
    envelopes: &'a [WrappedKeyEnvelopeDto],
    device_id: &str,
    expected_key_version: u32,
) -> Result<&'a WrappedKeyEnvelopeDto, CliError> {
    envelopes
        .iter()
        .find(|env| {
            env.recipient_device_id == device_id
                && env.status == "active"
                && env.key_version == expected_key_version
        })
        .ok_or_else(|| {
            CliError::CapabilityDenied(format!(
                "no active wrapped key envelope matching key_version {expected_key_version} found for device `{device_id}`"
            ))
        })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;
    use veil_crypto::{ClientKeyPair, CryptoError, HybridClientKeyPair, generate_symmetric_key};

    use super::*;

    fn to_server_dto(
        ws_id: &str,
        res_id: &str,
        input: WrappedEnvelopeInputDto,
    ) -> WrappedKeyEnvelopeDto {
        WrappedKeyEnvelopeDto {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.to_owned(),
            recipient_user_id: input.recipient_user_id,
            recipient_device_id: input.recipient_device_id,
            key_version: input.key_version,
            wrap_algorithm: input.wrap_algorithm,
            payload_cipher_suite: input.payload_cipher_suite,
            ephemeral_public_key_b64: input.ephemeral_public_key_b64,
            kem_ciphertext_b64: input.kem_ciphertext_b64,
            nonce_b64: input.nonce_b64,
            wrapped_key_ciphertext_b64: input.wrapped_key_ciphertext_b64,
            integrity_tag_b64: input.integrity_tag_b64,
            aad_context_b64: input.aad_context_b64,
            status: "active".to_owned(),
            created_at: Utc::now(),
            revoked_at: None,
        }
    }

    #[test]
    fn classical_file_and_workspace_envelopes_roundtrip_and_reject_cross_scope() {
        let kp = UnlockedDeviceKeypair::Classical(
            ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        );
        let recipient = RecipientDevicePublicKey::Classical(*kp.x25519_public_key());
        let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

        let file_input = wrap_file_dek_for_server(
            &dek,
            "ws_alpha",
            "res_doc_01",
            "usr_alice",
            "dev_alice_01",
            CipherSuite::ChaCha20Poly1305,
            3,
            &recipient,
            false,
        )
        .unwrap();
        assert_eq!(
            file_input.wrap_algorithm,
            "x25519-hkdf-sha256-chacha20-poly1305"
        );
        assert!(file_input.kem_ciphertext_b64.is_none());
        let file_dto = to_server_dto("ws_alpha", "res_doc_01", file_input);

        let (recovered_dek, suite) = unwrap_file_dek_from_server(
            &file_dto,
            &kp,
            "ws_alpha",
            "res_doc_01",
            "dev_alice_01",
            3,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(suite, CipherSuite::ChaCha20Poly1305);
        assert_eq!(recovered_dek.as_slice(), dek.as_slice());

        // Mismatched expected_key_version must fail closed.
        assert!(matches!(
            unwrap_file_dek_from_server(
                &file_dto,
                &kp,
                "ws_alpha",
                "res_doc_01",
                "dev_alice_01",
                4,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Cross-scope substitution (file envelope opened as workspace envelope) must fail.
        assert!(matches!(
            unwrap_workspace_key_from_server(
                &file_dto,
                &kp,
                "ws_alpha",
                "dev_alice_01",
                3,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::Crypto(CryptoError::AuthenticationFailed))
        ));

        // Workspace key envelope roundtrip.
        let ws_input = wrap_workspace_key_for_server(
            &wkek,
            "ws_alpha",
            "usr_alice",
            "dev_alice_01",
            CipherSuite::Aes256Gcm,
            1,
            &recipient,
            false,
        )
        .unwrap();
        assert_eq!(ws_input.wrap_algorithm, "x25519-hkdf-sha256-aes-256-gcm");
        assert!(ws_input.kem_ciphertext_b64.is_none());
        let ws_dto = to_server_dto("ws_alpha", WORKSPACE_MANIFEST_RESOURCE_ID, ws_input);

        let (recovered_wkek, ws_suite) = unwrap_workspace_key_from_server(
            &ws_dto,
            &kp,
            "ws_alpha",
            "dev_alice_01",
            1,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(ws_suite, CipherSuite::Aes256Gcm);
        assert_eq!(recovered_wkek.as_slice(), wkek.as_slice());

        // Workspace envelope version mismatch must fail closed.
        assert!(matches!(
            unwrap_workspace_key_from_server(
                &ws_dto,
                &kp,
                "ws_alpha",
                "dev_alice_01",
                2,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hybrid_envelopes_roundtrip_reject_kem_tamper_classical_keystore_and_require_pq() {
        let hybrid_kp = UnlockedDeviceKeypair::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ));
        let classical_kp = UnlockedDeviceKeypair::Classical(
            ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        );
        let hybrid_recipient = RecipientDevicePublicKey::Hybrid(Box::new(
            hybrid_kp.hybrid_public_key().unwrap().clone(),
        ));
        let classical_recipient =
            RecipientDevicePublicKey::Classical(*classical_kp.x25519_public_key());
        let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

        // Hybrid recipient ALWAYS selects hybrid wrap algorithm and emits 1,088-byte kem_ciphertext.
        let file_input = wrap_file_dek_for_server(
            &dek,
            "ws_pq",
            "res_doc_pq",
            "usr_alice",
            "dev_pq_01",
            CipherSuite::Aes256Gcm,
            1,
            &hybrid_recipient,
            true,
        )
        .unwrap();
        assert_eq!(
            file_input.wrap_algorithm,
            "x25519-mlkem768-hkdf-sha256-aes-256-gcm"
        );
        let kem_b64 = file_input.kem_ciphertext_b64.clone().unwrap();
        assert_eq!(
            BASE64_STANDARD.decode(&kem_b64).unwrap().len(),
            ML_KEM_768_CIPHERTEXT_LEN
        );
        // Debug formatting must strictly redact kem_ciphertext_b64.
        let input_dbg = format!("{file_input:?}");
        assert!(!input_dbg.contains(&kem_b64));
        assert!(input_dbg.contains("[REDACTED]"));

        let file_dto = to_server_dto("ws_pq", "res_doc_pq", file_input);
        let dto_dbg = format!("{file_dto:?}");
        assert!(!dto_dbg.contains(&kem_b64));

        // Hybrid keypair unwraps cleanly.
        let (recovered_dek, suite) = unwrap_file_dek_from_server(
            &file_dto,
            &hybrid_kp,
            "ws_pq",
            "res_doc_pq",
            "dev_pq_01",
            1,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(suite, CipherSuite::Aes256Gcm);
        assert_eq!(recovered_dek.as_slice(), dek.as_slice());

        // Legacy classical v1 keystore MUST fail closed on hybrid envelopes.
        assert!(matches!(
            unwrap_file_dek_from_server(
                &file_dto,
                &classical_kp,
                "ws_pq",
                "res_doc_pq",
                "dev_pq_01",
                1,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Flipping 1 byte of kem_ciphertext_b64 MUST fail closed (ML-KEM implicit rejection -> AEAD failure).
        let mut tampered_kem_dto = file_dto.clone();
        let mut kem_bytes = BASE64_STANDARD
            .decode(tampered_kem_dto.kem_ciphertext_b64.as_deref().unwrap())
            .unwrap();
        kem_bytes[42] ^= 0x01;
        tampered_kem_dto.kem_ciphertext_b64 = Some(BASE64_STANDARD.encode(&kem_bytes));
        assert!(matches!(
            unwrap_file_dek_from_server(
                &tampered_kem_dto,
                &hybrid_kp,
                "ws_pq",
                "res_doc_pq",
                "dev_pq_01",
                1,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::Crypto(CryptoError::AuthenticationFailed))
        ));

        // Hybrid workspace key envelope roundtrip (ChaCha20-Poly1305) + hybrid keypair reading pre-migration classical WKEK.
        let ws_input = wrap_workspace_key_for_server(
            &wkek,
            "ws_pq",
            "usr_alice",
            "dev_pq_01",
            CipherSuite::ChaCha20Poly1305,
            2,
            &hybrid_recipient,
            true,
        )
        .unwrap();
        assert_eq!(
            ws_input.wrap_algorithm,
            "x25519-mlkem768-hkdf-sha256-chacha20-poly1305"
        );
        let ws_dto = to_server_dto("ws_pq", WORKSPACE_MANIFEST_RESOURCE_ID, ws_input);
        let (recovered_wkek, ws_suite) = unwrap_workspace_key_from_server(
            &ws_dto,
            &hybrid_kp,
            "ws_pq",
            "dev_pq_01",
            2,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(ws_suite, CipherSuite::ChaCha20Poly1305);
        assert_eq!(recovered_wkek.as_slice(), wkek.as_slice());

        // Hybrid keypair can also unwrap pre-migration classical envelopes targeting its X25519 key.
        let legacy_wrapped_for_hybrid_x25519 = wrap_workspace_key_for_server(
            &wkek,
            "ws_pq",
            "usr_alice",
            "dev_pq_01",
            CipherSuite::Aes256Gcm,
            1,
            &RecipientDevicePublicKey::Classical(*hybrid_kp.x25519_public_key()),
            false,
        )
        .unwrap();
        let legacy_dto = to_server_dto(
            "ws_pq",
            WORKSPACE_MANIFEST_RESOURCE_ID,
            legacy_wrapped_for_hybrid_x25519,
        );
        let (legacy_wkek, _) = unwrap_workspace_key_from_server(
            &legacy_dto,
            &hybrid_kp,
            "ws_pq",
            "dev_pq_01",
            1,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(legacy_wkek.as_slice(), wkek.as_slice());

        // require_pq == true MUST reject classical-only recipient devices fail-closed.
        assert!(matches!(
            wrap_file_dek_for_server(
                &dek,
                "ws_pq",
                "res_doc_pq",
                "usr_bob",
                "dev_classic_01",
                CipherSuite::Aes256Gcm,
                1,
                &classical_recipient,
                true,
            ),
            Err(CliError::CapabilityDenied(_))
        ));
        assert!(matches!(
            wrap_workspace_key_for_server(
                &wkek,
                "ws_pq",
                "usr_bob",
                "dev_classic_01",
                CipherSuite::Aes256Gcm,
                1,
                &classical_recipient,
                true,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Strict RecipientDevicePublicKey parsing fails closed on mismatched algorithm/ML-KEM key.
        let valid_x25519_b64 = BASE64_STANDARD.encode(classical_kp.x25519_public_key().as_bytes());
        let valid_mlkem_b64 =
            BASE64_STANDARD.encode(hybrid_kp.hybrid_public_key().unwrap().ml_kem_768.as_bytes());
        assert!(
            RecipientDevicePublicKey::parse("dev_1", "x25519-mlkem768", &valid_x25519_b64, None)
                .is_err()
        );
        assert!(
            RecipientDevicePublicKey::parse(
                "dev_2",
                "x25519",
                &valid_x25519_b64,
                Some(&valid_mlkem_b64)
            )
            .is_err()
        );
        assert!(
            RecipientDevicePublicKey::parse(
                "dev_3",
                "x25519-mlkem768",
                &valid_x25519_b64,
                Some(&BASE64_STANDARD.encode([0xFFu8; 1184]))
            )
            .is_err()
        );
    }

    #[test]
    fn workspace_wrapped_dek_codec_roundtrip_and_tamper_rejection() {
        let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

        let input = wrap_dek_with_workspace_key_for_server(
            &dek,
            &wkek,
            "ws_team_alpha",
            "res_doc_42",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            3,
            2,
        )
        .unwrap();

        let dbg = format!("{input:?}");
        assert!(!dbg.contains(&input.wrapped_dek_ciphertext_b64));
        assert!(!dbg.contains(&input.nonce_b64));

        let dto = WorkspaceWrappedDekDto {
            wrapped_dek_id: Uuid::new_v4(),
            workspace_id: "ws_team_alpha".to_owned(),
            resource_id: "res_doc_42".to_owned(),
            key_version: input.key_version,
            wk_version: input.wk_version,
            wrap_algorithm: input.wrap_algorithm,
            payload_cipher_suite: input.payload_cipher_suite,
            nonce_b64: input.nonce_b64,
            wrapped_dek_ciphertext_b64: input.wrapped_dek_ciphertext_b64,
            integrity_tag_b64: input.integrity_tag_b64,
            aad_context_b64: input.aad_context_b64,
            status: "active".to_owned(),
            created_at: Utc::now(),
            revoked_at: None,
        };

        let (recovered, payload_suite) = unwrap_dek_with_workspace_key_from_server(
            &dto,
            &wkek,
            "ws_team_alpha",
            "res_doc_42",
            2,
            3,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        assert_eq!(payload_suite, CipherSuite::ChaCha20Poly1305);
        assert_eq!(recovered.as_slice(), dek.as_slice());

        assert!(matches!(
            unwrap_dek_with_workspace_key_from_server(
                &dto,
                &wkek,
                "ws_team_alpha",
                "res_doc_42",
                2,
                4,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        assert!(matches!(
            unwrap_dek_with_workspace_key_from_server(
                &dto,
                &wkek,
                "ws_team_alpha",
                "res_doc_42",
                99,
                3,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        let mut revoked = dto.clone();
        revoked.status = "revoked".to_owned();
        assert!(matches!(
            unwrap_dek_with_workspace_key_from_server(
                &revoked,
                &wkek,
                "ws_team_alpha",
                "res_doc_42",
                2,
                3,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        let mut tampered_aad = dto.clone();
        tampered_aad.aad_context_b64 = BASE64_STANDARD.encode(b"forged-aad");
        assert!(matches!(
            unwrap_dek_with_workspace_key_from_server(
                &tampered_aad,
                &wkek,
                "ws_team_alpha",
                "res_doc_42",
                2,
                3,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));
    }

    #[test]
    fn local_keystore_pinning_rejects_malformed_device_id_and_omitted_or_revoked_caller_device() {
        use crate::secret::SecretText;
        use veil_core::UserId;
        use veil_crypto::KdfParams;

        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::new(dir.path().to_path_buf());
        let registry = PurgeRegistry::new();
        let user_id = UserId::new("usr_pin_unit").unwrap();
        let active_dev = DeviceId::new("dev_active_pq").unwrap();
        let other_dev = DeviceId::new("dev_other_pq").unwrap();

        let active_ks = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &active_dev,
            &SecretText::new("PinUnitPass!2026"),
            KdfParams::new(1024, 1, 1).unwrap(),
            &registry,
        )
        .unwrap();
        active_ks
            .save(&store.device_keystore_path(&active_dev))
            .unwrap();

        let other_ks = EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &other_dev,
            &SecretText::new("PinUnitPass!2026"),
            KdfParams::new(1024, 1, 1).unwrap(),
            &registry,
        )
        .unwrap();
        other_ks
            .save(&store.device_keystore_path(&other_dev))
            .unwrap();

        let make_dto = |device_id: &str, ks: &EncryptedDeviceKeystore, status: &str| DeviceKeyDto {
            device_id: device_id.to_owned(),
            user_id: user_id.as_str().to_owned(),
            public_key_b64: ks.public_key_b64.clone(),
            algorithm: ks.algorithm.clone(),
            public_key_mlkem768_b64: ks.public_key_mlkem768_b64.clone(),
            public_key_ed25519_b64: ks.public_key_signing_b64.clone(),
            trust_posture: "managed".to_owned(),
            hardware_isolation_posture: "unverified".to_owned(),
            label: None,
            status: status.to_owned(),
            enrolled_at: Utc::now(),
            revoked_at: None,
        };

        // Item #3: malformed dto.device_id MUST fail closed unconditionally.
        let malformed_dto = make_dto("../dev_active_pq", &active_ks, "active");
        assert!(matches!(
            verify_server_device_against_local_keystore(
                &store,
                user_id.as_str(),
                &active_dev,
                &malformed_dto,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Item #2: omitting active_dev when another device is active MUST fail closed.
        let other_active_dto = make_dto(other_dev.as_str(), &other_ks, "active");
        assert!(matches!(
            collect_verified_caller_active_devices(
                &store,
                user_id.as_str(),
                &active_dev,
                std::slice::from_ref(&other_active_dto),
                false,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Item #2: marking active_dev as "revoked" while other_dev is active MUST fail closed.
        let active_revoked_dto = make_dto(active_dev.as_str(), &active_ks, "revoked");
        assert!(matches!(
            collect_verified_caller_active_devices(
                &store,
                user_id.as_str(),
                &active_dev,
                &[active_revoked_dto, other_active_dto.clone()],
                false,
            ),
            Err(CliError::CapabilityDenied(_))
        ));

        // Happy path: active_dev + other_dev both active and matching local keystores succeed.
        let active_ok_dto = make_dto(active_dev.as_str(), &active_ks, "active");
        let verified = collect_verified_caller_active_devices(
            &store,
            user_id.as_str(),
            &active_dev,
            &[active_ok_dto, other_active_dto],
            true,
        )
        .unwrap();
        assert_eq!(verified.len(), 2);
    }
}
