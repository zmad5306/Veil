//! Bridge between `veil-crypto` versioned key envelopes ([`FileKeyEnvelope`],
//! [`WorkspaceKeyEnvelope`]) and the `veil-server` HTTP JSON wrapped-envelope wire contract.
//!
//! # Zero-Knowledge Invariant
//! Only X25519-wrapped key ciphertexts, ephemeral public keys, nonces, AEAD tags,
//! and opaque AAD contexts ever cross the wire; unwrapped DEKs and WKEKs remain
//! strictly inside swap-pinned [`SecretBuffer`] pages on the client.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use veil_crypto::{
    CipherSuite, EnvelopeScope, FileKeyEnvelope, KEY_ENVELOPE_VERSION, KEY_LEN, KeyWrapAlgorithm,
    MemoryLockPolicy, NONCE_LEN, SecretBuffer, TAG_LEN, WorkspaceKeyEnvelope, WrappedKeyEnvelope,
    X25519_PUBLIC_KEY_LEN, X25519PublicKey, X25519SecretKey,
};

use crate::client::{WrappedEnvelopeInputDto, WrappedKeyEnvelopeDto};
use crate::error::CliError;

/// Canonical opaque resource identifier for a workspace's encrypted manifest key envelope.
pub const WORKSPACE_MANIFEST_RESOURCE_ID: &str = "res_workspace_manifest";

/// Canonical context AAD bound into `EncryptedWorkspaceManifest` sealing/opening.
pub const WORKSPACE_MANIFEST_AAD_CONTEXT: &[u8] = b"veil-cli-workspace-manifest-v1";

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

/// Parses a `veil-server` canonical `wrap_algorithm` wire string.
pub fn parse_wrap_algorithm_str(raw: &str) -> Result<KeyWrapAlgorithm, CliError> {
    match raw.trim() {
        "x25519-hkdf-sha256-aes-256-gcm" => Ok(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm),
        "x25519-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        }
        other => Err(CliError::Serialization(format!(
            "unsupported wrap_algorithm `{other}`"
        ))),
    }
}

/// Maps a payload [`CipherSuite`] to the corresponding asymmetric [`KeyWrapAlgorithm`].
#[must_use]
pub const fn wrap_algorithm_for_cipher(cipher: CipherSuite) -> KeyWrapAlgorithm {
    match cipher {
        CipherSuite::Aes256Gcm => KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        CipherSuite::ChaCha20Poly1305 => KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
    }
}

/// Decodes a Base64-encoded 32-byte X25519 public key returned by the Orchestration Server.
pub fn decode_x25519_public_key_b64(encoded: &str) -> Result<X25519PublicKey, CliError> {
    let raw = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
        CliError::Serialization("X25519 public_key_b64 is invalid Base64".to_owned())
    })?;
    Ok(X25519PublicKey::try_from_slice(&raw)?)
}

/// Wraps a per-file 256-bit DEK (`SecretBuffer`) using [`FileKeyEnvelope::wrap`] and encodes
/// it into the `veil-server` [`WrappedEnvelopeInputDto`] wire format.
#[allow(clippy::too_many_arguments)]
pub fn wrap_file_dek_for_server(
    dek: &SecretBuffer,
    workspace_id: &str,
    resource_id: &str,
    recipient_user_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    key_version: u32,
    wrap_algorithm: KeyWrapAlgorithm,
    recipient_pubkey: &X25519PublicKey,
) -> Result<WrappedEnvelopeInputDto, CliError> {
    let envelope = FileKeyEnvelope::wrap(
        dek,
        workspace_id,
        resource_id,
        recipient_device_id,
        payload_cipher_suite,
        key_version,
        wrap_algorithm,
        recipient_pubkey,
    )?;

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
/// the 256-bit DEK directly into a swap-pinned [`SecretBuffer`], failing closed if
/// `dto.key_version != expected_key_version`.
#[allow(clippy::too_many_arguments)]
pub fn unwrap_file_dek_from_server(
    dto: &WrappedKeyEnvelopeDto,
    client_privkey: &X25519SecretKey,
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

    let dek = envelope.unwrap(
        client_privkey,
        expected_workspace_id,
        expected_resource_id,
        expected_device_id,
        policy,
    )?;
    Ok((dek, payload_cipher_suite))
}

/// Wraps a 256-bit Workspace Key (WKEK) using [`WorkspaceKeyEnvelope::wrap`] and encodes
/// it into the `veil-server` [`WrappedEnvelopeInputDto`] wire format.
#[allow(clippy::too_many_arguments)]
pub fn wrap_workspace_key_for_server(
    workspace_key: &SecretBuffer,
    workspace_id: &str,
    recipient_user_id: &str,
    recipient_device_id: &str,
    payload_cipher_suite: CipherSuite,
    workspace_key_version: u32,
    wrap_algorithm: KeyWrapAlgorithm,
    recipient_pubkey: &X25519PublicKey,
) -> Result<WrappedEnvelopeInputDto, CliError> {
    let envelope = WorkspaceKeyEnvelope::wrap(
        workspace_key,
        workspace_id,
        recipient_device_id,
        workspace_key_version,
        wrap_algorithm,
        recipient_pubkey,
    )?;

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
/// the 256-bit WKEK directly into a swap-pinned [`SecretBuffer`], failing closed if
/// `dto.key_version != expected_key_version`.
pub fn unwrap_workspace_key_from_server(
    dto: &WrappedKeyEnvelopeDto,
    client_privkey: &X25519SecretKey,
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

    let wkek = envelope.unwrap(
        client_privkey,
        expected_workspace_id,
        expected_device_id,
        policy,
    )?;
    Ok((wkek, payload_cipher_suite))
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

    Ok(WrappedEnvelopeInputDto {
        recipient_user_id: recipient_user_id.to_owned(),
        recipient_device_id: recipient_device_id.to_owned(),
        key_version: wrapped.key_version,
        wrap_algorithm: wrapped.algorithm.as_str().to_owned(),
        payload_cipher_suite: payload_cipher_suite.as_str().to_owned(),
        ephemeral_public_key_b64: BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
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
    use veil_crypto::{ClientKeyPair, CryptoError, generate_symmetric_key};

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
    fn file_and_workspace_envelopes_roundtrip_and_reject_cross_scope_or_aad_tampering() {
        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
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
            KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
            kp.public_key(),
        )
        .unwrap();
        let file_dto = to_server_dto("ws_alpha", "res_doc_01", file_input);

        let (recovered_dek, suite) = unwrap_file_dek_from_server(
            &file_dto,
            kp.secret_key(),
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
                kp.secret_key(),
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
                kp.secret_key(),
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
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            kp.public_key(),
        )
        .unwrap();
        let ws_dto = to_server_dto("ws_alpha", WORKSPACE_MANIFEST_RESOURCE_ID, ws_input);

        let (recovered_wkek, ws_suite) = unwrap_workspace_key_from_server(
            &ws_dto,
            kp.secret_key(),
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
                kp.secret_key(),
                "ws_alpha",
                "dev_alice_01",
                2,
                MemoryLockPolicy::NoLock,
            ),
            Err(CliError::CapabilityDenied(_))
        ));
    }
}
