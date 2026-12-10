//! End-to-end integration tests for `veil-crypto`'s unified memory-pinned and zeroized
//! secret lifecycle (`envelope` -> `aead` -> `metadata` -> `memory`).
//!
//! On Linux, additionally verifies via `/proc/self/maps` + `/proc/self/mem` that unique
//! XOR-masked sentinel patterns are detectable while a decrypted session is open and leave
//! zero residual bytes across writable heap/anonymous memory after close/purge/drop.

use std::io::Cursor;

use chrono::Utc;
use veil_crypto::{
    BlobNamingKey, ChunkDecryptor, ChunkEncryptor, CipherSuite, ClientKeyPair, CryptoError,
    DocumentMetadata, FileKeyEnvelope, KdfParams, KeyWrapAlgorithm, MemoryLockPolicy,
    OpaqueBlobName, PayloadKey, PurgeReason, PurgeRegistry, SealedBlob, SecretBuffer,
    WorkspaceFileKeyEnvelope, WorkspaceId, WorkspaceKeyEnvelope, ZeroizingPlaintext, decrypt_bytes,
    derive_master_key, encrypt_bytes_chunked, encrypt_stream, rotate_payload_key,
};

/// Serializes Linux `/proc/self/mem` full-process memory-scan tests so sibling
/// test threads never copy another test's live sentinels into an unexcluded
/// `read_buf` and trigger spurious post-drop residual hits.
#[cfg(target_os = "linux")]
static PROC_MEM_SCAN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
#[allow(clippy::too_many_lines)]
fn end_to_end_key_unwrap_to_sealed_blob_decrypt_shares_pinned_purge_lifecycle() {
    let policy = MemoryLockPolicy::BestEffort;
    let kdf_params = KdfParams::new(1024, 1, 1).unwrap();
    let salt = b"veil-integration-salt-0123456789";

    let passphrase = SecretBuffer::with_policy(b"integration-master-passphrase", policy).unwrap();
    let master_key = derive_master_key(passphrase.as_slice(), salt, &kdf_params, policy).unwrap();
    let recipient_kp =
        ClientKeyPair::derive_from_master_key(&master_key, b"device:integration-01", policy)
            .unwrap();

    // Generate WKEK, DEK, and BlobNamingKey inside pinned SecretBuffers.
    let wk = veil_crypto::generate_symmetric_key(policy).unwrap();
    let dek = veil_crypto::generate_symmetric_key(policy).unwrap();
    let naming_key = BlobNamingKey::generate_with_policy(policy).unwrap();

    let ws_env = WorkspaceKeyEnvelope::wrap(
        &wk,
        "ws_integ_01",
        "dev_integ_01",
        1,
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        recipient_kp.public_key(),
    )
    .unwrap();
    let ws_file_env = WorkspaceFileKeyEnvelope::wrap(
        &dek,
        &wk,
        "ws_integ_01",
        "res_integ_01",
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Aes256Gcm,
        1,
        1,
    )
    .unwrap();
    let direct_file_env = FileKeyEnvelope::wrap(
        &dek,
        "ws_integ_01",
        "res_integ_01",
        "dev_integ_01",
        CipherSuite::Aes256Gcm,
        1,
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
        recipient_kp.public_key(),
    )
    .unwrap();

    let now = Utc::now();
    let meta = DocumentMetadata::new(
        "Q4_Board_Deck.pdf",
        "/Executive/Q4_Board_Deck.pdf",
        "application/pdf",
        1,
        now,
        now,
    )
    .unwrap();
    let plaintext = b"Zero-knowledge end-to-end pinned payload verification bytes!";

    let workspace_id =
        WorkspaceId::derive_for_workspace(&naming_key, "org_integ", "Executive_Board").unwrap();
    let seal_key = PayloadKey::from_secret_buffer(dek).unwrap();
    let blob = SealedBlob::seal_keyed(
        workspace_id,
        &naming_key,
        &meta,
        plaintext,
        CipherSuite::Aes256Gcm,
        &seal_key,
        b"ws:ws_integ_01",
    )
    .unwrap();
    drop(seal_key);
    drop(wk);

    // Unwrap hierarchy and open SealedBlob into pinned ZeroizingPlaintext.
    let unwrapped_wk = ws_env
        .unwrap(
            recipient_kp.secret_key(),
            "ws_integ_01",
            "dev_integ_01",
            policy,
        )
        .unwrap();
    let unwrapped_dek = ws_file_env
        .unwrap(&unwrapped_wk, "ws_integ_01", "res_integ_01", policy)
        .unwrap();
    let direct_dek = direct_file_env
        .unwrap(
            recipient_kp.secret_key(),
            "ws_integ_01",
            "res_integ_01",
            "dev_integ_01",
            policy,
        )
        .unwrap();
    assert_eq!(unwrapped_dek, direct_dek);

    let payload_key = PayloadKey::from_secret_buffer(unwrapped_dek).unwrap();
    let (opened_meta, opened_body): (DocumentMetadata, ZeroizingPlaintext) =
        blob.open(&payload_key, b"ws:ws_integ_01").unwrap();
    assert_eq!(opened_meta, meta);
    assert_eq!(opened_body.as_slice(), plaintext);
    assert_eq!(opened_body.policy(), MemoryLockPolicy::NoLock);
    assert!(!opened_body.is_locked());

    // Register every active secret type in one unified PurgeRegistry.
    let registry = PurgeRegistry::new();
    let passphrase_handle = registry.register_secret(passphrase);
    let master_handle = registry.register_secret(master_key);
    let keypair_handle = registry.register_secret(recipient_kp);
    let workspace_handle = registry.register_secret(unwrapped_wk);
    let payload_handle = registry.register_secret(payload_key);
    let naming_handle = registry.register_secret(naming_key);
    let metadata_handle = registry.register_secret(opened_meta);
    let plaintext_handle = registry.register_secret(opened_body);

    let report = registry.on_file_close();
    assert_eq!(report.reason, PurgeReason::FileClose);
    assert_eq!(report.purged_targets, 8);
    assert!(passphrase_handle.is_purged());
    assert!(master_handle.is_purged());
    assert!(keypair_handle.is_purged());
    assert!(workspace_handle.is_purged());
    assert!(payload_handle.is_purged());
    assert!(naming_handle.is_purged());
    assert!(metadata_handle.is_purged());
    assert!(plaintext_handle.is_purged());

    // Fail-closed verification on purged keys & plaintext.
    payload_handle.with_lock(|pk| {
        assert_eq!(pk.try_as_bytes(), Err(CryptoError::SecretPurged));
        assert_eq!(
            blob.open(pk, b"ws:ws_integ_01"),
            Err(CryptoError::SecretPurged)
        );
    });
    naming_handle.with_lock(|nk| {
        assert_eq!(
            OpaqueBlobName::derive_for_document(nk, "/Executive/Q4_Board_Deck.pdf", 1),
            Err(CryptoError::SecretPurged)
        );
    });
    plaintext_handle.with_lock(|body| {
        assert_eq!(body.try_as_slice(), Err(CryptoError::SecretPurged));
    });
}

#[test]
fn memory_lock_policy_propagates_across_aead_rotation_and_chunk_engines() {
    // Verify key lock policy is preserved across rotate_payload_key and ChunkEncryptor/ChunkDecryptor,
    // while bulk decrypted plaintext buffers use MemoryLockPolicy::NoLock so they do not exhaust
    // OS mlock/VirtualLock quotas reserved for cryptographic keys.
    let key = PayloadKey::generate_with_policy(MemoryLockPolicy::BestEffort).unwrap();
    let aad = b"policy-prop-aad";
    let ct = encrypt_bytes_chunked(CipherSuite::Aes256Gcm, &key, aad, 64, b"hello pinned world")
        .unwrap();

    let (rotated_key, rotated_ct) = rotate_payload_key(
        &key,
        aad,
        Some(CipherSuite::ChaCha20Poly1305),
        b"policy-prop-aad-v2",
        &ct,
    )
    .unwrap();
    assert_eq!(rotated_key.policy(), key.policy());

    let decrypted = decrypt_bytes(&rotated_key, b"policy-prop-aad-v2", &rotated_ct).unwrap();
    assert_eq!(decrypted.policy(), MemoryLockPolicy::NoLock);
    assert!(!decrypted.is_locked());
    assert_eq!(decrypted.as_slice(), b"hello pinned world");

    let mut enc =
        ChunkEncryptor::new(CipherSuite::Aes256Gcm, &rotated_key, b"chunk-policy", 64).unwrap();
    assert_eq!(enc.policy(), rotated_key.policy());
    let header = *enc.header_bytes();
    let frame = enc.encrypt_chunk(b"chunk-data", true).unwrap();

    let mut dec =
        ChunkDecryptor::from_header_bytes(&rotated_key, b"chunk-policy", &header).unwrap();
    assert_eq!(dec.policy(), rotated_key.policy());
    let (pt, is_final) = dec.decrypt_chunk(&frame).unwrap();
    assert!(is_final);
    assert_eq!(pt.policy(), MemoryLockPolicy::NoLock);
    assert!(!pt.is_locked());
    assert_eq!(pt.as_slice(), b"chunk-data");

    let mut streamed_ct = Vec::new();
    encrypt_stream(
        CipherSuite::ChaCha20Poly1305,
        &rotated_key,
        b"stream-policy",
        32,
        Cursor::new(b"streamed-pinned-bytes"),
        &mut streamed_ct,
    )
    .unwrap();
    let recovered = decrypt_bytes(&rotated_key, b"stream-policy", &streamed_ct).unwrap();
    assert_eq!(recovered.policy(), MemoryLockPolicy::NoLock);
    assert_eq!(recovered.as_slice(), b"streamed-pinned-bytes");
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_proc_mem_scan_proves_zero_residual_sentinel_bytes_after_close_and_drop() {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};

    use sha2::{Digest, Sha256};
    use veil_crypto::X25519SecretKey;
    use zeroize::Zeroize as _;

    struct Masked {
        mask: u8,
        bytes: [u8; 32],
    }

    impl Masked {
        fn new(domain: &[u8], mask: u8) -> Self {
            let mut digest: [u8; 32] = Sha256::digest(domain).into();
            for b in &mut digest {
                *b ^= mask;
            }
            Self {
                mask,
                bytes: digest,
            }
        }

        fn to_secret(&self, total_len: usize, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf = SecretBuffer::zeroed(total_len, policy).unwrap();
            for (i, dst) in buf.as_mut_slice().iter_mut().enumerate() {
                *dst = self.bytes[i % 32] ^ self.mask;
            }
            buf
        }
    }

    fn count_sentinel_in_process_memory(needle: &Masked) -> usize {
        let stack_anchor: u8 = 0;
        let current_stack_addr = core::ptr::from_ref(&stack_anchor) as usize;
        let mut read_buf = SecretBuffer::zeroed(64 * 1024 + 32, MemoryLockPolicy::NoLock).unwrap();
        let self_start = read_buf.as_slice().as_ptr() as usize;
        let self_end = self_start + read_buf.allocated_bytes();

        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mut mem = File::open("/proc/self/mem").unwrap();
        let mut total_hits = 0usize;

        let first = needle.bytes[0] ^ needle.mask;
        let last = needle.bytes[31] ^ needle.mask;

        let mut scan_range = |start: usize, end: usize| {
            let mut pos = start;
            let mut carry = 0usize;
            while pos < end {
                let cap = read_buf.len() - carry;
                let to_read = (end - pos).min(cap);
                if mem.seek(SeekFrom::Start(pos as u64)).is_err() {
                    break;
                }
                let Ok(n) = mem.read(&mut read_buf.as_mut_slice()[carry..carry + to_read]) else {
                    carry = 0;
                    pos = pos.saturating_add(4096);
                    continue;
                };
                if n == 0 {
                    break;
                }
                let valid = carry + n;
                {
                    let slice = &read_buf.as_slice()[..valid];
                    if valid >= 32 {
                        let mut i = 0;
                        while i <= valid - 32 {
                            if slice[i] == first && slice[i + 31] == last {
                                let matched = (1..31)
                                    .all(|j| (slice[i + j] ^ needle.mask) == needle.bytes[j]);
                                if matched {
                                    total_hits += 1;
                                    i += 32;
                                    continue;
                                }
                            }
                            i += 1;
                        }
                    }
                }
                if valid > 31 {
                    read_buf.as_mut_slice().copy_within(valid - 31..valid, 0);
                    carry = 31;
                } else {
                    carry = valid;
                }
                read_buf.as_mut_slice()[carry..].zeroize();
                pos = pos.saturating_add(n);
            }
            read_buf.as_mut_slice().zeroize();
        };

        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
                continue;
            };
            let _ = (parts.next(), parts.next(), parts.next());
            let path = parts.next().unwrap_or("");
            if !perms.starts_with("rw") || !perms.ends_with('p') {
                continue;
            }
            if matches!(path, "[stack]" | "[vvar]" | "[vdso]" | "[vsyscall]") {
                continue;
            }
            let Some((s, e)) = range.split_once('-') else {
                continue;
            };
            let (Ok(start), Ok(end)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
            else {
                continue;
            };
            if end <= start {
                continue;
            }
            // Spawned Rust test-runner worker threads use unnamed anonymous stack mappings.
            if start <= current_stack_addr && current_stack_addr < end {
                continue;
            }
            if end <= self_start || start >= self_end {
                scan_range(start, end);
            } else {
                if start < self_start {
                    scan_range(start, self_start);
                }
                if self_end < end {
                    scan_range(self_end, end);
                }
            }
        }

        read_buf.purge();
        total_hits
    }

    let _proc_mem_guard = PROC_MEM_SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let policy = MemoryLockPolicy::BestEffort;
    let sk_sentinel = Masked::new(b"veil-integ-test-sk-unique-sentinel-v1", 0x4E);
    let dek_sentinel = Masked::new(b"veil-integ-test-dek-unique-sentinel-v1", 0x73);
    let pt_sentinel = Masked::new(b"veil-integ-test-pt-unique-sentinel-v1", 0xA9);

    let (envelope, sealed_blob) = {
        let kp = ClientKeyPair::from_secret_key(
            X25519SecretKey::from_secret_buffer(sk_sentinel.to_secret(32, policy)).unwrap(),
        )
        .unwrap();
        let dek = dek_sentinel.to_secret(32, policy);
        let env = FileKeyEnvelope::wrap(
            &dek,
            "ws_proc_scan",
            "res_proc_scan",
            "dev_proc_scan",
            CipherSuite::Aes256Gcm,
            1,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            kp.public_key(),
        )
        .unwrap();
        let payload_key = PayloadKey::from_secret_buffer(dek).unwrap();
        let now = Utc::now();
        let meta = DocumentMetadata::new(
            "secret_scan.bin",
            "/Vault/secret_scan.bin",
            "application/octet-stream",
            1,
            now,
            now,
        )
        .unwrap();
        let pt = pt_sentinel.to_secret(16 * 1024, MemoryLockPolicy::NoLock);
        let blob = SealedBlob::seal_random(
            WorkspaceId::random(),
            &meta,
            pt.as_slice(),
            CipherSuite::Aes256Gcm,
            &payload_key,
            b"ws:ws_proc_scan",
        )
        .unwrap();
        (env, blob)
    };

    // After sealing and dropping setup keys/plaintext, zero residual bytes may remain.
    assert_eq!(count_sentinel_in_process_memory(&sk_sentinel), 0);
    assert_eq!(count_sentinel_in_process_memory(&dek_sentinel), 0);
    assert_eq!(count_sentinel_in_process_memory(&pt_sentinel), 0);

    // Open session: unwrap DEK and decrypt blob into pinned ZeroizingPlaintext.
    let registry = PurgeRegistry::new();
    {
        let sk = X25519SecretKey::from_secret_buffer(sk_sentinel.to_secret(32, policy)).unwrap();
        let dek = envelope
            .unwrap(
                &sk,
                "ws_proc_scan",
                "res_proc_scan",
                "dev_proc_scan",
                policy,
            )
            .unwrap();
        let key = PayloadKey::from_secret_buffer(dek).unwrap();
        let (meta, decrypted) = sealed_blob.open(&key, b"ws:ws_proc_scan").unwrap();

        let _h_sk = registry.register_secret(sk);
        let _h_key = registry.register_secret(key);
        let _h_meta = registry.register_secret(meta);
        let _h_pt = registry.register_secret(decrypted);

        // Positive control: live session MUST expose sentinels to the procfs scanner.
        assert!(count_sentinel_in_process_memory(&sk_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&dek_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&pt_sentinel) >= 1);

        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 4);
    }

    // Negative assertion: zero residual bytes post-close/drop while ciphertext remains live.
    std::hint::black_box(&sealed_blob.bytes);
    assert_eq!(count_sentinel_in_process_memory(&sk_sentinel), 0);
    assert_eq!(count_sentinel_in_process_memory(&dek_sentinel), 0);
    assert_eq!(count_sentinel_in_process_memory(&pt_sentinel), 0);
}

#[test]
fn wkek_key_chain_and_workspace_wrapped_dek_scrub_cleanly_under_purge_registry() {
    use veil_crypto::{
        EncryptedWorkspaceManifest, WorkspaceManifest, WorkspaceWrappedDek,
        WrappedWorkspaceKeyLink, resolve_workspace_key_version,
    };

    let policy = MemoryLockPolicy::BestEffort;
    let ws_id = WorkspaceId::random();
    let now = Utc::now();

    let wk1 = veil_crypto::generate_symmetric_key(policy).unwrap();
    let wk2 = veil_crypto::generate_symmetric_key(policy).unwrap();
    let wk3 = veil_crypto::generate_symmetric_key(policy).unwrap();
    let dek = veil_crypto::generate_symmetric_key(policy).unwrap();

    let wrapped_dek = WorkspaceWrappedDek::wrap(
        &dek,
        &wk1,
        ws_id.as_str(),
        "res_wkek_chain_doc",
        CipherSuite::Aes256Gcm,
        CipherSuite::ChaCha20Poly1305,
        1,
        1,
    )
    .unwrap();
    let link_2_1 =
        WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, ws_id.as_str(), 1, 2, CipherSuite::Aes256Gcm)
            .unwrap();
    let link_3_2 = WrappedWorkspaceKeyLink::wrap(
        &wk2,
        &wk3,
        ws_id.as_str(),
        2,
        3,
        CipherSuite::ChaCha20Poly1305,
    )
    .unwrap();

    let mut manifest = WorkspaceManifest::new(ws_id.clone(), "Chain Vault", 3, now, now).unwrap();
    manifest.record_wkek_link(link_2_1).unwrap();
    manifest.record_wkek_link(link_3_2).unwrap();

    let wk3_payload = PayloadKey::from_secret_buffer(wk3.try_clone().unwrap()).unwrap();
    let sealed_manifest = EncryptedWorkspaceManifest::seal(
        &ws_id,
        &manifest,
        CipherSuite::Aes256Gcm,
        &wk3_payload,
        b"ws-chain-aad",
    )
    .unwrap();
    drop(wk1);
    drop(wk2);

    let opened_manifest = sealed_manifest
        .open(&ws_id, &wk3_payload, b"ws-chain-aad")
        .unwrap();
    let resolved_wk1 = resolve_workspace_key_version(
        &wk3,
        3,
        1,
        ws_id.as_str(),
        &opened_manifest.key_chain,
        policy,
    )
    .unwrap();
    let recovered_dek = wrapped_dek
        .unwrap_expected(
            &resolved_wk1,
            ws_id.as_str(),
            "res_wkek_chain_doc",
            1,
            1,
            policy,
        )
        .unwrap();
    assert_eq!(recovered_dek, dek);

    let registry = PurgeRegistry::new();
    let h_wk3 = registry.register_secret(wk3);
    let h_wk1 = registry.register_secret(resolved_wk1);
    let h_dek = registry.register_secret(recovered_dek);
    let h_manifest = registry.register_secret(opened_manifest);
    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 4);
    assert!(h_wk3.is_purged());
    assert!(h_wk1.is_purged());
    assert!(h_dek.is_purged());
    assert!(h_manifest.is_purged());
}

#[test]
fn hybrid_pq_kem_scrubs_cleanly_under_purge_registry() {
    use veil_crypto::{HybridClientKeyPair, MlKem768SecretSeed, X25519SecretKey};

    let policy = MemoryLockPolicy::BestEffort;
    let seed_buf = SecretBuffer::with_policy([0x42u8; 64], policy).unwrap();
    let x25519_buf = SecretBuffer::with_policy([0x24u8; 32], policy).unwrap();
    let kp = HybridClientKeyPair::from_secret_keys(
        X25519SecretKey::from_secret_buffer(x25519_buf).unwrap(),
        MlKem768SecretSeed::from_secret_buffer(seed_buf).unwrap(),
    )
    .unwrap();

    let wkek = veil_crypto::generate_symmetric_key(policy).unwrap();
    let dek = veil_crypto::generate_symmetric_key(policy).unwrap();

    let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
        &wkek,
        "ws_s7_test",
        "dev_s7_test",
        1,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        kp.public_key(),
    )
    .unwrap();
    let file_env = FileKeyEnvelope::wrap_hybrid(
        &dek,
        "ws_s7_test",
        "res_s7_doc",
        "dev_s7_test",
        CipherSuite::ChaCha20Poly1305,
        1,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        kp.public_key(),
    )
    .unwrap();

    let recovered_wkek = ws_env
        .unwrap_hybrid(&kp, "ws_s7_test", "dev_s7_test", policy)
        .unwrap();
    let recovered_dek = file_env
        .unwrap_hybrid(&kp, "ws_s7_test", "res_s7_doc", "dev_s7_test", policy)
        .unwrap();
    assert_eq!(recovered_wkek, wkek);
    assert_eq!(recovered_dek, dek);

    // 1-bit tamper on ML-KEM-768 ciphertext must fail closed and scrub intermediates.
    let mut tampered = file_env.clone();
    tampered.wrapped_key.kem_ciphertext.as_mut().unwrap()[42] ^= 0x01;
    assert_eq!(
        tampered.unwrap_hybrid(&kp, "ws_s7_test", "res_s7_doc", "dev_s7_test", policy),
        Err(CryptoError::AuthenticationFailed)
    );

    let registry = PurgeRegistry::new();
    let h_kp = registry.register_secret(kp);
    let h_wk = registry.register_secret(recovered_wkek);
    let h_dek = registry.register_secret(recovered_dek);
    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 3);
    assert!(h_kp.is_purged());
    assert!(h_wk.is_purged());
    assert!(h_dek.is_purged());

    // Fail-closed after purge.
    let err = h_kp.with_lock(|k| ws_env.unwrap_hybrid(k, "ws_s7_test", "dev_s7_test", policy));
    assert!(matches!(err, Err(CryptoError::SecretPurged)));
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_proc_mem_scan_proves_zero_residual_hybrid_pq_kem_sentinels_after_close_and_drop() {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};

    use fips203::ml_kem_768;
    use fips203::traits::{KeyGen as _, SerDes as _};
    use sha2::{Digest, Sha256};
    use veil_crypto::{HybridClientKeyPair, MlKem768SecretSeed, X25519SecretKey};
    use zeroize::{Zeroize as _, Zeroizing};

    struct Masked32 {
        mask: u8,
        bytes: [u8; 32],
    }

    impl Masked32 {
        fn from_domain(domain: &[u8], mask: u8) -> Self {
            let mut digest: [u8; 32] = Sha256::digest(domain).into();
            for b in &mut digest {
                *b ^= mask;
            }
            Self {
                mask,
                bytes: digest,
            }
        }

        fn from_raw(raw: &[u8], mask: u8) -> Self {
            let mut bytes = [0u8; 32];
            for (dst, &src) in bytes.iter_mut().zip(raw.iter()) {
                *dst = src ^ mask;
            }
            Self { mask, bytes }
        }

        fn to_secret(&self, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf = SecretBuffer::zeroed(32, policy).unwrap();
            for (dst, &m) in buf.as_mut_slice().iter_mut().zip(self.bytes.iter()) {
                *dst = m ^ self.mask;
            }
            buf
        }

        fn to_pair_secret(first: &Self, second: &Self, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf = SecretBuffer::zeroed(64, policy).unwrap();
            let slice = buf.as_mut_slice();
            for (dst, &m) in slice[..32].iter_mut().zip(first.bytes.iter()) {
                *dst = m ^ first.mask;
            }
            for (dst, &m) in slice[32..].iter_mut().zip(second.bytes.iter()) {
                *dst = m ^ second.mask;
            }
            buf
        }
    }

    #[inline(never)]
    fn scrub_test_stack() {
        let mut scratch = [0u8; 4096];
        scratch.zeroize();
        std::hint::black_box(&scratch);
    }

    #[inline(never)]
    fn derive_dk_slice_sentinels(d_s: &Masked32, z_s: &Masked32) -> (Masked32, Masked32) {
        let res = {
            let mut d = Zeroizing::new([0u8; 32]);
            let mut z = Zeroizing::new([0u8; 32]);
            for (dst, &m) in d.iter_mut().zip(d_s.bytes.iter()) {
                *dst = m ^ d_s.mask;
            }
            for (dst, &m) in z.iter_mut().zip(z_s.bytes.iter()) {
                *dst = m ^ z_s.mask;
            }
            let (_ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
            let dk_bytes = Zeroizing::new(dk.into_bytes());
            (
                Masked32::from_raw(&dk_bytes[..32], 0xD1),
                Masked32::from_raw(&dk_bytes[512..544], 0xE2),
            )
        };
        scrub_test_stack();
        res
    }

    fn count_sentinel_in_process_memory(needle: &Masked32) -> usize {
        let stack_anchor: u8 = 0;
        let current_stack_addr = core::ptr::from_ref(&stack_anchor) as usize;
        let mut read_buf = SecretBuffer::zeroed(64 * 1024 + 32, MemoryLockPolicy::NoLock).unwrap();
        let self_start = read_buf.as_slice().as_ptr() as usize;
        let self_end = self_start + read_buf.allocated_bytes();

        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mut mem = File::open("/proc/self/mem").unwrap();
        let mut total_hits = 0usize;

        let first = needle.bytes[0] ^ needle.mask;
        let last = needle.bytes[31] ^ needle.mask;

        let mut scan_range = |start: usize, end: usize| {
            let mut pos = start;
            let mut carry = 0usize;
            while pos < end {
                let cap = read_buf.len() - carry;
                let to_read = (end - pos).min(cap);
                if mem.seek(SeekFrom::Start(pos as u64)).is_err() {
                    break;
                }
                let Ok(n) = mem.read(&mut read_buf.as_mut_slice()[carry..carry + to_read]) else {
                    carry = 0;
                    pos = pos.saturating_add(4096);
                    continue;
                };
                if n == 0 {
                    break;
                }
                let valid = carry + n;
                {
                    let slice = &read_buf.as_slice()[..valid];
                    if valid >= 32 {
                        let mut i = 0;
                        while i <= valid - 32 {
                            if slice[i] == first && slice[i + 31] == last {
                                let matched = (1..31)
                                    .all(|j| (slice[i + j] ^ needle.mask) == needle.bytes[j]);
                                if matched {
                                    total_hits += 1;
                                    i += 32;
                                    continue;
                                }
                            }
                            i += 1;
                        }
                    }
                }
                if valid > 31 {
                    read_buf.as_mut_slice().copy_within(valid - 31..valid, 0);
                    carry = 31;
                } else {
                    carry = valid;
                }
                read_buf.as_mut_slice()[carry..].zeroize();
                pos = pos.saturating_add(n);
            }
            read_buf.as_mut_slice().zeroize();
        };

        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
                continue;
            };
            let _ = (parts.next(), parts.next(), parts.next());
            let path = parts.next().unwrap_or("");
            if !perms.starts_with("rw") || !perms.ends_with('p') {
                continue;
            }
            if matches!(path, "[stack]" | "[vvar]" | "[vdso]" | "[vsyscall]") {
                continue;
            }
            let Some((s, e)) = range.split_once('-') else {
                continue;
            };
            let (Ok(start), Ok(end)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
            else {
                continue;
            };
            if end <= start || (start <= current_stack_addr && current_stack_addr < end) {
                continue;
            }
            if end <= self_start || start >= self_end {
                scan_range(start, end);
            } else {
                if start < self_start {
                    scan_range(start, self_start);
                }
                if self_end < end {
                    scan_range(self_end, end);
                }
            }
        }

        read_buf.purge();
        total_hits
    }

    let _proc_mem_guard = PROC_MEM_SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let policy = MemoryLockPolicy::BestEffort;
    let d_sentinel = Masked32::from_domain(b"veil-integ-hybrid-mlkem-seed-d-v1", 0x39);
    let z_sentinel = Masked32::from_domain(b"veil-integ-hybrid-mlkem-seed-z-v1", 0x5A);
    let (dk_head_sentinel, dk_mid_sentinel) = derive_dk_slice_sentinels(&d_sentinel, &z_sentinel);
    let x25519_sentinel = Masked32::from_domain(b"veil-integ-hybrid-x25519-sk-v1", 0x6B);
    let wkek_sentinel = Masked32::from_domain(b"veil-integ-hybrid-wkek-v1", 0x7C);
    let dek_sentinel = Masked32::from_domain(b"veil-integ-hybrid-dek-v1", 0x8D);

    let (ws_env, file_env) = {
        let seed_buf = Masked32::to_pair_secret(&d_sentinel, &z_sentinel, policy);
        let x25519_buf = x25519_sentinel.to_secret(policy);
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf).unwrap(),
            MlKem768SecretSeed::from_secret_buffer(seed_buf).unwrap(),
        )
        .unwrap();
        let wkek = wkek_sentinel.to_secret(policy);
        let dek = dek_sentinel.to_secret(policy);
        let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
            &wkek,
            "ws_proc_hybrid",
            "dev_proc_hybrid",
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            kp.public_key(),
        )
        .unwrap();
        let file_env = FileKeyEnvelope::wrap_hybrid(
            &dek,
            "ws_proc_hybrid",
            "res_proc_hybrid",
            "dev_proc_hybrid",
            CipherSuite::ChaCha20Poly1305,
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
            kp.public_key(),
        )
        .unwrap();
        (ws_env, file_env)
    };

    for s in [
        &d_sentinel,
        &z_sentinel,
        &dk_head_sentinel,
        &dk_mid_sentinel,
        &x25519_sentinel,
        &wkek_sentinel,
        &dek_sentinel,
    ] {
        assert_eq!(count_sentinel_in_process_memory(s), 0);
    }

    let registry = PurgeRegistry::new();
    {
        let seed_buf = Masked32::to_pair_secret(&d_sentinel, &z_sentinel, policy);
        let x25519_buf = x25519_sentinel.to_secret(policy);
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf).unwrap(),
            MlKem768SecretSeed::from_secret_buffer(seed_buf).unwrap(),
        )
        .unwrap();
        let unwrapped_wkek = ws_env
            .unwrap_hybrid_expected(&kp, "ws_proc_hybrid", "dev_proc_hybrid", 1, policy)
            .unwrap();
        let unwrapped_dek = file_env
            .unwrap_hybrid_expected(
                &kp,
                "ws_proc_hybrid",
                "res_proc_hybrid",
                "dev_proc_hybrid",
                1,
                policy,
            )
            .unwrap();

        // 1-bit tamper on kem_ciphertext must fail closed and scrub transient intermediates.
        let mut tampered = file_env.clone();
        tampered.wrapped_key.kem_ciphertext.as_mut().unwrap()[128] ^= 0x01;
        assert_eq!(
            tampered.unwrap_hybrid_expected(
                &kp,
                "ws_proc_hybrid",
                "res_proc_hybrid",
                "dev_proc_hybrid",
                1,
                policy,
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        let _h_kp = registry.register_secret(kp);
        let _h_wk = registry.register_secret(unwrapped_wkek);
        let _h_dek = registry.register_secret(unwrapped_dek);

        // Positive control for live pinned secrets; expanded DecapsKey slices must not linger.
        assert!(count_sentinel_in_process_memory(&d_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&z_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&x25519_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&wkek_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&dek_sentinel) >= 1);
        assert_eq!(count_sentinel_in_process_memory(&dk_head_sentinel), 0);
        assert_eq!(count_sentinel_in_process_memory(&dk_mid_sentinel), 0);

        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 3);
    }

    std::hint::black_box(&ws_env.wrapped_key.kem_ciphertext);
    std::hint::black_box(&file_env.wrapped_key.kem_ciphertext);
    for s in [
        &d_sentinel,
        &z_sentinel,
        &dk_head_sentinel,
        &dk_mid_sentinel,
        &x25519_sentinel,
        &wkek_sentinel,
        &dek_sentinel,
    ] {
        assert_eq!(count_sentinel_in_process_memory(s), 0);
    }
}
