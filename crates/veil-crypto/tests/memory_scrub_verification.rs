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

#[test]
fn scenario_8_ed25519_signing_and_packed_v3_page_budget_and_purge() {
    use veil_crypto::{
        Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
        derive_hybrid_public_key_from_packed_v3, ed25519_sign_with_packed_v3,
        ed25519_verifying_key_from_packed_v3,
    };

    let policy = MemoryLockPolicy::BestEffort;
    let single_page = SecretBuffer::zeroed(1, MemoryLockPolicy::NoLock)
        .unwrap()
        .allocated_bytes();

    // Standalone Ed25519SigningKey strict verification & purge.
    let sk = Ed25519SigningKey::generate(policy).unwrap();
    let vk = sk.verifying_key().unwrap();
    let msg = b"veil-v1-http-dpop\nPOST\n/v1/policies/ws_1/roles/revoke";
    let sig = sk.sign(msg).unwrap();
    assert!(vk.verify_strict(msg, &sig).is_ok());

    let mut tampered_msg = msg.to_vec();
    tampered_msg[0] ^= 0x01;
    assert!(matches!(
        vk.verify_strict(&tampered_msg, &sig),
        Err(CryptoError::InvalidSignature(_))
    ));

    // Reject weak small-order public key and malleable S >= L signature.
    assert!(matches!(
        Ed25519VerifyingKey::try_from_bytes([0u8; 32]),
        Err(CryptoError::InvalidPublicKey(_))
    ));
    let l_le: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut malleable = *sig.as_bytes();
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(malleable[32 + i]) + u16::from(l_le[i]) + carry;
        #[allow(clippy::cast_possible_truncation)]
        {
            malleable[32 + i] = (sum & 0xff) as u8;
        }
        carry = sum >> 8;
    }
    assert!(matches!(
        vk.verify_strict(msg, &Ed25519Signature::from_bytes(malleable)),
        Err(CryptoError::InvalidSignature(_))
    ));

    let registry = PurgeRegistry::new();
    let h_sk = registry.register_secret(sk);
    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 1);
    assert!(h_sk.is_purged());
    assert_eq!(
        h_sk.with_lock(|k| k.sign(msg)),
        Err(CryptoError::SecretPurged)
    );

    // Packed 128-byte Keystore v3 buffer occupies 1 OS page steady-state and <= 3 pages active.
    let mut packed = SecretBuffer::zeroed(PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy).unwrap();
    for (idx, b) in packed.as_mut_slice().iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *b = ((idx * 37) ^ 0x5A) as u8;
        }
    }
    assert_eq!(packed.allocated_bytes() / single_page, 1);

    let hybrid_pk = derive_hybrid_public_key_from_packed_v3(&packed).unwrap();
    let v3_vk = ed25519_verifying_key_from_packed_v3(&packed).unwrap();
    let wkek = veil_crypto::generate_symmetric_key(policy).unwrap();
    let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
        &wkek,
        "ws_s8_integ",
        "dev_s8_integ",
        1,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        &hybrid_pk,
    )
    .unwrap();
    drop(wkek);

    let unwrapped = ws_env
        .unwrap_hybrid_expected_from_packed_v3(&packed, "ws_s8_integ", "dev_s8_integ", 1, policy)
        .unwrap();
    assert!((packed.allocated_bytes() + unwrapped.allocated_bytes()) / single_page <= 3);

    let v3_sig = ed25519_sign_with_packed_v3(&packed, msg).unwrap();
    assert!(v3_vk.verify_strict(msg, &v3_sig).is_ok());

    let registry_v3 = PurgeRegistry::new();
    let h_packed = registry_v3.register_secret(packed);
    let h_unwrapped = registry_v3.register_secret(unwrapped);
    let report2 = registry_v3.on_app_termination();
    assert_eq!(report2.purged_targets, 2);
    assert!(h_packed.is_purged());
    assert!(h_unwrapped.is_purged());
    assert_eq!(
        h_packed.with_lock(|buf| ed25519_sign_with_packed_v3(buf, msg)),
        Err(CryptoError::SecretPurged)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_proc_mem_verifies_scenario_8_ed25519_signing_and_packed_v3_scrubbing() {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};

    use sha2::{Digest, Sha256, Sha512};
    use veil_crypto::{
        Ed25519SigningKey, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
        derive_hybrid_public_key_from_packed_v3, ed25519_sign_with_packed_v3,
        ed25519_verifying_key_from_packed_v3,
    };
    use zeroize::{Zeroize as _, Zeroizing};

    struct Masked32 {
        mask: u8,
        bytes: [u8; 32],
    }

    impl Masked32 {
        fn from_domain(domain: &[u8], mask: u8) -> Self {
            let digest: [u8; 32] = Sha256::digest(domain).into();
            Self::from_raw(&digest, mask)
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
    }

    #[inline(never)]
    fn scrub_test_stack() {
        let mut scratch = [0u8; 4096];
        scratch.zeroize();
        std::hint::black_box(&scratch);
    }

    #[inline(never)]
    fn derive_expanded_sentinels(seed_s: &Masked32) -> (Masked32, Masked32) {
        let res = {
            let mut seed = Zeroizing::new([0u8; 32]);
            for (dst, &m) in seed.iter_mut().zip(seed_s.bytes.iter()) {
                *dst = m ^ seed_s.mask;
            }
            let mut az: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(*seed).into());
            az[0] &= 0xf8;
            az[31] &= 0x7f;
            az[31] |= 0x40;
            (
                Masked32::from_raw(&az[..32], 0xB4),
                Masked32::from_raw(&az[32..], 0xC5),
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
                if valid >= 32 {
                    {
                        let slice = &read_buf.as_slice()[..valid];
                        let mut i = 0usize;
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

    let seed_sentinel = Masked32::from_domain(b"veil-integ-s8-ed25519-seed-v1", 0x41);
    let (scalar_sentinel, prefix_sentinel) = derive_expanded_sentinels(&seed_sentinel);
    let x25519_sentinel = Masked32::from_domain(b"veil-integ-s8-v3-x25519-v1", 0x42);
    let mlkem_d_sentinel = Masked32::from_domain(b"veil-integ-s8-v3-mlkem-d-v1", 0x43);
    let mlkem_reject_z_sentinel = Masked32::from_domain(b"veil-integ-s8-v3-mlkem-z-v1", 0x44);
    let v3_ed_sentinel = Masked32::from_domain(b"veil-integ-s8-v3-ed25519-v1", 0x45);
    let (v3_scalar_sentinel, v3_prefix_sentinel) = derive_expanded_sentinels(&v3_ed_sentinel);

    let msg = b"veil-v1-http-dpop\nPOST\n/v1/keys/rotate";
    let registry = PurgeRegistry::new();
    {
        let sk = Ed25519SigningKey::from_secret_buffer(seed_sentinel.to_secret(policy)).unwrap();
        let vk = sk.verifying_key().unwrap();
        let sig = sk.sign(msg).unwrap();
        assert!(vk.verify_strict(msg, &sig).is_ok());

        let mut packed = SecretBuffer::zeroed(PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy).unwrap();
        {
            let slice = packed.as_mut_slice();
            for (dst, &m) in slice[0..32].iter_mut().zip(x25519_sentinel.bytes.iter()) {
                *dst = m ^ x25519_sentinel.mask;
            }
            for (dst, &m) in slice[32..64].iter_mut().zip(mlkem_d_sentinel.bytes.iter()) {
                *dst = m ^ mlkem_d_sentinel.mask;
            }
            for (dst, &m) in slice[64..96]
                .iter_mut()
                .zip(mlkem_reject_z_sentinel.bytes.iter())
            {
                *dst = m ^ mlkem_reject_z_sentinel.mask;
            }
            for (dst, &m) in slice[96..128].iter_mut().zip(v3_ed_sentinel.bytes.iter()) {
                *dst = m ^ v3_ed_sentinel.mask;
            }
        }
        let _hpk = derive_hybrid_public_key_from_packed_v3(&packed).unwrap();
        let v3_vk = ed25519_verifying_key_from_packed_v3(&packed).unwrap();
        let v3_sig = ed25519_sign_with_packed_v3(&packed, msg).unwrap();
        assert!(v3_vk.verify_strict(msg, &v3_sig).is_ok());

        // Positive control for live pinned seeds; expanded SHA-512 scalars must already be scrubbed.
        assert!(count_sentinel_in_process_memory(&seed_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&x25519_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&mlkem_d_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&mlkem_reject_z_sentinel) >= 1);
        assert!(count_sentinel_in_process_memory(&v3_ed_sentinel) >= 1);
        assert_eq!(count_sentinel_in_process_memory(&scalar_sentinel), 0);
        assert_eq!(count_sentinel_in_process_memory(&prefix_sentinel), 0);
        assert_eq!(count_sentinel_in_process_memory(&v3_scalar_sentinel), 0);
        assert_eq!(count_sentinel_in_process_memory(&v3_prefix_sentinel), 0);

        let _h_sk = registry.register_secret(sk);
        let _h_packed = registry.register_secret(packed);
        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 2);
    }

    for s in [
        &seed_sentinel,
        &scalar_sentinel,
        &prefix_sentinel,
        &x25519_sentinel,
        &mlkem_d_sentinel,
        &mlkem_reject_z_sentinel,
        &v3_ed_sentinel,
        &v3_scalar_sentinel,
        &v3_prefix_sentinel,
    ] {
        assert_eq!(count_sentinel_in_process_memory(s), 0);
    }
}

#[test]
fn scenario_9_sealed_draft_scrubs_cleanly_under_purge_registry() {
    use veil_crypto::{
        DraftDeviceKeyPair, DraftEditorKind, DraftMetadata, DraftRecipientPublicKey, DraftScope,
        HybridClientKeyPair, SealedDraft,
    };

    let policy = MemoryLockPolicy::BestEffort;
    let kp = HybridClientKeyPair::generate(policy).unwrap();
    let registry = PurgeRegistry::new();
    let scope = DraftScope::new(
        "usr_draft_scrub",
        "dev_draft_scrub",
        "ws_draft_scrub",
        "res_draft_scrub",
    )
    .unwrap();
    let now = Utc::now();
    let plaintext = SecretBuffer::with_policy(
        b"confidential local draft content",
        MemoryLockPolicy::NoLock,
    )
    .unwrap();
    let metadata = DraftMetadata::for_plaintext(
        "/Projects/Confidential/Budget.xlsx",
        "Budget.xlsx",
        DraftEditorKind::RichOffice,
        Some("blob_base_99".to_owned()),
        5,
        2,
        now,
        &plaintext,
    )
    .unwrap();

    let draft = SealedDraft::seal(
        &scope,
        &metadata,
        &plaintext,
        DraftRecipientPublicKey::Hybrid(kp.public_key()),
        CipherSuite::ChaCha20Poly1305,
        now,
        policy,
        &registry,
    )
    .unwrap();
    let wire = draft.to_bytes().unwrap();
    let decoded = SealedDraft::from_bytes(&wire).unwrap();
    let opened = decoded
        .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), plaintext.as_slice());
    assert_eq!(opened.metadata, metadata);

    let h_kp = registry.register_secret(kp);
    let h_opened = registry.register_secret(opened);
    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 2);
    assert!(h_kp.is_purged());
    assert!(h_opened.is_purged());
    assert_eq!(
        h_opened.with_lock(|d| d.plaintext.try_as_slice().map(<[u8]>::len)),
        Err(CryptoError::SecretPurged)
    );

    // Keystore v3 packed 128-byte SecretBuffer zero-copy open & purge verification.
    let mut packed_v3 =
        SecretBuffer::zeroed(veil_crypto::PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy).unwrap();
    for (idx, b) in packed_v3.as_mut_slice().iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *b = ((idx * 41) ^ 0x3C) as u8;
        }
    }
    let v3_pk = veil_crypto::derive_hybrid_public_key_from_packed_v3(&packed_v3).unwrap();
    let v3_draft = SealedDraft::seal(
        &scope,
        &metadata,
        &plaintext,
        DraftRecipientPublicKey::Hybrid(&v3_pk),
        CipherSuite::Aes256Gcm,
        now,
        policy,
        &registry,
    )
    .unwrap();
    let v3_opened = v3_draft
        .open(
            &scope,
            DraftDeviceKeyPair::HybridPackedV3(&packed_v3),
            &registry,
        )
        .unwrap();
    assert_eq!(v3_opened.plaintext.as_slice(), plaintext.as_slice());
    assert_eq!(v3_opened.metadata, metadata);

    let reg_v3 = PurgeRegistry::new();
    let h_packed = reg_v3.register_secret(packed_v3);
    let h_v3_opened = reg_v3.register_secret(v3_opened);
    assert_eq!(reg_v3.on_file_close().purged_targets, 2);
    assert!(h_packed.is_purged());
    assert!(h_v3_opened.is_purged());
    assert_eq!(
        h_packed.with_lock(|buf| v3_draft
            .open(&scope, DraftDeviceKeyPair::HybridPackedV3(buf), &reg_v3)
            .map(|_| ())),
        Err(CryptoError::SecretPurged)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_proc_mem_scan_proves_zero_residual_sealed_draft_sentinels_after_close_and_drop() {
    use std::fs::{self, File};
    use std::io::{Read as _, Seek as _, SeekFrom};

    use sha2::{Digest as _, Sha256};
    use veil_crypto::{
        DraftDeviceKeyPair, DraftEditorKind, DraftMetadata, DraftRecipientPublicKey, DraftScope,
        HybridClientKeyPair, MlKem768SecretSeed, SealedDraft, X25519SecretKey,
        unwrap_key_hybrid_with_policy,
    };
    use zeroize::Zeroize as _;

    struct MaskedPattern {
        mask: u8,
        bytes: Vec<u8>,
    }

    impl MaskedPattern {
        fn binary_32(domain: &[u8], mask: u8) -> Self {
            let digest: [u8; 32] = Sha256::digest(domain).into();
            Self {
                mask,
                bytes: digest.iter().map(|&b| b ^ mask).collect(),
            }
        }

        fn from_raw(raw: &[u8], mask: u8) -> Self {
            Self {
                mask,
                bytes: raw.iter().map(|&b| b ^ mask).collect(),
            }
        }

        fn ascii_token(domain: &[u8], prefix: &str, suffix: &str, mask: u8) -> Self {
            let digest: [u8; 32] = Sha256::digest(domain).into();
            let hex_part = hex::encode(&digest[..16]);
            let bytes = prefix
                .bytes()
                .chain(hex_part.bytes())
                .chain(suffix.bytes())
                .map(|b| b ^ mask)
                .collect();
            Self { mask, bytes }
        }

        fn to_secret(&self, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf = SecretBuffer::zeroed(self.bytes.len(), policy).unwrap();
            for (dst, &m) in buf.as_mut_slice().iter_mut().zip(self.bytes.iter()) {
                *dst = m ^ self.mask;
            }
            buf
        }

        fn to_tiled_secret(&self, total_len: usize, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf = SecretBuffer::zeroed(total_len, policy).unwrap();
            let n = self.bytes.len();
            for (idx, dst) in buf.as_mut_slice().iter_mut().enumerate() {
                *dst = self.bytes[idx % n] ^ self.mask;
            }
            buf
        }

        fn to_pair_secret(first: &Self, second: &Self, policy: MemoryLockPolicy) -> SecretBuffer {
            let mut buf =
                SecretBuffer::zeroed(first.bytes.len() + second.bytes.len(), policy).unwrap();
            let slice = buf.as_mut_slice();
            for (dst, &m) in slice[..first.bytes.len()]
                .iter_mut()
                .zip(first.bytes.iter())
            {
                *dst = m ^ first.mask;
            }
            for (dst, &m) in slice[first.bytes.len()..]
                .iter_mut()
                .zip(second.bytes.iter())
            {
                *dst = m ^ second.mask;
            }
            buf
        }

        fn materialize_string(&self) -> String {
            let bytes: Vec<u8> = self.bytes.iter().map(|&m| m ^ self.mask).collect();
            String::from_utf8(bytes).unwrap()
        }
    }

    fn count_pattern_in_process_memory(needle: &MaskedPattern) -> usize {
        let n = needle.bytes.len();
        assert!(n >= 2);
        let stack_anchor: u8 = 0;
        let current_stack_addr = core::ptr::from_ref(&stack_anchor) as usize;
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mut mem = File::open("/proc/self/mem").unwrap();
        let mut read_buf =
            SecretBuffer::zeroed(64 * 1024 + n, MemoryLockPolicy::BestEffort).unwrap();
        let self_start = read_buf.as_slice().as_ptr() as usize;
        let self_end = self_start + read_buf.len();
        let first = needle.bytes[0] ^ needle.mask;
        let last = needle.bytes[n - 1] ^ needle.mask;
        let mut total_hits = 0usize;

        let mut scan_range = |start: usize, end: usize| {
            let mut pos = start;
            let mut carry = 0usize;
            while pos < end {
                let to_read = (end - pos).min(64 * 1024);
                if mem.seek(SeekFrom::Start(pos as u64)).is_err() {
                    break;
                }
                let Ok(read_n) = mem.read(&mut read_buf.as_mut_slice()[carry..carry + to_read])
                else {
                    carry = 0;
                    pos = pos.saturating_add(4096);
                    continue;
                };
                if read_n == 0 {
                    break;
                }
                let valid = carry + read_n;
                {
                    let slice = &read_buf.as_slice()[..valid];
                    if valid >= n {
                        let mut i = 0usize;
                        while i <= valid - n {
                            if slice[i] == first && slice[i + n - 1] == last {
                                let matched = (1..n - 1)
                                    .all(|j| (slice[i + j] ^ needle.mask) == needle.bytes[j]);
                                if matched {
                                    total_hits += 1;
                                    i += n;
                                    continue;
                                }
                            }
                            i += 1;
                        }
                    }
                }
                let overlap = n - 1;
                if valid > overlap {
                    read_buf
                        .as_mut_slice()
                        .copy_within(valid - overlap..valid, 0);
                    carry = overlap;
                } else {
                    carry = valid;
                }
                read_buf.as_mut_slice()[carry..].zeroize();
                pos = pos.saturating_add(read_n);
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

    let d_sentinel = MaskedPattern::binary_32(b"veil-integ-draft-mlkem-d-v1", 0x31);
    let z_sentinel = MaskedPattern::binary_32(b"veil-integ-draft-mlkem-z-v1", 0x42);
    let x25519_sentinel = MaskedPattern::binary_32(b"veil-integ-draft-x25519-sk-v1", 0x53);
    let pt_sentinel = MaskedPattern::binary_32(b"veil-integ-draft-plaintext-v1", 0x64);
    let fname_sentinel =
        MaskedPattern::ascii_token(b"veil-integ-draft-fname-v1", "draft_file_", ".md", 0x75);
    let vpath_sentinel = MaskedPattern::ascii_token(
        b"veil-integ-draft-vpath-v1",
        "/Private/Notes/draft_",
        ".md",
        0x86,
    );

    let scope = DraftScope::new(
        "usr_proc_draft",
        "dev_proc_draft",
        "ws_proc_draft",
        "res_proc_draft",
    )
    .unwrap();
    let now = Utc::now();

    let (wire_bytes, dek_sentinel) = {
        let seal_registry = PurgeRegistry::new();
        let seed_buf = MaskedPattern::to_pair_secret(&d_sentinel, &z_sentinel, policy);
        let x25519_buf = x25519_sentinel.to_secret(policy);
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf).unwrap(),
            MlKem768SecretSeed::from_secret_buffer(seed_buf).unwrap(),
        )
        .unwrap();
        let pt = pt_sentinel.to_tiled_secret(32 * 1024, MemoryLockPolicy::NoLock);
        let meta = DraftMetadata::for_plaintext(
            vpath_sentinel.materialize_string(),
            fname_sentinel.materialize_string(),
            DraftEditorKind::MarkdownWiki,
            Some("blob_proc_01".to_owned()),
            2,
            1,
            now,
            &pt,
        )
        .unwrap();
        let sealed = SealedDraft::seal(
            &scope,
            &meta,
            &pt,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            now,
            policy,
            &seal_registry,
        )
        .unwrap();
        let dek_sentinel = {
            let dek_raw = unwrap_key_hybrid_with_policy(
                sealed.wrapped_dek(),
                &kp,
                &sealed.dek_wrap_aad(),
                policy,
            )
            .unwrap();
            MaskedPattern::from_raw(dek_raw.as_slice(), 0x97)
        };
        (sealed.to_bytes().unwrap(), dek_sentinel)
    };

    // Post-seal: 0 residual bytes of plaintext, metadata, private keys, or random DEK.
    for s in [
        &d_sentinel,
        &z_sentinel,
        &x25519_sentinel,
        &pt_sentinel,
        &fname_sentinel,
        &vpath_sentinel,
        &dek_sentinel,
    ] {
        assert_eq!(count_pattern_in_process_memory(s), 0);
    }

    let registry = PurgeRegistry::new();
    {
        let seed_buf = MaskedPattern::to_pair_secret(&d_sentinel, &z_sentinel, policy);
        let x25519_buf = x25519_sentinel.to_secret(policy);
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf).unwrap(),
            MlKem768SecretSeed::from_secret_buffer(seed_buf).unwrap(),
        )
        .unwrap();
        let decoded = SealedDraft::from_bytes(&wire_bytes).unwrap();
        let opened = decoded
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
            .unwrap();

        let _h_kp = registry.register_secret(kp);
        let _h_opened = registry.register_secret(opened);

        // Positive controls while open; ephemeral DEK must already be scrubbed!
        assert!(count_pattern_in_process_memory(&d_sentinel) >= 1);
        assert!(count_pattern_in_process_memory(&z_sentinel) >= 1);
        assert!(count_pattern_in_process_memory(&x25519_sentinel) >= 1);
        assert!(count_pattern_in_process_memory(&pt_sentinel) >= 1);
        assert!(count_pattern_in_process_memory(&fname_sentinel) >= 1);
        assert!(count_pattern_in_process_memory(&vpath_sentinel) >= 1);
        assert_eq!(count_pattern_in_process_memory(&dek_sentinel), 0);

        let report = registry.on_file_close();
        assert_eq!(report.purged_targets, 2);
    }

    std::hint::black_box(&wire_bytes);
    for s in [
        &d_sentinel,
        &z_sentinel,
        &x25519_sentinel,
        &pt_sentinel,
        &fname_sentinel,
        &vpath_sentinel,
        &dek_sentinel,
    ] {
        assert_eq!(count_pattern_in_process_memory(s), 0);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn adr005_story3_rsk_with_lock_and_recovery_purge_lifecycle() {
    use veil_crypto::{
        Ed25519SigningKey, EnvelopeScope, HybridClientKeyPair, KeyWrapAlgorithm,
        UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
        UnsignedWorkspaceAuthorityStatement, WkekWrapPosture, WorkspaceAuthorityMember,
        WorkspaceAuthorityRole, WrapOptions, compute_wkek_key_commitment,
        decode_recovery_key_bech32m, derive_recovery_ed25519_key, encode_recovery_key_bech32m,
        generate_recovery_key, generate_symmetric_key, sign_device_roster_statement,
        sign_wkek_epoch_commitment, sign_workspace_authority_statement,
        unwrap_key_hybrid_with_policy, verify_device_roster_statement,
        verify_wkek_epoch_commitment, verify_workspace_authority_statement,
        wrap_key_hybrid_with_options,
    };

    let policy = MemoryLockPolicy::BestEffort;
    let single_page = SecretBuffer::zeroed(1, policy).unwrap().allocated_bytes();

    // 1. Recovery Key -> Bech32m -> swap-pinned SecretBuffer -> ephemeral RSK_u (1 OS page)
    let rk = generate_recovery_key(policy).unwrap();
    assert_eq!(rk.allocated_bytes(), single_page);
    let encoded_rk = encode_recovery_key_bech32m(&rk).unwrap();
    let decoded_rk = decode_recovery_key_bech32m(&encoded_rk, policy).unwrap();
    assert_eq!(decoded_rk.allocated_bytes(), single_page);

    let rsk = derive_recovery_ed25519_key(&decoded_rk, "usr_scrub_s3", policy).unwrap();
    assert_eq!(rsk.allocated_bytes(), single_page);
    let rpk = rsk.verifying_key().unwrap();

    // 2. Sign DeviceRosterStatement, WorkspaceAuthorityStatement, and WkekEpochCommitment
    let roster = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_scrub_s3".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_700_000_000,
            entries: vec![],
        },
        &rsk,
    )
    .unwrap();
    verify_device_roster_statement(&roster).unwrap();

    let auth = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_scrub_s3".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_scrub_s3".to_owned(),
            issued_at: 1_700_000_001,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_scrub_s3".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rpk.as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();
    let auth_hash = verify_workspace_authority_statement(&auth).unwrap();

    let wkek = generate_symmetric_key(policy).unwrap();
    assert_eq!(wkek.allocated_bytes(), single_page);
    let wkc = compute_wkek_key_commitment(
        &wkek,
        "ws_scrub_s3",
        1,
        &[0u8; 32],
        1,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &[0x44u8; 32],
    )
    .unwrap();
    let commit = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_scrub_s3".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x44u8; 32],
            wkek_key_commitment: wkc,
            issued_at: 1_700_000_002,
            signer_user_id: "usr_scrub_s3".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        },
        &rsk,
    )
    .unwrap();
    verify_wkek_epoch_commitment(&commit, &rpk).unwrap();
    commit.verify_wkek_key_commitment(&wkek).unwrap();

    // 3. Optional EnvelopeScope::IdentityRoot transfer keeps <= 3 simultaneous pinned pages
    let recipient = HybridClientKeyPair::generate(policy).unwrap();
    let wrapped_rsk = wrap_key_hybrid_with_options(
        rsk.seed_buffer(),
        recipient.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::IdentityRoot,
            key_version: 1,
            aad: b"veil:s3:rsk-transfer",
            lock_policy: Some(policy),
        },
    )
    .unwrap();
    let transferred_seed =
        unwrap_key_hybrid_with_policy(&wrapped_rsk, &recipient, b"veil:s3:rsk-transfer", policy)
            .unwrap();
    let transferred_rsk = Ed25519SigningKey::from_secret_buffer(transferred_seed).unwrap();
    assert_eq!(transferred_rsk.verifying_key().unwrap(), rpk);

    // 4. Unified PurgeRegistry teardown enforces fail-closed SecretPurged across all Story 3 handles
    let registry = PurgeRegistry::new();
    let h_recovery_key = registry.register_secret(decoded_rk);
    let h_rsk = registry.register_secret(rsk);
    let h_wkek = registry.register_secret(wkek);
    let h_transferred_root = registry.register_secret(transferred_rsk);

    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 4);
    assert!(h_recovery_key.is_purged());
    assert!(h_rsk.is_purged());
    assert!(h_wkek.is_purged());
    assert!(h_transferred_root.is_purged());

    h_recovery_key.with_lock(|buf| {
        assert_eq!(
            encode_recovery_key_bech32m(buf),
            Err(CryptoError::SecretPurged)
        );
        assert_eq!(buf.with_lock(|_| Ok(())), Err(CryptoError::SecretPurged));
    });
    h_rsk.with_lock(|k| {
        assert_eq!(k.with_seed_lock(|_| Ok(())), Err(CryptoError::SecretPurged));
        assert_eq!(k.sign(b"after-purge"), Err(CryptoError::SecretPurged));
    });
    h_wkek.with_lock(|w| {
        assert_eq!(
            commit.verify_wkek_key_commitment(w),
            Err(CryptoError::SecretPurged)
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_proc_mem_scan_proves_zero_residual_story3_rsk_recovery_and_wkek_sentinels() {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};

    use sha2::{Digest, Sha256};
    use veil_crypto::{
        UnsignedDeviceRosterStatement, WkekWrapPosture, compute_wkek_key_commitment,
        decode_recovery_key_bech32m, derive_recovery_ed25519_key, encode_recovery_key_bech32m,
        sign_device_roster_statement, verify_device_roster_statement, verify_wkek_key_commitment,
    };
    use zeroize::Zeroize as _;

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
    }

    fn count_sentinel(needle: &Masked32) -> usize {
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

    let _guard = PROC_MEM_SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let policy = MemoryLockPolicy::BestEffort;
    let rk_sentinel = Masked32::from_domain(b"veil-story3-recovery-key-sentinel-v1", 0x5B);
    let wkek_sentinel = Masked32::from_domain(b"veil-story3-wkek-commitment-sentinel-v1", 0xA3);

    let (rsk_seed_sentinel, signed_roster, commitment_digest) = {
        let rk = rk_sentinel.to_secret(policy);
        let bech32m = encode_recovery_key_bech32m(&rk).unwrap();
        let decoded_rk = decode_recovery_key_bech32m(&bech32m, policy).unwrap();
        let rsk = derive_recovery_ed25519_key(&decoded_rk, "usr_s3_scan", policy).unwrap();
        let seed_sentinel = rsk
            .with_seed_lock(|seed| Ok(Masked32::from_raw(seed, 0xC7)))
            .unwrap();
        let wkek = wkek_sentinel.to_secret(policy);

        // Positive control: live secrets MUST be observable by the procfs scanner
        assert!(count_sentinel(&rk_sentinel) >= 1);
        assert!(count_sentinel(&seed_sentinel) >= 1);
        assert!(count_sentinel(&wkek_sentinel) >= 1);

        let roster = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_s3_scan".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_000_000,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        let wkc = compute_wkek_key_commitment(
            &wkek,
            "ws_s3_scan",
            1,
            &[0u8; 32],
            1,
            &[0x11; 32],
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &[0x22; 32],
        )
        .unwrap();
        verify_wkek_key_commitment(
            &wkek,
            "ws_s3_scan",
            1,
            &[0u8; 32],
            1,
            &[0x11; 32],
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &[0x22; 32],
            &wkc,
        )
        .unwrap();

        (seed_sentinel, roster, wkc)
    };

    // Public outputs stay alive and valid while zero secret bytes remain in process memory
    verify_device_roster_statement(&signed_roster).unwrap();
    std::hint::black_box(&commitment_digest);

    assert_eq!(count_sentinel(&rk_sentinel), 0);
    assert_eq!(count_sentinel(&rsk_seed_sentinel), 0);
    assert_eq!(count_sentinel(&wkek_sentinel), 0);
}
