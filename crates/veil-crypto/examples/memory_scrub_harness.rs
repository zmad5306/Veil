//! Automated memory-scrubbing verification harness for `veil-crypto` (Issue #9, HLR §7).
//!
//! Exercises full zero-knowledge cryptographic lifecycles using unique XOR-masked sentinel
//! patterns (so raw sentinel bytes never reside in `.rodata` or scanner buffers):
//! 1. Argon2id master key derivation & X25519 client keypair derivation
//! 2. Hierarchical key envelope wrap/unwrap (`WorkspaceKeyEnvelope`, `WorkspaceFileKeyEnvelope`,
//!    `FileKeyEnvelope`) -> zero-copy `PayloadKey` -> `SealedBlob` (AES-256-GCM & ChaCha20-Poly1305)
//!    decrypt -> `PurgeRegistry::on_file_close()` -> drop
//! 3. Streaming AEAD (`encrypt_stream`, `rotate_stream`, `ChunkEncryptor`, `ChunkDecryptor`)
//! 4. Tamper/authentication-failure path scrubbing across multi-chunk decryption
//! 5. `SignalPurgeGuard` and `TerminationPurgeGuard` RAII teardown
//!
//! On Linux, inspects writable process memory (`/proc/self/maps` + `/proc/self/mem`) to verify:
//! - Positive control: live sentinels ARE detectable while the session is open.
//! - Negative assertion: ZERO residual sentinel bytes remain across heap/anonymous/data memory
//!   after purge and drop.
//! - Calibration (`--self-test-detect-leak`): intentionally unzeroized heap bytes trigger a
//!   non-zero leak failure (exit code 2), proving zero false negatives.

use std::io::Cursor;
use std::process::ExitCode;

use chrono::Utc;
use fips203::ml_kem_768;
use fips203::traits::{KeyGen as _, SerDes as _};
use sha2::{Digest, Sha256, Sha512};
use veil_crypto::{
    BlobNamingKey, ChunkDecryptor, ChunkEncryptor, CipherSuite, ClientKeyPair, CryptoError,
    DocumentMetadata, DraftDeviceKeyPair, DraftEditorKind, DraftMetadata, DraftRecipientPublicKey,
    DraftScope, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    EncryptedWorkspaceManifest, FileKeyEnvelope, HEADER_LEN, HybridClientKeyPair, KEY_LEN,
    KdfParams, KeyWrapAlgorithm, MemoryLockPolicy, MlKem768SecretSeed, OpaqueBlobName,
    PACKED_V3_KEYSTORE_PLAINTEXT_LEN, PayloadKey, PurgeReason, PurgeRegistry, SealedBlob,
    SealedDraft, SecretBuffer, SignalPurgeGuard, WorkspaceFileKeyEnvelope, WorkspaceId,
    WorkspaceKeyEnvelope, WorkspaceManifest, WorkspaceWrappedDek, WrappedWorkspaceKeyLink,
    X25519SecretKey, ZeroizingPlaintext, decrypt_bytes, derive_hybrid_public_key_from_packed_v3,
    ed25519_sign_with_packed_v3, ed25519_verifying_key_from_packed_v3, encrypt_bytes_chunked,
    encrypt_stream, record_termination_signal, resolve_workspace_key_version, rotate_stream,
    unwrap_key_hybrid_with_policy,
};
use zeroize::{Zeroize as _, Zeroizing};

const EXIT_OK: u8 = 0;
const EXIT_HARNESS_ERROR: u8 = 1;
const EXIT_RESIDUAL_SENTINEL: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    /// Full native Linux verification: strict `mlock` checks + `/proc/self/mem` positive control
    /// and post-purge zero-residual sentinel assertions.
    FullScan,
    /// Full lifecycle verification tailored for Valgrind `memcheck` (zero memory errors,
    /// zero uninitialized reads, zero secret allocation leaks).
    Valgrind,
    /// Calibration negative test: allocates an unzeroized heap sentinel and asserts the
    /// `/proc/self/mem` scanner detects it and returns exit code `2`.
    SelfTestDetectLeak,
}

/// Sentinel pattern stored strictly in XOR-masked form so the raw secret bytes never
/// materialize in `.rodata` or in the scanner's search buffers.
struct MaskedSentinel {
    label: &'static str,
    mask: u8,
    masked: Vec<u8>,
}

impl MaskedSentinel {
    /// Derives a unique 32-byte binary sentinel from `domain` via SHA-256 and stores it
    /// exclusively XOR-masked with `mask`.
    fn binary_32(label: &'static str, domain: &[u8], mask: u8) -> Self {
        let digest: [u8; 32] = Sha256::digest(domain).into();
        let masked = digest.iter().map(|&b| b ^ mask).collect();
        Self {
            label,
            mask,
            masked,
        }
    }

    /// Stores an arbitrary slice strictly in XOR-masked form (e.g. deterministic ML-KEM-768
    /// `DecapsKey` slices derived once from `(d, z)` and immediately scrubbed).
    fn from_raw_masked(label: &'static str, raw: &[u8], mask: u8) -> Self {
        let masked = raw.iter().map(|&b| b ^ mask).collect();
        Self {
            label,
            mask,
            masked,
        }
    }

    /// Derives a unique ASCII token (`prefix` + 32 lowercase hex chars + `suffix`) and stores
    /// it exclusively XOR-masked with `mask`.
    fn ascii_token(
        label: &'static str,
        domain: &[u8],
        prefix: &str,
        suffix: &str,
        mask: u8,
    ) -> Self {
        let digest: [u8; 32] = Sha256::digest(domain).into();
        let hex_part = hex::encode(&digest[..16]);
        let mut masked = Vec::with_capacity(prefix.len() + hex_part.len() + suffix.len());
        for b in prefix.bytes().chain(hex_part.bytes()).chain(suffix.bytes()) {
            masked.push(b ^ mask);
        }
        Self {
            label,
            mask,
            masked,
        }
    }

    /// Materializes the unmasked sentinel directly into a page-pinned [`SecretBuffer`].
    fn materialize_secret(&self, policy: MemoryLockPolicy) -> Result<SecretBuffer, String> {
        let mut buf = SecretBuffer::zeroed(self.masked.len(), policy)
            .map_err(|e| format!("failed to allocate SecretBuffer for {}: {e}", self.label))?;
        for (dst, &m) in buf.as_mut_slice().iter_mut().zip(self.masked.iter()) {
            *dst = m ^ self.mask;
        }
        Ok(buf)
    }

    /// Materializes two concatenated sentinels (`first || second`, e.g. FIPS 203 `d || z`)
    /// directly into a single page-pinned [`SecretBuffer`].
    fn materialize_pair_secret(
        first: &Self,
        second: &Self,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, String> {
        let total_len = first.masked.len() + second.masked.len();
        let mut buf = SecretBuffer::zeroed(total_len, policy).map_err(|e| {
            format!(
                "failed to allocate {total_len}-byte SecretBuffer for {}+{}: {e}",
                first.label, second.label
            )
        })?;
        let slice = buf.as_mut_slice();
        for (dst, &m) in slice[..first.masked.len()]
            .iter_mut()
            .zip(first.masked.iter())
        {
            *dst = m ^ first.mask;
        }
        for (dst, &m) in slice[first.masked.len()..]
            .iter_mut()
            .zip(second.masked.iter())
        {
            *dst = m ^ second.mask;
        }
        Ok(buf)
    }

    /// Materializes a tiled multi-chunk payload of `total_len` bytes directly inside a
    /// page-pinned [`SecretBuffer`] so plaintext never enters an unpinned `Vec<u8>`.
    fn materialize_tiled_secret(
        &self,
        total_len: usize,
        policy: MemoryLockPolicy,
    ) -> Result<SecretBuffer, String> {
        let mut buf = SecretBuffer::zeroed(total_len, policy).map_err(|e| {
            format!(
                "failed to allocate {total_len}-byte SecretBuffer for {}: {e}",
                self.label
            )
        })?;
        let n = self.masked.len();
        if n == 0 {
            return Ok(buf);
        }
        for (idx, dst) in buf.as_mut_slice().iter_mut().enumerate() {
            *dst = self.masked[idx % n] ^ self.mask;
        }
        Ok(buf)
    }

    /// Materializes an ASCII sentinel into a `String` intended to be immediately moved
    /// into a zeroizing [`DocumentMetadata`] manifest.
    fn materialize_string(&self) -> Result<String, String> {
        let mut bytes = Vec::with_capacity(self.masked.len());
        for &m in &self.masked {
            bytes.push(m ^ self.mask);
        }
        String::from_utf8(bytes).map_err(|e| format!("non-UTF-8 sentinel for {}: {e}", self.label))
    }
}

#[cfg(target_os = "linux")]
mod linux_mem_scan {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};

    use veil_crypto::{MemoryLockPolicy, SecretBuffer};

    use super::MaskedSentinel;

    /// Read chunk size for scanning `/proc/self/mem` (64 KiB).
    const SCAN_CHUNK_SIZE: usize = 64 * 1024;

    #[derive(Debug, Clone)]
    struct MemoryRegion {
        start: usize,
        end: usize,
    }

    #[derive(Debug)]
    pub(super) struct ScanReport {
        pub(super) regions_scanned: usize,
        pub(super) bytes_scanned: u64,
        pub(super) hits: Vec<(&'static str, usize)>,
    }

    fn parse_writable_regions() -> Result<Vec<MemoryRegion>, String> {
        let stack_anchor: u8 = 0;
        let current_stack_addr = core::ptr::from_ref(&stack_anchor) as usize;
        let maps = fs::read_to_string("/proc/self/maps")
            .map_err(|e| format!("failed to read /proc/self/maps: {e}"))?;
        let mut regions = Vec::new();

        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else {
                continue;
            };
            let Some(perms) = parts.next() else {
                continue;
            };
            // Skip offset, dev, inode.
            let _offset = parts.next();
            let _dev = parts.next();
            let _inode = parts.next();
            let pathname = parts.next().unwrap_or("");

            // Only readable, writable private mappings (`rw-p`).
            if !perms.starts_with("rw") || !perms.ends_with('p') {
                continue;
            }
            // Skip kernel special mappings and the active execution stack.
            if matches!(pathname, "[stack]" | "[vvar]" | "[vdso]" | "[vsyscall]") {
                continue;
            }
            // Scan heap, anonymous mappings (including glibc mmap arenas & LockedBuffer pages),
            // and writable data/bss segments.
            let Some((start_hex, end_hex)) = range.split_once('-') else {
                continue;
            };
            let Ok(start) = usize::from_str_radix(start_hex, 16) else {
                continue;
            };
            let Ok(end) = usize::from_str_radix(end_hex, 16) else {
                continue;
            };
            if end <= start || (start <= current_stack_addr && current_stack_addr < end) {
                continue;
            }
            regions.push(MemoryRegion { start, end });
        }

        Ok(regions)
    }

    fn count_masked_matches(haystack: &[u8], sentinel: &MaskedSentinel) -> usize {
        let nlen = sentinel.masked.len();
        if nlen == 0 || haystack.len() < nlen {
            return 0;
        }
        let first_expected = sentinel.masked[0] ^ sentinel.mask;
        let last_idx = nlen - 1;
        let last_expected = sentinel.masked[last_idx] ^ sentinel.mask;

        let mut count = 0usize;
        let limit = haystack.len() - nlen;
        let mut i = 0usize;
        while i <= limit {
            if haystack[i] == first_expected && haystack[i + last_idx] == last_expected {
                let mut matched = true;
                for j in 1..last_idx {
                    if (haystack[i + j] ^ sentinel.mask) != sentinel.masked[j] {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    count += 1;
                    i += nlen;
                    continue;
                }
            }
            i += 1;
        }
        count
    }

    fn scan_subrange(
        mem: &mut File,
        start: usize,
        end: usize,
        read_buf: &mut SecretBuffer,
        sentinels: &[&MaskedSentinel],
        max_sentinel_len: usize,
        hits: &mut [usize],
    ) -> u64 {
        let overlap = max_sentinel_len.saturating_sub(1);
        let mut pos = start;
        let mut scanned = 0u64;
        let mut carry = 0usize;

        while pos < end {
            let chunk_cap = read_buf.len().saturating_sub(carry);
            if chunk_cap == 0 {
                break;
            }
            let to_read = (end - pos).min(chunk_cap);
            let Ok(pos_u64) = u64::try_from(pos) else {
                break;
            };
            if mem.seek(SeekFrom::Start(pos_u64)).is_err() {
                break;
            }
            let slice = read_buf.as_mut_slice();
            let Ok(n) = mem.read(&mut slice[carry..carry + to_read]) else {
                // Mapping may have guard pages or become unreadable mid-scan; skip cleanly.
                carry = 0;
                pos = pos.saturating_add(4096);
                continue;
            };
            if n == 0 {
                break;
            }
            scanned = scanned.saturating_add(u64::try_from(n).unwrap_or(0));

            let valid_len = carry + n;
            {
                let window = &read_buf.as_slice()[..valid_len];
                for (idx, sentinel) in sentinels.iter().enumerate() {
                    hits[idx] = hits[idx].saturating_add(count_masked_matches(window, sentinel));
                }
            }

            // Preserve overlap tail across contiguous reads to detect boundary-straddling sentinels.
            if overlap > 0 && valid_len > overlap {
                let tail_start = valid_len - overlap;
                read_buf
                    .as_mut_slice()
                    .copy_within(tail_start..valid_len, 0);
                carry = overlap;
            } else {
                carry = valid_len.min(overlap);
            }
            pos = pos.saturating_add(n);
        }

        // Scrub the scan scratch buffer before moving to the next region.
        read_buf.as_mut_slice().fill(0);
        scanned
    }

    /// Scans all writable heap, anonymous, and data regions of the current process via
    /// `/proc/self/maps` + `/proc/self/mem`, using a page-pinned [`SecretBuffer`] scratch
    /// window that is excluded from its own scan and zeroized on return.
    pub(super) fn scan_process_memory(sentinels: &[&MaskedSentinel]) -> Result<ScanReport, String> {
        let max_sentinel_len = sentinels.iter().map(|s| s.masked.len()).max().unwrap_or(0);
        let buf_len = SCAN_CHUNK_SIZE + max_sentinel_len;
        let mut read_buf = SecretBuffer::zeroed(buf_len, MemoryLockPolicy::NoLock)
            .map_err(|e| format!("failed to allocate scanner SecretBuffer: {e}"))?;

        let self_start = read_buf.as_slice().as_ptr() as usize;
        let self_end = self_start.saturating_add(read_buf.allocated_bytes());

        let regions = parse_writable_regions()?;
        let mut mem = File::open("/proc/self/mem")
            .map_err(|e| format!("failed to open /proc/self/mem: {e}"))?;

        let mut hit_counts = vec![0usize; sentinels.len()];
        let mut bytes_scanned = 0u64;
        let mut regions_scanned = 0usize;

        for region in &regions {
            regions_scanned += 1;
            // Exclude the scanner's own scratch buffer so live reads cannot self-match.
            if region.end <= self_start || region.start >= self_end {
                bytes_scanned = bytes_scanned.saturating_add(scan_subrange(
                    &mut mem,
                    region.start,
                    region.end,
                    &mut read_buf,
                    sentinels,
                    max_sentinel_len,
                    &mut hit_counts,
                ));
            } else {
                if region.start < self_start {
                    bytes_scanned = bytes_scanned.saturating_add(scan_subrange(
                        &mut mem,
                        region.start,
                        self_start,
                        &mut read_buf,
                        sentinels,
                        max_sentinel_len,
                        &mut hit_counts,
                    ));
                }
                if self_end < region.end {
                    bytes_scanned = bytes_scanned.saturating_add(scan_subrange(
                        &mut mem,
                        self_end,
                        region.end,
                        &mut read_buf,
                        sentinels,
                        max_sentinel_len,
                        &mut hit_counts,
                    ));
                }
            }
        }

        read_buf.purge();

        let hits = sentinels
            .iter()
            .zip(hit_counts)
            .map(|(s, count)| (s.label, count))
            .collect();

        Ok(ScanReport {
            regions_scanned,
            bytes_scanned,
            hits,
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod linux_mem_scan {
    use super::MaskedSentinel;

    #[derive(Debug)]
    pub(super) struct ScanReport {
        pub(super) regions_scanned: usize,
        pub(super) bytes_scanned: u64,
        pub(super) hits: Vec<(&'static str, usize)>,
    }

    pub(super) fn scan_process_memory(
        _sentinels: &[&MaskedSentinel],
    ) -> Result<ScanReport, String> {
        Err("Linux /proc/self/mem inspection is only supported on Linux".to_owned())
    }
}

enum VerificationFailure {
    HarnessError(String),
    ResidualSentinel(String),
}

impl From<String> for VerificationFailure {
    fn from(value: String) -> Self {
        Self::HarnessError(value)
    }
}

fn assert_positive_control(
    stage: &str,
    sentinels: &[&MaskedSentinel],
) -> Result<(), VerificationFailure> {
    let report = linux_mem_scan::scan_process_memory(sentinels)?;
    let mut missing = Vec::new();
    for (label, count) in &report.hits {
        if *count == 0 {
            missing.push(*label);
        }
    }
    if !missing.is_empty() {
        return Err(VerificationFailure::HarnessError(format!(
            "[{stage}] positive-control scan failed: expected live sentinels in writable memory, \
             missing: {missing:?} (scanned {} regions, {} bytes)",
            report.regions_scanned, report.bytes_scanned
        )));
    }
    println!(
        "  [PASS] {stage} positive control: all {} live sentinel(s) detected across {} regions ({} KiB)",
        sentinels.len(),
        report.regions_scanned,
        report.bytes_scanned / 1024
    );
    Ok(())
}

fn assert_zero_residual(
    stage: &str,
    sentinels: &[&MaskedSentinel],
) -> Result<(), VerificationFailure> {
    let report = linux_mem_scan::scan_process_memory(sentinels)?;
    let leaks: Vec<(&str, usize)> = report
        .hits
        .iter()
        .copied()
        .filter(|(_, count)| *count > 0)
        .collect();
    if !leaks.is_empty() {
        return Err(VerificationFailure::ResidualSentinel(format!(
            "[{stage}] RESIDUAL SECRET BYTES DETECTED in process memory: {leaks:?} \
             (scanned {} regions, {} KiB)",
            report.regions_scanned,
            report.bytes_scanned / 1024
        )));
    }
    println!(
        "  [PASS] {stage} post-scrub scan: 0 residual sentinel bytes across {} regions ({} KiB)",
        report.regions_scanned,
        report.bytes_scanned / 1024
    );
    Ok(())
}

fn run_self_test_detect_leak() -> Result<(), VerificationFailure> {
    println!("[Calibration] Running intentional freed-heap-leak self-test...");
    let sentinel = MaskedSentinel::binary_32(
        "calibration_unzeroized_freed_heap_secret",
        b"veil-issue-9-calibration-leak-sentinel",
        0x5C,
    );

    // Allocate a 4 KiB unzeroized Vec<u8> (below glibc MMAP_THRESHOLD -> placed in [heap])
    // tiled with the sentinel and explicitly drop it WITHOUT zeroizing. The freed chunk stays
    // mapped in [heap], proving our /proc/self/mem scanner catches residual bytes even after free().
    {
        let mut unzeroized = Vec::with_capacity(4096);
        for i in 0..4096 {
            unzeroized.push(sentinel.masked[i % sentinel.masked.len()] ^ sentinel.mask);
        }
        std::hint::black_box(&unzeroized);
    }

    assert_zero_residual("calibration_freed_heap_leak_check", &[&sentinel])
}

/// Scenario 1: Argon2id master key derivation + deterministic X25519 client keypair lifecycle.
fn scenario_master_key_and_keypair(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!("[Scenario 1] Argon2id master key derivation & X25519 keypair lifecycle");
    let passphrase_sentinel = MaskedSentinel::binary_32(
        "argon2_passphrase",
        b"veil-issue-9-passphrase-sentinel",
        0x3D,
    );
    let client_sk_sentinel = MaskedSentinel::binary_32(
        "x25519_client_secret",
        b"veil-issue-9-x25519-sk-sentinel",
        0x6B,
    );

    let registry = PurgeRegistry::new();
    let salt = b"veil-verify-kdf-salt-0123456789ab";
    let kdf_params =
        KdfParams::new(1024, 1, 1).map_err(|e| format!("failed to construct KdfParams: {e}"))?;

    {
        let passphrase_buf = passphrase_sentinel.materialize_secret(policy)?;
        let master_key =
            veil_crypto::derive_master_key(passphrase_buf.as_slice(), salt, &kdf_params, policy)
                .map_err(|e| format!("derive_master_key failed: {e}"))?;

        if policy == MemoryLockPolicy::Required && !master_key.is_locked() {
            return Err(VerificationFailure::HarnessError(
                "expected master_key to be mlock-pinned under MemoryLockPolicy::Required"
                    .to_owned(),
            ));
        }

        let derived_kp =
            ClientKeyPair::derive_from_master_key(&master_key, b"device:linux-ci-01", policy)
                .map_err(|e| format!("derive_from_master_key failed: {e}"))?;
        let explicit_sk =
            X25519SecretKey::from_secret_buffer(client_sk_sentinel.materialize_secret(policy)?)
                .map_err(|e| format!("X25519SecretKey::from_secret_buffer failed: {e}"))?;
        let explicit_kp = ClientKeyPair::from_secret_key(explicit_sk)
            .map_err(|e| format!("ClientKeyPair::from_secret_key failed: {e}"))?;

        let pass_handle = registry.register_secret(passphrase_buf);
        let mk_handle = registry.register_secret(master_key);
        let derived_handle = registry.register_secret(derived_kp);
        let explicit_handle = registry.register_secret(explicit_kp);

        if scan_memory {
            assert_positive_control(
                "scenario-1-live",
                &[&passphrase_sentinel, &client_sk_sentinel],
            )?;
        }

        let report = registry.on_app_termination();
        if report.purged_targets != 4 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 4 purged targets in Scenario 1, got {}",
                report.purged_targets
            )));
        }
        if !(pass_handle.is_purged()
            && mk_handle.is_purged()
            && derived_handle.is_purged()
            && explicit_handle.is_purged())
        {
            return Err(VerificationFailure::HarnessError(
                "not all Scenario 1 handles reported purged".to_owned(),
            ));
        }
    }

    if scan_memory {
        assert_zero_residual(
            "scenario-1-post-purge",
            &[&passphrase_sentinel, &client_sk_sentinel],
        )?;
    }

    Ok(())
}

struct SealedTestArtifacts {
    ws_envelope: WorkspaceKeyEnvelope,
    ws_file_envelope: WorkspaceFileKeyEnvelope,
    direct_file_envelope: FileKeyEnvelope,
    aes_blob: SealedBlob,
    chacha_blob: SealedBlob,
}

/// Builds encrypted envelopes and sealed blobs in a dedicated scope and drops all setup
/// keys and plaintext buffers before returning ONLY public/ciphertext artifacts.
#[allow(clippy::too_many_arguments)]
fn prepare_sealed_artifacts(
    policy: MemoryLockPolicy,
    recipient_pk: &veil_crypto::X25519PublicKey,
    wkek_sentinel: &MaskedSentinel,
    dek_sentinel: &MaskedSentinel,
    naming_key_sentinel: &MaskedSentinel,
    aes_pt_sentinel: &MaskedSentinel,
    chacha_pt_sentinel: &MaskedSentinel,
    meta_filename_sentinel: &MaskedSentinel,
    meta_vpath_sentinel: &MaskedSentinel,
    meta_attr_sentinel: &MaskedSentinel,
) -> Result<SealedTestArtifacts, VerificationFailure> {
    let wk = wkek_sentinel.materialize_secret(policy)?;
    let dek = dek_sentinel.materialize_secret(policy)?;

    let ws_envelope = WorkspaceKeyEnvelope::wrap(
        &wk,
        "ws_verify_01",
        "dev_verify_01",
        1,
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        recipient_pk,
    )
    .map_err(|e| format!("WorkspaceKeyEnvelope::wrap failed: {e}"))?;

    let ws_file_envelope = WorkspaceFileKeyEnvelope::wrap(
        &dek,
        &wk,
        "ws_verify_01",
        "res_verify_01",
        CipherSuite::ChaCha20Poly1305,
        CipherSuite::Aes256Gcm,
        1,
        1,
    )
    .map_err(|e| format!("WorkspaceFileKeyEnvelope::wrap failed: {e}"))?;

    let direct_file_envelope = FileKeyEnvelope::wrap(
        &dek,
        "ws_verify_01",
        "res_verify_01",
        "dev_verify_01",
        CipherSuite::ChaCha20Poly1305,
        1,
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305,
        recipient_pk,
    )
    .map_err(|e| format!("FileKeyEnvelope::wrap failed: {e}"))?;

    let payload_key = PayloadKey::from_secret_buffer(dek)
        .map_err(|e| format!("PayloadKey::from_secret_buffer failed: {e}"))?;
    let naming_key =
        BlobNamingKey::from_secret_buffer(naming_key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("BlobNamingKey::from_secret_buffer failed: {e}"))?;

    let now = Utc::now();
    let mut meta = DocumentMetadata::new(
        meta_filename_sentinel.materialize_string()?,
        meta_vpath_sentinel.materialize_string()?,
        "application/pdf",
        1,
        now,
        now,
    )
    .map_err(|e| format!("DocumentMetadata::new failed: {e}"))?;
    meta.plaintext_size = Some(32 * 1024);
    meta.custom_attributes.insert(
        "classification".to_owned(),
        meta_attr_sentinel.materialize_string()?,
    );

    let workspace_id =
        WorkspaceId::derive_for_workspace(&naming_key, "org_verify", "Verify_Workspace")
            .map_err(|e| format!("WorkspaceId::derive_for_workspace failed: {e}"))?;

    // 32 KiB payload (below glibc MMAP_THRESHOLD -> lives inside [heap] even after free)
    let aes_pt = aes_pt_sentinel.materialize_tiled_secret(32 * 1024, MemoryLockPolicy::NoLock)?;
    let aes_blob = SealedBlob::seal_keyed(
        workspace_id.clone(),
        &naming_key,
        &meta,
        aes_pt.as_slice(),
        CipherSuite::Aes256Gcm,
        &payload_key,
        b"ws:ws_verify_01",
    )
    .map_err(|e| format!("SealedBlob::seal_keyed (AES) failed: {e}"))?;

    // 192 KiB multi-chunk payload (above glibc MMAP_THRESHOLD -> spans multiple 64 KiB chunks)
    let chacha_pt =
        chacha_pt_sentinel.materialize_tiled_secret(192 * 1024, MemoryLockPolicy::NoLock)?;
    let chacha_blob_name = OpaqueBlobName::derive_for_workspace_document(
        &naming_key,
        &workspace_id,
        &meta.virtual_path,
        2,
    )
    .map_err(|e| format!("OpaqueBlobName::derive_for_workspace_document failed: {e}"))?;
    let chacha_blob = SealedBlob::seal_with_name(
        workspace_id,
        chacha_blob_name,
        &meta,
        chacha_pt.as_slice(),
        CipherSuite::ChaCha20Poly1305,
        &payload_key,
        b"ws:ws_verify_01",
        64 * 1024,
    )
    .map_err(|e| format!("SealedBlob::seal_with_name (ChaCha) failed: {e}"))?;

    Ok(SealedTestArtifacts {
        ws_envelope,
        ws_file_envelope,
        direct_file_envelope,
        aes_blob,
        chacha_blob,
    })
}

/// Scenario 2: Full key unwrap -> `SealedBlob` decrypt (AES-256-GCM + ChaCha20-Poly1305)
/// -> `PurgeRegistry::on_file_close()` -> drop lifecycle.
#[allow(clippy::too_many_lines)]
fn scenario_full_unwrap_decrypt_close(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!("[Scenario 2] Full key unwrap -> SealedBlob decrypt -> close/drop lifecycle");

    let client_sk_sentinel =
        MaskedSentinel::binary_32("recipient_x25519_sk", b"veil-issue-9-s2-recipient-sk", 0x4A);
    let wk_sentinel = MaskedSentinel::binary_32("workspace_wkek", b"veil-issue-9-s2-wkek", 0x5B);
    let dek_sentinel = MaskedSentinel::binary_32("file_dek", b"veil-issue-9-s2-dek", 0x6C);
    let naming_sentinel =
        MaskedSentinel::binary_32("blob_naming_key", b"veil-issue-9-s2-naming-key", 0x7D);
    let aes_pt_sentinel = MaskedSentinel::binary_32(
        "aes_decrypted_plaintext",
        b"veil-issue-9-s2-aes-plaintext",
        0x8E,
    );
    let chacha_pt_sentinel = MaskedSentinel::binary_32(
        "chacha_decrypted_plaintext",
        b"veil-issue-9-s2-chacha-plaintext",
        0x9F,
    );
    let meta_filename_sentinel = MaskedSentinel::ascii_token(
        "metadata_original_filename",
        b"veil-issue-9-s2-meta-fn",
        "veil_fn_",
        ".pdf",
        0x21,
    );
    let meta_vpath_sentinel = MaskedSentinel::ascii_token(
        "metadata_virtual_path",
        b"veil-issue-9-s2-meta-vp",
        "/Vault/Sentinel/",
        "/report.pdf",
        0x32,
    );
    let meta_attr_sentinel = MaskedSentinel::ascii_token(
        "metadata_custom_attr",
        b"veil-issue-9-s2-meta-attr",
        "tier_",
        "_eyes_only",
        0x43,
    );

    let all_setup_sentinels: [&MaskedSentinel; 8] = [
        &wk_sentinel,
        &dek_sentinel,
        &naming_sentinel,
        &aes_pt_sentinel,
        &chacha_pt_sentinel,
        &meta_filename_sentinel,
        &meta_vpath_sentinel,
        &meta_attr_sentinel,
    ];

    // Phase A: Generate encrypted artifacts, then drop all setup secrets while keeping
    // the ciphertext envelopes and blobs live in memory.
    let recipient_kp = ClientKeyPair::from_secret_key(
        X25519SecretKey::from_secret_buffer(client_sk_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("recipient sk init failed: {e}"))?,
    )
    .map_err(|e| format!("recipient keypair init failed: {e}"))?;

    let artifacts = prepare_sealed_artifacts(
        policy,
        recipient_kp.public_key(),
        &wk_sentinel,
        &dek_sentinel,
        &naming_sentinel,
        &aes_pt_sentinel,
        &chacha_pt_sentinel,
        &meta_filename_sentinel,
        &meta_vpath_sentinel,
        &meta_attr_sentinel,
    )?;

    if scan_memory {
        assert_zero_residual("scenario-2-post-seal-ciphertext-live", &all_setup_sentinels)?;
    }

    // Phase B: Open document session — unwrap WKEK & DEK, decrypt both blobs into
    // swap-pinned ZeroizingPlaintext (SecretBuffer), verify live positive control,
    // trigger PurgeRegistry::on_file_close(), verify fail-closed, and drop.
    let registry = PurgeRegistry::new();
    {
        let unwrapped_wk = artifacts
            .ws_envelope
            .unwrap(
                recipient_kp.secret_key(),
                "ws_verify_01",
                "dev_verify_01",
                policy,
            )
            .map_err(|e| format!("WorkspaceKeyEnvelope::unwrap failed: {e}"))?;

        let unwrapped_dek_via_ws = artifacts
            .ws_file_envelope
            .unwrap(&unwrapped_wk, "ws_verify_01", "res_verify_01", policy)
            .map_err(|e| format!("WorkspaceFileKeyEnvelope::unwrap failed: {e}"))?;

        let unwrapped_dek_direct = artifacts
            .direct_file_envelope
            .unwrap(
                recipient_kp.secret_key(),
                "ws_verify_01",
                "res_verify_01",
                "dev_verify_01",
                policy,
            )
            .map_err(|e| format!("FileKeyEnvelope::unwrap failed: {e}"))?;

        if unwrapped_dek_via_ws != unwrapped_dek_direct {
            return Err(VerificationFailure::HarnessError(
                "unwrapped DEKs from workspace and direct envelopes diverged".to_owned(),
            ));
        }

        let payload_key = PayloadKey::from_secret_buffer(unwrapped_dek_via_ws)
            .map_err(|e| format!("PayloadKey::from_secret_buffer failed: {e}"))?;
        drop(unwrapped_dek_direct);

        if policy == MemoryLockPolicy::Required
            && !(unwrapped_wk.is_locked()
                && unwrapped_wk.is_core_dump_excluded()
                && recipient_kp.is_locked()
                && payload_key.is_locked()
                && payload_key.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Key material failed strict mlock or MADV_DONTDUMP assertion".to_owned(),
            ));
        }

        let (aes_meta, aes_plain): (DocumentMetadata, ZeroizingPlaintext) = artifacts
            .aes_blob
            .open(&payload_key, b"ws:ws_verify_01")
            .map_err(|e| format!("SealedBlob::open (AES) failed: {e}"))?;

        let (chacha_meta, chacha_plain): (DocumentMetadata, ZeroizingPlaintext) = artifacts
            .chacha_blob
            .open(&payload_key, b"ws:ws_verify_01")
            .map_err(|e| format!("SealedBlob::open (ChaCha) failed: {e}"))?;

        if aes_plain.len() != 32 * 1024 || chacha_plain.len() != 192 * 1024 {
            return Err(VerificationFailure::HarnessError(
                "decrypted payload sizes did not match expected sentinel sizes".to_owned(),
            ));
        }
        if aes_plain.policy() != MemoryLockPolicy::NoLock
            || chacha_plain.policy() != MemoryLockPolicy::NoLock
            || aes_plain.is_locked()
            || chacha_plain.is_locked()
        {
            return Err(VerificationFailure::HarnessError(
                "bulk decrypted ZeroizingPlaintext buffers must use MemoryLockPolicy::NoLock \
                 so they do not starve OS mlock/VirtualLock key quotas"
                    .to_owned(),
            ));
        }
        #[cfg(target_os = "linux")]
        if !(aes_plain.is_core_dump_excluded() && chacha_plain.is_core_dump_excluded()) {
            return Err(VerificationFailure::HarnessError(
                "decrypted ZeroizingPlaintext buffers failed MADV_DONTDUMP core-dump exclusion"
                    .to_owned(),
            ));
        }

        let kp_handle = registry.register_secret(recipient_kp);
        let wk_handle = registry.register_secret(unwrapped_wk);
        let key_handle = registry.register_secret(payload_key);
        let aes_meta_handle = registry.register_secret(aes_meta);
        let chacha_meta_handle = registry.register_secret(chacha_meta);
        let aes_plain_handle = registry.register_secret(aes_plain);
        let chacha_plain_handle = registry.register_secret(chacha_plain);

        if scan_memory {
            assert_positive_control(
                "scenario-2-live-session",
                &[
                    &client_sk_sentinel,
                    &wk_sentinel,
                    &dek_sentinel,
                    &aes_pt_sentinel,
                    &chacha_pt_sentinel,
                    &meta_filename_sentinel,
                    &meta_vpath_sentinel,
                    &meta_attr_sentinel,
                ],
            )?;
        }

        // Document close triggers immediate zeroization of all live secret material.
        let report = registry.on_file_close();
        if report.reason != PurgeReason::FileClose || report.purged_targets != 7 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 7 purged targets on FileClose, got {report:?}"
            )));
        }

        // Verify fail-closed semantics on purged key and plaintext buffers.
        key_handle.with_lock(|k| {
            if k.try_as_bytes() != Err(CryptoError::SecretPurged) {
                return Err(VerificationFailure::HarnessError(
                    "purged PayloadKey did not fail closed with SecretPurged".to_owned(),
                ));
            }
            Ok(())
        })?;
        aes_plain_handle.with_lock(|pt| {
            if pt.try_as_slice() != Err(CryptoError::SecretPurged) {
                return Err(VerificationFailure::HarnessError(
                    "purged ZeroizingPlaintext did not fail closed with SecretPurged".to_owned(),
                ));
            }
            Ok(())
        })?;
        if !(kp_handle.is_purged()
            && wk_handle.is_purged()
            && aes_meta_handle.is_purged()
            && chacha_meta_handle.is_purged()
            && chacha_plain_handle.is_purged())
        {
            return Err(VerificationFailure::HarnessError(
                "one or more session handles were not marked purged after on_file_close".to_owned(),
            ));
        }
    }

    // Ciphertext artifacts are STILL alive here; verify zero residual key/metadata/plaintext bytes.
    std::hint::black_box(&artifacts.aes_blob.bytes);
    std::hint::black_box(&artifacts.chacha_blob.bytes);

    if scan_memory {
        assert_zero_residual(
            "scenario-2-post-close-drop",
            &[
                &client_sk_sentinel,
                &wk_sentinel,
                &dek_sentinel,
                &naming_sentinel,
                &aes_pt_sentinel,
                &chacha_pt_sentinel,
                &meta_filename_sentinel,
                &meta_vpath_sentinel,
                &meta_attr_sentinel,
            ],
        )?;
    }

    Ok(())
}

/// Scenario 3: Streaming AEAD (`encrypt_stream`, `rotate_stream`, `ChunkEncryptor`, `ChunkDecryptor`).
fn scenario_streaming_and_rotation(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!("[Scenario 3] Streaming AEAD, key/suite rotation, and ChunkEncryptor/ChunkDecryptor");

    let old_key_sentinel =
        MaskedSentinel::binary_32("stream_old_key", b"veil-issue-9-s3-old-key", 0xB1);
    let new_key_sentinel =
        MaskedSentinel::binary_32("stream_new_key", b"veil-issue-9-s3-new-key", 0xC2);
    let stream_pt_sentinel = MaskedSentinel::binary_32(
        "stream_plaintext",
        b"veil-issue-9-s3-stream-plaintext",
        0xD3,
    );

    let mut rotated_ct = Vec::new();
    {
        let old_key = PayloadKey::from_secret_buffer(old_key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("old PayloadKey init failed: {e}"))?;
        let new_key = PayloadKey::from_secret_buffer(new_key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("new PayloadKey init failed: {e}"))?;
        let pt =
            stream_pt_sentinel.materialize_tiled_secret(48 * 1024, MemoryLockPolicy::NoLock)?;

        let mut ct_v1 = Vec::new();
        encrypt_stream(
            CipherSuite::Aes256Gcm,
            &old_key,
            b"stream-aad-v1",
            8 * 1024,
            Cursor::new(pt.as_slice()),
            &mut ct_v1,
        )
        .map_err(|e| format!("encrypt_stream failed: {e}"))?;

        rotate_stream(
            &old_key,
            b"stream-aad-v1",
            CipherSuite::ChaCha20Poly1305,
            &new_key,
            b"stream-aad-v2",
            4 * 1024,
            Cursor::new(&ct_v1),
            &mut rotated_ct,
        )
        .map_err(|e| format!("rotate_stream failed: {e}"))?;

        // Also exercise incremental ChunkEncryptor / ChunkDecryptor + PurgeRegistry.
        let mut enc = ChunkEncryptor::new(CipherSuite::Aes256Gcm, &new_key, b"chunk-aad", 1024)
            .map_err(|e| format!("ChunkEncryptor::new failed: {e}"))?;
        let header = *enc.header_bytes();
        let frame = enc
            .encrypt_chunk(&pt.as_slice()[..1024], true)
            .map_err(|e| format!("encrypt_chunk failed: {e}"))?;
        let mut dec = ChunkDecryptor::from_header_bytes(&new_key, b"chunk-aad", &header)
            .map_err(|e| format!("ChunkDecryptor::from_header_bytes failed: {e}"))?;
        let (chunk_pt, is_final) = dec
            .decrypt_chunk(&frame)
            .map_err(|e| format!("decrypt_chunk failed: {e}"))?;
        if !is_final || chunk_pt.len() != 1024 {
            return Err(VerificationFailure::HarnessError(
                "incremental ChunkDecryptor returned unexpected chunk metadata".to_owned(),
            ));
        }

        let registry = PurgeRegistry::new();
        let _enc_h = registry.register_secret(enc);
        let _dec_h = registry.register_secret(dec);
        let _pt_h = registry.register_secret(chunk_pt);

        if scan_memory {
            assert_positive_control(
                "scenario-3-live",
                &[&old_key_sentinel, &new_key_sentinel, &stream_pt_sentinel],
            )?;
        }

        let report = registry.on_document_transition();
        if report.purged_targets != 3 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 3 purged targets on DocumentTransition, got {}",
                report.purged_targets
            )));
        }
    }

    std::hint::black_box(&rotated_ct);
    if scan_memory {
        assert_zero_residual(
            "scenario-3-post-drop",
            &[&old_key_sentinel, &new_key_sentinel, &stream_pt_sentinel],
        )?;
    }

    Ok(())
}

/// Scenario 4: Tamper / authentication-failure scrubbing across multi-chunk decryption.
fn scenario_tamper_path_scrubbing(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!("[Scenario 4] Multi-chunk tamper/auth-failure scrubbing verification");

    let key_sentinel = MaskedSentinel::binary_32("tamper_test_key", b"veil-issue-9-s4-key", 0xE4);
    let pt_sentinel =
        MaskedSentinel::binary_32("tamper_test_plaintext", b"veil-issue-9-s4-pt", 0xF5);

    let mut tampered_ct = {
        let key = PayloadKey::from_secret_buffer(key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("tamper key init failed: {e}"))?;
        let pt = pt_sentinel.materialize_tiled_secret(12 * 1024, MemoryLockPolicy::NoLock)?;
        encrypt_bytes_chunked(
            CipherSuite::Aes256Gcm,
            &key,
            b"tamper-aad",
            4 * 1024,
            pt.as_slice(),
        )
        .map_err(|e| format!("encrypt_bytes_chunked failed: {e}"))?
    };

    // Corrupt the very last authentication tag byte so chunks 0 and 1 decrypt cleanly
    // before chunk 2 fails authentication.
    if let Some(last) = tampered_ct.last_mut() {
        *last ^= 0x01;
    }

    {
        let key = PayloadKey::from_secret_buffer(key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("tamper decrypt key init failed: {e}"))?;
        let result = decrypt_bytes(&key, b"tamper-aad", &tampered_ct);
        if result != Err(CryptoError::AuthenticationFailed) {
            return Err(VerificationFailure::HarnessError(format!(
                "expected AuthenticationFailed on tampered multi-chunk ciphertext, got {result:?}"
            )));
        }
        // Verify HEADER_LEN is sane and ciphertext stays opaque.
        if tampered_ct.len() <= HEADER_LEN {
            return Err(VerificationFailure::HarnessError(
                "unexpectedly short tampered ciphertext".to_owned(),
            ));
        }
    }

    if scan_memory {
        assert_zero_residual(
            "scenario-4-post-tamper-failure",
            &[&key_sentinel, &pt_sentinel],
        )?;
    }

    Ok(())
}

/// Scenario 5: `SignalPurgeGuard` + `TerminationPurgeGuard` RAII teardown lifecycle.
fn scenario_signal_and_termination_guards(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!("[Scenario 5] SignalPurgeGuard & TerminationPurgeGuard RAII teardown");

    let sig_key_sentinel =
        MaskedSentinel::binary_32("signal_guard_key", b"veil-issue-9-s5-signal-key", 0x2A);
    let term_pt_sentinel = MaskedSentinel::binary_32(
        "termination_guard_plaintext",
        b"veil-issue-9-s5-term-plaintext",
        0x3B,
    );

    {
        let _sig_guard = SignalPurgeGuard::install()
            .map_err(|e| format!("SignalPurgeGuard::install failed: {e}"))?;
        let registry = PurgeRegistry::new();
        let _term_guard = registry.termination_guard();

        let key = PayloadKey::from_secret_buffer(sig_key_sentinel.materialize_secret(policy)?)
            .map_err(|e| format!("signal key init failed: {e}"))?;
        let pt = term_pt_sentinel.materialize_tiled_secret(8 * 1024, MemoryLockPolicy::NoLock)?;

        let key_handle = registry.register_secret(key);
        let pt_handle = registry.register_secret(pt);

        if scan_memory {
            assert_positive_control("scenario-5-live", &[&sig_key_sentinel, &term_pt_sentinel])?;
        }

        // Simulate graceful SIGTERM arrival via async-signal-safe recorder and verify purge.
        record_termination_signal(15);
        let Some((sig, report)) = registry.poll_signal_and_purge() else {
            return Err(VerificationFailure::HarnessError(
                "expected poll_signal_and_purge to observe recorded termination signal".to_owned(),
            ));
        };
        if sig != 15
            || report.purged_targets != 2
            || !(key_handle.is_purged() && pt_handle.is_purged())
        {
            return Err(VerificationFailure::HarnessError(format!(
                "unexpected signal purge result: sig={sig}, report={report:?}"
            )));
        }

        // Verify key length constant matches KEY_LEN.
        let fresh = PayloadKey::generate_with_policy(policy)
            .map_err(|e| format!("PayloadKey::generate_with_policy failed: {e}"))?;
        if fresh.as_slice().len() != KEY_LEN {
            return Err(VerificationFailure::HarnessError(
                "generated PayloadKey length mismatch".to_owned(),
            ));
        }
        let _fresh_h = registry.register_secret(fresh);
        // Dropping `_term_guard` here automatically purges `_fresh_h`.
    }

    if scan_memory {
        assert_zero_residual(
            "scenario-5-post-termination-guard",
            &[&sig_key_sentinel, &term_pt_sentinel],
        )?;
    }

    Ok(())
}

/// Scenario 6: Versioned WKEK chain (`v1 -> v2 -> v3`) inside v2 `EncryptedWorkspaceManifest`
/// + `resolve_workspace_key_version` + `WorkspaceWrappedDek::unwrap_expected` scrubbing.
#[allow(clippy::too_many_lines)]
fn scenario_wkek_chain_and_wrapped_dek(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!(
        "[Scenario 6] Versioned WKEK chain -> resolve_workspace_key_version -> WorkspaceWrappedDek"
    );

    let wk1_sentinel = MaskedSentinel::binary_32("wkek_chain_v1", b"veil-m5-s6-wkek-v1", 0x51);
    let wk2_sentinel = MaskedSentinel::binary_32("wkek_chain_v2", b"veil-m5-s6-wkek-v2", 0x62);
    let wk3_sentinel = MaskedSentinel::binary_32("wkek_chain_v3", b"veil-m5-s6-wkek-v3", 0x73);
    let dek_sentinel = MaskedSentinel::binary_32("wkek_chain_dek", b"veil-m5-s6-file-dek", 0x84);

    let ws_id = WorkspaceId::random();
    let (sealed_manifest_bytes, wrapped_dek) = {
        let wk1 = wk1_sentinel.materialize_secret(policy)?;
        let wk2 = wk2_sentinel.materialize_secret(policy)?;
        let wk3 = wk3_sentinel.materialize_secret(policy)?;
        let dek = dek_sentinel.materialize_secret(policy)?;

        let wrapped_dek = WorkspaceWrappedDek::wrap(
            &dek,
            &wk1,
            ws_id.as_str(),
            "res_s6_team_doc",
            CipherSuite::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305,
            1,
            1,
        )
        .map_err(|e| format!("WorkspaceWrappedDek::wrap failed: {e}"))?;

        let link_2_1 =
            WrappedWorkspaceKeyLink::wrap(&wk1, &wk2, ws_id.as_str(), 1, 2, CipherSuite::Aes256Gcm)
                .map_err(|e| format!("WrappedWorkspaceKeyLink::wrap(1->2) failed: {e}"))?;
        let link_3_2 = WrappedWorkspaceKeyLink::wrap(
            &wk2,
            &wk3,
            ws_id.as_str(),
            2,
            3,
            CipherSuite::ChaCha20Poly1305,
        )
        .map_err(|e| format!("WrappedWorkspaceKeyLink::wrap(2->3) failed: {e}"))?;

        let now = Utc::now();
        let mut manifest = WorkspaceManifest::new(ws_id.clone(), "Scenario6", 3, now, now)
            .map_err(|e| format!("WorkspaceManifest::new failed: {e}"))?;
        manifest
            .record_wkek_link(link_2_1)
            .map_err(|e| format!("record_wkek_link(1->2) failed: {e}"))?;
        manifest
            .record_wkek_link(link_3_2)
            .map_err(|e| format!("record_wkek_link(2->3) failed: {e}"))?;

        let wk3_payload = PayloadKey::from_secret_buffer(wk3)
            .map_err(|e| format!("PayloadKey::from_secret_buffer failed: {e}"))?;
        let sealed = EncryptedWorkspaceManifest::seal(
            &ws_id,
            &manifest,
            CipherSuite::Aes256Gcm,
            &wk3_payload,
            b"s6-manifest-aad",
        )
        .map_err(|e| format!("EncryptedWorkspaceManifest::seal failed: {e}"))?;

        let wire = sealed
            .to_bytes()
            .map_err(|e| format!("EncryptedWorkspaceManifest::to_bytes failed: {e}"))?;
        (wire, wrapped_dek)
    };

    if scan_memory {
        assert_zero_residual(
            "scenario-6-post-seal-ciphertext-live",
            &[&wk1_sentinel, &wk2_sentinel, &wk3_sentinel, &dek_sentinel],
        )?;
    }

    let registry = PurgeRegistry::new();
    {
        let wk3 = wk3_sentinel.materialize_secret(policy)?;
        let wk3_for_manifest = PayloadKey::from_secret_buffer(
            wk3.try_clone()
                .map_err(|e| format!("wk3 try_clone failed: {e}"))?,
        )
        .map_err(|e| format!("PayloadKey::from_secret_buffer failed: {e}"))?;

        let parsed = EncryptedWorkspaceManifest::from_bytes(&sealed_manifest_bytes)
            .map_err(|e| format!("EncryptedWorkspaceManifest::from_bytes failed: {e}"))?;
        let opened_manifest = parsed
            .open(&ws_id, &wk3_for_manifest, b"s6-manifest-aad")
            .map_err(|e| format!("EncryptedWorkspaceManifest::open failed: {e}"))?;
        drop(wk3_for_manifest);

        let resolved_wk1 = resolve_workspace_key_version(
            &wk3,
            3,
            1,
            ws_id.as_str(),
            &opened_manifest.key_chain,
            policy,
        )
        .map_err(|e| format!("resolve_workspace_key_version failed: {e}"))?;

        let unwrapped_dek = wrapped_dek
            .unwrap_expected(
                &resolved_wk1,
                ws_id.as_str(),
                "res_s6_team_doc",
                1,
                1,
                policy,
            )
            .map_err(|e| format!("WorkspaceWrappedDek::unwrap_expected failed: {e}"))?;

        if scan_memory {
            // Intermediate wk2 must ALREADY have been dropped and zeroized during O(1)-page resolution!
            assert_zero_residual("scenario-6-intermediate-wk2-scrubbed", &[&wk2_sentinel])?;
            assert_positive_control(
                "scenario-6-live-resolved-keys",
                &[&wk3_sentinel, &wk1_sentinel, &dek_sentinel],
            )?;
        }

        let _h_wk3 = registry.register_secret(wk3);
        let _h_wk1 = registry.register_secret(resolved_wk1);
        let _h_dek = registry.register_secret(unwrapped_dek);
        let _h_manifest = registry.register_secret(opened_manifest);
        let report = registry.on_file_close();
        if report.purged_targets != 4 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 4 purged targets in scenario 6, got {}",
                report.purged_targets
            )));
        }
    }

    if scan_memory {
        std::hint::black_box(&sealed_manifest_bytes);
        std::hint::black_box(&wrapped_dek.wrapped_dek_ciphertext);
        assert_zero_residual(
            "scenario-6-post-close",
            &[&wk1_sentinel, &wk2_sentinel, &wk3_sentinel, &dek_sentinel],
        )?;
    }

    Ok(())
}

#[inline(never)]
fn scrub_harness_stack_frame() {
    let mut scratch = [0u8; 4096];
    scratch.zeroize();
    std::hint::black_box(&scratch);
}

/// Derives two XOR-masked 32-byte sentinels from the deterministic FIPS 203 ML-KEM-768
/// expanded `DecapsKey` (`s` secret polynomial bytes) for `(d, z)`, immediately zeroizing
/// all raw key material and scrubbing the stack frame before returning.
#[inline(never)]
fn derive_mlkem_dk_slice_sentinels(
    d_sentinel: &MaskedSentinel,
    z_sentinel: &MaskedSentinel,
) -> (MaskedSentinel, MaskedSentinel) {
    let sentinels = {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        for (dst, &m) in d.iter_mut().zip(d_sentinel.masked.iter()) {
            *dst = m ^ d_sentinel.mask;
        }
        for (dst, &m) in z.iter_mut().zip(z_sentinel.masked.iter()) {
            *dst = m ^ z_sentinel.mask;
        }
        let (_ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        let dk_bytes = Zeroizing::new(dk.into_bytes());
        let dk_head =
            MaskedSentinel::from_raw_masked("hybrid_mlkem768_dk_head", &dk_bytes[..32], 0xD5);
        let dk_mid =
            MaskedSentinel::from_raw_masked("hybrid_mlkem768_dk_mid", &dk_bytes[512..544], 0xE6);
        (dk_head, dk_mid)
    };
    scrub_harness_stack_frame();
    sentinels
}

/// Scenario 7: Post-Quantum Hybrid `X25519 + ML-KEM-768` (FIPS 203) wrap/unwrap,
/// 1-bit `kem_ciphertext` tamper failure path, `mlock`/`MADV_DONTDUMP`, `PurgeRegistry`,
/// and zero-residual `/proc/self/mem` + Valgrind verification.
#[allow(clippy::too_many_lines)]
fn scenario_hybrid_pq_kem_scrubbing(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!(
        "[Scenario 7] Hybrid X25519 + ML-KEM-768 (FIPS 203) KEM wrap/unwrap, tamper & purge scrubbing"
    );

    let mlkem_d_sentinel = MaskedSentinel::binary_32(
        "hybrid_mlkem768_seed_d",
        b"veil-m6-s7-mlkem768-seed-d",
        0x91,
    );
    let mlkem_reject_z_sentinel = MaskedSentinel::binary_32(
        "hybrid_mlkem768_seed_z",
        b"veil-m6-s7-mlkem768-seed-z",
        0x97,
    );
    let (mlkem_dk_head_sentinel, mlkem_dk_mid_sentinel) =
        derive_mlkem_dk_slice_sentinels(&mlkem_d_sentinel, &mlkem_reject_z_sentinel);
    let x25519_sk_sentinel =
        MaskedSentinel::binary_32("hybrid_x25519_sk", b"veil-m6-s7-x25519-sk", 0xA2);
    let wkek_sentinel = MaskedSentinel::binary_32("hybrid_wkek", b"veil-m6-s7-wkek", 0xB3);
    let dek_sentinel = MaskedSentinel::binary_32("hybrid_dek", b"veil-m6-s7-dek", 0xC4);

    let all_zero_residual_sentinels: [&MaskedSentinel; 7] = [
        &mlkem_d_sentinel,
        &mlkem_reject_z_sentinel,
        &mlkem_dk_head_sentinel,
        &mlkem_dk_mid_sentinel,
        &x25519_sk_sentinel,
        &wkek_sentinel,
        &dek_sentinel,
    ];

    let (ws_env, file_env) = {
        let seed_buf = MaskedSentinel::materialize_pair_secret(
            &mlkem_d_sentinel,
            &mlkem_reject_z_sentinel,
            policy,
        )?;
        let x25519_buf = x25519_sk_sentinel.materialize_secret(policy)?;
        if policy == MemoryLockPolicy::Required
            && !(seed_buf.is_locked()
                && seed_buf.is_core_dump_excluded()
                && x25519_buf.is_locked()
                && x25519_buf.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 7 hybrid seed/x25519 buffers were not locked and core-dump excluded"
                    .to_owned(),
            ));
        }
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf)
                .map_err(|e| format!("X25519SecretKey::from_secret_buffer failed: {e}"))?,
            MlKem768SecretSeed::from_secret_buffer(seed_buf)
                .map_err(|e| format!("MlKem768SecretSeed::from_secret_buffer failed: {e}"))?,
        )
        .map_err(|e| format!("HybridClientKeyPair::from_secret_keys failed: {e}"))?;

        let wkek = wkek_sentinel.materialize_secret(policy)?;
        let dek = dek_sentinel.materialize_secret(policy)?;

        let ws_env = WorkspaceKeyEnvelope::wrap_hybrid(
            &wkek,
            "ws_s7_pq",
            "dev_s7_pq",
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            kp.public_key(),
        )
        .map_err(|e| format!("WorkspaceKeyEnvelope::wrap_hybrid failed: {e}"))?;

        let file_env = FileKeyEnvelope::wrap_hybrid(
            &dek,
            "ws_s7_pq",
            "res_s7_pq_doc",
            "dev_s7_pq",
            CipherSuite::ChaCha20Poly1305,
            1,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
            kp.public_key(),
        )
        .map_err(|e| format!("FileKeyEnvelope::wrap_hybrid failed: {e}"))?;

        (ws_env, file_env)
    };

    if scan_memory {
        assert_zero_residual(
            "scenario-7-post-wrap-ciphertexts-live",
            &all_zero_residual_sentinels,
        )?;
    }

    let registry = PurgeRegistry::new();
    {
        let seed_buf = MaskedSentinel::materialize_pair_secret(
            &mlkem_d_sentinel,
            &mlkem_reject_z_sentinel,
            policy,
        )?;
        let x25519_buf = x25519_sk_sentinel.materialize_secret(policy)?;
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf)
                .map_err(|e| format!("X25519SecretKey::from_secret_buffer failed: {e}"))?,
            MlKem768SecretSeed::from_secret_buffer(seed_buf)
                .map_err(|e| format!("MlKem768SecretSeed::from_secret_buffer failed: {e}"))?,
        )
        .map_err(|e| format!("HybridClientKeyPair::from_secret_keys failed: {e}"))?;

        let unwrapped_wkek = ws_env
            .unwrap_hybrid(&kp, "ws_s7_pq", "dev_s7_pq", policy)
            .map_err(|e| format!("WorkspaceKeyEnvelope::unwrap_hybrid failed: {e}"))?;
        let unwrapped_dek = file_env
            .unwrap_hybrid(&kp, "ws_s7_pq", "res_s7_pq_doc", "dev_s7_pq", policy)
            .map_err(|e| format!("FileKeyEnvelope::unwrap_hybrid failed: {e}"))?;

        // Exercise 1-bit tamper on ML-KEM-768 ciphertext -> implicit rejection -> AEAD tag fail.
        let mut tampered_env = file_env.clone();
        if let Some(ct) = tampered_env.wrapped_key.kem_ciphertext.as_mut() {
            ct[512] ^= 0x01;
        }
        let tamper_res =
            tampered_env.unwrap_hybrid(&kp, "ws_s7_pq", "res_s7_pq_doc", "dev_s7_pq", policy);
        if tamper_res != Err(CryptoError::AuthenticationFailed) {
            return Err(VerificationFailure::HarnessError(format!(
                "expected AuthenticationFailed on 1-bit kem_ciphertext tamper, got {tamper_res:?}"
            )));
        }

        if policy == MemoryLockPolicy::Required
            && !(kp.is_locked()
                && unwrapped_wkek.is_locked()
                && unwrapped_wkek.is_core_dump_excluded()
                && unwrapped_dek.is_locked()
                && unwrapped_dek.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 7 unwrapped hybrid keys were not locked and core-dump excluded"
                    .to_owned(),
            ));
        }

        if scan_memory {
            // Transient expanded DecapsKey slices must NOT linger in heap/anonymous memory even
            // while the 64-byte (d || z) seed and unwrapped keys are live.
            assert_zero_residual(
                "scenario-7-live-transient-dk-scrubbed",
                &[&mlkem_dk_head_sentinel, &mlkem_dk_mid_sentinel],
            )?;
            assert_positive_control(
                "scenario-7-live-hybrid-secrets",
                &[
                    &mlkem_d_sentinel,
                    &mlkem_reject_z_sentinel,
                    &x25519_sk_sentinel,
                    &wkek_sentinel,
                    &dek_sentinel,
                ],
            )?;
        }

        let h_kp = registry.register_secret(kp);
        let h_wkek = registry.register_secret(unwrapped_wkek);
        let h_dek = registry.register_secret(unwrapped_dek);
        let report = registry.on_file_close();
        if report.purged_targets != 3 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 3 purged targets in scenario 7, got {}",
                report.purged_targets
            )));
        }
        if !(h_kp.is_purged() && h_wkek.is_purged() && h_dek.is_purged()) {
            return Err(VerificationFailure::HarnessError(
                "expected all scenario 7 handles to report is_purged() == true".to_owned(),
            ));
        }

        let post_purge =
            h_kp.with_lock(|k| ws_env.unwrap_hybrid(k, "ws_s7_pq", "dev_s7_pq", policy));
        if !matches!(post_purge, Err(CryptoError::SecretPurged)) {
            return Err(VerificationFailure::HarnessError(format!(
                "expected SecretPurged after purge in scenario 7, got {post_purge:?}"
            )));
        }
    }

    if scan_memory {
        std::hint::black_box(&ws_env.wrapped_key.kem_ciphertext);
        std::hint::black_box(&file_env.wrapped_key.kem_ciphertext);
        assert_zero_residual("scenario-7-post-close", &all_zero_residual_sentinels)?;
    }

    Ok(())
}

/// Derives two XOR-masked 32-byte sentinels for the RFC 8032 SHA-512 expanded Ed25519
/// secret material (`clamped_scalar = az[0..32]` and `nonce_prefix = az[32..64]`),
/// immediately zeroizing all raw bytes and scrubbing the stack frame before returning.
#[inline(never)]
fn derive_ed25519_expanded_sentinels(
    seed_sentinel: &MaskedSentinel,
) -> (MaskedSentinel, MaskedSentinel) {
    let sentinels = {
        let mut seed = Zeroizing::new([0u8; 32]);
        for (dst, &m) in seed.iter_mut().zip(seed_sentinel.masked.iter()) {
            *dst = m ^ seed_sentinel.mask;
        }
        let mut az: Zeroizing<[u8; 64]> = Zeroizing::new(Sha512::digest(*seed).into());
        az[0] &= 0xf8;
        az[31] &= 0x7f;
        az[31] |= 0x40;
        let scalar = MaskedSentinel::from_raw_masked("ed25519_expanded_scalar", &az[..32], 0xB7);
        let prefix = MaskedSentinel::from_raw_masked("ed25519_expanded_prefix", &az[32..], 0xC8);
        (scalar, prefix)
    };
    scrub_harness_stack_frame();
    sentinels
}

/// Materializes Keystore v3's 128-byte packed secret layout
/// (`[0..32]` X25519 || `[32..64]` ML-KEM `d` || `[64..96]` ML-KEM `z` || `[96..128]` Ed25519 seed)
/// directly into a single page-pinned [`SecretBuffer`].
fn materialize_packed_v3_secret(
    x25519: &MaskedSentinel,
    mlkem_d: &MaskedSentinel,
    mlkem_z: &MaskedSentinel,
    ed25519_seed: &MaskedSentinel,
    policy: MemoryLockPolicy,
) -> Result<SecretBuffer, String> {
    let mut buf = SecretBuffer::zeroed(PACKED_V3_KEYSTORE_PLAINTEXT_LEN, policy)
        .map_err(|e| format!("failed to allocate 128-byte packed v3 SecretBuffer: {e}"))?;
    let slice = buf.as_mut_slice();
    for (dst, &m) in slice[0..32].iter_mut().zip(x25519.masked.iter()) {
        *dst = m ^ x25519.mask;
    }
    for (dst, &m) in slice[32..64].iter_mut().zip(mlkem_d.masked.iter()) {
        *dst = m ^ mlkem_d.mask;
    }
    for (dst, &m) in slice[64..96].iter_mut().zip(mlkem_z.masked.iter()) {
        *dst = m ^ mlkem_z.mask;
    }
    for (dst, &m) in slice[96..128].iter_mut().zip(ed25519_seed.masked.iter()) {
        *dst = m ^ ed25519_seed.mask;
    }
    Ok(buf)
}

/// Scenario 8: Ed25519 signing key (`Ed25519SigningKey`), strict RFC 8032 verification
/// (`verify_strict` rejecting tampered messages, malleable `S >= L` signatures, and weak keys),
/// packed 128-byte Keystore v3 single-page `SecretBuffer` (`1` page steady-state, `<= 3`
/// simultaneous pinned pages), `PurgeRegistry` purge, and `/proc/self/mem` + Valgrind verification.
#[allow(clippy::too_many_lines)]
fn scenario_ed25519_signing_and_packed_v3_scrubbing(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!(
        "[Scenario 8] Ed25519 signing, strict verify, packed 128B Keystore v3 page budget & purge scrubbing"
    );

    let single_page_bytes = SecretBuffer::zeroed(1, MemoryLockPolicy::NoLock)
        .map_err(|e| format!("failed to probe OS page size: {e}"))?
        .allocated_bytes();

    // Part A: Standalone Ed25519SigningKey lifecycle, strict verification, and scrubbing.
    let ed_seed_sentinel =
        MaskedSentinel::binary_32("ed25519_dpop_seed", b"veil-adr005-s8-ed25519-seed", 0x5E);
    let (ed_scalar_sentinel, ed_prefix_sentinel) =
        derive_ed25519_expanded_sentinels(&ed_seed_sentinel);

    let dpop_msg = b"veil-v1-http-dpop\nPOST\n/v1/keys/rotate\ndev_s8\n1765369800\nnonce\n";

    let registry_a = PurgeRegistry::new();
    {
        let seed_buf = ed_seed_sentinel.materialize_secret(policy)?;
        if seed_buf.allocated_bytes() != single_page_bytes {
            return Err(VerificationFailure::HarnessError(format!(
                "expected Ed25519 seed buffer to occupy 1 OS page ({single_page_bytes}B), got {}B",
                seed_buf.allocated_bytes()
            )));
        }
        if policy == MemoryLockPolicy::Required
            && !(seed_buf.is_locked() && seed_buf.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 8 Ed25519 seed buffer was not locked and core-dump excluded".to_owned(),
            ));
        }
        let sk = Ed25519SigningKey::from_secret_buffer(seed_buf)
            .map_err(|e| format!("Ed25519SigningKey::from_secret_buffer failed: {e}"))?;
        let vk = sk
            .verifying_key()
            .map_err(|e| format!("Ed25519SigningKey::verifying_key failed: {e}"))?;
        let sig = sk
            .sign(dpop_msg)
            .map_err(|e| format!("Ed25519SigningKey::sign failed: {e}"))?;

        vk.verify_strict(dpop_msg, &sig)
            .map_err(|e| format!("Ed25519VerifyingKey::verify_strict rejected valid sig: {e}"))?;

        // Tampered message must fail closed.
        let mut tampered_msg = dpop_msg.to_vec();
        tampered_msg[0] ^= 0x01;
        if !matches!(
            vk.verify_strict(&tampered_msg, &sig),
            Err(CryptoError::InvalidSignature(_))
        ) {
            return Err(VerificationFailure::HarnessError(
                "verify_strict accepted a tampered message".to_owned(),
            ));
        }

        // Malleable non-canonical S' = S + L signature must fail closed under verify_strict.
        let l_le: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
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
        let malleable_sig = Ed25519Signature::from_bytes(malleable);
        if !matches!(
            vk.verify_strict(dpop_msg, &malleable_sig),
            Err(CryptoError::InvalidSignature(_))
        ) {
            return Err(VerificationFailure::HarnessError(
                "verify_strict accepted a malleable non-canonical S >= L signature".to_owned(),
            ));
        }

        // Small-order weak verifying key must be rejected fail-closed.
        if !matches!(
            Ed25519VerifyingKey::try_from_bytes([0u8; 32]),
            Err(CryptoError::InvalidPublicKey(_))
        ) {
            return Err(VerificationFailure::HarnessError(
                "Ed25519VerifyingKey accepted a small-order weak key".to_owned(),
            ));
        }

        if scan_memory {
            // Live 32B seed sentinel must be present; expanded SHA-512 scalar/prefix must ALREADY be scrubbed.
            assert_positive_control("scenario-8-live-ed25519-seed", &[&ed_seed_sentinel])?;
            assert_zero_residual(
                "scenario-8-live-ed25519-expanded-scrubbed",
                &[&ed_scalar_sentinel, &ed_prefix_sentinel],
            )?;
        }

        let handle = registry_a.register_secret(sk);
        let report = registry_a.on_file_close();
        if report.purged_targets != 1 || !handle.is_purged() {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 1 purged Ed25519SigningKey target, got {}",
                report.purged_targets
            )));
        }
        if !matches!(
            handle.with_lock(|k| k.sign(dpop_msg)),
            Err(CryptoError::SecretPurged)
        ) {
            return Err(VerificationFailure::HarnessError(
                "expected SecretPurged when signing after purge".to_owned(),
            ));
        }
    }

    if scan_memory {
        assert_zero_residual(
            "scenario-8-post-purge-standalone-ed25519",
            &[&ed_seed_sentinel, &ed_scalar_sentinel, &ed_prefix_sentinel],
        )?;
    }

    // Part B: Packed 128-byte Keystore v3 single-SecretBuffer (1 OS page steady-state,
    // <= 3 simultaneous pinned OS pages across hybrid unwrap & Ed25519 signing).
    let v3_x25519 =
        MaskedSentinel::binary_32("v3_packed_x25519", b"veil-adr005-s8-v3-x25519", 0x61);
    let v3_mlkem_d =
        MaskedSentinel::binary_32("v3_packed_mlkem_d", b"veil-adr005-s8-v3-mlkem-d", 0x62);
    let v3_mlkem_z =
        MaskedSentinel::binary_32("v3_packed_mlkem_z", b"veil-adr005-s8-v3-mlkem-z", 0x63);
    let v3_ed_seed =
        MaskedSentinel::binary_32("v3_packed_ed25519", b"veil-adr005-s8-v3-ed25519", 0x64);
    let (v3_ed_scalar, v3_ed_prefix) = derive_ed25519_expanded_sentinels(&v3_ed_seed);
    let v3_wkek_sentinel =
        MaskedSentinel::binary_32("v3_packed_wkek", b"veil-adr005-s8-v3-wkek", 0x65);

    let all_v3_sentinels: [&MaskedSentinel; 7] = [
        &v3_x25519,
        &v3_mlkem_d,
        &v3_mlkem_z,
        &v3_ed_seed,
        &v3_ed_scalar,
        &v3_ed_prefix,
        &v3_wkek_sentinel,
    ];

    let registry_b = PurgeRegistry::new();
    {
        let packed = materialize_packed_v3_secret(
            &v3_x25519,
            &v3_mlkem_d,
            &v3_mlkem_z,
            &v3_ed_seed,
            policy,
        )?;
        let steady_pages = packed.allocated_bytes() / single_page_bytes;
        if steady_pages != 1 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 128B packed Keystore v3 SecretBuffer to consume 1 pinned OS page, got {steady_pages}"
            )));
        }
        if policy == MemoryLockPolicy::Required
            && !(packed.is_locked() && packed.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 8 packed 128B Keystore v3 buffer was not locked and core-dump excluded"
                    .to_owned(),
            ));
        }

        let hybrid_pk = derive_hybrid_public_key_from_packed_v3(&packed)
            .map_err(|e| format!("derive_hybrid_public_key_from_packed_v3 failed: {e}"))?;
        let signing_vk = ed25519_verifying_key_from_packed_v3(&packed)
            .map_err(|e| format!("ed25519_verifying_key_from_packed_v3 failed: {e}"))?;

        let ws_env = {
            let wkek = v3_wkek_sentinel.materialize_secret(policy)?;
            let pinned_pages_with_wkek =
                (packed.allocated_bytes() + wkek.allocated_bytes()) / single_page_bytes;
            if pinned_pages_with_wkek > 3 {
                return Err(VerificationFailure::HarnessError(format!(
                    "simultaneous pinned pages exceeded 3-page budget: {pinned_pages_with_wkek}"
                )));
            }
            WorkspaceKeyEnvelope::wrap_hybrid(
                &wkek,
                "ws_s8_v3",
                "dev_s8_v3",
                1,
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                &hybrid_pk,
            )
            .map_err(|e| format!("WorkspaceKeyEnvelope::wrap_hybrid failed: {e}"))?
        };

        let unwrapped_wkek = ws_env
            .unwrap_hybrid_expected_from_packed_v3(&packed, "ws_s8_v3", "dev_s8_v3", 1, policy)
            .map_err(|e| format!("unwrap_hybrid_expected_from_packed_v3 failed: {e}"))?;
        let pinned_pages_after_unwrap =
            (packed.allocated_bytes() + unwrapped_wkek.allocated_bytes()) / single_page_bytes;
        if pinned_pages_after_unwrap > 3 {
            return Err(VerificationFailure::HarnessError(format!(
                "simultaneous pinned pages after packed unwrap exceeded 3-page budget: {pinned_pages_after_unwrap}"
            )));
        }

        let v3_sig = ed25519_sign_with_packed_v3(&packed, dpop_msg)
            .map_err(|e| format!("ed25519_sign_with_packed_v3 failed: {e}"))?;
        signing_vk
            .verify_strict(dpop_msg, &v3_sig)
            .map_err(|e| format!("packed v3 Ed25519 verify_strict failed: {e}"))?;

        if scan_memory {
            assert_positive_control(
                "scenario-8-live-packed-v3",
                &[
                    &v3_x25519,
                    &v3_mlkem_d,
                    &v3_mlkem_z,
                    &v3_ed_seed,
                    &v3_wkek_sentinel,
                ],
            )?;
            assert_zero_residual(
                "scenario-8-live-packed-v3-expanded-scrubbed",
                &[&v3_ed_scalar, &v3_ed_prefix],
            )?;
        }

        let h_packed = registry_b.register_secret(packed);
        let h_wkek = registry_b.register_secret(unwrapped_wkek);
        let report = registry_b.on_app_termination();
        if report.purged_targets != 2 || !h_packed.is_purged() || !h_wkek.is_purged() {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 2 purged targets in scenario 8 packed v3 cleanup, got {}",
                report.purged_targets
            )));
        }
        if !matches!(
            h_packed.with_lock(|buf| ed25519_sign_with_packed_v3(buf, dpop_msg)),
            Err(CryptoError::SecretPurged)
        ) {
            return Err(VerificationFailure::HarnessError(
                "expected SecretPurged when signing from purged packed v3 buffer".to_owned(),
            ));
        }
    }

    if scan_memory {
        assert_zero_residual("scenario-8-post-purge-packed-v3", &all_v3_sentinels)?;
    }

    Ok(())
}

/// Scenario 9 (Story #188): Post-Quantum Hybrid `SealedDraft` seal/open lifecycle,
/// real CSPRNG per-snapshot DEK scrubbing, metadata + multi-chunk plaintext scrubbing,
/// tamper/downgrade failure paths, `PurgeRegistry::on_file_close()`, and zero-residual
/// `/proc/self/mem` + Valgrind verification.
#[allow(clippy::too_many_lines)]
fn scenario_sealed_draft_pq_hybrid_scrubbing(
    policy: MemoryLockPolicy,
    scan_memory: bool,
) -> Result<(), VerificationFailure> {
    println!(
        "[Scenario 9] Post-Quantum Hybrid SealedDraft seal/open, CSPRNG DEK & metadata scrubbing"
    );

    let mlkem_d_sentinel = MaskedSentinel::binary_32(
        "draft_mlkem768_seed_d",
        b"veil-s188-s9-mlkem768-seed-d",
        0x43,
    );
    let mlkem_reject_z_sentinel = MaskedSentinel::binary_32(
        "draft_mlkem768_seed_z",
        b"veil-s188-s9-mlkem768-seed-z",
        0x59,
    );
    let (mlkem_dk_head_sentinel, mlkem_dk_mid_sentinel) =
        derive_mlkem_dk_slice_sentinels(&mlkem_d_sentinel, &mlkem_reject_z_sentinel);
    let x25519_sk_sentinel =
        MaskedSentinel::binary_32("draft_x25519_sk", b"veil-s188-s9-x25519-sk", 0x6D);
    let pt_small_sentinel =
        MaskedSentinel::binary_32("draft_pt_small", b"veil-s188-s9-pt-small-32k", 0x7E);
    let pt_large_sentinel =
        MaskedSentinel::binary_32("draft_pt_large", b"veil-s188-s9-pt-large-160k", 0x8F);
    let filename_sentinel = MaskedSentinel::ascii_token(
        "draft_filename",
        b"veil-s188-s9-filename",
        "draft_sec_",
        ".docx",
        0x35,
    );
    let vpath_sentinel = MaskedSentinel::ascii_token(
        "draft_vpath",
        b"veil-s188-s9-vpath",
        "/Confidential/Drafts/doc_",
        ".docx",
        0x2B,
    );

    let scope = DraftScope::new("usr_s9_draft", "dev_s9_pq", "ws_s9_draft", "res_s9_doc")
        .map_err(|e| format!("DraftScope::new failed: {e}"))?;
    let now = Utc::now();

    let (aes_wire, chacha_wire, classical_wire, aes_dek_sentinel, chacha_dek_sentinel) = {
        let seal_registry = PurgeRegistry::new();
        let seed_buf = MaskedSentinel::materialize_pair_secret(
            &mlkem_d_sentinel,
            &mlkem_reject_z_sentinel,
            policy,
        )?;
        let x25519_buf = x25519_sk_sentinel.materialize_secret(policy)?;
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf)
                .map_err(|e| format!("X25519SecretKey::from_secret_buffer failed: {e}"))?,
            MlKem768SecretSeed::from_secret_buffer(seed_buf)
                .map_err(|e| format!("MlKem768SecretSeed::from_secret_buffer failed: {e}"))?,
        )
        .map_err(|e| format!("HybridClientKeyPair::from_secret_keys failed: {e}"))?;

        // 32 KiB payload (below glibc MMAP_THRESHOLD -> lives in [heap]) for AES-256-GCM.
        let pt_small =
            pt_small_sentinel.materialize_tiled_secret(32 * 1024, MemoryLockPolicy::NoLock)?;
        let meta_small = DraftMetadata::for_plaintext(
            vpath_sentinel.materialize_string()?,
            filename_sentinel.materialize_string()?,
            DraftEditorKind::RichOffice,
            Some("blob_s9_base_01".to_owned()),
            3,
            2,
            now,
            &pt_small,
        )
        .map_err(|e| format!("DraftMetadata::for_plaintext (small) failed: {e}"))?;

        let aes_draft = SealedDraft::seal(
            &scope,
            &meta_small,
            &pt_small,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::Aes256Gcm,
            now,
            policy,
            &seal_registry,
        )
        .map_err(|e| format!("SealedDraft::seal (AES) failed: {e}"))?;

        // Capture the real CSPRNG DEK strictly in XOR-masked form to assert 0 residual bytes.
        let aes_dek_sentinel = {
            let dek_raw = unwrap_key_hybrid_with_policy(
                aes_draft.wrapped_dek(),
                &kp,
                &aes_draft.dek_wrap_aad(),
                policy,
            )
            .map_err(|e| format!("unwrap_key_hybrid_with_policy (AES DEK capture) failed: {e}"))?;
            MaskedSentinel::from_raw_masked("draft_aes_csprng_dek", dek_raw.as_slice(), 0xD1)
        };

        // 160 KiB multi-chunk payload for ChaCha20-Poly1305.
        let pt_large =
            pt_large_sentinel.materialize_tiled_secret(160 * 1024, MemoryLockPolicy::NoLock)?;
        let meta_large = DraftMetadata::for_plaintext(
            vpath_sentinel.materialize_string()?,
            filename_sentinel.materialize_string()?,
            DraftEditorKind::MarkdownWiki,
            None,
            0,
            1,
            now,
            &pt_large,
        )
        .map_err(|e| format!("DraftMetadata::for_plaintext (large) failed: {e}"))?;

        let chacha_draft = SealedDraft::seal(
            &scope,
            &meta_large,
            &pt_large,
            DraftRecipientPublicKey::Hybrid(kp.public_key()),
            CipherSuite::ChaCha20Poly1305,
            now,
            policy,
            &seal_registry,
        )
        .map_err(|e| format!("SealedDraft::seal (ChaCha20) failed: {e}"))?;

        let chacha_dek_sentinel = {
            let dek_raw = unwrap_key_hybrid_with_policy(
                chacha_draft.wrapped_dek(),
                &kp,
                &chacha_draft.dek_wrap_aad(),
                policy,
            )
            .map_err(|e| {
                format!("unwrap_key_hybrid_with_policy (ChaCha20 DEK capture) failed: {e}")
            })?;
            MaskedSentinel::from_raw_masked("draft_chacha_csprng_dek", dek_raw.as_slice(), 0xE2)
        };

        // Also build a classical legacy draft wrapped to the hybrid key's X25519 component
        // to verify anti-downgrade rejection on open.
        let classical_draft = SealedDraft::seal(
            &scope,
            &meta_small,
            &pt_small,
            DraftRecipientPublicKey::ClassicalLegacyV1(&kp.public_key().x25519),
            CipherSuite::Aes256Gcm,
            now,
            policy,
            &seal_registry,
        )
        .map_err(|e| format!("SealedDraft::seal (classical anti-downgrade fixture) failed: {e}"))?;

        let aes_wire = aes_draft
            .to_bytes()
            .map_err(|e| format!("SealedDraft::to_bytes (AES) failed: {e}"))?;
        let chacha_wire = chacha_draft
            .to_bytes()
            .map_err(|e| format!("SealedDraft::to_bytes (ChaCha20) failed: {e}"))?;
        let classical_wire = classical_draft
            .to_bytes()
            .map_err(|e| format!("SealedDraft::to_bytes (classical) failed: {e}"))?;

        (
            aes_wire,
            chacha_wire,
            classical_wire,
            aes_dek_sentinel,
            chacha_dek_sentinel,
        )
    };

    let all_sentinels: [&MaskedSentinel; 11] = [
        &mlkem_d_sentinel,
        &mlkem_reject_z_sentinel,
        &mlkem_dk_head_sentinel,
        &mlkem_dk_mid_sentinel,
        &x25519_sk_sentinel,
        &pt_small_sentinel,
        &pt_large_sentinel,
        &filename_sentinel,
        &vpath_sentinel,
        &aes_dek_sentinel,
        &chacha_dek_sentinel,
    ];

    if scan_memory {
        std::hint::black_box(&aes_wire);
        std::hint::black_box(&chacha_wire);
        assert_zero_residual("scenario-9-post-seal-wire-live", &all_sentinels)?;
    }

    let registry = PurgeRegistry::new();
    {
        let seed_buf = MaskedSentinel::materialize_pair_secret(
            &mlkem_d_sentinel,
            &mlkem_reject_z_sentinel,
            policy,
        )?;
        let x25519_buf = x25519_sk_sentinel.materialize_secret(policy)?;
        let kp = HybridClientKeyPair::from_secret_keys(
            X25519SecretKey::from_secret_buffer(x25519_buf)
                .map_err(|e| format!("X25519SecretKey::from_secret_buffer failed: {e}"))?,
            MlKem768SecretSeed::from_secret_buffer(seed_buf)
                .map_err(|e| format!("MlKem768SecretSeed::from_secret_buffer failed: {e}"))?,
        )
        .map_err(|e| format!("HybridClientKeyPair::from_secret_keys failed: {e}"))?;

        let decoded_aes = SealedDraft::from_bytes(&aes_wire)
            .map_err(|e| format!("SealedDraft::from_bytes (AES) failed: {e}"))?;
        let decoded_chacha = SealedDraft::from_bytes(&chacha_wire)
            .map_err(|e| format!("SealedDraft::from_bytes (ChaCha20) failed: {e}"))?;
        let decoded_classical = SealedDraft::from_bytes(&classical_wire)
            .map_err(|e| format!("SealedDraft::from_bytes (classical) failed: {e}"))?;

        let opened_aes = decoded_aes
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
            .map_err(|e| format!("SealedDraft::open (AES) failed: {e}"))?;
        let opened_chacha = decoded_chacha
            .open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry)
            .map_err(|e| format!("SealedDraft::open (ChaCha20) failed: {e}"))?;

        if opened_aes.plaintext.policy() != MemoryLockPolicy::NoLock
            || opened_chacha.plaintext.policy() != MemoryLockPolicy::NoLock
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 9 opened draft plaintexts did not use bulk MemoryLockPolicy::NoLock"
                    .to_owned(),
            ));
        }
        #[cfg(target_os = "linux")]
        if !(opened_aes.plaintext.is_core_dump_excluded()
            && opened_chacha.plaintext.is_core_dump_excluded())
        {
            return Err(VerificationFailure::HarnessError(
                "Scenario 9 opened draft plaintexts were not core-dump excluded on Linux"
                    .to_owned(),
            ));
        }

        // Exercise 1-bit tamper on encrypted body -> AuthenticationFailed.
        let mut tampered_body_wire = aes_wire.clone();
        if let Some(last) = tampered_body_wire.last_mut() {
            *last ^= 0x01;
        }
        let tampered_body_draft = SealedDraft::from_bytes(&tampered_body_wire)
            .map_err(|e| format!("SealedDraft::from_bytes (tampered body) failed: {e}"))?;
        let body_tamper_res =
            tampered_body_draft.open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry);
        if body_tamper_res.err() != Some(CryptoError::AuthenticationFailed) {
            return Err(VerificationFailure::HarnessError(
                "expected AuthenticationFailed on 1-bit draft body tamper".to_owned(),
            ));
        }

        // Exercise 1-bit tamper on ML-KEM-768 ciphertext -> AuthenticationFailed.
        let mut tampered_kem_wire = chacha_wire.clone();
        // Header (~147B) + wrap prefix (38B) => byte 300 is strictly inside ML-KEM-768 ciphertext.
        if let Some(byte) = tampered_kem_wire.get_mut(300) {
            *byte ^= 0x01;
        }
        let tampered_kem_draft = SealedDraft::from_bytes(&tampered_kem_wire)
            .map_err(|e| format!("SealedDraft::from_bytes (tampered KEM) failed: {e}"))?;
        let kem_tamper_res =
            tampered_kem_draft.open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry);
        if kem_tamper_res.err() != Some(CryptoError::AuthenticationFailed) {
            return Err(VerificationFailure::HarnessError(
                "expected AuthenticationFailed on 1-bit draft KEM ciphertext tamper".to_owned(),
            ));
        }

        // Exercise anti-downgrade: hybrid device keypair must reject classical draft.
        let downgrade_res =
            decoded_classical.open(&scope, DraftDeviceKeyPair::Hybrid(&kp), &registry);
        if !matches!(downgrade_res, Err(CryptoError::EnvelopeValidationFailed(_))) {
            return Err(VerificationFailure::HarnessError(
                "expected EnvelopeValidationFailed when opening classical draft with hybrid keypair"
                    .to_owned(),
            ));
        }

        if scan_memory {
            // While OpenedDraft is live: per-snapshot CSPRNG DEKs and expanded ML-KEM DecapsKey
            // MUST already be scrubbed (0 residual bytes)!
            assert_zero_residual(
                "scenario-9-live-ephemeral-dek-and-dk-scrubbed",
                &[
                    &aes_dek_sentinel,
                    &chacha_dek_sentinel,
                    &mlkem_dk_head_sentinel,
                    &mlkem_dk_mid_sentinel,
                ],
            )?;
            // Live secrets MUST be positively detected in process memory.
            assert_positive_control(
                "scenario-9-live-opened-drafts",
                &[
                    &mlkem_d_sentinel,
                    &mlkem_reject_z_sentinel,
                    &x25519_sk_sentinel,
                    &pt_small_sentinel,
                    &pt_large_sentinel,
                    &filename_sentinel,
                    &vpath_sentinel,
                ],
            )?;
        }

        let h_kp = registry.register_secret(kp);
        let h_aes = registry.register_secret(opened_aes);
        let h_chacha = registry.register_secret(opened_chacha);
        let report = registry.on_file_close();
        if report.purged_targets != 3 {
            return Err(VerificationFailure::HarnessError(format!(
                "expected 3 purged targets in scenario 9, got {}",
                report.purged_targets
            )));
        }
        if !(h_kp.is_purged() && h_aes.is_purged() && h_chacha.is_purged()) {
            return Err(VerificationFailure::HarnessError(
                "expected all scenario 9 handles to report is_purged() == true".to_owned(),
            ));
        }
        let post_purge_read = h_aes.with_lock(|d| d.plaintext.try_as_slice().map(<[u8]>::len));
        if post_purge_read != Err(CryptoError::SecretPurged) {
            return Err(VerificationFailure::HarnessError(format!(
                "expected SecretPurged after purge in scenario 9, got {post_purge_read:?}"
            )));
        }
    }

    if scan_memory {
        std::hint::black_box(&aes_wire);
        std::hint::black_box(&chacha_wire);
        std::hint::black_box(&classical_wire);
        assert_zero_residual("scenario-9-post-close", &all_sentinels)?;
    }

    Ok(())
}

fn parse_args() -> Result<RunMode, String> {
    let mut mode = RunMode::FullScan;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--mode=full-scan" => mode = RunMode::FullScan,
            "--mode=valgrind" => mode = RunMode::Valgrind,
            "--self-test-detect-leak" => mode = RunMode::SelfTestDetectLeak,
            other => {
                return Err(format!(
                    "unknown argument `{other}` (expected --mode=full-scan, --mode=valgrind, or --self-test-detect-leak)"
                ));
            }
        }
    }
    Ok(mode)
}

fn run(mode: RunMode) -> Result<(), VerificationFailure> {
    match mode {
        RunMode::SelfTestDetectLeak => run_self_test_detect_leak(),
        RunMode::FullScan => {
            println!("=== Veil Memory-Scrubbing Verification Harness (mode: full-scan) ===");
            let policy = MemoryLockPolicy::Required;
            scenario_master_key_and_keypair(policy, true)?;
            scenario_full_unwrap_decrypt_close(policy, true)?;
            scenario_streaming_and_rotation(policy, true)?;
            scenario_tamper_path_scrubbing(policy, true)?;
            scenario_signal_and_termination_guards(policy, true)?;
            scenario_wkek_chain_and_wrapped_dek(policy, true)?;
            scenario_hybrid_pq_kem_scrubbing(policy, true)?;
            scenario_ed25519_signing_and_packed_v3_scrubbing(policy, true)?;
            scenario_sealed_draft_pq_hybrid_scrubbing(policy, true)?;
            println!("=== ALL 9 MEMORY-SCRUBBING SCENARIOS PASSED (0 residual secret bytes) ===");
            Ok(())
        }
        RunMode::Valgrind => {
            println!("=== Veil Memory-Scrubbing Verification Harness (mode: valgrind) ===");
            // Under Valgrind, exercise full lifecycles with BestEffort lock policy so
            // Valgrind memcheck inspects every allocation/zeroization/deallocation path.
            let policy = MemoryLockPolicy::BestEffort;
            scenario_master_key_and_keypair(policy, false)?;
            scenario_full_unwrap_decrypt_close(policy, false)?;
            scenario_streaming_and_rotation(policy, false)?;
            scenario_tamper_path_scrubbing(policy, false)?;
            scenario_signal_and_termination_guards(policy, false)?;
            scenario_wkek_chain_and_wrapped_dek(policy, false)?;
            scenario_hybrid_pq_kem_scrubbing(policy, false)?;
            scenario_ed25519_signing_and_packed_v3_scrubbing(policy, false)?;
            scenario_sealed_draft_pq_hybrid_scrubbing(policy, false)?;
            println!("=== ALL 9 VALGRIND LIFECYCLE SCENARIOS COMPLETED CLEANLY ===");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let mode = match parse_args() {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            return ExitCode::from(EXIT_HARNESS_ERROR);
        }
    };

    match run(mode) {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(VerificationFailure::ResidualSentinel(msg)) => {
            eprintln!("FAIL: {msg}");
            ExitCode::from(EXIT_RESIDUAL_SENTINEL)
        }
        Err(VerificationFailure::HarnessError(msg)) => {
            eprintln!("ERROR: {msg}");
            ExitCode::from(EXIT_HARNESS_ERROR)
        }
    }
}
