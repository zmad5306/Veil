//! Handle-anchored, crash-safe local [`EncryptedDraftStore`] for post-quantum
//! [`veil_crypto::SealedDraft`] files (Story #188 / Epic #187).
//!
//! # Security & Zero-Knowledge Invariants
//! - **Strict storage layout**: Encrypted drafts live exclusively under
//!   `<config_dir>/drafts/<opaque_draft_id>.vdraft`, where `<opaque_draft_id>` is
//!   deterministically derived via domain-separated length-prefixed `SHA-256`
//!   (`drf_<64-lowercase-hex>`) over `(user_id, device_id, workspace_id, resource_id)` —
//!   ZERO filenames, virtual paths, titles, or plaintext in filesystem names.
//! - **Hardened ACLs & handle-anchored no-follow I/O**:
//!   - Unix: `0700` directory / `0600` file permissions applied directly on verified handles;
//!     `O_NOFOLLOW | O_DIRECTORY` for directories and `O_NOFOLLOW | O_NONBLOCK` for files
//!     (rejecting symlinks, FIFOs, sockets, device nodes, and hardlinks fail-closed).
//!   - Windows: owner-only inheritance-protected DACLs applied directly on verified handles via
//!     `veil_sandbox::windows::apply_owner_only_protected_dacl_handle` BEFORE any bytes are
//!     written, with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`.
//! - **Crash-safe atomic persistence**: Writes to `<opaque_draft_id>.vdraft.tmp`, calls
//!   `sync_all()`, drops the file handle, re-verifies directory identity and target status,
//!   and atomically renames over `<opaque_draft_id>.vdraft`. Cleans up `.tmp` on failure so
//!   an existing valid draft is never corrupted mid-write.
//! - **Bounded quotas & TTL pruning**: Enforces Veil Desktop's plaintext cap (default 126 MiB),
//!   maximum 64 drafts per `(user_id, device_id)` (allowing in-place overwrite at 64/64), and
//!   configurable TTL expiration (default 7 days).
//! - **Zero-leakage logging & errors**: Never emits decrypted paths, filenames, host paths,
//!   or plaintext in `tracing::*` events or [`DesktopError`] messages.

use core::fmt;
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest as _, Sha256};
use veil_cli::{CliClock, UnlockedDeviceKeypair};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
pub use veil_crypto::draft::{
    DraftDeviceKeyPair, DraftEditorKind, DraftHeader, DraftMetadata, DraftRecipientPublicKey,
    DraftScope, OpenedDraft, SealedDraft,
};
use veil_crypto::{
    CipherSuite, CryptoError, DRAFT_AAD_DOMAIN, HybridPublicKey, KEY_LEN, KeyWrapAlgorithm,
    MAX_DRAFT_OPAQUE_ID_LEN, MAX_ENCRYPTED_DRAFT_BODY_LEN, MAX_ENCRYPTED_DRAFT_METADATA_LEN,
    MAX_ORIGINAL_FILENAME_BYTES, MAX_VIRTUAL_PATH_BYTES, ML_KEM_768_CIPHERTEXT_LEN,
    MemoryLockPolicy, NONCE_LEN, PayloadKey, PurgeRegistry, SecretBuffer, SharedSecretHandle,
    TAG_LEN, X25519_PUBLIC_KEY_LEN, X25519PublicKey, decrypt_bytes_with_policy, inspect_header,
    scrub_stack_frame, unwrap_key_hybrid_from_packed_v3_with_policy, unwrap_key_hybrid_with_policy,
    unwrap_key_with_policy,
};

use crate::document_create::{
    MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES, MAX_UPLOAD_PLAINTEXT_BYTES,
};
use crate::error::DesktopError;

/// Subdirectory under `<config_dir>` holding encrypted `.vdraft` files.
pub const DRAFTS_SUBDIR: &str = "drafts";

/// Canonical file extension for persisted encrypted drafts.
pub const DRAFT_FILE_EXTENSION: &str = "vdraft";

/// Canonical staging suffix for crash-safe atomic writes (`<opaque_draft_id>.vdraft.tmp`).
pub const DRAFT_TMP_SUFFIX: &str = ".vdraft.tmp";

/// Mandatory prefix on every deterministic opaque draft identifier (`drf_<64-lowercase-hex>`).
pub const OPAQUE_DRAFT_ID_PREFIX: &str = veil_crypto::draft::OPAQUE_DRAFT_ID_PREFIX;

/// Default maximum plaintext draft size matching Veil Desktop's upload document cap (126 MiB).
pub const DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES: usize = MAX_UPLOAD_PLAINTEXT_BYTES;

/// Conservative framing overhead above plaintext (outer header + hybrid PQ wrapped DEK +
/// padded encrypted `DraftMetadata` + AEAD chunk tags; 2 MiB).
pub const DRAFT_FRAMING_OVERHEAD_BYTES: usize = MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES;

/// Default maximum number of persisted encrypted drafts per `(user_id, device_id)` pair.
pub const DEFAULT_MAX_DRAFTS_PER_USER_DEVICE: usize = 64;

/// Default encrypted draft time-to-live (7 days = 604,800 seconds).
pub const DEFAULT_DRAFT_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

/// Maximum tolerated forward clock skew (`updated_at > now`) before a persisted draft's outer
/// timestamp is treated as expired/untrusted for TTL pruning and quota accounting (5 minutes).
pub const MAX_DRAFT_FUTURE_CLOCK_SKEW_SECONDS: i64 = 5 * 60;

/// Hard upper bound on entries inspected during a single `<config_dir>/drafts` directory scan
/// (`DoS` protection against unbounded directory flooding).
pub const MAX_DRAFT_DIR_SCAN_ENTRIES: usize = 4_096;

/// Hard upper bound on bytes read when inspecting only an outer `.vdraft` header prefix.
pub const MAX_DRAFT_HEADER_SCAN_BYTES: usize = 8 * 1024;

const OPAQUE_DRAFT_ID_DOMAIN: &[u8] = b"veil-v1-encrypted-draft-id\0";

#[cfg(target_os = "windows")]
const WIN_GENERIC_WRITE: u32 = 0x4000_0000;
#[cfg(target_os = "windows")]
const WIN_FILE_GENERIC_READ: u32 = 0x0012_0089;
#[cfg(target_os = "windows")]
const WIN_READ_CONTROL: u32 = 0x0002_0000;
#[cfg(target_os = "windows")]
const WIN_WRITE_DAC: u32 = 0x0004_0000;
#[cfg(target_os = "windows")]
const WIN_FILE_READ_ATTRIBUTES: u32 = 0x0080;
#[cfg(target_os = "windows")]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(target_os = "windows")]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(target_os = "windows")]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Deterministically derives an opaque, filesystem-safe draft identifier (`drf_<64-lowercase-hex>`)
/// delegating directly to [`veil_crypto::draft::derive_opaque_draft_id`].
///
/// Contains ZERO filenames, virtual paths, titles, or plaintext.
#[must_use]
pub fn derive_opaque_draft_id(
    user_id: &UserId,
    device_id: &DeviceId,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
) -> String {
    if let Ok(id) = veil_crypto::draft::derive_opaque_draft_id(
        user_id.as_str(),
        device_id.as_str(),
        workspace_id.as_str(),
        resource_id.as_str(),
    ) {
        return id;
    }

    // Unreachable for valid veil-core IDs; fallback computes the identical canonical formula
    // without panicking (`clippy::unwrap_used = "deny"`).
    let mut hasher = Sha256::new();
    hasher.update(OPAQUE_DRAFT_ID_DOMAIN);
    for field in [
        user_id.as_str(),
        device_id.as_str(),
        workspace_id.as_str(),
        resource_id.as_str(),
    ] {
        let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_be_bytes());
        hasher.update(field.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    format!("{OPAQUE_DRAFT_ID_PREFIX}{}", hex::encode(digest))
}

/// Returns `true` iff `id` is a valid canonical opaque draft identifier (`drf_<64-lowercase-hex>`).
#[must_use]
pub fn is_valid_opaque_draft_id(id: &str) -> bool {
    veil_crypto::draft::is_valid_opaque_draft_id(id)
}

/// Owned, strictly non-secret recipient device public key cloned from a live
/// [`UnlockedDeviceKeypair`] so [`EncryptedDraftStore::put_draft`] can run inside
/// `spawn_blocking` without holding the `SharedSecretHandle<UnlockedDeviceKeypair>` mutex
/// across hashing, bulk AEAD encryption, or disk I/O (`H-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedDraftRecipientPublicKey {
    /// Post-quantum hybrid `X25519 + ML-KEM-768` device public key (Keystore v2/v3).
    Hybrid(Box<HybridPublicKey>),
    /// Legacy v1 classical `X25519` device public key.
    ClassicalLegacyV1(X25519PublicKey),
}

impl OwnedDraftRecipientPublicKey {
    /// Borrows this owned recipient key as a [`DraftRecipientPublicKey`].
    #[must_use]
    pub fn as_recipient(&self) -> DraftRecipientPublicKey<'_> {
        match self {
            Self::Hybrid(pk) => DraftRecipientPublicKey::Hybrid(pk),
            Self::ClassicalLegacyV1(pk) => DraftRecipientPublicKey::ClassicalLegacyV1(pk),
        }
    }
}

/// Validates that `device_keypair` is NOT purged (`H-1`) and clones ONLY its non-secret
/// public key into an [`OwnedDraftRecipientPublicKey`] (`H-2`).
pub fn extract_owned_recipient_public_key(
    device_keypair: &UnlockedDeviceKeypair,
) -> Result<OwnedDraftRecipientPublicKey, DesktopError> {
    if device_keypair.is_purged() {
        return Err(DesktopError::VaultLocked(
            "local device keypair has been purged; unlock Veil before persisting drafts".to_owned(),
        ));
    }
    Ok(match device_keypair {
        UnlockedDeviceKeypair::Hybrid(kp) => {
            OwnedDraftRecipientPublicKey::Hybrid(Box::new(kp.public_key().clone()))
        }
        UnlockedDeviceKeypair::HybridSigned(kp) => {
            OwnedDraftRecipientPublicKey::Hybrid(Box::new(kp.public_key().clone()))
        }
        UnlockedDeviceKeypair::Classical(kp) => {
            OwnedDraftRecipientPublicKey::ClassicalLegacyV1(*kp.public_key())
        }
    })
}

/// Maps an [`UnlockedDeviceKeypair`] to its corresponding [`DraftRecipientPublicKey`] without
/// allowing silent post-quantum downgrade.
#[must_use]
pub fn recipient_public_key_for_device(
    device_keypair: &UnlockedDeviceKeypair,
) -> DraftRecipientPublicKey<'_> {
    match device_keypair {
        UnlockedDeviceKeypair::Hybrid(kp) => DraftRecipientPublicKey::Hybrid(kp.public_key()),
        UnlockedDeviceKeypair::HybridSigned(kp) => DraftRecipientPublicKey::Hybrid(kp.public_key()),
        UnlockedDeviceKeypair::Classical(kp) => {
            DraftRecipientPublicKey::ClassicalLegacyV1(kp.public_key())
        }
    }
}

fn draft_device_keypair(device_keypair: &UnlockedDeviceKeypair) -> DraftDeviceKeyPair<'_> {
    match device_keypair {
        UnlockedDeviceKeypair::Hybrid(kp) => DraftDeviceKeyPair::Hybrid(kp.as_ref()),
        UnlockedDeviceKeypair::HybridSigned(kp) => {
            DraftDeviceKeyPair::HybridPackedV3(kp.packed_secret())
        }
        UnlockedDeviceKeypair::Classical(kp) => {
            DraftDeviceKeyPair::ClassicalLegacyV1(kp.secret_key())
        }
    }
}

/// Runtime configuration for [`EncryptedDraftStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftStoreConfig {
    /// Base Veil desktop configuration directory (`<config_dir>`; drafts live in `<config_dir>/drafts`).
    pub config_dir: PathBuf,
    /// Maximum age of a persisted encrypted draft before automatic TTL pruning (default: 7 days).
    pub ttl: Duration,
    /// Maximum number of distinct persisted drafts per `(user_id, device_id)` (default: 64).
    pub max_drafts_per_user_device: usize,
    /// Maximum allowed draft plaintext size in bytes (default: 126 MiB).
    pub max_plaintext_bytes: usize,
    /// OS memory-lock policy applied to per-snapshot 256-bit draft DEKs (default: `BestEffort`).
    pub memory_lock_policy: MemoryLockPolicy,
}

impl DraftStoreConfig {
    /// Constructs a [`DraftStoreConfig`] with Veil's hardened production defaults
    /// (7-day TTL, 64 drafts per `(user_id, device_id)`, 126 MiB plaintext cap, `BestEffort` lock).
    #[must_use]
    pub fn new(config_dir: PathBuf) -> Self {
        Self {
            config_dir,
            ttl: Duration::seconds(DEFAULT_DRAFT_TTL_SECONDS),
            max_drafts_per_user_device: DEFAULT_MAX_DRAFTS_PER_USER_DEVICE,
            max_plaintext_bytes: DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES,
            memory_lock_policy: MemoryLockPolicy::BestEffort,
        }
    }

    /// Validates all configuration bounds fail-closed without leaking host paths in errors.
    pub fn validate(&self) -> Result<(), DesktopError> {
        let _ = normalize_config_dir(&self.config_dir)?;
        if self.ttl <= Duration::zero() {
            return Err(DesktopError::Config(
                "encrypted draft store TTL must be strictly positive".to_owned(),
            ));
        }
        if self.max_drafts_per_user_device == 0 {
            return Err(DesktopError::Config(
                "encrypted draft store max_drafts_per_user_device must be at least 1".to_owned(),
            ));
        }
        if self.max_plaintext_bytes == 0
            || self.max_plaintext_bytes > DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES
        {
            return Err(DesktopError::Config(format!(
                "encrypted draft store max_plaintext_bytes must be within 1..={DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES}"
            )));
        }
        Ok(())
    }

    /// Returns the maximum serialized `.vdraft` file size permitted on disk for this configuration.
    #[must_use]
    pub const fn max_draft_file_bytes(&self) -> usize {
        self.max_plaintext_bytes
            .saturating_add(DRAFT_FRAMING_OVERHEAD_BYTES)
    }
}

/// Handle-anchored local store for post-quantum encrypted `.vdraft` snapshots.
pub struct EncryptedDraftStore {
    config: DraftStoreConfig,
    clock: CliClock,
    io_lock: Mutex<()>,
    max_dir_scan_entries: usize,
}

impl fmt::Debug for EncryptedDraftStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedDraftStore")
            .field("ttl_seconds", &self.config.ttl.num_seconds())
            .field(
                "max_drafts_per_user_device",
                &self.config.max_drafts_per_user_device,
            )
            .field("max_plaintext_bytes", &self.config.max_plaintext_bytes)
            .field("memory_lock_policy", &self.config.memory_lock_policy)
            .finish_non_exhaustive()
    }
}

impl EncryptedDraftStore {
    /// Creates an [`EncryptedDraftStore`] under `config_dir` using default quotas, 7-day TTL,
    /// and the system UTC clock.
    pub fn new(config_dir: PathBuf) -> Result<Self, DesktopError> {
        Self::with_config(DraftStoreConfig::new(config_dir))
    }

    /// Creates an [`EncryptedDraftStore`] with an explicit [`DraftStoreConfig`] and the system
    /// UTC clock.
    pub fn with_config(config: DraftStoreConfig) -> Result<Self, DesktopError> {
        Self::with_config_and_clock(config, Arc::new(Utc::now))
    }

    /// Creates an [`EncryptedDraftStore`] with an explicit [`DraftStoreConfig`] and injectable
    /// [`CliClock`] (for deterministic TTL testing).
    pub fn with_config_and_clock(
        mut config: DraftStoreConfig,
        clock: CliClock,
    ) -> Result<Self, DesktopError> {
        config.validate()?;
        config.config_dir = normalize_config_dir(&config.config_dir)?;
        Ok(Self {
            config,
            clock,
            io_lock: Mutex::new(()),
            max_dir_scan_entries: MAX_DRAFT_DIR_SCAN_ENTRIES,
        })
    }

    #[cfg(test)]
    fn with_max_dir_scan_entries(mut self, max_entries: usize) -> Self {
        self.max_dir_scan_entries = max_entries;
        self
    }

    /// Returns the active [`DraftStoreConfig`].
    #[must_use]
    pub const fn config(&self) -> &DraftStoreConfig {
        &self.config
    }

    /// Returns the `<config_dir>/drafts` directory path.
    #[must_use]
    pub fn drafts_dir(&self) -> PathBuf {
        self.config.config_dir.join(DRAFTS_SUBDIR)
    }

    /// Returns the current timestamp from the configured store clock.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Encrypts and atomically persists a local draft for
    /// `(user_id, device_id, workspace_id, resource_id)` to `recipient`.
    ///
    /// Automatically prunes expired drafts scoped to `(user_id, device_id)` before enforcing the
    /// per-`(user_id, device_id)` quota, allows in-place overwrite when already at quota, fails
    /// closed if the directory scan cap is exceeded so quota cannot be bypassed, and guarantees
    /// that an existing valid `.vdraft` file is never corrupted if the write fails.
    #[allow(clippy::too_many_arguments)]
    pub fn put_draft(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient: DraftRecipientPublicKey<'_>,
        metadata: &DraftMetadata,
        plaintext: &SecretBuffer,
        cipher_suite: CipherSuite,
        registry: &PurgeRegistry,
    ) -> Result<DraftHeader, DesktopError> {
        self.put_draft_guarded(
            user_id,
            device_id,
            workspace_id,
            resource_id,
            recipient,
            metadata,
            plaintext,
            cipher_suite,
            registry,
            || Ok(()),
        )
    }

    /// Variant of [`Self::put_draft`] that executes `pre_commit_check` strictly WHILE HOLDING
    /// `self.io_lock` right before the atomic `.vdraft` write/rename (`H-1`, `M-1`).
    ///
    /// Because `delete_all_for_user` (on `logout()`) and `delete_draft` (on Full Save) also
    /// serialize on `self.io_lock`, checking logout/vault-purge/display-protection/save-commit
    /// invariants inside `pre_commit_check` closes the TOCTOU window where an in-flight draft
    /// write could otherwise race past `logout()` or Full Save and leave a zombie `.vdraft`.
    #[allow(clippy::too_many_arguments)]
    pub fn put_draft_guarded<F>(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient: DraftRecipientPublicKey<'_>,
        metadata: &DraftMetadata,
        plaintext: &SecretBuffer,
        cipher_suite: CipherSuite,
        registry: &PurgeRegistry,
        pre_commit_check: F,
    ) -> Result<DraftHeader, DesktopError>
    where
        F: FnOnce() -> Result<(), DesktopError>,
    {
        let plaintext_slice = plaintext.try_as_slice()?;
        if plaintext_slice.len() > self.config.max_plaintext_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "draft plaintext exceeds maximum allowed size of {} byte(s)",
                self.config.max_plaintext_bytes
            )));
        }
        metadata.validate()?;

        let scope = DraftScope::new(
            user_id.as_str(),
            device_id.as_str(),
            workspace_id.as_str(),
            resource_id.as_str(),
        )?;
        let now = (self.clock)();

        // Encrypt & serialize BEFORE acquiring `self.io_lock` so concurrent `logout()` /
        // `delete_draft` / `list_headers` operations never stall behind bulk PQ/AEAD crypto.
        let sealed = SealedDraft::seal(
            &scope,
            metadata,
            plaintext,
            recipient,
            cipher_suite,
            now,
            self.config.memory_lock_policy,
            registry,
        )?;
        let encoded = sealed.to_bytes()?;
        if encoded.len() > self.config.max_draft_file_bytes() {
            return Err(DesktopError::InvalidInput(format!(
                "encoded draft exceeds maximum allowed file size of {} byte(s)",
                self.config.max_draft_file_bytes()
            )));
        }

        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        pre_commit_check()?;

        let anchored = ensure_secure_drafts_dir(&self.config.config_dir)?;
        // Scope pre-write auto-pruning strictly to `(user_id, device_id)` so another user's
        // locked or hardlinked expired draft can never DoS this user's saves.
        let _pruned = self.prune_expired_locked(&anchored, now, Some((user_id, device_id)))?;

        // Enforce bounded per-(user_id, device_id) draft quota while allowing in-place updates.
        // Fails closed with SecurityPolicyViolation if directory scan truncated.
        let existing_other_count = self.count_active_other_drafts_locked(
            &anchored,
            user_id,
            device_id,
            &scope.draft_id,
            now,
        )?;
        if existing_other_count >= self.config.max_drafts_per_user_device {
            return Err(DesktopError::InvalidInput(format!(
                "local encrypted draft quota exceeded (maximum {} drafts per user and device)",
                self.config.max_drafts_per_user_device
            )));
        }

        write_draft_file_atomic(&anchored, &scope.draft_id, &encoded)?;

        tracing::debug!(
            draft_id = %sealed.header().draft_id,
            user_id = %sealed.header().user_id,
            device_id = %sealed.header().device_id,
            workspace_id = %sealed.header().workspace_id,
            resource_id = %sealed.header().resource_id,
            ciphertext_bytes = sealed.header().ciphertext_bytes,
            kem_algorithm = %sealed.header().kem_algorithm,
            "persisted encrypted local draft snapshot"
        );

        Ok(sealed.header().clone())
    }

    /// Convenience wrapper around [`Self::put_draft`] extracting the recipient public key from
    /// an unlocked local [`UnlockedDeviceKeypair`] (preserving PQ hybrid posture with zero
    /// silent downgrade and failing closed with [`DesktopError::VaultLocked`] if purged).
    #[allow(clippy::too_many_arguments)]
    pub fn put_draft_with_keypair(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        device_keypair: &UnlockedDeviceKeypair,
        metadata: &DraftMetadata,
        plaintext: &SecretBuffer,
        cipher_suite: CipherSuite,
        registry: &PurgeRegistry,
    ) -> Result<DraftHeader, DesktopError> {
        if device_keypair.is_purged() {
            return Err(DesktopError::VaultLocked(
                "local device keypair has been purged; unlock Veil before persisting drafts"
                    .to_owned(),
            ));
        }
        self.put_draft(
            user_id,
            device_id,
            workspace_id,
            resource_id,
            recipient_public_key_for_device(device_keypair),
            metadata,
            plaintext,
            cipher_suite,
            registry,
        )
    }

    /// Lists all non-expired, structurally verified opaque [`DraftHeader`] records belonging
    /// strictly to `(user_id, device_id)`, sorted newest `updated_at` first (tie-breaking by
    /// `draft_id` ascending).
    ///
    /// Does NOT require unlocking the local device vault and never creates the `drafts/`
    /// directory if absent.
    pub fn list_headers_for_user_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Vec<DraftHeader>, DesktopError> {
        let now = (self.clock)();
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(Vec::new());
        };

        let scan = scan_vdraft_entries_bounded(&anchored.canonical_dir, self.max_dir_scan_entries)?;
        let mut headers = Vec::new();
        for (draft_id, path) in scan.vdraft_entries {
            match read_draft_header_nofollow(&path, self.config.max_draft_file_bytes()) {
                Ok(Some(header)) => {
                    if !header_matches_filename(&header, &draft_id) {
                        tracing::warn!(
                            draft_id = %draft_id,
                            "skipping encrypted draft whose outer header does not match its opaque filename"
                        );
                        continue;
                    }
                    if is_expired(header.updated_at, now, self.config.ttl) {
                        continue;
                    }
                    if header.user_id == user_id.as_str() && header.device_id == device_id.as_str()
                    {
                        headers.push(header);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable or policy-rejected encrypted draft during header scan"
                    );
                }
            }
        }

        headers.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.draft_id.cmp(&b.draft_id))
        });

        tracing::debug!(
            user_id = %user_id,
            device_id = %device_id,
            draft_count = headers.len(),
            "listed opaque encrypted draft headers for user and device"
        );

        Ok(headers)
    }

    /// Reads, parses, scope-checks, and TTL-checks a persisted `.vdraft` file from disk under
    /// `self.io_lock` WITHOUT requiring or locking `vault_handle` (`H-2`).
    ///
    /// Returns `Ok(None)` if the draft does not exist or has expired (securely deleting an
    /// expired draft without decrypting it).
    pub(crate) fn load_sealed_draft_for_open(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<LoadedSealedDraft>, DesktopError> {
        let scope = DraftScope::new(
            user_id.as_str(),
            device_id.as_str(),
            workspace_id.as_str(),
            resource_id.as_str(),
        )?;
        let now = (self.clock)();

        let wire_bytes = {
            let _guard = self
                .io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
                return Ok(None);
            };

            let target_path = draft_file_path(&anchored.canonical_dir, &scope.draft_id);
            let Some(wire_bytes) =
                read_draft_file_nofollow_bounded(&target_path, self.config.max_draft_file_bytes())?
            else {
                return Ok(None);
            };

            let sealed = SealedDraft::from_bytes(&wire_bytes)?;
            let header = sealed.header();
            if header.draft_id != scope.draft_id
                || header.user_id != scope.user_id
                || header.device_id != scope.device_id
                || header.workspace_id != scope.workspace_id
                || header.resource_id != scope.resource_id
            {
                return Err(DesktopError::SecurityPolicyViolation(
                    "encrypted draft outer header does not match requested scope".to_owned(),
                ));
            }

            if is_expired(header.updated_at, now, self.config.ttl) {
                match secure_remove_regular_file_in_anchored_dir(&anchored, &target_path) {
                    Ok(removed) => {
                        let tmp_path = draft_tmp_path(&anchored.canonical_dir, &scope.draft_id);
                        let _ = remove_regular_tmp_if_present(&anchored, &tmp_path);
                        if removed {
                            tracing::debug!(
                                draft_id = %scope.draft_id,
                                user_id = %user_id,
                                device_id = %device_id,
                                "deleted expired encrypted draft without decrypting"
                            );
                        }
                        return Ok(None);
                    }
                    Err(DesktopError::SecurityPolicyViolation(msg)) => {
                        tracing::warn!(
                            draft_id = %scope.draft_id,
                            user_id = %user_id,
                            device_id = %device_id,
                            error_kind = "security_policy_violation",
                            "refusing to remove tampered or hardlinked expired encrypted draft without decrypting"
                        );
                        return Err(DesktopError::SecurityPolicyViolation(msg));
                    }
                    Err(err) => {
                        tracing::warn!(
                            draft_id = %scope.draft_id,
                            user_id = %user_id,
                            device_id = %device_id,
                            error_kind = err.kind_label(),
                            "failed to remove expired encrypted draft during best-effort cleanup; refusing to decrypt"
                        );
                        return Ok(None);
                    }
                }
            }

            (wire_bytes, sealed)
        };

        let (raw_bytes, sealed) = wire_bytes;
        let (encrypted_metadata, encrypted_body) =
            extract_sealed_draft_ciphertext_segments(&raw_bytes, sealed.header())?;

        Ok(Some(LoadedSealedDraft {
            scope,
            sealed,
            encrypted_metadata,
            encrypted_body,
        }))
    }

    /// Loads, verifies, and decrypts the local encrypted draft for
    /// `(user_id, device_id, workspace_id, resource_id)` while holding `vault_handle`
    /// EXCLUSIVELY for fast KEM decapsulation (`H-2`):
    /// 1. Reads & parses `SealedDraft` from disk BEFORE touching `vault_handle`.
    /// 2. Acquires `vault_handle.with_lock(...)` ONLY to verify `!kp.is_purged()` and unwrap the
    ///    per-snapshot 256-bit DEK via KEM decapsulation, then immediately releases `vault_handle`.
    /// 3. Runs bulk AEAD decryption (`DraftMetadata` + draft body) and digest verification
    ///    OUTSIDE both `vault_handle` and `self.io_lock`, so emergency `lock_session()` /
    ///    `logout()` / display-protection `purge_now()` never blocks behind disk I/O or AEAD.
    pub fn load_and_open_draft_with_vault_handle(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        vault_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
        registry: &PurgeRegistry,
    ) -> Result<Option<OpenedDraft>, DesktopError> {
        let Some(loaded) =
            self.load_sealed_draft_for_open(user_id, device_id, workspace_id, resource_id)?
        else {
            return Ok(None);
        };

        let dek_handle = vault_handle.with_lock(|kp| loaded.unwrap_dek(kp, registry))?;
        let opened = loaded.decrypt_with_dek(&dek_handle, self.config.max_plaintext_bytes)?;

        tracing::debug!(
            draft_id = %opened.header.draft_id,
            user_id = %opened.header.user_id,
            device_id = %opened.header.device_id,
            workspace_id = %opened.header.workspace_id,
            resource_id = %opened.header.resource_id,
            kem_algorithm = %opened.header.kem_algorithm,
            "loaded and decrypted local encrypted draft"
        );

        Ok(Some(opened))
    }

    /// Loads, verifies, and decrypts the local encrypted draft for
    /// `(user_id, device_id, workspace_id, resource_id)` using `device_keypair`.
    ///
    /// Returns `Ok(None)` if the draft does not exist or has expired (securely deleting an
    /// expired draft without decrypting it). Fails closed on purged keypairs, symlinks,
    /// non-regular files, hardlinks, swapped files, wrong device keys, PQ downgrade attempts,
    /// or AEAD authentication failure.
    pub fn load_and_open_draft(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        device_keypair: &UnlockedDeviceKeypair,
        registry: &PurgeRegistry,
    ) -> Result<Option<OpenedDraft>, DesktopError> {
        let Some(loaded) =
            self.load_sealed_draft_for_open(user_id, device_id, workspace_id, resource_id)?
        else {
            return Ok(None);
        };

        let opened = loaded.sealed.open(
            &loaded.scope,
            draft_device_keypair(device_keypair),
            registry,
        )?;
        if opened.plaintext.len() > self.config.max_plaintext_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "decrypted draft plaintext exceeds configured maximum of {} byte(s)",
                self.config.max_plaintext_bytes
            )));
        }

        tracing::debug!(
            draft_id = %opened.header.draft_id,
            user_id = %opened.header.user_id,
            device_id = %opened.header.device_id,
            workspace_id = %opened.header.workspace_id,
            resource_id = %opened.header.resource_id,
            kem_algorithm = %opened.header.kem_algorithm,
            "loaded and decrypted local encrypted draft"
        );

        Ok(Some(opened))
    }

    /// Securely overwrites and deletes ALL encrypted drafts (and regular `.vdraft.tmp`
    /// siblings) matching `(user_id, workspace_id, resource_id)` across all enrolled devices
    /// stored under `<config_dir>/drafts`, leaving other users and other resources untouched.
    pub fn delete_drafts_for_user_resource_all_devices(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<usize, DesktopError> {
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(0);
        };

        let scan = scan_vdraft_entries_bounded(&anchored.canonical_dir, self.max_dir_scan_entries)?;
        let mut deleted_count = 0usize;
        let mut retained_err: Option<DesktopError> = None;
        let mut handled_tmp_ids = HashSet::new();

        for (draft_id, path) in scan.vdraft_entries {
            match read_draft_header_nofollow(&path, self.config.max_draft_file_bytes()) {
                Ok(Some(header))
                    if header.user_id == user_id.as_str()
                        && header.workspace_id == workspace_id.as_str()
                        && header.resource_id == resource_id.as_str() =>
                {
                    match secure_remove_regular_file_in_anchored_dir(&anchored, &path) {
                        Ok(true) => deleted_count = deleted_count.saturating_add(1),
                        Ok(false) => {}
                        Err(err) => {
                            tracing::warn!(
                                draft_id = %draft_id,
                                error_kind = err.kind_label(),
                                "failed to remove encrypted draft during resource deletion cleanup"
                            );
                            record_retained_error(&mut retained_err, err);
                        }
                    }
                    handled_tmp_ids.insert(draft_id.clone());
                    let tmp_path = draft_tmp_path(&anchored.canonical_dir, &draft_id);
                    if let Err(err) = remove_regular_tmp_if_present(&anchored, &tmp_path) {
                        record_retained_error(&mut retained_err, err);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable encrypted draft during resource deletion cleanup"
                    );
                }
            }
        }

        for (draft_id, tmp_path) in scan.tmp_entries {
            if handled_tmp_ids.contains(&draft_id) {
                continue;
            }
            if let Ok(Some(header)) =
                read_draft_header_nofollow(&tmp_path, self.config.max_draft_file_bytes())
                && header.user_id == user_id.as_str()
                && header.workspace_id == workspace_id.as_str()
                && header.resource_id == resource_id.as_str()
            {
                match secure_remove_regular_file_in_anchored_dir(&anchored, &tmp_path) {
                    Ok(true) => deleted_count = deleted_count.saturating_add(1),
                    Ok(false) => {}
                    Err(err) => record_retained_error(&mut retained_err, err),
                }
            }
        }

        if let Some(err) = retained_err {
            return Err(err);
        }

        Ok(deleted_count)
    }

    /// Securely overwrites and deletes the encrypted draft (and any regular `.tmp` sibling)
    /// for `(user_id, device_id, workspace_id, resource_id)`.
    ///
    /// Returns `Ok(true)` if the `.vdraft` file existed and was deleted, `Ok(false)` if absent.
    pub fn delete_draft(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<bool, DesktopError> {
        let draft_id = derive_opaque_draft_id(user_id, device_id, workspace_id, resource_id);

        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(false);
        };

        let target_path = draft_file_path(&anchored.canonical_dir, &draft_id);
        let removed = secure_remove_regular_file_in_anchored_dir(&anchored, &target_path)?;
        let tmp_path = draft_tmp_path(&anchored.canonical_dir, &draft_id);
        let _ = remove_regular_tmp_if_present(&anchored, &tmp_path);

        tracing::debug!(
            draft_id = %draft_id,
            user_id = %user_id,
            device_id = %device_id,
            workspace_id = %workspace_id,
            resource_id = %resource_id,
            removed,
            "completed local encrypted draft deletion"
        );

        Ok(removed)
    }

    /// Securely overwrites and deletes ALL encrypted drafts (and orphaned crash `.vdraft.tmp`
    /// files whose outer header belongs to `user_id`) across every device stored under
    /// `<config_dir>/drafts`, leaving all other users' drafts completely untouched.
    ///
    /// Continues scrubbing all remaining matching entries even if an individual file fails to
    /// remove, and fails closed at the end (prioritizing [`DesktopError::SecurityPolicyViolation`])
    /// if any removal failed or if the directory scan hit the bounded scan cap.
    pub fn delete_all_for_user(&self, user_id: &UserId) -> Result<usize, DesktopError> {
        self.delete_all_matching_user_and_device(user_id, None)
    }

    /// Securely overwrites and deletes ALL encrypted drafts (and orphaned `.vdraft.tmp` files)
    /// belonging to `(user_id, device_id)` under `<config_dir>/drafts`, leaving other users'
    /// and other devices' drafts completely untouched (H-3).
    pub fn delete_all_for_user_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<usize, DesktopError> {
        self.delete_all_matching_user_and_device(user_id, Some(device_id))
    }

    fn delete_all_matching_user_and_device(
        &self,
        user_id: &UserId,
        device_id: Option<&DeviceId>,
    ) -> Result<usize, DesktopError> {
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(0);
        };

        let scan = scan_vdraft_entries_bounded(&anchored.canonical_dir, self.max_dir_scan_entries)?;
        let mut deleted_count = 0usize;
        let mut retained_err: Option<DesktopError> = None;
        let mut handled_tmp_ids = HashSet::new();

        for (draft_id, path) in scan.vdraft_entries {
            match read_draft_header_nofollow(&path, self.config.max_draft_file_bytes()) {
                Ok(Some(header))
                    if header.user_id == user_id.as_str()
                        && device_id.is_none_or(|d| header.device_id == d.as_str()) =>
                {
                    match secure_remove_regular_file_in_anchored_dir(&anchored, &path) {
                        Ok(true) => deleted_count = deleted_count.saturating_add(1),
                        Ok(false) => {}
                        Err(err) => {
                            tracing::warn!(
                                draft_id = %draft_id,
                                error_kind = err.kind_label(),
                                "failed to remove encrypted draft during user draft wipe"
                            );
                            record_retained_error(&mut retained_err, err);
                        }
                    }
                    handled_tmp_ids.insert(draft_id.clone());
                    let tmp_path = draft_tmp_path(&anchored.canonical_dir, &draft_id);
                    if let Err(err) = remove_regular_tmp_if_present(&anchored, &tmp_path) {
                        tracing::warn!(
                            draft_id = %draft_id,
                            error_kind = err.kind_label(),
                            "failed to remove sibling temporary draft during user draft wipe"
                        );
                        record_retained_error(&mut retained_err, err);
                    }
                }
                Ok(_) => {}
                Err(err @ DesktopError::SecurityPolicyViolation(_)) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "policy-rejected encrypted draft encountered during user draft wipe"
                    );
                    record_retained_error(&mut retained_err, err);
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable encrypted draft during user draft wipe"
                    );
                }
            }
        }

        // Scrub any orphaned `.vdraft.tmp` files (e.g. power loss during initial put_draft)
        // whose outer header matches `user_id` (and optional `device_id`).
        self.wipe_orphaned_tmp_entries_for_user_and_device(
            &anchored,
            user_id,
            device_id,
            scan.tmp_entries,
            &handled_tmp_ids,
            &mut deleted_count,
            &mut retained_err,
        );

        if scan.truncated {
            record_retained_error(
                &mut retained_err,
                DesktopError::SecurityPolicyViolation(
                    "encrypted drafts directory exceeded bounded scan limit; user draft wipe may be incomplete"
                        .to_owned(),
                ),
            );
        }

        tracing::debug!(
            user_id = %user_id,
            device_scoped = device_id.is_some(),
            deleted_count,
            had_error = retained_err.is_some(),
            "completed local encrypted draft wipe"
        );

        if let Some(err) = retained_err {
            return Err(err);
        }

        Ok(deleted_count)
    }

    #[allow(clippy::too_many_arguments)]
    fn wipe_orphaned_tmp_entries_for_user_and_device(
        &self,
        anchored: &AnchoredDraftsDir,
        user_id: &UserId,
        device_id: Option<&DeviceId>,
        tmp_entries: Vec<(String, PathBuf)>,
        handled_tmp_ids: &HashSet<String>,
        deleted_count: &mut usize,
        retained_err: &mut Option<DesktopError>,
    ) {
        for (draft_id, tmp_path) in tmp_entries {
            if handled_tmp_ids.contains(&draft_id) {
                continue;
            }
            match read_draft_header_nofollow(&tmp_path, self.config.max_draft_file_bytes()) {
                Ok(Some(header))
                    if header.user_id == user_id.as_str()
                        && device_id.is_none_or(|d| header.device_id == d.as_str()) =>
                {
                    match secure_remove_regular_file_in_anchored_dir(anchored, &tmp_path) {
                        Ok(true) => *deleted_count = deleted_count.saturating_add(1),
                        Ok(false) => {}
                        Err(err) => {
                            tracing::warn!(
                                draft_id = %draft_id,
                                error_kind = err.kind_label(),
                                "failed to remove orphaned temporary draft during user draft wipe"
                            );
                            record_retained_error(retained_err, err);
                        }
                    }
                }
                Ok(_) => {}
                Err(err @ DesktopError::SecurityPolicyViolation(_)) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "policy-rejected temporary draft encountered during user draft wipe"
                    );
                    record_retained_error(retained_err, err);
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable orphaned temporary draft during user draft wipe"
                    );
                }
            }
        }
    }

    /// Reads and structurally verifies the opaque outer [`DraftHeader`] for
    /// `(user_id, device_id, workspace_id, resource_id)` without decrypting payload bytes.
    ///
    /// Returns `Ok(None)` if no draft exists or if the persisted draft has expired.
    /// Fails closed on symlinks, hardlinks, non-regular files, or mismatched outer scope.
    pub fn read_draft_header(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<DraftHeader>, DesktopError> {
        let scope = DraftScope::new(
            user_id.as_str(),
            device_id.as_str(),
            workspace_id.as_str(),
            resource_id.as_str(),
        )?;
        let now = (self.clock)();
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(None);
        };

        let target_path = draft_file_path(&anchored.canonical_dir, &scope.draft_id);
        let Some(header) =
            read_draft_header_nofollow(&target_path, self.config.max_draft_file_bytes())?
        else {
            return Ok(None);
        };
        if header.draft_id != scope.draft_id
            || header.user_id != scope.user_id
            || header.device_id != scope.device_id
            || header.workspace_id != scope.workspace_id
            || header.resource_id != scope.resource_id
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted draft outer header does not match requested scope".to_owned(),
            ));
        }
        if is_expired(header.updated_at, now, self.config.ttl) {
            return Ok(None);
        }
        Ok(Some(header))
    }

    /// Returns `true` iff a non-expired, structurally valid encrypted draft exists on disk
    /// for `(user_id, device_id, workspace_id, resource_id)` without decrypting it.
    pub fn has_draft(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<bool, DesktopError> {
        Ok(self
            .read_draft_header(user_id, device_id, workspace_id, resource_id)?
            .is_some())
    }

    /// Scans `<config_dir>/drafts` and securely removes expired encrypted drafts (and
    /// expired orphaned `.vdraft.tmp` files) scoped strictly to `(user_id, device_id)`.
    ///
    /// Scoped pruning prevents policy-rejected files belonging to other users from causing
    /// cross-user denial of service when listing or autosaving drafts for the active user.
    pub fn prune_expired_for_user_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<usize, DesktopError> {
        let now = (self.clock)();
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(0);
        };

        self.prune_expired_locked(&anchored, now, Some((user_id, device_id)))
    }

    /// Scans `<config_dir>/drafts` and securely removes every encrypted draft (and orphaned
    /// crash `.vdraft.tmp` file) whose timestamp has reached or exceeded the configured TTL
    /// (or exceeds the forward clock-skew tolerance).
    ///
    /// Continues pruning all remaining entries on per-file errors and fails closed at the end
    /// (prioritizing [`DesktopError::SecurityPolicyViolation`]).
    pub fn prune_expired(&self) -> Result<usize, DesktopError> {
        let now = (self.clock)();
        let _guard = self
            .io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(anchored) = anchor_existing_drafts_dir(&self.config.config_dir)? else {
            return Ok(0);
        };

        self.prune_expired_locked(&anchored, now, None)
    }

    #[allow(clippy::too_many_lines)]
    fn prune_expired_locked(
        &self,
        anchored: &AnchoredDraftsDir,
        now: DateTime<Utc>,
        scope_filter: Option<(&UserId, &DeviceId)>,
    ) -> Result<usize, DesktopError> {
        let scan = scan_vdraft_entries_bounded(&anchored.canonical_dir, self.max_dir_scan_entries)?;
        let mut pruned = 0usize;
        let mut retained_err: Option<DesktopError> = None;
        let mut handled_tmp_ids = HashSet::new();

        for (draft_id, path) in scan.vdraft_entries {
            match read_draft_header_nofollow(&path, self.config.max_draft_file_bytes()) {
                Ok(Some(header)) => {
                    if let Some((uid, did)) = scope_filter
                        && (header.user_id != uid.as_str() || header.device_id != did.as_str())
                    {
                        continue;
                    }
                    if is_expired(header.updated_at, now, self.config.ttl) {
                        match secure_remove_regular_file_in_anchored_dir(anchored, &path) {
                            Ok(true) => pruned = pruned.saturating_add(1),
                            Ok(false) => {}
                            Err(err) => {
                                tracing::warn!(
                                    draft_id = %draft_id,
                                    error_kind = err.kind_label(),
                                    "failed to remove expired encrypted draft during TTL prune"
                                );
                                record_retained_error(&mut retained_err, err);
                            }
                        }
                        handled_tmp_ids.insert(draft_id.clone());
                        let tmp_path = draft_tmp_path(&anchored.canonical_dir, &draft_id);
                        if let Err(err) = remove_regular_tmp_if_present(anchored, &tmp_path) {
                            tracing::warn!(
                                draft_id = %draft_id,
                                error_kind = err.kind_label(),
                                "failed to remove sibling temporary draft during TTL prune"
                            );
                            record_retained_error(&mut retained_err, err);
                        }
                    }
                }
                Ok(None) => {}
                Err(err @ DesktopError::SecurityPolicyViolation(_)) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "policy-rejected encrypted draft encountered during TTL prune"
                    );
                    if scope_filter.is_none() {
                        record_retained_error(&mut retained_err, err);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable encrypted draft during TTL prune"
                    );
                }
            }
        }

        // Scrub expired or stale orphaned `.vdraft.tmp` files left behind by mid-write crashes.
        for (draft_id, tmp_path) in scan.tmp_entries {
            if handled_tmp_ids.contains(&draft_id) {
                continue;
            }
            let should_prune = match open_regular_file_nofollow_read(&tmp_path) {
                Ok(Some((file, meta))) => {
                    let max_u64 =
                        u64::try_from(self.config.max_draft_file_bytes()).unwrap_or(u64::MAX);
                    let header_res = if meta.len() <= max_u64 {
                        let scan_limit =
                            u64::try_from(MAX_DRAFT_HEADER_SCAN_BYTES).unwrap_or(u64::MAX);
                        let mut bounded = file.take(scan_limit);
                        SealedDraft::read_header_from_reader(&mut bounded).ok()
                    } else {
                        drop(file);
                        None
                    };
                    if let Some(header) = header_res {
                        if let Some((uid, did)) = scope_filter
                            && (header.user_id != uid.as_str() || header.device_id != did.as_str())
                        {
                            false
                        } else {
                            is_expired(header.updated_at, now, self.config.ttl)
                        }
                    } else if scope_filter.is_none() {
                        meta.modified().is_ok_and(|mtime| {
                            is_expired(DateTime::<Utc>::from(mtime), now, self.config.ttl)
                        })
                    } else {
                        false
                    }
                }
                Ok(None) => false,
                Err(err @ DesktopError::SecurityPolicyViolation(_)) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "policy-rejected temporary draft encountered during TTL prune"
                    );
                    if scope_filter.is_none() {
                        record_retained_error(&mut retained_err, err);
                    }
                    false
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft_id,
                        error_kind = err.kind_label(),
                        "skipping unreadable temporary draft during TTL prune"
                    );
                    false
                }
            };

            if should_prune {
                match secure_remove_regular_file_in_anchored_dir(anchored, &tmp_path) {
                    Ok(true) => pruned = pruned.saturating_add(1),
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            draft_id = %draft_id,
                            error_kind = err.kind_label(),
                            "failed to remove expired orphaned temporary draft during TTL prune"
                        );
                        record_retained_error(&mut retained_err, err);
                    }
                }
            }
        }

        if scan.truncated {
            record_retained_error(
                &mut retained_err,
                DesktopError::SecurityPolicyViolation(
                    "encrypted drafts directory exceeded bounded scan limit during TTL prune"
                        .to_owned(),
                ),
            );
        }

        if pruned > 0 {
            tracing::debug!(
                pruned_count = pruned,
                "pruned expired local encrypted drafts"
            );
        }

        if let Some(err) = retained_err {
            return Err(err);
        }

        Ok(pruned)
    }

    fn count_active_other_drafts_locked(
        &self,
        anchored: &AnchoredDraftsDir,
        user_id: &UserId,
        device_id: &DeviceId,
        excluding_draft_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DesktopError> {
        let scan = scan_vdraft_entries_bounded(&anchored.canonical_dir, self.max_dir_scan_entries)?;
        if scan.truncated {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted drafts directory exceeded bounded scan limit; cannot verify draft quota"
                    .to_owned(),
            ));
        }
        let mut count = 0usize;
        for (draft_id, path) in scan.vdraft_entries {
            if draft_id == excluding_draft_id {
                continue;
            }
            if let Ok(Some(header)) =
                read_draft_header_nofollow(&path, self.config.max_draft_file_bytes())
                && header_matches_filename(&header, &draft_id)
                && !is_expired(header.updated_at, now, self.config.ttl)
                && header.user_id == user_id.as_str()
                && header.device_id == device_id.as_str()
            {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }
}

fn record_retained_error(slot: &mut Option<DesktopError>, err: DesktopError) {
    match slot {
        None => *slot = Some(err),
        Some(existing) => {
            if !matches!(existing, DesktopError::SecurityPolicyViolation(_))
                && matches!(err, DesktopError::SecurityPolicyViolation(_))
            {
                *existing = err;
            }
        }
    }
}

trait ErrorKindLabel {
    fn kind_label(&self) -> &'static str;
}

impl ErrorKindLabel for DesktopError {
    fn kind_label(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::Config(_) => "config",
            Self::SecurityPolicyViolation(_) => "security_policy_violation",
            Self::Io(_) => "io",
            Self::Serialization(_) => "serialization",
            Self::Crypto(_) => "crypto",
            Self::Core(_) => "core",
            Self::Sandbox(_) => "sandbox",
            Self::Runtime(_) => "runtime",
            _ => "other",
        }
    }
}

struct AnchoredDraftsDir {
    canonical_dir: PathBuf,
    dir_handle: File,
}

fn is_expired(updated_at: DateTime<Utc>, now: DateTime<Utc>, ttl: Duration) -> bool {
    let age = now.signed_duration_since(updated_at);
    age >= ttl || age < -Duration::seconds(MAX_DRAFT_FUTURE_CLOCK_SKEW_SECONDS)
}

fn header_matches_filename(header: &DraftHeader, file_stem: &str) -> bool {
    if header.draft_id != file_stem {
        return false;
    }
    veil_crypto::draft::derive_opaque_draft_id(
        &header.user_id,
        &header.device_id,
        &header.workspace_id,
        &header.resource_id,
    )
    .is_ok_and(|derived| derived == file_stem)
}

fn draft_file_path(drafts_dir: &Path, draft_id: &str) -> PathBuf {
    drafts_dir.join(format!("{draft_id}.{DRAFT_FILE_EXTENSION}"))
}

fn draft_tmp_path(drafts_dir: &Path, draft_id: &str) -> PathBuf {
    drafts_dir.join(format!("{draft_id}{DRAFT_TMP_SUFFIX}"))
}

struct DraftDirScan {
    vdraft_entries: Vec<(String, PathBuf)>,
    tmp_entries: Vec<(String, PathBuf)>,
    truncated: bool,
}

fn scan_vdraft_entries_bounded(
    drafts_dir: &Path,
    max_entries: usize,
) -> Result<DraftDirScan, DesktopError> {
    let mut vdraft_entries = Vec::new();
    let mut tmp_entries = Vec::new();
    let mut truncated = false;
    let read_dir = fs::read_dir(drafts_dir)?;
    for (scanned, entry_res) in read_dir.enumerate() {
        if scanned >= max_entries {
            truncated = true;
            tracing::warn!(
                max_entries,
                "reached bounded encrypted drafts directory scan limit"
            );
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(".vdraft") {
            if is_valid_opaque_draft_id(stem) {
                vdraft_entries.push((stem.to_owned(), drafts_dir.join(name_str)));
            }
        } else if let Some(stem) = name_str.strip_suffix(DRAFT_TMP_SUFFIX)
            && is_valid_opaque_draft_id(stem)
        {
            tmp_entries.push((stem.to_owned(), drafts_dir.join(name_str)));
        }
    }
    Ok(DraftDirScan {
        vdraft_entries,
        tmp_entries,
        truncated,
    })
}

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn open_dir_nofollow(dir: &Path) -> Result<File, DesktopError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.access_mode(WIN_FILE_READ_ATTRIBUTES)
            .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let handle = match opts.open(dir) {
        Ok(handle) => handle,
        #[cfg(unix)]
        Err(err)
            if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted drafts directory must be a real non-symlinked directory".to_owned(),
            ));
        }
        Err(err) => return Err(DesktopError::Io(err)),
    };
    let meta = handle.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(DesktopError::SecurityPolicyViolation(
            "encrypted drafts directory must be a real non-symlinked directory".to_owned(),
        ));
    }
    Ok(handle)
}

fn verify_dir_identity(
    dir_path: &Path,
    expected_handle: &File,
    expected_canonical: &Path,
) -> Result<(), DesktopError> {
    let current_meta = fs::symlink_metadata(dir_path)?;
    if is_symlink_or_reparse(&current_meta) || !current_meta.is_dir() {
        return Err(DesktopError::SecurityPolicyViolation(
            "encrypted drafts directory was replaced by a symlink or non-directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let _ = expected_canonical;
        let expected_meta = expected_handle.metadata()?;
        if (current_meta.dev(), current_meta.ino()) != (expected_meta.dev(), expected_meta.ino()) {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted drafts directory identity changed during operation".to_owned(),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_handle;
        let current_canonical = fs::canonicalize(dir_path)?;
        if current_canonical != expected_canonical {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted drafts directory canonical target changed during operation".to_owned(),
            ));
        }
    }
    Ok(())
}

fn ensure_secure_dir_sanitized(dir: &Path) -> Result<(), DesktopError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "encrypted drafts storage directory must be a real non-symlinked directory"
                        .to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        Err(err) => return Err(DesktopError::Io(err)),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_handle = open_dir_nofollow(dir)?;
        dir_handle.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let dir_handle = OpenOptions::new()
            .access_mode(WIN_FILE_GENERIC_READ | WIN_READ_CONTROL | WIN_WRITE_DAC)
            .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        let handle_meta = dir_handle.metadata()?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_dir() {
            return Err(DesktopError::SecurityPolicyViolation(
                "encrypted drafts storage directory must be a real non-symlinked directory"
                    .to_owned(),
            ));
        }
        veil_sandbox::windows::apply_owner_only_protected_dacl_handle(&dir_handle, true).map_err(
            |_| {
                DesktopError::SecurityPolicyViolation(
                    "failed to apply owner-only protected Windows ACL to encrypted drafts directory"
                        .to_owned(),
                )
            },
        )?;
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _dir_handle = open_dir_nofollow(dir)?;
    }

    Ok(())
}

/// Normalizes a caller-supplied `config_dir` path so trailing path separators (`/` or `\`) and
/// redundant `.` (`Component::CurDir`) components can never force POSIX `lstat`/`O_NOFOLLOW` to
/// dereference a symlinked final directory component, while rejecting empty paths, `.`-only paths,
/// and any `..` (`Component::ParentDir`) traversal components fail-closed.
fn normalize_config_dir(path: &Path) -> Result<PathBuf, DesktopError> {
    if path.as_os_str().is_empty() {
        return Err(DesktopError::InvalidInput(
            "encrypted draft store config_dir must not be empty".to_owned(),
        ));
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(DesktopError::InvalidInput(
                    "encrypted draft store config_dir must not contain parent directory (`..`) components"
                        .to_owned(),
                ));
            }
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component);
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        return Err(DesktopError::InvalidInput(
            "encrypted draft store config_dir must resolve to a concrete directory path".to_owned(),
        ));
    }

    Ok(normalized)
}

fn ensure_secure_drafts_dir(config_dir: &Path) -> Result<AnchoredDraftsDir, DesktopError> {
    let config_dir = normalize_config_dir(config_dir)?;
    ensure_secure_dir_sanitized(&config_dir)?;
    let config_handle = open_dir_nofollow(&config_dir)?;
    let canonical_config = fs::canonicalize(&config_dir)?;
    verify_dir_identity(&canonical_config, &config_handle, &canonical_config)?;
    let drafts_path = canonical_config.join(DRAFTS_SUBDIR);
    ensure_secure_dir_sanitized(&drafts_path)?;
    let dir_handle = open_dir_nofollow(&drafts_path)?;
    let canonical_dir = fs::canonicalize(&drafts_path)?;
    verify_dir_identity(&canonical_dir, &dir_handle, &canonical_dir)?;
    Ok(AnchoredDraftsDir {
        canonical_dir,
        dir_handle,
    })
}

fn anchor_existing_drafts_dir(
    config_dir: &Path,
) -> Result<Option<AnchoredDraftsDir>, DesktopError> {
    let config_dir = normalize_config_dir(config_dir)?;
    match fs::symlink_metadata(&config_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "encrypted drafts config root must be a real non-symlinked directory"
                        .to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DesktopError::Io(err)),
    }
    let config_handle = open_dir_nofollow(&config_dir)?;
    let canonical_config = fs::canonicalize(&config_dir)?;
    verify_dir_identity(&canonical_config, &config_handle, &canonical_config)?;
    let drafts_path = canonical_config.join(DRAFTS_SUBDIR);

    match fs::symlink_metadata(&drafts_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "encrypted drafts storage directory must be a real non-symlinked directory"
                        .to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(DesktopError::Io(err)),
    }

    let dir_handle = open_dir_nofollow(&drafts_path)?;
    let canonical_dir = fs::canonicalize(&drafts_path)?;
    verify_dir_identity(&canonical_dir, &dir_handle, &canonical_dir)?;
    Ok(Some(AnchoredDraftsDir {
        canonical_dir,
        dir_handle,
    }))
}

fn open_regular_file_nofollow_read(path: &Path) -> Result<Option<(File, Metadata)>, DesktopError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_BACKUP_SEMANTICS);
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to read symbolic link in encrypted drafts store".to_owned(),
            ));
        }
        Err(err) => return Err(DesktopError::Io(err)),
    };

    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(DesktopError::SecurityPolicyViolation(
            "refusing to read symbolic link or non-regular file in encrypted drafts store"
                .to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to read hardlinked file in encrypted drafts store".to_owned(),
            ));
        }
    }
    Ok(Some((file, meta)))
}

fn read_draft_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, DesktopError> {
    let Some((file, meta)) = open_regular_file_nofollow_read(path)? else {
        return Ok(None);
    };
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(DesktopError::InvalidInput(format!(
            "encrypted draft file exceeds maximum allowed size of {max_bytes} byte(s)"
        )));
    }

    let initial_cap = usize::try_from(meta.len()).unwrap_or(0).min(max_bytes);
    let mut out = Vec::with_capacity(initial_cap);
    let limit = max_u64.saturating_add(1);
    file.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "encrypted draft file exceeds maximum allowed size of {max_bytes} byte(s)"
        )));
    }
    Ok(Some(out))
}

fn read_draft_header_nofollow(
    path: &Path,
    max_file_bytes: usize,
) -> Result<Option<DraftHeader>, DesktopError> {
    let Some((file, meta)) = open_regular_file_nofollow_read(path)? else {
        return Ok(None);
    };
    let max_u64 = u64::try_from(max_file_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(DesktopError::InvalidInput(format!(
            "encrypted draft file exceeds maximum allowed size of {max_file_bytes} byte(s)"
        )));
    }
    let scan_limit = u64::try_from(MAX_DRAFT_HEADER_SCAN_BYTES).unwrap_or(u64::MAX);
    let mut bounded = file.take(scan_limit);
    let header = SealedDraft::read_header_from_reader(&mut bounded)?;
    Ok(Some(header))
}

fn rename_with_windows_retry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: usize = 5;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.kind() == io::ErrorKind::PermissionDenied
                        && attempt + 1 < MAX_ATTEMPTS =>
                {
                    let backoff_ms = 10u64.saturating_mul(u64::try_from(attempt + 1).unwrap_or(1));
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                }
                Err(err) => return Err(err),
            }
        }
        fs::rename(from, to)
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(from, to)
    }
}

fn validate_existing_final_draft_target(path: &Path) -> Result<(), DesktopError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "refusing to overwrite symbolic link or non-regular file in encrypted drafts store"
                        .to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() != 1 {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "refusing to overwrite hardlinked file in encrypted drafts store"
                            .to_owned(),
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(DesktopError::Io(err)),
    }
}

fn write_draft_file_atomic(
    anchored: &AnchoredDraftsDir,
    draft_id: &str,
    encoded: &[u8],
) -> Result<(), DesktopError> {
    if !is_valid_opaque_draft_id(draft_id) {
        return Err(DesktopError::InvalidInput(
            "invalid opaque draft identifier".to_owned(),
        ));
    }

    let final_path = draft_file_path(&anchored.canonical_dir, draft_id);
    let tmp_path = draft_tmp_path(&anchored.canonical_dir, draft_id);

    // Reject symlink/reparse/non-regular/hardlinked destination before staging.
    validate_existing_final_draft_target(&final_path)?;

    // Reject symlink/reparse/non-regular `.tmp` path; safely recover from a stale regular `.tmp`.
    match fs::symlink_metadata(&tmp_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "refusing to use symbolic link or non-regular temporary draft path".to_owned(),
                ));
            }
            let _ = secure_remove_regular_file_in_anchored_dir(anchored, &tmp_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(DesktopError::Io(err)),
    }

    let write_res = (|| -> Result<(), DesktopError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            opts.access_mode(
                WIN_GENERIC_WRITE | WIN_READ_CONTROL | WIN_WRITE_DAC | WIN_FILE_READ_ATTRIBUTES,
            )
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut file = opts.open(&tmp_path)?;
        let handle_meta = file.metadata()?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_file() {
            return Err(DesktopError::SecurityPolicyViolation(
                "temporary draft handle is not a regular non-symlinked file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if handle_meta.nlink() != 1 {
                return Err(DesktopError::SecurityPolicyViolation(
                    "temporary draft handle is unexpectedly hardlinked".to_owned(),
                ));
            }
        }

        // Enforce owner-only ACLs directly on the open handle BEFORE writing any bytes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(target_os = "windows")]
        {
            veil_sandbox::windows::apply_owner_only_protected_dacl_handle(&file, false).map_err(
                |_| {
                    DesktopError::SecurityPolicyViolation(
                        "failed to apply owner-only protected Windows ACL to temporary draft file"
                            .to_owned(),
                    )
                },
            )?;
        }

        file.write_all(encoded)?;
        file.sync_all()?;
        // Explicitly close handle before atomic rename so Windows does not hit sharing violation.
        drop(file);

        verify_dir_identity(
            &anchored.canonical_dir,
            &anchored.dir_handle,
            &anchored.canonical_dir,
        )?;
        validate_existing_final_draft_target(&final_path)?;

        // Atomically replace `final_path` via rename (unlinking the old directory entry and
        // installing the freshly fsynced `.vdraft.tmp` inode without modifying any prior inode).
        rename_with_windows_retry(&tmp_path, &final_path)?;
        #[cfg(unix)]
        {
            let _ = anchored.dir_handle.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = remove_regular_tmp_if_present(anchored, &tmp_path);
    }

    write_res
}

fn remove_regular_tmp_if_present(
    anchored: &AnchoredDraftsDir,
    tmp_path: &Path,
) -> Result<bool, DesktopError> {
    match fs::symlink_metadata(tmp_path) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() => {
            secure_remove_regular_file_in_anchored_dir(anchored, tmp_path)
        }
        Ok(_) => Err(DesktopError::SecurityPolicyViolation(
            "refusing to remove symbolic link or non-regular temporary draft file".to_owned(),
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DesktopError::Io(err)),
    }
}

fn secure_remove_regular_file_in_anchored_dir(
    anchored: &AnchoredDraftsDir,
    path: &Path,
) -> Result<bool, DesktopError> {
    let lstat = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(DesktopError::Io(err)),
    };
    if is_symlink_or_reparse(&lstat) || !lstat.file_type().is_file() {
        return Err(DesktopError::SecurityPolicyViolation(
            "refusing to remove symbolic link or non-regular file in encrypted drafts store"
                .to_owned(),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to remove symbolic link in encrypted drafts store".to_owned(),
            ));
        }
        Err(err) => return Err(DesktopError::Io(err)),
    };

    let handle_meta = file.metadata()?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(DesktopError::SecurityPolicyViolation(
            "refusing to remove symbolic link or non-regular file in encrypted drafts store"
                .to_owned(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (handle_meta.dev(), handle_meta.ino()) != (lstat.dev(), lstat.ino()) {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to remove draft file whose identity changed during open".to_owned(),
            ));
        }
        if handle_meta.nlink() != 1 {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to scrub hardlinked file in encrypted drafts store".to_owned(),
            ));
        }
    }

    scrub_open_regular_file(&mut file, handle_meta.len())?;
    drop(file);

    verify_dir_identity(
        &anchored.canonical_dir,
        &anchored.dir_handle,
        &anchored.canonical_dir,
    )?;

    let pre_unlink = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(DesktopError::Io(err)),
    };
    if is_symlink_or_reparse(&pre_unlink) || !pre_unlink.file_type().is_file() {
        return Err(DesktopError::SecurityPolicyViolation(
            "refusing to unlink path replaced by symbolic link or non-regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (pre_unlink.dev(), pre_unlink.ino()) != (handle_meta.dev(), handle_meta.ino()) {
            return Err(DesktopError::SecurityPolicyViolation(
                "refusing to unlink draft file whose identity changed after scrub".to_owned(),
            ));
        }
    }

    match fs::remove_file(path) {
        Ok(()) => {
            #[cfg(unix)]
            {
                let _ = anchored.dir_handle.sync_all();
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DesktopError::Io(err)),
    }
}

fn scrub_open_regular_file(file: &mut File, file_len: u64) -> Result<(), DesktopError> {
    let max_scrub_bytes =
        u64::try_from(veil_crypto::draft::MAX_SEALED_DRAFT_WIRE_BYTES).unwrap_or(u64::MAX);
    let mut remaining = file_len.min(max_scrub_bytes);
    if remaining > 0 {
        let zeros = vec![0u8; 64 * 1024].into_boxed_slice();
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(zeros.len());
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    Ok(())
}

const DRAFT_METADATA_PADDING_BLOCK: usize = 256;
const INNER_DRAFT_METADATA_VERSION: u8 = 1;
const DRAFT_AAD_PURPOSE_METADATA: u8 = 0x02;
const DRAFT_AAD_PURPOSE_BODY: u8 = 0x03;
const WRAPPED_DEK_CIPHERTEXT_LEN: usize = KEY_LEN + TAG_LEN;

struct DekPurgeOnDropGuard<'a> {
    handle: &'a SharedSecretHandle<PayloadKey>,
}

impl Drop for DekPurgeOnDropGuard<'_> {
    fn drop(&mut self) {
        self.handle.purge_now();
    }
}

/// A parsed, scope-verified, non-expired `.vdraft` loaded from disk without touching
/// `vault_handle`, enabling split KEM decapsulation (under a microsecond `vault_handle` lock)
/// followed by bulk AEAD decryption completely outside `vault_handle` and `io_lock` (`H-2`).
pub(crate) struct LoadedSealedDraft {
    scope: DraftScope,
    sealed: SealedDraft,
    encrypted_metadata: Vec<u8>,
    encrypted_body: Vec<u8>,
}

impl LoadedSealedDraft {
    /// Performs ONLY fast KEM decapsulation + anti-downgrade / cipher-suite verification using
    /// `device_keypair`, registering the unwrapped 256-bit DEK in `registry`.
    ///
    /// Designed to run inside a microsecond `vault_handle.with_lock(...)` critical section and
    /// immediately release `vault_handle` BEFORE bulk AEAD decryption.
    pub(crate) fn unwrap_dek(
        &self,
        device_keypair: &UnlockedDeviceKeypair,
        registry: &PurgeRegistry,
    ) -> Result<SharedSecretHandle<PayloadKey>, DesktopError> {
        if device_keypair.is_purged() {
            return Err(DesktopError::VaultLocked(
                "local device keypair has been purged; unlock Veil before opening drafts"
                    .to_owned(),
            ));
        }

        let header = self.sealed.header();
        let kp = draft_device_keypair(device_keypair);
        if kp.is_hybrid() != header.kem_algorithm.is_hybrid() {
            return Err(DesktopError::Crypto(CryptoError::EnvelopeValidationFailed(
                format!(
                    "SealedDraft KEM algorithm `{}` is incompatible with local device key posture",
                    header.kem_algorithm
                ),
            )));
        }

        let expected_suite = expected_cipher_suite_for_kem(header.kem_algorithm);
        let meta_stream_header = inspect_header(&self.encrypted_metadata)?;
        if meta_stream_header.cipher_suite != expected_suite {
            return Err(DesktopError::Crypto(CryptoError::EnvelopeValidationFailed(
                format!(
                    "SealedDraft encrypted metadata cipher suite `{}` does not match header KEM algorithm `{}`",
                    meta_stream_header.cipher_suite, header.kem_algorithm
                ),
            )));
        }
        let body_stream_header = inspect_header(&self.encrypted_body)?;
        if body_stream_header.cipher_suite != expected_suite {
            return Err(DesktopError::Crypto(CryptoError::EnvelopeValidationFailed(
                format!(
                    "SealedDraft encrypted body cipher suite `{}` does not match header KEM algorithm `{}`",
                    body_stream_header.cipher_suite, header.kem_algorithm
                ),
            )));
        }

        let wrap_aad = self.sealed.dek_wrap_aad();
        let dek_policy = kp.policy();
        let dek_buf = match kp {
            DraftDeviceKeyPair::Hybrid(hybrid_kp) => unwrap_key_hybrid_with_policy(
                self.sealed.wrapped_dek(),
                hybrid_kp,
                &wrap_aad,
                dek_policy,
            )?,
            DraftDeviceKeyPair::HybridPackedV3(packed) => {
                unwrap_key_hybrid_from_packed_v3_with_policy(
                    self.sealed.wrapped_dek(),
                    packed,
                    &wrap_aad,
                    dek_policy,
                )?
            }
            DraftDeviceKeyPair::ClassicalLegacyV1(sk) => {
                unwrap_key_with_policy(self.sealed.wrapped_dek(), sk, &wrap_aad, dek_policy)?
            }
        };
        let dek = PayloadKey::from_secret_buffer(dek_buf)?;
        Ok(registry.register_secret(dek))
    }

    /// Decrypts `DraftMetadata` and the draft body completely OUTSIDE `vault_handle` and
    /// `io_lock`, verifying constant-time `plaintext_sha256` and `max_plaintext_bytes` and
    /// unconditionally purging `dek_handle` before returning.
    pub(crate) fn decrypt_with_dek(
        &self,
        dek_handle: &SharedSecretHandle<PayloadKey>,
        max_plaintext_bytes: usize,
    ) -> Result<OpenedDraft, DesktopError> {
        let _dek_guard = DekPurgeOnDropGuard { handle: dek_handle };
        let header = self.sealed.header();

        let meta_aad = build_draft_metadata_aad(header.format_version, &self.scope)?;
        let mut decrypted_meta = dek_handle.with_lock(|key| {
            decrypt_bytes_with_policy(
                key,
                &meta_aad,
                &self.encrypted_metadata,
                MemoryLockPolicy::NoLock,
            )
        })?;
        let decoded_meta_res = unpad_and_decode_draft_metadata(decrypted_meta.as_slice());
        decrypted_meta.purge();
        let metadata = decoded_meta_res?;

        let meta_digest: [u8; 32] = Sha256::digest(&self.encrypted_metadata).into();
        let body_aad = build_draft_body_aad(header.format_version, &self.scope, &meta_digest)?;
        let plaintext = dek_handle.with_lock(|key| {
            decrypt_bytes_with_policy(
                key,
                &body_aad,
                &self.encrypted_body,
                MemoryLockPolicy::NoLock,
            )
        })?;

        if plaintext.len() > max_plaintext_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "decrypted draft plaintext exceeds configured maximum of {max_plaintext_bytes} byte(s)"
            )));
        }
        let actual_len = u64::try_from(plaintext.len()).map_err(|_| {
            DesktopError::Crypto(CryptoError::MalformedStream(
                "decrypted draft plaintext length overflows u64".to_owned(),
            ))
        })?;
        if actual_len != metadata.plaintext_bytes {
            return Err(DesktopError::Crypto(CryptoError::AuthenticationFailed));
        }
        let computed_digest = sha256_and_scrub(plaintext.as_slice());
        if !ct_eq_32(&computed_digest, &metadata.plaintext_sha256) {
            return Err(DesktopError::Crypto(CryptoError::AuthenticationFailed));
        }

        Ok(OpenedDraft {
            header: header.clone(),
            metadata,
            plaintext,
        })
    }
}

const fn expected_cipher_suite_for_kem(algorithm: KeyWrapAlgorithm) -> CipherSuite {
    match algorithm {
        KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm => CipherSuite::Aes256Gcm,
        KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
        | KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305 => {
            CipherSuite::ChaCha20Poly1305
        }
    }
}

#[inline(never)]
fn sha256_inner(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

#[inline(never)]
fn sha256_and_scrub(bytes: &[u8]) -> [u8; 32] {
    let digest = sha256_inner(bytes);
    scrub_stack_frame();
    digest
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_sealed_draft_ciphertext_segments(
    wire_bytes: &[u8],
    header: &DraftHeader,
) -> Result<(Vec<u8>, Vec<u8>), DesktopError> {
    let mut offset = 4usize + 2 + 1;
    for id in [
        &header.draft_id,
        &header.user_id,
        &header.device_id,
        &header.workspace_id,
        &header.resource_id,
    ] {
        offset = offset
            .checked_add(2)
            .and_then(|n| n.checked_add(id.len()))
            .ok_or_else(|| {
                DesktopError::Crypto(CryptoError::MalformedStream(
                    "SealedDraft header offset overflow".to_owned(),
                ))
            })?;
    }
    let kem_len = if header.kem_algorithm.is_hybrid() {
        ML_KEM_768_CIPHERTEXT_LEN
    } else {
        0
    };
    // updated_at(12) + ciphertext_bytes(8) + envelope_version(2) + key_version(4)
    // + ephemeral_public_key(32) + kem_ct(0|1088) + nonce(12) + wrapped_key_ct(48)
    let fixed_middle = 12usize
        + 8
        + 2
        + 4
        + X25519_PUBLIC_KEY_LEN
        + kem_len
        + NONCE_LEN
        + WRAPPED_DEK_CIPHERTEXT_LEN;
    offset = offset.checked_add(fixed_middle).ok_or_else(|| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "SealedDraft envelope offset overflow".to_owned(),
        ))
    })?;

    let mut cursor = wire_bytes.get(offset..).ok_or_else(|| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "SealedDraft wire payload truncated before metadata segment".to_owned(),
        ))
    })?;

    let meta_len_u32 = read_u32_be_slice(&mut cursor)?;
    let meta_len = usize::try_from(meta_len_u32).map_err(|_| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "encrypted_metadata length overflows usize".to_owned(),
        ))
    })?;
    if meta_len == 0 || meta_len > MAX_ENCRYPTED_DRAFT_METADATA_LEN {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "encrypted_metadata length out of bounds".to_owned(),
        )));
    }
    let encrypted_metadata = read_exact_subslice(&mut cursor, meta_len)?.to_vec();

    let body_len_u64 = read_u64_be_slice(&mut cursor)?;
    let body_len = usize::try_from(body_len_u64).map_err(|_| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "encrypted_body length overflows usize".to_owned(),
        ))
    })?;
    if body_len == 0 || body_len > MAX_ENCRYPTED_DRAFT_BODY_LEN {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "encrypted_body length out of bounds".to_owned(),
        )));
    }
    let encrypted_body = read_exact_subslice(&mut cursor, body_len)?.to_vec();
    if !cursor.is_empty() {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "unexpected trailing bytes in SealedDraft".to_owned(),
        )));
    }

    Ok((encrypted_metadata, encrypted_body))
}

fn append_draft_scope_aad(
    out: &mut Vec<u8>,
    format_version: u16,
    purpose: u8,
    scope: &DraftScope,
) -> Result<(), DesktopError> {
    out.extend_from_slice(DRAFT_AAD_DOMAIN);
    out.extend_from_slice(&format_version.to_be_bytes());
    out.push(purpose);
    for field in [
        &scope.draft_id,
        &scope.user_id,
        &scope.device_id,
        &scope.workspace_id,
        &scope.resource_id,
    ] {
        let len = u32::try_from(field.len()).map_err(|_| {
            DesktopError::Crypto(CryptoError::InvalidMetadata(
                "draft AAD field length overflows u32".to_owned(),
            ))
        })?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    Ok(())
}

fn build_draft_metadata_aad(
    format_version: u16,
    scope: &DraftScope,
) -> Result<Vec<u8>, DesktopError> {
    let mut out = Vec::with_capacity(160);
    append_draft_scope_aad(&mut out, format_version, DRAFT_AAD_PURPOSE_METADATA, scope)?;
    Ok(out)
}

fn build_draft_body_aad(
    format_version: u16,
    scope: &DraftScope,
    encrypted_metadata_sha256: &[u8; 32],
) -> Result<Vec<u8>, DesktopError> {
    let mut out = Vec::with_capacity(192);
    append_draft_scope_aad(&mut out, format_version, DRAFT_AAD_PURPOSE_BODY, scope)?;
    out.extend_from_slice(encrypted_metadata_sha256);
    Ok(out)
}

fn read_exact_subslice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], DesktopError> {
    if cursor.len() < len {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "unexpected EOF while parsing SealedDraft payload".to_owned(),
        )));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_u32_be_slice(cursor: &mut &[u8]) -> Result<u32, DesktopError> {
    let bytes = read_exact_subslice(cursor, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_be_slice(cursor: &mut &[u8]) -> Result<u64, DesktopError> {
    let bytes = read_exact_subslice(cursor, 8)?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_i64_be_slice(cursor: &mut &[u8]) -> Result<i64, DesktopError> {
    let bytes = read_exact_subslice(cursor, 8)?;
    Ok(i64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn read_u32_len_prefixed_utf8(cursor: &mut &[u8], max_len: usize) -> Result<String, DesktopError> {
    let len_u32 = read_u32_be_slice(cursor)?;
    let len = usize::try_from(len_u32).map_err(|_| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "DraftMetadata string length overflows usize".to_owned(),
        ))
    })?;
    if len > max_len {
        return Err(DesktopError::Crypto(CryptoError::InvalidMetadata(
            "DraftMetadata string exceeds maximum length".to_owned(),
        )));
    }
    let raw = read_exact_subslice(cursor, len)?;
    std::str::from_utf8(raw).map(str::to_owned).map_err(|_| {
        DesktopError::Crypto(CryptoError::InvalidMetadata(
            "DraftMetadata string is not valid UTF-8".to_owned(),
        ))
    })
}

#[allow(clippy::manual_is_multiple_of)]
fn unpad_and_decode_draft_metadata(padded: &[u8]) -> Result<DraftMetadata, DesktopError> {
    if padded.len() < DRAFT_METADATA_PADDING_BLOCK
        || padded.len() % DRAFT_METADATA_PADDING_BLOCK != 0
    {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "decrypted DraftMetadata payload failed 256-byte block-alignment invariant".to_owned(),
        )));
    }
    let payload_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]);
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "decrypted DraftMetadata length overflows usize".to_owned(),
        ))
    })?;
    let end = 4usize.checked_add(payload_len_usize).ok_or_else(|| {
        DesktopError::Crypto(CryptoError::MalformedStream(
            "DraftMetadata length overflow".to_owned(),
        ))
    })?;
    if end > padded.len() {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "decrypted DraftMetadata length prefix exceeds padded buffer".to_owned(),
        )));
    }
    let mut non_zero_acc = 0u8;
    for &byte in &padded[end..] {
        non_zero_acc |= byte;
    }
    if non_zero_acc != 0 {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "non-zero byte found in DraftMetadata block padding".to_owned(),
        )));
    }

    let mut cursor = &padded[4..end];
    let ver = read_exact_subslice(&mut cursor, 1)?[0];
    if ver != INNER_DRAFT_METADATA_VERSION {
        return Err(DesktopError::Crypto(CryptoError::UnsupportedFormat(
            format!("unsupported inner DraftMetadata encoding v{ver}"),
        )));
    }

    let mut metadata = DraftMetadata {
        virtual_path: String::new(),
        original_filename: String::new(),
        editor_kind: DraftEditorKind::Basic,
        base_blob_id: None,
        base_blob_version: 0,
        base_key_version: 0,
        saved_at: DateTime::UNIX_EPOCH,
        plaintext_sha256: [0u8; 32],
        plaintext_bytes: 0,
    };

    metadata.virtual_path = read_u32_len_prefixed_utf8(&mut cursor, MAX_VIRTUAL_PATH_BYTES)?;
    metadata.original_filename =
        read_u32_len_prefixed_utf8(&mut cursor, MAX_ORIGINAL_FILENAME_BYTES)?;

    let editor_id = read_exact_subslice(&mut cursor, 1)?[0];
    metadata.editor_kind = DraftEditorKind::from_id(editor_id).ok_or_else(|| {
        DesktopError::Crypto(CryptoError::UnsupportedFormat(format!(
            "unsupported DraftEditorKind id {editor_id}"
        )))
    })?;

    metadata.base_blob_id = match read_exact_subslice(&mut cursor, 1)?[0] {
        0 => None,
        1 => Some(read_u32_len_prefixed_utf8(
            &mut cursor,
            MAX_DRAFT_OPAQUE_ID_LEN,
        )?),
        flag => {
            return Err(DesktopError::Crypto(CryptoError::MalformedStream(format!(
                "invalid DraftMetadata base_blob_id presence flag 0x{flag:02x}"
            ))));
        }
    };

    metadata.base_blob_version = read_u64_be_slice(&mut cursor)?;
    metadata.base_key_version = read_u32_be_slice(&mut cursor)?;
    let secs = read_i64_be_slice(&mut cursor)?;
    let nanos = read_u32_be_slice(&mut cursor)?;
    metadata.saved_at = DateTime::from_timestamp(secs, nanos).ok_or_else(|| {
        DesktopError::Crypto(CryptoError::InvalidMetadata(format!(
            "out-of-range DraftMetadata UTC timestamp ({secs}s, {nanos}ns)"
        )))
    })?;
    let sha_slice = read_exact_subslice(&mut cursor, 32)?;
    metadata.plaintext_sha256.copy_from_slice(sha_slice);
    metadata.plaintext_bytes = read_u64_be_slice(&mut cursor)?;

    if !cursor.is_empty() {
        return Err(DesktopError::Crypto(CryptoError::MalformedStream(
            "unexpected trailing bytes in inner DraftMetadata".to_owned(),
        )));
    }
    metadata.validate()?;
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use tempfile::tempdir;
    use veil_crypto::{ClientKeyPair, HybridClientKeyPair};

    use super::*;

    fn test_ids() -> (UserId, DeviceId, WorkspaceId, ResourceId) {
        (
            UserId::new("usr_unit_alice").unwrap(),
            DeviceId::new("dev_unit_laptop").unwrap(),
            WorkspaceId::new("ws_unit_finance").unwrap(),
            ResourceId::new("res_unit_doc1").unwrap(),
        )
    }

    fn hybrid_keypair() -> UnlockedDeviceKeypair {
        UnlockedDeviceKeypair::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap(),
        ))
    }

    fn classical_keypair() -> UnlockedDeviceKeypair {
        UnlockedDeviceKeypair::Classical(
            ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap(),
        )
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        let mut cfg = DraftStoreConfig::new(PathBuf::new());
        assert!(cfg.validate().is_err());

        cfg.config_dir = PathBuf::from("/tmp/veil-test-unused");
        cfg.ttl = Duration::zero();
        assert!(cfg.validate().is_err());

        cfg.ttl = Duration::seconds(60);
        cfg.max_drafts_per_user_device = 0;
        assert!(cfg.validate().is_err());

        cfg.max_drafts_per_user_device = 1;
        cfg.max_plaintext_bytes = 0;
        assert!(cfg.validate().is_err());

        cfg.max_plaintext_bytes = DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES + 1;
        assert!(cfg.validate().is_err());

        cfg.max_plaintext_bytes = DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES;
        assert!(cfg.validate().is_ok());

        cfg.config_dir = PathBuf::from("sym_cfg/sub/..");
        assert!(matches!(cfg.validate(), Err(DesktopError::InvalidInput(_))));

        cfg.config_dir = PathBuf::from(".");
        assert!(matches!(cfg.validate(), Err(DesktopError::InvalidInput(_))));
    }

    #[test]
    fn normalize_config_dir_strips_trailing_separators_and_rejects_parent_dir() {
        assert!(matches!(
            normalize_config_dir(Path::new("")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new(".")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new("./")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new("./.")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new("..")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new("../cfg")),
            Err(DesktopError::InvalidInput(_))
        ));
        assert!(matches!(
            normalize_config_dir(Path::new("sym_cfg/sub/..")),
            Err(DesktopError::InvalidInput(_))
        ));

        assert_eq!(
            normalize_config_dir(Path::new("sym_cfg/")).unwrap(),
            Path::new("sym_cfg")
        );
        assert_eq!(
            normalize_config_dir(Path::new("sym_cfg/.")).unwrap(),
            Path::new("sym_cfg")
        );
        assert_eq!(
            normalize_config_dir(Path::new("./sym_cfg///./.")).unwrap(),
            Path::new("sym_cfg")
        );

        #[cfg(unix)]
        {
            assert_eq!(
                normalize_config_dir(Path::new("/tmp/sym_cfg/")).unwrap(),
                Path::new("/tmp/sym_cfg")
            );
            assert_eq!(
                normalize_config_dir(Path::new("/tmp/sym_cfg/.")).unwrap(),
                Path::new("/tmp/sym_cfg")
            );
            assert_eq!(
                normalize_config_dir(Path::new("/tmp/sym_cfg///./.")).unwrap(),
                Path::new("/tmp/sym_cfg")
            );
            assert_eq!(
                normalize_config_dir(Path::new("/")).unwrap(),
                Path::new("/")
            );
            assert_eq!(
                normalize_config_dir(Path::new("/.")).unwrap(),
                Path::new("/")
            );
            assert!(matches!(
                normalize_config_dir(Path::new("/tmp/sym_cfg/sub/..")),
                Err(DesktopError::InvalidInput(_))
            ));
        }

        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                normalize_config_dir(Path::new(r"C:\path\sym_cfg\")).unwrap(),
                Path::new(r"C:\path\sym_cfg")
            );
            assert_eq!(
                normalize_config_dir(Path::new(r"C:\path\sym_cfg\.")).unwrap(),
                Path::new(r"C:\path\sym_cfg")
            );
            assert_eq!(
                normalize_config_dir(Path::new(r"C:\")).unwrap(),
                Path::new(r"C:\")
            );
            assert!(matches!(
                normalize_config_dir(Path::new(r"C:\path\sym_cfg\sub\..")),
                Err(DesktopError::InvalidInput(_))
            ));
        }

        // Constructor persists normalized config_dir (stripping trailing `.` and separators).
        let dir = tempdir().unwrap();
        let store = EncryptedDraftStore::new(dir.path().join(".")).unwrap();
        assert_eq!(store.config().config_dir, dir.path());
    }

    #[test]
    fn unit_round_trip_hybrid_and_classical_and_read_only_on_missing_dir() {
        let dir = tempdir().unwrap();
        let store = EncryptedDraftStore::new(dir.path().to_path_buf()).unwrap();
        let (user, dev, ws, res) = test_ids();
        let kp_hybrid = hybrid_keypair();
        let registry = PurgeRegistry::new();

        // Missing drafts dir -> read-only operations return empty/None/false/0 without creating it.
        assert!(!store.drafts_dir().exists());
        assert_eq!(
            store.list_headers_for_user_device(&user, &dev).unwrap(),
            Vec::new()
        );
        assert!(
            store
                .load_and_open_draft(&user, &dev, &ws, &res, &kp_hybrid, &registry)
                .unwrap()
                .is_none()
        );
        assert!(!store.delete_draft(&user, &dev, &ws, &res).unwrap());
        assert_eq!(store.delete_all_for_user(&user).unwrap(), 0);
        assert_eq!(store.prune_expired().unwrap(), 0);
        assert!(!store.drafts_dir().exists());

        // Hybrid PQ put + list + open + delete.
        let pt =
            SecretBuffer::with_policy(b"unit test hybrid draft", MemoryLockPolicy::NoLock).unwrap();
        let meta = DraftMetadata::for_plaintext(
            "/Notes/Hybrid.md",
            "Hybrid.md",
            DraftEditorKind::MarkdownWiki,
            Some("blob_001".to_owned()),
            1,
            1,
            Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap(),
            &pt,
        )
        .unwrap();
        let hdr = store
            .put_draft_with_keypair(
                &user,
                &dev,
                &ws,
                &res,
                &kp_hybrid,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            )
            .unwrap();
        assert!(hdr.kem_algorithm.is_hybrid());
        assert!(is_valid_opaque_draft_id(&hdr.draft_id));
        assert_eq!(hdr.draft_id, derive_opaque_draft_id(&user, &dev, &ws, &res));

        let listed = store.list_headers_for_user_device(&user, &dev).unwrap();
        assert_eq!(listed, vec![hdr]);

        let opened = store
            .load_and_open_draft(&user, &dev, &ws, &res, &kp_hybrid, &registry)
            .unwrap()
            .unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"unit test hybrid draft");
        assert_eq!(opened.metadata, meta);

        // Classical legacy v1 round-trip on separate device.
        let dev_legacy = DeviceId::new("dev_unit_legacy").unwrap();
        let kp_classical = classical_keypair();
        let hdr_c = store
            .put_draft_with_keypair(
                &user,
                &dev_legacy,
                &ws,
                &res,
                &kp_classical,
                &meta,
                &pt,
                CipherSuite::ChaCha20Poly1305,
                &registry,
            )
            .unwrap();
        assert!(!hdr_c.kem_algorithm.is_hybrid());
        let opened_c = store
            .load_and_open_draft(&user, &dev_legacy, &ws, &res, &kp_classical, &registry)
            .unwrap()
            .unwrap();
        assert_eq!(opened_c.plaintext.as_slice(), b"unit test hybrid draft");

        assert!(store.delete_draft(&user, &dev, &ws, &res).unwrap());
        assert!(!store.delete_draft(&user, &dev, &ws, &res).unwrap());
    }

    #[test]
    fn unit_scan_truncation_fails_closed_in_put_delete_all_and_prune() {
        let dir = tempdir().unwrap();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap();
        let clock_state = Arc::new(Mutex::new(t0));
        let clock_clone = Arc::clone(&clock_state);
        let clock: CliClock = Arc::new(move || *clock_clone.lock().unwrap());

        let mut cfg = DraftStoreConfig::new(dir.path().to_path_buf());
        cfg.ttl = Duration::seconds(60);
        let store = EncryptedDraftStore::with_config_and_clock(cfg, clock)
            .unwrap()
            .with_max_dir_scan_entries(6);

        let (user, dev, ws, res1) = test_ids();
        let res2 = ResourceId::new("res_unit_doc2").unwrap();
        let kp = hybrid_keypair();
        let registry = PurgeRegistry::new();
        let pt = SecretBuffer::with_policy(b"truncation test", MemoryLockPolicy::NoLock).unwrap();
        let meta = DraftMetadata::for_plaintext(
            "/Notes/Trunc.md",
            "Trunc.md",
            DraftEditorKind::MarkdownWiki,
            None,
            0,
            1,
            t0,
            &pt,
        )
        .unwrap();

        // Persist 1 valid draft before flooding the drafts/ directory past the bounded cap (6).
        let hdr1 = store
            .put_draft_with_keypair(
                &user,
                &dev,
                &ws,
                &res1,
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            )
            .unwrap();
        let draft1_path = draft_file_path(&store.drafts_dir(), &hdr1.draft_id);
        assert!(draft1_path.is_file());

        // Add 10 junk files so total directory entries (11) > max_dir_scan_entries (6).
        for idx in 0..10 {
            fs::write(store.drafts_dir().join(format!("junk_{idx:02}.txt")), b"x").unwrap();
        }

        // H-1: put_draft MUST fail closed with SecurityPolicyViolation when scan is truncated.
        assert!(matches!(
            store.put_draft_with_keypair(
                &user,
                &dev,
                &ws,
                &res2,
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // H-1: delete_all_for_user MUST fail closed with SecurityPolicyViolation on truncation.
        assert!(matches!(
            store.delete_all_for_user(&user),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // H-1: prune_expired MUST fail closed with SecurityPolicyViolation on truncation.
        *clock_state.lock().unwrap() = t0 + Duration::seconds(120);
        assert!(matches!(
            store.prune_expired(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    fn unit_is_expired_enforces_future_clock_skew_and_retained_error_prioritizes_policy() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap();
        let ttl = Duration::seconds(DEFAULT_DRAFT_TTL_SECONDS);

        // Within tolerance (up to +300s future skew) -> NOT expired.
        assert!(!is_expired(t0, t0, ttl));
        assert!(!is_expired(
            t0 + Duration::seconds(MAX_DRAFT_FUTURE_CLOCK_SKEW_SECONDS),
            t0,
            ttl,
        ));
        // Beyond tolerance (+301s or far-future year) -> EXPIRED.
        assert!(is_expired(
            t0 + Duration::seconds(MAX_DRAFT_FUTURE_CLOCK_SKEW_SECONDS + 1),
            t0,
            ttl,
        ));
        assert!(is_expired(t0 + Duration::days(3650), t0, ttl));

        // record_retained_error prioritizes SecurityPolicyViolation over Io/InvalidInput.
        let mut slot = None;
        record_retained_error(
            &mut slot,
            DesktopError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "locked")),
        );
        assert!(matches!(slot, Some(DesktopError::Io(_))));
        record_retained_error(
            &mut slot,
            DesktopError::SecurityPolicyViolation("hardlink".to_owned()),
        );
        assert!(matches!(
            slot,
            Some(DesktopError::SecurityPolicyViolation(ref msg)) if msg == "hardlink"
        ));
        // Subsequent errors do not overwrite the first SecurityPolicyViolation.
        record_retained_error(
            &mut slot,
            DesktopError::SecurityPolicyViolation("second".to_owned()),
        );
        assert!(matches!(
            slot,
            Some(DesktopError::SecurityPolicyViolation(ref msg)) if msg == "hardlink"
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unit_purged_v3_keypair_rejected_and_split_vault_handle_open_round_trips() {
        use veil_cli::HybridSignedDeviceKeypair;
        use veil_crypto::PACKED_V3_KEYSTORE_PLAINTEXT_LEN;

        let tmp = tempdir().unwrap();
        let store = EncryptedDraftStore::new(tmp.path().to_path_buf()).unwrap();
        let (user, device, ws, _res) = test_ids();
        let registry = PurgeRegistry::new();

        // Construct Keystore v3 (HybridSigned), v2 (Hybrid), and v1 (Classical) keypairs.
        let mut packed_seed = [0u8; PACKED_V3_KEYSTORE_PLAINTEXT_LEN];
        for (idx, byte) in packed_seed.iter_mut().enumerate() {
            *byte = u8::try_from((idx.wrapping_mul(17).wrapping_add(5)) & 0xff).unwrap();
        }
        let packed_buf = SecretBuffer::with_policy(packed_seed, MemoryLockPolicy::NoLock).unwrap();
        let v3_kp = UnlockedDeviceKeypair::HybridSigned(Box::new(
            HybridSignedDeviceKeypair::from_packed_secret_buffer(packed_buf).unwrap(),
        ));
        let v2_kp = UnlockedDeviceKeypair::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ));
        let v1_kp = UnlockedDeviceKeypair::Classical(
            ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        );

        for (label, kp, res_suffix) in [
            ("v3_hybrid_signed", v3_kp, "res_v3"),
            ("v2_hybrid", v2_kp, "res_v2"),
            ("v1_classical", v1_kp, "res_v1"),
        ] {
            let res_id = ResourceId::new(res_suffix).unwrap();
            let pt = SecretBuffer::with_policy(
                format!("draft payload for {label}").as_bytes(),
                MemoryLockPolicy::NoLock,
            )
            .unwrap();
            let meta = DraftMetadata::for_plaintext(
                format!("/Folder/{label}.txt"),
                format!("{label}.txt"),
                DraftEditorKind::Basic,
                Some("blob_1".to_owned()),
                1,
                1,
                Utc::now(),
                &pt,
            )
            .unwrap();

            let vault_handle = registry.register_secret(kp);
            let owned_recipient = vault_handle
                .with_lock(|k| extract_owned_recipient_public_key(k))
                .expect("live keypair must yield owned recipient public key");
            let hdr = store
                .put_draft_guarded(
                    &user,
                    &device,
                    &ws,
                    &res_id,
                    owned_recipient.as_recipient(),
                    &meta,
                    &pt,
                    CipherSuite::Aes256Gcm,
                    &registry,
                    || Ok(()),
                )
                .unwrap();
            assert_eq!(hdr.resource_id, res_suffix);

            // H-2 split open: reads from disk outside vault_handle, holds vault_handle ONLY for
            // KEM decapsulation, and decrypts bulk AEAD outside vault_handle.
            let opened = store
                .load_and_open_draft_with_vault_handle(
                    &user,
                    &device,
                    &ws,
                    &res_id,
                    &vault_handle,
                    &registry,
                )
                .unwrap()
                .expect("draft must open cleanly via split vault handle");
            assert_eq!(opened.metadata.original_filename, format!("{label}.txt"));
            assert_eq!(
                opened.plaintext.as_slice(),
                format!("draft payload for {label}").as_bytes()
            );

            // H-1: Purging the keypair (especially Keystore v3 HybridSigned where public_key
            // remains populated) MUST fail closed with VaultLocked everywhere!
            vault_handle.purge_now();
            assert!(vault_handle.is_purged());

            assert!(matches!(
                vault_handle.with_lock(|k| extract_owned_recipient_public_key(k)),
                Err(DesktopError::VaultLocked(_))
            ));
            let res_purged_write = ResourceId::new(format!("{res_suffix}_after_purge")).unwrap();
            assert!(matches!(
                vault_handle.with_lock(|k| store.put_draft_with_keypair(
                    &user,
                    &device,
                    &ws,
                    &res_purged_write,
                    k,
                    &meta,
                    &pt,
                    CipherSuite::Aes256Gcm,
                    &registry,
                )),
                Err(DesktopError::VaultLocked(_))
            ));
            assert!(
                !store
                    .has_draft(&user, &device, &ws, &res_purged_write)
                    .unwrap(),
                "purged {label} keypair must NEVER write a zombie .vdraft"
            );
            assert!(matches!(
                vault_handle.with_lock(
                    |k| store.load_and_open_draft(&user, &device, &ws, &res_id, k, &registry)
                ),
                Err(DesktopError::Crypto(veil_crypto::CryptoError::SecretPurged))
            ));
            assert!(matches!(
                store.load_and_open_draft_with_vault_handle(
                    &user,
                    &device,
                    &ws,
                    &res_id,
                    &vault_handle,
                    &registry,
                ),
                Err(DesktopError::VaultLocked(_))
            ));
        }

        // H-1/M-1: put_draft_guarded aborts BEFORE writing .vdraft if pre_commit_check fails.
        let fresh_kp = UnlockedDeviceKeypair::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ));
        let pt = SecretBuffer::with_policy(b"aborted draft", MemoryLockPolicy::NoLock).unwrap();
        let meta = DraftMetadata::for_plaintext(
            "/Aborted.txt",
            "Aborted.txt",
            DraftEditorKind::Basic,
            None,
            1,
            1,
            Utc::now(),
            &pt,
        )
        .unwrap();
        let guarded_res = ResourceId::new("res_guarded_abort").unwrap();
        let recipient = extract_owned_recipient_public_key(&fresh_kp).unwrap();
        let abort_err = store
            .put_draft_guarded(
                &user,
                &device,
                &ws,
                &guarded_res,
                recipient.as_recipient(),
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
                || {
                    Err(DesktopError::SessionLocked(
                        "logged out mid-write".to_owned(),
                    ))
                },
            )
            .unwrap_err();
        assert!(matches!(abort_err, DesktopError::SessionLocked(_)));
        assert!(!store.has_draft(&user, &device, &ws, &guarded_res).unwrap());
    }

    #[test]
    fn unit_delete_drafts_for_user_resource_all_devices_scopes_strictly() {
        let tmp = tempdir().unwrap();
        let store = EncryptedDraftStore::new(tmp.path().to_path_buf()).unwrap();
        let registry = PurgeRegistry::new();
        let kp = UnlockedDeviceKeypair::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ));
        let user_a = UserId::new("usr_a").unwrap();
        let user_b = UserId::new("usr_b").unwrap();
        let dev_1 = DeviceId::new("dev_1").unwrap();
        let dev_2 = DeviceId::new("dev_2").unwrap();
        let ws = WorkspaceId::new("ws_shared").unwrap();
        let res_target = ResourceId::new("doc_target").unwrap();
        let res_other = ResourceId::new("doc_keep").unwrap();

        let pt =
            SecretBuffer::with_policy(b"multi-device draft", MemoryLockPolicy::NoLock).unwrap();
        let meta = DraftMetadata::for_plaintext(
            "/Target.txt",
            "Target.txt",
            DraftEditorKind::Basic,
            None,
            1,
            1,
            Utc::now(),
            &pt,
        )
        .unwrap();

        for (u, d, r) in [
            (&user_a, &dev_1, &res_target),
            (&user_a, &dev_2, &res_target),
            (&user_a, &dev_1, &res_other),
            (&user_b, &dev_1, &res_target),
        ] {
            store
                .put_draft_with_keypair(
                    u,
                    d,
                    &ws,
                    r,
                    &kp,
                    &meta,
                    &pt,
                    CipherSuite::Aes256Gcm,
                    &registry,
                )
                .unwrap();
        }

        let removed = store
            .delete_drafts_for_user_resource_all_devices(&user_a, &ws, &res_target)
            .unwrap();
        assert_eq!(removed, 2);
        assert!(!store.has_draft(&user_a, &dev_1, &ws, &res_target).unwrap());
        assert!(!store.has_draft(&user_a, &dev_2, &ws, &res_target).unwrap());
        assert!(store.has_draft(&user_a, &dev_1, &ws, &res_other).unwrap());
        assert!(store.has_draft(&user_b, &dev_1, &ws, &res_target).unwrap());
    }
}
