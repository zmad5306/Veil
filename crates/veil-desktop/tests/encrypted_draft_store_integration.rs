//! Comprehensive integration tests for Veil Desktop's handle-anchored local
//! [`EncryptedDraftStore`] (Story #188 / Epic #187).
//!
//! Covers:
//! - Hybrid PQ (`X25519 + ML-KEM-768`) and legacy v1 classical (`X25519`) round-trips
//! - Anti-downgrade enforcement and `PurgeRegistry` scrubbing
//! - Unix `0700`/`0600` permissions and Windows owner-only protected DACLs
//! - Symlink, reparse-point, directory, FIFO, and hardlink fail-closed rejection
//! - Crash-safe atomic overwrite & stale `.vdraft.tmp` recovery
//! - Plaintext size cap, 64-draft per-`(user_id, device_id)` quota, and TTL pruning via `CliClock`
//! - Cross-user / cross-device isolation, `delete_all_for_user`, and swapped-file tamper rejection
//! - Recursive disk-scan + Debug/error hygiene asserting ZERO filenames, paths, or plaintext on disk

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, TimeZone as _, Utc};
use tempfile::tempdir;
use veil_cli::{CliClock, UnlockedDeviceKeypair};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, ClientKeyPair, CryptoError, HybridClientKeyPair, MemoryLockPolicy, PurgeRegistry,
    SecretBuffer,
};
use veil_desktop::{
    DEFAULT_DRAFT_TTL_SECONDS, DEFAULT_MAX_DRAFTS_PER_USER_DEVICE, DRAFT_FILE_EXTENSION,
    DRAFT_TMP_SUFFIX, DesktopError, DraftEditorKind, DraftMetadata, DraftRecipientPublicKey,
    DraftStoreConfig, EncryptedDraftStore, derive_opaque_draft_id, is_valid_opaque_draft_id,
};

fn uid(raw: &str) -> UserId {
    UserId::new(raw).unwrap()
}

fn did(raw: &str) -> DeviceId {
    DeviceId::new(raw).unwrap()
}

fn wid(raw: &str) -> WorkspaceId {
    WorkspaceId::new(raw).unwrap()
}

fn rid(raw: &str) -> ResourceId {
    ResourceId::new(raw).unwrap()
}

fn hybrid_kp() -> UnlockedDeviceKeypair {
    UnlockedDeviceKeypair::Hybrid(Box::new(
        HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap(),
    ))
}

fn classical_kp() -> UnlockedDeviceKeypair {
    UnlockedDeviceKeypair::Classical(ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap())
}

fn pt_buf(bytes: &[u8]) -> SecretBuffer {
    SecretBuffer::with_policy(bytes, MemoryLockPolicy::NoLock).unwrap()
}

fn make_meta(
    vpath: &str,
    filename: &str,
    editor_kind: DraftEditorKind,
    base_blob_id: Option<&str>,
    plaintext: &SecretBuffer,
    saved_at: DateTime<Utc>,
) -> DraftMetadata {
    DraftMetadata::for_plaintext(
        vpath,
        filename,
        editor_kind,
        base_blob_id.map(str::to_owned),
        4,
        2,
        saved_at,
        plaintext,
    )
    .unwrap()
}

fn controllable_clock(initial: DateTime<Utc>) -> (Arc<Mutex<DateTime<Utc>>>, CliClock) {
    let current = Arc::new(Mutex::new(initial));
    let clock_state = Arc::clone(&current);
    let clock: CliClock = Arc::new(move || *clock_state.lock().unwrap());
    (current, clock)
}

#[test]
fn hybrid_pq_and_classical_round_trips_empty_multichunk_and_anti_downgrade() {
    let dir = tempdir().unwrap();
    let store = EncryptedDraftStore::new(dir.path().to_path_buf()).unwrap();
    let registry = PurgeRegistry::new();
    let user = uid("usr_int_alice");
    let dev_pq = did("dev_int_pq");
    let dev_v1 = did("dev_int_v1");
    let ws = wid("ws_int_corp");
    let now = Utc.with_ymd_and_hms(2026, 12, 12, 15, 0, 0).unwrap();

    let kp_pq = hybrid_kp();
    let kp_v1 = classical_kp();

    // 1. Empty draft (0 bytes) with AES-256-GCM + Hybrid PQ using public key directly.
    let res_empty = rid("res_empty");
    let pt_empty = pt_buf(b"");
    let meta_empty = make_meta(
        "/Drafts/Empty.txt",
        "Empty.txt",
        DraftEditorKind::Basic,
        None,
        &pt_empty,
        now,
    );
    let hdr_empty = store
        .put_draft(
            &user,
            &dev_pq,
            &ws,
            &res_empty,
            DraftRecipientPublicKey::Hybrid(kp_pq.hybrid_public_key().unwrap()),
            &meta_empty,
            &pt_empty,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    assert!(hdr_empty.kem_algorithm.is_hybrid());

    // 2. Multi-chunk (> 64 KiB) draft with ChaCha20-Poly1305 + Hybrid PQ.
    let res_large = rid("res_large");
    let large_bytes = vec![0x5Au8; 140 * 1024 + 19];
    let pt_large = pt_buf(&large_bytes);
    let meta_large = make_meta(
        "/Finance/Board-Deck.pptx",
        "Board-Deck.pptx",
        DraftEditorKind::RichOffice,
        Some("blob_live_999"),
        &pt_large,
        now,
    );
    let hdr_large = store
        .put_draft_with_keypair(
            &user,
            &dev_pq,
            &ws,
            &res_large,
            &kp_pq,
            &meta_large,
            &pt_large,
            CipherSuite::ChaCha20Poly1305,
            &registry,
        )
        .unwrap();
    assert!(hdr_large.kem_algorithm.is_hybrid());

    let listed = store.list_headers_for_user_device(&user, &dev_pq).unwrap();
    assert_eq!(listed.len(), 2);

    let opened_empty = store
        .load_and_open_draft(&user, &dev_pq, &ws, &res_empty, &kp_pq, &registry)
        .unwrap()
        .unwrap();
    assert!(opened_empty.plaintext.is_empty());
    assert_eq!(opened_empty.metadata, meta_empty);

    let opened_large = store
        .load_and_open_draft(&user, &dev_pq, &ws, &res_large, &kp_pq, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(opened_large.plaintext.as_slice(), large_bytes.as_slice());
    assert_eq!(opened_large.metadata, meta_large);

    // PurgeRegistry scrubs OpenedDraft fail-closed.
    let h_large = registry.register_secret(opened_large);
    let report = registry.on_file_close();
    assert_eq!(report.purged_targets, 1);
    assert!(h_large.is_purged());
    assert_eq!(
        h_large.with_lock(|d| d.plaintext.try_as_slice().map(<[u8]>::len)),
        Err(CryptoError::SecretPurged)
    );

    // 3. Classical legacy v1 device round-trip.
    let res_v1 = rid("res_v1");
    let pt_v1 = pt_buf(b"legacy classical draft body");
    let meta_v1 = make_meta(
        "/Wiki/Legacy.md",
        "Legacy.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt_v1,
        now,
    );
    let hdr_v1 = store
        .put_draft_with_keypair(
            &user,
            &dev_v1,
            &ws,
            &res_v1,
            &kp_v1,
            &meta_v1,
            &pt_v1,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    assert!(!hdr_v1.kem_algorithm.is_hybrid());
    let opened_v1 = store
        .load_and_open_draft(&user, &dev_v1, &ws, &res_v1, &kp_v1, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(
        opened_v1.plaintext.as_slice(),
        b"legacy classical draft body"
    );

    // 4. Anti-downgrade: classical draft sealed to a hybrid device's X25519 key MUST fail when
    // opened with the hybrid device keypair.
    let res_downgrade = rid("res_downgrade");
    let _hdr_downgrade = store
        .put_draft(
            &user,
            &dev_pq,
            &ws,
            &res_downgrade,
            DraftRecipientPublicKey::ClassicalLegacyV1(kp_pq.x25519_public_key()),
            &meta_v1,
            &pt_v1,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    let downgrade_err = store
        .load_and_open_draft(&user, &dev_pq, &ws, &res_downgrade, &kp_pq, &registry)
        .unwrap_err();
    assert!(matches!(
        downgrade_err,
        DesktopError::Crypto(CryptoError::EnvelopeValidationFailed(_))
    ));
}

#[test]
fn permissions_and_acls_enforced_on_unix_and_windows() {
    let dir = tempdir().unwrap();
    let config_dir = dir.path().join("veil-config");
    fs::create_dir_all(&config_dir).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Deliberately start with overly permissive 0o755 to verify store tightens to 0o700.
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let store = EncryptedDraftStore::new(config_dir.clone()).unwrap();
    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res) = (
        uid("usr_acl"),
        did("dev_acl"),
        wid("ws_acl"),
        rid("res_acl"),
    );
    let pt = pt_buf(b"acl hardened draft");
    let meta = make_meta(
        "/Secure/Policy.docx",
        "Policy.docx",
        DraftEditorKind::RichOffice,
        None,
        &pt,
        Utc::now(),
    );

    let hdr = store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    let draft_file = store
        .drafts_dir()
        .join(format!("{}.{DRAFT_FILE_EXTENSION}", hdr.draft_id));
    assert!(draft_file.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(store.drafts_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&draft_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(target_os = "windows")]
    {
        for target in [store.drafts_dir(), draft_file] {
            let snap = veil_sandbox::windows::inspect_path_dacl(&target).unwrap();
            assert!(
                snap.dacl_protected,
                "expected SE_DACL_PROTECTED on {target:?}"
            );
            assert!(
                !snap.has_inherited_ace,
                "expected zero inherited ACEs on {target:?}"
            );
            assert_ne!(snap.ace_sids, [] as [String; 0]);
            assert!(
                !snap
                    .ace_sids
                    .iter()
                    .any(|sid| sid == "S-1-1-0" || sid == "S-1-5-32-545"),
                "unexpected broad group ACE in Windows DACL: {:?}",
                snap.ace_sids
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn symlink_directory_fifo_and_hardlink_attacks_rejected_fail_closed() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let dir = tempdir().unwrap();
    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res) = (
        uid("usr_sym"),
        did("dev_sym"),
        wid("ws_sym"),
        rid("res_sym"),
    );
    let pt = pt_buf(b"protected draft payload");
    let meta = make_meta(
        "/Docs/Target.md",
        "Target.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt,
        Utc::now(),
    );

    // 1. Symlinked `<config_dir>` rejected across all operations.
    let real_cfg = dir.path().join("real_cfg");
    fs::create_dir_all(&real_cfg).unwrap();
    let sym_cfg = dir.path().join("sym_cfg");
    symlink(&real_cfg, &sym_cfg).unwrap();
    let sym_cfg_store = EncryptedDraftStore::new(sym_cfg).unwrap();
    assert!(matches!(
        sym_cfg_store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_cfg_store.list_headers_for_user_device(&user, &dev),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_cfg_store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_cfg_store.delete_draft(&user, &dev, &ws, &res),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_cfg_store.delete_all_for_user(&user),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_cfg_store.prune_expired(),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 2. Symlinked `<config_dir>/drafts` rejected across all operations.
    let cfg_with_sym_drafts = dir.path().join("cfg_sym_drafts");
    let outside_dir = dir.path().join("outside_dir");
    fs::create_dir_all(&cfg_with_sym_drafts).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    symlink(&outside_dir, cfg_with_sym_drafts.join("drafts")).unwrap();
    let sym_drafts_store = EncryptedDraftStore::new(cfg_with_sym_drafts).unwrap();
    assert!(matches!(
        sym_drafts_store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        sym_drafts_store.list_headers_for_user_device(&user, &dev),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 3. Symlinked `<draft_id>.vdraft` pointing outside drafts/ rejected without modifying target.
    let cfg_normal = dir.path().join("cfg_normal");
    let store = EncryptedDraftStore::new(cfg_normal).unwrap();
    fs::create_dir_all(store.drafts_dir()).unwrap();
    let outside_sentinel = dir.path().join("outside_sentinel.txt");
    fs::write(&outside_sentinel, b"DO_NOT_TOUCH_SENTINEL").unwrap();

    let draft_id = derive_opaque_draft_id(&user, &dev, &ws, &res);
    let draft_path = store
        .drafts_dir()
        .join(format!("{draft_id}.{DRAFT_FILE_EXTENSION}"));
    symlink(&outside_sentinel, &draft_path).unwrap();

    assert!(matches!(
        store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        store.delete_draft(&user, &dev, &ws, &res),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert_eq!(
        fs::read(&outside_sentinel).unwrap(),
        b"DO_NOT_TOUCH_SENTINEL"
    );
    fs::remove_file(&draft_path).unwrap();

    // 4. Symlinked `<draft_id>.vdraft.tmp` rejected without touching outside target OR good draft.
    store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    let tmp_path = store
        .drafts_dir()
        .join(format!("{draft_id}{DRAFT_TMP_SUFFIX}"));
    symlink(&outside_sentinel, &tmp_path).unwrap();
    assert!(matches!(
        store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert_eq!(
        fs::read(&outside_sentinel).unwrap(),
        b"DO_NOT_TOUCH_SENTINEL"
    );
    // Existing good draft remains readable!
    let still_good = store
        .load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(still_good.plaintext.as_slice(), b"protected draft payload");
    fs::remove_file(&tmp_path).unwrap();

    // 5. Hardlink on `<draft_id>.vdraft` rejected on secure delete (nlink != 1).
    let hardlink_alias = dir.path().join("hardlink_alias.bin");
    fs::hard_link(&draft_path, &hardlink_alias).unwrap();
    assert!(matches!(
        store.delete_draft(&user, &dev, &ws, &res),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    fs::remove_file(&hardlink_alias).unwrap();
    assert!(store.delete_draft(&user, &dev, &ws, &res).unwrap());

    // 6. Directory placed at `<draft_id>.vdraft` rejected fail-closed.
    fs::create_dir(&draft_path).unwrap();
    assert!(matches!(
        store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    fs::remove_dir(&draft_path).unwrap();

    // 7. FIFO (named pipe) placed at `<draft_id>.vdraft` rejected without blocking!
    let status = Command::new("mkfifo").arg(&draft_path).status();
    if let Ok(exit) = status
        && exit.success()
    {
        assert!(matches!(
            store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.delete_draft(&user, &dev, &ws, &res),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        fs::remove_file(&draft_path).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn symlinked_config_dir_with_trailing_slash_or_dot_rejected_across_all_operations() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    let dir = tempdir().unwrap();
    let real_cfg = dir.path().join("real_cfg_trailing");
    fs::create_dir_all(&real_cfg).unwrap();
    // Deliberately set 0o755 so we can verify no operation ever chmods the symlink target.
    fs::set_permissions(&real_cfg, fs::Permissions::from_mode(0o755)).unwrap();

    let sym_cfg = dir.path().join("sym_cfg_trailing");
    symlink(&real_cfg, &sym_cfg).unwrap();

    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res) = (
        uid("usr_sym_trail"),
        did("dev_sym_trail"),
        wid("ws_sym_trail"),
        rid("res_sym_trail"),
    );
    let pt = pt_buf(b"never follow symlinked config_dir");
    let meta = make_meta(
        "/Docs/Trailing.md",
        "Trailing.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt,
        Utc::now(),
    );

    // ParentDir (`..`) traversal evasion must fail closed at store construction.
    assert!(matches!(
        EncryptedDraftStore::new(sym_cfg.join("sub").join("..")),
        Err(DesktopError::InvalidInput(_))
    ));

    let variants = [
        PathBuf::from(format!("{}/", sym_cfg.display())),
        sym_cfg.join("."),
        PathBuf::from(format!("{}///./", sym_cfg.display())),
    ];

    for variant_path in variants {
        let store = EncryptedDraftStore::new(variant_path).unwrap();
        assert!(matches!(
            store.put_draft(
                &user,
                &dev,
                &ws,
                &res,
                DraftRecipientPublicKey::Hybrid(kp.hybrid_public_key().unwrap()),
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.list_headers_for_user_device(&user, &dev),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.delete_draft(&user, &dev, &ws, &res),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.delete_all_for_user(&user),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            store.prune_expired(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        assert!(
            !real_cfg.join("drafts").exists(),
            "symlink target must never have drafts/ created inside it"
        );
        assert_eq!(
            fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777,
            0o755,
            "symlink target permissions must never be modified"
        );
    }
}

#[cfg(unix)]
#[test]
fn load_and_open_expired_hardlinked_draft_fails_closed_without_modifying_alias() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempdir().unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let (clock_state, clock) = controllable_clock(t0);
    let mut cfg = DraftStoreConfig::new(dir.path().to_path_buf());
    cfg.ttl = Duration::seconds(60);
    let store = EncryptedDraftStore::with_config_and_clock(cfg, clock).unwrap();

    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res) = (
        uid("usr_hl_exp"),
        did("dev_hl_exp"),
        wid("ws_hl_exp"),
        rid("res_hl_exp"),
    );
    let pt = pt_buf(b"expired hardlinked draft secret");
    let meta = make_meta(
        "/Docs/ExpiredHardlink.md",
        "ExpiredHardlink.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt,
        t0,
    );

    let hdr = store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();

    let draft_path = store
        .drafts_dir()
        .join(format!("{}.{DRAFT_FILE_EXTENSION}", hdr.draft_id));
    let hardlink_alias = dir.path().join("expired_hardlink_alias.vdraft");
    fs::hard_link(&draft_path, &hardlink_alias).unwrap();
    let original_bytes = fs::read(&hardlink_alias).unwrap();
    assert_eq!(fs::symlink_metadata(&draft_path).unwrap().nlink(), 2);

    // Expire the draft past TTL.
    *clock_state.lock().unwrap() = t0 + Duration::seconds(60);

    // `load_and_open_draft` MUST fail closed on hardlinked expired draft without decrypting or
    // scrubbing/unlinking the alias (consistent with `delete_draft` and `prune_expired`).
    assert!(matches!(
        store.load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(draft_path.exists());
    assert!(hardlink_alias.exists());
    assert_eq!(fs::symlink_metadata(&draft_path).unwrap().nlink(), 2);
    assert_eq!(fs::read(&hardlink_alias).unwrap(), original_bytes);

    assert!(matches!(
        store.prune_expired(),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        store.delete_draft(&user, &dev, &ws, &res),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert_eq!(fs::read(&hardlink_alias).unwrap(), original_bytes);

    // Once the hardlink alias is removed (nlink == 1), `load_and_open_draft` deletes the expired
    // draft cleanly without decrypting and returns Ok(None).
    fs::remove_file(&hardlink_alias).unwrap();
    assert!(
        store
            .load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry)
            .unwrap()
            .is_none()
    );
    assert!(!draft_path.exists());
}

#[test]
fn crash_safe_atomic_overwrite_and_stale_tmp_recovery() {
    let dir = tempdir().unwrap();
    let mut cfg = DraftStoreConfig::new(dir.path().to_path_buf());
    cfg.max_plaintext_bytes = 256;
    let store = EncryptedDraftStore::with_config(cfg).unwrap();
    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res) = (
        uid("usr_atom"),
        did("dev_atom"),
        wid("ws_atom"),
        rid("res_atom"),
    );
    let now = Utc::now();

    // Save v1.
    let pt_v1 = pt_buf(b"v1-good-draft-payload");
    let meta_v1 = make_meta(
        "/Notes/Draft.md",
        "Draft.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt_v1,
        now,
    );
    let hdr_v1 = store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta_v1,
            &pt_v1,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();

    // Plant a stale regular `.vdraft.tmp` simulating a mid-write crash.
    let tmp_path = store
        .drafts_dir()
        .join(format!("{}{DRAFT_TMP_SUFFIX}", hdr_v1.draft_id));
    fs::write(&tmp_path, b"partial-corrupted-crash-bytes").unwrap();
    assert!(tmp_path.is_file());

    // Listing ignores `.vdraft.tmp`, and v1 remains completely intact.
    let listed = store.list_headers_for_user_device(&user, &dev).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].draft_id, hdr_v1.draft_id);
    let opened_v1 = store
        .load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(opened_v1.plaintext.as_slice(), b"v1-good-draft-payload");

    // Failed write (oversized plaintext) leaves v1 completely intact.
    let oversized = pt_buf(&vec![0xCCu8; 300]);
    let oversized_meta = make_meta(
        "/Notes/Draft.md",
        "Draft.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &oversized,
        now,
    );
    assert!(matches!(
        store.put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &oversized_meta,
            &oversized,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::InvalidInput(_))
    ));
    let still_v1 = store
        .load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(still_v1.plaintext.as_slice(), b"v1-good-draft-payload");

    // Subsequent valid v2 write recovers from stale `.vdraft.tmp`, atomically replaces v1,
    // and leaves no `.vdraft.tmp` behind.
    let pt_v2 = pt_buf(b"v2-atomically-replaced-payload");
    let meta_v2 = make_meta(
        "/Notes/Draft.md",
        "Draft.md",
        DraftEditorKind::MarkdownWiki,
        Some("blob_v2"),
        &pt_v2,
        now + Duration::seconds(5),
    );
    store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res,
            &kp,
            &meta_v2,
            &pt_v2,
            CipherSuite::ChaCha20Poly1305,
            &registry,
        )
        .unwrap();
    assert!(!tmp_path.exists());
    let opened_v2 = store
        .load_and_open_draft(&user, &dev, &ws, &res, &kp, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(
        opened_v2.plaintext.as_slice(),
        b"v2-atomically-replaced-payload"
    );
}

#[test]
fn bounded_64_draft_quota_inplace_overwrite_and_cross_user_device_isolation() {
    let dir = tempdir().unwrap();
    let store = EncryptedDraftStore::new(dir.path().to_path_buf()).unwrap();
    assert_eq!(
        store.config().max_drafts_per_user_device,
        DEFAULT_MAX_DRAFTS_PER_USER_DEVICE
    );
    assert_eq!(DEFAULT_MAX_DRAFTS_PER_USER_DEVICE, 64);

    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let user_a = uid("usr_q_alice");
    let user_b = uid("usr_q_bob");
    let dev_1 = did("dev_q_1");
    let dev_2 = did("dev_q_2");
    let ws = wid("ws_q");
    let now = Utc::now();
    let pt = pt_buf(b"quota entry");
    let meta = make_meta(
        "/Docs/Quota.txt",
        "Quota.txt",
        DraftEditorKind::Basic,
        None,
        &pt,
        now,
    );

    // Fill exact quota of 64 distinct drafts for (user_a, dev_1).
    for idx in 0..DEFAULT_MAX_DRAFTS_PER_USER_DEVICE {
        let res = rid(&format!("res_quota_{idx:03}"));
        store
            .put_draft_with_keypair(
                &user_a,
                &dev_1,
                &ws,
                &res,
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            )
            .unwrap();
    }
    assert_eq!(
        store
            .list_headers_for_user_device(&user_a, &dev_1)
            .unwrap()
            .len(),
        64
    );

    // Overwriting an existing draft at 64/64 MUST succeed!
    let pt_updated = pt_buf(b"updated resource 0 at quota ceiling");
    let meta_updated = make_meta(
        "/Docs/Quota.txt",
        "Quota.txt",
        DraftEditorKind::Basic,
        None,
        &pt_updated,
        now,
    );
    store
        .put_draft_with_keypair(
            &user_a,
            &dev_1,
            &ws,
            &rid("res_quota_000"),
            &kp,
            &meta_updated,
            &pt_updated,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();

    // 65th distinct draft for (user_a, dev_1) MUST fail closed.
    assert!(matches!(
        store.put_draft_with_keypair(
            &user_a,
            &dev_1,
            &ws,
            &rid("res_quota_064"),
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        ),
        Err(DesktopError::InvalidInput(_))
    ));

    // Different user (user_b, dev_1) and different device (user_a, dev_2) have independent quotas.
    store
        .put_draft_with_keypair(
            &user_b,
            &dev_1,
            &ws,
            &rid("res_quota_bob"),
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    store
        .put_draft_with_keypair(
            &user_a,
            &dev_2,
            &ws,
            &rid("res_quota_dev2"),
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    assert_eq!(
        store
            .list_headers_for_user_device(&user_b, &dev_1)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .list_headers_for_user_device(&user_a, &dev_2)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn configurable_ttl_pruning_and_automatic_quota_reclamation() {
    let dir = tempdir().unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let (clock_state, clock) = controllable_clock(t0);
    let store = EncryptedDraftStore::with_config_and_clock(
        DraftStoreConfig::new(dir.path().to_path_buf()),
        clock,
    )
    .unwrap();
    assert_eq!(store.config().ttl.num_seconds(), DEFAULT_DRAFT_TTL_SECONDS);

    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let (user, dev, ws, res1, res2) = (
        uid("usr_ttl"),
        did("dev_ttl"),
        wid("ws_ttl"),
        rid("res_ttl_1"),
        rid("res_ttl_2"),
    );
    let pt = pt_buf(b"ttl bounded draft");
    let meta = make_meta(
        "/TTL/Note.md",
        "Note.md",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt,
        t0,
    );

    store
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

    // Advance to 7 days - 1 second: still valid, listed, openable, not pruned.
    *clock_state.lock().unwrap() = t0 + Duration::seconds(DEFAULT_DRAFT_TTL_SECONDS - 1);
    assert_eq!(store.prune_expired().unwrap(), 0);
    assert_eq!(
        store
            .list_headers_for_user_device(&user, &dev)
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .load_and_open_draft(&user, &dev, &ws, &res1, &kp, &registry)
            .unwrap()
            .is_some()
    );

    // Advance to exact 7 days: omitted from listing and removed by `prune_expired`.
    *clock_state.lock().unwrap() = t0 + Duration::seconds(DEFAULT_DRAFT_TTL_SECONDS);
    assert_eq!(
        store.list_headers_for_user_device(&user, &dev).unwrap(),
        Vec::new()
    );
    assert_eq!(store.prune_expired().unwrap(), 1);
    assert_eq!(store.prune_expired().unwrap(), 0);

    // Expired draft opened via `load_and_open_draft` returns Ok(None) and deletes itself.
    let t1 = *clock_state.lock().unwrap();
    store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res2,
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    *clock_state.lock().unwrap() = t1 + Duration::seconds(DEFAULT_DRAFT_TTL_SECONDS + 10);
    assert!(
        store
            .load_and_open_draft(&user, &dev, &ws, &res2, &kp, &registry)
            .unwrap()
            .is_none()
    );
    let res2_id = derive_opaque_draft_id(&user, &dev, &ws, &res2);
    assert!(
        !store
            .drafts_dir()
            .join(format!("{res2_id}.{DRAFT_FILE_EXTENSION}"))
            .exists()
    );

    // Custom small quota (2) + short TTL (60s): `put_draft` auto-prunes expired drafts to reclaim slots.
    let dir2 = tempdir().unwrap();
    let (short_ttl_clock_state, short_ttl_clock) = controllable_clock(t0);
    let mut custom_cfg = DraftStoreConfig::new(dir2.path().to_path_buf());
    custom_cfg.max_drafts_per_user_device = 2;
    custom_cfg.ttl = Duration::seconds(60);
    let store2 = EncryptedDraftStore::with_config_and_clock(custom_cfg, short_ttl_clock).unwrap();

    for r in ["res_a", "res_b"] {
        store2
            .put_draft_with_keypair(
                &user,
                &dev,
                &ws,
                &rid(r),
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            )
            .unwrap();
    }
    assert!(
        store2
            .put_draft_with_keypair(
                &user,
                &dev,
                &ws,
                &rid("res_c"),
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &registry,
            )
            .is_err()
    );

    *short_ttl_clock_state.lock().unwrap() = t0 + Duration::seconds(60);
    store2
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &rid("res_c"),
            &kp,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    let remaining = store2.list_headers_for_user_device(&user, &dev).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].resource_id, "res_c");
}

#[test]
fn cross_user_isolation_delete_all_for_user_and_swapped_file_tamper() {
    let dir = tempdir().unwrap();
    let store = EncryptedDraftStore::new(dir.path().to_path_buf()).unwrap();
    let registry = PurgeRegistry::new();
    let alice_kp_1 = hybrid_kp();
    let alice_kp_2 = hybrid_kp();
    let bob_kp_1 = hybrid_kp();

    let user_a = uid("usr_iso_alice");
    let user_b = uid("usr_iso_bob");
    let dev_1 = did("dev_iso_1");
    let dev_2 = did("dev_iso_2");
    let ws = wid("ws_iso");
    let res_1 = rid("res_iso_1");
    let res_2 = rid("res_iso_2");
    let now = Utc::now();
    let pt = pt_buf(b"isolated user draft");
    let meta = make_meta(
        "/Iso/Doc.txt",
        "Doc.txt",
        DraftEditorKind::Basic,
        None,
        &pt,
        now,
    );

    let hdr_a1_1 = store
        .put_draft_with_keypair(
            &user_a,
            &dev_1,
            &ws,
            &res_1,
            &alice_kp_1,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    let hdr_a1_2 = store
        .put_draft_with_keypair(
            &user_a,
            &dev_1,
            &ws,
            &res_2,
            &alice_kp_1,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    store
        .put_draft_with_keypair(
            &user_a,
            &dev_2,
            &ws,
            &res_1,
            &alice_kp_2,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();
    store
        .put_draft_with_keypair(
            &user_b,
            &dev_1,
            &ws,
            &res_1,
            &bob_kp_1,
            &meta,
            &pt,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();

    // Swapping draft_a1_1 bytes into draft_a1_2 filename on disk MUST fail closed on open
    // and be excluded from header listing.
    let path_1 = store
        .drafts_dir()
        .join(format!("{}.{DRAFT_FILE_EXTENSION}", hdr_a1_1.draft_id));
    let path_2 = store
        .drafts_dir()
        .join(format!("{}.{DRAFT_FILE_EXTENSION}", hdr_a1_2.draft_id));
    fs::copy(&path_1, &path_2).unwrap();

    assert!(matches!(
        store.load_and_open_draft(&user_a, &dev_1, &ws, &res_2, &alice_kp_1, &registry),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    let listed_a1 = store.list_headers_for_user_device(&user_a, &dev_1).unwrap();
    assert_eq!(listed_a1.len(), 1);
    assert_eq!(listed_a1[0].draft_id, hdr_a1_1.draft_id);

    // `delete_all_for_user(user_a)` deletes ALL of Alice's drafts across all devices,
    // leaving Bob's draft completely untouched.
    let deleted = store.delete_all_for_user(&user_a).unwrap();
    assert_eq!(deleted, 3);
    assert_eq!(
        store.list_headers_for_user_device(&user_a, &dev_1).unwrap(),
        Vec::new()
    );
    assert_eq!(
        store.list_headers_for_user_device(&user_a, &dev_2).unwrap(),
        Vec::new()
    );
    let bob_headers = store.list_headers_for_user_device(&user_b, &dev_1).unwrap();
    assert_eq!(bob_headers.len(), 1);
    let bob_opened = store
        .load_and_open_draft(&user_b, &dev_1, &ws, &res_1, &bob_kp_1, &registry)
        .unwrap()
        .unwrap();
    assert_eq!(bob_opened.plaintext.as_slice(), b"isolated user draft");
}

fn collect_all_paths_recursive(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        out.push(path.clone());
        if path.is_dir() {
            collect_all_paths_recursive(&path, out);
        }
    }
}

#[test]
fn explicit_disk_scan_and_error_hygiene_prove_zero_plaintext_or_filename_leakage() {
    let dir = tempdir().unwrap();
    let store = EncryptedDraftStore::new(dir.path().to_path_buf()).unwrap();
    let registry = PurgeRegistry::new();
    let kp = hybrid_kp();
    let kp_wrong = hybrid_kp();

    let user = uid("usr_hygiene");
    let dev = did("dev_hygiene");
    let ws = wid("ws_hygiene");
    let res1 = rid("res_hygiene_1");
    let res2 = rid("res_hygiene_2");

    let canaries: [&[u8]; 8] = [
        b"Q4-Acquisition-Board-Model.xlsx",
        b"Acquisition",
        b"Executive",
        b"Confidential",
        b"TOP_SECRET_DRAFT_CANARY_PAYLOAD_9918273645",
        b"Secret-Legal-Memo-2026.docx",
        b"Legal-Memo",
        b"EYES_ONLY_MERGER_TERMS_88776655",
    ];

    let pt1 = pt_buf(b"TOP_SECRET_DRAFT_CANARY_PAYLOAD_9918273645 body");
    let meta1 = make_meta(
        "/Executive/Confidential/Q4-Acquisition-Board-Model.xlsx",
        "Q4-Acquisition-Board-Model.xlsx",
        DraftEditorKind::RichOffice,
        Some("blob_hygiene_1"),
        &pt1,
        Utc::now(),
    );
    let hdr1 = store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res1,
            &kp,
            &meta1,
            &pt1,
            CipherSuite::Aes256Gcm,
            &registry,
        )
        .unwrap();

    let pt2 = pt_buf(b"EYES_ONLY_MERGER_TERMS_88776655 second doc");
    let meta2 = make_meta(
        "/Executive/Legal/Secret-Legal-Memo-2026.docx",
        "Secret-Legal-Memo-2026.docx",
        DraftEditorKind::MarkdownWiki,
        None,
        &pt2,
        Utc::now(),
    );
    let hdr2 = store
        .put_draft_with_keypair(
            &user,
            &dev,
            &ws,
            &res2,
            &kp,
            &meta2,
            &pt2,
            CipherSuite::ChaCha20Poly1305,
            &registry,
        )
        .unwrap();

    // Recursively inspect EVERY filename and EVERY raw byte under `<config_dir>/drafts/`.
    let mut entries = Vec::new();
    collect_all_paths_recursive(&store.drafts_dir(), &mut entries);
    assert_eq!(entries.len(), 2);

    for path in &entries {
        let fname = path.file_name().unwrap().to_str().unwrap();
        let stem = fname.strip_suffix(".vdraft").unwrap();
        assert!(is_valid_opaque_draft_id(stem));

        let raw = fs::read(path).unwrap();
        for canary in &canaries {
            assert!(
                !fname.as_bytes().windows(canary.len()).any(|w| w == *canary),
                "canary leaked into on-disk filename `{fname}`!"
            );
            assert!(
                !raw.windows(canary.len()).any(|w| w == *canary),
                "canary leaked into on-disk ciphertext bytes of `{fname}`!"
            );
        }
    }

    // Verify Debug and error strings never expose filenames, virtual paths, host paths, or plaintext.
    let opened = store
        .load_and_open_draft(&user, &dev, &ws, &res1, &kp, &registry)
        .unwrap()
        .unwrap();
    let wrong_key_err = store
        .load_and_open_draft(&user, &dev, &ws, &res1, &kp_wrong, &registry)
        .unwrap_err();
    let inspect_strings = [
        format!("{store:?}"),
        format!("{hdr1:?}"),
        format!("{hdr2:?}"),
        format!("{meta1:?}"),
        format!("{opened:?}"),
        wrong_key_err.to_string(),
        format!("{wrong_key_err:?}"),
    ];
    for text in &inspect_strings {
        for canary in &canaries {
            let canary_str = std::str::from_utf8(canary).unwrap();
            assert!(
                !text.contains(canary_str),
                "canary `{canary_str}` leaked into Debug/error text: {text}"
            );
        }
        // Host temp config path must not appear in store Debug or error strings either.
        let host_path = dir.path().to_string_lossy();
        assert!(
            !text.contains(host_path.as_ref()),
            "host config path `{host_path}` leaked into Debug/error text: {text}"
        );
    }
}
