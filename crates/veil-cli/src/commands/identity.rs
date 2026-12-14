//! Account root identity initialization, inspection, out-of-band pinning, and offline
//! Recovery Key recovery subcommands (`veil identity init | show | pin | recover`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Serialize;
use veil_core::{DeviceId, UserId, WorkspaceId};
use veil_crypto::{
    DeviceRosterEntry, Ed25519VerifyingKey, MemoryLockPolicy, RosterDeviceStatus,
    RosterKemAlgorithm, SigningAlgorithm, UnsignedDeviceRosterStatement,
    compute_device_pairing_digest, compute_identity_sas, constant_time_eq_digest,
    decode_recovery_key_bech32m, derive_recovery_ed25519_key, encode_recovery_key_bech32m,
    generate_recovery_key, hash_device_roster_statement, scrub_stack_frame, sha256_digest,
    sha256_hex_lower, sign_device_roster_statement, verify_device_pairing_sas,
    verify_device_roster_chain, verify_device_roster_statement,
};
use zeroize::Zeroizing;

use crate::client::{DeviceKeyDto, DeviceRosterEntryDto, DeviceRosterStatementInputDto};
use crate::commands::{
    CommandContext, ensure_step_up, load_device_keystore, read_root_passphrase, resolve_device_id,
    sanitize_terminal_text, unlock_device_keypair, verify_hex_fingerprint_32,
};
use crate::envelope_codec::verify_server_device_against_local_keystore;
use crate::error::{
    CliError, ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_EQUIVOCATION,
    ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
};
use crate::identity_pins::IdentityPinStore;
use crate::root_keystore::EncryptedAccountRootKeystore;
use crate::secret::SecretText;
use crate::{IdentityInitArgs, IdentityPinArgs, IdentityRecoverArgs, IdentityShowArgs};

/// Non-secret summary returned by `veil identity init`.
///
/// Intentionally omits the one-time offline `recovery_key_bech32m` so callers cannot accidentally
/// serialize or log it after display; `init` renders the one-time recovery key via a private
/// borrowing JSON struct into a [`Zeroizing<String>`] buffer that is immediately scrubbed.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityInitOutput {
    /// Owning user identifier.
    pub user_id: String,
    /// Monotonic root key generation (`1`).
    pub root_generation: u64,
    /// Root signing algorithm (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// 64-char lowercase hex SHA-256 fingerprint of `RPK_u`.
    pub root_fingerprint_sha256: String,
    /// ADR-005 §3.1.4 8×4 Base32 Identity SAS.
    pub identity_sas: String,
    /// Persisted genesis `roster_seq` (`1`).
    pub roster_seq: u64,
    /// 64-char lowercase hex hash of the genesis roster statement.
    pub roster_hash_hex: String,
    /// Active device identifiers committed in the genesis roster.
    pub active_device_ids: Vec<String>,
    /// Filesystem path of the encrypted local root keystore (`0o600`).
    pub root_keystore_path: String,
}

#[derive(Serialize)]
struct IdentityInitJson<'a> {
    user_id: &'a str,
    root_generation: u64,
    signature_algorithm: &'a str,
    root_public_key_b64: &'a str,
    root_fingerprint_sha256: &'a str,
    identity_sas: &'a str,
    roster_seq: u64,
    roster_hash_hex: &'a str,
    active_device_ids: &'a [String],
    root_keystore_path: &'a str,
    recovery_key_bech32m: &'a str,
}

/// Non-secret summary emitted by `veil identity show`.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityShowOutput {
    /// Owning user identifier.
    pub user_id: String,
    /// Monotonic root key generation (`>= 1`).
    pub root_generation: u64,
    /// Root signing algorithm (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// 64-char lowercase hex SHA-256 fingerprint of `RPK_u`.
    pub root_fingerprint_sha256: String,
    /// ADR-005 §3.1.4 8×4 Base32 Identity SAS.
    pub identity_sas: String,
    /// Latest verified `roster_seq` (`0` right after admin break-glass reset).
    pub roster_seq: u64,
    /// 64-char lowercase hex hash of the latest verified roster statement (if `roster_seq >= 1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roster_hash_hex: Option<String>,
    /// Whether `<config-dir>/identities/<user_id>.root.keystore.json` exists locally.
    pub local_root_keystore_present: bool,
    /// Local `IdentityPinStore` trust level, if pinned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<String>,
    /// Signed device entries from the latest verified roster statement.
    pub devices: Vec<DeviceRosterEntryDto>,
}

/// Non-secret summary emitted by `veil identity pin`.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityPinOutput {
    /// Target pinned user identifier.
    pub user_id: String,
    /// Pinned root key generation (`>= 1`).
    pub root_generation: u64,
    /// Root signing algorithm (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// 64-char lowercase hex SHA-256 fingerprint of `RPK_u`.
    pub root_fingerprint_sha256: String,
    /// ADR-005 §3.1.4 8×4 Base32 Identity SAS.
    pub identity_sas: String,
    /// Latest verified `roster_seq` (`0` for offline out-of-band pin or post-reset).
    pub roster_seq: u64,
    /// 64-char lowercase hex hash of latest verified roster statement (if `roster_seq >= 1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roster_hash_hex: Option<String>,
    /// Trust provenance (`"explicit_verified"`).
    pub trust_level: String,
}

/// Non-secret summary emitted by `veil identity recover`.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityRecoverOutput {
    /// Owning user identifier.
    pub user_id: String,
    /// Account root generation observed on server (or `1` if offline-only).
    pub root_generation: u64,
    /// Root signing algorithm (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// 64-char lowercase hex SHA-256 fingerprint of `RPK_u`.
    pub root_fingerprint_sha256: String,
    /// ADR-005 §3.1.4 8×4 Base32 Identity SAS.
    pub identity_sas: String,
    /// Path where the recovered encrypted root keystore (`0o600`) was persisted.
    pub root_keystore_path: String,
    /// Pending device newly activated during self-service recovery (when `--activate-device` used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activated_device_id: Option<String>,
    /// Newly appended `roster_seq` (when `--activate-device` used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roster_seq: Option<u64>,
    /// 64-char lowercase hex hash of the newly appended roster statement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roster_hash_hex: Option<String>,
    /// Lost active devices atomically revoked during single-device-loss recovery.
    pub revoked_device_ids: Vec<String>,
    /// Workspaces whose active WKEK epoch was marked stale by revoking lost device(s).
    pub affected_stale_workspace_ids: Vec<String>,
}

/// Converts a server [`DeviceKeyDto`] into a signed [`DeviceRosterEntry`].
pub(crate) fn roster_entry_from_device_dto(
    dev: &DeviceKeyDto,
    status: RosterDeviceStatus,
    revoked_at: Option<i64>,
) -> Result<DeviceRosterEntry, CliError> {
    let kem_algorithm = RosterKemAlgorithm::from_str_name(&dev.algorithm)?;
    let x_bytes: [u8; 32] = BASE64_STANDARD
        .decode(dev.public_key_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CliError::Config(format!(
                "device `{}` has malformed X25519 public key",
                dev.device_id
            ))
        })?;
    let public_key_mlkem = match kem_algorithm {
        RosterKemAlgorithm::X25519 => Vec::new(),
        RosterKemAlgorithm::X25519MlKem768 => {
            let b64 = dev.public_key_mlkem768_b64.as_deref().ok_or_else(|| {
                CliError::Config(format!(
                    "device `{}` advertises x25519-mlkem768 without public_key_mlkem768_b64",
                    dev.device_id
                ))
            })?;
            BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                CliError::Config(format!(
                    "device `{}` has malformed ML-KEM-768 public key",
                    dev.device_id
                ))
            })?
        }
    };
    let dpk_b64 = dev.public_key_ed25519_b64.as_deref().ok_or_else(|| {
        CliError::Config(format!(
            "device `{}` lacks an Ed25519 DPoP signing key (DPK_d); enroll a v3 device before registering signed rosters",
            dev.device_id
        ))
    })?;
    let dpk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(dpk_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CliError::Config(format!(
                "device `{}` has malformed Ed25519 DPoP public key",
                dev.device_id
            ))
        })?;
    let _ = Ed25519VerifyingKey::try_from_bytes(dpk_bytes)?;

    Ok(DeviceRosterEntry {
        device_id: dev.device_id.clone(),
        status,
        kem_algorithm,
        public_key_x25519: x_bytes,
        public_key_mlkem,
        device_signing_pk: dpk_bytes,
        enrolled_at: dev.enrolled_at.timestamp(),
        revoked_at,
    })
}

/// Executes `veil identity init` (generates offline 256-bit Recovery Key, derives `RSK_u`, seals
/// local root keystore, signs genesis `DeviceRosterStatement[1, 1]` with zero `.await` while
/// `RSK_u` is live, registers via `POST /v1/identity/root`, and displays the Recovery Key ONCE).
pub async fn init(
    ctx: &mut CommandContext<'_>,
    args: &IdentityInitArgs,
) -> Result<IdentityInitOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = init_inner(ctx, &mut session, args).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

struct InitCryptoMaterial {
    root_keystore: EncryptedAccountRootKeystore,
    recovery_bech32m: SecretText,
    rpk_b64: String,
    rpk_fp: String,
    identity_sas: String,
    genesis_stmt: veil_crypto::DeviceRosterStatement,
    expected_hash: [u8; 32],
}

#[allow(clippy::too_many_lines)]
async fn init_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &IdentityInitArgs,
) -> Result<IdentityInitOutput, CliError> {
    let user_id = UserId::new(&session.user_id)?;
    let identities_dir = ctx.store.identities_dir();
    if let Ok(meta) = identities_dir.symlink_metadata()
        && (crate::session::is_symlink_or_reparse(&meta) || !meta.is_dir())
    {
        return Err(CliError::Config(format!(
            "refusing to use symlinked or non-directory identities directory `{}`",
            identities_dir.display()
        )));
    }
    let root_ks_path = ctx.store.root_keystore_path(&user_id);
    if let Ok(meta) = root_ks_path.symlink_metadata() {
        if crate::session::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "refusing to use symlinked or non-file account root keystore path `{}`",
                root_ks_path.display()
            )));
        }
        return Err(CliError::InvalidInput(format!(
            "local encrypted account root keystore already exists at `{}`",
            root_ks_path.display()
        )));
    }

    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let dev_ks = load_device_keystore(ctx, session, &device_id)?;
    if !dev_ks.has_signing_key() {
        return Err(CliError::InvalidInput(format!(
            "device `{device_id}` uses a legacy keystore without an Ed25519 DPoP signing key; run `veil device enroll --device-id <ID>` first"
        )));
    }

    // Deterministic prompt order: 1) TOTP -> 2) Device keystore passphrase -> 3) Root passphrase.
    ensure_step_up(ctx, session, args.totp_stdin).await?;
    let dpop_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;

    let device_list = match ctx.api.list_all_devices(&session.access_token).await {
        Ok(list) => list,
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };
    if device_list.root_identity.is_some() {
        dpop_handle.purge_now();
        return Err(CliError::InvalidInput(
            "account already has a registered root identity on the server; use `veil identity recover` if restoring onto this device"
                .to_owned(),
        ));
    }

    // Parse any explicit `--approve-remote-device <DEVICE_ID>:<SAS>` approvals BEFORE contacting
    // the server or unlocking secrets.
    let mut approved_remote_sas: BTreeMap<String, String> = BTreeMap::new();
    for raw in &args.approve_remote_device {
        let Some((raw_dev_id, raw_sas)) = raw.split_once(':') else {
            dpop_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "invalid --approve-remote-device `{raw}`: expected `<DEVICE_ID>:<SAS>`"
            )));
        };
        let parsed_id = match DeviceId::new(raw_dev_id.trim()) {
            Ok(id) => id,
            Err(err) => {
                dpop_handle.purge_now();
                return Err(err.into());
            }
        };
        let trimmed_sas = raw_sas.trim();
        if trimmed_sas.is_empty() {
            dpop_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "empty SAS in --approve-remote-device for `{parsed_id}`"
            )));
        }
        if approved_remote_sas
            .insert(parsed_id.as_str().to_owned(), trimmed_sas.to_owned())
            .is_some()
        {
            dpop_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "duplicate --approve-remote-device entry for `{parsed_id}`"
            )));
        }
    }

    // Collect every active device on the account, failing closed on any remote active device that
    // lacks a verified local v3 `.keystore.json` on disk unless explicitly confirmed out-of-band
    // via `--approve-remote-device <ID>:<SAS>` (H-6: prevents compromised-server genesis injection).
    let mut entries: Vec<DeviceRosterEntry> = Vec::new();
    let mut caller_active = false;
    for dev in &device_list.devices {
        if dev.status != "active" {
            continue;
        }
        let dev_id = match DeviceId::new(&dev.device_id) {
            Ok(id) => id,
            Err(err) => {
                dpop_handle.purge_now();
                return Err(err.into());
            }
        };
        let local_ks_path = ctx.store.device_keystore_path(&dev_id);
        let entry = match roster_entry_from_device_dto(dev, RosterDeviceStatus::Active, None) {
            Ok(e) => e,
            Err(err) => {
                dpop_handle.purge_now();
                return Err(err);
            }
        };
        if local_ks_path.exists() {
            if let Err(err) = verify_server_device_against_local_keystore(
                &ctx.store,
                user_id.as_str(),
                &dev_id,
                dev,
            ) {
                dpop_handle.purge_now();
                return Err(err);
            }
            let local_ks = match crate::keystore::EncryptedDeviceKeystore::load(&local_ks_path) {
                Ok(ks) => ks,
                Err(err) => {
                    dpop_handle.purge_now();
                    return Err(err);
                }
            };
            if local_ks.user_id != user_id.as_str() || !local_ks.has_signing_key() {
                dpop_handle.purge_now();
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "local keystore for active device `{dev_id}` is not a verified v3 keystore for `{user_id}`"
                    ),
                ));
            }
        } else {
            let Some(expected_sas) = approved_remote_sas.get(dev_id.as_str()) else {
                dpop_handle.purge_now();
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "refusing to include unverified remote active device `{dev_id}` in genesis DeviceRosterStatement without a local v3 keystore; either revoke `{dev_id}` first or verify its pairing code on that device (`veil device pair-init --device-id {dev_id}`) and re-run with `--approve-remote-device {dev_id}:<SAS>`"
                    ),
                ));
            };
            let dpk = match entry.device_verifying_key() {
                Ok(pk) => pk,
                Err(err) => {
                    dpop_handle.purge_now();
                    return Err(err.into());
                }
            };
            let actual_digest = match compute_device_pairing_digest(
                user_id.as_str(),
                &entry.device_id,
                entry.kem_algorithm,
                &entry.public_key_x25519,
                &entry.public_key_mlkem,
                &dpk,
            ) {
                Ok(d) => d,
                Err(err) => {
                    dpop_handle.purge_now();
                    return Err(err.into());
                }
            };
            if !verify_device_pairing_sas(expected_sas, &actual_digest) {
                dpop_handle.purge_now();
                return Err(CliError::security_code(
                    ERR_DEVICE_PAIRING_SAS_MISMATCH,
                    format!(
                        "pairing SAS mismatch for remote active device `{dev_id}` during `veil identity init` (possible MITM key substitution; refusing to sign genesis roster)"
                    ),
                ));
            }
        }
        if dev_id == device_id {
            caller_active = true;
        }
        entries.push(entry);
    }
    if entries.is_empty() || !caller_active {
        dpop_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "active v3 device `{device_id}` is required before `veil identity init`; run `veil device enroll --device-id <ID>` first"
        )));
    }
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let active_device_ids: Vec<String> = entries.iter().map(|e| e.device_id.clone()).collect();

    let mut root_passphrase = read_root_passphrase(ctx, args.root_passphrase_stdin)?;

    // Synchronous ZERO-.await crypto critical section: Recovery Key & RSK_u live ONLY here!
    let issued_at = ctx.now().timestamp();
    let crypto_res: Result<InitCryptoMaterial, CliError> = (|| {
        let recovery_key = generate_recovery_key(MemoryLockPolicy::BestEffort)?;
        let recovery_handle = ctx.registry.register_secret(recovery_key);

        let bech32m_res = recovery_handle.with_lock(|rk| encode_recovery_key_bech32m(rk));
        let rsk_res = recovery_handle.with_lock(|rk| {
            derive_recovery_ed25519_key(rk, user_id.as_str(), MemoryLockPolicy::BestEffort)
        });
        recovery_handle.purge_now();

        let bech32m_zero = bech32m_res?;
        let recovery_bech32m = SecretText::new(bech32m_zero.as_str());
        drop(bech32m_zero);

        let rsk = rsk_res?;
        let rsk_handle = ctx.registry.register_secret(rsk);

        let sign_and_seal = rsk_handle.with_lock(|key| {
            let rpk = key.verifying_key()?;
            let rpk_b64 = BASE64_STANDARD.encode(rpk.as_bytes());
            let rpk_fp = sha256_hex_lower(rpk.as_bytes());
            let identity_sas =
                compute_identity_sas(user_id.as_str(), SigningAlgorithm::Ed25519, rpk.as_bytes())?;
            let root_keystore = EncryptedAccountRootKeystore::seal_from_signing_key(
                &user_id,
                key,
                &root_passphrase,
                ctx.kdf_params,
                MemoryLockPolicy::BestEffort,
                &ctx.registry,
            )?;
            let genesis_stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: user_id.as_str().to_owned(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at,
                    entries,
                },
                key,
            )?;
            let stmt_hash = hash_device_roster_statement(&genesis_stmt)?;
            Ok::<_, CliError>((
                root_keystore,
                rpk_b64,
                rpk_fp,
                identity_sas,
                genesis_stmt,
                stmt_hash,
            ))
        });

        // MANDATORY: purge RSK_u + passphrase + scrub stack BEFORE any `.await`!
        rsk_handle.purge_now();
        root_passphrase.purge();
        scrub_stack_frame();

        let (root_keystore, rpk_b64, rpk_fp, identity_sas, genesis_stmt, expected_hash) =
            sign_and_seal?;
        Ok(InitCryptoMaterial {
            root_keystore,
            recovery_bech32m,
            rpk_b64,
            rpk_fp,
            identity_sas,
            genesis_stmt,
            expected_hash,
        })
    })();

    let InitCryptoMaterial {
        root_keystore,
        mut recovery_bech32m,
        rpk_b64,
        rpk_fp,
        identity_sas,
        genesis_stmt,
        expected_hash,
    } = match crypto_res {
        Ok(mat) => mat,
        Err(err) => {
            root_passphrase.purge();
            dpop_handle.purge_now();
            scrub_stack_frame();
            return Err(err);
        }
    };

    let genesis_input = DeviceRosterStatementInputDto::from_statement(&genesis_stmt);
    let register_res = ctx
        .api
        .register_identity_root(
            &session.access_token,
            session.step_up_token.as_ref(),
            &rpk_b64,
            &genesis_input,
        )
        .await;
    dpop_handle.purge_now();

    let registered = match register_res {
        Ok(resp) => resp,
        Err(err) => {
            recovery_bech32m.purge();
            return Err(err);
        }
    };

    // Verify server echoed exact RPK_u and genesis statement before persisting local root keystore!
    let verify_echo_res: Result<(), CliError> = (|| {
        let echoed_rpk = BASE64_STANDARD
            .decode(registered.root_identity.root_public_key_b64.trim())
            .map_err(|_| {
                CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    "server returned malformed root_public_key_b64",
                )
            })?;
        let echoed_vk = Ed25519VerifyingKey::try_from_slice(&echoed_rpk)?;
        let expected_vk = root_keystore.root_verifying_key()?;
        if !constant_time_eq_digest(echoed_vk.as_bytes(), expected_vk.as_bytes()) {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "server echoed mismatched RPK_u on POST /v1/identity/root",
            ));
        }
        let echoed_stmt = registered.roster_statement.to_statement()?;
        let verified_hash = verify_device_roster_statement(&echoed_stmt)?;
        if !constant_time_eq_digest(&verified_hash, &expected_hash) {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "server echoed mismatched genesis device roster statement",
            ));
        }
        Ok(())
    })();
    if let Err(err) = verify_echo_res {
        recovery_bech32m.purge();
        return Err(err);
    }

    if let Err(err) = root_keystore.save(&root_ks_path) {
        recovery_bech32m.purge();
        return Err(err);
    }

    let now = ctx.now();
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let expected_vk = root_keystore.root_verifying_key()?;
    if let Err(err) = pin_store.pin_explicit(
        ctx.api.base_url(),
        &user_id,
        registered.root_identity.root_generation,
        SigningAlgorithm::Ed25519,
        &expected_vk,
        &rpk_fp,
        now,
    ) {
        recovery_bech32m.purge();
        return Err(err);
    }
    if let Err(err) = pin_store.verify_and_update_roster_chain(
        ctx.api.base_url(),
        &user_id,
        &[genesis_stmt],
        None,
        now,
    ) {
        recovery_bech32m.purge();
        return Err(err);
    }

    let output = IdentityInitOutput {
        user_id: user_id.as_str().to_owned(),
        root_generation: registered.root_identity.root_generation,
        signature_algorithm: SigningAlgorithm::Ed25519.as_str().to_owned(),
        root_public_key_b64: rpk_b64,
        root_fingerprint_sha256: rpk_fp,
        identity_sas,
        roster_seq: registered.roster_statement.roster_seq,
        roster_hash_hex: registered.roster_statement.statement_hash_hex,
        active_device_ids,
        root_keystore_path: root_ks_path.display().to_string(),
    };

    // Render one-time recovery key via Zeroizing buffer and immediately scrub!
    let render_res: Result<(), CliError> = if ctx.json {
        let json_payload = IdentityInitJson {
            user_id: &output.user_id,
            root_generation: output.root_generation,
            signature_algorithm: &output.signature_algorithm,
            root_public_key_b64: &output.root_public_key_b64,
            root_fingerprint_sha256: &output.root_fingerprint_sha256,
            identity_sas: &output.identity_sas,
            roster_seq: output.roster_seq,
            roster_hash_hex: &output.roster_hash_hex,
            active_device_ids: &output.active_device_ids,
            root_keystore_path: &output.root_keystore_path,
            recovery_key_bech32m: recovery_bech32m.expose_secret(),
        };
        let encoded =
            Zeroizing::new(serde_json::to_string_pretty(&json_payload).map_err(|_| {
                CliError::Serialization("failed to format identity init JSON output".to_owned())
            })?);
        writeln!(ctx.stdout, "{}", encoded.as_str())?;
        ctx.stdout.flush()?;
        Ok(())
    } else {
        writeln!(ctx.stdout, "Initialized account root identity:")?;
        writeln!(
            ctx.stdout,
            "  user_id:             {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        writeln!(
            ctx.stdout,
            "  root_generation:     {}",
            output.root_generation
        )?;
        writeln!(
            ctx.stdout,
            "  root_fingerprint:    {}",
            output.root_fingerprint_sha256
        )?;
        writeln!(ctx.stdout, "  identity_sas:        {}", output.identity_sas)?;
        writeln!(ctx.stdout, "  roster_seq:          {}", output.roster_seq)?;
        writeln!(
            ctx.stdout,
            "  root_keystore_path:  {}",
            sanitize_terminal_text(&output.root_keystore_path)
        )?;
        writeln!(
            ctx.stdout,
            "  recovery_key:        {}  (SAVE OFFLINE NOW — SHOWN ONCE)",
            recovery_bech32m.expose_secret()
        )?;
        ctx.stdout.flush()?;
        Ok(())
    };
    recovery_bech32m.purge();
    scrub_stack_frame();
    render_res?;

    tracing::info!(
        user_id = %output.user_id,
        root_generation = output.root_generation,
        roster_seq = output.roster_seq,
        "initialized account root identity and genesis device roster"
    );
    Ok(output)
}

/// Executes `veil identity show` (Bearer session only; zero prompts, zero secret output).
pub async fn show(
    ctx: &mut CommandContext<'_>,
    _args: &IdentityShowArgs,
) -> Result<IdentityShowOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = show_inner(ctx, &session).await;
    session.purge();
    res
}

#[allow(clippy::too_many_lines)]
async fn show_inner(
    ctx: &mut CommandContext<'_>,
    session: &crate::session::LocalSession,
) -> Result<IdentityShowOutput, CliError> {
    let user_id = UserId::new(&session.user_id)?;
    let device_list = ctx.api.list_all_devices(&session.access_token).await?;
    let Some(root_identity) = device_list.root_identity else {
        return Err(CliError::Config(
            "no account root identity registered; run `veil identity init` first".to_owned(),
        ));
    };

    let rpk_bytes = BASE64_STANDARD
        .decode(root_identity.root_public_key_b64.trim())
        .map_err(|_| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "server returned malformed root_public_key_b64",
            )
        })?;
    let rpk = Ed25519VerifyingKey::try_from_slice(&rpk_bytes)?;
    let sig_alg = SigningAlgorithm::from_str_name(&root_identity.signature_algorithm)?;
    let root_fingerprint_sha256 = sha256_hex_lower(rpk.as_bytes());
    let identity_sas = compute_identity_sas(user_id.as_str(), sig_alg, rpk.as_bytes())?;

    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let now = ctx.now();

    let (roster_seq, roster_hash_hex, devices, trust_level) = if root_identity.current_roster_seq
        == 0
        && device_list.roster_statements.is_empty()
        && device_list.roster_statement.is_none()
    {
        // Post-`root/reset` state: still enforce existing local pin generation/key consistency!
        if let Some(existing_pin) = pin_store.get_pin(ctx.api.base_url(), &user_id)? {
            let pin_vk = existing_pin.verifying_key()?;
            if (existing_pin.root_generation > 0
                && existing_pin.root_generation != root_identity.root_generation)
                || !constant_time_eq_digest(pin_vk.as_bytes(), rpk.as_bytes())
            {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server root identity (generation {}) conflicts with local IdentityPinStore (generation {}); run `veil identity recover` or `veil identity pin`",
                        root_identity.root_generation, existing_pin.root_generation
                    ),
                ));
            }
            (
                0,
                None,
                Vec::new(),
                Some(existing_pin.trust_level.as_str().to_owned()),
            )
        } else {
            (0, None, Vec::new(), None)
        }
    } else {
        let verified = pin_store
            .verify_server_roster_response(
                ctx.api.base_url(),
                &user_id,
                Some(&root_identity),
                device_list.roster_statement.as_ref(),
                &device_list.roster_statements,
                None,
                now,
            )?
            .ok_or_else(|| {
                CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    "missing signed device roster for registered root identity",
                )
            })?;
        let device_dtos = verified
            .head
            .entries
            .iter()
            .map(DeviceRosterEntryDto::from_entry)
            .collect();
        (
            verified.head.roster_seq,
            Some(hex::encode(verified.head_hash)),
            device_dtos,
            Some(verified.pin.trust_level.as_str().to_owned()),
        )
    };

    let local_root_keystore_present = ctx.store.root_keystore_path(&user_id).exists();
    let output = IdentityShowOutput {
        user_id: user_id.as_str().to_owned(),
        root_generation: root_identity.root_generation,
        signature_algorithm: root_identity.signature_algorithm,
        root_public_key_b64: root_identity.root_public_key_b64,
        root_fingerprint_sha256,
        identity_sas,
        roster_seq,
        roster_hash_hex,
        local_root_keystore_present,
        trust_level,
        devices,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Account root identity:")?;
        writeln!(
            ctx.stdout,
            "  user_id:             {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        writeln!(
            ctx.stdout,
            "  root_generation:     {}",
            output.root_generation
        )?;
        writeln!(
            ctx.stdout,
            "  root_fingerprint:    {}",
            output.root_fingerprint_sha256
        )?;
        writeln!(ctx.stdout, "  identity_sas:        {}", output.identity_sas)?;
        writeln!(ctx.stdout, "  roster_seq:          {}", output.roster_seq)?;
        writeln!(
            ctx.stdout,
            "  local_root_keystore: {}",
            output.local_root_keystore_present
        )?;
        if let Some(ref tl) = output.trust_level {
            writeln!(ctx.stdout, "  trust_level:         {tl}")?;
        }
        writeln!(
            ctx.stdout,
            "  rostered_devices:    {}",
            output.devices.len()
        )?;
        ctx.stdout.flush()?;
    }
    Ok(output)
}

/// Executes `veil identity pin --user-id <UID> --root-fingerprint <HEX> [--workspace-id <WS> | --root-public-key-b64 <B64>]`.
pub async fn pin(
    ctx: &mut CommandContext<'_>,
    args: &IdentityPinArgs,
) -> Result<IdentityPinOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = pin_inner(ctx, &mut session, args).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn pin_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &IdentityPinArgs,
) -> Result<IdentityPinOutput, CliError> {
    let target_user_id = UserId::new(&args.user_id)?;
    let expected_fp = verify_hex_fingerprint_32(&args.root_fingerprint, "--root-fingerprint")?;
    let expected_fp_hex = hex::encode(expected_fp);
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let now = ctx.now();

    // Branch A: Out-of-band offline explicit pin (e.g. before inviting a brand-new collaborator!).
    if let Some(ref raw_rpk_b64) = args.root_public_key_b64 {
        let decoded = BASE64_STANDARD.decode(raw_rpk_b64.trim()).map_err(|_| {
            CliError::InvalidInput("--root-public-key-b64 is not valid standard Base64".to_owned())
        })?;
        let rpk = Ed25519VerifyingKey::try_from_slice(&decoded)?;
        let actual_fp = sha256_digest(rpk.as_bytes());
        if !constant_time_eq_digest(&expected_fp, &actual_fp) {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "provided --root-public-key-b64 for `{target_user_id}` does not match --root-fingerprint"
                ),
            ));
        }
        let existing_gen = pin_store
            .get_pin(ctx.api.base_url(), &target_user_id)?
            .map_or(1, |p| p.root_generation.max(1));
        let pinned = pin_store.pin_explicit(
            ctx.api.base_url(),
            &target_user_id,
            existing_gen,
            SigningAlgorithm::Ed25519,
            &rpk,
            &expected_fp_hex,
            now,
        )?;
        let identity_sas = compute_identity_sas(
            target_user_id.as_str(),
            SigningAlgorithm::Ed25519,
            rpk.as_bytes(),
        )?;
        let output = IdentityPinOutput {
            user_id: target_user_id.as_str().to_owned(),
            root_generation: pinned.root_generation,
            signature_algorithm: pinned.root_signing_alg,
            root_public_key_b64: pinned.root_public_key_b64,
            root_fingerprint_sha256: expected_fp_hex,
            identity_sas,
            roster_seq: pinned.last_verified_roster_seq,
            roster_hash_hex: pinned.last_verified_roster_hash_hex,
            trust_level: pinned.trust_level.as_str().to_owned(),
        };
        render_pin_output(ctx, &output)?;
        return Ok(output);
    }

    // Branch B: Online fetch + out-of-band fingerprint confirmation.
    let (root_identity_opt, roster_statement_opt, roster_statements) = if target_user_id.as_str()
        == session.user_id.as_str()
    {
        let list = ctx.api.list_all_devices(&session.access_token).await?;
        (
            list.root_identity,
            list.roster_statement,
            list.roster_statements,
        )
    } else {
        let ws_id = args
            .workspace_id
            .as_deref()
            .map(WorkspaceId::new)
            .transpose()?;
        if ws_id.is_none() && session.role != "admin" {
            return Err(CliError::InvalidInput(
                    "cross-user online `veil identity pin` requires --workspace-id <WS_ID> (or supply --root-public-key-b64 <B64> for an offline pre-invite pin)"
                        .to_owned(),
                ));
        }
        ensure_step_up(ctx, session, args.totp_stdin).await?;
        let caller_dev_id = resolve_device_id(session, args.device_id.as_deref())?;
        let dpop_handle =
            unlock_device_keypair(ctx, session, &caller_dev_id, args.passphrase_stdin)?;
        let resp_res = ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                &target_user_id,
                ws_id.as_ref(),
                None,
                Some(&caller_dev_id),
                None,
            )
            .await;
        dpop_handle.purge_now();
        let resp = resp_res?;
        (
            resp.root_identity,
            resp.roster_statement,
            resp.roster_statements,
        )
    };

    let root_identity = root_identity_opt.ok_or_else(|| {
        CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!("user `{target_user_id}` has no registered root identity on the server"),
        )
    })?;
    let rpk_bytes = BASE64_STANDARD
        .decode(root_identity.root_public_key_b64.trim())
        .map_err(|_| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "server returned malformed root_public_key_b64",
            )
        })?;
    let rpk = Ed25519VerifyingKey::try_from_slice(&rpk_bytes)?;
    let actual_fp = sha256_digest(rpk.as_bytes());
    if !constant_time_eq_digest(&expected_fp, &actual_fp) {
        return Err(CliError::security_code(
            ERR_IDENTITY_KEY_MISMATCH,
            format!(
                "server root public key fingerprint for `{target_user_id}` does not match expected --root-fingerprint (local IdentityPinStore unchanged)"
            ),
        ));
    }

    // Verify any returned roster statements BEFORE mutating local IdentityPinStore!
    let mut decoded_stmts = Vec::with_capacity(roster_statements.len());
    for dto in &roster_statements {
        decoded_stmts.push(dto.to_statement()?);
    }
    if decoded_stmts.is_empty()
        && let Some(ref head_dto) = roster_statement_opt
    {
        decoded_stmts.push(head_dto.to_statement()?);
    }
    if !decoded_stmts.is_empty() {
        verify_device_roster_chain(&decoded_stmts).map_err(|err| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("target user `{target_user_id}` device roster chain invalid: {err}"),
            )
        })?;
        let chain_vk = Ed25519VerifyingKey::try_from_slice(&decoded_stmts[0].root_pk)?;
        if decoded_stmts[0].root_generation != root_identity.root_generation
            || !constant_time_eq_digest(chain_vk.as_bytes(), rpk.as_bytes())
        {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "roster chain root identity disagrees with verified root_identity summary",
            ));
        }
    }

    let sig_alg = SigningAlgorithm::from_str_name(&root_identity.signature_algorithm)?;
    let mut pinned = pin_store.pin_explicit(
        ctx.api.base_url(),
        &target_user_id,
        root_identity.root_generation,
        sig_alg,
        &rpk,
        &expected_fp_hex,
        now,
    )?;
    if !decoded_stmts.is_empty() {
        let outcome = pin_store.verify_and_update_roster_chain(
            ctx.api.base_url(),
            &target_user_id,
            &decoded_stmts,
            None,
            now,
        )?;
        pinned = outcome.pin;
    }

    let identity_sas = compute_identity_sas(target_user_id.as_str(), sig_alg, rpk.as_bytes())?;
    let output = IdentityPinOutput {
        user_id: target_user_id.as_str().to_owned(),
        root_generation: pinned.root_generation,
        signature_algorithm: pinned.root_signing_alg,
        root_public_key_b64: pinned.root_public_key_b64,
        root_fingerprint_sha256: expected_fp_hex,
        identity_sas,
        roster_seq: pinned.last_verified_roster_seq,
        roster_hash_hex: pinned.last_verified_roster_hash_hex,
        trust_level: pinned.trust_level.as_str().to_owned(),
    };
    render_pin_output(ctx, &output)?;
    Ok(output)
}

fn render_pin_output(
    ctx: &mut CommandContext<'_>,
    output: &IdentityPinOutput,
) -> Result<(), CliError> {
    if ctx.json {
        return ctx.write_json(output);
    }
    writeln!(ctx.stdout, "Pinned account root identity:")?;
    writeln!(
        ctx.stdout,
        "  user_id:          {}",
        sanitize_terminal_text(&output.user_id)
    )?;
    writeln!(ctx.stdout, "  root_generation:  {}", output.root_generation)?;
    writeln!(
        ctx.stdout,
        "  root_fingerprint: {}",
        output.root_fingerprint_sha256
    )?;
    writeln!(ctx.stdout, "  identity_sas:     {}", output.identity_sas)?;
    writeln!(ctx.stdout, "  trust_level:      {}", output.trust_level)?;
    ctx.stdout.flush()?;
    Ok(())
}

/// Executes `veil identity recover [--activate-device <DEVICE_ID>] [--force]` (offline 256-bit
/// Recovery Key restoration + optional §3.3.3 scoped `pending_approval` `DPoP` single-device-loss
/// or post-`root/reset` first-device activation with zero `.await` while `RSK_u` is live).
pub async fn recover(
    ctx: &mut CommandContext<'_>,
    args: &IdentityRecoverArgs,
) -> Result<IdentityRecoverOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = recover_inner(ctx, &mut session, args).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn recover_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &IdentityRecoverArgs,
) -> Result<IdentityRecoverOutput, CliError> {
    let user_id = UserId::new(&session.user_id)?;
    let identities_dir = ctx.store.identities_dir();
    if let Ok(meta) = identities_dir.symlink_metadata()
        && (crate::session::is_symlink_or_reparse(&meta) || !meta.is_dir())
    {
        return Err(CliError::Config(format!(
            "refusing to use symlinked or non-directory identities directory `{}`",
            identities_dir.display()
        )));
    }
    let root_ks_path = ctx.store.root_keystore_path(&user_id);
    if let Ok(meta) = root_ks_path.symlink_metadata() {
        if crate::session::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "refusing to use symlinked or non-file account root keystore path `{}`",
                root_ks_path.display()
            )));
        }
        if !args.force {
            return Err(CliError::InvalidInput(format!(
                "local encrypted account root keystore already exists at `{}`; pass --force to overwrite",
                root_ks_path.display()
            )));
        }
    }

    let activate_dev_id = args
        .activate_device
        .as_deref()
        .map(DeviceId::new)
        .transpose()?;

    // Prompt order: 1) If --activate-device: TOTP -> Device keystore passphrase ->
    //               2) Recovery Key -> 3) New Root keystore passphrase.
    let dpop_handle = if let Some(ref dev_id) = activate_dev_id {
        let dev_ks = load_device_keystore(ctx, session, dev_id)?;
        if !dev_ks.has_signing_key() {
            return Err(CliError::InvalidInput(format!(
                "recovery device `{dev_id}` must be a v3 keystore with an Ed25519 DPoP signing key"
            )));
        }
        ensure_step_up(ctx, session, args.totp_stdin).await?;
        Some(unlock_device_keypair(
            ctx,
            session,
            dev_id,
            args.passphrase_stdin,
        )?)
    } else {
        None
    };

    // Fetch current server device & root identity state (if session is online).
    let device_list = match ctx.api.list_all_devices(&session.access_token).await {
        Ok(list) => list,
        Err(err) => {
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            return Err(err);
        }
    };

    let server_root = device_list.root_identity.clone();
    if activate_dev_id.is_some() && server_root.is_none() {
        if let Some(h) = dpop_handle {
            h.purge_now();
        }
        return Err(CliError::Config(
            "server has no registered root identity; cannot activate recovery device".to_owned(),
        ));
    }

    let (server_rpk, existing_stmts) = match verify_server_roster_for_recovery(
        ctx.api.base_url(),
        &ctx.store,
        &user_id,
        server_root.as_ref(),
        &device_list.roster_statements,
    ) {
        Ok(verified) => verified,
        Err(err) => {
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            return Err(err);
        }
    };

    // Validate the recovery device entry on server against local keystore BEFORE prompting secrets.
    let pending_entry = if let Some(ref dev_id) = activate_dev_id {
        let Some(dev_dto) = device_list
            .devices
            .iter()
            .find(|d| d.device_id == dev_id.as_str())
        else {
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            return Err(CliError::InvalidInput(format!(
                "device `{dev_id}` not found on server; run `veil device enroll --device-id {dev_id}` first"
            )));
        };
        if dev_dto.status != "pending_approval" {
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            return Err(CliError::InvalidInput(format!(
                "device `{dev_id}` has status `{}` (expected `pending_approval` for recovery activation)",
                dev_dto.status
            )));
        }
        let _ = verify_server_device_against_local_keystore(
            &ctx.store,
            user_id.as_str(),
            dev_id,
            dev_dto,
        )?;
        Some(roster_entry_from_device_dto(
            dev_dto,
            RosterDeviceStatus::Active,
            None,
        )?)
    } else {
        None
    };

    let mut recovery_key_text = ctx.input.read_secret(
        "Offline recovery key (veilrec1...): ",
        args.recovery_key_stdin,
        ctx.stderr,
    )?;
    if recovery_key_text.is_empty() {
        recovery_key_text.purge();
        if let Some(h) = dpop_handle {
            h.purge_now();
        }
        return Err(CliError::InvalidInput(
            "offline recovery key must not be empty".to_owned(),
        ));
    }

    let mut root_passphrase = match read_root_passphrase(ctx, args.root_passphrase_stdin) {
        Ok(pw) => pw,
        Err(err) => {
            recovery_key_text.purge();
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            return Err(err);
        }
    };

    let now = ctx.now();
    let now_ts = now.timestamp();
    let target_root_generation = server_root.as_ref().map_or(1, |r| r.root_generation);

    // Synchronous ZERO-.await crypto critical section: recovery_key & RSK_u live ONLY here!
    let crypto_res: Result<
        (
            EncryptedAccountRootKeystore,
            String,
            String,
            String,
            Option<veil_crypto::DeviceRosterStatement>,
        ),
        CliError,
    > = (|| {
        let rec_buf = decode_recovery_key_bech32m(
            recovery_key_text.expose_secret().trim(),
            MemoryLockPolicy::BestEffort,
        )?;
        recovery_key_text.purge();
        let rec_handle = ctx.registry.register_secret(rec_buf);
        let rsk_res = rec_handle.with_lock(|buf| {
            derive_recovery_ed25519_key(buf, user_id.as_str(), MemoryLockPolicy::BestEffort)
        });
        rec_handle.purge_now();

        let rsk = rsk_res?;
        let rsk_handle = ctx.registry.register_secret(rsk);

        let inner = rsk_handle.with_lock(|key| {
            let rpk = key.verifying_key()?;
            if let Some(ref srv_rpk) = server_rpk
                && !constant_time_eq_digest(rpk.as_bytes(), srv_rpk.as_bytes())
            {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    "recovered root public key does not match server's registered RPK_u for this account",
                ));
            }
            let rpk_b64 = BASE64_STANDARD.encode(rpk.as_bytes());
            let rpk_fp = sha256_hex_lower(rpk.as_bytes());
            let identity_sas =
                compute_identity_sas(user_id.as_str(), SigningAlgorithm::Ed25519, rpk.as_bytes())?;
            let root_keystore = EncryptedAccountRootKeystore::seal_from_signing_key(
                &user_id,
                key,
                &root_passphrase,
                ctx.kdf_params,
                MemoryLockPolicy::BestEffort,
                &ctx.registry,
            )?;

            let signed_roster = if let Some(new_entry) = pending_entry {
                // Re-verify existing roster statements against the recovered `rpk` and
                // `server_root` inside the lock strictly BEFORE signing with `RSK_u`!
                if let Some(ref root) = server_root {
                    if root.current_roster_seq == 0 {
                        if !existing_stmts.is_empty() {
                            return Err(CliError::security_code(
                                ERR_DEVICE_ROSTER_UNVERIFIED,
                                "unexpected device roster statements when server current_roster_seq is 0",
                            ));
                        }
                    } else {
                        if existing_stmts.len() as u64 != root.current_roster_seq {
                            return Err(CliError::security_code(
                                ERR_DEVICE_ROSTER_UNVERIFIED,
                                format!(
                                    "server returned {} roster statements for current_roster_seq {}",
                                    existing_stmts.len(),
                                    root.current_roster_seq
                                ),
                            ));
                        }
                        for stmt in &existing_stmts {
                            let stmt_vk =
                                Ed25519VerifyingKey::try_from_slice(&stmt.root_pk).map_err(|_| {
                                    CliError::security_code(
                                        ERR_DEVICE_ROSTER_UNVERIFIED,
                                        "existing roster statement root_pk is invalid",
                                    )
                                })?;
                            if stmt.user_id != user_id.as_str()
                                || stmt.root_generation != target_root_generation
                                || !constant_time_eq_digest(stmt_vk.as_bytes(), rpk.as_bytes())
                            {
                                return Err(CliError::security_code(
                                    ERR_IDENTITY_KEY_MISMATCH,
                                    "existing device roster statement does not match recovered root identity",
                                ));
                            }
                        }
                    }
                }
                let (roster_seq, prev_hash, mut entries) =
                    if let Some(prev) = existing_stmts.last() {
                        let prev_h = hash_device_roster_statement(prev)?;
                        let mut next_entries = Vec::with_capacity(prev.entries.len() + 1);
                        for existing in &prev.entries {
                            match existing.status {
                                RosterDeviceStatus::Revoked => {
                                    // Preserve existing Revoked tombstones bit-for-bit verbatim!
                                    next_entries.push(existing.clone());
                                }
                                RosterDeviceStatus::Active => {
                                    // Transition EVERY currently Active device to Revoked (single-device-loss recovery).
                                    let mut revoked = existing.clone();
                                    revoked.status = RosterDeviceStatus::Revoked;
                                    revoked.revoked_at = Some(now_ts.max(existing.enrolled_at));
                                    next_entries.push(revoked);
                                }
                            }
                        }
                        next_entries.push(new_entry);
                        (prev.roster_seq + 1, prev_h, next_entries)
                    } else {
                        // Post-`root/reset` (`current_roster_seq == 0`): first active device at seq 1!
                        (1, [0u8; 32], vec![new_entry])
                    };

                entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
                let stmt = sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: user_id.as_str().to_owned(),
                        root_generation: target_root_generation,
                        roster_seq,
                        prev_hash,
                        issued_at: now_ts,
                        entries,
                    },
                    key,
                )?;
                Some(stmt)
            } else {
                None
            };

            Ok::<_, CliError>((root_keystore, rpk_b64, rpk_fp, identity_sas, signed_roster))
        });

        // MANDATORY: purge RSK_u + passphrase + scrub stack BEFORE any `.await`!
        rsk_handle.purge_now();
        root_passphrase.purge();
        scrub_stack_frame();
        inner
    })();

    let (root_keystore, rpk_b64, rpk_fp, identity_sas, signed_roster_opt) = match crypto_res {
        Ok(tuple) => tuple,
        Err(err) => {
            recovery_key_text.purge();
            root_passphrase.purge();
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            scrub_stack_frame();
            return Err(err);
        }
    };

    let (activated_device_id, roster_seq, roster_hash_hex, revoked_device_ids, stale_workspaces) =
        if let Some(ref signed_stmt) = signed_roster_opt {
            let input_dto = DeviceRosterStatementInputDto::from_statement(signed_stmt);
            let append_res = ctx
                .api
                .append_device_roster(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    &input_dto,
                )
                .await;
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            let resp = append_res?;
            if let Some(ref dev_id) = activate_dev_id {
                session.active_device_id = Some(dev_id.as_str().to_owned());
                ctx.store.save(session)?;
            }
            (
                activate_dev_id.as_ref().map(|d| d.as_str().to_owned()),
                Some(resp.roster_statement.roster_seq),
                Some(resp.roster_statement.statement_hash_hex),
                resp.revoked_device_ids,
                resp.affected_stale_workspace_ids,
            )
        } else {
            if let Some(h) = dpop_handle {
                h.purge_now();
            }
            (None, None, None, Vec::new(), Vec::new())
        };

    root_keystore.save(&root_ks_path)?;

    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let rpk = root_keystore.root_verifying_key()?;
    let _ = pin_store.pin_explicit(
        ctx.api.base_url(),
        &user_id,
        target_root_generation,
        SigningAlgorithm::Ed25519,
        &rpk,
        &rpk_fp,
        now,
    )?;
    if let Some(signed_stmt) = signed_roster_opt {
        let mut full_chain = existing_stmts;
        full_chain.push(signed_stmt);
        let _ = pin_store.verify_and_update_roster_chain(
            ctx.api.base_url(),
            &user_id,
            &full_chain,
            None,
            now,
        )?;
    }

    let output = IdentityRecoverOutput {
        user_id: user_id.as_str().to_owned(),
        root_generation: target_root_generation,
        signature_algorithm: SigningAlgorithm::Ed25519.as_str().to_owned(),
        root_public_key_b64: rpk_b64,
        root_fingerprint_sha256: rpk_fp,
        identity_sas,
        root_keystore_path: root_ks_path.display().to_string(),
        activated_device_id,
        roster_seq,
        roster_hash_hex,
        revoked_device_ids,
        affected_stale_workspace_ids: stale_workspaces,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Recovered account root identity:")?;
        writeln!(
            ctx.stdout,
            "  user_id:             {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        writeln!(
            ctx.stdout,
            "  root_generation:     {}",
            output.root_generation
        )?;
        writeln!(
            ctx.stdout,
            "  root_fingerprint:    {}",
            output.root_fingerprint_sha256
        )?;
        writeln!(ctx.stdout, "  identity_sas:        {}", output.identity_sas)?;
        writeln!(
            ctx.stdout,
            "  root_keystore_path:  {}",
            sanitize_terminal_text(&output.root_keystore_path)
        )?;
        if let Some(ref dev) = output.activated_device_id {
            writeln!(
                ctx.stdout,
                "  activated_device_id: {}",
                sanitize_terminal_text(dev)
            )?;
        }
        if let Some(seq) = output.roster_seq {
            writeln!(ctx.stdout, "  roster_seq:          {seq}")?;
        }
        if !output.revoked_device_ids.is_empty() {
            writeln!(
                ctx.stdout,
                "  revoked_devices:     {}",
                output.revoked_device_ids.len()
            )?;
        }
        ctx.stdout.flush()?;
    }

    Ok(output)
}

#[allow(clippy::too_many_lines)]
fn verify_server_roster_for_recovery(
    server_url: &str,
    store: &crate::session::SessionStore,
    user_id: &UserId,
    server_root: Option<&crate::client::AccountRootIdentitySummaryDto>,
    roster_statement_dtos: &[crate::client::DeviceRosterStatementDto],
) -> Result<
    (
        Option<Ed25519VerifyingKey>,
        Vec<veil_crypto::DeviceRosterStatement>,
    ),
    CliError,
> {
    let mut existing_stmts = Vec::with_capacity(roster_statement_dtos.len());
    for dto in roster_statement_dtos {
        existing_stmts.push(dto.to_statement()?);
    }

    let Some(root) = server_root else {
        if !existing_stmts.is_empty() {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "server returned device roster statements without root_identity for `{user_id}`"
                ),
            ));
        }
        return Ok((None, existing_stmts));
    };

    if root.user_id != user_id.as_str() {
        return Err(CliError::security_code(
            ERR_IDENTITY_KEY_MISMATCH,
            format!(
                "server root_identity user_id `{}` does not match `{user_id}`",
                root.user_id
            ),
        ));
    }

    let root_sig_alg =
        SigningAlgorithm::from_str_name(&root.signature_algorithm).map_err(|err| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity has invalid signature_algorithm `{}`: {err}",
                    root.signature_algorithm
                ),
            )
        })?;
    root_sig_alg.ensure_phase1_supported().map_err(|err| {
        CliError::security_code(
            ERR_IDENTITY_KEY_MISMATCH,
            format!(
                "server root_identity signature_algorithm `{}` unsupported in Phase 1: {err}",
                root.signature_algorithm
            ),
        )
    })?;
    if root.pq_signing_pk_b64.is_some() {
        return Err(CliError::security_code(
            ERR_IDENTITY_KEY_MISMATCH,
            format!(
                "server root_identity includes unexpected pq_signing_pk_b64 for Phase-1 `{}`",
                root_sig_alg.as_str()
            ),
        ));
    }

    let rpk_bytes = BASE64_STANDARD
        .decode(root.root_public_key_b64.trim())
        .map_err(|_| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "server root_public_key_b64 is invalid Base64",
            )
        })?;
    let server_rpk = Ed25519VerifyingKey::try_from_slice(&rpk_bytes).map_err(|err| {
        CliError::security_code(
            ERR_IDENTITY_KEY_MISMATCH,
            format!("server root_public_key_b64 is invalid Ed25519 key: {err}"),
        )
    })?;

    if root.current_roster_seq == 0 {
        if !existing_stmts.is_empty() || root.current_roster_hash_hex.is_some() {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "server reported current_roster_seq 0 for `{user_id}` but returned non-empty roster statements or hash"
                ),
            ));
        }
    } else {
        if existing_stmts.is_empty() || existing_stmts.len() as u64 != root.current_roster_seq {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "server returned {} device roster statements for `{user_id}` but root_identity reports current_roster_seq {}",
                    existing_stmts.len(),
                    root.current_roster_seq
                ),
            ));
        }
        verify_device_roster_chain(&existing_stmts).map_err(|err| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("server device roster chain invalid during recovery: {err}"),
            )
        })?;
        for stmt in &existing_stmts {
            if stmt.user_id != user_id.as_str() {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "server device roster statement user_id `{}` does not match `{user_id}`",
                        stmt.user_id
                    ),
                ));
            }
            if stmt.root_generation != root.root_generation {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server device roster statement root_generation {} does not match root_identity generation {}",
                        stmt.root_generation, root.root_generation
                    ),
                ));
            }
            if stmt.signature_algorithm != root_sig_alg {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server device roster statement signature_algorithm `{}` conflicts with root_identity `{}`",
                        stmt.signature_algorithm.as_str(),
                        root_sig_alg.as_str()
                    ),
                ));
            }
            let stmt_vk = Ed25519VerifyingKey::try_from_slice(&stmt.root_pk).map_err(|_| {
                CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    "server device roster statement root_pk is invalid",
                )
            })?;
            if !constant_time_eq_digest(stmt_vk.as_bytes(), server_rpk.as_bytes()) {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server device roster statement root_pk conflicts with root_identity public key for `{user_id}`"
                    ),
                ));
            }
        }
        let last = existing_stmts.last().ok_or_else(|| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "server device roster chain unexpectedly empty",
            )
        })?;
        if last.roster_seq != root.current_roster_seq {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "server device roster head seq {} does not match root_identity current_roster_seq {}",
                    last.roster_seq, root.current_roster_seq
                ),
            ));
        }
        let last_hash = hash_device_roster_statement(last).map_err(|err| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("failed to hash device roster head statement: {err}"),
            )
        })?;
        let expected_hash_hex = root.current_roster_hash_hex.as_deref().ok_or_else(|| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "server root_identity omitted current_roster_hash_hex for `{user_id}` at current_roster_seq {}",
                    root.current_roster_seq
                ),
            )
        })?;
        let trimmed_hex = expected_hash_hex.trim();
        if trimmed_hex.len() != 64 {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "server root_identity current_roster_hash_hex must be a 64-character hex digest",
            ));
        }
        let decoded_hash = hex::decode(trimmed_hex).map_err(|_| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "server root_identity current_roster_hash_hex contains non-hex characters",
            )
        })?;
        let expected_hash: [u8; 32] = decoded_hash.try_into().map_err(|_| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "server root_identity current_roster_hash_hex must decode to 32 bytes",
            )
        })?;
        if !constant_time_eq_digest(&last_hash, &expected_hash) {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_EQUIVOCATION,
                format!(
                    "server device roster head hash conflicts with root_identity current_roster_hash_hex at seq {}",
                    last.roster_seq
                ),
            ));
        }
    }

    // Cross-check against any existing local IdentityPinStore entry in the same root_generation
    // to prevent rollback or equivocation before signing with RSK_u!
    let pin_store = IdentityPinStore::from_session_store(store);
    if let Some(local_pin) = pin_store.get_pin(server_url, user_id)?
        && local_pin.root_generation > 0
        && local_pin.root_generation == root.root_generation
    {
        let pin_vk = local_pin.verifying_key()?;
        if !constant_time_eq_digest(pin_vk.as_bytes(), server_rpk.as_bytes()) {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity public key for `{user_id}` conflicts with local IdentityPinStore in generation {}",
                    root.root_generation
                ),
            ));
        }
        if local_pin.last_verified_roster_seq > 0 {
            let current_seq = existing_stmts.last().map_or(0, |s| s.roster_seq);
            if current_seq < local_pin.last_verified_roster_seq {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_ROLLBACK,
                    format!(
                        "device roster rollback detected during recovery for `{user_id}`: locally pinned seq {}, server returned seq {current_seq}",
                        local_pin.last_verified_roster_seq
                    ),
                ));
            }
            if let Some(pinned_hash) = local_pin.last_verified_roster_hash()? {
                let pin_idx =
                    usize::try_from(local_pin.last_verified_roster_seq - 1).map_err(|_| {
                        CliError::security_code(
                            ERR_DEVICE_ROSTER_UNVERIFIED,
                            "locally pinned roster_seq index overflow",
                        )
                    })?;
                let pinned_stmt = existing_stmts.get(pin_idx).ok_or_else(|| {
                    CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        "server roster chain did not include locally pinned roster_seq",
                    )
                })?;
                let pinned_stmt_hash =
                    hash_device_roster_statement(pinned_stmt).map_err(|err| {
                        CliError::security_code(
                            ERR_DEVICE_ROSTER_UNVERIFIED,
                            format!("failed to hash pinned roster statement: {err}"),
                        )
                    })?;
                if !constant_time_eq_digest(&pinned_stmt_hash, &pinned_hash) {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_EQUIVOCATION,
                        format!(
                            "device roster equivocation detected during recovery for `{user_id}` at locally pinned seq {}",
                            local_pin.last_verified_roster_seq
                        ),
                    ));
                }
            }
        }
    }

    Ok((Some(server_rpk), existing_stmts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_init_output_struct_never_holds_recovery_key_field() {
        let out = IdentityInitOutput {
            user_id: "usr_test".to_owned(),
            root_generation: 1,
            signature_algorithm: "ed25519".to_owned(),
            root_public_key_b64: "AAAA".to_owned(),
            root_fingerprint_sha256: "00".repeat(32),
            identity_sas: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH".to_owned(),
            roster_seq: 1,
            roster_hash_hex: "11".repeat(32),
            active_device_ids: vec!["dev_1".to_owned()],
            root_keystore_path: "/tmp/usr_test.root.keystore.json".to_owned(),
        };
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(!serialized.contains("recovery_key"));
        assert!(!serialized.contains("veilrec1"));
    }
}
