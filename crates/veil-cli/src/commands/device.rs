//! Client device X25519 key enrollment, listing, and revocation subcommands.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::Serialize;
use veil_core::dpop::{
    DPOP_NONCE_LEN, build_device_self_pop_transcript, device_self_pop_kem_alg_id,
};
use veil_core::{DeviceId, DeviceKeyAlgorithm, UserId, WorkspaceId};
use veil_crypto::{
    Ed25519VerifyingKey, MemoryLockPolicy, RosterDeviceStatus, RosterKemAlgorithm,
    UnsignedDeviceRosterStatement, compute_device_pairing_digest, constant_time_eq_digest,
    format_device_pairing_sas_from_digest, hash_device_roster_statement, scrub_stack_frame,
    sha256_digest, sign_device_roster_statement, verify_device_pairing_digest,
    verify_device_pairing_sas,
};

use crate::client::{
    DeviceKeyDto, DeviceRevokeDto, DeviceRosterStatementInputDto, DeviceSelfPopProof,
};
use crate::commands::identity::roster_entry_from_device_dto;
use crate::commands::{
    CommandContext, ensure_step_up, is_safe_copy_paste_workspace_id, load_device_keystore,
    read_root_passphrase, resolve_device_id, sanitize_terminal_text, unlock_device_keypair,
    unlock_device_keypair_if_v3, verify_hex_fingerprint_32,
};
use crate::error::{
    CliError, ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_IDENTITY_KEY_MISMATCH,
};
use crate::identity_pins::{
    DirectoryDeviceView, IdentityPinStore, verify_directory_devices_against_roster,
};
use crate::keystore::EncryptedDeviceKeystore;
use crate::root_keystore::EncryptedAccountRootKeystore;
use crate::{DeviceEnrollArgs, DevicePairApproveArgs, DevicePairInitArgs, DeviceRevokeArgs};

/// Non-secret summary emitted after successful `veil device enroll`.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceEnrollOutput {
    /// Enrolled opaque device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Registered 32-byte X25519 public key (standard Base64).
    pub public_key_b64: String,
    /// Asymmetric algorithm (`x25519-mlkem768` by default, or `x25519` with `--classical-only`).
    pub algorithm: String,
    /// Registered 1,184-byte FIPS 203 ML-KEM-768 encapsulation key (standard Base64; present for hybrid devices).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_mlkem768_b64: Option<String>,
    /// Registered 32-byte Ed25519 `DPoP` verifying key (`DPK_d`, standard Base64; present for v3 devices).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_ed25519_b64: Option<String>,
    /// Server-assigned device trust posture.
    pub trust_posture: String,
    /// Optional non-secret device label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Current device key status.
    pub status: String,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
    /// Path to the owner-only (`0o600`) encrypted local device keystore.
    pub keystore_path: String,
}

/// Non-secret output emitted by `veil device list`.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceListOutput {
    /// Active local device identifier, if configured on this machine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_device_id: Option<String>,
    /// Registered device public keys returned by the Orchestration Server.
    pub devices: Vec<DeviceKeyDto>,
}

/// Executes `veil device enroll --device-id <ID>`.
///
/// By default, generates a fresh Post-Quantum Hybrid `X25519 + ML-KEM-768` + Ed25519 `DPoP`
/// signing (`version: 3`) keypair strictly inside a single 128-byte swap-pinned
/// [`veil_crypto::SecretBuffer`], seals it under an Argon2id key derived from the user's
/// passphrase, signs the canonical `b"veil-v1-device-self-pop\0"` self-PoP transcript with
/// `DSK_d`, **immediately purges all in-memory secrets before awaiting network I/O**, enrolls
/// ONLY the public keys and self-PoP with `POST /v1/devices/enroll`, verifies server-returned
/// public keys (including `DPK_d`), and atomically persists the encrypted keystore (`0o600`).
///
/// Passing `--classical-only` generates a legacy `version: 1` (`x25519`) keystore strictly
/// for backward-compatibility testing (rejected when the server enforces
/// `VEIL_REQUIRE_PQ_HYBRID_KEM=true` or `VEIL_REQUIRE_DEVICE_POP=true`).
#[allow(clippy::too_many_lines)]
pub async fn enroll(
    ctx: &mut CommandContext<'_>,
    args: &DeviceEnrollArgs,
) -> Result<DeviceEnrollOutput, CliError> {
    let device_id = DeviceId::new(&args.device_id)?;
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let user_id = UserId::new(&session.user_id)?;

    let keystore_path = ctx.store.device_keystore_path(&device_id);
    if keystore_path.exists() {
        session.purge();
        return Err(CliError::InvalidInput(format!(
            "local encrypted keystore already exists for device `{device_id}` at `{}`",
            keystore_path.display()
        )));
    }

    let mut passphrase = ctx.input.read_secret(
        "Device keystore passphrase: ",
        args.passphrase_stdin,
        ctx.stderr,
    )?;
    if passphrase.is_empty() {
        passphrase.purge();
        session.purge();
        return Err(CliError::InvalidInput(
            "keystore passphrase must not be empty".to_owned(),
        ));
    }

    // Obtain or refresh the TOTP step-up assertion when --totp-stdin is supplied,
    // or interactively when the cached step-up token is missing or expired.
    if needs_step_up_refresh(&session, args.totp_stdin, ctx.input.is_interactive())
        && let Err(err) = refresh_step_up_for_device(ctx, &mut session, args.totp_stdin).await
    {
        passphrase.purge();
        session.purge();
        return Err(err);
    }

    // Calibrate clock offset from `GET /v1/auth/me` (`server_time_utc`) before generating and
    // signing the v3 self-PoP so laptops with clock skew enroll cleanly on the first attempt
    // while still purging the unlocked keypair strictly BEFORE `POST /v1/devices/enroll`.
    if !args.classical_only {
        let _ = ctx.api.me(&session.access_token).await;
    }

    // Generate device keypair in swap-pinned memory, seal private material with Argon2id + AEAD,
    // sign inline self-PoP (for v3), and purge ALL private key material BEFORE awaiting network I/O.
    let (keystore, owned_self_pop) = if args.classical_only {
        let sealed_res = EncryptedDeviceKeystore::generate_and_seal_classical(
            &user_id,
            &device_id,
            &passphrase,
            ctx.kdf_params,
            &ctx.registry,
        );
        passphrase.purge();
        let ks = match sealed_res {
            Ok(ks) => ks,
            Err(err) => {
                session.purge();
                return Err(err);
            }
        };
        (ks, None)
    } else {
        let sealed_res = EncryptedDeviceKeystore::generate_and_seal_v3_with_unlocked(
            &user_id,
            &device_id,
            &passphrase,
            ctx.kdf_params,
            &ctx.registry,
        );
        passphrase.purge();
        let (ks, unlocked_handle) = match sealed_res {
            Ok(pair) => pair,
            Err(err) => {
                session.purge();
                return Err(err);
            }
        };

        let ts_unix_secs = ctx.api.now_adjusted_unix_secs().max(0);
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let access_sha = sha256_digest(
            session
                .access_token
                .expose_secret()
                .trim_matches(|c| c == ' ' || c == '\t')
                .as_bytes(),
        );
        let step_up_sha = sha256_digest(session.step_up_token.as_ref().map_or(b"", |t| {
            t.expose_secret()
                .trim_matches(|c| c == ' ' || c == '\t')
                .as_bytes()
        }));

        let sign_res: Result<(String, i64, String, String), CliError> =
            unlocked_handle.with_lock(|kp| {
                let hybrid_pk = kp.hybrid_public_key().ok_or_else(|| {
                    CliError::Config("internal error: v3 keypair missing hybrid pubkey".to_owned())
                })?;
                let signing_pk = kp.ed25519_verifying_key().ok_or_else(|| {
                    CliError::Config("internal error: v3 keypair missing Ed25519 pubkey".to_owned())
                })?;
                let transcript = build_device_self_pop_transcript(
                    user_id.as_str(),
                    device_id.as_str(),
                    device_self_pop_kem_alg_id(DeviceKeyAlgorithm::X25519MlKem768),
                    hybrid_pk.x25519.as_bytes(),
                    hybrid_pk.ml_kem_768.as_bytes(),
                    signing_pk.as_bytes(),
                    &access_sha,
                    &step_up_sha,
                    ts_unix_secs,
                    &nonce,
                );
                let sig = kp.sign_ed25519(&transcript)?;
                Ok((
                    BASE64_STANDARD.encode(signing_pk.as_bytes()),
                    ts_unix_secs,
                    BASE64_STANDARD.encode(nonce),
                    BASE64_STANDARD.encode(sig.as_bytes()),
                ))
            });

        // MANDATORY: purge unlocked v3 handle strictly BEFORE awaiting network I/O.
        unlocked_handle.purge_now();

        let self_pop = match sign_res {
            Ok(tuple) => tuple,
            Err(err) => {
                session.purge();
                return Err(err);
            }
        };
        (ks, Some(self_pop))
    };

    let self_pop_ref = owned_self_pop
        .as_ref()
        .map(|(pk_b64, ts, nonce_b64, sig_b64)| DeviceSelfPopProof {
            public_key_ed25519_b64: pk_b64.as_str(),
            ts_unix_secs: *ts,
            nonce_b64: nonce_b64.as_str(),
            sig_b64: sig_b64.as_str(),
        });

    // Transmit strictly public key material and inline self-PoP (never private keys).
    let enrolled = match ctx
        .api
        .enroll_device_with_self_pop(
            &session.access_token,
            session.step_up_token.as_ref(),
            &device_id,
            &keystore.public_key_b64,
            Some(&keystore.algorithm),
            keystore.public_key_mlkem768_b64.as_deref(),
            self_pop_ref,
            args.label.as_deref(),
        )
        .await
    {
        Ok(record) => record,
        Err(err) => {
            session.purge();
            return Err(err);
        }
    };

    // Verify the Orchestration Server persisted the exact locally generated device keys
    // (including ML-KEM-768 and Ed25519 DPoP public keys for v3 devices) before writing any
    // local keystore file. Fail closed without saving a mismatched keystore on any downgrade
    // or substitution.
    if let Err(err) = verify_enrolled_device_matches_keystore(&enrolled, &keystore) {
        session.purge();
        return Err(err);
    }

    // Persist encrypted keystore atomically with 0o600 permissions only after server verification.
    if let Err(err) = keystore.save(&keystore_path) {
        session.purge();
        return Err(err);
    }

    if enrolled.status == "active" || session.active_device_id.is_none() {
        session.active_device_id = Some(enrolled.device_id.clone());
    }
    let save_session_res = ctx.store.save(&session);
    session.purge();
    save_session_res?;

    let output = DeviceEnrollOutput {
        device_id: enrolled.device_id,
        user_id: enrolled.user_id,
        public_key_b64: enrolled.public_key_b64,
        algorithm: enrolled.algorithm,
        public_key_mlkem768_b64: enrolled.public_key_mlkem768_b64,
        public_key_ed25519_b64: enrolled.public_key_ed25519_b64,
        trust_posture: enrolled.trust_posture,
        label: enrolled.label,
        status: enrolled.status,
        enrolled_at: enrolled.enrolled_at,
        keystore_path: keystore_path.display().to_string(),
    };

    tracing::info!(
        user_id = %output.user_id,
        device_id = %output.device_id,
        algorithm = %output.algorithm,
        "enrolled device public key and sealed local keystore"
    );

    render_device_enroll_output(ctx, &output)?;
    Ok(output)
}

fn verify_enrolled_device_matches_keystore(
    enrolled: &DeviceKeyDto,
    keystore: &EncryptedDeviceKeystore,
) -> Result<(), CliError> {
    if enrolled.device_id != keystore.device_id || enrolled.user_id != keystore.user_id {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response identity mismatch: expected user `{}` / device `{}`, got user `{}` / device `{}`",
            keystore.user_id, keystore.device_id, enrolled.user_id, enrolled.device_id
        )));
    }
    if enrolled.algorithm != keystore.algorithm {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response algorithm mismatch for device `{}`: expected `{}`, got `{}` (refusing to persist mismatched local keystore)",
            keystore.device_id, keystore.algorithm, enrolled.algorithm
        )));
    }
    if enrolled.public_key_b64.trim() != keystore.public_key_b64.trim() {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response X25519 public key mismatch for device `{}` (refusing to persist mismatched local keystore)",
            keystore.device_id
        )));
    }
    if enrolled.public_key_mlkem768_b64.as_deref().map(str::trim)
        != keystore.public_key_mlkem768_b64.as_deref().map(str::trim)
    {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response ML-KEM-768 public key mismatch for device `{}` (refusing to persist mismatched local keystore)",
            keystore.device_id
        )));
    }
    if keystore.has_signing_key()
        && enrolled.public_key_ed25519_b64.as_deref().map(str::trim)
            != keystore.public_key_signing_b64.as_deref().map(str::trim)
    {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response Ed25519 DPoP public key mismatch for v3 device `{}` (refusing to persist mismatched local keystore)",
            keystore.device_id
        )));
    }
    let server_pk = crate::envelope_codec::RecipientDevicePublicKey::from_device_key_dto(enrolled)?;
    let local_pk = crate::envelope_codec::RecipientDevicePublicKey::from_keystore(keystore)?;
    if server_pk != local_pk {
        return Err(CliError::CapabilityDenied(format!(
            "server enrollment response decoded public key mismatch for device `{}`",
            keystore.device_id
        )));
    }
    Ok(())
}

fn needs_step_up_refresh(
    session: &crate::session::LocalSession,
    totp_stdin: bool,
    is_interactive: bool,
) -> bool {
    if totp_stdin {
        return true;
    }
    if !is_interactive {
        return false;
    }
    match (&session.step_up_token, session.step_up_expires_at) {
        (None, _) => true,
        (Some(_), Some(expires_at)) => expires_at <= Utc::now(),
        (Some(_), None) => false,
    }
}

async fn refresh_step_up_for_device(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    totp_stdin: bool,
) -> Result<(), CliError> {
    let mut code = ctx
        .input
        .read_totp_code("TOTP code: ", totp_stdin, ctx.stderr)?;
    if code.is_empty() {
        code.purge();
        return Err(CliError::TotpCodeRequired(
            "TOTP verification code must not be empty".to_owned(),
        ));
    }

    let verify_res = ctx.api.totp_verify(&session.access_token, &code).await;
    code.purge();
    let assertion = verify_res?;

    session.totp_enrolled = assertion.totp_confirmed;
    session.step_up_token = Some(assertion.step_up_token);
    session.step_up_verified_at = Some(assertion.verified_at);
    session.step_up_expires_at = Some(assertion.expires_at);
    ctx.store.save(session)
}

fn render_device_enroll_output(
    ctx: &mut CommandContext<'_>,
    output: &DeviceEnrollOutput,
) -> Result<(), CliError> {
    if ctx.json {
        return ctx.write_json(output);
    }

    writeln!(ctx.stdout, "Enrolled device:")?;
    writeln!(
        ctx.stdout,
        "  device_id:     {}",
        sanitize_terminal_text(&output.device_id)
    )?;
    writeln!(
        ctx.stdout,
        "  user_id:       {}",
        sanitize_terminal_text(&output.user_id)
    )?;
    writeln!(
        ctx.stdout,
        "  algorithm:     {}",
        sanitize_terminal_text(&output.algorithm)
    )?;
    writeln!(
        ctx.stdout,
        "  trust_posture: {}",
        sanitize_terminal_text(&output.trust_posture)
    )?;
    writeln!(
        ctx.stdout,
        "  status:        {}",
        sanitize_terminal_text(&output.status)
    )?;
    writeln!(
        ctx.stdout,
        "  public_key:    {}",
        sanitize_terminal_text(&output.public_key_b64)
    )?;
    if output.public_key_mlkem768_b64.is_some() {
        writeln!(
            ctx.stdout,
            "  mlkem768_pk:   present (1184 bytes, FIPS 203)"
        )?;
    }
    if let Some(label) = &output.label {
        writeln!(
            ctx.stdout,
            "  label:         {}",
            sanitize_terminal_text(label)
        )?;
    }
    writeln!(
        ctx.stdout,
        "  keystore:      {}",
        sanitize_terminal_text(&output.keystore_path)
    )?;
    ctx.stdout.flush()?;
    Ok(())
}

/// Executes `veil device list`.
pub async fn list(ctx: &mut CommandContext<'_>) -> Result<DeviceListOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let active_device_id = session.active_device_id.clone();
    let res = ctx.api.list_all_devices(&session.access_token).await;
    session.purge();

    let list = res?;
    let output = DeviceListOutput {
        active_device_id,
        devices: list.devices,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else if output.devices.is_empty() {
        writeln!(ctx.stdout, "No devices enrolled.")?;
        ctx.stdout.flush()?;
    } else {
        writeln!(ctx.stdout, "Enrolled devices ({}):", output.devices.len())?;
        for dev in &output.devices {
            let marker = if output.active_device_id.as_deref() == Some(dev.device_id.as_str()) {
                " [local]"
            } else {
                ""
            };
            writeln!(
                ctx.stdout,
                "  - {} | {} | {} | {}{marker}",
                sanitize_terminal_text(&dev.device_id),
                sanitize_terminal_text(&dev.algorithm),
                sanitize_terminal_text(&dev.trust_posture),
                sanitize_terminal_text(&dev.status)
            )?;
        }
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Executes `veil device revoke --device-id <ID>`.
///
/// For own-account active devices on a signed-roster account (`root_identity.is_some()`), verifies
/// the existing `DeviceRosterStatement` chain against `IdentityPinStore`, ephemerally unlocks
/// `RSK_u` (zero `.await` while live, immediately purged + `scrub_stack_frame()`), signs
/// `DeviceRosterStatement[gen, seq + 1]` transitioning `device_id` to `Revoked` (preserving all
/// other entries bit-for-bit), submits via `POST /v1/identity/roster`, and updates
/// `IdentityPinStore` (B-1). Retains legacy `POST /v1/devices/{id}/revoke` strictly for
/// unbootstrapped accounts, pending devices not yet in the signed roster, and `GlobalAdmin`
/// emergency revocations of foreign devices.
#[allow(clippy::too_many_lines)]
pub async fn revoke(
    ctx: &mut CommandContext<'_>,
    args: &DeviceRevokeArgs,
) -> Result<DeviceRevokeDto, CliError> {
    let device_id = DeviceId::new(&args.device_id)?;
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;

    if needs_step_up_refresh(&session, args.totp_stdin, ctx.input.is_interactive())
        && let Err(err) = refresh_step_up_for_device(ctx, &mut session, args.totp_stdin).await
    {
        session.purge();
        return Err(err);
    }

    // Resolve caller device for per-request DPoP: explicit `--caller-device-id`, else
    // `session.active_device_id`, else `--device-id` (self-revocation). Unlock only if a
    // local v3 keystore exists for that caller device (preserving legacy v1/v2 & admin flows).
    let caller_device_id = match args.caller_device_id.as_deref() {
        Some(explicit) => match DeviceId::new(explicit) {
            Ok(id) => id,
            Err(err) => {
                session.purge();
                return Err(err.into());
            }
        },
        None => match session.active_device_id.as_deref() {
            Some(active) => match DeviceId::new(active) {
                Ok(id) => id,
                Err(err) => {
                    session.purge();
                    return Err(err.into());
                }
            },
            None => device_id.clone(),
        },
    };
    let caller_ks_path = ctx.store.device_keystore_path(&caller_device_id);
    let dpop_handle = if caller_ks_path.exists() {
        match unlock_device_keypair_if_v3(ctx, &session, &caller_device_id, args.passphrase_stdin) {
            Ok(handle) => handle,
            Err(err) => {
                session.purge();
                return Err(err);
            }
        }
    } else if args.caller_device_id.is_some() {
        session.purge();
        return Err(CliError::Config(format!(
            "local encrypted device keystore not found for caller `{caller_device_id}` at `{}`",
            caller_ks_path.display()
        )));
    } else {
        None
    };

    let used_v3_dpop = dpop_handle.is_some();
    let user_id = match UserId::new(&session.user_id) {
        Ok(uid) => uid,
        Err(err) => {
            ctx.api.clear_dpop_signer();
            if let Some(handle) = dpop_handle {
                handle.purge_now();
            }
            session.purge();
            return Err(err.into());
        }
    };

    // Inspect and cryptographically verify the caller's own device directory & signed roster
    // BEFORE choosing between signed `POST /v1/identity/roster` and legacy `POST /v1/devices/{id}/revoke`
    // (B-1 / R2-H1). Never swallow `list_all_devices` errors or trust unverified server flags, so a
    // compromised server cannot strip `root_identity` or spoof `pending_approval` to force an
    // unsigned legacy revoke on a rostered account.
    let revoke_res: Result<DeviceRevokeDto, CliError> = async {
        let device_list = ctx.api.list_all_devices(&session.access_token).await?;
        let now = ctx.now();
        let pin_store = IdentityPinStore::from_session_store(&ctx.store);
        let root_ks_path = ctx.store.root_keystore_path(&user_id);
        let local_root_ks = EncryptedAccountRootKeystore::load_optional(&root_ks_path)?;
        let local_rpk = local_root_ks
            .as_ref()
            .map(EncryptedAccountRootKeystore::root_verifying_key)
            .transpose()?;

        let verified = pin_store.verify_server_roster_response(
            ctx.api.base_url(),
            &user_id,
            device_list.root_identity.as_ref(),
            device_list.roster_statement.as_ref(),
            &device_list.roster_statements,
            local_rpk.as_ref(),
            now,
        )?;

        if let Some(verified) = verified {
            if let (Some(srv_root), Some(local_rpk)) =
                (device_list.root_identity.as_ref(), local_rpk.as_ref())
            {
                let srv_rpk_bytes = BASE64_STANDARD
                    .decode(srv_root.root_public_key_b64.trim())
                    .map_err(|_| {
                        CliError::security_code(
                            ERR_IDENTITY_KEY_MISMATCH,
                            "server root_public_key_b64 is invalid Base64",
                        )
                    })?;
                let srv_rpk = Ed25519VerifyingKey::try_from_slice(&srv_rpk_bytes)?;
                if !constant_time_eq_digest(srv_rpk.as_bytes(), local_rpk.as_bytes()) {
                    return Err(CliError::security_code(
                        ERR_IDENTITY_KEY_MISMATCH,
                        "server root public key conflicts with local root keystore",
                    ));
                }
            }

            let views: Vec<DirectoryDeviceView<'_>> = device_list
                .devices
                .iter()
                .map(DirectoryDeviceView::from)
                .collect();
            verify_directory_devices_against_roster(&user_id, &views, &verified.head)?;

            let target_in_signed_roster = verified
                .head
                .entries
                .iter()
                .any(|entry| entry.device_id == device_id.as_str());

            if target_in_signed_roster {
                if !used_v3_dpop {
                    return Err(CliError::InvalidInput(format!(
                        "revoking device `{device_id}` on a signed-roster account requires a v3 DPoP caller device keystore"
                    )));
                }
                let root_ks = match local_root_ks {
                    Some(ks) => ks,
                    None => EncryptedAccountRootKeystore::load(&root_ks_path)?,
                };
                let local_rpk = root_ks.root_verifying_key()?;

                let prev = &verified.head;
                let prev_hash = hash_device_roster_statement(prev)?;
                let mut next_entries = prev.entries.clone();
                let mut found = false;
                for entry in &mut next_entries {
                    if entry.device_id == device_id.as_str() {
                        if entry.status == RosterDeviceStatus::Revoked {
                            return Err(CliError::InvalidInput(format!(
                                "device `{device_id}` is already revoked in the signed device roster"
                            )));
                        }
                        entry.status = RosterDeviceStatus::Revoked;
                        entry.revoked_at = Some(now.timestamp());
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(CliError::InvalidInput(format!(
                        "device `{device_id}` not found in verified signed device roster"
                    )));
                }

                let mut root_passphrase = read_root_passphrase(ctx, args.root_passphrase_stdin)?;
                let unsigned = UnsignedDeviceRosterStatement {
                    user_id: user_id.as_str().to_owned(),
                    root_generation: prev.root_generation,
                    roster_seq: prev.roster_seq + 1,
                    prev_hash,
                    issued_at: now.timestamp(),
                    entries: next_entries,
                };

                // Synchronous ZERO-.await signing section: RSK_u + passphrase purged & stack scrubbed BEFORE `.await`!
                let sign_res = root_ks.with_unlocked_signing_key(
                    &root_passphrase,
                    MemoryLockPolicy::BestEffort,
                    &ctx.registry,
                    |rsk| Ok(sign_device_roster_statement(unsigned, rsk)?),
                );
                root_passphrase.purge();
                scrub_stack_frame();
                let next_stmt = sign_res?;

                let input = DeviceRosterStatementInputDto::from_statement(&next_stmt);
                let resp = ctx
                    .api
                    .append_device_roster(
                        &session.access_token,
                        session.step_up_token.as_ref(),
                        &input,
                    )
                    .await?;

                // Persist updated roster_seq & hash into local IdentityPinStore.
                let _ = pin_store.verify_server_roster_response(
                    ctx.api.base_url(),
                    &user_id,
                    Some(&resp.root_identity),
                    Some(&resp.roster_statement),
                    &[],
                    Some(&local_rpk),
                    now,
                )?;

                return Ok(DeviceRevokeDto {
                    device_id: device_id.as_str().to_owned(),
                    user_id: user_id.as_str().to_owned(),
                    status: "revoked".to_owned(),
                    revoked_at: now,
                    revoked_envelopes: resp.revoked_envelopes,
                    affected_stale_workspace_ids: resp.affected_stale_workspace_ids,
                });
            }
        }

        // Legacy `POST /v1/devices/{id}/revoke` is permitted strictly for:
        // (1) genuinely unbootstrapped accounts (`verified.is_none()` with no local pin/root keystore),
        // (2) verified `pending_approval` devices not yet present in `verified.head.entries`, or
        // (3) GlobalAdmin revocations of foreign users' devices absent from the admin's own roster.
        ctx.api
            .revoke_device(
                &session.access_token,
                session.step_up_token.as_ref(),
                &device_id,
            )
            .await
    }
    .await;

    ctx.api.clear_dpop_signer();
    if let Some(handle) = dpop_handle {
        handle.purge_now();
    }

    let revoked = match revoke_res {
        Ok(resp) => resp,
        Err(err) => {
            session.purge();
            return Err(err);
        }
    };

    let is_active_device = session.active_device_id.as_deref() == Some(device_id.as_str());
    let cleared_local_session = (is_active_device || caller_device_id == device_id) && used_v3_dpop;
    if cleared_local_session {
        // M-5 / R2-L1: The server atomically revoked all sessions bound to this v3/DPoP device;
        // remove the local session file (matching `veil auth logout`) instead of saving revoked tokens.
        let _ = ctx.store.clear();
    } else if is_active_device {
        session.active_device_id = None;
        let _ = ctx.store.save(&session);
    }
    session.purge();

    render_device_revoke_output(ctx, &revoked, cleared_local_session)?;

    Ok(revoked)
}

fn format_device_revoke_text(revoked: &DeviceRevokeDto, revoked_active_device: bool) -> String {
    let mut buf = String::new();
    let _ = writeln!(
        buf,
        "Revoked device `{}` (status: {}, revoked_envelopes: {}).",
        sanitize_terminal_text(&revoked.device_id),
        sanitize_terminal_text(&revoked.status),
        revoked.revoked_envelopes
    );
    if revoked_active_device {
        let _ = writeln!(
            buf,
            "Local CLI session cleared because this device was revoked; run `veil auth login` on an active device to continue."
        );
    }

    if revoked.affected_stale_workspace_ids.is_empty() {
        return buf;
    }

    let _ = writeln!(
        buf,
        "Affected stale workspaces ({}) — new team-pool uploads and manifest shares are paused until WKEK rotation:",
        revoked.affected_stale_workspace_ids.len()
    );

    let mut valid_workspace_ids: Vec<WorkspaceId> = Vec::new();
    for raw_ws_id in &revoked.affected_stale_workspace_ids {
        let sanitized = sanitize_terminal_text(raw_ws_id);
        if is_safe_copy_paste_workspace_id(raw_ws_id)
            && let Ok(valid) = WorkspaceId::new(raw_ws_id)
        {
            let _ = writeln!(buf, "  - {sanitized}");
            valid_workspace_ids.push(valid);
        } else {
            let _ = writeln!(
                buf,
                "  - {sanitized} (invalid workspace_id; recovery command omitted)"
            );
        }
    }

    if !valid_workspace_ids.is_empty() {
        let _ = writeln!(
            buf,
            "Rotate WKEK for each affected workspace (Owner/Admin):"
        );
        for ws_id in &valid_workspace_ids {
            let _ = writeln!(
                buf,
                "  veil workspace rotate-wkek --workspace-id {}",
                sanitize_terminal_text(ws_id.as_str())
            );
        }
    }

    buf
}

fn render_device_revoke_output(
    ctx: &mut CommandContext<'_>,
    revoked: &DeviceRevokeDto,
    revoked_active_device: bool,
) -> Result<(), CliError> {
    if ctx.json {
        ctx.write_json(revoked)?;
    } else {
        let rendered = format_device_revoke_text(revoked, revoked_active_device);
        write!(ctx.stdout, "{rendered}")?;
        ctx.stdout.flush()?;
    }
    Ok(())
}

/// Non-secret summary emitted by `veil device pair-init`.
#[derive(Debug, Clone, Serialize)]
pub struct DevicePairInitOutput {
    /// Target opaque device identifier awaiting approval (or already active).
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Device lifecycle status (`"pending_approval"` or `"active"`).
    pub status: String,
    /// Asymmetric KEM algorithm (`"x25519-mlkem768"`).
    pub algorithm: String,
    /// 64-char lowercase hex Epic `#124` pairing digest (QR payload).
    pub pairing_digest_hex: String,
    /// ADR-005 §3.1.5 8×4 Base32 human-verifiable pairing SAS.
    pub pairing_sas: String,
    /// Path to the owner-only (`0o600`) encrypted local device keystore.
    pub keystore_path: String,
    /// `true` when this invocation freshly enrolled the device; `false` if already enrolled locally.
    pub enrolled_now: bool,
}

/// Non-secret summary emitted by `veil device pair-approve`.
#[derive(Debug, Clone, Serialize)]
pub struct DevicePairApproveOutput {
    /// Owning user identifier.
    pub user_id: String,
    /// Newly approved device identifier transitioned to `Active`.
    pub approved_device_id: String,
    /// Account root generation.
    pub root_generation: u64,
    /// Newly persisted monotonic `roster_seq`.
    pub roster_seq: u64,
    /// 64-char lowercase hex hash of the persisted roster statement.
    pub roster_hash_hex: String,
    /// Devices activated by the server on this roster append.
    pub activated_device_ids: Vec<String>,
    /// Verified 8×4 Base32 pairing SAS that matched out-of-band.
    pub pairing_sas: String,
}

/// Executes `veil device pair-init --device-id <ID>` (Epic `#124` / ADR-005 §3.1.5):
/// enrolls a fresh v3 PQ-hybrid + Ed25519 device if not already locally enrolled (inserting as
/// `pending_approval` once `account_root_identities` exists), computes the `#124` pairing digest
/// and 8×4 SAS strictly from the local keystore's public keys, and displays them for out-of-band
/// verification on an existing approved device.
#[allow(clippy::too_many_lines)]
pub async fn pair_init(
    ctx: &mut CommandContext<'_>,
    args: &DevicePairInitArgs,
) -> Result<DevicePairInitOutput, CliError> {
    let device_id = DeviceId::new(&args.device_id)?;
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let user_id = UserId::new(&session.user_id)?;
    let keystore_path = ctx.store.device_keystore_path(&device_id);

    let (keystore, status, enrolled_now) = if keystore_path.exists() {
        let ks = EncryptedDeviceKeystore::load(&keystore_path)?;
        if ks.user_id != user_id.as_str() || ks.device_id != device_id.as_str() {
            session.purge();
            return Err(CliError::Config(
                "local device keystore account/device binding does not match active session"
                    .to_owned(),
            ));
        }
        if !ks.has_signing_key() {
            session.purge();
            return Err(CliError::InvalidInput(format!(
                "device `{device_id}` uses a legacy keystore without an Ed25519 DPoP signing key and cannot participate in #124 pairing"
            )));
        }
        let server_status = match ctx.api.list_all_devices(&session.access_token).await {
            Ok(list) => list
                .devices
                .into_iter()
                .find(|d| d.device_id == device_id.as_str())
                .map_or_else(|| "pending_approval".to_owned(), |d| d.status),
            Err(_) => "pending_approval".to_owned(),
        };
        session.purge();
        (ks, server_status, false)
    } else {
        session.purge();
        let enroll_args = DeviceEnrollArgs {
            device_id: args.device_id.clone(),
            label: args.label.clone(),
            classical_only: false,
            passphrase_stdin: args.passphrase_stdin,
            totp_stdin: args.totp_stdin,
        };
        // Suppress stdout during internal enrollment so `pair-init` emits one clean payload.
        let mut sink = std::io::sink();
        let enrolled_output = {
            let mut inner_ctx = CommandContext {
                api: ctx.api.clone(),
                store: ctx.store.clone(),
                sync_root: ctx.sync_root.clone(),
                storage: ctx.storage.clone(),
                pinned_capability_key_fingerprint: ctx.pinned_capability_key_fingerprint.clone(),
                require_blob_commitments: ctx.require_blob_commitments,
                json: false,
                kdf_params: ctx.kdf_params,
                registry: ctx.registry.clone(),
                clock: ctx.clock.clone(),
                input: ctx.input,
                stdout: &mut sink,
                stderr: ctx.stderr,
            };
            enroll(&mut inner_ctx, &enroll_args).await?
        };
        let ks = EncryptedDeviceKeystore::load(&keystore_path)?;
        (ks, enrolled_output.status, true)
    };

    let (pairing_digest_hex, pairing_sas) = compute_pairing_from_keystore(&keystore)?;
    let output = DevicePairInitOutput {
        device_id: keystore.device_id,
        user_id: keystore.user_id,
        status,
        algorithm: keystore.algorithm,
        pairing_digest_hex,
        pairing_sas,
        keystore_path: keystore_path.display().to_string(),
        enrolled_now,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Device pairing initialized:")?;
        writeln!(
            ctx.stdout,
            "  device_id:      {}",
            sanitize_terminal_text(&output.device_id)
        )?;
        writeln!(
            ctx.stdout,
            "  status:         {}",
            sanitize_terminal_text(&output.status)
        )?;
        writeln!(ctx.stdout, "  pairing_sas:    {}", output.pairing_sas)?;
        writeln!(
            ctx.stdout,
            "  pairing_digest: {}",
            output.pairing_digest_hex
        )?;
        writeln!(
            ctx.stdout,
            "  keystore:       {}",
            sanitize_terminal_text(&output.keystore_path)
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

fn compute_pairing_from_keystore(
    ks: &EncryptedDeviceKeystore,
) -> Result<(String, String), CliError> {
    let kem_alg = RosterKemAlgorithm::from_str_name(&ks.algorithm)?;
    let x_bytes: [u8; 32] = BASE64_STANDARD
        .decode(ks.public_key_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CliError::Config("device keystore X25519 public key malformed".to_owned())
        })?;
    let mlkem_bytes = match ks.public_key_mlkem768_b64.as_deref() {
        Some(b64) => BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|_| CliError::Config("device keystore ML-KEM-768 key malformed".to_owned()))?,
        None => Vec::new(),
    };
    let dpk_b64 = ks.public_key_signing_b64.as_deref().ok_or_else(|| {
        CliError::Config("device keystore missing Ed25519 DPoP verifying key".to_owned())
    })?;
    let dpk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(dpk_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CliError::Config("device keystore Ed25519 DPoP key malformed".to_owned()))?;
    let dpk = Ed25519VerifyingKey::try_from_bytes(dpk_bytes)?;
    let digest = compute_device_pairing_digest(
        &ks.user_id,
        &ks.device_id,
        kem_alg,
        &x_bytes,
        &mlkem_bytes,
        &dpk,
    )?;
    let sas = format_device_pairing_sas_from_digest(&digest);
    Ok((hex::encode(digest), sas))
}

/// Executes `veil device pair-approve --device-id <ID> (--sas <CODE> | --pairing-digest <HEX>)`
/// (Epic `#124` / ADR-005 §3.1.5):
/// verifies the pending device's server-reported keys against the out-of-band SAS/digest in
/// constant time BEFORE prompting for or unlocking `RSK_u`, then ephemerally signs
/// `DeviceRosterStatement[gen, seq + 1]` (zero `.await` while `RSK_u` is live), submits via
/// `POST /v1/identity/roster`, and updates `IdentityPinStore`.
pub async fn pair_approve(
    ctx: &mut CommandContext<'_>,
    args: &DevicePairApproveArgs,
) -> Result<DevicePairApproveOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = pair_approve_inner(ctx, &mut session, args).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn pair_approve_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &DevicePairApproveArgs,
) -> Result<DevicePairApproveOutput, CliError> {
    if args.sas.is_none() && args.pairing_digest.is_none() {
        return Err(CliError::InvalidInput(
            "either --sas <CODE> or --pairing-digest <HEX> is required for `veil device pair-approve`"
                .to_owned(),
        ));
    }

    let target_dev_id = DeviceId::new(&args.device_id)?;
    let user_id = UserId::new(&session.user_id)?;
    let root_ks_path = ctx.store.root_keystore_path(&user_id);
    let root_ks = EncryptedAccountRootKeystore::load(&root_ks_path)?;
    let local_rpk = root_ks.root_verifying_key()?;

    let caller_dev_id = resolve_device_id(session, args.caller_device_id.as_deref())?;
    let caller_ks = load_device_keystore(ctx, session, &caller_dev_id)?;
    if !caller_ks.has_signing_key() {
        return Err(CliError::InvalidInput(format!(
            "caller device `{caller_dev_id}` must be a v3 keystore with an Ed25519 DPoP signing key"
        )));
    }

    // Prompt order: 1) TOTP -> 2) Caller device passphrase -> (verify SAS FIRST!) -> 3) Root passphrase.
    ensure_step_up(ctx, session, args.totp_stdin).await?;
    let dpop_handle = unlock_device_keypair(ctx, session, &caller_dev_id, args.passphrase_stdin)?;

    let device_list = match ctx.api.list_all_devices(&session.access_token).await {
        Ok(list) => list,
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };

    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let now = ctx.now();
    let verified = match pin_store.verify_server_roster_response(
        ctx.api.base_url(),
        &user_id,
        device_list.root_identity.as_ref(),
        device_list.roster_statement.as_ref(),
        &device_list.roster_statements,
        Some(&local_rpk),
        now,
    ) {
        Ok(Some(v)) => v,
        Ok(None) => {
            dpop_handle.purge_now();
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                "account has no registered root identity or signed device roster on the server",
            ));
        }
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };

    // Locate pending target device and compute its #124 pairing digest from server-reported keys.
    let Some(target_dev) = device_list
        .devices
        .iter()
        .find(|d| d.device_id == target_dev_id.as_str())
    else {
        dpop_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "device `{target_dev_id}` not found on server"
        )));
    };
    if target_dev.status != "pending_approval" {
        dpop_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "device `{target_dev_id}` has status `{}` (expected `pending_approval`)",
            target_dev.status
        )));
    }

    let new_entry = match roster_entry_from_device_dto(target_dev, RosterDeviceStatus::Active, None)
    {
        Ok(e) => e,
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };
    let dpk = new_entry.device_verifying_key()?;
    let actual_digest = compute_device_pairing_digest(
        user_id.as_str(),
        &new_entry.device_id,
        new_entry.kem_algorithm,
        &new_entry.public_key_x25519,
        &new_entry.public_key_mlkem,
        &dpk,
    )?;
    let verified_sas = format_device_pairing_sas_from_digest(&actual_digest);

    // MANDATORY SECURITY INVARIANT: Verify --sas / --pairing-digest in constant time BEFORE
    // prompting for root passphrase or unlocking RSK_u!
    if let Some(ref expected_sas) = args.sas
        && !verify_device_pairing_sas(expected_sas, &actual_digest)
    {
        dpop_handle.purge_now();
        return Err(CliError::security_code(
            ERR_DEVICE_PAIRING_SAS_MISMATCH,
            format!(
                "pairing SAS mismatch for device `{target_dev_id}` (possible MITM key substitution; refusing to approve)"
            ),
        ));
    }
    if let Some(ref expected_digest_hex) = args.pairing_digest {
        let expected_digest = verify_hex_fingerprint_32(expected_digest_hex, "--pairing-digest")?;
        if !verify_device_pairing_digest(&expected_digest, &actual_digest) {
            dpop_handle.purge_now();
            return Err(CliError::security_code(
                ERR_DEVICE_PAIRING_SAS_MISMATCH,
                format!(
                    "pairing digest mismatch for device `{target_dev_id}` (possible MITM key substitution; refusing to approve)"
                ),
            ));
        }
    }

    // Check server's root_identity matches local root keystore RPK_u.
    if let Some(ref srv_root) = device_list.root_identity {
        let srv_rpk_bytes = BASE64_STANDARD
            .decode(srv_root.root_public_key_b64.trim())
            .map_err(|_| {
                CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    "server root_public_key_b64 is invalid Base64",
                )
            })?;
        let srv_rpk = Ed25519VerifyingKey::try_from_slice(&srv_rpk_bytes)?;
        if !constant_time_eq_digest(srv_rpk.as_bytes(), local_rpk.as_bytes()) {
            dpop_handle.purge_now();
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                "server root public key conflicts with local root keystore",
            ));
        }
    }

    // Only now prompt for root passphrase and ephemerally sign DeviceRosterStatement[gen, seq+1].
    let mut root_passphrase = match read_root_passphrase(ctx, args.root_passphrase_stdin) {
        Ok(pw) => pw,
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };

    let prev = &verified.head;
    let prev_hash = hash_device_roster_statement(prev)?;
    let mut next_entries = prev.entries.clone();
    if next_entries
        .iter()
        .any(|e| e.device_id == new_entry.device_id)
    {
        root_passphrase.purge();
        dpop_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "device `{target_dev_id}` already appears in the signed device roster"
        )));
    }
    next_entries.push(new_entry);
    next_entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));

    let unsigned = UnsignedDeviceRosterStatement {
        user_id: user_id.as_str().to_owned(),
        root_generation: prev.root_generation,
        roster_seq: prev.roster_seq + 1,
        prev_hash,
        issued_at: now.timestamp(),
        entries: next_entries,
    };

    // Synchronous zero-.await signing section: RSK_u purged & stack scrubbed BEFORE `.await`!
    let sign_res = root_ks.with_unlocked_signing_key(
        &root_passphrase,
        MemoryLockPolicy::BestEffort,
        &ctx.registry,
        |rsk| Ok(sign_device_roster_statement(unsigned, rsk)?),
    );
    root_passphrase.purge();
    scrub_stack_frame();

    let next_stmt = match sign_res {
        Ok(s) => s,
        Err(err) => {
            dpop_handle.purge_now();
            return Err(err);
        }
    };

    let input_dto = DeviceRosterStatementInputDto::from_statement(&next_stmt);
    let append_res = ctx
        .api
        .append_device_roster(
            &session.access_token,
            session.step_up_token.as_ref(),
            &input_dto,
        )
        .await;
    dpop_handle.purge_now();
    let resp = append_res?;

    let _ = pin_store.verify_and_update_roster_chain(
        ctx.api.base_url(),
        &user_id,
        &[next_stmt],
        Some(&local_rpk),
        now,
    )?;

    let output = DevicePairApproveOutput {
        user_id: user_id.as_str().to_owned(),
        approved_device_id: target_dev_id.as_str().to_owned(),
        root_generation: resp.root_identity.root_generation,
        roster_seq: resp.roster_statement.roster_seq,
        roster_hash_hex: resp.roster_statement.statement_hash_hex,
        activated_device_ids: resp.activated_device_ids,
        pairing_sas: verified_sas,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Approved paired device:")?;
        writeln!(
            ctx.stdout,
            "  approved_device_id: {}",
            sanitize_terminal_text(&output.approved_device_id)
        )?;
        writeln!(ctx.stdout, "  roster_seq:         {}", output.roster_seq)?;
        writeln!(ctx.stdout, "  pairing_sas:        {}", output.pairing_sas)?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_revoke_dto(affected: Vec<&str>) -> DeviceRevokeDto {
        DeviceRevokeDto {
            device_id: "dev_01".to_owned(),
            user_id: "usr_alice".to_owned(),
            status: "revoked".to_owned(),
            revoked_at: DateTime::parse_from_rfc3339("2026-12-13T13:50:00Z")
                .unwrap()
                .with_timezone(&Utc),
            revoked_envelopes: 2,
            affected_stale_workspace_ids: affected.into_iter().map(str::to_owned).collect(),
        }
    }

    #[test]
    fn format_device_revoke_text_omits_stale_section_when_no_workspaces_affected() {
        let mut dto = sample_revoke_dto(vec![]);
        dto.revoked_envelopes = 0;
        let text = format_device_revoke_text(&dto, false);
        assert_eq!(
            text,
            "Revoked device `dev_01` (status: revoked, revoked_envelopes: 0).\n"
        );
        assert!(!text.contains("rotate-wkek"));
        assert!(!text.contains("Affected stale workspaces"));
        assert!(!text.contains("veil auth login"));

        let self_text = format_device_revoke_text(&dto, true);
        assert!(self_text.contains("Local CLI session cleared"));
        assert!(self_text.contains("veil auth login"));
    }

    #[test]
    fn format_device_revoke_text_prints_sanitized_workspaces_and_copy_paste_rotate_commands() {
        let dto = sample_revoke_dto(vec![
            "ws_00000000-0000-4000-8000-000000000001",
            "ws_alpha_2",
        ]);
        let text = format_device_revoke_text(&dto, false);
        assert!(
            text.starts_with("Revoked device `dev_01` (status: revoked, revoked_envelopes: 2).\n")
        );
        assert!(text.contains("Affected stale workspaces (2)"));
        assert!(text.contains("  - ws_00000000-0000-4000-8000-000000000001\n"));
        assert!(text.contains("  - ws_alpha_2\n"));
        assert!(text.contains("Rotate WKEK for each affected workspace (Owner/Admin):\n"));
        assert!(text.contains(
            "  veil workspace rotate-wkek --workspace-id ws_00000000-0000-4000-8000-000000000001\n"
        ));
        assert!(text.contains("  veil workspace rotate-wkek --workspace-id ws_alpha_2\n"));
    }

    #[test]
    fn format_device_revoke_text_sanitizes_ansi_bidi_and_omits_command_for_invalid_workspace_ids() {
        let dto = sample_revoke_dto(vec![
            "ws_bad; rm -rf /",
            "ws_bad$(whoami)",
            "ws_\x1b[31mred\u{202e}evil",
            "--remove-member",
            "-h",
            "-x",
            "not_ws_prefix",
            "ws_safe_1",
        ]);
        let text = format_device_revoke_text(&dto, false);
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("\\x1b[31mred\\u{202e}evil"));
        assert!(
            text.contains("  - --remove-member (invalid workspace_id; recovery command omitted)")
        );
        assert!(text.contains("  - -h (invalid workspace_id; recovery command omitted)"));
        assert!(
            text.contains("  - not_ws_prefix (invalid workspace_id; recovery command omitted)")
        );
        assert!(text.contains("  veil workspace rotate-wkek --workspace-id ws_safe_1\n"));
        for line in text.lines() {
            if line.contains("veil workspace rotate-wkek --workspace-id") {
                assert_eq!(
                    line,
                    "  veil workspace rotate-wkek --workspace-id ws_safe_1"
                );
            }
        }

        // When every workspace ID is invalid or option-like, omit the rotate-wkek header entirely.
        let all_invalid = sample_revoke_dto(vec!["ws_bad; id", "--remove-member", "-h"]);
        let all_invalid_text = format_device_revoke_text(&all_invalid, false);
        assert!(!all_invalid_text.contains("Rotate WKEK for each affected workspace"));
        assert!(!all_invalid_text.contains("veil workspace rotate-wkek"));
    }
}
