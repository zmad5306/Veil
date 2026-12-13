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
use veil_crypto::sha256_digest;

use crate::client::{DeviceKeyDto, DeviceRevokeDto, DeviceSelfPopProof};
use crate::commands::{
    CommandContext, is_safe_copy_paste_workspace_id, sanitize_terminal_text,
    unlock_device_keypair_if_v3,
};
use crate::error::CliError;
use crate::keystore::EncryptedDeviceKeystore;
use crate::{DeviceEnrollArgs, DeviceRevokeArgs};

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

    session.active_device_id = Some(enrolled.device_id.clone());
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

    let revoke_res = ctx
        .api
        .revoke_device(
            &session.access_token,
            session.step_up_token.as_ref(),
            &device_id,
        )
        .await;

    ctx.api.clear_dpop_signer();
    let used_v3_dpop = dpop_handle.is_some();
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
    let cleared_local_session = is_active_device && used_v3_dpop;
    if cleared_local_session {
        // M-5: The server atomically revoked all sessions bound to this v3/DPoP device; remove
        // the local session file (matching `veil auth logout`) instead of saving revoked tokens.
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
