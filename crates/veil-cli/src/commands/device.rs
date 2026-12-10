//! Client device X25519 key enrollment, listing, and revocation subcommands.

use chrono::{DateTime, Utc};
use serde::Serialize;
use veil_core::{DeviceId, UserId};

use crate::client::{DeviceKeyDto, DeviceRevokeDto};
use crate::commands::{CommandContext, sanitize_terminal_text};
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
/// By default, generates a fresh Post-Quantum Hybrid `X25519 + ML-KEM-768` (`version: 2`)
/// keypair strictly inside swap-pinned [`veil_crypto::SecretBuffer`] memory, seals the
/// 32-byte X25519 scalar + 64-byte FIPS 203 ML-KEM-768 `(d || z)` seed under an Argon2id key
/// derived from the user's passphrase, immediately purges all in-memory secrets, enrolls ONLY
/// the public keys with `POST /v1/devices/enroll` using a fresh TOTP step-up assertion, and
/// atomically persists the encrypted keystore (`0o600`) only after server acceptance.
///
/// Passing `--classical-only` generates a legacy `version: 1` (`x25519`) keystore strictly
/// for backward-compatibility testing (rejected when the server enforces
/// `VEIL_REQUIRE_PQ_HYBRID_KEM=true`).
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

    // Generate device keypair in swap-pinned memory, seal private material with Argon2id + AEAD,
    // and purge private key + wrapping key before making the network request.
    let sealed_res = if args.classical_only {
        EncryptedDeviceKeystore::generate_and_seal_classical(
            &user_id,
            &device_id,
            &passphrase,
            ctx.kdf_params,
            &ctx.registry,
        )
    } else {
        EncryptedDeviceKeystore::generate_and_seal(
            &user_id,
            &device_id,
            &passphrase,
            ctx.kdf_params,
            &ctx.registry,
        )
    };
    passphrase.purge();
    let keystore = match sealed_res {
        Ok(ks) => ks,
        Err(err) => {
            session.purge();
            return Err(err);
        }
    };

    // Transmit strictly public key material (never private scalars or ML-KEM seeds).
    let enrolled = match ctx
        .api
        .enroll_device_with_algorithm(
            &session.access_token,
            session.step_up_token.as_ref(),
            &device_id,
            &keystore.public_key_b64,
            Some(&keystore.algorithm),
            keystore.public_key_mlkem768_b64.as_deref(),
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
    // (including ML-KEM-768 encapsulation key for v2 hybrid devices) before writing any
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
    let res = ctx.api.list_devices(&session.access_token).await;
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

    let revoke_res = ctx
        .api
        .revoke_device(
            &session.access_token,
            session.step_up_token.as_ref(),
            &device_id,
        )
        .await;

    let revoked = match revoke_res {
        Ok(resp) => resp,
        Err(err) => {
            session.purge();
            return Err(err);
        }
    };

    if session.active_device_id.as_deref() == Some(device_id.as_str()) {
        session.active_device_id = None;
        let _ = ctx.store.save(&session);
    }
    session.purge();

    if ctx.json {
        ctx.write_json(&revoked)?;
    } else {
        writeln!(
            ctx.stdout,
            "Revoked device `{}` (status: {}, revoked_envelopes: {}).",
            sanitize_terminal_text(&revoked.device_id),
            sanitize_terminal_text(&revoked.status),
            revoked.revoked_envelopes
        )?;
        ctx.stdout.flush()?;
    }

    Ok(revoked)
}
