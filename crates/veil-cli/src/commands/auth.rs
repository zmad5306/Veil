//! Authentication subcommand handlers (`register`, `login`, `logout`, `whoami`).

use std::fs;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::client::{AccountSummaryDto, DeviceKeyDto, VeilApiClient};
use crate::commands::{CommandContext, sanitize_terminal_text};
use crate::error::CliError;
use crate::keystore::EncryptedDeviceKeystore;
use crate::secret::SecretText;
use crate::session::{LocalSession, SESSION_SCHEMA_VERSION, SessionStore};
use crate::{LoginArgs, RegisterArgs};

/// Non-secret summary emitted after successful `veil login`.
#[derive(Debug, Clone, Serialize)]
pub struct LoginOutput {
    /// Authenticated opaque user identifier.
    pub user_id: String,
    /// Normalized account email/username.
    pub username: String,
    /// Issued server-side session identifier.
    pub session_id: Uuid,
    /// Account authorization role.
    pub role: String,
    /// Whether TOTP MFA is confirmed on this account.
    pub totp_enrolled: bool,
    /// Whether this login completed fresh TOTP MFA verification.
    pub totp_verified: bool,
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Optional TOTP step-up assertion expiration timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_expires_at: Option<DateTime<Utc>>,
}

/// Non-secret summary emitted after successful `veil logout`.
#[derive(Debug, Clone, Serialize)]
pub struct LogoutOutput {
    /// Whether the server session was revoked.
    pub session_revoked: bool,
    /// Whether the local session token file was scrubbed and removed.
    pub local_session_cleared: bool,
}

/// Non-secret account and device status emitted by `veil whoami`.
#[derive(Debug, Clone, Serialize)]
pub struct WhoamiOutput {
    /// Active server URL.
    pub server_url: String,
    /// Authenticated opaque user identifier.
    pub user_id: String,
    /// Normalized username/email.
    pub username: String,
    /// Active server-side session identifier.
    pub session_id: Uuid,
    /// Account authorization role.
    pub role: String,
    /// Whether TOTP MFA is enrolled and confirmed.
    pub totp_enrolled: bool,
    /// Whether a local TOTP step-up assertion is currently cached.
    pub step_up_cached: bool,
    /// Expiration timestamp of the cached step-up assertion, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_expires_at: Option<DateTime<Utc>>,
    /// Session access token expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Active local device identifier, if a device has been enrolled on this machine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_device_id: Option<String>,
    /// Total enrolled devices registered on the Orchestration Server.
    pub devices: Vec<DeviceKeyDto>,
}

/// Executes `veil register --email <EMAIL>`.
pub async fn register(
    ctx: &mut CommandContext<'_>,
    args: &RegisterArgs,
) -> Result<AccountSummaryDto, CliError> {
    let email = args.email.trim();
    if email.is_empty() {
        return Err(CliError::InvalidInput(
            "--email must not be empty".to_owned(),
        ));
    }

    let mut password = ctx
        .input
        .read_secret("Password: ", args.password_stdin, ctx.stderr)?;
    if password.is_empty() {
        password.purge();
        return Err(CliError::InvalidInput(
            "password must not be empty".to_owned(),
        ));
    }

    let result = ctx.api.register(email, &password).await;
    password.purge();
    let summary = result?;

    tracing::info!(user_id = %summary.user_id, "registered account");

    if ctx.json {
        ctx.write_json(&summary)?;
    } else {
        writeln!(ctx.stdout, "Registered account:")?;
        writeln!(
            ctx.stdout,
            "  user_id:  {}",
            sanitize_terminal_text(&summary.user_id)
        )?;
        writeln!(
            ctx.stdout,
            "  email:    {}",
            sanitize_terminal_text(&summary.username)
        )?;
        writeln!(
            ctx.stdout,
            "  role:     {}",
            sanitize_terminal_text(&summary.role)
        )?;
        writeln!(
            ctx.stdout,
            "  status:   {}",
            sanitize_terminal_text(&summary.status)
        )?;
        writeln!(ctx.stdout, "  created:  {}", summary.created_at)?;
        ctx.stdout.flush()?;
    }

    Ok(summary)
}

/// Executes `veil login --email <EMAIL>`.
///
/// When the account has confirmed TOTP MFA (`totp_enrolled == true`), a live
/// RFC 6238 TOTP code is strictly required and verified via `POST /v1/auth/totp/verify`
/// before any local session state is persisted. If TOTP verification is missing or
/// rejected, the temporary server session is immediately revoked via `POST /v1/auth/logout`.
pub async fn login(
    ctx: &mut CommandContext<'_>,
    args: &LoginArgs,
) -> Result<LoginOutput, CliError> {
    let email = args.email.trim();
    if email.is_empty() {
        return Err(CliError::InvalidInput(
            "--email must not be empty".to_owned(),
        ));
    }

    let mut password = ctx
        .input
        .read_secret("Password: ", args.password_stdin, ctx.stderr)?;
    if password.is_empty() {
        password.purge();
        return Err(CliError::InvalidInput(
            "password must not be empty".to_owned(),
        ));
    }

    let login_res = ctx.api.login(email, &password).await;
    password.purge();
    let issued = login_res?;

    // Preserve any existing local active device ID if re-logging into the same account
    // on the same Orchestration Server, or fall back to a unique matching local device
    // keystore under `<config_dir>/devices/*.keystore.json` (e.g., after `veil logout`).
    let prior_device_id = ctx
        .store
        .load_optional()
        .ok()
        .flatten()
        .filter(|prev| prev.user_id == issued.user_id && prev.server_url == ctx.api.base_url())
        .and_then(|prev| prev.active_device_id)
        .or_else(|| discover_unique_local_device_id(&ctx.store, &issued.user_id));

    let mut session = LocalSession {
        version: SESSION_SCHEMA_VERSION,
        server_url: ctx.api.base_url().to_owned(),
        user_id: issued.user_id,
        username: email.to_ascii_lowercase(),
        session_id: issued.session_id,
        role: issued.role,
        access_token: issued.access_token,
        refresh_token: issued.refresh_token,
        access_expires_at: issued.access_expires_at,
        refresh_expires_at: issued.refresh_expires_at,
        totp_enrolled: issued.totp_enrolled,
        step_up_token: None,
        step_up_verified_at: None,
        step_up_expires_at: None,
        active_device_id: prior_device_id,
    };

    let totp_verified = if session.totp_enrolled {
        verify_login_totp(ctx, &mut session, args.totp_stdin).await?;
        true
    } else {
        false
    };

    let save_res = ctx.store.save(&session);
    let output = LoginOutput {
        user_id: session.user_id.clone(),
        username: session.username.clone(),
        session_id: session.session_id,
        role: session.role.clone(),
        totp_enrolled: session.totp_enrolled,
        totp_verified,
        access_expires_at: session.access_expires_at,
        step_up_expires_at: session.step_up_expires_at,
    };
    session.purge();
    save_res?;

    tracing::info!(
        user_id = %output.user_id,
        session_id = %output.session_id,
        totp_verified = output.totp_verified,
        "authenticated session stored"
    );

    render_login_output(ctx, &output)?;
    Ok(output)
}

/// Scans `<config_dir>/devices/*.keystore.json` for a unique non-secret `device_id`
/// matching `user_id` so `veil logout` followed by `veil login` seamlessly restores
/// the user's active enrolled device without requiring `--device-id` on every command.
fn discover_unique_local_device_id(store: &SessionStore, user_id: &str) -> Option<String> {
    let entries = fs::read_dir(store.devices_dir()).ok()?;
    let mut matched = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".keystore.json"))
            && let Ok(ks) = EncryptedDeviceKeystore::load(&path)
            && ks.user_id == user_id
        {
            matched.push(ks.device_id);
        }
    }
    if matched.len() == 1 {
        matched.into_iter().next()
    } else {
        None
    }
}

async fn verify_login_totp(
    ctx: &mut CommandContext<'_>,
    session: &mut LocalSession,
    totp_stdin: bool,
) -> Result<(), CliError> {
    let code_result = ctx
        .input
        .read_totp_code("TOTP code: ", totp_stdin, ctx.stderr);

    let mut code = match code_result {
        Ok(code) if !code.is_empty() => code,
        Ok(mut empty) => {
            empty.purge();
            let _ = revoke_remote_session(
                &ctx.api,
                (ctx.clock)(),
                &session.access_token,
                session.access_expires_at,
                &session.refresh_token,
            )
            .await;
            session.purge();
            return Err(CliError::TotpCodeRequired(
                "TOTP verification code must not be empty".to_owned(),
            ));
        }
        Err(err) => {
            let _ = revoke_remote_session(
                &ctx.api,
                (ctx.clock)(),
                &session.access_token,
                session.access_expires_at,
                &session.refresh_token,
            )
            .await;
            session.purge();
            return Err(err);
        }
    };

    let verify_res = ctx.api.totp_verify(&session.access_token, &code).await;
    code.purge();

    match verify_res {
        Ok(assertion) => {
            session.step_up_token = Some(assertion.step_up_token);
            session.step_up_verified_at = Some(assertion.verified_at);
            session.step_up_expires_at = Some(assertion.expires_at);
            Ok(())
        }
        Err(err) => {
            // Fail closed: revoke the unverified server session and do not persist locally.
            let _ = revoke_remote_session(
                &ctx.api,
                (ctx.clock)(),
                &session.access_token,
                session.access_expires_at,
                &session.refresh_token,
            )
            .await;
            session.purge();
            Err(err)
        }
    }
}

fn render_login_output(ctx: &mut CommandContext<'_>, output: &LoginOutput) -> Result<(), CliError> {
    if ctx.json {
        return ctx.write_json(output);
    }

    writeln!(ctx.stdout, "Authenticated session:")?;
    writeln!(
        ctx.stdout,
        "  user_id:       {}",
        sanitize_terminal_text(&output.user_id)
    )?;
    writeln!(
        ctx.stdout,
        "  email:         {}",
        sanitize_terminal_text(&output.username)
    )?;
    writeln!(ctx.stdout, "  session_id:    {}", output.session_id)?;
    writeln!(
        ctx.stdout,
        "  role:          {}",
        sanitize_terminal_text(&output.role)
    )?;
    writeln!(ctx.stdout, "  totp_enrolled: {}", output.totp_enrolled)?;
    writeln!(ctx.stdout, "  totp_verified: {}", output.totp_verified)?;
    writeln!(ctx.stdout, "  expires_at:    {}", output.access_expires_at)?;
    if let Some(step_up_exp) = output.step_up_expires_at {
        writeln!(ctx.stdout, "  step_up_until: {step_up_exp}")?;
    }
    ctx.stdout.flush()?;
    Ok(())
}

async fn revoke_remote_session(
    api: &VeilApiClient,
    now: DateTime<Utc>,
    access_token: &SecretText,
    access_expires_at: DateTime<Utc>,
    refresh_token: &SecretText,
) -> Result<(), CliError> {
    if now < access_expires_at && !access_token.is_empty() {
        match api.logout(access_token).await {
            Ok(()) => return Ok(()),
            Err(CliError::Server { status: 401, .. }) if !refresh_token.is_empty() => {}
            Err(err) => return Err(err),
        }
    }
    if refresh_token.is_empty() {
        api.logout(access_token).await
    } else {
        api.logout_with_refresh(refresh_token).await
    }
}

/// Executes `veil logout`.
///
/// Revokes the active session on the Orchestration Server (falling back to
/// refresh-token-authenticated revocation if the access token has expired),
/// zeroizes in-memory tokens, and unconditionally overwrites + deletes the
/// local session file while distinguishing confirmed server revocation from
/// local-only sign-out.
pub async fn logout(ctx: &mut CommandContext<'_>) -> Result<LogoutOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let user_id = session.user_id.clone();
    let session_id = session.session_id;
    let local_session_cleared = ctx.store.clear()?;

    let api_res = revoke_remote_session(
        &ctx.api,
        (ctx.clock)(),
        &session.access_token,
        session.access_expires_at,
        &session.refresh_token,
    )
    .await;
    session.purge();

    match api_res {
        Ok(()) => {
            let output = LogoutOutput {
                session_revoked: true,
                local_session_cleared,
            };
            tracing::info!(
                user_id = %user_id,
                session_id = %session_id,
                session_revoked = true,
                "logged out"
            );

            if ctx.json {
                ctx.write_json(&output)?;
            } else {
                writeln!(
                    ctx.stdout,
                    "Logged out: server session revoked and local session cleared."
                )?;
                ctx.stdout.flush()?;
            }
            Ok(output)
        }
        Err(err) => {
            let output = LogoutOutput {
                session_revoked: false,
                local_session_cleared,
            };
            tracing::warn!(
                user_id = %user_id,
                session_id = %session_id,
                session_revoked = false,
                "local session cleared but server revocation could not be confirmed"
            );

            if ctx.json {
                ctx.write_json(&output)?;
            } else {
                let err_text = err.to_string();
                let safe_err = sanitize_terminal_text(&err_text);
                writeln!(
                    ctx.stdout,
                    "Signed out locally (local session cleared), but server session revocation could not be confirmed."
                )?;
                ctx.stdout.flush()?;
                writeln!(
                    ctx.stderr,
                    "warning: server session revocation failed ({safe_err}); local session was cleared."
                )?;
                ctx.stderr.flush()?;
            }
            Ok(output)
        }
    }
}

/// Executes `veil whoami`.
pub async fn whoami(ctx: &mut CommandContext<'_>) -> Result<WhoamiOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let profile_res = ctx.api.me(&session.access_token).await;
    let devices_res = if profile_res.is_ok() {
        Some(ctx.api.list_devices(&session.access_token).await)
    } else {
        None
    };

    let step_up_cached = session.step_up_token.is_some();
    let step_up_expires_at = session.step_up_expires_at;
    let active_device_id = session.active_device_id.clone();
    session.purge();

    let profile = profile_res?;
    let devices = match devices_res {
        Some(Ok(list)) => list.devices,
        Some(Err(err)) => return Err(err),
        None => Vec::new(),
    };

    let output = WhoamiOutput {
        server_url: ctx.api.base_url().to_owned(),
        user_id: profile.user_id,
        username: profile.username,
        session_id: profile.session_id,
        role: profile.role,
        totp_enrolled: profile.totp_enrolled,
        step_up_cached,
        step_up_expires_at,
        expires_at: profile.expires_at,
        active_device_id,
        devices,
    };

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Active Veil account:")?;
        writeln!(
            ctx.stdout,
            "  server:        {}",
            sanitize_terminal_text(&output.server_url)
        )?;
        writeln!(
            ctx.stdout,
            "  user_id:       {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        writeln!(
            ctx.stdout,
            "  email:         {}",
            sanitize_terminal_text(&output.username)
        )?;
        writeln!(
            ctx.stdout,
            "  role:          {}",
            sanitize_terminal_text(&output.role)
        )?;
        writeln!(ctx.stdout, "  session_id:    {}", output.session_id)?;
        writeln!(ctx.stdout, "  expires_at:    {}", output.expires_at)?;
        writeln!(ctx.stdout, "  totp_enrolled: {}", output.totp_enrolled)?;
        writeln!(ctx.stdout, "  step_up:       {}", output.step_up_cached)?;
        if let Some(exp) = output.step_up_expires_at {
            writeln!(ctx.stdout, "  step_up_until: {exp}")?;
        }
        writeln!(
            ctx.stdout,
            "  active_device: {}",
            sanitize_terminal_text(output.active_device_id.as_deref().unwrap_or("<none>"))
        )?;
        writeln!(ctx.stdout, "  devices ({}):", output.devices.len())?;
        for dev in &output.devices {
            let marker = if output.active_device_id.as_deref() == Some(dev.device_id.as_str()) {
                " [local]"
            } else {
                ""
            };
            writeln!(
                ctx.stdout,
                "    - {} ({}, {}, {}){marker}",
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tempfile::tempdir;
    use veil_core::{DeviceId, UserId};
    use veil_crypto::{KdfParams, PurgeRegistry};

    use super::*;
    use crate::secret::SecretText;

    #[test]
    fn discover_unique_local_device_id_restores_single_enrolled_keystore_only() {
        let tmp = tempdir().unwrap();
        let store = SessionStore::new(tmp.path().to_path_buf());
        let registry = PurgeRegistry::new();
        let alice_uid = UserId::new("usr_alice").unwrap();
        let fast_kdf = KdfParams::new(8 * 1024, 1, 1).unwrap();
        assert_eq!(discover_unique_local_device_id(&store, "usr_alice"), None);

        let dev1 = DeviceId::new("alice-macbook").unwrap();
        let ks1 = EncryptedDeviceKeystore::generate_and_seal(
            &alice_uid,
            &dev1,
            &SecretText::new("pass-1"),
            fast_kdf,
            &registry,
        )
        .unwrap();
        ks1.save(&store.device_keystore_path(&dev1)).unwrap();
        assert_eq!(
            discover_unique_local_device_id(&store, "usr_alice").as_deref(),
            Some("alice-macbook")
        );
        assert_eq!(discover_unique_local_device_id(&store, "usr_bob"), None);

        // With two keystores for the same user, discovery stays ambiguous (None).
        let dev2 = DeviceId::new("alice-linux").unwrap();
        let ks2 = EncryptedDeviceKeystore::generate_and_seal(
            &alice_uid,
            &dev2,
            &SecretText::new("pass-2"),
            fast_kdf,
            &registry,
        )
        .unwrap();
        ks2.save(&store.device_keystore_path(&dev2)).unwrap();
        assert_eq!(discover_unique_local_device_id(&store, "usr_alice"), None);
    }

    #[test]
    fn sanitize_terminal_warning_escapes_ansi_control_and_bidi_sequences() {
        assert_eq!(
            sanitize_terminal_text("connection refused (timeout)"),
            "connection refused (timeout)"
        );
        let hostile = "server error \x1b]0;pwn\x07 \x1b[31mred\x1b[0m \u{202E}rtl\nfake";
        let sanitized = sanitize_terminal_text(hostile);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\u{202E}'));
        assert!(sanitized.contains("\\x1b"));
        assert!(sanitized.contains("\\u{202e}"));
    }
}
