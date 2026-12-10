//! TOTP MFA subcommand handlers (`totp enroll`, `totp confirm`, `totp verify`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::commands::{CommandContext, sanitize_terminal_text};
use crate::error::CliError;
use crate::secret::SecretText;
use crate::{TotpCodeArgs, TotpEnrollArgs};

/// Non-secret summary emitted after successful `veil totp confirm` or `veil totp verify`.
#[derive(Debug, Clone, Serialize)]
pub struct StepUpOutput {
    /// Whether TOTP MFA enrollment is confirmed for the account.
    pub totp_confirmed: bool,
    /// Freshness lifetime in seconds.
    pub expires_in: i64,
    /// Verification timestamp.
    pub verified_at: DateTime<Utc>,
    /// Expiration timestamp of the cached step-up assertion.
    pub expires_at: DateTime<Utc>,
}

/// Private borrowing serializer used solely to render one-time TOTP provisioning
/// output when `--json` is passed, immediately zeroizing the formatted buffer.
#[derive(Serialize)]
struct TotpEnrollJson<'a> {
    otpauth_uri: &'a str,
    secret_base32: &'a str,
    issuer: &'a str,
    account_name: &'a str,
    digits: usize,
    period_seconds: u64,
    algorithm: &'a str,
}

/// Executes `veil totp enroll [--password-stdin]`.
///
/// Requires fresh primary-factor password verification, then displays the
/// one-time `otpauth://` provisioning URI and manual Base32 secret cleanly to
/// `stdout` for authenticator app setup without logging any secret value to
/// `tracing` or `stderr`, immediately zeroizing all secrets in memory.
pub async fn enroll(ctx: &mut CommandContext<'_>, args: &TotpEnrollArgs) -> Result<(), CliError> {
    // Load and server-bind the active session FIRST so unauthenticated or
    // cross-server-mismatch invocations fail closed before prompting for a password.
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let user_id = session.user_id.clone();

    let mut current_password =
        match ctx
            .input
            .read_secret("Current password: ", args.password_stdin, ctx.stderr)
        {
            Ok(pw) => pw,
            Err(err) => {
                session.purge();
                return Err(err);
            }
        };
    if current_password.is_empty() {
        current_password.purge();
        session.purge();
        return Err(CliError::InvalidInput(
            "current password must not be empty".to_owned(),
        ));
    }

    let res = ctx
        .api
        .totp_enroll(&session.access_token, &current_password)
        .await;
    current_password.purge();
    session.purge();

    let mut payload = res?;
    tracing::info!(user_id = %user_id, "initiated TOTP enrollment");

    let write_res = if ctx.json {
        let rendered = Zeroizing::new(
            serde_json::to_string_pretty(&TotpEnrollJson {
                otpauth_uri: payload.otpauth_uri.expose_secret(),
                secret_base32: payload.secret_base32.expose_secret(),
                issuer: &payload.issuer,
                account_name: &payload.account_name,
                digits: payload.digits,
                period_seconds: payload.period_seconds,
                algorithm: &payload.algorithm,
            })
            .map_err(|_| {
                CliError::Serialization("failed to format TOTP enrollment JSON".to_owned())
            })?,
        );
        writeln!(ctx.stdout, "{}", rendered.as_str()).map_err(CliError::Io)
    } else {
        (|| -> Result<(), CliError> {
            writeln!(
                ctx.stdout,
                "TOTP MFA enrollment initialized (shown once — add to your authenticator app):"
            )?;
            writeln!(
                ctx.stdout,
                "  issuer:      {}",
                sanitize_terminal_text(&payload.issuer)
            )?;
            writeln!(
                ctx.stdout,
                "  account:     {}",
                sanitize_terminal_text(&payload.account_name)
            )?;
            writeln!(
                ctx.stdout,
                "  parameters:  {} digits, {}s period, {}",
                payload.digits,
                payload.period_seconds,
                sanitize_terminal_text(&payload.algorithm)
            )?;
            writeln!(
                ctx.stdout,
                "  otpauth_uri: {}",
                payload.otpauth_uri.expose_secret()
            )?;
            writeln!(
                ctx.stdout,
                "  secret:      {}",
                payload.secret_base32.expose_secret()
            )?;
            writeln!(
                ctx.stdout,
                "Confirm enrollment by running: veil totp confirm"
            )?;
            Ok(())
        })()
    };

    // Always flush and immediately scrub the TOTP seed/URI from memory.
    let flush_res = ctx.stdout.flush().map_err(CliError::Io);
    payload.otpauth_uri.purge();
    payload.secret_base32.purge();

    write_res?;
    flush_res?;
    Ok(())
}

/// Executes `veil totp confirm [--code <CODE> | --code-stdin]`.
pub async fn confirm(
    ctx: &mut CommandContext<'_>,
    args: &TotpCodeArgs,
) -> Result<StepUpOutput, CliError> {
    verify_or_confirm(ctx, args, true).await
}

/// Executes `veil totp verify [--code <CODE> | --code-stdin]`.
pub async fn verify(
    ctx: &mut CommandContext<'_>,
    args: &TotpCodeArgs,
) -> Result<StepUpOutput, CliError> {
    verify_or_confirm(ctx, args, false).await
}

async fn verify_or_confirm(
    ctx: &mut CommandContext<'_>,
    args: &TotpCodeArgs,
    is_confirm: bool,
) -> Result<StepUpOutput, CliError> {
    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;

    let mut code = read_totp_arg(ctx, args)?;
    if code.is_empty() {
        code.purge();
        session.purge();
        return Err(CliError::TotpCodeRequired(
            "TOTP verification code must not be empty".to_owned(),
        ));
    }

    let api_res = if is_confirm {
        ctx.api.totp_confirm(&session.access_token, &code).await
    } else {
        ctx.api.totp_verify(&session.access_token, &code).await
    };
    code.purge();

    let assertion = match api_res {
        Ok(assertion) => assertion,
        Err(err) => {
            session.purge();
            return Err(err);
        }
    };

    session.totp_enrolled = assertion.totp_confirmed;
    session.step_up_token = Some(assertion.step_up_token);
    session.step_up_verified_at = Some(assertion.verified_at);
    session.step_up_expires_at = Some(assertion.expires_at);

    let save_res = ctx.store.save(&session);
    let user_id = session.user_id.clone();
    session.purge();
    save_res?;

    let output = StepUpOutput {
        totp_confirmed: assertion.totp_confirmed,
        expires_in: assertion.expires_in,
        verified_at: assertion.verified_at,
        expires_at: assertion.expires_at,
    };

    tracing::info!(
        user_id = %user_id,
        confirmed = is_confirm,
        "stored fresh TOTP step-up assertion"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        let heading = if is_confirm {
            "TOTP enrollment confirmed and step-up assertion cached:"
        } else {
            "TOTP step-up verification succeeded:"
        };
        writeln!(ctx.stdout, "{heading}")?;
        writeln!(ctx.stdout, "  totp_confirmed: {}", output.totp_confirmed)?;
        writeln!(ctx.stdout, "  verified_at:    {}", output.verified_at)?;
        writeln!(ctx.stdout, "  expires_at:     {}", output.expires_at)?;
        writeln!(ctx.stdout, "  expires_in:     {}s", output.expires_in)?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

fn read_totp_arg(
    ctx: &mut CommandContext<'_>,
    args: &TotpCodeArgs,
) -> Result<SecretText, CliError> {
    if let Some(raw) = &args.code {
        Ok(SecretText::new(raw.clone()).trimmed())
    } else {
        ctx.input
            .read_totp_code("TOTP code: ", args.code_stdin, ctx.stderr)
    }
}
