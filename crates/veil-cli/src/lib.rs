//! Command dispatch library for the Veil Phase 1 CLI.
//!
//! Implements account registration, login with mandatory TOTP MFA verification,
//! RFC 6238 TOTP enrollment/confirmation/step-up, X25519 device keypair generation
//! and public-key-only server enrollment, encrypted local keystore persistence,
//! session inspection (`whoami`), and logout.

#![forbid(unsafe_code)]

pub mod client;
pub mod commands;
pub mod error;
pub mod keystore;
pub mod secret;
pub mod session;

use core::fmt;
use std::io;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use veil_core::ClientEnvironmentConfig;
use veil_crypto::{CipherSuite, ENVELOPE_FORMAT_VERSION, KdfParams, PurgeRegistry};
use zeroize::Zeroize as _;

pub use crate::client::{
    AccountSummaryDto, DeviceKeyDto, DeviceListDto, DeviceRevokeDto, IssuedSessionDto,
    STEP_UP_HEADER, SessionProfileDto, StepUpAssertionDto, TotpEnrollmentDto, VeilApiClient,
};
pub use crate::commands::CommandContext;
pub use crate::error::CliError;
pub use crate::keystore::{
    EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION, KEYSTORE_SALT_LEN, KeystoreKdfMetadata,
};
pub use crate::secret::{ScriptedSecretInput, SecretInput, SecretText, StdioSecretInput};
pub use crate::session::{
    DEVICES_SUBDIR, LocalSession, SESSION_FILENAME, SESSION_SCHEMA_VERSION, SessionStore,
};

/// Top-level Veil CLI argument parser.
#[derive(Debug, Parser)]
#[command(
    name = "veil",
    version,
    about = "Veil Zero-Knowledge Document Management CLI",
    propagate_version = true
)]
pub struct Cli {
    /// Base URL of the Veil Orchestration Server.
    #[arg(long, env = "VEIL_SERVER_URL", global = true)]
    pub server_url: Option<String>,

    /// Directory for storing owner-only CLI session state and encrypted device keystores.
    #[arg(long, env = "VEIL_CONFIG_DIR", global = true)]
    pub config_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output to stdout.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported Veil CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Register a new Veil user account.
    Register(RegisterArgs),

    /// Authenticate with the Orchestration Server and store a local session.
    Login(LoginArgs),

    /// Revoke the active session on the server and wipe local session tokens.
    Logout,

    /// Display the active authenticated account, session, and enrolled device status.
    Whoami,

    /// Manage RFC 6238 TOTP MFA enrollment and step-up verification.
    Totp(TotpArgs),

    /// Manage client X25519 device keypairs and public-key registrations.
    Device(DeviceArgs),

    /// Display configured endpoints and supported cryptographic suites.
    Status,
}

/// Arguments for `veil register`.
#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// Account email address or username.
    #[arg(long, alias = "username")]
    pub email: String,

    /// Read account password from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub password_stdin: bool,
}

/// Arguments for `veil login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Account email address or username.
    #[arg(long, alias = "username")]
    pub email: String,

    /// Read account password from stdin instead of a hidden interactive prompt.
    #[arg(long, default_value_t = false)]
    pub password_stdin: bool,

    /// Read TOTP verification code from stdin when TOTP MFA is enrolled on the account.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil totp`.
#[derive(Debug, Args)]
pub struct TotpArgs {
    /// TOTP MFA subcommand to execute.
    #[command(subcommand)]
    pub command: TotpCommand,
}

/// Subcommands under `veil totp`.
#[derive(Debug, Subcommand)]
pub enum TotpCommand {
    /// Initiate TOTP MFA enrollment and display the one-time authenticator provisioning URI/secret.
    Enroll,

    /// Confirm pending TOTP MFA enrollment with a live 6-digit authenticator code.
    Confirm(TotpCodeArgs),

    /// Verify a live 6-digit TOTP code to obtain/refresh a fresh step-up assertion.
    Verify(TotpCodeArgs),
}

/// Arguments for `veil totp confirm` and `veil totp verify`.
///
/// Redacts `code` in `Debug` output and zeroizes it on drop.
#[derive(Args)]
pub struct TotpCodeArgs {
    /// Live 6-digit TOTP verification code (prefer `--code-stdin` or interactive prompt to avoid shell history).
    #[arg(long, conflicts_with = "code_stdin")]
    pub code: Option<String>,

    /// Read the 6-digit TOTP verification code from stdin instead of an interactive prompt.
    #[arg(
        long,
        alias = "totp-stdin",
        conflicts_with = "code",
        default_value_t = false
    )]
    pub code_stdin: bool,
}

impl fmt::Debug for TotpCodeArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCodeArgs")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field("code_stdin", &self.code_stdin)
            .finish()
    }
}

impl Drop for TotpCodeArgs {
    fn drop(&mut self) {
        if let Some(code) = self.code.as_mut() {
            code.zeroize();
        }
    }
}

/// Arguments for `veil device`.
#[derive(Debug, Args)]
pub struct DeviceArgs {
    /// Device management subcommand to execute.
    #[command(subcommand)]
    pub command: DeviceCommand,
}

/// Subcommands under `veil device`.
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Generate an X25519 keypair, enroll ONLY the public key, and seal the private key locally.
    Enroll(DeviceEnrollArgs),

    /// List device public keys registered for the active account.
    List,

    /// Revoke an enrolled device key on the Orchestration Server (requires TOTP step-up).
    Revoke(DeviceRevokeArgs),
}

/// Arguments for `veil device enroll`.
#[derive(Debug, Args)]
pub struct DeviceEnrollArgs {
    /// Opaque device identifier (letters, digits, `-`, `_`, 1..=128 chars).
    #[arg(long)]
    pub device_id: String,

    /// Optional human-readable non-secret label for this device.
    #[arg(long)]
    pub label: Option<String>,

    /// Read the local keystore encryption passphrase from stdin instead of a hidden interactive prompt.
    #[arg(long, alias = "password-stdin", default_value_t = false)]
    pub passphrase_stdin: bool,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before enrolling.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

/// Arguments for `veil device revoke`.
#[derive(Debug, Args)]
pub struct DeviceRevokeArgs {
    /// Opaque device identifier to revoke.
    #[arg(long)]
    pub device_id: String,

    /// Read a fresh TOTP code from stdin to obtain a step-up assertion before revoking.
    #[arg(long, default_value_t = false)]
    pub totp_stdin: bool,
}

#[derive(Serialize)]
struct StatusJsonOutput {
    cli_version: &'static str,
    core_version: &'static str,
    envelope_format_version: u16,
    cipher_suites: [&'static str; 2],
    server_url: String,
    nextcloud_url: String,
    nextcloud_sync_dir: Option<String>,
}

/// Renders a human-readable status report for the current environment.
#[must_use]
pub fn render_status(config: &ClientEnvironmentConfig) -> String {
    let sync_dir = config.nextcloud_sync_dir.as_ref().map_or_else(
        || "<not configured>".to_owned(),
        |p| p.display().to_string(),
    );

    format!(
        "veil-cli v{}\n\
         veil-core v{}\n\
         envelope format: v{}\n\
         cipher suites: {}, {}\n\
         orchestration server: {}\n\
         nextcloud endpoint: {}\n\
         nextcloud sync dir: {}",
        env!("CARGO_PKG_VERSION"),
        veil_core::core_version(),
        ENVELOPE_FORMAT_VERSION,
        CipherSuite::Aes256Gcm,
        CipherSuite::ChaCha20Poly1305,
        config.server_url,
        config.nextcloud_url,
        sync_dir,
    )
}

/// Executes a parsed [`Cli`] command using production Argon2id parameters
/// (`KdfParams::owasp_recommended()`) and standard OS stdio.
pub async fn run_cli(cli: Cli) -> Result<(), CliError> {
    let mut input = StdioSecretInput;
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_cli_with_io(
        cli,
        KdfParams::owasp_recommended(),
        &mut input,
        &mut stdout,
        &mut stderr,
    )
    .await
}

/// Executes a parsed [`Cli`] command with injectable KDF parameters, secret input,
/// stdout, and stderr for deterministic integration testing.
pub async fn run_cli_with_io(
    cli: Cli,
    kdf_params: KdfParams,
    input: &mut dyn SecretInput,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), CliError> {
    let env_cfg = ClientEnvironmentConfig::from_env();
    let server_url = cli.server_url.unwrap_or_else(|| env_cfg.server_url.clone());

    if matches!(cli.command, Commands::Status) {
        let mut effective_cfg = env_cfg;
        effective_cfg.server_url = server_url;
        if cli.json {
            let status_json = StatusJsonOutput {
                cli_version: env!("CARGO_PKG_VERSION"),
                core_version: veil_core::core_version(),
                envelope_format_version: ENVELOPE_FORMAT_VERSION,
                cipher_suites: [
                    CipherSuite::Aes256Gcm.as_str(),
                    CipherSuite::ChaCha20Poly1305.as_str(),
                ],
                server_url: effective_cfg.server_url,
                nextcloud_url: effective_cfg.nextcloud_url,
                nextcloud_sync_dir: effective_cfg
                    .nextcloud_sync_dir
                    .map(|p| p.display().to_string()),
            };
            let encoded = serde_json::to_string_pretty(&status_json).map_err(|_| {
                CliError::Serialization("failed to format status JSON output".to_owned())
            })?;
            writeln!(stdout, "{encoded}")?;
            stdout.flush()?;
        } else {
            writeln!(stdout, "{}", render_status(&effective_cfg))?;
            stdout.flush()?;
        }
        return Ok(());
    }

    let config_dir = match cli.config_dir {
        Some(dir) => dir,
        None => SessionStore::default_config_dir()?,
    };
    let api = VeilApiClient::new(&server_url)?;
    let store = SessionStore::new(config_dir);
    let registry = PurgeRegistry::new();
    let _purge_guard = registry.termination_guard();

    let mut ctx = CommandContext {
        api,
        store,
        json: cli.json,
        kdf_params,
        registry,
        input,
        stdout,
        stderr,
    };

    match &cli.command {
        Commands::Register(args) => {
            let _ = commands::auth::register(&mut ctx, args).await?;
        }
        Commands::Login(args) => {
            let _ = commands::auth::login(&mut ctx, args).await?;
        }
        Commands::Logout => {
            let _ = commands::auth::logout(&mut ctx).await?;
        }
        Commands::Whoami => {
            let _ = commands::auth::whoami(&mut ctx).await?;
        }
        Commands::Totp(totp_args) => match &totp_args.command {
            TotpCommand::Enroll => {
                commands::totp::enroll(&mut ctx).await?;
            }
            TotpCommand::Confirm(code_args) => {
                let _ = commands::totp::confirm(&mut ctx, code_args).await?;
            }
            TotpCommand::Verify(code_args) => {
                let _ = commands::totp::verify(&mut ctx, code_args).await?;
            }
        },
        Commands::Device(dev_args) => match &dev_args.command {
            DeviceCommand::Enroll(enroll_args) => {
                let _ = commands::device::enroll(&mut ctx, enroll_args).await?;
            }
            DeviceCommand::List => {
                let _ = commands::device::list(&mut ctx).await?;
            }
            DeviceCommand::Revoke(revoke_args) => {
                let _ = commands::device::revoke(&mut ctx, revoke_args).await?;
            }
        },
        Commands::Status => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_rejects_password_and_passphrase_argv_flags() {
        // Security invariant: passwords and passphrases must NEVER be accepted via argv.
        assert!(
            Cli::try_parse_from([
                "veil",
                "register",
                "--email",
                "a@b.com",
                "--password",
                "leak"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "login", "--email", "a@b.com", "--password", "leak"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["veil", "login", "--email", "a@b.com", "--totp", "123456"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "veil",
                "device",
                "enroll",
                "--device-id",
                "dev_01",
                "--passphrase",
                "leak"
            ])
            .is_err()
        );
    }

    #[test]
    fn clap_parses_global_flags_and_all_auth_totp_device_subcommands() {
        let reg = Cli::try_parse_from([
            "veil",
            "--server-url",
            "http://127.0.0.1:9999",
            "--config-dir",
            "/tmp/veil-test",
            "--json",
            "register",
            "--email",
            "alice@veil.test",
            "--password-stdin",
        ])
        .unwrap();
        assert_eq!(reg.server_url.as_deref(), Some("http://127.0.0.1:9999"));
        assert_eq!(reg.config_dir, Some(PathBuf::from("/tmp/veil-test")));
        assert!(reg.json);
        assert!(matches!(reg.command, Commands::Register(_)));

        let totp_confirm =
            Cli::try_parse_from(["veil", "totp", "confirm", "--code", "654321", "--json"]).unwrap();
        assert!(totp_confirm.json);
        let dbg = format!("{totp_confirm:?}");
        assert!(
            !dbg.contains("654321"),
            "TotpCodeArgs Debug must redact code"
        );
        assert!(dbg.contains("[REDACTED]"));

        let dev_enroll = Cli::try_parse_from([
            "veil",
            "device",
            "enroll",
            "--device-id",
            "dev_laptop_01",
            "--label",
            "Work Laptop",
            "--passphrase-stdin",
            "--totp-stdin",
        ])
        .unwrap();
        assert!(matches!(
            dev_enroll.command,
            Commands::Device(DeviceArgs {
                command: DeviceCommand::Enroll(_)
            })
        ));
    }

    #[test]
    fn status_report_includes_endpoints_and_ciphers() {
        let cfg = ClientEnvironmentConfig::default();
        let report = render_status(&cfg);
        assert!(report.contains("aes-256-gcm"));
        assert!(report.contains("chacha20-poly1305"));
        assert!(report.contains(&cfg.server_url));
        assert!(report.contains(&cfg.nextcloud_url));
    }
}
