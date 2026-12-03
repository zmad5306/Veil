//! Command dispatch library for the Veil Phase 1 CLI.

#![forbid(unsafe_code)]

use veil_core::ClientEnvironmentConfig;
use veil_crypto::{CipherSuite, ENVELOPE_FORMAT_VERSION};

/// Parsed top-level CLI commands for the workspace foundation.
///
/// Auth, TOTP, encrypt, decrypt, and Nextcloud sync subcommands are added in
/// Phase 1 stories #11 and #12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print CLI help summary.
    Help,
    /// Print CLI and workspace version.
    Version,
    /// Print configured endpoints and supported cryptographic suites.
    Status,
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    match collected.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => Ok(Command::Help),
        Some("-V" | "--version" | "version") => Ok(Command::Version),
        Some("status") => Ok(Command::Status),
        Some(other) => Err(format!("unknown command `{other}` (run `veil-cli --help`)")),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_and_rejects_unknown_commands() {
        assert_eq!(parse_args(["status"]).unwrap(), Command::Status);
        assert_eq!(parse_args(["--version"]).unwrap(), Command::Version);
        assert_eq!(parse_args::<[&str; 0], &str>([]).unwrap(), Command::Help);
        assert!(parse_args(["nonexistent"]).is_err());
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
