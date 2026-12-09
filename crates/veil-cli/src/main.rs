//! Binary entrypoint for the Veil Phase 1 CLI.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use clap::Parser as _;
use tracing_subscriber::EnvFilter;
use veil_cli::commands::sanitize_terminal_text;
use veil_cli::{Cli, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", format_cli_error_for_stderr(&err));
            ExitCode::FAILURE
        }
    }
}

fn format_cli_error_for_stderr(err: &dyn std::fmt::Display) -> String {
    let rendered = err.to_string();
    format!("error: {}", sanitize_terminal_text(&rendered))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(false)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_stderr_formatter_escapes_ansi_osc_and_bidi_sequences() {
        let hostile = "server failed: \x1b[31mred\x1b]52;c;ZGF0YQ==\x07\u{202E}spoof";
        let formatted = format_cli_error_for_stderr(&hostile);
        assert!(formatted.starts_with("error: server failed: "));
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains('\x07'));
        assert!(!formatted.contains('\u{202E}'));
    }
}
