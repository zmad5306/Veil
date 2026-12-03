//! Binary entrypoint for the Veil Phase 1 CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use veil_cli::{Command, parse_args, render_status};
use veil_core::ClientEnvironmentConfig;

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            println!("veil-cli — Veil Zero-Knowledge Document Management CLI");
            println!();
            println!("USAGE:");
            println!("    veil-cli <COMMAND>");
            println!();
            println!("COMMANDS:");
            println!("    status     Display configured endpoints and crypto capabilities");
            println!("    version    Print CLI version");
            println!("    help       Print this help message");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("veil-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Status) => {
            let config = ClientEnvironmentConfig::from_env();
            println!("{}", render_status(&config));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
