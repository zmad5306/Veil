//! Binary entrypoint for the Veil Orchestration and Key Management Server.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use veil_server::{HealthStatus, ServerConfig};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("veil-server {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("veil-server — Veil Zero-Knowledge Orchestration & Key Management Server");
        println!();
        println!("USAGE:");
        println!("    veil-server [--check-config | --version | --help]");
        println!();
        println!("ENVIRONMENT:");
        println!("    VEIL_SERVER_BIND   Bind address (default: 127.0.0.1:8443)");
        println!("    DATABASE_URL       PostgreSQL DSN (default: isolated local Docker Postgres)");
        return ExitCode::SUCCESS;
    }

    match ServerConfig::from_env() {
        Ok(config) => {
            let status = HealthStatus::new(true);
            println!(
                "{} v{} initialized (bind={}, core=v{}, ready={})",
                status.service,
                status.version,
                config.bind_addr,
                veil_core::core_version(),
                status.ready
            );
            if args.iter().any(|arg| arg == "--check-config") {
                println!("Configuration validated cleanly.");
            } else {
                println!(
                    "HTTP/RPC listeners and PostgreSQL migrations are wired in Phase 1 stories #15-#22."
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("veil-server configuration error: {err}");
            ExitCode::FAILURE
        }
    }
}
