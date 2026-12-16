//! Binary entrypoint for the Veil Orchestration and Key Management Server.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use veil_server::{
    AppState, HealthStatus, PostgresIdentityStore, ServerConfig, SystemClock, build_router,
    spawn_audit_checkpoint_worker,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("veil-server {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let config = match ServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("veil-server configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = config.ensure_transport_supported() {
        eprintln!("veil-server TLS configuration error: {err}");
        return ExitCode::FAILURE;
    }

    if args.iter().any(|arg| arg == "--check-config") {
        let status = HealthStatus::with_tls_proxy(true, config.behind_tls_proxy);
        println!(
            "{} v{} initialized (bind={}, core=v{}, tls_terminated_by_proxy={}, ready={})",
            status.service,
            status.version,
            config.bind_addr,
            veil_core::core_version(),
            status.tls_terminated_by_proxy,
            status.ready
        );
        println!("Configuration validated cleanly.");
        return ExitCode::SUCCESS;
    }

    init_tracing();

    if config.using_dev_totp_key {
        tracing::warn!(
            "VEIL_TOTP_ENCRYPTION_KEY is not set and VEIL_ALLOW_INSECURE_DEV_DEFAULTS=true is enabled; \
             using dev-only fallback key (do not use in production)"
        );
    }

    if !config.has_external_audit_sink() {
        tracing::warn!(
            "no external audit checkpoint sink (S3 Object Lock WORM or transparency witness webhook) is configured; \
             local audit_log_checkpoints rows alone do not protect against a compromised database writer truncating audit_log"
        );
    }

    if let Err(err) = Box::pin(run_server(Arc::new(config))).await {
        tracing::error!(error = %err, "veil-server exited with error");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)]
fn print_help() {
    println!("veil-server — Veil Zero-Knowledge Orchestration & Key Management Server");
    println!();
    println!("USAGE:");
    println!("    veil-server [--check-config | --version | --help]");
    println!();
    println!("ENVIRONMENT:");
    println!("    VEIL_SERVER_BIND                        Bind address (default: 127.0.0.1:8443)");
    println!("    DATABASE_URL                            PostgreSQL DSN");
    println!(
        "    VEIL_TOTP_ENCRYPTION_KEY                64-hex-char (256-bit) master key for TOTP seeds (required unless VEIL_ALLOW_INSECURE_DEV_DEFAULTS=true)"
    );
    println!(
        "    VEIL_ALLOW_INSECURE_DEV_DEFAULTS        Allow built-in dev fallback TOTP key when unset; dev-only (default: false)"
    );
    println!("    VEIL_TOTP_ISSUER                        TOTP issuer label (default: Veil)");
    println!(
        "    VEIL_ACCESS_TOKEN_TTL_SECS              Short-lived access token TTL (default: 900)"
    );
    println!("    VEIL_REFRESH_TOKEN_TTL_SECS             Refresh token TTL (default: 86400)");
    println!("    VEIL_STEP_UP_TTL_SECS                   Fresh TOTP step-up TTL (default: 300)");
    println!(
        "    VEIL_TOTP_PENDING_ENROLLMENT_TTL_SECS   Pending TOTP enrollment confirmation TTL (default: 600)"
    );
    println!(
        "    VEIL_TOTP_MAX_ATTEMPTS                  Max failed TOTP attempts per window (default: 5)"
    );
    println!(
        "    VEIL_TOTP_RATE_LIMIT_WINDOW_SECS        TOTP rate-limit window in seconds (default: 300)"
    );
    println!(
        "    VEIL_ARGON2_MAX_CONCURRENCY             Max concurrent Argon2id operations (default: 4)"
    );
    println!(
        "    VEIL_ARGON2_MAX_QUEUE_WAITERS           Max queued Argon2id waiters before 429 (default: 16)"
    );
    println!(
        "    VEIL_ARGON2_QUEUE_WAIT_MS               Max wait time in ms for Argon2id permit (default: 250)"
    );
    println!(
        "    VEIL_AUTH_RATE_LIMIT_MAX_REQUESTS       Max password-auth requests per source per window (default: 30)"
    );
    println!(
        "    VEIL_AUTH_RATE_LIMIT_WINDOW_SECS        Password-auth rate-limit window in seconds (default: 60)"
    );
    println!(
        "    VEIL_MAX_ACTIVE_SESSIONS_PER_USER       Max active sessions per user (default: 16)"
    );
    println!(
        "    VEIL_MAX_RETAINED_SESSIONS_PER_USER     Max retained session rows per user (default: 64)"
    );
    println!(
        "    VEIL_MAX_DEVICES_PER_USER               Max registered device keys per user (default: 64)"
    );
    println!(
        "    VEIL_MAX_EXCHANGE_SESSIONS              Max tracked ephemeral exchange sessions (default: 8192)"
    );
    println!(
        "    VEIL_AUDIT_DENIAL_BURST                 Max denied audit events per principal per window (default: 10)"
    );
    println!(
        "    VEIL_AUDIT_DENIAL_WINDOW_SECS           Denied audit throttle window in seconds (default: 60)"
    );
    println!(
        "    VEIL_ADMIN_BOOTSTRAP_TOKEN              Optional bootstrap secret for initial admin"
    );
    println!(
        "    VEIL_BEHIND_TLS_PROXY                   Set true when fronted by a TLS reverse proxy"
    );
    println!(
        "    VEIL_TRUSTED_PROXY_CIDRS                Comma-separated trusted proxy CIDRs (default: 127.0.0.1/32,::1/128)"
    );
    println!(
        "    VEIL_CAPABILITY_SIGNING_KEY             Optional 64-hex-char Ed25519 capability signing seed"
    );
    println!(
        "    VEIL_CAPABILITY_CLAIM_TTL_SECS          Signed capability claim TTL in seconds (default: 300)"
    );
    println!(
        "    VEIL_EXCHANGE_SESSION_TTL_SECS          Ephemeral retrieval session TTL in seconds (default: 60)"
    );
    println!(
        "    VEIL_REQUIRE_PQ_HYBRID_KEM              Reject classical x25519 enrollments/envelopes when true (default: false)"
    );
    println!(
        "    VEIL_REQUIRE_DEVICE_POP                 Require Ed25519 per-request DPoP proofs on all sensitive routes (default: false)"
    );
    println!(
        "    VEIL_DPOP_MAX_SKEW_SECS                 Max allowed DPoP clock skew in seconds, clamped to 15..=300 (default: 60)"
    );
    println!(
        "    VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION   Fail closed (409 WKEK_EPOCH_STALE) on team-pool writes & manifest share while stale (default: true)"
    );
    println!(
        "    VEIL_REQUIRE_SIGNED_ROSTERS             Require signed device rosters, workspace authority chains, and WKEK commitments (default: false)"
    );
    println!(
        "    VEIL_REQUIRE_BLOB_COMMITMENTS           Require signed BlobFreshnessCommitment on blob creates, rotations, and retrievals (default: false)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_SIGNING_KEY       Optional 64-hex-char dedicated Ed25519 seed for signed audit checkpoints (ephemeral when unset)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_KEY_ID            Key identifier bound into signed audit checkpoints (default: audit-ckpt-v1)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS   Audit events between automatic checkpoints (default: 100)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS     Seconds between automatic checkpoints (default: 300)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED       Return 503 AUDIT_ANCHORING_UNAVAILABLE on writes if anchoring grace expires (default: false)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_GRACE_SECS        Grace window in seconds for unanchored external checkpoints (default: 60)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_ENDPOINT       S3 Object Lock WORM endpoint URL (https://, or http:// strictly on loopback)"
    );
    println!("    VEIL_AUDIT_CHECKPOINT_S3_BUCKET         S3 Object Lock WORM bucket name");
    println!("    VEIL_AUDIT_CHECKPOINT_S3_REGION         S3 SigV4 signing region");
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_ACCESS_KEY_ID  S3 access key ID for audit checkpoint anchoring"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_SECRET_ACCESS_KEY S3 secret access key for audit checkpoint anchoring"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_OBJECT_LOCK_MODE S3 Object Lock mode: COMPLIANCE or GOVERNANCE (default: COMPLIANCE)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_RETENTION_DAYS S3 Object Lock retention period in days (default: 365)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_S3_FORCE_PATH_STYLE Optional S3 path-style addressing override (default: false for *.amazonaws.com, true otherwise)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_WITNESS_URL       Transparency witness webhook URL (https://, or http:// strictly on loopback)"
    );
    println!(
        "    VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN Optional Bearer token for transparency witness webhook"
    );
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("veil_server=info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

async fn run_server(config: Arc<ServerConfig>) -> Result<(), veil_server::ServerError> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .map_err(|err| {
            veil_server::ServerError::Internal(format!("PostgreSQL connection failed: {err}"))
        })?;

    let store = Arc::new(PostgresIdentityStore::new(pool));
    store.migrate().await?;

    let bind_addr = config.bind_addr;
    let tls_terminated_by_proxy = config.behind_tls_proxy;
    let state = AppState::with_postgres(config, store, Arc::new(SystemClock))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let checkpoint_worker =
        spawn_audit_checkpoint_worker(Arc::clone(&state.audit_checkpoints), shutdown_rx);
    let router = build_router(state);

    let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
        veil_server::ServerError::Internal(format!("failed to bind {bind_addr}: {err}"))
    })?;

    tracing::info!(
        bind_addr = %bind_addr,
        tls_terminated_by_proxy,
        core_version = veil_core::core_version(),
        "veil-server listening"
    );

    let serve_result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|err| veil_server::ServerError::Internal(format!("HTTP server error: {err}")));

    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(5), checkpoint_worker)
        .await
        .is_err()
    {
        tracing::warn!(
            "audit checkpoint outbox worker did not finish final flush within 5s timeout"
        );
    }

    serve_result
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received, draining veil-server");
}
