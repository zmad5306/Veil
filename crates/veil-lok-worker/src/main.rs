//! Out-of-process sandboxed `LibreOfficeKit` worker binary (`veil-lok-worker`).
//!
//! Speaks bounded `"VSPC"` framed binary IPC over `stdin` and a private
//! duplicated `stdout` descriptor (redirecting process `stdout` to `/dev/null`
//! / `NUL` before `LibreOfficeKit` initializes so stray C++ diagnostics can never
//! corrupt binary frames).

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use veil_lok_worker::{
    LOK_IPC_MAX_FRAME_BYTES, MockLokEngine, RealLokEngine, WorkerLoop,
    claim_private_ipc_stdout_for_worker, finish_real_lok_worker_exit,
};

struct CliConfig {
    mock_mode: bool,
    program_path: Option<PathBuf>,
    max_frame_bytes: usize,
}

fn parse_cli_args() -> Result<CliConfig, String> {
    let mut mock_mode =
        std::env::var("VEIL_LOK_MOCK").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mut program_path: Option<PathBuf> = None;
    let mut max_frame_bytes = LOK_IPC_MAX_FRAME_BYTES;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mock" => mock_mode = true,
            "--program-path" => {
                let Some(val) = args.next() else {
                    return Err("--program-path requires a directory argument".to_owned());
                };
                program_path = Some(PathBuf::from(val));
            }
            "--max-frame-bytes" => {
                let Some(val) = args.next() else {
                    return Err("--max-frame-bytes requires a positive integer".to_owned());
                };
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| "invalid --max-frame-bytes integer".to_owned())?;
                if parsed == 0 || parsed > LOK_IPC_MAX_FRAME_BYTES {
                    return Err(format!(
                        "--max-frame-bytes must be in 1..={LOK_IPC_MAX_FRAME_BYTES}"
                    ));
                }
                max_frame_bytes = parsed;
            }
            other => {
                return Err(format!("unknown argument `{other}`"));
            }
        }
    }

    Ok(CliConfig {
        mock_mode,
        program_path,
        max_frame_bytes,
    })
}

fn main() -> ExitCode {
    let Ok(config) = parse_cli_args() else {
        return ExitCode::from(2);
    };

    // Isolate the binary IPC stdout descriptor BEFORE LibreOfficeKit loads so
    // any stray C++ stdout noise goes to `/dev/null` / `NUL` instead of the pipe.
    let Ok(mut ipc_stdout) = claim_private_ipc_stdout_for_worker() else {
        return ExitCode::from(3);
    };
    let mut ipc_stdin = io::stdin().lock();

    if config.mock_mode {
        let mut worker = WorkerLoop::new(MockLokEngine::new(), config.max_frame_bytes);
        return match worker.run_stdio(&mut ipc_stdin, &mut ipc_stdout) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(4),
        };
    }

    let engine = match config.program_path.as_deref() {
        Some(dir) => RealLokEngine::init_from_program_dir(dir),
        None => RealLokEngine::discover_and_init(None),
    };

    let Ok(real_engine) = engine else {
        return ExitCode::from(5);
    };

    let mut worker = WorkerLoop::new(real_engine, config.max_frame_bytes);
    let status = match worker.run_stdio(&mut ipc_stdin, &mut ipc_stdout) {
        Ok(()) => 0,
        Err(_) => 6,
    };
    drop(worker);
    drop(ipc_stdout);
    drop(ipc_stdin);
    finish_real_lok_worker_exit(status)
}
