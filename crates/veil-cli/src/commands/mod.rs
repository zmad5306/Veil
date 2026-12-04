//! CLI subcommand implementations (`auth`, `totp`, `device`).

pub mod auth;
pub mod device;
pub mod totp;

use core::fmt;
use std::io;

use serde::Serialize;
use veil_crypto::{KdfParams, PurgeRegistry};

use crate::client::VeilApiClient;
use crate::error::CliError;
use crate::secret::SecretInput;
use crate::session::SessionStore;

/// Execution context shared across all CLI subcommands.
///
/// Injecting `input`, `stdout`, `stderr`, and `kdf_params` enables deterministic
/// end-to-end integration tests alongside production terminal execution.
pub struct CommandContext<'a> {
    /// HTTP client targeting the Veil Orchestration Server.
    pub api: VeilApiClient,
    /// Owner-only local session and keystore storage manager.
    pub store: SessionStore,
    /// When `true`, emit machine-readable JSON to `stdout`.
    pub json: bool,
    /// Argon2id parameters used to seal newly generated local device keystores.
    pub kdf_params: KdfParams,
    /// Coordinated in-memory secret purge registry triggered on command exit.
    pub registry: PurgeRegistry,
    /// Credential / TOTP code input reader (hidden TTY or stdin).
    pub input: &'a mut dyn SecretInput,
    /// Standard output writer.
    pub stdout: &'a mut dyn io::Write,
    /// Standard error writer (prompts and diagnostics).
    pub stderr: &'a mut dyn io::Write,
}

impl fmt::Debug for CommandContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandContext")
            .field("api", &self.api)
            .field("store", &self.store)
            .field("json", &self.json)
            .field("kdf_params", &self.kdf_params)
            .field("input", &self.input)
            .finish_non_exhaustive()
    }
}

impl CommandContext<'_> {
    /// Writes a non-secret serializable output struct as pretty-printed JSON to `stdout`.
    pub(crate) fn write_json<T: Serialize>(&mut self, value: &T) -> Result<(), CliError> {
        let encoded = serde_json::to_string_pretty(value)
            .map_err(|_| CliError::Serialization("failed to format JSON output".to_owned()))?;
        writeln!(self.stdout, "{encoded}")?;
        self.stdout.flush()?;
        Ok(())
    }
}
