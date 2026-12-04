//! Zeroizing secret text wrappers and hidden terminal / stdin secret input readers.
//!
//! # Security Guarantees
//! - [`SecretText`] wraps `Zeroizing<String>`, redacts `Debug` output to `[REDACTED]`,
//!   intentionally omits `Display` and `Serialize` to prevent accidental logging or
//!   JSON output, and implements [`Purgeable`] for [`veil_crypto::PurgeRegistry`].
//! - Interactive secret prompts disable terminal echo via a safe Unix `stty -echo`
//!   RAII guard (zero `unsafe` code) and always restore echo on drop.

use core::fmt;
use std::collections::VecDeque;
#[cfg(unix)]
use std::io::IsTerminal as _;
use std::io::{self, BufRead as _};

use serde::{Deserialize, Deserializer};
use veil_crypto::Purgeable;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CliError;

/// Zeroizing secret string wrapper whose `Debug` representation is always `[REDACTED]`.
///
/// Intentionally omits `Display` and `Serialize` so passwords, passphrases, TOTP codes,
/// bearer/refresh tokens, and step-up assertions cannot be accidentally formatted into
/// stdout, stderr, tracing logs, error messages, or `--json` outputs.
#[derive(Clone)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wraps a plaintext secret string in a zeroizing buffer.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Borrows the underlying secret string slice at the narrowest required boundary.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the underlying secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Trims leading/trailing ASCII line endings and whitespace while scrubbing the
    /// previous contents.
    #[must_use]
    pub fn trimmed(&self) -> Self {
        Self::new(self.0.trim().to_owned())
    }

    /// Immediately overwrites and empties the underlying secret buffer.
    pub fn purge(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for SecretText {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretText {}

impl Purgeable for SecretText {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Trait abstracting secret credential and TOTP code acquisition for both
/// production terminal/stdin execution and deterministic integration testing.
pub trait SecretInput: fmt::Debug {
    /// Returns `true` if interactive prompting is supported (stdin is a TTY).
    fn is_interactive(&self) -> bool;

    /// Reads a password or passphrase from stdin (when `from_stdin` is `true`)
    /// or from a hidden interactive prompt (when `from_stdin` is `false`).
    fn read_secret(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError>;

    /// Reads a TOTP verification code from stdin (when `from_stdin` is `true`)
    /// or from an interactive prompt (when `from_stdin` is `false`).
    fn read_totp_code(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError>;
}

/// RAII guard that disables terminal echo on Unix via `stty -echo` and
/// unconditionally restores `stty echo` on drop.
#[cfg(unix)]
struct TerminalEchoGuard {
    active: bool,
}

#[cfg(unix)]
impl TerminalEchoGuard {
    fn disable_echo() -> Result<Self, CliError> {
        use std::process::{Command, Stdio};

        let status = Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|err| {
                CliError::InvalidInput(format!(
                    "unable to disable terminal echo for hidden prompt ({err}); pass --password-stdin instead"
                ))
            })?;

        if !status.success() {
            return Err(CliError::InvalidInput(
                "unable to disable terminal echo for hidden prompt; pass --password-stdin instead"
                    .to_owned(),
            ));
        }

        Ok(Self { active: true })
    }
}

#[cfg(unix)]
impl Drop for TerminalEchoGuard {
    fn drop(&mut self) {
        if self.active {
            use std::process::{Command, Stdio};

            let _ = Command::new("stty")
                .arg("echo")
                .stdin(Stdio::inherit())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            self.active = false;
        }
    }
}

/// Production [`SecretInput`] reading from standard input with hidden terminal echo
/// on Unix TTYs.
#[derive(Debug, Default)]
pub struct StdioSecretInput;

impl StdioSecretInput {
    fn read_line_from_stdin() -> Result<SecretText, CliError> {
        let mut line = Zeroizing::new(String::new());
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        let bytes_read = locked.read_line(&mut line)?;
        if bytes_read == 0 {
            return Err(CliError::InvalidInput(
                "unexpected EOF while reading secret from stdin".to_owned(),
            ));
        }
        strip_line_ending(&mut line);
        Ok(SecretText(line))
    }

    #[cfg(unix)]
    fn read_hidden_tty(prompt: &str, stderr: &mut dyn io::Write) -> Result<SecretText, CliError> {
        if !io::stdin().is_terminal() {
            return Err(CliError::InvalidInput(
                "interactive terminal required for hidden prompt; pass the --*-stdin flag for non-interactive input"
                    .to_owned(),
            ));
        }

        write!(stderr, "{prompt}")?;
        stderr.flush()?;

        let _echo_guard = TerminalEchoGuard::disable_echo()?;

        let mut line = Zeroizing::new(String::new());
        let read_result = {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            locked.read_line(&mut line)
        };

        // Always emit newline to stderr after hidden input before restoring/returning.
        let _ = writeln!(stderr);
        let _ = stderr.flush();

        let bytes_read = read_result?;
        if bytes_read == 0 {
            return Err(CliError::InvalidInput(
                "unexpected EOF while reading interactive input".to_owned(),
            ));
        }
        strip_line_ending(&mut line);
        Ok(SecretText(line))
    }

    #[cfg(not(unix))]
    fn read_hidden_tty(_prompt: &str, _stderr: &mut dyn io::Write) -> Result<SecretText, CliError> {
        Err(CliError::InvalidInput(
            "hidden interactive terminal input is not supported on this platform; \
             pass --password-stdin, --passphrase-stdin, or --totp-stdin instead"
                .to_owned(),
        ))
    }
}

impl SecretInput for StdioSecretInput {
    fn is_interactive(&self) -> bool {
        #[cfg(unix)]
        {
            io::stdin().is_terminal()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn read_secret(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError> {
        if from_stdin {
            Self::read_line_from_stdin()
        } else {
            Self::read_hidden_tty(prompt, stderr)
        }
    }

    fn read_totp_code(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError> {
        if from_stdin {
            let raw = Self::read_line_from_stdin().map_err(|_| {
                CliError::TotpCodeRequired("no TOTP verification code provided on stdin".to_owned())
            })?;
            Ok(raw.trimmed())
        } else if self.is_interactive() {
            let raw = Self::read_hidden_tty(prompt, stderr)?;
            Ok(raw.trimmed())
        } else {
            Err(CliError::TotpCodeRequired(
                "TOTP verification code is required (pass --totp-stdin or run in an interactive terminal)"
                    .to_owned(),
            ))
        }
    }
}

/// Deterministic scripted [`SecretInput`] for library callers and integration tests.
///
/// Redacts all queued secrets in `Debug` output and zeroizes all remaining entries on drop.
pub struct ScriptedSecretInput {
    interactive: bool,
    stdin_queue: VecDeque<SecretText>,
    prompt_queue: VecDeque<SecretText>,
}

impl fmt::Debug for ScriptedSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptedSecretInput")
            .field("interactive", &self.interactive)
            .field("stdin_remaining", &self.stdin_queue.len())
            .field("prompt_remaining", &self.prompt_queue.len())
            .finish()
    }
}

impl ScriptedSecretInput {
    /// Creates a non-interactive scripted input backed by queued stdin lines.
    #[must_use]
    pub fn from_stdin_lines<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            interactive: false,
            stdin_queue: lines.into_iter().map(SecretText::new).collect(),
            prompt_queue: VecDeque::new(),
        }
    }

    /// Creates an interactive scripted input backed by queued prompt responses.
    #[must_use]
    pub fn from_interactive_lines<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            interactive: true,
            stdin_queue: VecDeque::new(),
            prompt_queue: lines.into_iter().map(SecretText::new).collect(),
        }
    }

    /// Creates a scripted input with explicit stdin and interactive queues.
    #[must_use]
    pub fn new(
        interactive: bool,
        stdin_lines: impl IntoIterator<Item = impl Into<String>>,
        prompt_lines: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            interactive,
            stdin_queue: stdin_lines.into_iter().map(SecretText::new).collect(),
            prompt_queue: prompt_lines.into_iter().map(SecretText::new).collect(),
        }
    }
}

impl Drop for ScriptedSecretInput {
    fn drop(&mut self) {
        for item in &mut self.stdin_queue {
            item.zeroize();
        }
        for item in &mut self.prompt_queue {
            item.zeroize();
        }
    }
}

impl SecretInput for ScriptedSecretInput {
    fn is_interactive(&self) -> bool {
        self.interactive
    }

    fn read_secret(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError> {
        if from_stdin {
            let mut val = self.stdin_queue.pop_front().ok_or_else(|| {
                CliError::InvalidInput("unexpected EOF while reading secret from stdin".to_owned())
            })?;
            strip_line_ending(&mut val.0);
            Ok(val)
        } else if self.interactive {
            write!(stderr, "{prompt}")?;
            let _ = writeln!(stderr);
            stderr.flush()?;
            let mut val = self.prompt_queue.pop_front().ok_or_else(|| {
                CliError::InvalidInput("unexpected EOF while reading interactive input".to_owned())
            })?;
            strip_line_ending(&mut val.0);
            Ok(val)
        } else {
            Err(CliError::InvalidInput(
                "interactive terminal required for hidden prompt; pass the --*-stdin flag for non-interactive input"
                    .to_owned(),
            ))
        }
    }

    fn read_totp_code(
        &mut self,
        prompt: &str,
        from_stdin: bool,
        stderr: &mut dyn io::Write,
    ) -> Result<SecretText, CliError> {
        if from_stdin {
            let val = self.stdin_queue.pop_front().ok_or_else(|| {
                CliError::TotpCodeRequired("no TOTP verification code provided on stdin".to_owned())
            })?;
            Ok(val.trimmed())
        } else if self.interactive {
            write!(stderr, "{prompt}")?;
            let _ = writeln!(stderr);
            stderr.flush()?;
            let val = self.prompt_queue.pop_front().ok_or_else(|| {
                CliError::TotpCodeRequired(
                    "no TOTP verification code provided at interactive prompt".to_owned(),
                )
            })?;
            Ok(val.trimmed())
        } else {
            Err(CliError::TotpCodeRequired(
                "TOTP verification code is required (pass --totp-stdin or run in an interactive terminal)"
                    .to_owned(),
            ))
        }
    }
}

fn strip_line_ending(buf: &mut Zeroizing<String>) {
    while buf.ends_with(['\n', '\r']) {
        buf.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_text_redacts_debug_and_purges() {
        let mut secret = SecretText::new("SuperSecretPassphrase!123");
        let debug = format!("{secret:?}");
        assert_eq!(debug, "[REDACTED]");
        assert!(!debug.contains("SuperSecretPassphrase"));
        assert!(!secret.is_purged());

        secret.purge();
        assert!(secret.is_purged());
        assert_eq!(secret.expose_secret(), "");
    }

    #[test]
    fn scripted_input_redacts_debug_and_handles_modes() {
        let mut input = ScriptedSecretInput::from_stdin_lines(["pw_secret_line\r\n", " 123456 \n"]);
        let dbg = format!("{input:?}");
        assert!(!dbg.contains("pw_secret_line"));
        assert!(!dbg.contains("123456"));

        let mut stderr = Vec::new();
        // Non-interactive without --stdin must fail closed.
        assert!(input.read_secret("Password: ", false, &mut stderr).is_err());

        let pw = input.read_secret("Password: ", true, &mut stderr).unwrap();
        assert_eq!(pw.expose_secret(), "pw_secret_line");

        let code = input.read_totp_code("TOTP: ", true, &mut stderr).unwrap();
        assert_eq!(code.expose_secret(), "123456");
    }
}
