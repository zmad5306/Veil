//! Secure local session persistence with owner-only filesystem permissions,
//! atomic writes, redacted `Debug` formatting, and zero-overwrite deletion.

use core::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veil_core::DeviceId;
use veil_crypto::Purgeable;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CliError;
use crate::secret::SecretText;

/// Current local session file schema version.
pub const SESSION_SCHEMA_VERSION: u16 = 1;

/// Filename for persisted session state inside the CLI configuration directory.
pub const SESSION_FILENAME: &str = "session.json";

/// Subdirectory storing encrypted local device keystores.
pub const DEVICES_SUBDIR: &str = "devices";

/// Active authenticated CLI session held in memory and persisted with owner-only
/// permissions (`0o600` on Unix).
///
/// Intentionally does NOT implement `Serialize` directly so session tokens cannot
/// be accidentally emitted via `--json` stdout formatting.
#[derive(Clone, Deserialize)]
pub struct LocalSession {
    /// Schema version (`SESSION_SCHEMA_VERSION`).
    pub version: u16,
    /// Orchestration Server base URL this session was issued against.
    pub server_url: String,
    /// Authenticated opaque user identifier.
    pub user_id: String,
    /// Normalized username/email for the authenticated account.
    pub username: String,
    /// Active server-side session identifier.
    pub session_id: Uuid,
    /// Account authorization role (`user` or `admin`).
    pub role: String,
    /// Short-lived opaque bearer access token (zeroized on drop, redacted in `Debug`).
    pub access_token: SecretText,
    /// Opaque refresh token (zeroized on drop, redacted in `Debug`).
    pub refresh_token: SecretText,
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Refresh token expiration timestamp.
    pub refresh_expires_at: DateTime<Utc>,
    /// Whether the account has confirmed RFC 6238 TOTP MFA enrollment.
    pub totp_enrolled: bool,
    /// Optional fresh TOTP step-up assertion token sent via `X-Veil-Step-Up`.
    #[serde(default)]
    pub step_up_token: Option<SecretText>,
    /// Timestamp when `step_up_token` was issued.
    #[serde(default)]
    pub step_up_verified_at: Option<DateTime<Utc>>,
    /// Timestamp when `step_up_token` expires.
    #[serde(default)]
    pub step_up_expires_at: Option<DateTime<Utc>>,
    /// Optional active enrolled device identifier on this machine.
    #[serde(default)]
    pub active_device_id: Option<String>,
}

impl LocalSession {
    /// Scrubs all secret tokens held inside this session structure.
    pub fn purge(&mut self) {
        self.access_token.purge();
        self.refresh_token.purge();
        if let Some(step_up) = self.step_up_token.as_mut() {
            step_up.purge();
        }
        self.step_up_token = None;
    }
}

impl Zeroize for LocalSession {
    fn zeroize(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for LocalSession {}

impl Purgeable for LocalSession {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        self.access_token.is_purged()
            && self.refresh_token.is_purged()
            && self.step_up_token.as_ref().is_none_or(Purgeable::is_purged)
    }
}

impl fmt::Debug for LocalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSession")
            .field("version", &self.version)
            .field("server_url", &self.server_url)
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("session_id", &self.session_id)
            .field("role", &self.role)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("totp_enrolled", &self.totp_enrolled)
            .field(
                "step_up_token",
                &self.step_up_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("step_up_verified_at", &self.step_up_verified_at)
            .field("step_up_expires_at", &self.step_up_expires_at)
            .field("active_device_id", &self.active_device_id)
            .finish()
    }
}

/// Private borrowing serializer used solely by [`SessionStore::save`] to write
/// the `0o600` session file via a [`Zeroizing`] byte buffer.
#[derive(Serialize)]
struct DiskSession<'a> {
    version: u16,
    server_url: &'a str,
    user_id: &'a str,
    username: &'a str,
    session_id: Uuid,
    role: &'a str,
    access_token: &'a str,
    refresh_token: &'a str,
    access_expires_at: DateTime<Utc>,
    refresh_expires_at: DateTime<Utc>,
    totp_enrolled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_up_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_up_verified_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_up_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_device_id: Option<&'a str>,
}

/// Manages local CLI configuration directory, `session.json`, and secure
/// owner-only file operations.
#[derive(Debug, Clone)]
pub struct SessionStore {
    config_dir: PathBuf,
}

impl SessionStore {
    /// Creates a [`SessionStore`] rooted at `config_dir`.
    #[must_use]
    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    /// Resolves the default per-user Veil configuration directory from standard
    /// OS environment variables (`XDG_CONFIG_HOME`, `HOME`, `APPDATA`, `USERPROFILE`).
    pub fn default_config_dir() -> Result<PathBuf, CliError> {
        Self::default_config_dir_from_lookup(|k| std::env::var(k).ok())
    }

    /// Deterministic environment lookup helper for resolving the default config dir.
    pub fn default_config_dir_from_lookup<F>(mut lookup: F) -> Result<PathBuf, CliError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if let Some(explicit) = lookup("VEIL_CONFIG_DIR").filter(|v| !v.trim().is_empty()) {
            return Ok(PathBuf::from(explicit));
        }

        #[cfg(unix)]
        {
            if let Some(xdg) = lookup("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
                return Ok(PathBuf::from(xdg).join("veil"));
            }
            if let Some(home) = lookup("HOME").filter(|v| !v.trim().is_empty()) {
                return Ok(PathBuf::from(home).join(".config").join("veil"));
            }
        }

        #[cfg(windows)]
        {
            if let Some(appdata) = lookup("APPDATA").filter(|v| !v.trim().is_empty()) {
                return Ok(PathBuf::from(appdata).join("veil"));
            }
            if let Some(profile) = lookup("USERPROFILE").filter(|v| !v.trim().is_empty()) {
                return Ok(PathBuf::from(profile).join(".config").join("veil"));
            }
        }

        Err(CliError::Config(
            "unable to determine default config directory; set VEIL_CONFIG_DIR or pass --config-dir"
                .to_owned(),
        ))
    }

    /// Returns the configuration directory root.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns the path to the persisted session token file.
    #[must_use]
    pub fn session_path(&self) -> PathBuf {
        self.config_dir.join(SESSION_FILENAME)
    }

    /// Returns the path to the encrypted device keystores directory.
    #[must_use]
    pub fn devices_dir(&self) -> PathBuf {
        self.config_dir.join(DEVICES_SUBDIR)
    }

    /// Returns the keystore path for a validated [`DeviceId`].
    #[must_use]
    pub fn device_keystore_path(&self, device_id: &DeviceId) -> PathBuf {
        self.devices_dir()
            .join(format!("{}.keystore.json", device_id.as_str()))
    }

    /// Ensures the config directory and `devices/` subdirectory exist with
    /// owner-only permissions (`0o700` on Unix).
    pub fn ensure_dirs(&self) -> Result<(), CliError> {
        ensure_secure_dir(&self.config_dir)?;
        ensure_secure_dir(&self.devices_dir())?;
        Ok(())
    }

    /// Atomically persists `session` to `session.json` with owner-only `0o600`
    /// permissions, zeroizing intermediate serialized bytes immediately after writing.
    pub fn save(&self, session: &LocalSession) -> Result<(), CliError> {
        self.ensure_dirs()?;
        let disk = DiskSession {
            version: session.version,
            server_url: &session.server_url,
            user_id: &session.user_id,
            username: &session.username,
            session_id: session.session_id,
            role: &session.role,
            access_token: session.access_token.expose_secret(),
            refresh_token: session.refresh_token.expose_secret(),
            access_expires_at: session.access_expires_at,
            refresh_expires_at: session.refresh_expires_at,
            totp_enrolled: session.totp_enrolled,
            step_up_token: session
                .step_up_token
                .as_ref()
                .map(SecretText::expose_secret),
            step_up_verified_at: session.step_up_verified_at,
            step_up_expires_at: session.step_up_expires_at,
            active_device_id: session.active_device_id.as_deref(),
        };

        let serialized =
            Zeroizing::new(serde_json::to_vec_pretty(&disk).map_err(|_| {
                CliError::Serialization("failed to encode local session".to_owned())
            })?);
        write_secure_file_atomic(&self.session_path(), serialized.as_slice())
    }

    /// Loads the active local session if present, returning `Ok(None)` when not logged in.
    ///
    /// Rejects unsupported session schema versions fail-closed.
    pub fn load_optional(&self) -> Result<Option<LocalSession>, CliError> {
        let path = self.session_path();
        let raw = match fs::read(&path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        };

        let mut session: LocalSession = serde_json::from_slice(raw.as_slice()).map_err(|_| {
            CliError::Serialization(
                "local session file is malformed; run `veil login` to re-authenticate".to_owned(),
            )
        })?;
        if session.version != SESSION_SCHEMA_VERSION {
            let found = session.version;
            session.purge();
            return Err(CliError::Config(format!(
                "unsupported local session schema version {found} (expected {SESSION_SCHEMA_VERSION}); \
                 run `veil login` to re-authenticate"
            )));
        }
        Ok(Some(session))
    }

    /// Loads the active local session or returns [`CliError::NotAuthenticated`].
    pub fn load_required(&self) -> Result<LocalSession, CliError> {
        self.load_optional()?.ok_or_else(|| {
            CliError::NotAuthenticated("no active local session; run `veil login` first".to_owned())
        })
    }

    /// Loads the active local session and verifies that its bound `server_url`
    /// matches `expected_server_url`, failing closed so bearer and step-up tokens
    /// are never transmitted to a different Orchestration Server.
    pub fn load_for_server(&self, expected_server_url: &str) -> Result<LocalSession, CliError> {
        let mut session = self.load_required()?;
        let stored = normalize_server_url(&session.server_url);
        let expected = normalize_server_url(expected_server_url);
        if stored != expected {
            let stored_owned = session.server_url.clone();
            session.purge();
            return Err(CliError::NotAuthenticated(format!(
                "active local session is bound to server `{stored_owned}`, not `{expected}`; \
                 run `veil login` for this server"
            )));
        }
        Ok(session)
    }

    /// Overwrites the local session token file with zero bytes and deletes it.
    ///
    /// Returns `true` if a session file existed and was scrubbed/removed.
    pub fn clear(&self) -> Result<bool, CliError> {
        secure_remove_file(&self.session_path())
    }
}

/// Ensures `dir` exists with owner-only `0o700` permissions on Unix.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), CliError> {
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

/// Atomically writes `contents` to `target` with owner-only `0o600` permissions
/// on Unix (no TOCTOU window where secrets exist on disk with wider permissions).
pub fn write_secure_file_atomic(target: &Path, contents: &[u8]) -> Result<(), CliError> {
    let parent = target.parent().ok_or_else(|| {
        CliError::Config(format!(
            "cannot write secure file `{}` without parent directory",
            target.display()
        ))
    })?;
    ensure_secure_dir(parent)?;

    let tmp_name = format!(".veil-tmp-{}.part", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), CliError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, target)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
        }

        Ok(())
    })();

    if write_res.is_err() {
        let _ = secure_remove_file(&tmp_path);
    }

    write_res
}

/// Overwrites a file on disk with zero bytes, flushes, and unlinks it.
///
/// Returns `Ok(false)` if the file does not exist.
pub fn secure_remove_file(path: &Path) -> Result<bool, CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };

    if meta.is_file() {
        let len = usize::try_from(meta.len()).unwrap_or(0);
        if len > 0
            && let Ok(mut file) = OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len.min(64 * 1024)];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = file.sync_all();
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn normalize_server_url(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn session_store_enforces_owner_only_permissions_redacts_debug_and_clears() {
        let tmp = tempdir().unwrap();
        let config_dir = tmp.path().join("veil-cfg");
        let store = SessionStore::new(config_dir.clone());

        let now = Utc::now();
        let mut session = LocalSession {
            version: SESSION_SCHEMA_VERSION,
            server_url: "http://127.0.0.1:8443".to_owned(),
            user_id: "usr_alice".to_owned(),
            username: "alice@veil.test".to_owned(),
            session_id: Uuid::new_v4(),
            role: "user".to_owned(),
            access_token: SecretText::new("access_secret_tok_987"),
            refresh_token: SecretText::new("refresh_secret_tok_654"),
            access_expires_at: now,
            refresh_expires_at: now,
            totp_enrolled: true,
            step_up_token: Some(SecretText::new("step_up_secret_tok_321")),
            step_up_verified_at: Some(now),
            step_up_expires_at: Some(now),
            active_device_id: Some("dev_laptop_01".to_owned()),
        };

        let dbg = format!("{session:?}");
        assert!(!dbg.contains("access_secret_tok_987"));
        assert!(!dbg.contains("refresh_secret_tok_654"));
        assert!(!dbg.contains("step_up_secret_tok_321"));
        assert!(dbg.contains("[REDACTED]"));

        store.save(&session).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(store.session_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded = store.load_for_server("http://127.0.0.1:8443/").unwrap();
        assert_eq!(loaded.user_id, "usr_alice");
        assert_eq!(loaded.access_token.expose_secret(), "access_secret_tok_987");
        assert_eq!(
            loaded.step_up_token.as_ref().unwrap().expose_secret(),
            "step_up_secret_tok_321"
        );

        // Switching to a different server URL must fail closed without releasing tokens.
        let mismatch = store.load_for_server("http://127.0.0.1:9999").unwrap_err();
        assert!(matches!(mismatch, CliError::NotAuthenticated(_)));
        assert!(!mismatch.to_string().contains("access_secret_tok_987"));
        assert!(!mismatch.to_string().contains("step_up_secret_tok_321"));

        // Unsupported schema version must be rejected fail-closed.
        let mut future_session = session.clone();
        future_session.version = SESSION_SCHEMA_VERSION + 1;
        store.save(&future_session).unwrap();
        let version_err = store.load_optional().unwrap_err();
        assert!(matches!(version_err, CliError::Config(_)));
        assert!(!version_err.to_string().contains("access_secret_tok_987"));

        // Keystore path uses validated DeviceId.
        let dev_id = DeviceId::new("dev_laptop_01").unwrap();
        assert!(
            store
                .device_keystore_path(&dev_id)
                .ends_with("dev_laptop_01.keystore.json")
        );

        assert!(store.clear().unwrap());
        assert!(!store.session_path().exists());
        assert!(store.load_optional().unwrap().is_none());

        session.purge();
        assert!(session.is_purged());
    }
}
