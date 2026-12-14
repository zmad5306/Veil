//! Secure local session persistence with owner-only filesystem permissions,
//! atomic writes, redacted `Debug` formatting, and zero-overwrite deletion.

use core::fmt;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veil_core::{DeviceId, UserId};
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

/// Subdirectory storing encrypted local account root signing keystores (`RSK_u`).
pub const IDENTITIES_SUBDIR: &str = "identities";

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

    /// Returns the path to the encrypted account root keystores directory (`<config-dir>/identities`).
    #[must_use]
    pub fn identities_dir(&self) -> PathBuf {
        self.config_dir.join(IDENTITIES_SUBDIR)
    }

    /// Returns the encrypted account root keystore path for a validated [`UserId`]:
    /// `<config-dir>/identities/<user_id>.root.keystore.json`.
    #[must_use]
    pub fn root_keystore_path(&self, user_id: &UserId) -> PathBuf {
        self.identities_dir()
            .join(format!("{}.root.keystore.json", user_id.as_str()))
    }

    /// Validates `raw_user_id` as a strict [`UserId`] (rejecting path traversal, separators,
    /// and control characters) and returns its encrypted account root keystore path.
    pub fn root_keystore_path_str(&self, raw_user_id: &str) -> Result<PathBuf, CliError> {
        let user_id = UserId::new(raw_user_id)?;
        Ok(self.root_keystore_path(&user_id))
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
    /// Opens the session directory and file without following symlinks and rejects oversized
    /// or unsupported session schema versions fail-closed.
    pub fn load_optional(&self) -> Result<Option<LocalSession>, CliError> {
        let dir_meta = match fs::symlink_metadata(&self.config_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        };
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            return Err(CliError::Config(format!(
                "session configuration directory `{}` must be a real non-symlinked directory",
                self.config_dir.display()
            )));
        }
        let dir_handle = open_dir_nofollow(&self.config_dir)?;
        let canonical_dir = fs::canonicalize(&self.config_dir)?;
        verify_dir_identity(&canonical_dir, &dir_handle, &canonical_dir)?;

        let path = canonical_dir.join(SESSION_FILENAME);
        let Some(raw) = read_regular_file_nofollow_bounded(&path, MAX_SESSION_FILE_BYTES)? else {
            return Ok(None);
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
    /// Anchors and validates the session directory (non-symlinked, owner-controlled,
    /// non-group/world-writable on Unix) before scrubbing `session.json`.
    ///
    /// Returns `true` if a session file existed and was scrubbed/removed.
    pub fn clear(&self) -> Result<bool, CliError> {
        let dir_meta = match fs::symlink_metadata(&self.config_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(CliError::Io(err)),
        };
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            return Err(CliError::Config(format!(
                "refusing to clear session inside symlinked or non-directory `{}`",
                self.config_dir.display()
            )));
        }
        let dir_handle = open_dir_nofollow(&self.config_dir)?;
        let handle_meta = dir_handle.metadata()?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_dir() {
            return Err(CliError::Config(format!(
                "refusing to clear session inside symlinked or non-directory `{}`",
                self.config_dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = handle_meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                return Err(CliError::Config(format!(
                    "refusing to scrub session inside group/world-writable directory `{}` (mode {mode:04o})",
                    self.config_dir.display()
                )));
            }
            // Handle-based no-op fchmod fails with EPERM if the current user does not own `dir_handle`.
            dir_handle
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|err| {
                    CliError::Config(format!(
                        "refusing to scrub session inside directory `{}` not owned by current user: {err}",
                        self.config_dir.display()
                    ))
                })?;
        }
        let canonical_dir = fs::canonicalize(&self.config_dir)?;
        verify_dir_identity(&canonical_dir, &dir_handle, &canonical_dir)?;
        secure_remove_file(&canonical_dir.join(SESSION_FILENAME))
    }
}

const MAX_SESSION_FILE_BYTES: usize = 1024 * 1024;

#[cfg(windows)]
const WIN_GENERIC_WRITE: u32 = 0x4000_0000;
#[cfg(windows)]
const WIN_FILE_GENERIC_READ: u32 = 0x0012_0089;
#[cfg(windows)]
const WIN_READ_CONTROL: u32 = 0x0002_0000;
#[cfg(windows)]
const WIN_WRITE_DAC: u32 = 0x0004_0000;
#[cfg(windows)]
const WIN_FILE_READ_ATTRIBUTES: u32 = 0x0080;
#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` if `meta` describes a symbolic link or Windows NTFS reparse point.
pub(crate) fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Opens an existing directory without following a symlink or Windows reparse point on the
/// final path component.
pub(crate) fn open_dir_nofollow(dir: &Path) -> Result<File, CliError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.access_mode(WIN_FILE_READ_ATTRIBUTES)
            .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let handle = match opts.open(dir) {
        Ok(handle) => handle,
        #[cfg(unix)]
        Err(err)
            if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return Err(CliError::Config(format!(
                "path `{}` must be a real non-symlinked directory",
                dir.display()
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };
    let meta = handle.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(CliError::Config(format!(
            "path `{}` must be a real non-symlinked directory",
            dir.display()
        )));
    }
    Ok(handle)
}

/// Verifies that `dir_path` still refers to the same non-symlinked directory anchored by
/// `expected_handle` / `expected_canonical`.
pub(crate) fn verify_dir_identity(
    dir_path: &Path,
    expected_handle: &File,
    expected_canonical: &Path,
) -> Result<(), CliError> {
    let current_meta = fs::symlink_metadata(dir_path)?;
    if is_symlink_or_reparse(&current_meta) || !current_meta.is_dir() {
        return Err(CliError::Config(format!(
            "directory `{}` was replaced by a symlink or non-directory",
            dir_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let _ = expected_canonical;
        let expected_meta = expected_handle.metadata()?;
        if (current_meta.dev(), current_meta.ino()) != (expected_meta.dev(), expected_meta.ino()) {
            return Err(CliError::Config(format!(
                "directory `{}` identity changed during operation",
                dir_path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_handle;
        let current_canonical = fs::canonicalize(dir_path)?;
        if current_canonical != expected_canonical {
            return Err(CliError::Config(format!(
                "directory `{}` canonical target changed during operation",
                dir_path.display()
            )));
        }
    }
    Ok(())
}

/// Extracts a single normal filename component from `target`.
pub(crate) fn validate_normal_file_name(target: &Path) -> Result<OsString, CliError> {
    let mut comps = target.components();
    let Some(Component::Normal(name)) = comps.next_back() else {
        return Err(CliError::Config(format!(
            "target path `{}` must end with a normal filename component",
            target.display()
        )));
    };
    Ok(name.to_os_string())
}

pub(crate) fn read_regular_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CliError::Config(format!(
                "refusing to read symbolic link `{}`",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };

    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to read non-regular file or symbolic link `{}`",
            path.display()
        )));
    }
    if meta.len() > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return Err(CliError::Config(format!(
            "file `{}` exceeds maximum allowed size of {max_bytes} byte(s)",
            path.display()
        )));
    }

    let mut out = Zeroizing::new(Vec::new());
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(CliError::Config(format!(
            "file `{}` exceeds maximum allowed size of {max_bytes} byte(s)",
            path.display()
        )));
    }
    Ok(Some(out))
}

/// Reads a regular file with handle-anchored parent directory no-follow verification and a strict
/// byte ceiling (`O_NOFOLLOW` / reparse-point rejection on both parent directory and file).
///
/// Returns `Ok(None)` when either the parent directory or the target file does not exist.
pub(crate) fn read_secure_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    let file_name = validate_normal_file_name(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CliError::Config(format!(
                "cannot read secure file `{}` without parent directory",
                path.display()
            ))
        })?;

    let dir_meta = match fs::symlink_metadata(parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Err(CliError::Config(format!(
            "secure parent directory `{}` must be a real non-symlinked directory",
            parent.display()
        )));
    }
    let dir_handle = open_dir_nofollow(parent)?;
    let canonical_parent = fs::canonicalize(parent)?;
    verify_dir_identity(&canonical_parent, &dir_handle, &canonical_parent)?;

    read_regular_file_nofollow_bounded(&canonical_parent.join(file_name), max_bytes)
}

/// Ensures `dir` exists with owner-only `0o700` permissions on Unix and an
/// inheritance-protected owner-only DACL on Windows, rejecting symlinks fail-closed.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(CliError::Config(format!(
                    "secure directory `{}` must be a real non-symlinked directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        Err(err) => return Err(CliError::Io(err)),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_handle = open_dir_nofollow(dir)?;
        // Handle-based fchmod avoids symlink TOCTOU and rejects non-owner directories with EPERM.
        dir_handle.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Open the directory handle once without following reparse points and apply the
        // inheritance-protected owner-only DACL directly on the verified handle.
        let dir_handle = OpenOptions::new()
            .access_mode(WIN_FILE_GENERIC_READ | WIN_READ_CONTROL | WIN_WRITE_DAC)
            .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        let handle_meta = dir_handle.metadata()?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_dir() {
            return Err(CliError::Config(format!(
                "secure directory `{}` must be a real non-symlinked directory",
                dir.display()
            )));
        }
        veil_sandbox::windows::apply_owner_only_protected_dacl_handle(&dir_handle, true).map_err(
            |err| {
                CliError::Config(format!(
                    "failed to apply owner-only Windows ACL to secure directory `{}`: {err}",
                    dir.display()
                ))
            },
        )?;
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _dir_handle = open_dir_nofollow(dir)?;
    }

    Ok(())
}

/// Atomically writes `contents` to `target` with owner-only `0o600` permissions on Unix
/// and an inheritance-protected owner-only DACL on Windows applied directly on the newly
/// created handle BEFORE any secret bytes are written (zero TOCTOU window).
pub fn write_secure_file_atomic(target: &Path, contents: &[u8]) -> Result<(), CliError> {
    let file_name = validate_normal_file_name(target)?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CliError::Config(format!(
                "cannot write secure file `{}` without parent directory",
                target.display()
            ))
        })?;
    ensure_secure_dir(parent)?;

    let canonical_parent = fs::canonicalize(parent)?;
    let parent_handle = open_dir_nofollow(&canonical_parent)?;
    let final_path = canonical_parent.join(&file_name);

    match fs::symlink_metadata(&final_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "refusing to overwrite symlink or non-regular file `{}`",
                    final_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let tmp_name = format!(".veil-tmp-{}.part", Uuid::new_v4().simple());
    let tmp_path = canonical_parent.join(tmp_name);

    let write_res = (|| -> Result<(), CliError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            opts.access_mode(
                WIN_GENERIC_WRITE | WIN_READ_CONTROL | WIN_WRITE_DAC | WIN_FILE_READ_ATTRIBUTES,
            )
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(target_os = "windows")]
        {
            veil_sandbox::windows::apply_owner_only_protected_dacl_handle(&file, false).map_err(
                |err| {
                    CliError::Config(format!(
                        "failed to apply owner-only Windows ACL to temporary secure file: {err}"
                    ))
                },
            )?;
        }

        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        verify_dir_identity(&canonical_parent, &parent_handle, &canonical_parent)?;
        match fs::symlink_metadata(&final_path) {
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() => {
                return Err(CliError::Config(format!(
                    "refusing to replace symlink or non-regular file `{}`",
                    final_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }

        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = secure_remove_file(&tmp_path);
    }

    write_res
}

/// Overwrites a regular file on disk with zero bytes, flushes, and unlinks it using
/// handle-anchored no-follow verification (refusing symlinks, reparse points, hardlinks,
/// and swapped inodes).
///
/// Returns `Ok(false)` if the file does not exist.
#[allow(clippy::too_many_lines)]
pub fn secure_remove_file(path: &Path) -> Result<bool, CliError> {
    let parent_anchor = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => {
            let parent_meta = match fs::symlink_metadata(parent) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(err) => return Err(CliError::Io(err)),
            };
            if is_symlink_or_reparse(&parent_meta) || !parent_meta.is_dir() {
                return Err(CliError::Config(format!(
                    "refusing to scrub file inside symlinked or non-directory `{}`",
                    parent.display()
                )));
            }
            let handle = open_dir_nofollow(parent)?;
            let canonical = fs::canonicalize(parent)?;
            Some((parent.to_path_buf(), handle, canonical))
        }
        None => None,
    };

    let lstat = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };

    if is_symlink_or_reparse(&lstat) || !lstat.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to scrub symbolic link or non-regular file `{}`",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CliError::Config(format!(
                "refusing to scrub symbolic link `{}`",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };

    let handle_meta = file.metadata()?;
    if is_symlink_or_reparse(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to scrub symbolic link or non-regular file `{}`",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (handle_meta.dev(), handle_meta.ino()) != (lstat.dev(), lstat.ino()) {
            return Err(CliError::Config(format!(
                "refusing to scrub `{}` because file identity changed during open",
                path.display()
            )));
        }
        if handle_meta.nlink() != 1 {
            return Err(CliError::Config(format!(
                "refusing to scrub hardlinked file `{}` (nlink = {})",
                path.display(),
                handle_meta.nlink()
            )));
        }
    }

    let mut remaining = handle_meta.len();
    if remaining > 0 {
        let zeros = vec![0u8; 64 * 1024].into_boxed_slice();
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(zeros.len());
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    drop(file);

    if let Some((ref parent_path, ref parent_handle, ref parent_canonical)) = parent_anchor {
        verify_dir_identity(parent_path, parent_handle, parent_canonical)?;
    }

    let pre_unlink = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    if is_symlink_or_reparse(&pre_unlink) || !pre_unlink.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to unlink `{}` because it was replaced with a symlink or non-regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (pre_unlink.dev(), pre_unlink.ino()) != (handle_meta.dev(), handle_meta.ino()) {
            return Err(CliError::Config(format!(
                "refusing to unlink `{}` because file identity changed after scrub",
                path.display()
            )));
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

pub(crate) fn normalize_server_url(raw: &str) -> &str {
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
        let store = SessionStore::new(config_dir);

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
            let dir_mode = fs::metadata(store.config_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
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

    #[cfg(unix)]
    #[test]
    fn secure_remove_file_refuses_symlink_and_preserves_target() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let sentinel = tmp.path().join("sentinel.txt");
        fs::write(&sentinel, b"DO_NOT_SCRUB_ME").unwrap();

        let link = tmp.path().join("session.json");
        symlink(&sentinel, &link).unwrap();

        let err = secure_remove_file(&link).unwrap_err();
        assert!(matches!(err, CliError::Config(_)));
        assert_eq!(fs::read(&sentinel).unwrap(), b"DO_NOT_SCRUB_ME");
    }

    #[cfg(unix)]
    #[test]
    fn secure_remove_file_rejects_hardlinked_file() {
        let tmp = tempdir().unwrap();
        let original = tmp.path().join("original.txt");
        let hardlink = tmp.path().join("hardlink.txt");
        fs::write(&original, b"KEEP_INTACT").unwrap();
        fs::hard_link(&original, &hardlink).unwrap();

        let err = secure_remove_file(&hardlink).unwrap_err();
        assert!(matches!(err, CliError::Config(_)));
        assert_eq!(fs::read(&original).unwrap(), b"KEEP_INTACT");
    }

    #[cfg(unix)]
    #[test]
    fn session_store_rejects_symlinked_and_group_writable_config_dir() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let symlink_dir = tmp.path().join("link-cfg");
        symlink(&real_dir, &symlink_dir).unwrap();

        let symlink_store = SessionStore::new(symlink_dir.clone());
        assert!(matches!(
            ensure_secure_dir(&symlink_dir),
            Err(CliError::Config(_))
        ));
        assert!(matches!(symlink_store.clear(), Err(CliError::Config(_))));
        assert!(matches!(
            symlink_store.load_optional(),
            Err(CliError::Config(_))
        ));

        let wide_dir = tmp.path().join("wide-cfg");
        fs::create_dir(&wide_dir).unwrap();
        fs::write(wide_dir.join(SESSION_FILENAME), b"{}").unwrap();
        fs::set_permissions(&wide_dir, fs::Permissions::from_mode(0o770)).unwrap();
        let wide_store = SessionStore::new(wide_dir);
        assert!(matches!(wide_store.clear(), Err(CliError::Config(_))));
    }
}
