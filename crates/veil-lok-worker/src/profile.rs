//! Ephemeral zero-disk `LibreOfficeKit` profile and scratch workspace manager.
//!
//! Aligns with and extends PR C's 18-key `HARDENED_LIBREOFFICE_REGISTRY_XCU`
//! (`crates/veil-desktop/src/editor_runtime.rs`):
//! - Prefers RAM-backed `/dev/shm` (`tmpfs`) on Linux (or `VEIL_LOK_SCRATCH_DIR`
//!   pointing to a sandbox's private `tmpfs` mount), `/private/tmp` on macOS
//!   (keeping `OSL_PIPE` under the 104-byte `SUN_LEN` limit), and `temp_dir()`
//!   on Windows.
//! - Creates an atomic `0o700` directory `vlok-<16-hex>` with `0o600`
//!   `user/registrymodifications.xcu` disabling `AutoSave`, Recovery, Backup,
//!   MRU/`PickList`, Macros, `UpdateCheck`, `CrashReport`, `UseLocking`, and external
//!   Calc/Writer links.
//! - Deterministically overwrites every regular scratch file with zeros and
//!   recursively unlinks (never following symlinks) on close and `Drop`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use uuid::Uuid;

use crate::discovery::validate_safe_absolute_dir_path;
use crate::error::{LokError, LokResult};

/// Optional environment override selecting the base scratch directory for
/// `vlok-*` workspaces (e.g. `/tmp` inside a `pivot_root` Linux `tmpfs`).
pub const VEIL_LOK_SCRATCH_DIR_ENV: &str = "VEIL_LOK_SCRATCH_DIR";

/// Optional non-strict Linux opt-in (`1`/`true`) permitting disk-backed scratch
/// fallback when no `tmpfs`/`ramfs` mount is available. Ignored whenever
/// `VEIL_SANDBOX_STRICT` or `VEIL_SANDBOX_MODE=strict` is active.
pub const VEIL_LOK_ALLOW_DISK_SCRATCH_ENV: &str = "VEIL_LOK_ALLOW_DISK_SCRATCH";

/// Hardened `registrymodifications.xcu` written into every ephemeral LOK
/// workspace (`user/registrymodifications.xcu`) disabling all 18 persistence,
/// locking, history, macro, telemetry, update-check, and external-link keys.
pub const HARDENED_LOK_REGISTRY_XCU: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <item oor:path="/org.openoffice.Office.Recovery/AutoSave"><prop oor:name="Enabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/AutoSave"><prop oor:name="UserAutoSaveEnabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/RecoveryInfo"><prop oor:name="Enabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Recovery/RecoveryInfo"><prop oor:name="SessionData" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="AutoSave" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="AutoSavePrompt" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Save/Document"><prop oor:name="CreateBackup" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/History"><prop oor:name="PickListSize" oor:op="fuse"><value>0</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/History"><prop oor:name="Size" oor:op="fuse"><value>0</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableMacrosExecution" oor:op="fuse"><value>true</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="BlockUntrustedRefererLinks" oor:op="fuse"><value>true</value></prop></item>
  <item oor:path="/org.openoffice.Office.Jobs/Jobs/org.openoffice.Office.Jobs:Job['UpdateCheck']/Arguments"><prop oor:name="AutoCheckEnabled" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="CollectUsageInformation" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="CrashReport" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="UseLocking" oor:op="fuse"><value>false</value></prop></item>
  <item oor:path="/org.openoffice.Office.Calc/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
  <item oor:path="/org.openoffice.Office.Writer/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
</oor:items>
"#;

/// Chunk size used when zero-overwriting ephemeral scratch files before unlink.
const ZERO_OVERWRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum directory creation retries on name collision.
const MAX_CREATE_ATTEMPTS: usize = 8;

/// Monotonic sequence counter for ephemeral `open-*` / `save-*` filenames.
static WORK_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Ephemeral, owner-only `LibreOfficeKit` profile and work directory.
///
/// Automatically zero-overwrites and recursively removes its entire directory
/// tree when dropped.
#[derive(Debug)]
pub struct EphemeralLokWorkspace {
    root: PathBuf,
    user_profile_uri: String,
    work_dir: PathBuf,
    tmp_dir: PathBuf,
    cache_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    ram_backed: bool,
    cleaned: bool,
}

impl EphemeralLokWorkspace {
    /// Provisions a new ephemeral workspace under the OS-appropriate base
    /// directory (`VEIL_LOK_SCRATCH_DIR` -> `/dev/shm` on Linux -> `/tmp`
    /// fallback; `/private/tmp` on macOS; `temp_dir()` on Windows).
    pub fn create() -> LokResult<Self> {
        let (base_dir, ram_backed) = select_ephemeral_base_dir()?;
        Self::create_in(&base_dir, ram_backed)
    }

    /// Provisions a new ephemeral workspace under an explicit validated base
    /// directory (useful for tests and sandboxed `tmpfs` mounts).
    pub fn create_in(base_dir: &Path, ram_backed: bool) -> LokResult<Self> {
        validate_safe_absolute_dir_path(base_dir)?;
        reject_ancestor_symlinks(base_dir)?;
        let base_meta = fs::symlink_metadata(base_dir).map_err(|err| {
            LokError::InvalidPath(format!(
                "scratch base directory inaccessible ({}): {err}",
                base_dir.display()
            ))
        })?;
        if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
            return Err(LokError::InvalidPath(format!(
                "scratch base path must be a real non-symlink directory: {}",
                base_dir.display()
            )));
        }

        let root = create_unique_owner_only_root(base_dir)?;
        let result = (|| -> LokResult<Self> {
            let user_dir = root.join("user");
            let work_dir = root.join("work");
            let tmp_dir = root.join("tmp");
            let cache_dir = root.join("cache");
            let config_dir = root.join("config");
            let data_dir = root.join("data");

            for subdir in [
                &user_dir,
                &work_dir,
                &tmp_dir,
                &cache_dir,
                &config_dir,
                &data_dir,
            ] {
                create_owner_only_dir(subdir)?;
            }

            let xcu_path = user_dir.join("registrymodifications.xcu");
            write_owner_only_new_file(&xcu_path, HARDENED_LOK_REGISTRY_XCU.as_bytes())?;

            let user_profile_uri = path_to_file_uri(&root)?;
            Ok(Self {
                root: root.clone(),
                user_profile_uri,
                work_dir,
                tmp_dir,
                cache_dir,
                config_dir,
                data_dir,
                ram_backed,
                cleaned: false,
            })
        })();

        if result.is_err() {
            let _ = wipe_and_remove_ephemeral_dir(&root);
        }
        result
    }

    /// Root directory of this ephemeral workspace (`vlok-<16-hex>`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// RFC 8089 `file://` URI for `libreofficekit_hook_2`'s `user_profile_url`.
    #[must_use]
    pub fn user_profile_uri(&self) -> &str {
        &self.user_profile_uri
    }

    /// Whether this workspace is known to reside on RAM-backed storage
    /// (e.g. Linux `/dev/shm` `tmpfs`).
    #[must_use]
    pub const fn is_ram_backed(&self) -> bool {
        self.ram_backed
    }

    /// Returns the hardened environment variables isolating `LibreOfficeKit`
    /// strictly inside this ephemeral workspace.
    #[must_use]
    pub fn isolated_env_vars(&self) -> Vec<(String, String)> {
        let root_s = self.root.to_string_lossy().into_owned();
        let tmp_s = self.tmp_dir.to_string_lossy().into_owned();
        let config_s = self.config_dir.to_string_lossy().into_owned();
        let cache_s = self.cache_dir.to_string_lossy().into_owned();
        let data_s = self.data_dir.to_string_lossy().into_owned();

        #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
        let mut vars = vec![
            ("HOME".to_owned(), root_s),
            ("TMPDIR".to_owned(), tmp_s.clone()),
            ("TEMP".to_owned(), tmp_s.clone()),
            ("TMP".to_owned(), tmp_s),
            ("XDG_CONFIG_HOME".to_owned(), config_s),
            ("XDG_CACHE_HOME".to_owned(), cache_s),
            ("XDG_DATA_HOME".to_owned(), data_s),
            ("SAL_DISABLE_RECOVERY".to_owned(), "1".to_owned()),
            ("OOO_DISABLE_RECOVERY".to_owned(), "1".to_owned()),
            ("SAL_ENABLE_FILE_LOCKING".to_owned(), "0".to_owned()),
        ];

        #[cfg(target_os = "linux")]
        {
            vars.push(("SAL_USE_VCLPLUGIN".to_owned(), "svp".to_owned()));
            vars.push(("LC_ALL".to_owned(), "C.UTF-8".to_owned()));
        }

        #[cfg(windows)]
        {
            vars.push((
                "USERPROFILE".to_owned(),
                self.root.to_string_lossy().into_owned(),
            ));
            vars.push((
                "APPDATA".to_owned(),
                self.config_dir.to_string_lossy().into_owned(),
            ));
            vars.push((
                "LOCALAPPDATA".to_owned(),
                self.data_dir.to_string_lossy().into_owned(),
            ));
        }

        vars
    }

    /// Writes `bytes` into a fresh `0o600` file under `<root>/work/<prefix>-<seq>.<ext>`
    /// and returns `(path, file_uri)`.
    pub fn write_work_file(
        &self,
        prefix: &str,
        extension: &str,
        bytes: &[u8],
    ) -> LokResult<(PathBuf, String)> {
        let path = self.allocate_work_path(prefix, extension)?;
        write_owner_only_new_file(&path, bytes)?;
        let uri = path_to_file_uri(&path)?;
        Ok((path, uri))
    }

    /// Allocates a fresh non-existent target path under `<root>/work/<prefix>-<seq>.<ext>`
    /// for `saveAs` and returns `(path, file_uri)`.
    pub fn allocate_work_target(
        &self,
        prefix: &str,
        extension: &str,
    ) -> LokResult<(PathBuf, String)> {
        let path = self.allocate_work_path(prefix, extension)?;
        let uri = path_to_file_uri(&path)?;
        Ok((path, uri))
    }

    /// Zero-overwrites and unlinks a single scratch file inside this workspace.
    pub fn scrub_and_remove_file(&self, path: &Path) -> LokResult<()> {
        validate_safe_absolute_dir_path(path)?;
        if !path.starts_with(&self.root) {
            return Err(LokError::InvalidPath(
                "refusing to scrub file outside ephemeral workspace root".to_owned(),
            ));
        }
        scrub_and_unlink_file(path)
    }

    /// Deterministically zero-overwrites and removes the entire workspace tree.
    /// Idempotent across repeated calls and `Drop`.
    pub fn cleanup(&mut self) -> LokResult<()> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        wipe_and_remove_ephemeral_dir(&self.root)
    }

    fn allocate_work_path(&self, prefix: &str, extension: &str) -> LokResult<PathBuf> {
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(LokError::InvalidArgument(
                "work file prefix must be ASCII alphanumeric".to_owned(),
            ));
        }
        if extension.is_empty() || !extension.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(LokError::InvalidArgument(
                "work file extension must be ASCII alphanumeric".to_owned(),
            ));
        }
        let seq = WORK_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        Ok(self.work_dir.join(format!("{prefix}-{seq}.{extension}")))
    }
}

impl Drop for EphemeralLokWorkspace {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// Converts an absolute OS filesystem path into an RFC 8089 `file://` URI
/// suitable for `LibreOfficeKit` (`libreofficekit_hook_2`, `documentLoad*`,
/// `saveAs`), rejecting relative paths, `..` traversal, and control chars.
pub fn path_to_file_uri(path: &Path) -> LokResult<String> {
    validate_safe_absolute_dir_path(path)?;

    let raw = path
        .to_str()
        .ok_or_else(|| LokError::InvalidPath("path must be valid UTF-8".to_owned()))?;

    #[cfg(windows)]
    {
        let normalized = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        if normalized.starts_with(r"\\")
            || normalized
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            return Err(LokError::InvalidPath(
                "UNC network paths are not permitted in LOK file URIs".to_owned(),
            ));
        }

        let mut uri = String::from("file:///");
        let mut first = true;
        for segment in normalized.split(['\\', '/']).filter(|s| !s.is_empty()) {
            if !first {
                uri.push('/');
            }
            if first
                && segment.len() == 2
                && segment.as_bytes()[0].is_ascii_alphabetic()
                && segment.as_bytes()[1] == b':'
            {
                uri.push_str(segment);
            } else {
                percent_encode_segment(segment, &mut uri);
            }
            first = false;
        }
        Ok(uri)
    }

    #[cfg(not(windows))]
    {
        let mut uri = String::from("file://");
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(seg) => {
                    uri.push('/');
                    let seg_str = seg.to_str().ok_or_else(|| {
                        LokError::InvalidPath("path segment must be valid UTF-8".to_owned())
                    })?;
                    percent_encode_segment(seg_str, &mut uri);
                }
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(LokError::InvalidPath(
                        "unexpected path component in POSIX file URI".to_owned(),
                    ));
                }
            }
        }
        if uri == "file://" {
            uri.push('/');
        }
        let _ = raw;
        Ok(uri)
    }
}

fn percent_encode_segment(segment: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(char::from(*byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(*byte >> 4)]));
            out.push(char::from(HEX[usize::from(*byte & 0x0F)]));
        }
    }
}

fn select_ephemeral_base_dir() -> LokResult<(PathBuf, bool)> {
    #[cfg(target_os = "linux")]
    {
        let allow_disk = linux_disk_scratch_allowed_from_env(
            std::env::var(VEIL_LOK_ALLOW_DISK_SCRATCH_ENV)
                .ok()
                .as_deref(),
            std::env::var("VEIL_SANDBOX_STRICT").ok().as_deref(),
            std::env::var("VEIL_SANDBOX_MODE").ok().as_deref(),
        );
        let env_dir = std::env::var_os(VEIL_LOK_SCRATCH_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let is_ram_fs = |p: &Path| crate::ffi::is_linux_ram_backed_fs(p).unwrap_or(false);
        select_linux_ephemeral_base_dir(
            env_dir.as_deref(),
            Path::new("/dev/shm"),
            Path::new("/tmp"),
            allow_disk,
            &is_ram_fs,
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        if let Some(env_dir) = std::env::var_os(VEIL_LOK_SCRATCH_DIR_ENV)
            && !env_dir.is_empty()
        {
            let path = PathBuf::from(env_dir);
            validate_safe_absolute_dir_path(&path)?;
            reject_ancestor_symlinks(&path)?;
            return Ok((path, false));
        }

        #[cfg(target_os = "macos")]
        {
            let private_tmp = Path::new("/private/tmp");
            if is_real_writable_dir(private_tmp) {
                return Ok((private_tmp.to_path_buf(), false));
            }
        }

        let fallback = std::env::temp_dir();
        #[cfg(target_os = "macos")]
        let fallback = fs::canonicalize(&fallback).unwrap_or(fallback);
        validate_safe_absolute_dir_path(&fallback)?;
        Ok((fallback, false))
    }
}

#[cfg(target_os = "linux")]
fn select_linux_ephemeral_base_dir(
    env_dir: Option<&Path>,
    dev_shm_path: &Path,
    tmp_path: &Path,
    allow_disk_fallback: bool,
    is_ram_fs: &dyn Fn(&Path) -> bool,
) -> LokResult<(PathBuf, bool)> {
    if let Some(raw_env_path) = env_dir {
        validate_safe_absolute_dir_path(raw_env_path)?;
        let resolved_path = normalize_safe_dev_shm_prefix(raw_env_path, dev_shm_path, is_ram_fs)?;
        validate_safe_absolute_dir_path(&resolved_path)?;
        reject_ancestor_symlinks(&resolved_path)?;
        if !is_real_writable_dir(&resolved_path) {
            return Err(LokError::InvalidPath(format!(
                "scratch base directory is not a real writable directory: {}",
                resolved_path.display()
            )));
        }
        let ram_backed = is_ram_fs(&resolved_path);
        if !ram_backed && !allow_disk_fallback {
            return Err(LokError::InvalidPath(format!(
                "refusing disk-backed Linux scratch directory {} (not tmpfs/ramfs; set {VEIL_LOK_ALLOW_DISK_SCRATCH_ENV}=1 only in non-strict environments)",
                resolved_path.display()
            )));
        }
        return Ok((resolved_path, ram_backed));
    }

    if let Some(shm_dir) = resolve_safe_linux_shm_mount(dev_shm_path, is_ram_fs) {
        return Ok((shm_dir, true));
    }

    if is_real_writable_dir(tmp_path)
        && reject_ancestor_symlinks(tmp_path).is_ok()
        && is_ram_fs(tmp_path)
    {
        return Ok((tmp_path.to_path_buf(), true));
    }

    if allow_disk_fallback {
        if is_real_writable_dir(tmp_path) && reject_ancestor_symlinks(tmp_path).is_ok() {
            return Ok((tmp_path.to_path_buf(), false));
        }
        let fallback = std::env::temp_dir();
        validate_safe_absolute_dir_path(&fallback)?;
        reject_ancestor_symlinks(&fallback)?;
        let ram_backed = is_ram_fs(&fallback);
        return Ok((fallback, ram_backed));
    }

    Err(LokError::InvalidPath(format!(
        "no RAM-backed (tmpfs/ramfs) scratch directory available on Linux (checked {} and {}); refusing silent disk-backed fallback",
        dev_shm_path.display(),
        tmp_path.display()
    )))
}

#[cfg(target_os = "linux")]
fn linux_disk_scratch_allowed_from_env(
    allow_disk_raw: Option<&str>,
    strict_raw: Option<&str>,
    mode_raw: Option<&str>,
) -> bool {
    let is_strict_flag = strict_raw.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    let is_strict_mode = mode_raw.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "strict" | "strict_fail_closed" | "fail_closed"
        )
    });
    if is_strict_flag || is_strict_mode {
        return false;
    }
    allow_disk_raw.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// If `path` is `dev_shm_path` or a descendant under `dev_shm_path`, and
/// `dev_shm_path` is a verified safe single-hop symlink to a RAM-backed
/// `tmpfs`/`ramfs` mount (such as Debian/Ubuntu `/dev/shm -> /run/shm`),
/// rewrites the leading prefix to the resolved target so subsequent ancestor
/// symlink checks validate only the remaining components.
#[cfg(target_os = "linux")]
fn normalize_safe_dev_shm_prefix(
    path: &Path,
    dev_shm_path: &Path,
    is_ram_fs: &dyn Fn(&Path) -> bool,
) -> LokResult<PathBuf> {
    let Ok(suffix) = path.strip_prefix(dev_shm_path) else {
        return Ok(path.to_path_buf());
    };
    let Ok(meta) = fs::symlink_metadata(dev_shm_path) else {
        return Ok(path.to_path_buf());
    };
    if !meta.file_type().is_symlink() {
        return Ok(path.to_path_buf());
    }
    let resolved_shm = resolve_safe_linux_shm_mount(dev_shm_path, is_ram_fs).ok_or_else(|| {
        LokError::InvalidPath(format!(
            "symlinked {} does not resolve to a safe RAM-backed tmpfs/ramfs mount",
            dev_shm_path.display()
        ))
    })?;
    if suffix.as_os_str().is_empty() {
        Ok(resolved_shm)
    } else {
        Ok(resolved_shm.join(suffix))
    }
}

/// Verifies `shm_path` (e.g. `/dev/shm`) is either a real non-symlink writable
/// `tmpfs`/`ramfs` directory OR a safe single-hop symlink (e.g. `/dev/shm -> /run/shm`)
/// whose resolved target has zero symlink ancestors, safe ownership/sticky bit,
/// and is verified `tmpfs`/`ramfs` via `statfs`.
#[cfg(target_os = "linux")]
fn resolve_safe_linux_shm_mount(
    shm_path: &Path,
    is_ram_fs: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let parent = shm_path.parent()?;
    reject_ancestor_symlinks(parent).ok()?;
    let meta = fs::symlink_metadata(shm_path).ok()?;

    if !meta.file_type().is_symlink() {
        if is_real_writable_dir(shm_path) && is_ram_fs(shm_path) {
            return Some(shm_path.to_path_buf());
        }
        return None;
    }

    // Single-hop symlink resolution: resolve lexically relative to `parent`
    // without following intermediate symlinks, then verify the resolved path
    // contains zero symlinks (rejecting chained or cyclic symlinks).
    let raw_target = fs::read_link(shm_path).ok()?;
    let lexical_target = resolve_lexical_link_target(parent, &raw_target)?;
    validate_safe_absolute_dir_path(&lexical_target).ok()?;
    reject_ancestor_symlinks(&lexical_target).ok()?;

    if !is_real_writable_dir(&lexical_target) || !is_ram_fs(&lexical_target) {
        return None;
    }

    let target_meta = fs::symlink_metadata(&lexical_target).ok()?;
    let uid = target_meta.uid();
    let euid = crate::ffi::current_effective_uid();
    if !is_safe_linux_shm_target_owner_and_mode(uid, euid, target_meta.mode()) {
        return None;
    }

    Some(lexical_target)
}

#[cfg(target_os = "linux")]
const fn is_safe_linux_shm_target_owner_and_mode(uid: u32, euid: u32, mode: u32) -> bool {
    if uid != 0 && uid != euid {
        return false;
    }
    let sticky = (mode & 0o1000) != 0;
    (mode & 0o002) == 0 || sticky
}

#[cfg(target_os = "linux")]
fn resolve_lexical_link_target(parent: &Path, link_target: &Path) -> Option<PathBuf> {
    let combined = if link_target.is_absolute() {
        link_target.to_path_buf()
    } else {
        parent.join(link_target)
    };
    let mut normalized = PathBuf::new();
    for component in combined.components() {
        match component {
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Prefix(_) => return None,
        }
    }
    if normalized.is_absolute() {
        Some(normalized)
    } else {
        None
    }
}

fn reject_ancestor_symlinks(path: &Path) -> LokResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(LokError::InvalidPath(
                    "scratch path must not contain parent traversal (`..`)".to_owned(),
                ));
            }
            Component::Normal(_) => {
                let meta = match fs::symlink_metadata(&current) {
                    Ok(meta) => meta,
                    #[cfg(windows)]
                    Err(err)
                        if err.kind() == std::io::ErrorKind::PermissionDenied
                            && current != path =>
                    {
                        return verify_windows_no_reparse_ancestors_via_canonicalize(path);
                    }
                    Err(err) => {
                        return Err(LokError::InvalidPath(format!(
                            "scratch path component inaccessible ({}): {err}",
                            current.display()
                        )));
                    }
                };
                if meta.file_type().is_symlink() {
                    return Err(LokError::InvalidPath(format!(
                        "scratch path contains symlink component: {}",
                        current.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn normalize_windows_dos_path_for_compare(raw: &str) -> Option<String> {
    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\.\") {
        return None;
    }
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let normalized = stripped.replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(windows)]
fn verify_windows_no_reparse_ancestors_via_canonicalize(path: &Path) -> LokResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        LokError::InvalidPath(format!(
            "scratch path inaccessible ({}): {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(LokError::InvalidPath(format!(
            "scratch path contains symlink component: {}",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).map_err(|err| {
        LokError::InvalidPath(format!(
            "scratch path canonicalization failed ({}): {err}",
            path.display()
        ))
    })?;
    let canon_str = canonical.to_string_lossy();
    let Some(canon_norm) = normalize_windows_dos_path_for_compare(&canon_str) else {
        return Err(LokError::InvalidPath(format!(
            "scratch path resolved to non-local canonical path: {canon_str}"
        )));
    };
    let path_str = path.to_string_lossy();
    let Some(path_norm) = normalize_windows_dos_path_for_compare(&path_str) else {
        return Err(LokError::InvalidPath(format!(
            "scratch path is not a local DOS path: {}",
            path.display()
        )));
    };
    if !canon_norm.eq_ignore_ascii_case(&path_norm) {
        return Err(LokError::InvalidPath(format!(
            "scratch path traverses a symlink, junction, or reparse point: {} -> {canon_norm}",
            path.display(),
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_real_writable_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_dir() && !meta.permissions().readonly()
}

fn create_unique_owner_only_root(base_dir: &Path) -> LokResult<PathBuf> {
    for _ in 0..MAX_CREATE_ATTEMPTS {
        let suffix = compact_random_hex_16();
        let candidate = base_dir.join(format!("vlok-{suffix}"));
        match create_owner_only_dir(&candidate) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&candidate)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(LokError::InvalidPath(
                        "created workspace root is not a real directory".to_owned(),
                    ));
                }
                return Ok(candidate);
            }
            Err(LokError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(LokError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique ephemeral workspace directory",
    )))
}

fn compact_random_hex_16() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let uuid_bytes = *Uuid::new_v4().as_bytes();
    // Pick 8 CSPRNG bytes avoiding the UUIDv4 fixed version/variant nibbles (bytes 6 & 8).
    let sample = [
        uuid_bytes[0],
        uuid_bytes[1],
        uuid_bytes[2],
        uuid_bytes[3],
        uuid_bytes[4],
        uuid_bytes[5],
        uuid_bytes[9],
        uuid_bytes[10],
    ];
    let mut out = String::with_capacity(16);
    for b in sample {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn create_owner_only_dir(path: &Path) -> LokResult<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn write_owner_only_new_file(path: &Path, bytes: &[u8]) -> LokResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

/// Zero-overwrites a regular file and removes it without following symlinks.
pub fn scrub_and_unlink_file(path: &Path) -> LokResult<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(LokError::Io(err)),
    };

    if meta.file_type().is_file() {
        make_owner_writable(path, false);
        let _ = zero_overwrite_file(path);
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LokError::Io(err)),
    }
}

/// Symlink-safe recursive zero-overwrite and removal of an ephemeral directory.
///
/// Captures the first encountered error while continuing to scrub and unlink
/// every remaining sibling file and subdirectory before returning.
pub fn wipe_and_remove_ephemeral_dir(dir: &Path) -> LokResult<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(LokError::Io(err)),
    };

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return scrub_and_unlink_file(dir);
    }

    make_owner_writable(dir, true);

    let mut first_err: Option<LokError> = None;
    let mut record_err = |err: LokError| {
        if first_err.is_none() {
            first_err = Some(err);
        }
    };

    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry_res in entries {
                let entry = match entry_res {
                    Ok(entry) => entry,
                    Err(err) => {
                        record_err(LokError::Io(err));
                        continue;
                    }
                };
                let entry_path = entry.path();
                let entry_meta = match fs::symlink_metadata(&entry_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        record_err(LokError::Io(err));
                        continue;
                    }
                };

                let ft = entry_meta.file_type();
                if ft.is_symlink() {
                    #[cfg(windows)]
                    let unlink_res =
                        fs::remove_file(&entry_path).or_else(|_| fs::remove_dir(&entry_path));
                    #[cfg(not(windows))]
                    let unlink_res = fs::remove_file(&entry_path);
                    if let Err(err) = unlink_res
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        record_err(LokError::Io(err));
                    }
                } else if ft.is_dir() {
                    if let Err(err) = wipe_and_remove_ephemeral_dir(&entry_path) {
                        record_err(err);
                    }
                } else if ft.is_file() {
                    make_owner_writable(&entry_path, false);
                    if let Err(err) = zero_overwrite_file(&entry_path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        record_err(LokError::Io(err));
                    }
                    if let Err(err) = fs::remove_file(&entry_path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        record_err(LokError::Io(err));
                    }
                } else {
                    // Unix domain sockets (e.g. OSL_PIPE_*) or FIFOs: unlink without opening.
                    if let Err(err) = fs::remove_file(&entry_path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        record_err(LokError::Io(err));
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => record_err(LokError::Io(err)),
    }

    if let Err(err) = fs::remove_dir(dir)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        record_err(LokError::Io(err));
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Windows `FILE_FLAG_OPEN_REPARSE_POINT`: prevents `CreateFileW` from following
/// symlinks / junctions when opening a scratch entry for zero-overwrite or chmod.
#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Windows `FILE_FLAG_BACKUP_SEMANTICS`: required to open a directory handle.
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Windows `FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES` access mask for
/// handle-bound attribute updates (`File::set_permissions`) on read-only entries.
#[cfg(windows)]
const WIN_FILE_READ_WRITE_ATTRIBUTES: u32 = 0x0080 | 0x0100;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`: set on symlinks, NTFS junctions, and
/// mount points; checked on the opened handle before mutating attributes or data.
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn zero_overwrite_file(path: &Path) -> std::io::Result<()> {
    static ZERO_CHUNK: [u8; ZERO_OVERWRITE_CHUNK_BYTES] = [0u8; ZERO_OVERWRITE_CHUNK_BYTES];
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    let ft = meta.file_type();
    #[cfg(windows)]
    let is_reparse_point = {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse_point = false;
    if ft.is_symlink() || is_reparse_point || !ft.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to zero-overwrite non-regular file",
        ));
    }
    let mut remaining = meta.len();
    if remaining == 0 {
        return Ok(());
    }
    while remaining > 0 {
        let chunk_len = usize::try_from(remaining.min(ZERO_OVERWRITE_CHUNK_BYTES as u64))
            .unwrap_or(ZERO_OVERWRITE_CHUNK_BYTES);
        file.write_all(&ZERO_CHUNK[..chunk_len])?;
        remaining = remaining.saturating_sub(chunk_len as u64);
    }
    file.sync_data()
}

fn make_owner_writable(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = crate::ffi::fchmod_no_follow(path, mode, is_dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

        let mut flags = WIN_FILE_FLAG_OPEN_REPARSE_POINT;
        if is_dir {
            flags |= WIN_FILE_FLAG_BACKUP_SEMANTICS;
        }
        let mut opts = OpenOptions::new();
        opts.access_mode(WIN_FILE_READ_WRITE_ATTRIBUTES)
            .custom_flags(flags);
        if let Ok(file) = opts.open(path)
            && let Ok(meta) = file.metadata()
            && !meta.file_type().is_symlink()
            && (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                // Intentionally clear the Windows read-only attribute on our
                // owner-only ephemeral scratch handle prior to zero-overwriting and unlinking.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = file.set_permissions(perms);
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, is_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_test_base(dir: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
        }
        #[cfg(not(unix))]
        {
            dir.to_path_buf()
        }
    }

    #[test]
    fn workspace_seeds_hardened_xcu_and_wipes_on_drop() -> Result<(), Box<dyn std::error::Error>> {
        let base = tempfile::tempdir()?;
        let base_dir = canonical_test_base(base.path());
        let root_path: PathBuf;
        {
            let ws = EphemeralLokWorkspace::create_in(&base_dir, false)?;
            root_path = ws.root().to_path_buf();
            assert!(
                root_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("vlok-") && n.len() == 21)
            );
            assert!(ws.user_profile_uri().starts_with("file://"));

            let xcu = fs::read_to_string(root_path.join("user").join("registrymodifications.xcu"))?;
            for required_key in [
                "AutoSave",
                "UserAutoSaveEnabled",
                "RecoveryInfo",
                "CreateBackup",
                "PickListSize",
                "DisableMacrosExecution",
                "AutoCheckEnabled",
                "CollectUsageInformation",
                "CrashReport",
                "UseLocking",
                "Calc/Content/Update",
                "Writer/Content/Update",
            ] {
                assert!(
                    xcu.contains(required_key),
                    "missing XCU key: {required_key}"
                );
            }

            let (work_file, uri) = ws.write_work_file("open", "docx", b"SENSITIVE_PLAINTEXT")?;
            assert!(work_file.exists());
            assert!(
                Path::new(&uri)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("docx"))
            );
            ws.scrub_and_remove_file(&work_file)?;
            assert!(!work_file.exists());
        }
        assert!(
            !root_path.exists(),
            "workspace root must be removed on drop"
        );
        Ok(())
    }

    #[test]
    fn scrub_and_remove_file_rejects_parent_traversal_escape()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempfile::tempdir()?;
        let base_dir = canonical_test_base(base.path());
        let outside_sentinel = base_dir.join("escape_target.txt");
        fs::write(&outside_sentinel, b"DO_NOT_SCRUB")?;

        let ws = EphemeralLokWorkspace::create_in(&base_dir, false)?;
        let traversal_path = ws.root().join("..").join("escape_target.txt");
        let res = ws.scrub_and_remove_file(&traversal_path);
        assert!(
            matches!(res, Err(LokError::InvalidPath(_))),
            "expected InvalidPath for parent traversal escape, got {res:?}"
        );
        assert_eq!(fs::read(&outside_sentinel)?, b"DO_NOT_SCRUB");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn create_in_rejects_ancestor_symlink_component() -> Result<(), Box<dyn std::error::Error>> {
        let base = tempfile::tempdir()?;
        let base_dir = canonical_test_base(base.path());
        let real_target = base_dir.join("real_target");
        let sub = real_target.join("sub");
        fs::create_dir_all(&sub)?;

        let parent_link = base_dir.join("parent_symlink");
        std::os::unix::fs::symlink(&real_target, &parent_link)?;
        let via_symlink = parent_link.join("sub");

        let res = EphemeralLokWorkspace::create_in(&via_symlink, false);
        assert!(
            matches!(res, Err(LokError::InvalidPath(_))),
            "expected InvalidPath for ancestor symlink, got {res:?}"
        );
        Ok(())
    }

    #[test]
    fn path_to_file_uri_encodes_spaces_and_rejects_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(path_to_file_uri(Path::new("relative/file.docx")).is_err());
        assert!(path_to_file_uri(Path::new("/tmp/../etc/passwd")).is_err());

        #[cfg(unix)]
        {
            let uri = path_to_file_uri(Path::new("/dev/shm/vlok test/doc #1.docx"))?;
            assert_eq!(uri, "file:///dev/shm/vlok%20test/doc%20%231.docx");
        }
        #[cfg(windows)]
        {
            assert!(path_to_file_uri(Path::new(r"\\attacker\share\doc.docx")).is_err());
            let uri = path_to_file_uri(Path::new(r"C:\Temp\doc #1.docx"))?;
            assert_eq!(uri, "file:///C:/Temp/doc%20%231.docx");
        }
        Ok(())
    }

    #[test]
    fn cleanup_does_not_follow_symlinks_outside_workspace() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = tempfile::tempdir()?;
        let base_dir = canonical_test_base(base.path());
        let outside = tempfile::tempdir()?;
        let sentinel = outside.path().join("sentinel.txt");
        fs::write(&sentinel, b"DO_NOT_DELETE")?;

        {
            let ws = EphemeralLokWorkspace::create_in(&base_dir, false)?;
            assert!(ws.root().exists());
            #[cfg(unix)]
            std::os::unix::fs::symlink(&sentinel, ws.root().join("work").join("escape_link"))?;
        }

        assert_eq!(fs::read(&sentinel)?, b"DO_NOT_DELETE");
        Ok(())
    }

    #[test]
    fn create_in_rejects_windows_unc_and_device_paths_on_all_platforms() {
        for raw in [
            r"\\attacker\share\scratch",
            r"\\?\UNC\attacker\share\scratch",
            r"\\.\C:\Temp",
            r"\\.\pipe\scratch",
            "//attacker/share/scratch",
            "//./pipe/scratch",
            "//?/UNC/attacker/share/scratch",
        ] {
            let res = EphemeralLokWorkspace::create_in(Path::new(raw), false);
            assert!(
                matches!(res, Err(LokError::InvalidPath(_))),
                "create_in must reject UNC/device path `{raw}`, got {res:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn wipe_scrubs_readonly_files_without_mutating_symlink_target_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir()?;
        let base_dir = canonical_test_base(base.path());
        let outside = tempfile::tempdir()?;
        let sentinel = outside.path().join("readonly_sentinel.txt");
        fs::write(&sentinel, b"IMMUTABLE_OUTSIDE")?;
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o400))?;

        let root_path: PathBuf;
        {
            let ws = EphemeralLokWorkspace::create_in(&base_dir, false)?;
            root_path = ws.root().to_path_buf();
            let ro_file = ws.root().join("work").join("readonly_secret.docx");
            fs::write(&ro_file, b"TOP_SECRET_CONTENT")?;
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o400))?;
            std::os::unix::fs::symlink(&sentinel, ws.root().join("work").join("ro_link"))?;
        }

        assert!(!root_path.exists());
        assert_eq!(fs::read(&sentinel)?, b"IMMUTABLE_OUTSIDE");
        assert_eq!(fs::metadata(&sentinel)?.permissions().mode() & 0o777, 0o400);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_scratch_policy_enforces_ram_only_by_default_and_under_strict_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(!linux_disk_scratch_allowed_from_env(None, None, None));
        assert!(linux_disk_scratch_allowed_from_env(Some("1"), None, None));
        assert!(linux_disk_scratch_allowed_from_env(
            Some("true"),
            Some("false"),
            Some("platform_adaptive")
        ));
        // Strict mode ALWAYS wins over VEIL_LOK_ALLOW_DISK_SCRATCH.
        assert!(!linux_disk_scratch_allowed_from_env(
            Some("1"),
            Some("1"),
            None
        ));
        assert!(!linux_disk_scratch_allowed_from_env(
            Some("true"),
            None,
            Some("strict")
        ));

        let root = tempfile::tempdir()?;
        let root_dir = canonical_test_base(root.path());
        let fake_shm_disk = root_dir.join("fake_shm");
        let fake_tmp_disk = root_dir.join("fake_tmp");
        fs::create_dir_all(&fake_shm_disk)?;
        fs::create_dir_all(&fake_tmp_disk)?;

        let always_disk = |_: &Path| false;

        // Default / strict: fail closed when neither shm nor tmp is RAM-backed.
        let strict_res = select_linux_ephemeral_base_dir(
            None,
            &fake_shm_disk,
            &fake_tmp_disk,
            false,
            &always_disk,
        );
        assert!(
            matches!(strict_res, Err(LokError::InvalidPath(_))),
            "expected fail-closed refusal without tmpfs, got {strict_res:?}"
        );

        // Explicit env dir on disk fails closed when disk fallback is disallowed.
        let env_disk_res = select_linux_ephemeral_base_dir(
            Some(&fake_tmp_disk),
            &fake_shm_disk,
            &fake_tmp_disk,
            false,
            &always_disk,
        );
        assert!(matches!(env_disk_res, Err(LokError::InvalidPath(_))));

        // Explicit non-strict opt-in permits disk fallback with `ram_backed == false`.
        let opt_in_res = select_linux_ephemeral_base_dir(
            None,
            &fake_shm_disk,
            &fake_tmp_disk,
            true,
            &always_disk,
        )?;
        assert_eq!(opt_in_res, (fake_tmp_disk, false));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dev_shm_symlink_allows_safe_ram_target_and_rejects_non_ram_or_chains()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let root_dir = canonical_test_base(root.path());
        let run_shm = root_dir.join("run_shm");
        let fake_tmp = root_dir.join("fake_tmp");
        fs::create_dir_all(&run_shm)?;
        fs::create_dir_all(&fake_tmp)?;

        // 1. Single-hop `/dev/shm -> /run/shm` where target IS verified RAM-backed -> ALLOWED.
        let dev_shm_link = root_dir.join("dev_shm_link");
        std::os::unix::fs::symlink(&run_shm, &dev_shm_link)?;
        let ram_only_run_shm = |p: &Path| p == run_shm || p.starts_with(&run_shm);

        let (selected, ram_backed) = select_linux_ephemeral_base_dir(
            None,
            &dev_shm_link,
            &fake_tmp,
            false,
            &ram_only_run_shm,
        )?;
        assert_eq!(selected, run_shm);
        assert!(ram_backed);

        // Descendant under symlinked `/dev/shm` (`VEIL_LOK_SCRATCH_DIR=/dev/shm/sub`) resolves safely.
        let sub_dir = run_shm.join("sub");
        fs::create_dir_all(&sub_dir)?;
        let (selected_sub, ram_sub) = select_linux_ephemeral_base_dir(
            Some(&dev_shm_link.join("sub")),
            &dev_shm_link,
            &fake_tmp,
            false,
            &ram_only_run_shm,
        )?;
        assert_eq!(selected_sub, sub_dir);
        assert!(ram_sub);

        // 2. Symlink `/dev/shm -> non_ram` MUST be rejected in strict mode.
        let always_disk = |_: &Path| false;
        let non_ram_res =
            select_linux_ephemeral_base_dir(None, &dev_shm_link, &fake_tmp, false, &always_disk);
        assert!(matches!(non_ram_res, Err(LokError::InvalidPath(_))));

        // 3. Multi-hop chained symlink `/dev/shm -> hop1 -> run_shm` MUST be rejected.
        let chained_link = root_dir.join("chained_shm_link");
        std::os::unix::fs::symlink(&dev_shm_link, &chained_link)?;
        let chained_res = select_linux_ephemeral_base_dir(
            None,
            &chained_link,
            &fake_tmp,
            false,
            &ram_only_run_shm,
        );
        assert!(matches!(chained_res, Err(LokError::InvalidPath(_))));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_shm_target_owner_and_mode_enforces_owner_and_sticky_bit() {
        let euid = 1000;
        let other_uid = 2000;

        // Root-owned + sticky (standard `/run/shm` 0o1777) -> PASS
        assert!(is_safe_linux_shm_target_owner_and_mode(0, euid, 0o1777));
        // Root-owned + world-writable WITHOUT sticky (0o777) -> REJECT
        assert!(!is_safe_linux_shm_target_owner_and_mode(0, euid, 0o777));
        // Unrelated user + sticky (0o1777) -> REJECT
        assert!(!is_safe_linux_shm_target_owner_and_mode(
            other_uid, euid, 0o1777
        ));
        // Unrelated user + owner-only (0o700) -> REJECT
        assert!(!is_safe_linux_shm_target_owner_and_mode(
            other_uid, euid, 0o700
        ));
        // Current user + owner-only (0o700) -> PASS
        assert!(is_safe_linux_shm_target_owner_and_mode(euid, euid, 0o700));
        // Current user + sticky (0o1777) -> PASS
        assert!(is_safe_linux_shm_target_owner_and_mode(euid, euid, 0o1777));
        // Current user + world-writable WITHOUT sticky (0o777) -> REJECT
        assert!(!is_safe_linux_shm_target_owner_and_mode(euid, euid, 0o777));
    }

    #[cfg(windows)]
    #[test]
    fn windows_canonicalize_reparse_check_accepts_clean_dir_and_rejects_unc_or_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let canon = fs::canonicalize(root.path())?;
        let canon_str = canon.to_string_lossy();
        let clean = PathBuf::from(canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str));
        verify_windows_no_reparse_ancestors_via_canonicalize(&clean)?;

        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\?\C:\Temp\vh-1234\"),
            Some(r"C:\Temp\vh-1234".to_owned())
        );
        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\?\UNC\server\share\dir"),
            None
        );
        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\.\PhysicalDrive0"),
            None
        );
        Ok(())
    }
}
