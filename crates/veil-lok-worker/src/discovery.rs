//! Deterministic, fail-closed `LibreOfficeKit` program directory discovery.
//!
//! Discovery order (matching `ADR-002` and `#96`/`#97`):
//! 1. `VEIL_LOK_PROGRAM_PATH` environment variable
//! 2. Bundled application resource sidecar: `<app_resources>/libreoffice/program`
//! 3. Verified OS system install locations:
//!    - Linux: `/usr/lib/libreoffice/program`, `/usr/lib64/libreoffice/program`
//!    - macOS: `/Applications/LibreOffice.app/Contents/Frameworks`
//!    - Windows: `C:\Program Files\LibreOffice\program`

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{LokError, LokResult};

/// Environment variable overriding `LibreOfficeKit`'s `program` directory.
pub const VEIL_LOK_PROGRAM_PATH_ENV: &str = "VEIL_LOK_PROGRAM_PATH";

/// Maximum file size (bytes) of a linker-script stub `libsofficeapp.*`
/// shipped in `--enable-mergedlib` builds (matching upstream `LibreOfficeKitInit.h`).
pub(crate) const MERGED_LIB_STUB_MAX_BYTES: u64 = 100;

/// Primary and merged `LibreOfficeKit` shared library filenames for the current OS.
#[must_use]
pub const fn platform_lok_library_names() -> (&'static str, &'static str) {
    #[cfg(target_os = "macos")]
    {
        ("libsofficeapp.dylib", "libmergedlo.dylib")
    }
    #[cfg(target_os = "windows")]
    {
        ("sofficeapp.dll", "mergedlo.dll")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        ("libsofficeapp.so", "libmergedlo.so")
    }
}

/// Source from which a `LibreOfficeKit` installation was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LokDiscoverySource {
    /// Explicit `VEIL_LOK_PROGRAM_PATH` environment variable override.
    EnvironmentVariable,
    /// Bundled sidecar under `<app_resources>/libreoffice/program`.
    BundledResources,
    /// Verified OS system install location.
    SystemInstall,
    /// Explicit caller-provided directory path (e.g. CLI `--program-path`).
    ExplicitPath,
}

/// Validated `LibreOfficeKit` runtime discovery result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokRuntimeDiscovery {
    /// Validated absolute `program` directory passed to `libreofficekit_hook_2`.
    pub program_dir: PathBuf,
    /// Resolved dynamic library path (`libsofficeapp.*` or `libmergedlo.*`).
    pub library_path: PathBuf,
    /// Which discovery tier located the runtime.
    pub source: LokDiscoverySource,
}

/// Verified OS system install paths checked last during discovery.
#[must_use]
pub fn verified_system_program_paths() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &["/Applications/LibreOffice.app/Contents/Frameworks"]
    }
    #[cfg(target_os = "windows")]
    {
        &[r"C:\Program Files\LibreOffice\program"]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        &[
            "/usr/lib/libreoffice/program",
            "/usr/lib64/libreoffice/program",
        ]
    }
}

#[cfg(target_os = "macos")]
fn is_macos_root_compat_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

fn reject_program_dir_symlinks(dir: &Path) -> LokResult<()> {
    let mut current = PathBuf::new();
    for component in dir.components() {
        current.push(component);
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(LokError::InvalidPath(
                    "directory path must not contain parent traversal (`..`)".to_owned(),
                ));
            }
            Component::Normal(_) => {
                let meta = fs::symlink_metadata(&current).map_err(|err| {
                    LokError::InvalidPath(format!(
                        "LibreOffice program path component is inaccessible ({}): {err}",
                        current.display()
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    #[cfg(target_os = "macos")]
                    if current != dir && is_macos_root_compat_symlink(&current) {
                        continue;
                    }
                    return Err(LokError::InvalidPath(format!(
                        "LibreOffice program path must not traverse or point to a symlink: {}",
                        current.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Validates that `dir` is an absolute, non-traversal, non-symlink directory
/// without control characters or symlinked ancestors, and resolves a real
/// (non-symlink) platform LOK shared library inside it.
pub fn validate_libreoffice_program_dir(dir: &Path) -> LokResult<PathBuf> {
    validate_safe_absolute_dir_path(dir)?;
    reject_program_dir_symlinks(dir)?;

    let metadata = fs::symlink_metadata(dir).map_err(|err| {
        LokError::InvalidPath(format!(
            "LibreOffice program directory is inaccessible ({}): {err}",
            dir.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(LokError::InvalidPath(format!(
            "LibreOffice program path must be a real non-symlink directory: {}",
            dir.display()
        )));
    }

    let (primary_name, merged_name) = platform_lok_library_names();
    let primary_path = dir.join(primary_name);
    let primary_meta = fs::symlink_metadata(&primary_path).ok();
    if let Some(ref meta) = primary_meta
        && meta.file_type().is_symlink()
    {
        return Err(LokError::InvalidPath(format!(
            "LibreOfficeKit shared library must not be a symlink: {}",
            primary_path.display()
        )));
    }

    let merged_path = dir.join(merged_name);
    let merged_meta = fs::symlink_metadata(&merged_path).ok();
    if let Some(ref meta) = merged_meta
        && meta.file_type().is_symlink()
    {
        return Err(LokError::InvalidPath(format!(
            "LibreOfficeKit shared library must not be a symlink: {}",
            merged_path.display()
        )));
    }

    if let Some(meta) = primary_meta
        && meta.file_type().is_file()
        && meta.len() > MERGED_LIB_STUB_MAX_BYTES
    {
        return Ok(primary_path);
    }

    if let Some(meta) = merged_meta
        && meta.file_type().is_file()
        && meta.len() > MERGED_LIB_STUB_MAX_BYTES
    {
        return Ok(merged_path);
    }

    Err(LokError::RuntimeUnavailable(format!(
        "neither non-symlink {primary_name} nor {merged_name} found in {}",
        dir.display()
    )))
}

/// Discovers a verified `LibreOfficeKit` installation following the exact
/// `ADR-002` order:
/// 1. `VEIL_LOK_PROGRAM_PATH`
/// 2. `<app_resources_dir>/libreoffice/program`
/// 3. Verified OS system paths
///
/// If `VEIL_LOK_PROGRAM_PATH` is set to a non-empty value, it is validated
/// fail-closed (an invalid explicit override does **not** silently fall through
/// to another path).
pub fn discover_libreoffice_program_path(
    app_resources_dir: Option<&Path>,
) -> LokResult<LokRuntimeDiscovery> {
    discover_libreoffice_program_path_with_env(
        std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV)
            .map(PathBuf::from)
            .as_deref(),
        app_resources_dir,
    )
}

/// Testable core of [`discover_libreoffice_program_path`] accepting an explicit
/// `env_override` instead of reading process environment variables directly.
pub fn discover_libreoffice_program_path_with_env(
    env_override: Option<&Path>,
    app_resources_dir: Option<&Path>,
) -> LokResult<LokRuntimeDiscovery> {
    if let Some(env_path) = env_override
        && !env_path.as_os_str().is_empty()
    {
        let library_path = validate_libreoffice_program_dir(env_path)?;
        return Ok(LokRuntimeDiscovery {
            program_dir: env_path.to_path_buf(),
            library_path,
            source: LokDiscoverySource::EnvironmentVariable,
        });
    }

    if let Some(resources_dir) = app_resources_dir {
        validate_safe_absolute_dir_path(resources_dir)?;
        let bundled = resources_dir.join("libreoffice").join("program");
        if let Ok(library_path) = validate_libreoffice_program_dir(&bundled) {
            return Ok(LokRuntimeDiscovery {
                program_dir: bundled,
                library_path,
                source: LokDiscoverySource::BundledResources,
            });
        }
    }

    for candidate in verified_system_program_paths() {
        let candidate_path = Path::new(candidate);
        if let Ok(library_path) = validate_libreoffice_program_dir(candidate_path) {
            return Ok(LokRuntimeDiscovery {
                program_dir: candidate_path.to_path_buf(),
                library_path,
                source: LokDiscoverySource::SystemInstall,
            });
        }
    }

    Err(LokError::RuntimeUnavailable(
        "no LibreOfficeKit runtime found in VEIL_LOK_PROGRAM_PATH, bundled resources, or verified system paths".to_owned(),
    ))
}

/// Returns `true` if `raw` begins with a Windows UNC network prefix (`\\server\share`,
/// `\\?\UNC\...`), Windows device namespace prefix (`\\.\...`, `\\?\GLOBALROOT\...`,
/// `\\?\pipe\...`), or forward/mixed-slash equivalents (`//server/share`, `//./...`,
/// `//?/UNC/...`, `/\...`, `\/...`).
///
/// Only canonical local Windows extended-length drive paths (`\\?\C:\...`) are exempt.
pub(crate) fn is_unc_or_windows_device_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let first_is_sep = matches!(bytes[0], b'\\' | b'/');
    let second_is_sep = matches!(bytes[1], b'\\' | b'/');
    if !first_is_sep || !second_is_sep {
        return false;
    }

    // Permit ONLY canonical Windows local extended-length drive paths of the
    // exact form `\\?\<ASCII-drive>:\...` (never `\\?\UNC\...`, `\\.\...`,
    // `\\?\GLOBALROOT\...`, or `//...`).
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        let is_local_drive =
            rb.len() >= 3 && rb[0].is_ascii_alphabetic() && rb[1] == b':' && rb[2] == b'\\';
        return !is_local_drive;
    }

    true
}

/// Validates that `path` is non-empty, absolute, free of Windows UNC/device
/// prefixes, free of `..` traversal, and free of ASCII control characters / NUL bytes.
pub(crate) fn validate_safe_absolute_dir_path(path: &Path) -> LokResult<()> {
    let raw = path
        .to_str()
        .ok_or_else(|| LokError::InvalidPath("directory path must be valid UTF-8".to_owned()))?;
    if raw.trim().is_empty() {
        return Err(LokError::InvalidPath("directory path is empty".to_owned()));
    }
    if raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(LokError::InvalidPath(
            "directory path contains control or NUL characters".to_owned(),
        ));
    }
    if is_unc_or_windows_device_path(raw) {
        return Err(LokError::InvalidPath(
            "UNC network and Windows device paths are not permitted".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(LokError::InvalidPath(
            "directory path must be absolute".to_owned(),
        ));
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        for component in path.components() {
            if let Component::Prefix(prefix) = component
                && !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            {
                return Err(LokError::InvalidPath(
                    "UNC network and Windows device paths are not permitted".to_owned(),
                ));
            }
        }
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
        || raw.split(['/', '\\']).any(|segment| segment == "..")
    {
        return Err(LokError::InvalidPath(
            "directory path must not contain parent traversal (`..`)".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_traversal_and_control_char_paths() {
        assert!(validate_libreoffice_program_dir(Path::new("relative/program")).is_err());
        assert!(validate_libreoffice_program_dir(Path::new("/usr/lib/../bin")).is_err());
        assert!(validate_libreoffice_program_dir(Path::new("/usr/lib/bad\npath")).is_err());
        assert!(validate_libreoffice_program_dir(Path::new("/usr/lib/bad\0path")).is_err());
    }

    #[test]
    fn rejects_windows_unc_and_device_paths_on_all_platforms() {
        let forbidden_paths = [
            r"\\attacker\share\libreoffice\program",
            r"\\192.0.2.10\share\program",
            r"\\?\UNC\attacker\share\program",
            r"\\?\unc\attacker\share\program",
            r"\\.\C:\Program Files\LibreOffice\program",
            r"\\.\pipe\evil",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\program",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\program",
            "//attacker/share/libreoffice/program",
            "//./pipe/evil",
            "//?/UNC/attacker/share/program",
            "//?/C:/Program Files/LibreOffice/program",
            r"/\attacker\share\program",
            r"\/attacker/share/program",
        ];

        for raw in forbidden_paths {
            assert!(
                is_unc_or_windows_device_path(raw),
                "expected UNC/device detector to match `{raw}`"
            );
            let dir_err = validate_safe_absolute_dir_path(Path::new(raw));
            assert!(
                matches!(
                    dir_err,
                    Err(LokError::InvalidPath(ref msg)) if msg.contains("UNC")
                ),
                "expected InvalidPath(UNC/device) for `{raw}`, got {dir_err:?}"
            );
            let prog_err = validate_libreoffice_program_dir(Path::new(raw));
            assert!(
                matches!(prog_err, Err(LokError::InvalidPath(_))),
                "validate_libreoffice_program_dir must reject `{raw}`, got {prog_err:?}"
            );
            let disc_err = discover_libreoffice_program_path_with_env(Some(Path::new(raw)), None);
            assert!(
                matches!(disc_err, Err(LokError::InvalidPath(_))),
                "discover_libreoffice_program_path_with_env must reject `{raw}`, got {disc_err:?}"
            );
        }

        // Canonical local Windows extended-length drive path is NOT a UNC/device path.
        assert!(!is_unc_or_windows_device_path(
            r"\\?\C:\Program Files\LibreOffice\program"
        ));
        // Standard local paths are NOT UNC/device paths.
        assert!(!is_unc_or_windows_device_path(
            "/usr/lib/libreoffice/program"
        ));
        assert!(!is_unc_or_windows_device_path(
            r"C:\Program Files\LibreOffice\program"
        ));
    }

    #[test]
    fn discovers_env_override_before_bundled_resources() -> Result<(), Box<dyn std::error::Error>> {
        let env_dir = tempfile::tempdir()?;
        let bundled_root = tempfile::tempdir()?;
        let bundled_prog = bundled_root.path().join("libreoffice").join("program");
        fs::create_dir_all(&bundled_prog)?;

        let (primary_name, merged_name) = platform_lok_library_names();
        fs::write(env_dir.path().join(primary_name), vec![0x7Fu8; 256])?;
        fs::write(bundled_prog.join(merged_name), vec![0x7Fu8; 256])?;

        let found = discover_libreoffice_program_path_with_env(
            Some(env_dir.path()),
            Some(bundled_root.path()),
        )?;
        assert_eq!(found.source, LokDiscoverySource::EnvironmentVariable);
        assert_eq!(found.program_dir, env_dir.path());
        assert_eq!(found.library_path, env_dir.path().join(primary_name));

        let found_bundled =
            discover_libreoffice_program_path_with_env(None, Some(bundled_root.path()))?;
        assert_eq!(found_bundled.source, LokDiscoverySource::BundledResources);
        assert_eq!(found_bundled.program_dir, bundled_prog);
        assert_eq!(found_bundled.library_path, bundled_prog.join(merged_name));
        Ok(())
    }

    #[test]
    fn skips_tiny_stub_primary_and_selects_merged_library() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let (primary_name, merged_name) = platform_lok_library_names();
        // Simulate `--enable-mergedlib` tiny linker script stub (<= 100 bytes).
        fs::write(dir.path().join(primary_name), b"INPUT(libmergedlo.so)")?;
        fs::write(dir.path().join(merged_name), vec![0x42u8; 512])?;

        let lib = validate_libreoffice_program_dir(dir.path())?;
        assert_eq!(lib, dir.path().join(merged_name));
        Ok(())
    }

    #[test]
    fn invalid_env_override_fails_closed_without_falling_back()
    -> Result<(), Box<dyn std::error::Error>> {
        let bundled_root = tempfile::tempdir()?;
        let bundled_prog = bundled_root.path().join("libreoffice").join("program");
        fs::create_dir_all(&bundled_prog)?;
        let (primary_name, _) = platform_lok_library_names();
        fs::write(bundled_prog.join(primary_name), vec![0x7Fu8; 256])?;

        let err = discover_libreoffice_program_path_with_env(
            Some(Path::new("relative/not-allowed")),
            Some(bundled_root.path()),
        );
        assert!(err.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_program_dir_ancestor_dir_and_shared_library()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let real_root = root.path().join("real_lo");
        let real_program = real_root.join("program");
        fs::create_dir_all(&real_program)?;

        let (primary_name, merged_name) = platform_lok_library_names();
        let real_lib = real_program.join(merged_name);
        fs::write(&real_lib, vec![0x7Fu8; 512])?;

        // Sanity check: real non-symlink directory + real library succeeds.
        assert_eq!(validate_libreoffice_program_dir(&real_program)?, real_lib);

        // 1. Symlinked program directory itself must be rejected.
        let sym_program = root.path().join("sym_program");
        std::os::unix::fs::symlink(&real_program, &sym_program)?;
        assert!(matches!(
            validate_libreoffice_program_dir(&sym_program),
            Err(LokError::InvalidPath(_))
        ));

        // 2. Symlinked parent/ancestor directory must be rejected.
        let sym_parent = root.path().join("sym_parent");
        std::os::unix::fs::symlink(&real_root, &sym_parent)?;
        assert!(matches!(
            validate_libreoffice_program_dir(&sym_parent.join("program")),
            Err(LokError::InvalidPath(_))
        ));

        // 3. Real directory containing a symlinked shared library file must be rejected fail-closed.
        let sym_lib_dir = root.path().join("sym_lib_dir");
        fs::create_dir_all(&sym_lib_dir)?;
        std::os::unix::fs::symlink(&real_lib, sym_lib_dir.join(primary_name))?;
        assert!(matches!(
            validate_libreoffice_program_dir(&sym_lib_dir),
            Err(LokError::InvalidPath(_))
        ));

        // 4. Real directory containing BOTH a real non-symlink `libmergedlo.*` (>100B) AND
        // a symlinked `libsofficeapp.*` MUST fail closed immediately without falling through!
        let mixed_dir = root.path().join("mixed_symlink_primary");
        fs::create_dir_all(&mixed_dir)?;
        fs::write(mixed_dir.join(merged_name), vec![0x00u8; 512])?;
        std::os::unix::fs::symlink(&real_lib, mixed_dir.join(primary_name))?;
        assert!(matches!(
            validate_libreoffice_program_dir(&mixed_dir),
            Err(LokError::InvalidPath(_))
        ));
        assert!(matches!(
            discover_libreoffice_program_path_with_env(Some(&mixed_dir), None),
            Err(LokError::InvalidPath(_))
        ));

        // 5. Real directory containing a real `libsofficeapp.*` (>100B) AND a symlinked
        // `libmergedlo.*` MUST also fail closed immediately.
        let mixed_merged_dir = root.path().join("mixed_symlink_merged");
        fs::create_dir_all(&mixed_merged_dir)?;
        fs::write(mixed_merged_dir.join(primary_name), vec![0x7Fu8; 512])?;
        std::os::unix::fs::symlink(&real_lib, mixed_merged_dir.join(merged_name))?;
        assert!(matches!(
            validate_libreoffice_program_dir(&mixed_merged_dir),
            Err(LokError::InvalidPath(_))
        ));

        // 6. Env override pointing to symlinked dir must fail closed without falling back.
        let bundled_root = tempfile::tempdir()?;
        let bundled_prog = bundled_root.path().join("libreoffice").join("program");
        fs::create_dir_all(&bundled_prog)?;
        fs::write(bundled_prog.join(merged_name), vec![0x7Fu8; 512])?;
        assert!(
            discover_libreoffice_program_path_with_env(
                Some(&sym_program),
                Some(bundled_root.path()),
            )
            .is_err()
        );
        Ok(())
    }
}
