//! Audited `LibreOfficeKit` (LOK) C ABI FFI boundary and dynamic loader.
//!
//! # Security & Soundness Invariants
//! - This file is the **ONLY** source file in `crates/veil-lok-worker` allowed
//!   to contain `unsafe` code (explicitly listed in `scripts/audit-unsafe.sh`).
//! - Zero compile-time `LibreOffice` SDK header or link-time library dependency:
//!   loads `libsofficeapp.*` / `libmergedlo.*` dynamically at runtime.
//! - Every `unsafe` block contains **at most one** unsafe operation
//!   (`clippy::multiple_unsafe_ops_per_block = "deny"`) and carries a mandatory
//!   `// SAFETY:` proof (`clippy::undocumented_unsafe_blocks = "deny"`).
//! - Zero `.unwrap()`, `.expect()`, or `panic!()`.
//! - Defines ONLY the verified stable C ABI prefix of `LibreOfficeKitClass`
//!   (fields `0..=13` through `run_loop`) and `LibreOfficeKitDocumentClass`
//!   (fields `0..=33` through `paint_part_tile`, preserving field `20` `paste`),
//!   and checks `n_size >= offset + size` via raw byte arithmetic before reading
//!   any vtable slot (never forming `&LibreOfficeKitClass` / `&LibreOfficeKitDocumentClass`).
//! - Loaded DSO handle is retained for process lifetime in a `OnceLock` (never
//!   `dlclose`d, matching upstream `LibreOfficeKitInit.h`).
//! - LOK-allocated `char*` strings are freed via `kit->pClass->freeError` for
//!   cross-platform CRT heap safety.
//! - Callback trampoline wraps all Rust logic in `std::panic::catch_unwind` and
//!   document teardown strictly runs `registerCallback(None)` -> `destroy()` ->
//!   `Arc::from_raw()`.

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_ulonglong, c_void};
use core::fmt;
use core::mem::{offset_of, size_of};
use core::ptr;
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::discovery::{validate_libreoffice_program_dir, validate_safe_absolute_dir_path};
use crate::error::{LokError, LokResult};

// --- Verified LibreOfficeKit Enums (LO 6.0 through 26.2+) ---

pub(crate) const LOK_DOCTYPE_TEXT: c_int = 0;
pub(crate) const LOK_DOCTYPE_SPREADSHEET: c_int = 1;
pub(crate) const LOK_DOCTYPE_PRESENTATION: c_int = 2;
pub(crate) const LOK_DOCTYPE_DRAWING: c_int = 3;

pub(crate) const LOK_PARTMODE_SLIDES: c_int = 0;

pub(crate) const LOK_TILEMODE_RGBA: c_int = 0;
pub(crate) const LOK_TILEMODE_BGRA: c_int = 1;

pub(crate) const LOK_KEYEVENT_KEYINPUT: c_int = 0;
pub(crate) const LOK_KEYEVENT_KEYUP: c_int = 1;

pub(crate) const LOK_MOUSEEVENT_MOUSEBUTTONDOWN: c_int = 0;
pub(crate) const LOK_MOUSEEVENT_MOUSEBUTTONUP: c_int = 1;
pub(crate) const LOK_MOUSEEVENT_MOUSEMOVE: c_int = 2;

pub(crate) const LOK_SETTEXTSELECTION_START: c_int = 0;
pub(crate) const LOK_SETTEXTSELECTION_END: c_int = 1;
pub(crate) const LOK_SETTEXTSELECTION_RESET: c_int = 2;

pub(crate) const LOK_FEATURE_PART_IN_INVALIDATION_CALLBACK: c_ulonglong = 1 << 2;

pub(crate) const LOK_CALLBACK_INVALIDATE_TILES: c_int = 0;
pub(crate) const LOK_CALLBACK_INVALIDATE_VISIBLE_CURSOR: c_int = 1;
pub(crate) const LOK_CALLBACK_TEXT_SELECTION: c_int = 2;
pub(crate) const LOK_CALLBACK_HYPERLINK_CLICKED: c_int = 7;
pub(crate) const LOK_CALLBACK_STATE_CHANGED: c_int = 8;
pub(crate) const LOK_CALLBACK_DOCUMENT_SIZE_CHANGED: c_int = 13;
pub(crate) const LOK_CALLBACK_SET_PART: c_int = 14;
pub(crate) const LOK_CALLBACK_UNO_COMMAND_RESULT: c_int = 16;
pub(crate) const LOK_CALLBACK_CELL_FORMULA: c_int = 19;
pub(crate) const LOK_CALLBACK_CELL_ADDRESS: c_int = 34;

/// Benign read-only status-bar UNO command dispatched internally with
/// `notify_when_finished = true` to drain `LibreOffice`'s FIFO VCL
/// `PostUserEvent` queue prior to `saveAs` or state queries.
///
/// Intentionally NOT in `uno_guard::ALLOWED_UNO_COMMANDS`, so client commands
/// can never emit a competing `.uno:ModifiedStatus` completion callback.
#[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
const VCL_QUEUE_BARRIER_UNO_COMMAND: &str = ".uno:ModifiedStatus";

/// Maximum buffered LOK callbacks retained before dropping oldest entries.
const MAX_QUEUED_CALLBACKS: usize = 4096;

/// Maximum raw payload length copied out of a single LOK callback `char*` (32 KiB).
///
/// Even under worst-case JSON string escaping (`6x` for ASCII control characters
/// encoded as `\u00xx`), `32 KiB * 6 = 192 KiB` stays strictly below
/// `protocol::MAX_JSON_META_BYTES` (`256 KiB`) with 64 KiB of envelope headroom.
const MAX_CALLBACK_PAYLOAD_BYTES: usize = 32 * 1024;

/// Maximum raw payload length copied out of `getCommandValues` `char*` (192 KiB).
///
/// Leaves headroom for typical JSON escaping below `MAX_JSON_META_BYTES`, while
/// `worker.rs` additionally recovers cleanly with `WorkerResponse::Error` if
/// worst-case escaping still exceeds frame metadata bounds.
const MAX_COMMAND_VALUES_BYTES: usize = 192 * 1024;

/// Maximum raw byte length copied for a single document part/sheet/slide name.
const MAX_PART_NAME_BYTES: usize = 512;

// --- Verified C ABI Callback & Struct Definitions ---

type LokCallbackFn =
    Option<unsafe extern "C" fn(n_type: c_int, p_payload: *const c_char, p_data: *mut c_void)>;

type LokPollCallbackFn =
    Option<unsafe extern "C" fn(p_data: *mut c_void, timeout_us: c_int) -> c_int>;

type LokWakeCallbackFn = Option<unsafe extern "C" fn(p_data: *mut c_void)>;

type LokHook2Fn = unsafe extern "C" fn(
    install_path: *const c_char,
    user_profile_url: *const c_char,
) -> *mut LibreOfficeKit;

#[cfg(any(target_os = "macos", windows))]
type LokPreinit2Fn = unsafe extern "C" fn(
    install_path: *const c_char,
    user_profile_url: *const c_char,
    kit: *mut *mut LibreOfficeKit,
) -> c_int;

#[cfg(any(target_os = "macos", windows))]
type ProcessEventsToIdleFn = unsafe extern "C" fn();

#[cfg(target_os = "macos")]
type RescheduleFn = unsafe extern "C" fn(bool);

#[cfg(windows)]
type RescheduleFn = unsafe extern "C" fn(bool) -> bool;

#[repr(C)]
struct LibreOfficeKit {
    p_class: *mut LibreOfficeKitClass,
}

#[repr(C)]
struct LibreOfficeKitClass {
    n_size: usize,                                                      // 0
    destroy: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit)>, // 1
    document_load: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_url: *const c_char,
        ) -> *mut LibreOfficeKitDocument,
    >, // 2
    get_error: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit) -> *mut c_char>, // 3
    document_load_with_options: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_url: *const c_char,
            p_options: *const c_char,
        ) -> *mut LibreOfficeKitDocument,
    >, // 4
    free_error: Option<unsafe extern "C" fn(p_free: *mut c_char)>,      // 5
    register_callback: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_callback: LokCallbackFn,
            p_data: *mut c_void,
        ),
    >, // 6
    get_filter_types: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit) -> *mut c_char>, // 7
    set_optional_features:
        Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit, features: c_ulonglong)>, // 8
    set_document_password: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_url: *const c_char,
            p_password: *const c_char,
        ),
    >, // 9
    get_version_info: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit) -> *mut c_char>, // 10
    run_macro:
        Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKit, p_url: *const c_char) -> c_int>, // 11 (NEVER CALLED)
    sign_document: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_url: *const c_char,
            p_cert_bin: *const c_uchar,
            n_cert_bin_size: c_int,
            p_priv_key_bin: *const c_uchar,
            n_priv_key_bin_size: c_int,
        ) -> bool,
    >, // 12
    run_loop: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKit,
            p_poll_cb: LokPollCallbackFn,
            p_wake_cb: LokWakeCallbackFn,
            p_data: *mut c_void,
        ),
    >, // 13
}

#[repr(C)]
struct LibreOfficeKitDocument {
    p_class: *mut LibreOfficeKitDocumentClass,
}

#[repr(C)]
struct LibreOfficeKitDocumentClass {
    n_size: usize,                                                              // 0
    destroy: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument)>, // 1
    save_as: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_url: *const c_char,
            p_format: *const c_char,
            p_filter_options: *const c_char,
        ) -> c_int,
    >, // 2
    get_document_type: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>, // 3
    get_parts: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>, // 4
    get_part_page_rectangles:
        Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> *mut c_char>, // 5
    get_part: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>,  // 6
    set_part: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_part: c_int)>, // 7
    get_part_name: Option<
        unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_part: c_int) -> *mut c_char,
    >, // 8
    set_part_mode: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_mode: c_int)>, // 9
    paint_tile: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_buffer: *mut c_uchar,
            n_canvas_width: c_int,
            n_canvas_height: c_int,
            n_tile_pos_x: c_int,
            n_tile_pos_y: c_int,
            n_tile_width: c_int,
            n_tile_height: c_int,
        ),
    >, // 10
    get_tile_mode: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>, // 11
    get_document_size: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_width: *mut c_long,
            p_height: *mut c_long,
        ),
    >, // 12
    initialize_for_rendering: Option<
        unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, p_arguments: *const c_char),
    >, // 13
    register_callback: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_callback: LokCallbackFn,
            p_data: *mut c_void,
        ),
    >, // 14
    post_key_event: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_type: c_int,
            n_char_code: c_int,
            n_key_code: c_int,
        ),
    >, // 15
    post_mouse_event: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_type: c_int,
            n_x: c_int,
            n_y: c_int,
            n_count: c_int,
            n_buttons: c_int,
            n_modifier: c_int,
        ),
    >, // 16
    post_uno_command: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_command: *const c_char,
            p_arguments: *const c_char,
            b_notify_when_finished: bool,
        ),
    >, // 17
    set_text_selection: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_type: c_int,
            n_x: c_int,
            n_y: c_int,
        ),
    >, // 18
    get_text_selection: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_mime_type: *const c_char,
            p_used_mime_type: *mut *mut c_char,
        ) -> *mut c_char,
    >, // 19
    paste: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_mime_type: *const c_char,
            p_data: *const c_char,
            n_size: usize,
        ) -> bool,
    >, // 20 (CRITICAL: must remain in exact ABI position)
    set_graphic_selection: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_type: c_int,
            n_x: c_int,
            n_y: c_int,
        ),
    >, // 21
    reset_selection: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument)>,        // 22
    get_command_values: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_command: *const c_char,
        ) -> *mut c_char,
    >, // 23
    set_client_zoom: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_tile_pixel_width: c_int,
            n_tile_pixel_height: c_int,
            n_tile_twip_width: c_int,
            n_tile_twip_height: c_int,
        ),
    >, // 24
    set_client_visible_area: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            n_x: c_int,
            n_y: c_int,
            n_width: c_int,
            n_height: c_int,
        ),
    >, // 25
    create_view: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>,   // 26
    destroy_view: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_id: c_int)>, // 27
    set_view: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_id: c_int)>, // 28
    get_view: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>,     // 29
    get_views_count: Option<unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument) -> c_int>, // 30
    render_font: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_font_name: *const c_char,
            p_char: *const c_char,
            p_font_width: *mut c_int,
            p_font_height: *mut c_int,
        ) -> *mut c_uchar,
    >, // 31
    get_part_hash: Option<
        unsafe extern "C" fn(p_this: *mut LibreOfficeKitDocument, n_part: c_int) -> *mut c_char,
    >, // 32
    paint_part_tile: Option<
        unsafe extern "C" fn(
            p_this: *mut LibreOfficeKitDocument,
            p_buffer: *mut c_uchar,
            n_part: c_int,
            n_mode: c_int,
            n_canvas_width: c_int,
            n_canvas_height: c_int,
            n_tile_pos_x: c_int,
            n_tile_pos_y: c_int,
            n_tile_width: c_int,
            n_tile_height: c_int,
        ),
    >, // 33
}

// --- Audited OS Filesystem & Process-Startup Helpers ---

/// Linux filesystem magic numbers from `<linux/magic.h>`.
#[cfg(target_os = "linux")]
const LINUX_TMPFS_MAGIC: u64 = 0x0102_1994;
#[cfg(target_os = "linux")]
const LINUX_RAMFS_MAGIC: u64 = 0x8584_58f6;

/// Verifies via Linux `statfs(2)` whether `path` resides on a genuine RAM-backed
/// `tmpfs` (`TMPFS_MAGIC`) or `ramfs` (`RAMFS_MAGIC`) mount.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn is_linux_ram_backed_fs(path: &Path) -> LokResult<bool> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| LokError::InvalidPath("scratch path contains NUL byte".to_owned()))?;
    let mut stat_buf = core::mem::MaybeUninit::<libc::statfs>::zeroed();
    let buf_ptr = stat_buf.as_mut_ptr();
    // SAFETY: `c_path` is a valid NUL-terminated path and `buf_ptr` points to
    // aligned writable storage for `libc::statfs`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), buf_ptr) };
    if rc != 0 {
        return Err(LokError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: `libc::statfs` returned 0, initializing `stat_buf`.
    let stat = unsafe { stat_buf.assume_init() };
    #[allow(clippy::cast_sign_loss)]
    let raw_magic = stat.f_type as u64;
    let fs_magic = if size_of_val(&stat.f_type) == 4 {
        raw_magic & 0xFFFF_FFFF
    } else {
        raw_magic
    };
    Ok(fs_magic == LINUX_TMPFS_MAGIC || fs_magic == LINUX_RAMFS_MAGIC)
}

/// Returns the calling process's effective Unix user ID via `geteuid(2)`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn current_effective_uid() -> u32 {
    // SAFETY: `geteuid()` is always safe and cannot fail.
    unsafe { libc::geteuid() }
}

/// Changes owner permissions on `path` without ever following symlinks (`O_NOFOLLOW` + `fchmod`).
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn fchmod_no_follow(path: &Path, mode: u32, is_dir: bool) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::io::FromRawFd;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;

    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if is_dir {
        flags |= libc::O_DIRECTORY;
    }

    // SAFETY: `c_path` is a valid NUL-terminated path; `O_NOFOLLOW | O_CLOEXEC`
    // guarantees symlinks fail with `ELOOP` rather than being followed.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `fd` is a newly opened uniquely owned descriptor returned by `open`.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to chmod symlink",
            ));
        }
        if is_dir {
            if !ft.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "expected directory for chmod",
                ));
            }
        } else if !ft.is_file() || ft.is_fifo() || ft.is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected regular file for chmod",
            ));
        }
        return file.set_permissions(std::fs::Permissions::from_mode(mode));
    }

    let open_err = std::io::Error::last_os_error();

    // On Linux, an owner-unreadable `0o000` entry fails `O_RDONLY` with `EACCES`.
    // Fall back to `O_PATH | O_NOFOLLOW | O_CLOEXEC`, verify the opened inode is
    // non-symlink of the expected type via `fstat`, and chmod that exact inode
    // through `/proc/self/fd/<fd>`.
    #[cfg(target_os = "linux")]
    if open_err.kind() == std::io::ErrorKind::PermissionDenied {
        let mut path_flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if is_dir {
            path_flags |= libc::O_DIRECTORY;
        }
        // SAFETY: `c_path` is a valid NUL-terminated path; `O_PATH | O_NOFOLLOW`
        // pins the exact non-symlink directory/file inode without following links.
        let path_fd = unsafe { libc::open(c_path.as_ptr(), path_flags) };
        if path_fd >= 0 {
            // SAFETY: `path_fd` is a uniquely owned open descriptor returned by `open`.
            let _guard = unsafe { File::from_raw_fd(path_fd) };
            let mut st = core::mem::MaybeUninit::<libc::stat>::zeroed();
            let st_ptr = st.as_mut_ptr();
            // SAFETY: `path_fd` is an open descriptor and `st_ptr` is valid writable storage.
            let fstat_rc = unsafe { libc::fstat(path_fd, st_ptr) };
            if fstat_rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fstat` succeeded, initializing `st`.
            let st = unsafe { st.assume_init() };
            let kind = st.st_mode & libc::S_IFMT;
            let expected_kind = if is_dir { libc::S_IFDIR } else { libc::S_IFREG };
            if kind != expected_kind {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to chmod unexpected inode type",
                ));
            }
            let proc_fd_path = CString::new(format!("/proc/self/fd/{path_fd}")).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid /proc/self/fd")
            })?;
            // SAFETY: `proc_fd_path` refers directly to the verified non-symlink
            // inode pinned by `path_fd`.
            let chmod_rc = unsafe { libc::chmod(proc_fd_path.as_ptr(), mode as libc::mode_t) };
            if chmod_rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(());
        }
    }

    Err(open_err)
}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn _open_osfhandle(osfhandle: isize, flags: c_int) -> c_int;
    fn _dup2(fd1: c_int, fd2: c_int) -> c_int;
    fn _close(fd: c_int) -> c_int;
    fn _get_osfhandle(fd: c_int) -> isize;
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

/// Duplicates process `stdout` (`FD 1` on Unix, `STD_OUTPUT_HANDLE` on Windows)
/// into a private owned [`File`] for binary `"VSPC"` IPC framing and redirects
/// standard output (including CRT FD 1 on Windows) to `/dev/null` (`NUL` on
/// Windows) fail-closed so stray `LibreOffice` C++ diagnostics can never
/// corrupt the binary IPC stream.
#[allow(unsafe_code)]
pub(crate) fn claim_private_ipc_stdout() -> LokResult<File> {
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};

        // SAFETY: `fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3)` duplicates FD 1
        // into a fresh close-on-exec descriptor without modifying any Rust state.
        let dup_fd = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if dup_fd < 0 {
            return Err(LokError::Io(std::io::Error::last_os_error()));
        }

        // Wrap `dup_fd` immediately so any subsequent error closes it cleanly.
        // SAFETY: `dup_fd` is a newly created, uniquely owned open file descriptor
        // returned by `fcntl(F_DUPFD_CLOEXEC)` above.
        let file = unsafe { File::from_raw_fd(dup_fd) };

        let devnull = OpenOptions::new().write(true).open("/dev/null")?;
        let null_fd = devnull.as_raw_fd();
        loop {
            // SAFETY: Both `null_fd` (valid open `/dev/null` descriptor) and
            // `STDOUT_FILENO` are valid Unix descriptors; redirecting FD 1
            // isolates `VSPC` binary frames on `dup_fd` from C++ stdout noise.
            let dup2_rc = unsafe { libc::dup2(null_fd, libc::STDOUT_FILENO) };
            if dup2_rc >= 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LokError::Io(err));
        }

        Ok(file)
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::{FromRawHandle, IntoRawHandle};
        use windows_sys::Win32::Foundation::{
            DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE, SetStdHandle};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: `GetStdHandle(STD_OUTPUT_HANDLE)` is a pure Win32 query of
        // the process standard output handle.
        let std_out: HANDLE = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if std_out.is_null() || std_out == INVALID_HANDLE_VALUE {
            return Err(LokError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: `GetCurrentProcess` returns a pseudo-handle for the current process.
        let cur_proc: HANDLE = unsafe { GetCurrentProcess() };
        let mut dup_handle: HANDLE = ptr::null_mut();
        let dup_handle_ptr = ptr::addr_of_mut!(dup_handle);

        // SAFETY: `cur_proc` and `std_out` are valid Win32 handles, and
        // `dup_handle_ptr` is a valid writable out-pointer receiving a newly
        // owned non-inheritable duplicate handle.
        let ok = unsafe {
            DuplicateHandle(
                cur_proc,
                std_out,
                cur_proc,
                dup_handle_ptr,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 || dup_handle.is_null() || dup_handle == INVALID_HANDLE_VALUE {
            return Err(LokError::Io(std::io::Error::last_os_error()));
        }

        // Wrap `dup_handle` immediately so any failure below closes it cleanly.
        // SAFETY: `dup_handle` is a uniquely owned Win32 handle returned by
        // `DuplicateHandle` above.
        let file = unsafe { File::from_raw_handle(dup_handle) };

        let nul_file = OpenOptions::new().write(true).open("NUL")?;
        let nul_raw: HANDLE = nul_file.into_raw_handle();
        let nul_osf: isize = nul_raw as isize;

        // SAFETY: `nul_raw` is a uniquely owned Win32 write handle to `NUL`;
        // `_open_osfhandle` transfers ownership of `nul_raw` to a CRT descriptor
        // when it returns a non-negative descriptor.
        let nul_fd = unsafe { _open_osfhandle(nul_osf, 0) };
        if nul_fd < 0 {
            // SAFETY: `_open_osfhandle` failed, so ownership of `nul_raw` was not
            // transferred; reclaim it so the Win32 handle is closed cleanly.
            let _reclaimed = unsafe { File::from_raw_handle(nul_raw) };
            let err = std::io::Error::last_os_error();
            let err = if err.raw_os_error() == Some(0) {
                std::io::Error::other("Windows CRT _open_osfhandle(NUL) failed")
            } else {
                err
            };
            return Err(LokError::Io(err));
        }

        // Only duplicate & close when `_open_osfhandle` did not itself allocate
        // CRT FD 1 (e.g. if FD 1 was previously closed); if `nul_fd == 1`, CRT
        // FD 1 already owns the `NUL` handle and closing it would invalidate FD 1.
        if nul_fd != 1 {
            // SAFETY: `nul_fd` is a valid CRT descriptor for `NUL` and `1` is CRT stdout;
            // `_dup2` redirects CRT FD 1 to `NUL` and closes FD 1's old pipe handle so
            // `sofficeapp.dll` C/C++ stdout cannot corrupt `"VSPC"` binary IPC frames.
            let dup2_rc = unsafe { _dup2(nul_fd, 1) };
            // Capture any OS error BEFORE `_close(nul_fd)` can clobber errno/GetLastError.
            let dup2_err = (dup2_rc != 0).then(|| {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(0) {
                    std::io::Error::other("Windows CRT _dup2(nul_fd, 1) failed")
                } else {
                    err
                }
            });
            // SAFETY: `nul_fd` is a temporary CRT descriptor (`!= 1`) that must always be
            // closed after `_dup2` (closing its handle while CRT FD 1 retains its duplicate).
            let _ = unsafe { _close(nul_fd) };
            if let Some(err) = dup2_err {
                return Err(LokError::Io(err));
            }
        }

        // SAFETY: CRT FD 1 is open to `NUL`; `_get_osfhandle(1)` borrows the live
        // Win32 handle owned by CRT FD 1.
        let fd1_osf = unsafe { _get_osfhandle(1) };
        let fd1_handle: HANDLE = fd1_osf as HANDLE;
        if fd1_handle.is_null() || fd1_handle == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            let err = if err.raw_os_error() == Some(0) {
                std::io::Error::other("Windows CRT _get_osfhandle(1) failed")
            } else {
                err
            };
            return Err(LokError::Io(err));
        }
        // SAFETY: `fd1_handle` is the live `NUL` Win32 handle owned by CRT FD 1 for
        // process lifetime; updating `STD_OUTPUT_HANDLE` keeps Win32 and CRT stdout
        // aligned without leaking a duplicate handle.
        let set_ok = unsafe { SetStdHandle(STD_OUTPUT_HANDLE, fd1_handle) };
        if set_ok == 0 {
            return Err(LokError::Io(std::io::Error::last_os_error()));
        }

        Ok(file)
    }
}

/// Serializes process-environment initialization and one-time LOK dynamic
/// library loading so `std::env::set_var` can never race with `dlopen` /
/// `libreofficekit_hook_2` or concurrent library loads.
static LOK_INIT_LOCK: Mutex<()> = Mutex::new(());

/// Applies environment variables during single-threaded worker startup before
/// `LibreOfficeKit` loads or spawns any background threads.
///
/// - Acquires [`LOK_INIT_LOCK`] before inspecting or mutating process
///   environment variables so `var_os` can never race with `set_var`.
/// - If every requested `(key, value)` already matches `std::env::var_os(key)`
///   (e.g. inherited from `SandboxSpawnSpec::with_env`), returns `Ok(())`
///   without mutating process environment.
/// - Otherwise fails closed if `LibreOfficeKit` has already been loaded (C++
///   background threads may exist), on Linux verifies `/proc/self/status`
///   reports `Threads:\t1`, and on macOS verifies Mach `task_threads` reports
///   thread count `== 1` before invoking `std::env::set_var`.
#[allow(unsafe_code)]
pub(crate) fn apply_single_threaded_process_env(vars: &[(String, String)]) -> LokResult<()> {
    let _init_guard = LOK_INIT_LOCK.lock().map_err(|_| {
        LokError::InitializationFailed("LOK initialization lock poisoned".to_owned())
    })?;

    if all_env_vars_already_set(vars) {
        return Ok(());
    }

    if LOADED_LOK_LIBRARY.get().is_some() {
        return Err(LokError::InitializationFailed(
            "refusing to mutate process environment after LibreOfficeKit library initialization"
                .to_owned(),
        ));
    }

    #[cfg(target_os = "linux")]
    verify_linux_single_threaded()?;

    #[cfg(target_os = "macos")]
    verify_macos_single_threaded()?;

    for (key, value) in vars {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            continue;
        }
        // SAFETY: Runtime-enforced invariants immediately above guarantee:
        // (1) serialized under `LOK_INIT_LOCK`,
        // (2) `LOADED_LOK_LIBRARY` is uninitialized so no LibreOffice C++
        //     background threads have been spawned,
        // (3) on Linux `/proc/self/status` verified `Threads == 1` and on macOS
        //     Mach `task_threads` verified thread count == 1 (single-threaded
        //     process), and
        // (4) `key` is non-empty without `=`/NUL and `value` is NUL-free.
        unsafe {
            std::env::set_var(key, value);
        }
    }
    Ok(())
}

fn all_env_vars_already_set(vars: &[(String, String)]) -> bool {
    vars.iter().all(|(key, value)| {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return true;
        }
        std::env::var_os(key).is_some_and(|existing| existing == std::ffi::OsStr::new(value))
    })
}

#[cfg(target_os = "linux")]
fn verify_linux_single_threaded() -> LokResult<()> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|err| {
        LokError::InitializationFailed(format!(
            "cannot verify single-threaded startup via /proc/self/status: {err}"
        ))
    })?;
    let threads = parse_proc_status_threads(&status).ok_or_else(|| {
        LokError::InitializationFailed(
            "missing or invalid Threads field in /proc/self/status".to_owned(),
        )
    })?;
    if threads != 1 {
        return Err(LokError::InitializationFailed(format!(
            "refusing unsafe process environment mutation in multi-threaded process (Threads={threads})"
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn verify_macos_single_threaded() -> LokResult<()> {
    // `libc::mach_task_self` is marked deprecated in `libc` 0.2 in favor of `mach2`,
    // which we intentionally avoid adding as a new dependency for this single call.
    // SAFETY: `mach_task_self()` returns the calling process's Mach task send right.
    #[allow(deprecated)]
    let task = unsafe { libc::mach_task_self() };
    let mut thread_list: libc::thread_act_array_t = ptr::null_mut();
    let mut thread_count: libc::mach_msg_type_number_t = 0;
    let list_ptr = ptr::addr_of_mut!(thread_list);
    let count_ptr = ptr::addr_of_mut!(thread_count);

    // SAFETY: `task` is the current process's Mach task port and `list_ptr` /
    // `count_ptr` are valid aligned out-pointers for `task_threads`.
    let kr = unsafe { libc::task_threads(task, list_ptr, count_ptr) };
    if kr != libc::KERN_SUCCESS {
        return Err(LokError::InitializationFailed(format!(
            "cannot verify single-threaded startup via Mach task_threads (kern_return_t={kr})"
        )));
    }

    if !thread_list.is_null() {
        let count_usize = usize::try_from(thread_count).unwrap_or(0);
        for idx in 0..count_usize {
            let port_ptr = thread_list.wrapping_add(idx);
            // SAFETY: `task_threads` populated `thread_list` with `count_usize`
            // contiguous `thread_act_t` send rights in `[0, count_usize)`.
            let thread_port = unsafe { ptr::read(port_ptr) };
            // SAFETY: `thread_port` is a valid Mach thread send right allocated
            // by `task_threads` for `task` that must be deallocated once.
            let _ = unsafe { mach_port_deallocate(task, thread_port) };
        }
        if let Some(byte_size) = count_usize.checked_mul(size_of::<libc::thread_act_t>())
            && byte_size > 0
        {
            let addr: libc::vm_address_t = thread_list.addr();
            let size: libc::vm_size_t = byte_size;
            // SAFETY: `thread_list` is a Mach VM allocation of `size` bytes
            // returned by `task_threads` in `task`'s address space.
            let _ = unsafe { libc::vm_deallocate(task, addr, size) };
        }
    }

    if thread_count != 1 {
        return Err(LokError::InitializationFailed(format!(
            "refusing unsafe process environment mutation in multi-threaded process (Threads={thread_count})"
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_threads(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

// --- Process-Lifetime Dynamic Library Loader (Never dlclosed) ---

struct LoadedLokLibrary {
    program_dir: PathBuf,
    hook_2: LokHook2Fn,
    #[cfg(any(target_os = "macos", windows))]
    preinit_2: Option<LokPreinit2Fn>,
    #[cfg(any(target_os = "macos", windows))]
    process_events_to_idle: Option<ProcessEventsToIdleFn>,
    #[cfg(any(target_os = "macos", windows))]
    reschedule: Option<RescheduleFn>,
    /// Process-lifetime OS dynamic library handle (`dlopen` / `LoadLibraryExW`).
    /// Intentionally never unloaded (`LibreOfficeKitInit.h` requirement).
    _handle: usize,
}

static LOADED_LOK_LIBRARY: OnceLock<LoadedLokLibrary> = OnceLock::new();

fn verify_loaded_program_dir<'a>(
    existing: &'a LoadedLokLibrary,
    program_dir: &Path,
) -> LokResult<&'a LoadedLokLibrary> {
    if existing.program_dir != program_dir {
        return Err(LokError::LibraryLoad(format!(
            "LibreOfficeKit dynamic library already loaded from {}, cannot reload from {}",
            existing.program_dir.display(),
            program_dir.display()
        )));
    }
    Ok(existing)
}

fn load_or_get_lok_library(program_dir: &Path) -> LokResult<&'static LoadedLokLibrary> {
    if let Some(existing) = LOADED_LOK_LIBRARY.get() {
        return verify_loaded_program_dir(existing, program_dir);
    }

    let _init_guard = LOK_INIT_LOCK.lock().map_err(|_| {
        LokError::InitializationFailed("LOK initialization lock poisoned".to_owned())
    })?;

    if let Some(existing) = LOADED_LOK_LIBRARY.get() {
        return verify_loaded_program_dir(existing, program_dir);
    }

    let loaded = load_lok_library_once(program_dir)?;
    let _ = LOADED_LOK_LIBRARY.set(loaded);
    let existing = LOADED_LOK_LIBRARY.get().ok_or_else(|| {
        LokError::LibraryLoad("failed to cache loaded LibreOfficeKit handle".to_owned())
    })?;
    verify_loaded_program_dir(existing, program_dir)
}

fn select_library_candidate(program_dir: &Path) -> LokResult<PathBuf> {
    let lib_path = validate_libreoffice_program_dir(program_dir)?;
    validate_safe_absolute_dir_path(&lib_path)?;
    Ok(lib_path)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn load_lok_library_once(program_dir: &Path) -> LokResult<LoadedLokLibrary> {
    let lib_path = select_library_candidate(program_dir)?;
    validate_safe_absolute_dir_path(&lib_path)?;
    let path_str = lib_path.to_str().ok_or_else(|| {
        LokError::InvalidPath("LibreOfficeKit library path must be valid UTF-8".to_owned())
    })?;
    let c_path = CString::new(path_str).map_err(|_| {
        LokError::InvalidPath("LibreOfficeKit library path contains interior NUL".to_owned())
    })?;

    // SAFETY: `c_path` is a valid NUL-terminated path to the verified shared
    // library; `RTLD_LAZY` matches upstream `LibreOfficeKitInit.h`.
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY) };
    if handle.is_null() {
        let detail = last_dlerror_string();
        return Err(LokError::LibraryLoad(format!(
            "dlopen({}) failed: {detail}",
            lib_path.display()
        )));
    }

    let Some(hook_2) = lookup_unix_hook2(handle) else {
        return Err(LokError::LibraryLoad(format!(
            "{} does not export mandatory libreofficekit_hook_2 symbol",
            lib_path.display()
        )));
    };
    #[cfg(target_os = "macos")]
    let preinit_2 = lookup_macos_preinit2(handle);
    #[cfg(target_os = "macos")]
    let process_events_to_idle = lookup_macos_process_events_to_idle(handle);
    #[cfg(target_os = "macos")]
    let reschedule = lookup_macos_reschedule(handle);

    Ok(LoadedLokLibrary {
        program_dir: program_dir.to_path_buf(),
        hook_2,
        #[cfg(target_os = "macos")]
        preinit_2,
        #[cfg(target_os = "macos")]
        process_events_to_idle,
        #[cfg(target_os = "macos")]
        reschedule,
        _handle: handle as usize,
    })
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn lookup_macos_preinit2(handle: *mut c_void) -> Option<LokPreinit2Fn> {
    let sym_name = c"lok_preinit_2";
    // SAFETY: `handle` is a live `dlopen` handle and `sym_name` is a valid
    // static NUL-terminated C symbol name.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: POSIX `dlsym` returns the function address for `lok_preinit_2`,
    // whose C ABI signature matches `LokPreinit2Fn`.
    let func: LokPreinit2Fn = unsafe { core::mem::transmute::<*mut c_void, LokPreinit2Fn>(sym) };
    Some(func)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn lookup_macos_process_events_to_idle(handle: *mut c_void) -> Option<ProcessEventsToIdleFn> {
    let sym_name = c"_ZN9Scheduler19ProcessEventsToIdleEv";
    // SAFETY: `handle` is a live `dlopen` handle and `sym_name` is a valid
    // static NUL-terminated symbol name for `Scheduler::ProcessEventsToIdle()`.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: `Scheduler::ProcessEventsToIdle()` is a static `void()` function
    // with zero parameters and no return value, matching `ProcessEventsToIdleFn`.
    let func: ProcessEventsToIdleFn =
        unsafe { core::mem::transmute::<*mut c_void, ProcessEventsToIdleFn>(sym) };
    Some(func)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn lookup_macos_reschedule(handle: *mut c_void) -> Option<RescheduleFn> {
    let sym_name = c"_ZN11Application10RescheduleEb";
    // SAFETY: `handle` is a live `dlopen` handle and `sym_name` is a valid
    // static NUL-terminated symbol name for `Application::Reschedule(bool)`.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: `Application::Reschedule(bool)` is a static `void(bool)` function
    // matching `RescheduleFn`.
    let func: RescheduleFn = unsafe { core::mem::transmute::<*mut c_void, RescheduleFn>(sym) };
    Some(func)
}

/// Exits the `veil-lok-worker` process immediately after Rust teardown on macOS
/// to bypass `libmergedlo.dylib`'s C++ `atexit` destructors (which SIGSEGV after
/// `lok_preinit_2` initialization when `lo_startmain` was never spawned).
///
/// Must only be invoked AFTER `WorkerLoop`, `RealLokEngine`, `EphemeralLokWorkspace`,
/// and all IPC pipes have been deterministically flushed and dropped.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(crate) fn exit_cleanly_after_lok_shutdown(status: i32) -> ! {
    // SAFETY: All Rust destructors (`LokDocument`, `EphemeralLokWorkspace`, and
    // IPC pipe flush/close) have already completed before calling `_exit`.
    unsafe { libc::_exit(status) }
}

/// Synchronously pumps `LibreOffice`'s VCL `Scheduler` / `PostUserEvent` queue
/// on the macOS main thread.
///
/// Because macOS initializes `LibreOfficeKit` via `lok_preinit_2` on the main
/// thread (avoiding `AppKit`'s background-thread `NSWindow` crash), there is no
/// background `lo_startmain` VCL thread running `Application::Execute()`. Calling
/// `Scheduler::ProcessEventsToIdle()` (with fallback to `Application::Reschedule(true)`)
/// deterministically executes queued `postKeyEvent`, `postMouseEvent`,
/// `postUnoCommand`, layout, and callback flush jobs before returning.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(crate) fn pump_macos_vcl_events() {
    let Some(lib) = LOADED_LOK_LIBRARY.get() else {
        return;
    };
    if let Some(process_idle) = lib.process_events_to_idle {
        // SAFETY: `process_idle` is `Scheduler::ProcessEventsToIdle()` loaded
        // from the active process-lifetime `libmergedlo.dylib`, invoked on the
        // main thread after `lok_preinit_2` initialized VCL.
        unsafe { process_idle() };
    } else if let Some(reschedule) = lib.reschedule {
        // SAFETY: `reschedule` is `Application::Reschedule(bool)` loaded from
        // the active process-lifetime `libmergedlo.dylib`, invoked on the main
        // thread after `lok_preinit_2` initialized VCL.
        unsafe { reschedule(true) };
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn lookup_unix_hook2(handle: *mut c_void) -> Option<LokHook2Fn> {
    let sym_name = c"libreofficekit_hook_2";
    // SAFETY: `handle` is a live `dlopen` handle and `sym_name` is a valid
    // static NUL-terminated C symbol name.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: POSIX `dlsym` returns the function address for
    // `libreofficekit_hook_2`, whose C ABI signature matches `LokHook2Fn`.
    let func: LokHook2Fn = unsafe { core::mem::transmute::<*mut c_void, LokHook2Fn>(sym) };
    Some(func)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn last_dlerror_string() -> String {
    // SAFETY: `dlerror()` returns either NULL or a NUL-terminated error string
    // owned by the dynamic linker for the calling thread.
    let err_ptr = unsafe { libc::dlerror() };
    if err_ptr.is_null() {
        return "unknown dynamic loader error".to_owned();
    }
    // SAFETY: `err_ptr` was checked non-null and points to a valid NUL-terminated
    // C string returned by `dlerror()`.
    let cstr = unsafe { CStr::from_ptr(err_ptr) };
    cstr.to_string_lossy().into_owned()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn load_lok_library_once(program_dir: &Path) -> LokResult<LoadedLokLibrary> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LoadLibraryExW,
    };

    let lib_path = select_library_candidate(program_dir)?;
    validate_safe_absolute_dir_path(&lib_path)?;
    let mut wide: Vec<u16> = lib_path.as_os_str().encode_wide().collect();
    wide.push(0);

    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 absolute non-UNC local DLL
    // path, and `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`
    // resolves sibling LibreOffice DLLs securely without CWD DLL hijacking.
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), flags) };
    if module.is_null() {
        // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
        let code = unsafe { GetLastError() };
        return Err(LokError::LibraryLoad(format!(
            "LoadLibraryExW({}) failed with Win32 error {code}",
            lib_path.display()
        )));
    }

    let Some(hook_2) = lookup_windows_hook2(module) else {
        return Err(LokError::LibraryLoad(format!(
            "{} does not export mandatory libreofficekit_hook_2 symbol",
            lib_path.display()
        )));
    };
    let preinit_2 = lookup_windows_preinit2(module);
    let process_events_to_idle = lookup_windows_process_events_to_idle(module);
    let reschedule = lookup_windows_reschedule(module);

    Ok(LoadedLokLibrary {
        program_dir: program_dir.to_path_buf(),
        hook_2,
        preinit_2,
        process_events_to_idle,
        reschedule,
        _handle: module as usize,
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_windows_preinit2(module: *mut c_void) -> Option<LokPreinit2Fn> {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let sym_name = b"lok_preinit_2\0";
    // SAFETY: `module` is a live `HMODULE` from `LoadLibraryExW` and `sym_name`
    // is a NUL-terminated ASCII export name.
    let proc = unsafe { GetProcAddress(module, sym_name.as_ptr()) }?;
    // SAFETY: `GetProcAddress` returned the `lok_preinit_2` entry point whose C
    // ABI signature matches `LokPreinit2Fn`.
    let func: LokPreinit2Fn = unsafe {
        core::mem::transmute::<unsafe extern "system" fn() -> isize, LokPreinit2Fn>(proc)
    };
    Some(func)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_windows_process_events_to_idle(module: *mut c_void) -> Option<ProcessEventsToIdleFn> {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let sym_name = b"?ProcessEventsToIdle@Scheduler@@SAXXZ\0";
    // SAFETY: `module` is a live `HMODULE` from `LoadLibraryExW` and `sym_name`
    // is the MSVC export name for `Scheduler::ProcessEventsToIdle()`.
    let proc = unsafe { GetProcAddress(module, sym_name.as_ptr()) }?;
    // SAFETY: `Scheduler::ProcessEventsToIdle()` is a static `void()` function
    // matching `ProcessEventsToIdleFn`.
    let func: ProcessEventsToIdleFn = unsafe {
        core::mem::transmute::<unsafe extern "system" fn() -> isize, ProcessEventsToIdleFn>(proc)
    };
    Some(func)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_windows_reschedule(module: *mut c_void) -> Option<RescheduleFn> {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let sym_name = b"?Reschedule@Application@@SA_N_N@Z\0";
    // SAFETY: `module` is a live `HMODULE` from `LoadLibraryExW` and `sym_name`
    // is the MSVC export name for `Application::Reschedule(bool)`.
    let proc = unsafe { GetProcAddress(module, sym_name.as_ptr()) }?;
    // SAFETY: `Application::Reschedule(bool)` is a static `bool(bool)` function
    // matching `RescheduleFn`.
    let func: RescheduleFn =
        unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, RescheduleFn>(proc) };
    Some(func)
}

/// Synchronously pumps `LibreOffice`'s VCL `Scheduler` / `PostUserEvent` queue
/// and Win32 window messages on the Windows main thread when `lok_preinit_2`
/// initialized VCL inline.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn pump_windows_vcl_events() {
    let Some(lib) = LOADED_LOK_LIBRARY.get() else {
        return;
    };
    if let Some(reschedule) = lib.reschedule {
        // SAFETY: `reschedule` is `Application::Reschedule(bool)` loaded from
        // the active process-lifetime `mergedlo.dll`, invoked on the main
        // thread after `lok_preinit_2` initialized VCL.
        let _ = unsafe { reschedule(true) };
    }
    if let Some(process_idle) = lib.process_events_to_idle {
        // SAFETY: `process_idle` is `Scheduler::ProcessEventsToIdle()` loaded
        // from the active process-lifetime `mergedlo.dll`, invoked on the main
        // thread after `lok_preinit_2` initialized VCL.
        unsafe { process_idle() };
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lookup_windows_hook2(module: *mut c_void) -> Option<LokHook2Fn> {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let sym_name = b"libreofficekit_hook_2\0";
    // SAFETY: `module` is a live `HMODULE` from `LoadLibraryExW` and `sym_name`
    // is a NUL-terminated ASCII export name.
    let proc = unsafe { GetProcAddress(module, sym_name.as_ptr()) }?;
    // SAFETY: `GetProcAddress` returned the non-null export pointer for
    // `libreofficekit_hook_2`, whose C ABI signature matches `LokHook2Fn`.
    let func: LokHook2Fn =
        unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, LokHook2Fn>(proc) };
    Some(func)
}

// --- Raw-Pointer Vtable Slot Readers (Bounds-Checked by n_size) ---

#[allow(unsafe_code)]
fn read_kit_vtable_header(
    p_kit: *mut LibreOfficeKit,
) -> LokResult<(*mut LibreOfficeKitClass, usize)> {
    if p_kit.is_null() {
        return Err(LokError::EngineFailure(
            "null LibreOfficeKit handle".to_owned(),
        ));
    }
    // `p_class` is at offset 0 of `#[repr(C)] struct LibreOfficeKit`.
    let p_class_ptr = p_kit.cast::<*mut LibreOfficeKitClass>();
    // SAFETY: `p_kit` was checked non-null and points to a live `LibreOfficeKit`
    // handle allocated by `libreofficekit_hook_2`.
    let p_class = unsafe { ptr::read(p_class_ptr) };
    if p_class.is_null() {
        return Err(LokError::EngineFailure(
            "null LibreOfficeKitClass vtable pointer".to_owned(),
        ));
    }
    let n_size_ptr = p_class.cast::<usize>();
    // SAFETY: `p_class` was checked non-null and offset 0 of every
    // `LibreOfficeKitClass` ABI version is `size_t nSize`.
    let n_size = unsafe { ptr::read(n_size_ptr) };
    if n_size < size_of::<usize>() {
        return Err(LokError::UnsupportedApi("LibreOfficeKitClass::n_size"));
    }
    Ok((p_class, n_size))
}

#[allow(unsafe_code)]
fn read_doc_vtable_header(
    p_doc: *mut LibreOfficeKitDocument,
) -> LokResult<(*mut LibreOfficeKitDocumentClass, usize)> {
    if p_doc.is_null() {
        return Err(LokError::EngineFailure(
            "null LibreOfficeKitDocument handle".to_owned(),
        ));
    }
    // `p_class` is at offset 0 of `#[repr(C)] struct LibreOfficeKitDocument`.
    let p_class_ptr = p_doc.cast::<*mut LibreOfficeKitDocumentClass>();
    // SAFETY: `p_doc` was checked non-null and points to a live
    // `LibreOfficeKitDocument` handle allocated by `documentLoad*`.
    let p_class = unsafe { ptr::read(p_class_ptr) };
    if p_class.is_null() {
        return Err(LokError::EngineFailure(
            "null LibreOfficeKitDocumentClass vtable pointer".to_owned(),
        ));
    }
    let n_size_ptr = p_class.cast::<usize>();
    // SAFETY: `p_class` was checked non-null and offset 0 of every
    // `LibreOfficeKitDocumentClass` ABI version is `size_t nSize`.
    let n_size = unsafe { ptr::read(n_size_ptr) };
    if n_size < size_of::<usize>() {
        return Err(LokError::UnsupportedApi(
            "LibreOfficeKitDocumentClass::n_size",
        ));
    }
    Ok((p_class, n_size))
}

#[allow(unsafe_code)]
fn read_vtable_slot<T: Copy>(
    p_class: *const u8,
    n_size: usize,
    offset: usize,
    api_name: &'static str,
) -> LokResult<T> {
    let end = offset
        .checked_add(size_of::<T>())
        .ok_or(LokError::UnsupportedApi(api_name))?;
    if n_size < end {
        return Err(LokError::UnsupportedApi(api_name));
    }
    let slot_ptr = p_class.wrapping_add(offset).cast::<T>();
    // SAFETY: `p_class` is a valid non-null LOK vtable pointer whose advertised
    // `n_size` covers `[offset, offset + size_of::<T>())`, and `offset` comes
    // from `core::mem::offset_of!` on the matching `#[repr(C)]` vtable layout.
    let val = unsafe { ptr::read(slot_ptr) };
    Ok(val)
}

fn read_vtable_opt_slot<V, F: Copy>(
    p_class: *const V,
    n_size: usize,
    offset: usize,
    _field_ty_hint: fn(&V) -> &Option<F>,
    api_name: &'static str,
) -> LokResult<F> {
    let slot: Option<F> = read_vtable_slot(p_class.cast::<u8>(), n_size, offset, api_name)?;
    slot.ok_or(LokError::UnsupportedApi(api_name))
}

macro_rules! load_kit_fn {
    ($p_kit:expr, $field:ident, $name:literal) => {
        read_kit_vtable_header($p_kit).and_then(|(p_class, n_size)| {
            read_vtable_opt_slot(
                p_class.cast_const(),
                n_size,
                offset_of!(LibreOfficeKitClass, $field),
                |v: &LibreOfficeKitClass| &v.$field,
                $name,
            )
        })
    };
}

macro_rules! load_doc_fn {
    ($p_doc:expr, $field:ident, $name:literal) => {
        read_doc_vtable_header($p_doc).and_then(|(p_class, n_size)| {
            read_vtable_opt_slot(
                p_class.cast_const(),
                n_size,
                offset_of!(LibreOfficeKitDocumentClass, $field),
                |v: &LibreOfficeKitDocumentClass| &v.$field,
                $name,
            )
        })
    };
}

// --- Callback Queue & Panic-Safe C Trampoline ---

/// Raw `LibreOfficeKit` callback event captured across the C ABI.
pub(crate) struct RawLokCallback {
    pub(crate) n_type: c_int,
    pub(crate) payload: Zeroizing<String>,
}

impl fmt::Debug for RawLokCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawLokCallback")
            .field("n_type", &self.n_type)
            .field("payload_len", &self.payload.len())
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

struct CallbackQueueState {
    events: VecDeque<RawLokCallback>,
    barrier_ack_seq: u64,
    event_seq: u64,
    barrier_unsupported: bool,
}

pub(crate) struct CallbackQueue {
    state: Mutex<CallbackQueueState>,
    uno_result_cv: Condvar,
}

fn is_barrier_uno_command_result(payload: &str) -> bool {
    // LibreOffice emits JSON such as `{"commandName": ".uno:ModifiedStatus", ...}`.
    // `.uno:ModifiedStatus` is NOT in `uno_guard::ALLOWED_UNO_COMMANDS`, so no
    // client-supplied UNO command can emit a competing completion payload.
    payload.contains("\".uno:ModifiedStatus\"")
}

impl CallbackQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(CallbackQueueState {
                events: VecDeque::new(),
                barrier_ack_seq: 0,
                event_seq: 0,
                barrier_unsupported: false,
            }),
            uno_result_cv: Condvar::new(),
        }
    }

    fn push(&self, event: RawLokCallback) {
        let is_barrier_ack = event.n_type == LOK_CALLBACK_UNO_COMMAND_RESULT
            && is_barrier_uno_command_result(event.payload.as_str());
        if let Ok(mut guard) = self.state.lock() {
            if is_barrier_ack {
                guard.barrier_ack_seq = guard.barrier_ack_seq.saturating_add(1);
                guard.barrier_unsupported = false;
            } else {
                if guard.events.len() >= MAX_QUEUED_CALLBACKS {
                    let _ = guard.events.pop_front();
                }
                guard.events.push_back(event);
                guard.event_seq = guard.event_seq.saturating_add(1);
            }
        }
        self.uno_result_cv.notify_all();
    }

    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    fn barrier_ack_seq(&self) -> u64 {
        match self.state.lock() {
            Ok(guard) => guard.barrier_ack_seq,
            Err(poisoned) => poisoned.into_inner().barrier_ack_seq,
        }
    }

    fn event_seq(&self) -> u64 {
        match self.state.lock() {
            Ok(guard) => guard.event_seq,
            Err(poisoned) => poisoned.into_inner().event_seq,
        }
    }

    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    fn is_barrier_unsupported(&self) -> bool {
        match self.state.lock() {
            Ok(guard) => guard.barrier_unsupported,
            Err(poisoned) => poisoned.into_inner().barrier_unsupported,
        }
    }

    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    fn mark_barrier_unsupported(&self) {
        match self.state.lock() {
            Ok(mut guard) => guard.barrier_unsupported = true,
            Err(poisoned) => poisoned.into_inner().barrier_unsupported = true,
        }
    }

    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    fn wait_for_barrier_ack(&self, prev_seq: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while guard.barrier_ack_seq <= prev_seq {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            guard = match self.uno_result_cv.wait_timeout(guard, remaining) {
                Ok((g, wait_res)) => {
                    if g.barrier_ack_seq > prev_seq {
                        return true;
                    }
                    if wait_res.timed_out() {
                        return false;
                    }
                    g
                }
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        true
    }

    /// Waits briefly for asynchronous `LibreOffice` VCL callbacks to arrive and
    /// settle when the active `LibreOffice` build does not emit
    /// `LOK_CALLBACK_UNO_COMMAND_RESULT` for `.uno:ModifiedStatus`.
    #[cfg_attr(any(target_os = "macos", windows), allow(dead_code))]
    fn wait_for_events_to_settle(
        &self,
        since_event_seq: u64,
        initial_wait: Duration,
        quiet_window: Duration,
        max_total: Duration,
    ) {
        let start = Instant::now();
        let hard_deadline = start + max_total;
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        // Phase 1: wait up to `initial_wait` for at least one callback to arrive.
        let initial_deadline = (start + initial_wait).min(hard_deadline);
        while guard.event_seq <= since_event_seq {
            let Some(remaining) = initial_deadline.checked_duration_since(Instant::now()) else {
                return;
            };
            if remaining.is_zero() {
                return;
            }
            guard = match self.uno_result_cv.wait_timeout(guard, remaining) {
                Ok((g, wait_res)) => {
                    if g.event_seq > since_event_seq {
                        g
                    } else if wait_res.timed_out() {
                        return;
                    } else {
                        g
                    }
                }
                Err(poisoned) => poisoned.into_inner().0,
            };
        }

        // Phase 2: once callbacks start arriving, wait for a short quiet window
        // so sibling callbacks (e.g. `InvalidateTiles` + `InvalidateVisibleCursor`)
        // are coalesced cleanly without stalling interactive typing.
        loop {
            let observed_seq = guard.event_seq;
            let now = Instant::now();
            let Some(until_hard) = hard_deadline.checked_duration_since(now) else {
                return;
            };
            if until_hard.is_zero() {
                return;
            }
            let wait_for = quiet_window.min(until_hard);
            guard = match self.uno_result_cv.wait_timeout(guard, wait_for) {
                Ok((g, wait_res)) => {
                    if g.event_seq == observed_seq && wait_res.timed_out() {
                        return;
                    }
                    g
                }
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    pub(crate) fn drain(&self) -> Vec<RawLokCallback> {
        match self.state.lock() {
            Ok(mut guard) => guard.events.drain(..).collect(),
            Err(poisoned) => poisoned.into_inner().events.drain(..).collect(),
        }
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn lok_callback_trampoline(
    n_type: c_int,
    p_payload: *const c_char,
    p_data: *mut c_void,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if p_data.is_null() {
            return;
        }
        let payload_str = if p_payload.is_null() {
            String::new()
        } else {
            copy_c_string_capped(p_payload, MAX_CALLBACK_PAYLOAD_BYTES)
        };

        let queue_ptr = p_data.cast::<CallbackQueue>();
        // SAFETY: `p_data` was produced by `Arc::into_raw` on a `CallbackQueue`
        // that remains alive until after `registerCallback(None, null)` and
        // `destroy()` complete during `LokDocument::drop`.
        let queue_ref: &CallbackQueue = unsafe { &*queue_ptr };
        queue_ref.push(RawLokCallback {
            n_type,
            payload: Zeroizing::new(payload_str),
        });
    }));
}

// --- Safe Rust Wrappers Exposed to `engine.rs` ---

/// Safe wrapper over a live `LibreOfficeKit*` instance handle.
pub(crate) struct LokInstance {
    raw: *mut LibreOfficeKit,
}

impl fmt::Debug for LokInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokInstance")
            .field("initialized", &(!self.raw.is_null()))
            .finish()
    }
}

// SAFETY: `RealLokEngine` serializes all access to `LokInstance` behind a
// single `Mutex`; raw pointer is never shared concurrently across threads.
#[allow(unsafe_code)]
unsafe impl Send for LokInstance {}

// SAFETY: `LokInstance` is crate-private (`mod ffi`) and only ever stored inside
// `RealLokEngine`'s `Mutex<OrderedRealLokState>`. `LokDocument` holds an
// `Arc<LokInstance>` strictly to enforce drop ordering (document before kit);
// all FFI calls remain serialized under that single `Mutex`.
#[allow(unsafe_code)]
unsafe impl Sync for LokInstance {}

#[allow(unsafe_code)]
fn init_lok_handle(
    lib: &LoadedLokLibrary,
    c_prog: &CString,
    c_profile: &CString,
) -> LokResult<*mut LibreOfficeKit> {
    #[cfg(any(target_os = "macos", windows))]
    if let Some(preinit2) = lib.preinit_2 {
        let mut raw: *mut LibreOfficeKit = ptr::null_mut();
        // SAFETY: `c_prog` and `c_profile` are valid NUL-terminated C strings,
        // `raw` is a valid aligned out-pointer, and `preinit2` is the verified
        // `lok_preinit_2` entry point invoked on the main thread.
        let rc = unsafe { preinit2(c_prog.as_ptr(), c_profile.as_ptr(), &raw mut raw) };
        if rc != 0 || raw.is_null() {
            return Err(LokError::InitializationFailed(format!(
                "lok_preinit_2 failed (rc={rc}, kit_null={})",
                raw.is_null()
            )));
        }
        return Ok(raw);
    }

    let hook2 = lib.hook_2;
    // SAFETY: `c_prog` and `c_profile` are valid NUL-terminated C strings
    // and `hook2` is the verified `libreofficekit_hook_2` entry point.
    let raw = unsafe { hook2(c_prog.as_ptr(), c_profile.as_ptr()) };
    if raw.is_null() {
        return Err(LokError::InitializationFailed(
            "libreofficekit_hook_2 returned NULL".to_owned(),
        ));
    }
    Ok(raw)
}

impl LokInstance {
    /// Dynamically loads `LibreOfficeKit` from `program_dir` and initializes an
    /// instance bound to the mandatory ephemeral `user_profile_url`.
    #[allow(unsafe_code)]
    pub(crate) fn init(program_dir: &Path, user_profile_url: &str) -> LokResult<Self> {
        if user_profile_url.trim().is_empty() {
            return Err(LokError::InvalidPath(
                "user_profile_url must be non-empty; refusing host profile initialization"
                    .to_owned(),
            ));
        }

        let lib = load_or_get_lok_library(program_dir)?;
        let prog_str = program_dir.to_str().ok_or_else(|| {
            LokError::InvalidPath("LibreOffice program directory must be valid UTF-8".to_owned())
        })?;
        let c_prog = CString::new(prog_str).map_err(|_| {
            LokError::InvalidPath("LibreOffice program path contains NUL".to_owned())
        })?;
        let c_profile = CString::new(user_profile_url)
            .map_err(|_| LokError::InvalidPath("user_profile_url contains NUL byte".to_owned()))?;

        // Security invariant: ALWAYS invoke `lok_preinit_2` / `libreofficekit_hook_2`
        // with a non-empty ephemeral `user_profile_url` (never `libreofficekit_hook`
        // or NULL profile URL, which would write into host `$HOME`).
        //
        // On macOS, `libreofficekit_hook_2` spawns `lo_startmain` on a background
        // pthread, which crashes AppKit (`NSWindow should only be instantiated on
        // the main thread!`) when `AquaSalInstance` initializes VCL. Calling
        // `lok_preinit_2` initializes VCL synchronously on the calling main thread
        // and returns the live `LibreOfficeKit*` handle without spawning a background
        // VCL thread.
        let raw = init_lok_handle(lib, &c_prog, &c_profile)?;

        let instance = Self { raw };
        // Enable part index in `LOK_CALLBACK_INVALIDATE_TILES` payloads; never
        // set password callback bits that block headless loads.
        let _ = instance.set_optional_features(LOK_FEATURE_PART_IN_INVALIDATION_CALLBACK);
        Ok(instance)
    }

    #[allow(unsafe_code)]
    fn set_optional_features(&self, features: c_ulonglong) -> LokResult<()> {
        let f = load_kit_fn!(self.raw, set_optional_features, "setOptionalFeatures")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKit*` and `f` was bounds-checked
        // against `n_size` and non-null.
        unsafe { f(self.raw, features) };
        Ok(())
    }

    /// Reads and frees the last `LibreOfficeKit` error string (if any).
    #[allow(unsafe_code)]
    pub(crate) fn last_error(&self) -> Option<String> {
        let get_err = load_kit_fn!(self.raw, get_error, "getError").ok()?;
        // SAFETY: `self.raw` is a live `LibreOfficeKit*` and `get_err` was
        // verified present in the vtable.
        let err_ptr = unsafe { get_err(self.raw) };
        if err_ptr.is_null() {
            return None;
        }
        let text = copy_c_string_capped(err_ptr, 4096);
        self.free_lok_string(err_ptr);
        Some(text)
    }

    #[allow(unsafe_code)]
    pub(crate) fn free_lok_string(&self, ptr_to_free: *mut c_char) {
        if ptr_to_free.is_null() || self.raw.is_null() {
            return;
        }
        if let Ok(free_fn) = load_kit_fn!(self.raw, free_error, "freeError") {
            // SAFETY: `ptr_to_free` was allocated by LibreOfficeKit's CRT and
            // `free_fn` is `kit->pClass->freeError`, guaranteeing CRT heap match.
            unsafe { free_fn(ptr_to_free) };
        }
    }

    /// Loads a document from a validated `file://` URI using `documentLoadWithOptions`
    /// (falling back to `documentLoad` if options slot is absent).
    ///
    /// Takes `self: &Arc<Self>` so the returned [`LokDocument`] retains a strong
    /// [`Arc<LokInstance>`], structurally guaranteeing `LibreOfficeKit*` outlives
    /// every document handle and every `freeError` deallocation.
    #[allow(unsafe_code)]
    pub(crate) fn load_document(self: &Arc<Self>, file_uri: &str) -> LokResult<LokDocument> {
        let c_uri = CString::new(file_uri)
            .map_err(|_| LokError::InvalidPath("document file URI contains NUL".to_owned()))?;

        let raw_doc = if let Ok(load_opts) = load_kit_fn!(
            self.raw,
            document_load_with_options,
            "documentLoadWithOptions"
        ) {
            let batch_opts = c"Batch=true";
            // SAFETY: `self.raw` is a live `LibreOfficeKit*`, and both `c_uri` and
            // `batch_opts` (`"Batch=true"`, which suppresses blocking headless modal
            // repair dialogs such as `LOK_CALLBACK_JSDIALOG`) are valid NUL-terminated
            // C strings for the duration of the FFI call.
            unsafe { load_opts(self.raw, c_uri.as_ptr(), batch_opts.as_ptr()) }
        } else {
            let load_basic = load_kit_fn!(self.raw, document_load, "documentLoad")?;
            // SAFETY: `self.raw` is a live `LibreOfficeKit*` and `c_uri` is a
            // valid NUL-terminated C string.
            unsafe { load_basic(self.raw, c_uri.as_ptr()) }
        };

        if raw_doc.is_null() {
            let detail = self
                .last_error()
                .unwrap_or_else(|| "documentLoad returned NULL".to_owned());
            return Err(LokError::EngineFailure(detail));
        }

        let queue = Arc::new(CallbackQueue::new());
        let mut doc = LokDocument {
            raw: raw_doc,
            instance: Arc::clone(self),
            callback_queue: Arc::clone(&queue),
            callback_raw_ptr: ptr::null(),
        };

        doc.initialize_for_rendering();
        #[cfg(windows)]
        doc.activate_current_view();
        doc.register_callback_queue(queue)?;
        #[cfg(target_os = "macos")]
        pump_macos_vcl_events();
        #[cfg(windows)]
        pump_windows_vcl_events();
        Ok(doc)
    }
}

impl Drop for LokInstance {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.raw.is_null() {
            return;
        }
        // On macOS, `lok_preinit_2` initializes VCL on the main thread without
        // spawning `lo_startmain`. Calling `LibreOfficeKit::destroy()` invokes
        // `DeInitVCL()` while AppKit / `libmergedlo.dylib` static destructors
        // still reference VCL state at process exit, causing a post-exit
        // SIGSEGV. All `LokDocument` handles have already been destroyed and
        // unregistered before `LokInstance::drop`, and `veil-lok-worker` exits
        // immediately after `Shutdown` cleans up the ephemeral workspace.
        #[cfg(not(target_os = "macos"))]
        if let Ok(destroy_fn) = load_kit_fn!(self.raw, destroy, "LibreOfficeKit::destroy") {
            // SAFETY: `self.raw` is a live `LibreOfficeKit*` being destroyed
            // exactly once on drop after all child `LokDocument`s have dropped.
            unsafe { destroy_fn(self.raw) };
        }
        self.raw = ptr::null_mut();
    }
}

/// Safe wrapper over a live `LibreOfficeKitDocument*` handle with panic-safe
/// callback queue ownership and structural `Arc<LokInstance>` lifetime retention.
pub(crate) struct LokDocument {
    raw: *mut LibreOfficeKitDocument,
    instance: Arc<LokInstance>,
    callback_queue: Arc<CallbackQueue>,
    callback_raw_ptr: *const CallbackQueue,
}

impl fmt::Debug for LokDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokDocument")
            .field("open", &(!self.raw.is_null()))
            .finish_non_exhaustive()
    }
}

// SAFETY: `RealLokEngine` serializes all access to `LokDocument` behind a single
// `Mutex`, and `LokDocument` retains `Arc<LokInstance>` so `LokDocument::drop`
// always completes before `LokInstance::drop`.
#[allow(unsafe_code)]
unsafe impl Send for LokDocument {}

impl LokDocument {
    #[allow(unsafe_code)]
    fn initialize_for_rendering(&self) {
        if let Ok(init_fn) =
            load_doc_fn!(self.raw, initialize_for_rendering, "initializeForRendering")
        {
            let empty_json = c"{}";
            // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*` and
            // `empty_json` is a valid static NUL-terminated JSON string.
            unsafe { init_fn(self.raw, empty_json.as_ptr()) };
        }
    }

    /// On Windows headless VCL, `xDesktop->getActiveFrame()` remains NULL after
    /// `documentLoadWithOptions`, and `SfxLokHelper::setView(orig)` early-returns
    /// when `pViewShell == SfxViewShell::Current()`. Bouncing through a temporary
    /// view forces `SfxLokHelper::setView(orig)` to execute `MakeActive_Impl` and
    /// `xDesktop->setActiveFrame(xFrame)` so `postUnoCommand` dispatches properly.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn activate_current_view(&self) {
        if let (Ok(get_view), Ok(create_view), Ok(set_view), Ok(destroy_view)) = (
            load_doc_fn!(self.raw, get_view, "getView"),
            load_doc_fn!(self.raw, create_view, "createView"),
            load_doc_fn!(self.raw, set_view, "setView"),
            load_doc_fn!(self.raw, destroy_view, "destroyView"),
        ) {
            // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*` and `getView`
            // was bounds-checked against `n_size`.
            let orig_view = unsafe { get_view(self.raw) };
            // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*` and `createView`
            // was bounds-checked against `n_size`.
            let tmp_view = unsafe { create_view(self.raw) };
            if tmp_view >= 0 && tmp_view != orig_view {
                // SAFETY: `tmp_view` was just created for `self.raw`.
                unsafe { set_view(self.raw, tmp_view) };
                if orig_view >= 0 {
                    // SAFETY: `orig_view` is still alive on `self.raw`.
                    unsafe { set_view(self.raw, orig_view) };
                }
                // SAFETY: `tmp_view` is no longer active and is valid to destroy.
                unsafe { destroy_view(self.raw, tmp_view) };
            }
        }
    }

    #[allow(unsafe_code)]
    fn register_callback_queue(&mut self, queue: Arc<CallbackQueue>) -> LokResult<()> {
        let reg_fn = load_doc_fn!(self.raw, register_callback, "registerCallback")?;
        let raw_ptr = Arc::into_raw(queue);
        self.callback_raw_ptr = raw_ptr;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`,
        // `lok_callback_trampoline` matches `LibreOfficeKitCallback`, and
        // `raw_ptr` owns a strong `Arc<CallbackQueue>` count released strictly
        // after `registerCallback(None, null)` and `destroy()` in `Drop`.
        unsafe {
            reg_fn(
                self.raw,
                Some(lok_callback_trampoline),
                raw_ptr.cast_mut().cast::<c_void>(),
            );
        }
        Ok(())
    }

    pub(crate) fn drain_raw_callbacks(&self) -> Vec<RawLokCallback> {
        self.callback_queue.drain()
    }

    #[allow(unsafe_code)]
    pub(crate) fn document_type(&self) -> LokResult<c_int> {
        let f = load_doc_fn!(self.raw, get_document_type, "getDocumentType")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let doc_type = unsafe { f(self.raw) };
        Ok(doc_type)
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_parts(&self) -> LokResult<c_int> {
        let f = load_doc_fn!(self.raw, get_parts, "getParts")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let count = unsafe { f(self.raw) };
        Ok(count)
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_part(&self) -> LokResult<c_int> {
        let f = load_doc_fn!(self.raw, get_part, "getPart")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let part = unsafe { f(self.raw) };
        Ok(part)
    }

    #[allow(unsafe_code)]
    pub(crate) fn set_part(&self, part: c_int) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, set_part, "setPart")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw, part) };
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_part_name(&self, part: c_int) -> LokResult<String> {
        let f = load_doc_fn!(self.raw, get_part_name, "getPartName")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let raw_str = unsafe { f(self.raw, part) };
        if raw_str.is_null() {
            return Ok(format!("Part {}", part.saturating_add(1)));
        }
        let name = copy_c_string_capped(raw_str, MAX_PART_NAME_BYTES);
        self.free_lok_string(raw_str);
        Ok(name)
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_part_hash(&self, part: c_int) -> Option<String> {
        let f = load_doc_fn!(self.raw, get_part_hash, "getPartHash").ok()?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let raw_str = unsafe { f(self.raw, part) };
        if raw_str.is_null() {
            return None;
        }
        let hash = copy_c_string_capped(raw_str, 256);
        self.free_lok_string(raw_str);
        if hash.is_empty() { None } else { Some(hash) }
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    pub(crate) fn get_part_page_rectangles(&self) -> Option<String> {
        let f = load_doc_fn!(self.raw, get_part_page_rectangles, "getPartPageRectangles").ok()?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        let raw_str = unsafe { f(self.raw) };
        if raw_str.is_null() {
            return None;
        }
        let rects = copy_c_string_capped(raw_str, MAX_COMMAND_VALUES_BYTES);
        self.free_lok_string(raw_str);
        if rects.trim().is_empty() {
            None
        } else {
            Some(rects)
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_document_size(&self) -> LokResult<(i64, i64)> {
        let f = load_doc_fn!(self.raw, get_document_size, "getDocumentSize")?;
        let mut width: c_long = 0;
        let mut height: c_long = 0;
        let width_ptr = ptr::addr_of_mut!(width);
        let height_ptr = ptr::addr_of_mut!(height);
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, and
        // `width_ptr` / `height_ptr` are valid aligned writable `c_long` out-pointers.
        unsafe { f(self.raw, width_ptr, height_ptr) };
        Ok((c_long_to_i64(width), c_long_to_i64(height)))
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_tile_mode(&self) -> c_int {
        let Ok(f) = load_doc_fn!(self.raw, get_tile_mode, "getTileMode") else {
            return LOK_TILEMODE_RGBA;
        };
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw) }
    }

    #[allow(unsafe_code, clippy::too_many_arguments)]
    pub(crate) fn paint_tile(
        &self,
        buffer: &mut [u8],
        canvas_width: c_int,
        canvas_height: c_int,
        tile_pos_x: c_int,
        tile_pos_y: c_int,
        tile_width: c_int,
        tile_height: c_int,
    ) -> LokResult<()> {
        verify_paint_buffer_len(buffer.len(), canvas_width, canvas_height)?;
        let f = load_doc_fn!(self.raw, paint_tile, "paintTile")?;
        let buf_ptr = buffer.as_mut_ptr();
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, and `buf_ptr`
        // points to a uniquely borrowed writable buffer of at least
        // `canvas_width * canvas_height * 4` bytes verified immediately above.
        unsafe {
            f(
                self.raw,
                buf_ptr,
                canvas_width,
                canvas_height,
                tile_pos_x,
                tile_pos_y,
                tile_width,
                tile_height,
            );
        }
        Ok(())
    }

    #[allow(unsafe_code, clippy::too_many_arguments)]
    pub(crate) fn paint_part_tile(
        &self,
        buffer: &mut [u8],
        part: c_int,
        mode: c_int,
        canvas_width: c_int,
        canvas_height: c_int,
        tile_pos_x: c_int,
        tile_pos_y: c_int,
        tile_width: c_int,
        tile_height: c_int,
    ) -> LokResult<()> {
        verify_paint_buffer_len(buffer.len(), canvas_width, canvas_height)?;
        let f = load_doc_fn!(self.raw, paint_part_tile, "paintPartTile")?;
        let buf_ptr = buffer.as_mut_ptr();
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, and `buf_ptr`
        // points to a uniquely borrowed writable buffer of at least
        // `canvas_width * canvas_height * 4` bytes verified immediately above.
        unsafe {
            f(
                self.raw,
                buf_ptr,
                part,
                mode,
                canvas_width,
                canvas_height,
                tile_pos_x,
                tile_pos_y,
                tile_width,
                tile_height,
            );
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn post_key_event(
        &self,
        event_type: c_int,
        char_code: c_int,
        key_code: c_int,
    ) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, post_key_event, "postKeyEvent")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw, event_type, char_code, key_code) };
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn post_mouse_event(
        &self,
        event_type: c_int,
        x: c_int,
        y: c_int,
        count: c_int,
        buttons: c_int,
        modifier: c_int,
    ) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, post_mouse_event, "postMouseEvent")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw, event_type, x, y, count, buttons, modifier) };
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn post_uno_command(
        &self,
        command: &str,
        arguments_json: Option<&str>,
        notify_when_finished: bool,
    ) -> LokResult<()> {
        let c_cmd = CString::new(command)
            .map_err(|_| LokError::InvalidArgument("UNO command contains NUL".to_owned()))?;
        let c_args: Option<Zeroizing<Vec<u8>>> = match arguments_json {
            Some(args) => {
                if args.as_bytes().contains(&0) {
                    return Err(LokError::InvalidArgument(
                        "UNO arguments_json contains NUL".to_owned(),
                    ));
                }
                let mut buf = Zeroizing::new(Vec::with_capacity(args.len() + 1));
                buf.extend_from_slice(args.as_bytes());
                buf.push(0);
                Some(buf)
            }
            None => None,
        };
        let args_ptr = c_args
            .as_ref()
            .map_or(ptr::null(), |buf| buf.as_ptr().cast::<c_char>());
        let f = load_doc_fn!(self.raw, post_uno_command, "postUnoCommand")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, `c_cmd` is a
        // valid NUL-terminated string, and `args_ptr` is either NULL or points
        // to a valid NUL-terminated zeroizing buffer live for the call duration.
        unsafe { f(self.raw, c_cmd.as_ptr(), args_ptr, notify_when_finished) };
        Ok(())
    }

    /// Dispatches a benign read-only UNO barrier command (`.uno:ModifiedStatus`
    /// with `notify_when_finished = true`) and waits up to `timeout` for its
    /// `LOK_CALLBACK_UNO_COMMAND_RESULT` notification on `LibreOffice`'s VCL
    /// main-loop thread.
    ///
    /// Because `LibreOffice`'s VCL `PostUserEvent` queue is strictly FIFO and
    /// `CallbackFlushHandler` flushes `LOK_CALLBACK_UNO_COMMAND_RESULT` on the
    /// VCL main loop after draining user events, observing the barrier ack
    /// guarantees all prior asynchronous `postKeyEvent`, `postMouseEvent`, and
    /// `postUnoCommand` edits have been applied to the document model before
    /// `saveAs` executes.
    ///
    /// Returns `Ok(true)` if the barrier completed within `timeout`, or
    /// `Ok(false)` if the bounded wait elapsed (never hangs indefinitely).
    pub(crate) fn event_seq(&self) -> u64 {
        self.callback_queue.event_seq()
    }

    #[cfg_attr(
        any(target_os = "macos", windows),
        allow(clippy::unused_self, clippy::unnecessary_wraps)
    )]
    pub(crate) fn flush_pending_input_events(
        &self,
        since_event_seq: u64,
        timeout: Duration,
    ) -> LokResult<bool> {
        #[cfg(target_os = "macos")]
        {
            let _ = (since_event_seq, timeout);
            pump_macos_vcl_events();
            Ok(true)
        }

        #[cfg(windows)]
        {
            let _ = (since_event_seq, timeout);
            pump_windows_vcl_events();
            Ok(true)
        }

        #[cfg(not(any(target_os = "macos", windows)))]
        {
            if self.callback_queue.is_barrier_unsupported() {
                self.callback_queue.wait_for_events_to_settle(
                    since_event_seq,
                    Duration::from_millis(20),
                    Duration::from_millis(10),
                    timeout.min(Duration::from_millis(100)),
                );
                return Ok(false);
            }

            let prev_seq = self.callback_queue.barrier_ack_seq();
            self.post_uno_command(VCL_QUEUE_BARRIER_UNO_COMMAND, None, true)?;
            let probe_timeout = timeout.min(Duration::from_millis(250));
            if self
                .callback_queue
                .wait_for_barrier_ack(prev_seq, probe_timeout)
            {
                return Ok(true);
            }

            // Some LibreOffice builds (e.g. LibreOffice 26 on Windows) do not emit
            // `LOK_CALLBACK_UNO_COMMAND_RESULT` for `.uno:ModifiedStatus`. Switch to
            // bounded callback settling so interactive input stays responsive (~15 ms)
            // instead of stalling on every keystroke/click.
            self.callback_queue.mark_barrier_unsupported();
            self.callback_queue.wait_for_events_to_settle(
                since_event_seq,
                Duration::from_millis(20),
                Duration::from_millis(10),
                timeout.min(Duration::from_millis(100)),
            );
            Ok(false)
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn get_command_values(&self, command: &str) -> LokResult<Zeroizing<String>> {
        let c_cmd = CString::new(command)
            .map_err(|_| LokError::InvalidArgument("command query contains NUL".to_owned()))?;
        let f = load_doc_fn!(self.raw, get_command_values, "getCommandValues")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*` and `c_cmd` is
        // a valid NUL-terminated C string.
        let raw_str = unsafe { f(self.raw, c_cmd.as_ptr()) };
        if raw_str.is_null() {
            return Ok(Zeroizing::new("{}".to_owned()));
        }
        let result = copy_c_string_capped(raw_str, MAX_COMMAND_VALUES_BYTES);
        self.free_lok_string(raw_str);
        Ok(Zeroizing::new(result))
    }

    #[allow(unsafe_code)]
    pub(crate) fn set_client_zoom(
        &self,
        tile_pixel_width: c_int,
        tile_pixel_height: c_int,
        tile_twip_width: c_int,
        tile_twip_height: c_int,
    ) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, set_client_zoom, "setClientZoom")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe {
            f(
                self.raw,
                tile_pixel_width,
                tile_pixel_height,
                tile_twip_width,
                tile_twip_height,
            );
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn set_text_selection(
        &self,
        selection_type: c_int,
        x: c_int,
        y: c_int,
    ) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, set_text_selection, "setTextSelection")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw, selection_type, x, y) };
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn reset_selection(&self) -> LokResult<()> {
        let f = load_doc_fn!(self.raw, reset_selection, "resetSelection")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`.
        unsafe { f(self.raw) };
        Ok(())
    }

    pub(crate) fn save_as(&self, file_uri: &str, format: &str) -> LokResult<()> {
        self.save_as_with_options(file_uri, format, None)
    }

    #[allow(unsafe_code)]
    pub(crate) fn save_as_with_options(
        &self,
        file_uri: &str,
        format: &str,
        filter_options: Option<&str>,
    ) -> LokResult<()> {
        let c_uri = CString::new(file_uri)
            .map_err(|_| LokError::InvalidPath("save file URI contains NUL".to_owned()))?;
        let c_fmt = CString::new(format)
            .map_err(|_| LokError::InvalidArgument("save format contains NUL".to_owned()))?;
        let c_opts = match filter_options {
            Some(opts) => Some(CString::new(opts).map_err(|_| {
                LokError::InvalidArgument("save filter options contain NUL".to_owned())
            })?),
            None => None,
        };
        let opts_ptr = c_opts.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        let f = load_doc_fn!(self.raw, save_as, "saveAs")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, `c_uri` and
        // `c_fmt` are valid NUL-terminated C strings, and `opts_ptr` is either
        // NULL or a valid NUL-terminated filter-options string for the call duration.
        let ok = unsafe { f(self.raw, c_uri.as_ptr(), c_fmt.as_ptr(), opts_ptr) };
        if ok == 0 {
            return Err(LokError::EngineFailure(
                "LibreOfficeKit saveAs failed".to_owned(),
            ));
        }
        Ok(())
    }

    fn free_lok_string(&self, ptr_to_free: *mut c_char) {
        self.instance.free_lok_string(ptr_to_free);
    }
}

impl Drop for LokDocument {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // Step 1: Unregister callback before destroying the document so
            // LibreOffice cannot invoke `lok_callback_trampoline` during teardown.
            if let Ok(reg_fn) = load_doc_fn!(self.raw, register_callback, "registerCallback") {
                // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`; passing
                // NULL callback detaches our trampoline before `destroy`.
                unsafe { reg_fn(self.raw, None, ptr::null_mut()) };
            }

            // Step 2: Destroy the native document handle.
            if let Ok(destroy_fn) =
                load_doc_fn!(self.raw, destroy, "LibreOfficeKitDocument::destroy")
            {
                // SAFETY: `self.raw` is destroyed exactly once here on drop.
                unsafe { destroy_fn(self.raw) };
            }
            self.raw = ptr::null_mut();
        }

        // Step 3: Only AFTER `destroy()` has returned, reclaim the `Arc` count
        // transferred to C via `Arc::into_raw`.
        if !self.callback_raw_ptr.is_null() {
            let raw_ptr = self.callback_raw_ptr;
            self.callback_raw_ptr = ptr::null();
            // SAFETY: `raw_ptr` was produced by `Arc::into_raw` in
            // `register_callback_queue`, and the C document has been destroyed
            // so no callback can ever dereference it again.
            let _reclaimed = unsafe { Arc::from_raw(raw_ptr) };
        }
        // Step 4: `self.instance: Arc<LokInstance>` drops implicitly after `Drop::drop`,
        // structurally ensuring `LibreOfficeKit*` outlives `LibreOfficeKitDocument*`.
    }
}

#[allow(unsafe_code)]
fn copy_c_string_capped(raw: *const c_char, max_bytes: usize) -> String {
    // SAFETY: Caller verified `raw` is a non-null NUL-terminated C string
    // returned by LibreOfficeKit.
    let cstr = unsafe { CStr::from_ptr(raw) };
    copy_utf8_bytes_capped(cstr.to_bytes(), max_bytes)
}

/// Copies up to `max_bytes` from `bytes` without splitting a trailing multi-byte
/// UTF-8 codepoint sequence across the truncation boundary.
fn copy_utf8_bytes_capped(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut end = max_bytes;
    // Back off past any UTF-8 continuation bytes (`0b10xx_xxxx`) and the
    // leading byte of a truncated multi-byte sequence so valid UTF-8 is never
    // severed mid-character.
    if end > 0 && (bytes[end] & 0xC0) == 0x80 {
        while end > 0 && (bytes[end - 1] & 0xC0) == 0x80 {
            end -= 1;
        }
        if end > 0 && (bytes[end - 1] & 0x80) != 0 {
            end -= 1;
        }
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[allow(clippy::useless_conversion)]
fn c_long_to_i64(value: c_long) -> i64 {
    i64::from(value)
}

fn verify_paint_buffer_len(
    buf_len: usize,
    canvas_width: c_int,
    canvas_height: c_int,
) -> LokResult<()> {
    let w = usize::try_from(canvas_width).map_err(|_| {
        LokError::InvalidArgument("paint canvas width must be non-negative".to_owned())
    })?;
    let h = usize::try_from(canvas_height).map_err(|_| {
        LokError::InvalidArgument("paint canvas height must be non-negative".to_owned())
    })?;
    let required = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| LokError::InvalidArgument("paint buffer size overflow".to_owned()))?;
    if buf_len < required {
        return Err(LokError::InvalidArgument(format!(
            "paint buffer len {buf_len} smaller than required {required}"
        )));
    }
    Ok(())
}

/// In-memory CoreGraphics PDF tile rasterizer for macOS `LibreOffice.app`
/// builds where upstream `doc_paintTile` is compiled out (`#ifndef MACOSX`)
/// and `AquaSalVirtualDevice::SetSizeUsingBuffer` returns `false`.
///
/// Security invariants:
/// - Consumes PDF bytes strictly from memory via `CGDataProviderCreateWithData`
///   backed by a `Zeroizing<Vec<u8>>` buffer (zero persistent files on disk).
/// - Strict drop ordering releases `CGPDFDocumentRef` before `Zeroizing<Vec<u8>>`
///   zeroizes and frees the underlying PDF bytes.
/// - Every CoreGraphics resource (`CGDataProvider`, `CGColorSpace`, `CGContext`)
///   is owned by an RAII guard to prevent leaks on any code path.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(crate) mod macos_pdf_render {
    use core::ffi::{c_int, c_void};
    use core::ptr;

    use zeroize::Zeroizing;

    use crate::error::{LokError, LokResult};

    /// Opaque CoreGraphics / CoreFoundation object pointer.
    #[repr(C)]
    pub(super) struct CGObject {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    /// `kCGImageAlphaPremultipliedLast` (`1`) | `kCGBitmapByteOrder32Big` (`4 << 12 = 16384`).
    /// Produces big-endian `[R, G, B, A]` bytes per pixel (identical to HTML `<canvas>` RGBA8
    /// when rendered onto an opaque background where alpha = 255).
    const CG_BITMAP_INFO_RGBA8: u32 = 1 | (4 << 12);
    const CG_PDF_MEDIA_BOX: c_int = 0;

    /// Twips per typographic point (`1440 twips/inch / 72 pt/inch = 20 twips/pt`).
    pub(crate) const TWIPS_PER_POINT: f64 = 20.0;

    /// Requested output canvas and source twip rectangle for PDF tile rasterization.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct PdfTileViewport {
        pub(crate) canvas_width: u32,
        pub(crate) canvas_height: u32,
        pub(crate) origin_x_twips: f64,
        pub(crate) origin_y_twips: f64,
        pub(crate) span_width_twips: f64,
        pub(crate) span_height_twips: f64,
    }

    /// Placement of one 0-indexed PDF page within the LOK top-down twip canvas.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct PdfPagePlacement {
        /// 0-indexed PDF page index (`0` = first page).
        pub(crate) page_index: usize,
        /// Left origin in LOK document twips.
        pub(crate) left_twips: f64,
        /// Top origin in LOK document twips.
        pub(crate) top_twips: f64,
        /// Width in LOK document twips.
        pub(crate) width_twips: f64,
        /// Height in LOK document twips.
        pub(crate) height_twips: f64,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGDataProviderCreateWithData(
            info: *mut c_void,
            data: *const c_void,
            size: usize,
            release_data: Option<unsafe extern "C" fn(*mut c_void, *const c_void, usize)>,
        ) -> *mut CGObject;
        fn CGDataProviderRelease(provider: *mut CGObject);

        fn CGPDFDocumentCreateWithProvider(provider: *mut CGObject) -> *mut CGObject;
        fn CGPDFDocumentRelease(document: *mut CGObject);
        fn CGPDFDocumentGetNumberOfPages(document: *mut CGObject) -> usize;
        fn CGPDFDocumentGetPage(document: *mut CGObject, page_number: usize) -> *mut CGObject;
        fn CGPDFPageGetBoxRect(page: *mut CGObject, box_kind: c_int) -> CGRect;

        fn CGColorSpaceCreateDeviceRGB() -> *mut CGObject;
        fn CGColorSpaceRelease(space: *mut CGObject);

        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut CGObject,
            bitmap_info: u32,
        ) -> *mut CGObject;
        fn CGContextRelease(context: *mut CGObject);
        fn CGContextSaveGState(context: *mut CGObject);
        fn CGContextRestoreGState(context: *mut CGObject);
        fn CGContextClipToRect(context: *mut CGObject, rect: CGRect);
        fn CGContextSetRGBFillColor(
            context: *mut CGObject,
            red: f64,
            green: f64,
            blue: f64,
            alpha: f64,
        );
        fn CGContextFillRect(context: *mut CGObject, rect: CGRect);
        fn CGContextSetRGBStrokeColor(
            context: *mut CGObject,
            red: f64,
            green: f64,
            blue: f64,
            alpha: f64,
        );
        fn CGContextSetLineWidth(context: *mut CGObject, width: f64);
        fn CGContextStrokeRect(context: *mut CGObject, rect: CGRect);
        fn CGContextTranslateCTM(context: *mut CGObject, tx: f64, ty: f64);
        fn CGContextScaleCTM(context: *mut CGObject, sx: f64, sy: f64);
        fn CGContextDrawPDFPage(context: *mut CGObject, page: *mut CGObject);
    }

    struct ColorSpaceGuard(*mut CGObject);
    impl Drop for ColorSpaceGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CGColorSpaceCreateDeviceRGB`
                // and is released exactly once on drop.
                unsafe { CGColorSpaceRelease(self.0) };
            }
        }
    }

    struct BitmapContextGuard(*mut CGObject);
    impl Drop for BitmapContextGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CGBitmapContextCreate` and
                // is released exactly once on drop before the pixel buffer borrows end.
                unsafe { CGContextRelease(self.0) };
            }
        }
    }

    struct DataProviderGuard(*mut CGObject);
    impl Drop for DataProviderGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CGDataProviderCreateWithData`
                // and is released once on drop (CoreGraphics retains its own ref
                // inside `CGPDFDocument` if document creation succeeded).
                unsafe { CGDataProviderRelease(self.0) };
            }
        }
    }

    /// Cached in-memory `CGPDFDocument` paired with its zeroizing backing buffer.
    pub(crate) struct MacOsPdfSurface {
        pdf_doc: *mut CGObject,
        page_count: usize,
        /// Heap-allocated PDF bytes referenced by `CGDataProviderCreateWithData`.
        /// Never mutated or reallocated after construction; declared AFTER `pdf_doc`
        /// and released AFTER `Drop::drop` calls `CGPDFDocumentRelease`.
        _pdf_bytes: Zeroizing<Vec<u8>>,
    }

    // SAFETY: `MacOsPdfSurface` is exclusively stored inside `RealLokEngine`'s
    // `Mutex<OrderedRealLokState>`, so all reads and drops are strictly serialized.
    unsafe impl Send for MacOsPdfSurface {}
    // SAFETY: Access is strictly serialized behind `RealLokEngine`'s `Mutex`.
    unsafe impl Sync for MacOsPdfSurface {}

    impl Drop for MacOsPdfSurface {
        fn drop(&mut self) {
            if !self.pdf_doc.is_null() {
                // SAFETY: `self.pdf_doc` is a valid `CGPDFDocumentRef` released
                // strictly before `self._pdf_bytes` is zeroized and deallocated.
                unsafe { CGPDFDocumentRelease(self.pdf_doc) };
                self.pdf_doc = ptr::null_mut();
            }
        }
    }

    impl MacOsPdfSurface {
        /// Builds an in-memory `CGPDFDocument` directly from PDF bytes without
        /// writing any persistent file to disk.
        pub(crate) fn from_pdf_bytes(pdf_bytes: Zeroizing<Vec<u8>>) -> LokResult<Self> {
            if pdf_bytes.is_empty() {
                return Err(LokError::EngineFailure(
                    "macOS PDF tile export produced empty payload".to_owned(),
                ));
            }

            let data_ptr = pdf_bytes.as_ptr().cast::<c_void>();
            let data_len = pdf_bytes.len();
            // SAFETY: `data_ptr` points to `pdf_bytes`'s immutable heap buffer of
            // length `data_len`; `release_data` is `None` because `MacOsPdfSurface`
            // owns `_pdf_bytes` and releases `pdf_doc` strictly before dropping `_pdf_bytes`.
            let provider_raw =
                unsafe { CGDataProviderCreateWithData(ptr::null_mut(), data_ptr, data_len, None) };
            if provider_raw.is_null() {
                return Err(LokError::EngineFailure(
                    "CGDataProviderCreateWithData returned NULL".to_owned(),
                ));
            }
            let provider = DataProviderGuard(provider_raw);

            // SAFETY: `provider.0` is a valid non-null `CGDataProviderRef`.
            let pdf_doc = unsafe { CGPDFDocumentCreateWithProvider(provider.0) };
            drop(provider);
            if pdf_doc.is_null() {
                return Err(LokError::EngineFailure(
                    "CGPDFDocumentCreateWithProvider returned NULL".to_owned(),
                ));
            }

            // SAFETY: `pdf_doc` is a valid non-null `CGPDFDocumentRef`.
            let page_count = unsafe { CGPDFDocumentGetNumberOfPages(pdf_doc) };
            Ok(Self {
                pdf_doc,
                page_count,
                _pdf_bytes: pdf_bytes,
            })
        }

        #[must_use]
        pub(crate) const fn page_count(&self) -> usize {
            self.page_count
        }

        /// Returns `(width_twips, height_twips)` of 0-indexed `page_index` from
        /// its PDF `MediaBox`, or `None` if out of range.
        pub(crate) fn page_size_twips(&self, page_index: usize) -> Option<(f64, f64)> {
            let page = self.get_page(page_index)?;
            // SAFETY: `page` is a valid `CGPDFPageRef` owned by `self.pdf_doc`.
            let rect = unsafe { CGPDFPageGetBoxRect(page, CG_PDF_MEDIA_BOX) };
            if rect.size.width <= 0.0 || rect.size.height <= 0.0 {
                return None;
            }
            Some((
                rect.size.width * TWIPS_PER_POINT,
                rect.size.height * TWIPS_PER_POINT,
            ))
        }

        fn get_page(&self, page_index: usize) -> Option<*mut CGObject> {
            let page_num_1_based = page_index.checked_add(1)?;
            if page_num_1_based > self.page_count || self.pdf_doc.is_null() {
                return None;
            }
            // SAFETY: `self.pdf_doc` is live and `1 <= page_num_1_based <= self.page_count`.
            let page = unsafe { CGPDFDocumentGetPage(self.pdf_doc, page_num_1_based) };
            if page.is_null() { None } else { Some(page) }
        }

        /// Rasterizes the requested LOK twip tile into `buffer` as straight RGBA8.
        pub(crate) fn render_tile_rgba(
            &self,
            buffer: &mut [u8],
            viewport: PdfTileViewport,
            backdrop_rgb: (f64, f64, f64),
            placements: &[PdfPagePlacement],
            draw_page_border: bool,
        ) -> LokResult<()> {
            if viewport.canvas_width == 0
                || viewport.canvas_height == 0
                || viewport.span_width_twips <= 0.0
                || viewport.span_height_twips <= 0.0
            {
                return Err(LokError::InvalidArgument(
                    "tile dimensions must be strictly positive".to_owned(),
                ));
            }
            let ctx =
                create_rgba_bitmap_context(buffer, viewport.canvas_width, viewport.canvas_height)?;

            let out_width = f64::from(viewport.canvas_width);
            let out_height = f64::from(viewport.canvas_height);
            let full_rect = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: out_width,
                    height: out_height,
                },
            };

            // Fill opaque backdrop (alpha = 1.0 guarantees straight RGBA8 equivalence).
            // SAFETY: `ctx.0` is a live `CGContextRef`.
            unsafe {
                CGContextSetRGBFillColor(
                    ctx.0,
                    backdrop_rgb.0,
                    backdrop_rgb.1,
                    backdrop_rgb.2,
                    1.0,
                );
            }
            // SAFETY: `ctx.0` is a live `CGContextRef`.
            unsafe { CGContextFillRect(ctx.0, full_rect) };

            let scale_x = out_width / viewport.span_width_twips;
            let scale_y = out_height / viewport.span_height_twips;
            let tile_right = viewport.origin_x_twips + viewport.span_width_twips;
            let tile_bottom = viewport.origin_y_twips + viewport.span_height_twips;

            for placement in placements {
                if placement.width_twips <= 0.0 || placement.height_twips <= 0.0 {
                    continue;
                }
                let page_right = placement.left_twips + placement.width_twips;
                let page_bottom = placement.top_twips + placement.height_twips;
                if page_right <= viewport.origin_x_twips
                    || placement.left_twips >= tile_right
                    || page_bottom <= viewport.origin_y_twips
                    || placement.top_twips >= tile_bottom
                {
                    continue;
                }
                let Some(page) = self.get_page(placement.page_index) else {
                    continue;
                };
                // Map top-down LOK twips rect -> top-down image pixels -> CG bottom-up rect.
                let dest_left = (placement.left_twips - viewport.origin_x_twips) * scale_x;
                let dest_top = (placement.top_twips - viewport.origin_y_twips) * scale_y;
                let dest_width = placement.width_twips * scale_x;
                let dest_height = placement.height_twips * scale_y;
                let cg_rect = CGRect {
                    origin: CGPoint {
                        x: dest_left,
                        y: out_height - (dest_top + dest_height),
                    },
                    size: CGSize {
                        width: dest_width,
                        height: dest_height,
                    },
                };
                draw_pdf_page_into_context(ctx.0, page, cg_rect, draw_page_border);
            }

            drop(ctx);
            Ok(())
        }
    }

    fn create_rgba_bitmap_context(
        buffer: &mut [u8],
        canvas_width: u32,
        canvas_height: u32,
    ) -> LokResult<BitmapContextGuard> {
        let width_usize = usize::try_from(canvas_width)
            .map_err(|_| LokError::InvalidArgument("canvas_width overflows usize".to_owned()))?;
        let height_usize = usize::try_from(canvas_height)
            .map_err(|_| LokError::InvalidArgument("canvas_height overflows usize".to_owned()))?;
        let bytes_per_row = width_usize
            .checked_mul(4)
            .ok_or_else(|| LokError::InvalidArgument("tile row stride overflow".to_owned()))?;
        let required_len = bytes_per_row
            .checked_mul(height_usize)
            .ok_or_else(|| LokError::InvalidArgument("tile buffer size overflow".to_owned()))?;
        if buffer.len() < required_len {
            return Err(LokError::InvalidArgument(format!(
                "tile buffer len {} smaller than required {required_len}",
                buffer.len()
            )));
        }

        // SAFETY: `CGColorSpaceCreateDeviceRGB` takes no parameters and returns
        // a newly retained `CGColorSpaceRef` (or NULL on OOM).
        let cs_raw = unsafe { CGColorSpaceCreateDeviceRGB() };
        if cs_raw.is_null() {
            return Err(LokError::EngineFailure(
                "CGColorSpaceCreateDeviceRGB returned NULL".to_owned(),
            ));
        }
        let color_space = ColorSpaceGuard(cs_raw);

        let buf_ptr = buffer.as_mut_ptr().cast::<c_void>();
        // SAFETY: `buf_ptr` uniquely borrows at least `bytes_per_row * height_usize`
        // writable bytes, `color_space.0` is valid, and caller drops the returned
        // `BitmapContextGuard` before `buffer`'s borrow ends.
        let ctx_raw = unsafe {
            CGBitmapContextCreate(
                buf_ptr,
                width_usize,
                height_usize,
                8,
                bytes_per_row,
                color_space.0,
                CG_BITMAP_INFO_RGBA8,
            )
        };
        drop(color_space);
        if ctx_raw.is_null() {
            return Err(LokError::EngineFailure(
                "CGBitmapContextCreate returned NULL".to_owned(),
            ));
        }
        Ok(BitmapContextGuard(ctx_raw))
    }

    fn draw_pdf_page_into_context(
        ctx: *mut CGObject,
        page: *mut CGObject,
        cg_rect: CGRect,
        draw_page_border: bool,
    ) {
        // SAFETY: `page` is a valid `CGPDFPageRef` owned by the live `CGPDFDocumentRef`.
        let media_box = unsafe { CGPDFPageGetBoxRect(page, CG_PDF_MEDIA_BOX) };
        if media_box.size.width <= 0.0 || media_box.size.height <= 0.0 {
            return;
        }

        // SAFETY: `ctx` is a live `CGContextRef`; matched with `CGContextRestoreGState`.
        unsafe { CGContextSaveGState(ctx) };
        // SAFETY: `ctx` is a live `CGContextRef`.
        unsafe { CGContextClipToRect(ctx, cg_rect) };
        // SAFETY: `ctx` is a live `CGContextRef`.
        unsafe { CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, 1.0) };
        // SAFETY: `ctx` is a live `CGContextRef`.
        unsafe { CGContextFillRect(ctx, cg_rect) };
        // SAFETY: `ctx` is a live `CGContextRef`.
        unsafe { CGContextTranslateCTM(ctx, cg_rect.origin.x, cg_rect.origin.y) };
        // SAFETY: `ctx` is a live `CGContextRef`.
        unsafe {
            CGContextScaleCTM(
                ctx,
                cg_rect.size.width / media_box.size.width,
                cg_rect.size.height / media_box.size.height,
            );
        }
        if media_box.origin.x != 0.0 || media_box.origin.y != 0.0 {
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe {
                CGContextTranslateCTM(ctx, -media_box.origin.x, -media_box.origin.y);
            }
        }
        // SAFETY: `ctx` is a live `CGContextRef` and `page` is a valid `CGPDFPageRef`.
        unsafe { CGContextDrawPDFPage(ctx, page) };
        // SAFETY: `ctx` is a live `CGContextRef`; matches `CGContextSaveGState`.
        unsafe { CGContextRestoreGState(ctx) };

        if draw_page_border {
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe { CGContextSaveGState(ctx) };
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe { CGContextSetRGBStrokeColor(ctx, 0.72, 0.72, 0.74, 1.0) };
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe { CGContextSetLineWidth(ctx, 1.0) };
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe { CGContextStrokeRect(ctx, cg_rect) };
            // SAFETY: `ctx` is a live `CGContextRef`.
            unsafe { CGContextRestoreGState(ctx) };
        }
    }
}

/// In-memory `pdfiumlo.dll` PDF tile rasterizer for Windows `LibreOffice` 25.8+
/// builds affected by upstream `LibreOffice` Bug 174143 (`ScModelObj::paintTile`
/// returns an opaque black tile because `WinSalVirtualDevice::SetSizeUsingBuffer`
/// no longer falls back to `SetSize`).
///
/// Security invariants:
/// - Dynamically loads `pdfiumlo.dll` strictly from the already-validated
///   `LibreOffice` `program` directory using `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
///   LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`.
/// - Consumes PDF bytes strictly from an in-memory `Pin<Box<Zeroizing<Vec<u8>>>>`
///   buffer (ephemeral PDF is zero-overwritten and unlinked BEFORE parsing).
/// - Strict drop ordering closes `FPDF_DOCUMENT` before `Zeroizing<Vec<u8>>`
///   zeroizes and frees the underlying PDF bytes.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) mod windows_pdf_render {
    use core::ffi::{c_char, c_int, c_void};
    use core::pin::Pin;
    use core::ptr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LoadLibraryExW,
    };
    use zeroize::Zeroizing;

    use crate::discovery::validate_safe_absolute_dir_path;
    use crate::error::{LokError, LokResult};

    const TWIPS_PER_POINT: f64 = 20.0;
    const FPDF_BITMAP_BGRA: c_int = 4;
    const FPDF_ANNOT: c_int = 0x01;
    const FPDF_REVERSE_BYTE_ORDER: c_int = 0x10;

    type FpdfInitLibraryFn = unsafe extern "C" fn();
    type FpdfLoadMemDocumentFn = unsafe extern "C" fn(
        data_buf: *const c_void,
        size: c_int,
        password: *const c_char,
    ) -> *mut c_void;
    type FpdfCloseDocumentFn = unsafe extern "C" fn(document: *mut c_void);
    type FpdfGetPageCountFn = unsafe extern "C" fn(document: *mut c_void) -> c_int;
    type FpdfLoadPageFn =
        unsafe extern "C" fn(document: *mut c_void, page_index: c_int) -> *mut c_void;
    type FpdfClosePageFn = unsafe extern "C" fn(page: *mut c_void);
    type FpdfGetPageWidthFn = unsafe extern "C" fn(page: *mut c_void) -> f64;
    type FpdfGetPageHeightFn = unsafe extern "C" fn(page: *mut c_void) -> f64;
    type FpdfBitmapCreateExFn = unsafe extern "C" fn(
        width: c_int,
        height: c_int,
        format: c_int,
        first_scan: *mut c_void,
        stride: c_int,
    ) -> *mut c_void;
    type FpdfBitmapDestroyFn = unsafe extern "C" fn(bitmap: *mut c_void);
    type FpdfRenderPageBitmapFn = unsafe extern "C" fn(
        bitmap: *mut c_void,
        page: *mut c_void,
        start_x: c_int,
        start_y: c_int,
        size_x: c_int,
        size_y: c_int,
        rotate: c_int,
        flags: c_int,
    );

    struct LoadedPdfium {
        load_mem_document: FpdfLoadMemDocumentFn,
        close_document: FpdfCloseDocumentFn,
        get_page_count: FpdfGetPageCountFn,
        load_page: FpdfLoadPageFn,
        close_page: FpdfClosePageFn,
        get_page_width: FpdfGetPageWidthFn,
        get_page_height: FpdfGetPageHeightFn,
        bitmap_create_ex: FpdfBitmapCreateExFn,
        bitmap_destroy: FpdfBitmapDestroyFn,
        render_page_bitmap: FpdfRenderPageBitmapFn,
        _handle: usize,
    }

    static LOADED_PDFIUM: OnceLock<LoadedPdfium> = OnceLock::new();

    fn lookup_pdfium_proc(
        module: *mut c_void,
        sym: &'static [u8],
    ) -> LokResult<unsafe extern "system" fn() -> isize> {
        // SAFETY: `module` is a live `HMODULE` from `LoadLibraryExW` and `sym`
        // is a NUL-terminated ASCII export name.
        unsafe { GetProcAddress(module, sym.as_ptr()) }.ok_or_else(|| {
            LokError::LibraryLoad(format!(
                "pdfiumlo.dll missing required symbol {}",
                core::str::from_utf8(&sym[..sym.len().saturating_sub(1)]).unwrap_or("unknown")
            ))
        })
    }

    fn load_pdfium(program_dir: &Path) -> LokResult<&'static LoadedPdfium> {
        if let Some(lib) = LOADED_PDFIUM.get() {
            return Ok(lib);
        }
        let dll_path = program_dir.join("pdfiumlo.dll");
        validate_safe_absolute_dir_path(&dll_path)?;
        let mut wide: Vec<u16> = dll_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 absolute local DLL path.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), flags) };
        if module.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(LokError::LibraryLoad(format!(
                "LoadLibraryExW({}) failed with Win32 error {code}",
                dll_path.display()
            )));
        }

        let init_proc = lookup_pdfium_proc(module, b"FPDF_InitLibrary\0")?;
        // SAFETY: `FPDF_InitLibrary` matches `FpdfInitLibraryFn`.
        let init_library: FpdfInitLibraryFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfInitLibraryFn>(
                init_proc,
            )
        };

        let load_mem_proc = lookup_pdfium_proc(module, b"FPDF_LoadMemDocument\0")?;
        // SAFETY: `FPDF_LoadMemDocument` matches `FpdfLoadMemDocumentFn`.
        let load_mem_document: FpdfLoadMemDocumentFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfLoadMemDocumentFn>(
                load_mem_proc,
            )
        };

        let close_doc_proc = lookup_pdfium_proc(module, b"FPDF_CloseDocument\0")?;
        // SAFETY: `FPDF_CloseDocument` matches `FpdfCloseDocumentFn`.
        let close_document: FpdfCloseDocumentFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfCloseDocumentFn>(
                close_doc_proc,
            )
        };

        let page_count_proc = lookup_pdfium_proc(module, b"FPDF_GetPageCount\0")?;
        // SAFETY: `FPDF_GetPageCount` matches `FpdfGetPageCountFn`.
        let get_page_count: FpdfGetPageCountFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfGetPageCountFn>(
                page_count_proc,
            )
        };

        let load_page_proc = lookup_pdfium_proc(module, b"FPDF_LoadPage\0")?;
        // SAFETY: `FPDF_LoadPage` matches `FpdfLoadPageFn`.
        let load_page: FpdfLoadPageFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfLoadPageFn>(
                load_page_proc,
            )
        };

        let close_page_proc = lookup_pdfium_proc(module, b"FPDF_ClosePage\0")?;
        // SAFETY: `FPDF_ClosePage` matches `FpdfClosePageFn`.
        let close_page: FpdfClosePageFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfClosePageFn>(
                close_page_proc,
            )
        };

        let page_width_proc = lookup_pdfium_proc(module, b"FPDF_GetPageWidth\0")?;
        // SAFETY: `FPDF_GetPageWidth` matches `FpdfGetPageWidthFn`.
        let get_page_width: FpdfGetPageWidthFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfGetPageWidthFn>(
                page_width_proc,
            )
        };

        let page_height_proc = lookup_pdfium_proc(module, b"FPDF_GetPageHeight\0")?;
        // SAFETY: `FPDF_GetPageHeight` matches `FpdfGetPageHeightFn`.
        let get_page_height: FpdfGetPageHeightFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfGetPageHeightFn>(
                page_height_proc,
            )
        };

        let bmp_create_proc = lookup_pdfium_proc(module, b"FPDFBitmap_CreateEx\0")?;
        // SAFETY: `FPDFBitmap_CreateEx` matches `FpdfBitmapCreateExFn`.
        let bitmap_create_ex: FpdfBitmapCreateExFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfBitmapCreateExFn>(
                bmp_create_proc,
            )
        };

        let bmp_destroy_proc = lookup_pdfium_proc(module, b"FPDFBitmap_Destroy\0")?;
        // SAFETY: `FPDFBitmap_Destroy` matches `FpdfBitmapDestroyFn`.
        let bitmap_destroy: FpdfBitmapDestroyFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfBitmapDestroyFn>(
                bmp_destroy_proc,
            )
        };

        let render_proc = lookup_pdfium_proc(module, b"FPDF_RenderPageBitmap\0")?;
        // SAFETY: `FPDF_RenderPageBitmap` matches `FpdfRenderPageBitmapFn`.
        let render_page_bitmap: FpdfRenderPageBitmapFn = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, FpdfRenderPageBitmapFn>(
                render_proc,
            )
        };

        // SAFETY: `FPDF_InitLibrary` initializes process-global PDFium state once.
        unsafe { init_library() };

        let _ = LOADED_PDFIUM.set(LoadedPdfium {
            load_mem_document,
            close_document,
            get_page_count,
            load_page,
            close_page,
            get_page_width,
            get_page_height,
            bitmap_create_ex,
            bitmap_destroy,
            render_page_bitmap,
            _handle: module as usize,
        });
        LOADED_PDFIUM.get().ok_or_else(|| {
            LokError::LibraryLoad("failed to cache loaded pdfiumlo.dll handle".to_owned())
        })
    }

    struct PageGuard {
        lib: &'static LoadedPdfium,
        page: *mut c_void,
    }

    impl Drop for PageGuard {
        fn drop(&mut self) {
            if !self.page.is_null() {
                // SAFETY: `self.page` is a live `FPDF_PAGE` owned by this guard.
                unsafe { (self.lib.close_page)(self.page) };
                self.page = ptr::null_mut();
            }
        }
    }

    struct BitmapGuard {
        lib: &'static LoadedPdfium,
        bitmap: *mut c_void,
    }

    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.bitmap.is_null() {
                // SAFETY: `self.bitmap` is a live `FPDF_BITMAP` owned by this guard.
                unsafe { (self.lib.bitmap_destroy)(self.bitmap) };
                self.bitmap = ptr::null_mut();
            }
        }
    }

    /// Cached in-memory `PDFium` document backed by a pinned `Zeroizing<Vec<u8>>`.
    ///
    /// Declaration order guarantees `document` is closed in `Drop` strictly
    /// BEFORE `_pdf_bytes` is zeroized and freed.
    pub(crate) struct WindowsPdfSurface {
        lib: &'static LoadedPdfium,
        document: *mut c_void,
        page_count: usize,
        _pdf_bytes: Pin<Box<Zeroizing<Vec<u8>>>>,
    }

    // SAFETY: `WindowsPdfSurface` is owned exclusively inside `RealLokEngine`'s
    // single `Mutex<OrderedRealLokState>` and never accessed concurrently.
    unsafe impl Send for WindowsPdfSurface {}

    impl Drop for WindowsPdfSurface {
        fn drop(&mut self) {
            if !self.document.is_null() {
                // SAFETY: `self.document` is a live `FPDF_DOCUMENT` whose backing
                // `_pdf_bytes` buffer stays pinned and alive until after this call.
                unsafe { (self.lib.close_document)(self.document) };
                self.document = ptr::null_mut();
            }
        }
    }

    impl WindowsPdfSurface {
        pub(crate) fn from_pdf_bytes(
            program_dir: &Path,
            pdf_bytes: Zeroizing<Vec<u8>>,
        ) -> LokResult<Self> {
            let lib = load_pdfium(program_dir)?;
            let len_i32 = c_int::try_from(pdf_bytes.len()).map_err(|_| {
                LokError::EngineFailure("exported PDF exceeds PDFium c_int buffer limit".to_owned())
            })?;
            let pinned = Box::pin(pdf_bytes);
            let data_ptr = pinned.as_slice().as_ptr().cast::<c_void>();

            // SAFETY: `data_ptr` remains pinned at a stable address for the entire
            // lifetime of `document`, and `Drop` closes `document` before `_pdf_bytes`.
            let document = unsafe { (lib.load_mem_document)(data_ptr, len_i32, ptr::null()) };
            if document.is_null() {
                return Err(LokError::EngineFailure(
                    "FPDF_LoadMemDocument returned NULL for exported Calc PDF".to_owned(),
                ));
            }
            // SAFETY: `document` is a verified non-null `FPDF_DOCUMENT`.
            let raw_count = unsafe { (lib.get_page_count)(document) };
            let page_count = usize::try_from(raw_count.max(0)).unwrap_or(0);

            Ok(Self {
                lib,
                document,
                page_count,
                _pdf_bytes: pinned,
            })
        }

        pub(crate) const fn page_count(&self) -> usize {
            self.page_count
        }

        #[allow(
            clippy::too_many_arguments,
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            clippy::similar_names
        )]
        pub(crate) fn render_page_tile_rgba(
            &self,
            buffer: &mut [u8],
            page_index: usize,
            canvas_width: u32,
            canvas_height: u32,
            origin_x_twips: f64,
            origin_y_twips: f64,
            span_width_twips: f64,
            span_height_twips: f64,
        ) -> LokResult<()> {
            if span_width_twips <= 0.0 || span_height_twips <= 0.0 {
                return Err(LokError::InvalidArgument(
                    "tile twip span must be positive".to_owned(),
                ));
            }
            let width_i32 = c_int::try_from(canvas_width).map_err(|_| {
                LokError::InvalidArgument("canvas_width overflows c_int".to_owned())
            })?;
            let height_i32 = c_int::try_from(canvas_height).map_err(|_| {
                LokError::InvalidArgument("canvas_height overflows c_int".to_owned())
            })?;
            super::verify_paint_buffer_len(buffer.len(), width_i32, height_i32)?;
            let stride = width_i32.checked_mul(4).ok_or_else(|| {
                LokError::InvalidArgument("tile stride overflows c_int".to_owned())
            })?;

            // Fill opaque white spreadsheet background first (RGBA = [255, 255, 255, 255]).
            buffer.fill(255);

            if page_index >= self.page_count {
                return Ok(());
            }
            let page_i32 = c_int::try_from(page_index)
                .map_err(|_| LokError::InvalidArgument("page_index overflows c_int".to_owned()))?;
            // SAFETY: `self.document` is live and `page_i32 < self.page_count`.
            let raw_page = unsafe { (self.lib.load_page)(self.document, page_i32) };
            if raw_page.is_null() {
                return Ok(());
            }
            let page_guard = PageGuard {
                lib: self.lib,
                page: raw_page,
            };

            // SAFETY: `page_guard.page` is a live `FPDF_PAGE`.
            let page_w_pt = unsafe { (self.lib.get_page_width)(page_guard.page) };
            // SAFETY: `page_guard.page` is a live `FPDF_PAGE`.
            let page_h_pt = unsafe { (self.lib.get_page_height)(page_guard.page) };
            if page_w_pt <= 0.0 || page_h_pt <= 0.0 {
                return Ok(());
            }

            let page_w_twips = page_w_pt * TWIPS_PER_POINT;
            let page_h_twips = page_h_pt * TWIPS_PER_POINT;
            let scale_x = f64::from(canvas_width) / span_width_twips;
            let scale_y = f64::from(canvas_height) / span_height_twips;

            let start_x = (-origin_x_twips * scale_x).round() as c_int;
            let start_y = (-origin_y_twips * scale_y).round() as c_int;
            let size_x = (page_w_twips * scale_x).round().max(1.0) as c_int;
            let size_y = (page_h_twips * scale_y).round().max(1.0) as c_int;

            // SAFETY: `buffer` is verified to hold `height_i32 * stride` writable bytes
            // and outlives `bitmap_guard`.
            let raw_bitmap = unsafe {
                (self.lib.bitmap_create_ex)(
                    width_i32,
                    height_i32,
                    FPDF_BITMAP_BGRA,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    stride,
                )
            };
            if raw_bitmap.is_null() {
                return Err(LokError::EngineFailure(
                    "FPDFBitmap_CreateEx returned NULL".to_owned(),
                ));
            }
            let bitmap_guard = BitmapGuard {
                lib: self.lib,
                bitmap: raw_bitmap,
            };

            // SAFETY: `bitmap_guard.bitmap` and `page_guard.page` are live PDFium
            // handles; `FPDF_REVERSE_BYTE_ORDER` emits `[R, G, B, A]` directly.
            unsafe {
                (self.lib.render_page_bitmap)(
                    bitmap_guard.bitmap,
                    page_guard.page,
                    start_x,
                    start_y,
                    size_x,
                    size_y,
                    0,
                    FPDF_ANNOT | FPDF_REVERSE_BYTE_ORDER,
                );
            }

            drop(bitmap_guard);
            drop(page_guard);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vtable_offsets_match_verified_lok_c_abi() {
        let ptr_sz = size_of::<usize>();
        // LibreOfficeKitClass: fields 0..=13
        assert_eq!(offset_of!(LibreOfficeKitClass, n_size), 0);
        assert_eq!(offset_of!(LibreOfficeKitClass, destroy), ptr_sz);
        assert_eq!(offset_of!(LibreOfficeKitClass, document_load), 2 * ptr_sz);
        assert_eq!(offset_of!(LibreOfficeKitClass, free_error), 5 * ptr_sz);
        assert_eq!(
            offset_of!(LibreOfficeKitClass, set_optional_features),
            8 * ptr_sz
        );
        assert_eq!(offset_of!(LibreOfficeKitClass, run_loop), 13 * ptr_sz);

        // LibreOfficeKitDocumentClass: fields 0..=33 (including field 20 `paste`)
        assert_eq!(offset_of!(LibreOfficeKitDocumentClass, n_size), 0);
        assert_eq!(offset_of!(LibreOfficeKitDocumentClass, save_as), 2 * ptr_sz);
        assert_eq!(
            offset_of!(LibreOfficeKitDocumentClass, paint_tile),
            10 * ptr_sz
        );
        assert_eq!(
            offset_of!(LibreOfficeKitDocumentClass, get_document_size),
            12 * ptr_sz
        );
        assert_eq!(
            offset_of!(LibreOfficeKitDocumentClass, post_uno_command),
            17 * ptr_sz
        );
        assert_eq!(offset_of!(LibreOfficeKitDocumentClass, paste), 20 * ptr_sz);
        assert_eq!(
            offset_of!(LibreOfficeKitDocumentClass, get_command_values),
            23 * ptr_sz
        );
        assert_eq!(
            offset_of!(LibreOfficeKitDocumentClass, paint_part_tile),
            33 * ptr_sz
        );
        assert_eq!(LOK_CALLBACK_UNO_COMMAND_RESULT, 16);
        assert_eq!(LOK_CALLBACK_CELL_ADDRESS, 34);
    }

    #[test]
    fn vtable_bounds_check_rejects_short_vtable_without_oob_read() {
        let short_vtable = LibreOfficeKitDocumentClass {
            n_size: 4 * size_of::<usize>(), // Only fields 0..=3 present
            destroy: None,
            save_as: None,
            get_document_type: None,
            get_parts: None,
            get_part_page_rectangles: None,
            get_part: None,
            set_part: None,
            get_part_name: None,
            set_part_mode: None,
            paint_tile: None,
            get_tile_mode: None,
            get_document_size: None,
            initialize_for_rendering: None,
            register_callback: None,
            post_key_event: None,
            post_mouse_event: None,
            post_uno_command: None,
            set_text_selection: None,
            get_text_selection: None,
            paste: None,
            set_graphic_selection: None,
            reset_selection: None,
            get_command_values: None,
            set_client_zoom: None,
            set_client_visible_area: None,
            create_view: None,
            destroy_view: None,
            set_view: None,
            get_view: None,
            get_views_count: None,
            render_font: None,
            get_part_hash: None,
            paint_part_tile: None,
        };
        let p_class = ptr::addr_of!(short_vtable).cast::<u8>();
        let res: LokResult<Option<unsafe extern "C" fn(*mut LibreOfficeKitDocument)>> =
            read_vtable_slot(
                p_class,
                short_vtable.n_size,
                offset_of!(LibreOfficeKitDocumentClass, paint_part_tile),
                "paintPartTile",
            );
        assert!(matches!(
            res,
            Err(LokError::UnsupportedApi("paintPartTile"))
        ));
    }

    #[test]
    fn lok_instance_init_rejects_empty_profile_url_fail_closed() {
        let res = LokInstance::init(Path::new("/usr/lib/libreoffice/program"), "   ");
        assert!(matches!(res, Err(LokError::InvalidPath(_))));
    }

    #[test]
    fn apply_env_is_noop_when_values_already_match_and_parses_proc_threads() {
        assert!(apply_single_threaded_process_env(&[]).is_ok());
        assert_eq!(
            parse_proc_status_threads("Name:\tworker\nThreads:\t1\n"),
            Some(1)
        );
        assert_eq!(
            parse_proc_status_threads("Name:\tworker\nThreads:\t4\n"),
            Some(4)
        );
        assert_eq!(parse_proc_status_threads("Name:\tworker\n"), None);
    }

    #[test]
    fn callback_queue_barrier_ignores_unrelated_uno_results_and_wakes_on_barrier() {
        let queue = Arc::new(CallbackQueue::new());
        let prev = queue.barrier_ack_seq();
        assert_eq!(prev, 0);

        // Non-barrier UNO command result must NOT satisfy the barrier wait.
        queue.push(RawLokCallback {
            n_type: LOK_CALLBACK_UNO_COMMAND_RESULT,
            payload: Zeroizing::new(
                r#"{ "commandName": ".uno:Bold", "success": true }"#.to_owned(),
            ),
        });
        assert_eq!(queue.barrier_ack_seq(), 0);
        assert!(!queue.wait_for_barrier_ack(prev, Duration::from_millis(15)));

        // Barrier UNO completion arriving from a background thread wakes the waiter
        // immediately without polluting the drained user callback queue.
        let producer = Arc::clone(&queue);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            producer.push(RawLokCallback {
                n_type: LOK_CALLBACK_UNO_COMMAND_RESULT,
                payload: Zeroizing::new(
                    r#"{ "commandName": ".uno:ModifiedStatus", "success": false, "wasModified": false }"#
                        .to_owned(),
                ),
            });
        });

        assert!(queue.wait_for_barrier_ack(prev, Duration::from_secs(1)));
        assert_eq!(queue.barrier_ack_seq(), 1);
        assert!(handle.join().is_ok());

        let drained = queue.drain();
        assert_eq!(drained.len(), 1);
        assert!(drained[0].payload.contains(".uno:Bold"));
    }

    #[test]
    fn callback_queue_settles_on_events_and_recovers_barrier_flag() {
        let queue = Arc::new(CallbackQueue::new());
        assert!(!queue.is_barrier_unsupported());
        queue.mark_barrier_unsupported();
        assert!(queue.is_barrier_unsupported());

        let since_seq = queue.event_seq();
        let producer = Arc::clone(&queue);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            producer.push(RawLokCallback {
                n_type: LOK_CALLBACK_INVALIDATE_TILES,
                payload: Zeroizing::new("0, 0, 1000, 500, 0".to_owned()),
            });
        });

        let start = Instant::now();
        queue.wait_for_events_to_settle(
            since_seq,
            Duration::from_millis(200),
            Duration::from_millis(10),
            Duration::from_millis(250),
        );
        let elapsed = start.elapsed();
        assert!(handle.join().is_ok());
        assert!(
            elapsed < Duration::from_millis(150),
            "event settling should return promptly after quiet window, took {elapsed:?}"
        );
        assert_eq!(queue.drain().len(), 1);

        // If a barrier ack later arrives, `barrier_unsupported` clears automatically.
        queue.push(RawLokCallback {
            n_type: LOK_CALLBACK_UNO_COMMAND_RESULT,
            payload: Zeroizing::new(
                r#"{ "commandName": ".uno:ModifiedStatus", "success": true }"#.to_owned(),
            ),
        });
        assert!(!queue.is_barrier_unsupported());
    }

    #[cfg(unix)]
    #[test]
    fn select_library_candidate_rejects_symlinked_primary_even_with_real_merged()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let outside = root.path().join("outside");
        let mixed_dir = root.path().join("mixed_program");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(&mixed_dir)?;

        let (primary_name, merged_name) = crate::discovery::platform_lok_library_names();
        let outside_so = outside.join("evil_sentinel.so");
        std::fs::write(&outside_so, vec![0x7Fu8; 512])?;
        std::fs::write(mixed_dir.join(merged_name), vec![0x00u8; 512])?;
        std::os::unix::fs::symlink(&outside_so, mixed_dir.join(primary_name))?;

        let err = select_library_candidate(&mixed_dir);
        assert!(matches!(err, Err(LokError::InvalidPath(_))));
        Ok(())
    }

    #[test]
    fn copy_utf8_bytes_capped_preserves_multibyte_boundaries() {
        let s = "abc😀é";
        // "abc" (3 bytes) + "😀" (4 bytes = 7 total) + "é" (2 bytes = 9 total)
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 3), "abc");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 4), "abc");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 5), "abc");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 6), "abc");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 7), "abc😀");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 8), "abc😀");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 9), "abc😀é");
        assert_eq!(copy_utf8_bytes_capped(s.as_bytes(), 0), "");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_statfs_distinguishes_dev_shm_tmpfs_from_disk_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        if Path::new("/dev/shm").exists() {
            assert!(
                is_linux_ram_backed_fs(Path::new("/dev/shm"))?,
                "/dev/shm should be detected as tmpfs/ramfs on Linux"
            );
        }
        // Check a repo-local directory (on disk/overlayfs, not tmpfs).
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(
            !is_linux_ram_backed_fs(manifest_dir)?,
            "CARGO_MANIFEST_DIR should not be reported as tmpfs/ramfs"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fchmod_no_follow_rejects_symlinks_and_updates_readonly_regular_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"secret")?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400))?;

        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link)?;

        // Symlink MUST fail and MUST NOT mutate the target's mode.
        assert!(fchmod_no_follow(&link, 0o600, false).is_err());
        let mode_after_symlink = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        assert_eq!(mode_after_symlink, 0o400);

        // Regular read-only file succeeds and becomes 0o600.
        fchmod_no_follow(&target, 0o600, false)?;
        let mode_after_file = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        assert_eq!(mode_after_file, 0o600);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pdf_surface_rejects_empty_and_corrupt_bytes_safely() {
        let empty = macos_pdf_render::MacOsPdfSurface::from_pdf_bytes(Zeroizing::new(Vec::new()));
        assert!(matches!(empty, Err(LokError::EngineFailure(_))));

        let corrupt = macos_pdf_render::MacOsPdfSurface::from_pdf_bytes(Zeroizing::new(
            b"not a valid pdf payload".to_vec(),
        ));
        assert!(matches!(corrupt, Err(LokError::EngineFailure(_))));
    }
}
