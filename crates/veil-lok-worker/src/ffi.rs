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

use crate::discovery::validate_libreoffice_program_dir;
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
const VCL_QUEUE_BARRIER_UNO_COMMAND: &str = ".uno:ModifiedStatus";

/// Maximum buffered LOK callbacks retained before dropping oldest entries.
const MAX_QUEUED_CALLBACKS: usize = 4096;

/// Maximum payload length copied out of a single LOK callback `char*` (256 KiB).
const MAX_CALLBACK_PAYLOAD_BYTES: usize = 256 * 1024;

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

// --- Process-Startup Stdout Isolation & Single-Threaded Env Helpers ---

/// Duplicates process `stdout` (`FD 1` on Unix, `STD_OUTPUT_HANDLE` on Windows)
/// into a private owned [`File`] for binary `"VSPC"` IPC framing and redirects
/// standard output to `/dev/null` (`NUL` on Windows) so stray `LibreOffice` C++
/// diagnostics can never corrupt the binary IPC stream.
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

        if let Ok(devnull) = OpenOptions::new().write(true).open("/dev/null") {
            let null_fd = devnull.as_raw_fd();
            // SAFETY: Both `null_fd` (valid open `/dev/null` descriptor) and
            // `STDOUT_FILENO` are valid Unix descriptors; redirecting FD 1
            // isolates `VSPC` binary frames on `dup_fd` from C++ stdout noise.
            let _ = unsafe { libc::dup2(null_fd, libc::STDOUT_FILENO) };
        }

        // SAFETY: `dup_fd` is a newly created, uniquely owned open file descriptor
        // returned by `fcntl(F_DUPFD_CLOEXEC)` above.
        let file = unsafe { File::from_raw_fd(dup_fd) };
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

        if let Ok(nul_file) = OpenOptions::new().write(true).open("NUL") {
            let nul_raw = nul_file.into_raw_handle();
            // SAFETY: `nul_raw` is a valid open write handle to `NUL` now
            // transferred to the process's `STD_OUTPUT_HANDLE`.
            let set_ok = unsafe { SetStdHandle(STD_OUTPUT_HANDLE, nul_raw) };
            if set_ok == 0 {
                // SAFETY: `SetStdHandle` failed, so ownership of `nul_raw` was
                // not transferred; reclaim it so the handle is closed cleanly.
                let _reclaimed = unsafe { File::from_raw_handle(nul_raw) };
            }
        }

        // SAFETY: `dup_handle` is a uniquely owned Win32 handle returned by
        // `DuplicateHandle` above.
        let file = unsafe { File::from_raw_handle(dup_handle) };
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
///   background threads may exist), and on Linux verifies `/proc/self/status`
///   reports `Threads:\t1` before invoking `std::env::set_var`.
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

    for (key, value) in vars {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            continue;
        }
        // SAFETY: Runtime-enforced invariants immediately above guarantee:
        // (1) serialized under `LOK_INIT_LOCK`,
        // (2) `LOADED_LOK_LIBRARY` is uninitialized so no LibreOffice C++
        //     background threads have been spawned,
        // (3) on Linux `/proc/self/status` verified `Threads == 1` (single-threaded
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
    validate_libreoffice_program_dir(program_dir)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn load_lok_library_once(program_dir: &Path) -> LokResult<LoadedLokLibrary> {
    let lib_path = select_library_candidate(program_dir)?;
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

    Ok(LoadedLokLibrary {
        program_dir: program_dir.to_path_buf(),
        hook_2,
        _handle: handle as usize,
    })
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
    let mut wide: Vec<u16> = lib_path.as_os_str().encode_wide().collect();
    wide.push(0);

    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 absolute DLL path, and
    // `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`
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

    Ok(LoadedLokLibrary {
        program_dir: program_dir.to_path_buf(),
        hook_2,
        _handle: module as usize,
    })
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
            } else {
                if guard.events.len() >= MAX_QUEUED_CALLBACKS {
                    let _ = guard.events.pop_front();
                }
                guard.events.push_back(event);
            }
        }
        if is_barrier_ack {
            self.uno_result_cv.notify_all();
        }
    }

    fn barrier_ack_seq(&self) -> u64 {
        match self.state.lock() {
            Ok(guard) => guard.barrier_ack_seq,
            Err(poisoned) => poisoned.into_inner().barrier_ack_seq,
        }
    }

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
            // SAFETY: LibreOfficeKit invokes callbacks with either NULL or a
            // valid NUL-terminated UTF-8/ASCII C string for the duration of the
            // callback invocation.
            let cstr = unsafe { CStr::from_ptr(p_payload) };
            let bytes = cstr.to_bytes();
            let capped = &bytes[..bytes.len().min(MAX_CALLBACK_PAYLOAD_BYTES)];
            String::from_utf8_lossy(capped).into_owned()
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

        // Security invariant: ALWAYS invoke `libreofficekit_hook_2` with a
        // non-empty ephemeral `user_profile_url` (never `libreofficekit_hook`
        // or NULL profile URL, which would write into host `$HOME`).
        let hook2 = lib.hook_2;
        // SAFETY: `c_prog` and `c_profile` are valid NUL-terminated C strings
        // and `hook2` is the verified `libreofficekit_hook_2` entry point.
        let raw = unsafe { hook2(c_prog.as_ptr(), c_profile.as_ptr()) };

        if raw.is_null() {
            return Err(LokError::InitializationFailed(
                "libreofficekit_hook_2 returned NULL".to_owned(),
            ));
        }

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
        if ptr_to_free.is_null() {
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
    #[allow(unsafe_code)]
    pub(crate) fn load_document(&self, file_uri: &str) -> LokResult<LokDocument> {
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
            kit_raw: self.raw,
            callback_queue: Arc::clone(&queue),
            callback_raw_ptr: ptr::null(),
        };

        doc.initialize_for_rendering();
        doc.register_callback_queue(queue)?;
        Ok(doc)
    }
}

impl Drop for LokInstance {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.raw.is_null() {
            return;
        }
        if let Ok(destroy_fn) = load_kit_fn!(self.raw, destroy, "LibreOfficeKit::destroy") {
            // SAFETY: `self.raw` is a live `LibreOfficeKit*` being destroyed
            // exactly once on drop after all child `LokDocument`s have dropped.
            unsafe { destroy_fn(self.raw) };
        }
        self.raw = ptr::null_mut();
    }
}

/// Safe wrapper over a live `LibreOfficeKitDocument*` handle with panic-safe
/// callback queue ownership.
pub(crate) struct LokDocument {
    raw: *mut LibreOfficeKitDocument,
    kit_raw: *mut LibreOfficeKit,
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
// `Mutex` and drops `LokDocument` strictly before `LokInstance`.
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
        let name = copy_c_string_capped(raw_str, 4096);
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
    pub(crate) fn flush_pending_input_events(&self, timeout: Duration) -> LokResult<bool> {
        let prev_seq = self.callback_queue.barrier_ack_seq();
        self.post_uno_command(VCL_QUEUE_BARRIER_UNO_COMMAND, None, true)?;
        Ok(self.callback_queue.wait_for_barrier_ack(prev_seq, timeout))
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
        let result = copy_c_string_capped(raw_str, MAX_CALLBACK_PAYLOAD_BYTES);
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

    #[allow(unsafe_code)]
    pub(crate) fn save_as(&self, file_uri: &str, format: &str) -> LokResult<()> {
        let c_uri = CString::new(file_uri)
            .map_err(|_| LokError::InvalidPath("save file URI contains NUL".to_owned()))?;
        let c_fmt = CString::new(format)
            .map_err(|_| LokError::InvalidArgument("save format contains NUL".to_owned()))?;
        let f = load_doc_fn!(self.raw, save_as, "saveAs")?;
        // SAFETY: `self.raw` is a live `LibreOfficeKitDocument*`, `c_uri` and
        // `c_fmt` are valid NUL-terminated C strings, and NULL filter options
        // is explicitly accepted by LOK `saveAs`.
        let ok = unsafe { f(self.raw, c_uri.as_ptr(), c_fmt.as_ptr(), ptr::null()) };
        if ok == 0 {
            return Err(LokError::EngineFailure(
                "LibreOfficeKit saveAs failed".to_owned(),
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn free_lok_string(&self, ptr_to_free: *mut c_char) {
        if ptr_to_free.is_null() || self.kit_raw.is_null() {
            return;
        }
        if let Ok(free_fn) = load_kit_fn!(self.kit_raw, free_error, "freeError") {
            // SAFETY: `ptr_to_free` was allocated by LibreOfficeKit's CRT and
            // `free_fn` is `kit->pClass->freeError`.
            unsafe { free_fn(ptr_to_free) };
        }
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
    }
}

#[allow(unsafe_code)]
fn copy_c_string_capped(raw: *const c_char, max_bytes: usize) -> String {
    // SAFETY: Caller verified `raw` is a non-null NUL-terminated C string
    // returned by LibreOfficeKit.
    let cstr = unsafe { CStr::from_ptr(raw) };
    let bytes = cstr.to_bytes();
    let slice = &bytes[..bytes.len().min(max_bytes)];
    String::from_utf8_lossy(slice).into_owned()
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
}
