//! Audited memory-hygiene boundary for sensitive plaintext and key material.
//!
//! # Audit Boundary
//! This module is the **only** module in `veil-crypto` permitted to scope
//! `#[allow(unsafe_code)]` for OS-level memory pinning (`mlock`/`munlock` and
//! `madvise` on Unix/macOS, `VirtualLock`/`VirtualUnlock` on Windows),
//! page-aligned secret heap allocation, and async-signal-safe termination flags.
//!
//! Every `unsafe` block in this module enforces three invariants:
//! 1. Scoped to the smallest possible private helper function.
//! 2. Documented with an explicit `// SAFETY:` proof (`clippy::undocumented_unsafe_blocks`).
//! 3. Contains at most **one** unsafe operation (`clippy::multiple_unsafe_ops_per_block`).
//!
//! # Page Isolation Invariant
//! OS page-locking calls (`mlock`, `munlock`, `VirtualLock`, `VirtualUnlock`,
//! and Linux `madvise(..., MADV_DONTDUMP)`) operate at **whole-page granularity**
//! and are not reference-counted per sub-page slice on POSIX kernels. If two small
//! `Vec<u8>` secrets shared a 4 KiB / 16 KiB heap page, dropping the first buffer
//! and calling `munlock` would silently unpin the second live secret.
//!
//! [`LockedBuffer`] and [`SecretBuffer`] prevent this by allocating dedicated,
//! page-aligned, whole-page-rounded regions via [`std::alloc::alloc_zeroed`].
//! Every live non-empty buffer owns disjoint OS pages, scrubs the **entire**
//! page-rounded capacity via [`Zeroize`] prior to unlocking, and restores normal
//! page attributes before returning memory to the allocator.
//!
//! # `RLIMIT_MEMLOCK` / Working-Set Quota Policy
//! Unprivileged processes on Linux (default `RLIMIT_MEMLOCK` often 64 KiB–8 MiB
//! without `CAP_IPC_LOCK`), macOS, and Windows (process working-set quota) may hit
//! OS limits when pinning many or large buffers:
//! - [`MemoryLockPolicy::Required`] fails closed with [`CryptoError::MemoryLockFailed`],
//!   scrubbing and freeing the newly allocated pages before returning the error.
//!   Use this for high-assurance key material or strict compliance profiles.
//! - [`MemoryLockPolicy::BestEffort`] (the default for [`SecretBuffer::new`]) attempts
//!   `mlock` / `VirtualLock` and core-dump exclusion; if the kernel rejects pinning
//!   due to resource limits, the buffer records `is_locked() == false` and continues
//!   with page-isolated allocation, [`Zeroize`], [`ZeroizeOnDrop`], and explicit
//!   lifecycle purge guarantees.

use core::fmt;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering, compiler_fence};
use std::alloc::Layout;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Fallback page size (4 KiB) used only if the OS reports an invalid page size.
const FALLBACK_PAGE_SIZE: usize = 4096;

/// Async-signal-safe atomic recording the last received termination signal (`0` = none).
static TERMINATION_SIGNAL_RAW: AtomicI32 = AtomicI32::new(0);

/// Monotonic counter for [`PurgeRegistry`] callback registrations.
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

/// Policy governing OS memory-pinning (`mlock` / `VirtualLock`) and quota-exhaustion handling
/// (e.g. `RLIMIT_MEMLOCK` on Unix or process working-set quota on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MemoryLockPolicy {
    /// Fail closed with [`CryptoError::MemoryLockFailed`] if backing pages cannot
    /// be pinned into physical RAM against swap/paging.
    Required,
    /// Attempt to pin pages against swap, falling back gracefully while preserving
    /// page isolation and [`ZeroizeOnDrop`] scrubbing if OS limits reject pinning.
    #[default]
    BestEffort,
    /// Allocate page-isolated, core-dump-excluded (`MADV_DONTDUMP`), [`ZeroizeOnDrop`],
    /// and [`Purgeable`] memory **without** calling `mlock` / `VirtualLock`.
    ///
    /// Intended for bulk plaintext and streaming chunk buffers (multi-KiB to multi-MiB)
    /// so they never starve the tight process-wide `RLIMIT_MEMLOCK` / Windows `VirtualLock`
    /// working-set quotas reserved for cryptographic keys.
    NoLock,
}

impl MemoryLockPolicy {
    /// Returns the stricter of `self` and `other` (`Required > BestEffort > NoLock`),
    /// ensuring composite secret operations never downgrade a strict lock policy.
    #[must_use]
    pub const fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Required, _) | (_, Self::Required) => Self::Required,
            (Self::BestEffort, _) | (_, Self::BestEffort) => Self::BestEffort,
            (Self::NoLock, Self::NoLock) => Self::NoLock,
        }
    }
}

/// Deterministic, fail-closed-only test hooks for exercising OS memory-pinning
/// denial paths (`RLIMIT_MEMLOCK` / Windows working-set quota exhaustion) across
/// all platforms without requiring root/OS limit manipulation.
///
/// Compiled strictly behind the opt-in `test-hooks` feature (never enabled in
/// production binaries) and strictly fail-closed: it can only cause `os_lock_pages`
/// to return `Err`, never bypass a genuine OS lock failure.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static INJECTED_LOCK_FAIL_AFTER: AtomicUsize = AtomicUsize::new(usize::MAX);

    /// RAII guard that forces OS page locking (`os_lock_pages`) to fail closed
    /// after a configured number of successful lock calls, restoring normal
    /// behavior unconditionally on drop.
    #[derive(Debug)]
    pub struct ScopedMemoryLockFailureGuard {
        _private: (),
    }

    impl ScopedMemoryLockFailureGuard {
        /// Forces the very next OS memory-lock attempt (and all subsequent
        /// attempts until this guard is dropped) to fail closed.
        #[must_use]
        pub fn fail_immediately() -> Self {
            Self::fail_after(0)
        }

        /// Allows `successful_locks_before_denial` real OS lock calls to
        /// proceed, then forces every subsequent lock attempt to fail closed
        /// until this guard is dropped.
        #[must_use]
        pub fn fail_after(successful_locks_before_denial: usize) -> Self {
            // `usize::MAX` is reserved as the disabled sentinel.
            let clamped = successful_locks_before_denial.min(usize::MAX - 1);
            INJECTED_LOCK_FAIL_AFTER.store(clamped, Ordering::SeqCst);
            Self { _private: () }
        }
    }

    impl Drop for ScopedMemoryLockFailureGuard {
        fn drop(&mut self) {
            INJECTED_LOCK_FAIL_AFTER.store(usize::MAX, Ordering::SeqCst);
        }
    }

    pub(super) fn check_injected_lock_failure(len: usize) -> Result<(), String> {
        let mut cur = INJECTED_LOCK_FAIL_AFTER.load(Ordering::SeqCst);
        let denied = loop {
            if cur == usize::MAX {
                break false;
            }
            if cur == 0 {
                break true;
            }
            match INJECTED_LOCK_FAIL_AFTER.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break false,
                Err(next) => cur = next,
            }
        };
        if denied {
            Err(format!(
                "simulated OS memory-lock denial (RLIMIT_MEMLOCK / working-set quota exceeded for {len} bytes)"
            ))
        } else {
            Ok(())
        }
    }
}

/// Internal outcome of OS page-pinning and core-dump exclusion calls.
#[derive(Debug, Clone, Copy)]
struct OsPinOutcome {
    locked: bool,
    core_dump_excluded: bool,
}

/// Queries the runtime OS memory page size once and caches it as a valid power-of-two.
fn system_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let detected = detect_os_page_size();
        if detected >= 512 && detected.is_power_of_two() {
            detected
        } else {
            FALLBACK_PAGE_SIZE
        }
    })
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn detect_os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query taking no pointers.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw).unwrap_or(FALLBACK_PAGE_SIZE)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn detect_os_page_size() -> usize {
    use core::mem::MaybeUninit;
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    let mut info = MaybeUninit::<SYSTEM_INFO>::zeroed();
    let info_ptr = info.as_mut_ptr();
    // SAFETY: `info_ptr` points to valid, writable `SYSTEM_INFO` storage for `GetSystemInfo`.
    unsafe { GetSystemInfo(info_ptr) };
    // SAFETY: `GetSystemInfo` initializes all fields of `SYSTEM_INFO` unconditionally.
    let initialized = unsafe { info.assume_init() };
    usize::try_from(initialized.dwPageSize).unwrap_or(FALLBACK_PAGE_SIZE)
}

#[cfg(not(any(unix, windows)))]
fn detect_os_page_size() -> usize {
    FALLBACK_PAGE_SIZE
}

/// Pins `[ptr, ptr + len)` into physical RAM (`mlock` / `VirtualLock`).
#[cfg(unix)]
#[allow(unsafe_code)]
fn os_lock_pages(ptr: NonNull<u8>, len: usize) -> Result<(), String> {
    #[cfg(feature = "test-hooks")]
    test_hooks::check_injected_lock_failure(len)?;

    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` points to an exclusively owned, page-aligned allocation of `len` bytes.
    let rc = unsafe { libc::mlock(addr, len) };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        Err(format!("mlock({len} bytes) failed: {err}"))
    }
}

/// Pins `[ptr, ptr + len)` into the process working set (`VirtualLock`).
///
/// Windows processes start with a tight default minimum working set (~30 lockable
/// pages / ~120 KiB). When multiple concurrent keys or WKEK chains exceed that
/// default, `VirtualLock` fails with `ERROR_WORKING_SET_QUOTA` (1453). On that
/// specific error, this helper attempts a single bounded minimum working-set
/// increase via `SetProcessWorkingSetSize` (capped at 8 MiB) and retries
/// `VirtualLock`, failing closed if the OS denies the quota increase or retry.
#[cfg(windows)]
#[allow(unsafe_code)]
fn os_lock_pages(ptr: NonNull<u8>, len: usize) -> Result<(), String> {
    use std::sync::Mutex;
    use windows_sys::Win32::System::Memory::{
        GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx, VirtualLock,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const ERROR_WORKING_SET_QUOTA: i32 = 1453;
    const WORKING_SET_GROWTH_STEP: usize = 256 * 1024;
    const MAX_AUTO_WORKING_SET_MIN: usize = 8 * 1024 * 1024;
    const WORKING_SET_MAX_HEADROOM: usize = 2 * 1024 * 1024;
    static WS_RESIZE_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(feature = "test-hooks")]
    test_hooks::check_injected_lock_failure(len)?;

    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` points to an exclusively owned, page-aligned allocation of `len` bytes.
    let ok = unsafe { VirtualLock(addr, len) };
    if ok != 0 {
        return Ok(());
    }

    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_WORKING_SET_QUOTA) {
        return Err(format!("VirtualLock({len} bytes) failed: {err}"));
    }

    let _guard = WS_RESIZE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Retry once under the lock in case a concurrent thread already raised the quota.
    // SAFETY: `addr` points to an exclusively owned, page-aligned allocation of `len` bytes.
    if unsafe { VirtualLock(addr, len) } != 0 {
        return Ok(());
    }

    // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle and requires no cleanup.
    let proc_handle = unsafe { GetCurrentProcess() };
    let mut min_ws: usize = 0;
    let mut max_ws: usize = 0;
    let mut flags: u32 = 0;
    // SAFETY: `min_ws`, `max_ws`, and `flags` are valid writable out-parameters for `proc_handle`.
    let got_ws = unsafe {
        GetProcessWorkingSetSizeEx(
            proc_handle,
            &raw mut min_ws,
            &raw mut max_ws,
            &raw mut flags,
        )
    };
    if got_ws != 0 && min_ws < MAX_AUTO_WORKING_SET_MIN {
        let growth = len.max(WORKING_SET_GROWTH_STEP);
        let target_min = min_ws.saturating_add(growth).min(MAX_AUTO_WORKING_SET_MIN);
        let target_max = max_ws.max(target_min.saturating_add(WORKING_SET_MAX_HEADROOM));
        // SAFETY: `proc_handle` is the current process pseudo-handle and `target_max >= target_min`.
        let resized =
            unsafe { SetProcessWorkingSetSizeEx(proc_handle, target_min, target_max, flags) };
        if resized != 0 {
            // SAFETY: `addr` points to an exclusively owned, page-aligned allocation of `len` bytes.
            if unsafe { VirtualLock(addr, len) } != 0 {
                return Ok(());
            }
        }
    }

    let retry_err = std::io::Error::last_os_error();
    Err(format!("VirtualLock({len} bytes) failed: {retry_err}"))
}

#[cfg(not(any(unix, windows)))]
fn os_lock_pages(_ptr: NonNull<u8>, len: usize) -> Result<(), String> {
    #[cfg(feature = "test-hooks")]
    test_hooks::check_injected_lock_failure(len)?;
    let _ = len;
    Err("OS page locking is unsupported on this target".to_owned())
}

/// Unpins `[ptr, ptr + len)` after secret bytes have been zeroized.
#[cfg(unix)]
#[allow(unsafe_code)]
fn os_unlock_pages(ptr: NonNull<u8>, len: usize) {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` match the page-aligned allocation previously passed to `mlock`.
    let _ = unsafe { libc::munlock(addr, len) };
}

/// Unpins `[ptr, ptr + len)` on Windows after secret bytes have been zeroized.
#[cfg(windows)]
#[allow(unsafe_code)]
fn os_unlock_pages(ptr: NonNull<u8>, len: usize) {
    use windows_sys::Win32::System::Memory::VirtualUnlock;

    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` match the page-aligned allocation previously passed to `VirtualLock`.
    let _ = unsafe { VirtualUnlock(addr, len) };
}

#[cfg(not(any(unix, windows)))]
fn os_unlock_pages(_ptr: NonNull<u8>, _len: usize) {}

/// Marks `[ptr, ptr + len)` to be excluded from core dumps (or zeroed on unwire on Apple).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn os_exclude_core_dump(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` is page-aligned and `len` is a page-size multiple owned exclusively by caller.
    let rc = unsafe { libc::madvise(addr, len, libc::MADV_DONTDUMP) };
    rc == 0
}

#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn os_exclude_core_dump(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` is page-aligned and `len` is a page-size multiple owned exclusively by caller.
    let rc = unsafe { libc::madvise(addr, len, libc::MADV_ZERO_WIRED_PAGES) };
    rc == 0
}

#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
#[allow(unsafe_code)]
fn os_exclude_core_dump(ptr: NonNull<u8>, len: usize) -> bool {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` is page-aligned and `len` is a page-size multiple owned exclusively by caller.
    let rc = unsafe { libc::madvise(addr, len, libc::MADV_NOCORE) };
    rc == 0
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
fn os_exclude_core_dump(_ptr: NonNull<u8>, _len: usize) -> bool {
    false
}

/// Restores default core-dump eligibility after zeroization and before returning pages to heap.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn os_restore_core_dump(ptr: NonNull<u8>, len: usize) {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` describe the already-zeroized page-aligned region prior to dealloc.
    let _ = unsafe { libc::madvise(addr, len, libc::MADV_DODUMP) };
}

#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
#[allow(unsafe_code)]
fn os_restore_core_dump(ptr: NonNull<u8>, len: usize) {
    let addr = ptr.as_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `addr` and `len` describe the already-zeroized page-aligned region prior to dealloc.
    let _ = unsafe { libc::madvise(addr, len, libc::MADV_CORE) };
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
fn os_restore_core_dump(_ptr: NonNull<u8>, _len: usize) {}

/// Allocates zero-initialized, page-aligned memory of `layout`.
#[allow(unsafe_code)]
fn alloc_page_aligned_zeroed(layout: Layout) -> Result<NonNull<u8>, CryptoError> {
    // SAFETY: `layout.size() > 0` is verified by the caller before invoking `alloc_zeroed`.
    let raw_ptr = unsafe { std::alloc::alloc_zeroed(layout) };
    NonNull::new(raw_ptr).ok_or_else(|| {
        CryptoError::MemoryAllocationFailed(format!(
            "allocator returned null for {} bytes (align {})",
            layout.size(),
            layout.align()
        ))
    })
}

/// Deallocates page-aligned memory previously allocated with `alloc_page_aligned_zeroed`.
#[allow(unsafe_code)]
fn dealloc_page_aligned(ptr: NonNull<u8>, layout: Layout) {
    let raw_ptr = ptr.as_ptr();
    // SAFETY: `raw_ptr` was allocated via `alloc_zeroed` with the identical `layout` and is never aliased.
    unsafe { std::alloc::dealloc(raw_ptr, layout) };
}

/// Overwrites `[ptr, ptr + len)` with zeros and emits a sequential-consistency compiler fence.
///
/// # Safety
/// If `len > 0`, `ptr` must point to a valid, initialized, aligned, and uniquely accessed
/// allocation of at least `len` writable bytes.
#[allow(unsafe_code)]
unsafe fn zeroize_raw_pages(ptr: NonNull<u8>, len: usize) {
    if len == 0 {
        return;
    }
    let raw_ptr = ptr.as_ptr();
    // SAFETY: Caller guarantees `[raw_ptr, raw_ptr + len)` is valid, initialized, and uniquely borrowed.
    let slice = unsafe { core::slice::from_raw_parts_mut(raw_ptr, len) };
    slice.zeroize();
    compiler_fence(Ordering::SeqCst);
}

/// Computes a whole-page-rounded [`Layout`] for `len` bytes (`len > 0`).
fn compute_page_layout(len: usize) -> Result<Layout, CryptoError> {
    let page_size = system_page_size();
    let rem = len % page_size;
    let rounded = if rem == 0 {
        len
    } else {
        let pad = page_size - rem;
        len.checked_add(pad).ok_or_else(|| {
            CryptoError::MemoryAllocationFailed(
                "requested secret buffer size overflowed".to_owned(),
            )
        })?
    };
    Layout::from_size_align(rounded, page_size)
        .map_err(|err| CryptoError::MemoryAllocationFailed(format!("invalid page layout: {err}")))
}

/// Trait implemented by all in-memory secret containers and keys that support
/// immediate zeroization hooks across document and process lifecycle events.
pub trait Purgeable {
    /// Immediately overwrites all secret material with zeros and marks the container purged.
    fn purge(&mut self);

    /// Returns `true` if this container has been explicitly purged.
    fn is_purged(&self) -> bool;
}

/// Page-aligned, swap-pinned (`mlock` / `VirtualLock`), core-dump-excluded byte buffer
/// that scrubs its entire backing pages with [`Zeroize`] on [`LockedBuffer::purge`] or [`Drop`].
///
/// See module-level documentation for the page-isolation invariant and
/// [`MemoryLockPolicy`] behavior when `RLIMIT_MEMLOCK` is exceeded.
pub struct LockedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    layout: Option<Layout>,
    policy: MemoryLockPolicy,
    locked: bool,
    core_dump_excluded: bool,
    purged: bool,
}

#[allow(unsafe_code)]
// SAFETY: `LockedBuffer` uniquely owns its heap allocation with no shared unsynchronized state,
// matching the ownership semantics of `Box<[u8]>` and `Vec<u8>`.
unsafe impl Send for LockedBuffer {}

#[allow(unsafe_code)]
// SAFETY: Shared `&LockedBuffer` references only allow immutable slice reads (`&[u8]`) with no interior mutability.
unsafe impl Sync for LockedBuffer {}

impl LockedBuffer {
    /// Allocates a zero-initialized [`LockedBuffer`] of `len` bytes under `policy`.
    pub fn new_zeroed(len: usize, policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        Self::allocate_with_locker(len, policy, os_lock_pages)
    }

    /// Allocates a [`LockedBuffer`] populated from `bytes` under `policy`.
    pub fn from_slice(bytes: &[u8], policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let mut buf = Self::new_zeroed(bytes.len(), policy)?;
        buf.as_mut_slice().copy_from_slice(bytes);
        Ok(buf)
    }

    /// Copies `bytes` into a new [`LockedBuffer`] and **immediately zeroizes** the source `Vec<u8>`,
    /// even if allocation or strict memory locking fails.
    pub fn from_vec(mut bytes: Vec<u8>, policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let result = Self::from_slice(&bytes, policy);
        bytes.zeroize();
        result
    }

    /// Internal constructor accepting an injectable page-locking function so unit tests
    /// can deterministically exercise `RLIMIT_MEMLOCK` failure handling on every OS.
    #[allow(unsafe_code)]
    fn allocate_with_locker<F>(
        len: usize,
        policy: MemoryLockPolicy,
        locker: F,
    ) -> Result<Self, CryptoError>
    where
        F: FnOnce(NonNull<u8>, usize) -> Result<(), String>,
    {
        if len == 0 {
            return Ok(Self {
                ptr: NonNull::dangling(),
                len: 0,
                layout: None,
                policy,
                locked: false,
                core_dump_excluded: false,
                purged: false,
            });
        }

        let layout = compute_page_layout(len)?;
        let ptr = alloc_page_aligned_zeroed(layout)?;
        let core_dump_excluded = os_exclude_core_dump(ptr, layout.size());

        let outcome = match policy {
            MemoryLockPolicy::NoLock => OsPinOutcome {
                locked: false,
                core_dump_excluded,
            },
            MemoryLockPolicy::Required | MemoryLockPolicy::BestEffort => {
                match locker(ptr, layout.size()) {
                    Ok(()) => OsPinOutcome {
                        locked: true,
                        core_dump_excluded,
                    },
                    Err(reason) => match policy {
                        MemoryLockPolicy::Required => {
                            // SAFETY: `ptr` was freshly allocated via `alloc_zeroed(layout)` and has no aliases.
                            unsafe { zeroize_raw_pages(ptr, layout.size()) };
                            if core_dump_excluded {
                                os_restore_core_dump(ptr, layout.size());
                            }
                            dealloc_page_aligned(ptr, layout);
                            return Err(CryptoError::MemoryLockFailed(reason));
                        }
                        MemoryLockPolicy::BestEffort | MemoryLockPolicy::NoLock => OsPinOutcome {
                            locked: false,
                            core_dump_excluded,
                        },
                    },
                }
            }
        };

        Ok(Self {
            ptr,
            len,
            layout: Some(layout),
            policy,
            locked: outcome.locked,
            core_dump_excluded: outcome.core_dump_excluded,
            purged: false,
        })
    }

    /// Clones this buffer into a distinct page-isolated [`LockedBuffer`] under the same policy.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        if self.purged {
            return Err(CryptoError::SecretPurged);
        }
        Self::from_slice(self.as_slice(), self.policy)
    }

    /// Borrows the underlying initialized bytes, binding the slice lifetime directly to `&self`.
    /// Returns `&[]` if empty or purged.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        let raw_ptr = self.ptr.as_ptr().cast_const();
        // SAFETY: `self.ptr` owns at least `self.len` initialized bytes and `&self` prevents mutable aliasing.
        unsafe { core::slice::from_raw_parts(raw_ptr, self.len) }
    }

    /// Mutably borrows the underlying initialized bytes, binding the slice lifetime directly to `&mut self`.
    /// Returns `&mut []` if empty or purged.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        let raw_ptr = self.ptr.as_ptr();
        // SAFETY: `self.ptr` owns at least `self.len` initialized bytes and `&mut self` guarantees exclusivity.
        unsafe { core::slice::from_raw_parts_mut(raw_ptr, self.len) }
    }

    /// Borrows the underlying bytes, returning [`CryptoError::SecretPurged`] if [`Self::purge`] ran.
    pub fn try_as_slice(&self) -> Result<&[u8], CryptoError> {
        if self.purged {
            return Err(CryptoError::SecretPurged);
        }
        Ok(self.as_slice())
    }

    /// Mutably borrows the underlying bytes, returning [`CryptoError::SecretPurged`] if [`Self::purge`] ran.
    pub fn try_as_mut_slice(&mut self) -> Result<&mut [u8], CryptoError> {
        if self.purged {
            return Err(CryptoError::SecretPurged);
        }
        Ok(self.as_mut_slice())
    }

    /// Returns the logical length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer currently holds zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the page-rounded physical allocation size in bytes (`0` when empty or purged).
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.layout.map_or(0, |l| l.size())
    }

    /// Returns `true` if the backing OS pages are currently pinned against swap (`mlock`/`VirtualLock`).
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns `true` if the backing pages were marked excluded from OS core dumps.
    #[must_use]
    pub const fn is_core_dump_excluded(&self) -> bool {
        self.core_dump_excluded
    }

    /// Returns the [`MemoryLockPolicy`] under which this buffer was created.
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.policy
    }

    /// Returns `true` if [`LockedBuffer::purge`] has been invoked on this buffer.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.purged
    }

    /// Immediately overwrites all backing pages (including slack capacity) with zeros,
    /// unlocks physical RAM pages, restores page attributes, and deallocates the buffer.
    #[allow(unsafe_code)]
    pub fn purge(&mut self) {
        if let Some(layout) = self.layout.take() {
            // SAFETY: `&mut self` holds unique ownership of `self.ptr` over `layout.size()` bytes.
            unsafe { zeroize_raw_pages(self.ptr, layout.size()) };
            if self.core_dump_excluded {
                os_restore_core_dump(self.ptr, layout.size());
                self.core_dump_excluded = false;
            }
            if self.locked {
                os_unlock_pages(self.ptr, layout.size());
                self.locked = false;
            }
            dealloc_page_aligned(self.ptr, layout);
        }
        self.ptr = NonNull::dangling();
        self.len = 0;
        self.purged = true;
    }
}

impl Zeroize for LockedBuffer {
    #[allow(unsafe_code)]
    fn zeroize(&mut self) {
        if let Some(layout) = self.layout {
            // SAFETY: `&mut self` holds unique ownership of `self.ptr` over `layout.size()` bytes.
            unsafe { zeroize_raw_pages(self.ptr, layout.size()) };
        }
    }
}

impl Drop for LockedBuffer {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for LockedBuffer {}

impl Purgeable for LockedBuffer {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for LockedBuffer {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.as_slice().ct_eq(other.as_slice())
    }
}

impl PartialEq for LockedBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for LockedBuffer {}

impl fmt::Debug for LockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LockedBuffer([REDACTED; {} bytes, locked={}, purged={}])",
            self.len, self.locked, self.purged
        )
    }
}

/// High-level page-pinned secret container for cryptographic keys, intermediate KDF/ECDH
/// material, and decrypted document buffers.
///
/// Intentionally omits `Serialize` and `Display` so raw keys or plaintext buffers
/// cannot be serialized into network payloads or formatted into logs.
pub struct SecretBuffer {
    inner: LockedBuffer,
}

impl SecretBuffer {
    /// Creates a [`SecretBuffer`] from `bytes` using [`MemoryLockPolicy::BestEffort`].
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, CryptoError> {
        Self::with_policy(bytes, MemoryLockPolicy::BestEffort)
    }

    /// Creates a [`SecretBuffer`] from `bytes` under an explicit [`MemoryLockPolicy`].
    pub fn with_policy(
        bytes: impl AsRef<[u8]>,
        policy: MemoryLockPolicy,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: LockedBuffer::from_slice(bytes.as_ref(), policy)?,
        })
    }

    /// Moves `bytes` into a page-pinned [`SecretBuffer`] and immediately zeroizes the input `Vec<u8>`.
    pub fn from_vec(bytes: Vec<u8>, policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: LockedBuffer::from_vec(bytes, policy)?,
        })
    }

    /// Copies `bytes` into a page-pinned [`SecretBuffer`] and immediately zeroizes `bytes`,
    /// even if allocation or [`MemoryLockPolicy::Required`] pinning fails.
    pub fn from_mut_slice(bytes: &mut [u8], policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        let result = LockedBuffer::from_slice(bytes, policy).map(|inner| Self { inner });
        bytes.zeroize();
        result
    }

    /// Allocates a zero-initialized [`SecretBuffer`] of `len` bytes under `policy`.
    pub fn zeroed(len: usize, policy: MemoryLockPolicy) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: LockedBuffer::new_zeroed(len, policy)?,
        })
    }

    /// Clones this secret into a separate page-isolated [`SecretBuffer`].
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    /// Borrows the secret bytes. Returns `&[]` if empty or purged.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Mutably borrows the secret bytes.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.inner.as_mut_slice()
    }

    /// Borrows the secret bytes, returning [`CryptoError::SecretPurged`] if purged.
    pub fn try_as_slice(&self) -> Result<&[u8], CryptoError> {
        self.inner.try_as_slice()
    }

    /// Borrows the secret as a fixed-size byte array `&[u8; N]`, validating both
    /// purge status and exact key length without copying secret bytes onto the stack.
    pub fn try_as_array<const N: usize>(&self) -> Result<&[u8; N], CryptoError> {
        let slice = self.try_as_slice()?;
        slice.try_into().map_err(|_| CryptoError::InvalidKeyLength {
            expected: N,
            actual: slice.len(),
        })
    }

    /// Mutably borrows the secret bytes, returning [`CryptoError::SecretPurged`] if purged.
    pub fn try_as_mut_slice(&mut self) -> Result<&mut [u8], CryptoError> {
        self.inner.try_as_mut_slice()
    }

    /// Executes `f` with scoped read-only access to the underlying secret bytes,
    /// returning [`CryptoError::SecretPurged`] without invoking `f` if [`Self::purge`] ran.
    ///
    /// Immediately scrubs the transient stack frame via [`crate::envelope::scrub_stack_frame`]
    /// on return (including `Ok`, `Err`, and panic unwind paths via an RAII drop guard) so
    /// intermediate registers or stack copies created inside `f` do not linger.
    pub fn with_lock<T, F>(&self, f: F) -> Result<T, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<T, CryptoError>,
    {
        struct StackScrubGuard;
        impl Drop for StackScrubGuard {
            fn drop(&mut self) {
                crate::envelope::scrub_stack_frame();
            }
        }

        let slice = self.try_as_slice()?;
        let _scrub_guard = StackScrubGuard;
        f(slice)
    }

    /// Executes `f` with scoped mutable access to the underlying secret bytes,
    /// returning [`CryptoError::SecretPurged`] without invoking `f` if [`Self::purge`] ran,
    /// and scrubbing the transient stack frame via an RAII drop guard on all exit paths.
    pub fn with_lock_mut<T, F>(&mut self, f: F) -> Result<T, CryptoError>
    where
        F: FnOnce(&mut [u8]) -> Result<T, CryptoError>,
    {
        struct StackScrubGuard;
        impl Drop for StackScrubGuard {
            fn drop(&mut self) {
                crate::envelope::scrub_stack_frame();
            }
        }

        let slice = self.try_as_mut_slice()?;
        let _scrub_guard = StackScrubGuard;
        f(slice)
    }

    /// Returns the logical secret length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret holds zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns the page-rounded backing size in bytes.
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.inner.allocated_bytes()
    }

    /// Returns `true` if the backing pages are currently pinned via `mlock` / `VirtualLock`.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.inner.is_locked()
    }

    /// Returns `true` if core-dump exclusion was applied to the backing pages.
    #[must_use]
    pub const fn is_core_dump_excluded(&self) -> bool {
        self.inner.is_core_dump_excluded()
    }

    /// Returns the active [`MemoryLockPolicy`].
    #[must_use]
    pub const fn policy(&self) -> MemoryLockPolicy {
        self.inner.policy()
    }

    /// Returns `true` if [`SecretBuffer::purge`] has been invoked.
    #[must_use]
    pub const fn is_purged(&self) -> bool {
        self.inner.is_purged()
    }

    /// Immediately overwrites, unlocks, and releases the secret backing pages.
    pub fn purge(&mut self) {
        self.inner.purge();
    }
}

impl Zeroize for SecretBuffer {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBuffer {}

impl Purgeable for SecretBuffer {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        Self::is_purged(self)
    }
}

impl ConstantTimeEq for SecretBuffer {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.inner.ct_eq(&other.inner)
    }
}

impl PartialEq for SecretBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SecretBuffer {}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretBuffer([REDACTED; {} bytes, locked={}, purged={}])",
            self.len(),
            self.is_locked(),
            self.is_purged()
        )
    }
}

/// Infallible self-scrubbing byte wrapper that redacts debug output and implements
/// [`Zeroize`], [`ZeroizeOnDrop`], [`Purgeable`], and constant-time equality.
///
/// For swap-pinned OS page isolation, prefer [`LockedBuffer`] or [`SecretBuffer`].
#[derive(Clone)]
pub struct SecretBytes {
    inner: Vec<u8>,
    purged: bool,
}

impl SecretBytes {
    /// Wraps sensitive bytes in a self-scrubbing container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: bytes,
            purged: false,
        }
    }

    /// Borrows the underlying sensitive bytes without cloning.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the byte length of the secret buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret buffer contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Immediately overwrites the backing buffer capacity with zeros and clears its length.
    pub fn purge(&mut self) {
        self.inner.zeroize();
        self.purged = true;
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.purge();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl Purgeable for SecretBytes {
    fn purge(&mut self) {
        Self::purge(self);
    }

    fn is_purged(&self) -> bool {
        self.purged
    }
}

impl ConstantTimeEq for SecretBytes {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.inner.ct_eq(&other.inner)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.inner.len())
    }
}

/// Lifecycle transition triggering immediate secret zeroization across a [`PurgeRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PurgeReason {
    /// Open document or decrypted stream was closed.
    FileClose,
    /// Active viewer/editor switched to another document.
    DocumentTransition,
    /// User or session exceeded configured inactivity timeout.
    IdleTimeout,
    /// Application shutdown or OS termination signal (`SIGINT` / `SIGTERM`).
    AppTermination,
}

/// Summary returned after executing an explicit purge trigger on [`PurgeRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    /// Lifecycle reason that initiated the purge.
    pub reason: PurgeReason,
    /// Number of live registered [`Purgeable`] secret containers scrubbed.
    pub purged_targets: usize,
    /// Number of registered notification callbacks invoked.
    pub callbacks_invoked: usize,
}

/// Thread-safe handle to a secret container managed by a [`PurgeRegistry`].
pub struct SharedSecretHandle<T: Purgeable> {
    inner: Arc<Mutex<T>>,
}

impl<T: Purgeable> Clone for SharedSecretHandle<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: Purgeable> SharedSecretHandle<T> {
    /// Executes `f` with exclusive access to the underlying secret container,
    /// recovering cleanly even if a previous caller panicked while holding the mutex.
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut guard)
    }

    /// Immediately purges this secret container.
    pub fn purge_now(&self) {
        self.with_lock(Purgeable::purge);
    }

    /// Returns `true` if the underlying secret has been purged.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.with_lock(|secret| secret.is_purged())
    }
}

impl<T: Purgeable> fmt::Debug for SharedSecretHandle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SharedSecretHandle([REDACTED; purged={}])",
            self.is_purged()
        )
    }
}

type PurgeHookFn = Box<dyn FnMut(PurgeReason) + Send + 'static>;

#[derive(Default)]
struct PurgeRegistryState {
    targets: Vec<Weak<Mutex<dyn Purgeable + Send>>>,
    hooks: Vec<(u64, Arc<Mutex<PurgeHookFn>>)>,
}

/// Coordinates deterministic, immediate zeroization of registered [`Purgeable`] secrets
/// and cleanup callbacks upon file close, document transition, idle timeout, and
/// application termination (including graceful OS signal handling).
#[derive(Clone, Default)]
pub struct PurgeRegistry {
    state: Arc<Mutex<PurgeRegistryState>>,
}

impl PurgeRegistry {
    /// Creates an empty [`PurgeRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps `secret` in a [`SharedSecretHandle`] and registers a weak reference so that
    /// any lifecycle trigger immediately scrubs `secret` in place while it remains alive.
    #[must_use]
    pub fn register_secret<T>(&self, secret: T) -> SharedSecretHandle<T>
    where
        T: Purgeable + Send + 'static,
    {
        let arc = Arc::new(Mutex::new(secret));
        let trait_arc: Arc<Mutex<dyn Purgeable + Send>> = arc.clone();
        let weak = Arc::downgrade(&trait_arc);

        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.targets.retain(|entry| entry.strong_count() > 0);
        guard.targets.push(weak);
        drop(guard);

        SharedSecretHandle { inner: arc }
    }

    /// Registers an explicit callback invoked whenever [`Self::trigger`] fires.
    /// Returns a hook identifier suitable for [`Self::unregister_hook`].
    pub fn register_hook<F>(&self, callback: F) -> u64
    where
        F: FnMut(PurgeReason) + Send + 'static,
    {
        let id = NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed);
        let hook_arc: Arc<Mutex<PurgeHookFn>> = Arc::new(Mutex::new(Box::new(callback)));
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.hooks.push((id, hook_arc));
        id
    }

    /// Removes a previously registered callback by identifier. Returns `true` if removed.
    #[allow(clippy::must_use_candidate)]
    pub fn unregister_hook(&self, hook_id: u64) -> bool {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let before = guard.hooks.len();
        guard.hooks.retain(|(id, _)| *id != hook_id);
        guard.hooks.len() < before
    }

    /// Immediately zeroizes all live registered secrets and runs all registered hooks.
    ///
    /// Snapshots targets and hooks under `self.state` and releases the registry mutex
    /// **before** acquiring any target mutex or invoking user callbacks, preventing both
    /// AB-BA lock-order inversion with [`SharedSecretHandle::with_lock`] and re-entrant
    /// deadlocks when callbacks mutate or format the [`PurgeRegistry`].
    #[allow(clippy::must_use_candidate)]
    pub fn trigger(&self, reason: PurgeReason) -> PurgeReport {
        let (live_targets, live_hooks) = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };

            let mut targets = Vec::with_capacity(guard.targets.len());
            guard.targets.retain(|weak| {
                if let Some(strong) = weak.upgrade() {
                    targets.push(strong);
                    true
                } else {
                    false
                }
            });

            let hooks: Vec<Arc<Mutex<PurgeHookFn>>> = guard
                .hooks
                .iter()
                .map(|(_, hook)| Arc::clone(hook))
                .collect();

            (targets, hooks)
        };

        let mut purged_targets = 0usize;
        for target in &live_targets {
            let mut target_guard = match target.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            target_guard.purge();
            purged_targets += 1;
        }

        let mut callbacks_invoked = 0usize;
        for hook in &live_hooks {
            let mut hook_guard = match hook.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            (hook_guard)(reason);
            callbacks_invoked += 1;
        }

        PurgeReport {
            reason,
            purged_targets,
            callbacks_invoked,
        }
    }

    /// Triggers immediate zeroization for [`PurgeReason::FileClose`].
    #[allow(clippy::must_use_candidate)]
    pub fn on_file_close(&self) -> PurgeReport {
        self.trigger(PurgeReason::FileClose)
    }

    /// Triggers immediate zeroization for [`PurgeReason::DocumentTransition`].
    #[allow(clippy::must_use_candidate)]
    pub fn on_document_transition(&self) -> PurgeReport {
        self.trigger(PurgeReason::DocumentTransition)
    }

    /// Triggers immediate zeroization for [`PurgeReason::IdleTimeout`].
    #[allow(clippy::must_use_candidate)]
    pub fn on_idle_timeout(&self) -> PurgeReport {
        self.trigger(PurgeReason::IdleTimeout)
    }

    /// Triggers immediate zeroization for [`PurgeReason::AppTermination`].
    #[allow(clippy::must_use_candidate)]
    pub fn on_app_termination(&self) -> PurgeReport {
        self.trigger(PurgeReason::AppTermination)
    }

    /// Creates an RAII [`TerminationPurgeGuard`] that automatically triggers
    /// [`PurgeReason::AppTermination`] when dropped at process or session teardown.
    #[must_use]
    pub fn termination_guard(&self) -> TerminationPurgeGuard {
        TerminationPurgeGuard {
            registry: self.clone(),
        }
    }

    /// Checks whether the async-signal-safe termination flag was set (via OS signal or
    /// [`record_termination_signal`]), atomically clears it, and triggers
    /// [`PurgeReason::AppTermination`].
    pub fn poll_signal_and_purge(&self) -> Option<(i32, PurgeReport)> {
        let sig = TERMINATION_SIGNAL_RAW.swap(0, Ordering::SeqCst);
        if sig != 0 {
            Some((sig, self.on_app_termination()))
        } else {
            None
        }
    }
}

impl fmt::Debug for PurgeRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (targets, hooks) = match self.state.lock() {
            Ok(g) => (g.targets.len(), g.hooks.len()),
            Err(poisoned) => {
                let g = poisoned.into_inner();
                (g.targets.len(), g.hooks.len())
            }
        };
        f.debug_struct("PurgeRegistry")
            .field("tracked_targets", &targets)
            .field("registered_hooks", &hooks)
            .finish()
    }
}

/// RAII scope guard that runs [`PurgeRegistry::on_app_termination`] on drop.
#[derive(Debug)]
pub struct TerminationPurgeGuard {
    registry: PurgeRegistry,
}

impl Drop for TerminationPurgeGuard {
    fn drop(&mut self) {
        let _ = self.registry.on_app_termination();
    }
}

/// Async-signal-safe helper allowing custom runtime signal hooks (e.g. `tokio::signal`
/// or Windows console control handlers) to flag a graceful termination signal.
pub fn record_termination_signal(signal_number: i32) {
    TERMINATION_SIGNAL_RAW.store(signal_number, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" fn handle_posix_termination_signal(sig: libc::c_int) {
    // Async-signal-safe: single lock-free atomic store with zero heap or mutex operations.
    TERMINATION_SIGNAL_RAW.store(sig, Ordering::SeqCst);
}

#[derive(Default)]
struct SignalInstallState {
    ref_count: usize,
    #[cfg(unix)]
    saved_dispositions: Option<(libc::sigaction, libc::sigaction)>,
}

fn global_signal_install_state() -> &'static Mutex<SignalInstallState> {
    static STATE: OnceLock<Mutex<SignalInstallState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(SignalInstallState::default()))
}

/// Ref-counted guard that installs async-signal-safe POSIX `SIGINT` and `SIGTERM`
/// handlers on the `0 -> 1` transition and restores the original OS dispositions
/// when the last active guard drops (`1 -> 0`), remaining safe under concurrent or
/// out-of-order guard lifetimes.
#[derive(Debug)]
pub struct SignalPurgeGuard {
    _private: (),
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn install_single_posix_handler(sig: libc::c_int) -> Result<libc::sigaction, CryptoError> {
    use core::mem::MaybeUninit;

    let sa_uninit = MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: All-zero bit pattern is valid initialization for `libc::sigaction` prior to populating fields.
    let mut sa = unsafe { sa_uninit.assume_init() };
    let mask_ptr = &raw mut sa.sa_mask;
    // SAFETY: `mask_ptr` points to a valid `sigset_t` field inside `sa`.
    let _ = unsafe { libc::sigemptyset(mask_ptr) };
    sa.sa_flags = 0;
    sa.sa_sigaction = handle_posix_termination_signal as *const () as usize;

    let mut old_uninit = MaybeUninit::<libc::sigaction>::zeroed();
    let old_ptr = old_uninit.as_mut_ptr();
    let new_ptr = &raw const sa;
    // SAFETY: `new_ptr` and `old_ptr` are valid `sigaction` pointers for `sig`.
    let rc = unsafe { libc::sigaction(sig, new_ptr, old_ptr) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(CryptoError::MemoryLockFailed(format!(
            "sigaction({sig}) failed: {err}"
        )));
    }
    // SAFETY: `sigaction` succeeded and populated `old_uninit`.
    let previous = unsafe { old_uninit.assume_init() };
    Ok(previous)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn restore_single_posix_handler(sig: libc::c_int, previous: &libc::sigaction) {
    let prev_ptr = core::ptr::from_ref(previous);
    // SAFETY: `prev_ptr` holds the valid prior `sigaction` struct saved at installation time.
    let _ = unsafe { libc::sigaction(sig, prev_ptr, core::ptr::null_mut()) };
}

impl SignalPurgeGuard {
    /// Installs graceful termination signal tracking (`SIGINT` and `SIGTERM` on Unix),
    /// coordinated via a process-wide reference count so overlapping guards never
    /// clobber the saved OS dispositions or wipe an already-pending signal.
    pub fn install() -> Result<Self, CryptoError> {
        let mut state = match global_signal_install_state().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if state.ref_count == 0 {
            TERMINATION_SIGNAL_RAW.store(0, Ordering::SeqCst);
            #[cfg(unix)]
            {
                let prev_sigint = install_single_posix_handler(libc::SIGINT)?;
                match install_single_posix_handler(libc::SIGTERM) {
                    Ok(prev_sigterm) => {
                        state.saved_dispositions = Some((prev_sigint, prev_sigterm));
                    }
                    Err(err) => {
                        restore_single_posix_handler(libc::SIGINT, &prev_sigint);
                        return Err(err);
                    }
                }
            }
        }

        state.ref_count += 1;
        Ok(Self { _private: () })
    }
}

impl Drop for SignalPurgeGuard {
    fn drop(&mut self) {
        let mut state = match global_signal_install_state().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        state.ref_count = state.ref_count.saturating_sub(1);
        if state.ref_count == 0 {
            #[cfg(unix)]
            if let Some((prev_sigint, prev_sigterm)) = state.saved_dispositions.take() {
                restore_single_posix_handler(libc::SIGINT, &prev_sigint);
                restore_single_posix_handler(libc::SIGTERM, &prev_sigterm);
            }
        }
    }
}

#[cfg(all(test, unix))]
#[allow(unsafe_code)]
pub(crate) fn lower_soft_rlimit_memlock_to_zero_for_test() -> bool {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rlim_ptr = &raw mut rlim;
    // SAFETY: `rlim_ptr` points to a valid `libc::rlimit` struct for `getrlimit`.
    let got = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, rlim_ptr) };
    if got != 0 {
        return false;
    }
    rlim.rlim_cur = 0;
    let set_ptr = &raw const rlim;
    // SAFETY: Lowering soft limit `rlim_cur` to 0 with unchanged `rlim_max` is valid for any user.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, set_ptr) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_redacts_debug_output_and_zeroizes() {
        let mut secret = SecretBytes::new(b"top-secret-key-material".to_vec());
        let formatted = format!("{secret:?}");
        assert!(formatted.contains("REDACTED"));
        assert!(!formatted.contains("top-secret"));

        assert!(!secret.is_purged());
        secret.purge();
        assert!(secret.is_purged());
        assert!(secret.is_empty());
        assert_eq!(secret.as_slice(), &[0u8; 0]);
    }

    #[test]
    fn locked_buffer_allocates_disjoint_page_aligned_regions_and_redacts_debug() {
        let a = LockedBuffer::from_slice(&[0x5A; 32], MemoryLockPolicy::BestEffort).unwrap();
        let b = LockedBuffer::from_slice(&[0xA5; 32], MemoryLockPolicy::BestEffort).unwrap();

        let page = system_page_size();
        assert!(a.allocated_bytes() >= page);
        assert_eq!(a.allocated_bytes() % page, 0);
        assert_eq!((a.as_slice().as_ptr() as usize) % page, 0);
        assert_eq!((b.as_slice().as_ptr() as usize) % page, 0);

        // Two small buffers must never share the same OS page so dropping `a` cannot unlock `b`.
        let addr_a = a.as_slice().as_ptr() as usize;
        let addr_b = b.as_slice().as_ptr() as usize;
        assert!(addr_a.abs_diff(addr_b) >= page);

        let dbg_str = format!("{a:?}");
        assert!(dbg_str.contains("REDACTED"));
        assert!(!dbg_str.contains("5a"));
    }

    #[test]
    fn locked_buffer_pins_pages_within_os_limits_and_zeroizes_in_place_and_on_purge() {
        // 4 KiB fits comfortably within standard unprivileged RLIMIT_MEMLOCK (typically >= 64 KiB; 8 MiB on dev VM).
        let mut buf = LockedBuffer::from_slice(&[0xCC; 128], MemoryLockPolicy::Required).unwrap();
        assert!(buf.is_locked());
        assert_eq!(buf.len(), 128);
        assert!(buf.as_slice().iter().all(|&b| b == 0xCC));

        #[cfg(target_os = "linux")]
        assert!(buf.is_core_dump_excluded());

        // In-place `Zeroize` wipes contents while retaining allocation until `purge`/drop.
        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        assert!(!buf.is_purged());

        buf.as_mut_slice().fill(0x77);
        buf.purge();
        assert!(buf.is_purged());
        assert!(!buf.is_locked());
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.allocated_bytes(), 0);
        assert_eq!(buf.try_as_slice(), Err(CryptoError::SecretPurged));
    }

    #[test]
    fn rlimit_memlock_failure_policy_required_fails_closed_while_best_effort_continues() {
        let simulated_rlimit_exceeded =
            |_ptr: NonNull<u8>, len: usize| Err(format!("ENOMEM: RLIMIT_MEMLOCK exceeded ({len})"));

        // `MemoryLockPolicy::Required` must fail closed with `CryptoError::MemoryLockFailed`.
        let strict_res = LockedBuffer::allocate_with_locker(
            64,
            MemoryLockPolicy::Required,
            simulated_rlimit_exceeded,
        );
        assert!(matches!(
            strict_res,
            Err(CryptoError::MemoryLockFailed(msg)) if msg.contains("RLIMIT_MEMLOCK")
        ));

        // `MemoryLockPolicy::BestEffort` must succeed, report `is_locked() == false`, and still zeroize.
        let mut fallback_buf = LockedBuffer::allocate_with_locker(
            64,
            MemoryLockPolicy::BestEffort,
            simulated_rlimit_exceeded,
        )
        .unwrap();
        assert!(!fallback_buf.is_locked());
        assert_eq!(fallback_buf.policy(), MemoryLockPolicy::BestEffort);
        fallback_buf.as_mut_slice().fill(0x42);
        assert!(fallback_buf.as_slice().iter().all(|&b| b == 0x42));
        fallback_buf.purge();
        assert!(fallback_buf.is_purged());
        assert!(fallback_buf.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn real_unix_rlimit_memlock_zero_enforces_required_and_best_effort_in_subprocess() {
        const CHILD_ENV: &str = "VEIL_TEST_RLIMIT_MEMLOCK_CHILD";

        if std::env::var_os(CHILD_ENV).is_some() {
            if lower_soft_rlimit_memlock_to_zero_for_test() {
                // Note: If running with CAP_IPC_LOCK, the kernel permits mlock even with RLIMIT_MEMLOCK=0.
                match LockedBuffer::new_zeroed(64, MemoryLockPolicy::Required) {
                    Err(CryptoError::MemoryLockFailed(_)) => {
                        let mut best =
                            LockedBuffer::new_zeroed(64, MemoryLockPolicy::BestEffort).unwrap();
                        assert!(!best.is_locked());
                        best.as_mut_slice().fill(0x99);
                        best.purge();
                        assert!(best.is_purged());
                    }
                    Ok(buf) => {
                        // Privileged CAP_IPC_LOCK environment: kernel permitted the lock.
                        assert!(buf.is_locked());
                    }
                    Err(other) => panic!("unexpected error under RLIMIT_MEMLOCK=0: {other}"),
                }
            }
            return;
        }

        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .env(CHILD_ENV, "1")
            .arg("--exact")
            .arg("memory::tests::real_unix_rlimit_memlock_zero_enforces_required_and_best_effort_in_subprocess")
            .arg("--nocapture")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated RLIMIT_MEMLOCK child test failed"
        );
    }

    #[test]
    fn secret_buffer_scrubs_caller_input_and_validates_fixed_array_lengths() {
        let mut raw_stack_key = [0xEEu8; 32];
        let secret =
            SecretBuffer::from_mut_slice(&mut raw_stack_key, MemoryLockPolicy::BestEffort).unwrap();
        assert_eq!(
            raw_stack_key, [0u8; 32],
            "caller stack slice must be scrubbed immediately"
        );

        let arr_ref = secret.try_as_array::<32>().unwrap();
        assert_eq!(arr_ref, &[0xEEu8; 32]);
        assert_eq!(
            secret.try_as_array::<16>(),
            Err(CryptoError::InvalidKeyLength {
                expected: 16,
                actual: 32
            })
        );

        let cloned = secret.try_clone().unwrap();
        assert_eq!(secret, cloned);
    }

    #[test]
    fn purge_registry_scrubs_secrets_across_all_lifecycle_transitions_and_termination_guard() {
        for reason in [
            PurgeReason::FileClose,
            PurgeReason::DocumentTransition,
            PurgeReason::IdleTimeout,
            PurgeReason::AppTermination,
        ] {
            let registry = PurgeRegistry::new();
            let doc_buf = registry.register_secret(
                LockedBuffer::from_slice(b"classified-document-body", MemoryLockPolicy::BestEffort)
                    .unwrap(),
            );
            let dek_buf = registry.register_secret(SecretBuffer::new([0x44u8; 32]).unwrap());

            let seen_reasons = Arc::new(Mutex::new(Vec::new()));
            let seen_clone = Arc::clone(&seen_reasons);
            let _hook_id = registry.register_hook(move |r| {
                seen_clone.lock().unwrap().push(r);
            });

            let report = match reason {
                PurgeReason::FileClose => registry.on_file_close(),
                PurgeReason::DocumentTransition => registry.on_document_transition(),
                PurgeReason::IdleTimeout => registry.on_idle_timeout(),
                PurgeReason::AppTermination => registry.on_app_termination(),
            };

            assert_eq!(report.reason, reason);
            assert_eq!(report.purged_targets, 2);
            assert_eq!(report.callbacks_invoked, 1);
            assert!(doc_buf.is_purged());
            assert!(dek_buf.is_purged());
            assert_eq!(*seen_reasons.lock().unwrap(), vec![reason]);
        }

        // Verify RAII TerminationPurgeGuard triggers AppTermination on scope exit.
        let registry = PurgeRegistry::new();
        let session_secret =
            registry.register_secret(SecretBuffer::new(b"ephemeral-session-key").unwrap());
        {
            let _guard = registry.termination_guard();
            assert!(!session_secret.is_purged());
        }
        assert!(session_secret.is_purged());
    }

    static SIGNAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn graceful_signal_purge_guard_handles_termination_signal_and_scrubs_secrets() {
        let _serial = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = PurgeRegistry::new();
        let key_handle = registry.register_secret(SecretBuffer::new([0xAB; 32]).unwrap());

        let sig_guard = SignalPurgeGuard::install().unwrap();
        assert!(registry.poll_signal_and_purge().is_none());

        #[cfg(unix)]
        {
            #[allow(unsafe_code)]
            // SAFETY: `libc::raise(SIGTERM)` delivers `SIGTERM` to the current thread, where
            // `SignalPurgeGuard` installed our async-signal-safe atomic handler.
            let rc = unsafe { libc::raise(libc::SIGTERM) };
            assert_eq!(rc, 0);
        }
        #[cfg(not(unix))]
        {
            record_termination_signal(15);
        }

        let (sig, report) = registry
            .poll_signal_and_purge()
            .expect("signal flag should trigger purge");
        #[cfg(unix)]
        assert_eq!(sig, libc::SIGTERM);
        #[cfg(not(unix))]
        assert_eq!(sig, 15);

        assert_eq!(report.reason, PurgeReason::AppTermination);
        assert_eq!(report.purged_targets, 1);
        assert!(key_handle.is_purged());
        drop(sig_guard);
    }

    #[test]
    fn memory_lock_policy_strictest_never_downgrades_required() {
        assert_eq!(
            MemoryLockPolicy::BestEffort.strictest(MemoryLockPolicy::BestEffort),
            MemoryLockPolicy::BestEffort
        );
        assert_eq!(
            MemoryLockPolicy::Required.strictest(MemoryLockPolicy::BestEffort),
            MemoryLockPolicy::Required
        );
        assert_eq!(
            MemoryLockPolicy::BestEffort.strictest(MemoryLockPolicy::Required),
            MemoryLockPolicy::Required
        );
        assert_eq!(
            MemoryLockPolicy::Required.strictest(MemoryLockPolicy::Required),
            MemoryLockPolicy::Required
        );
    }

    #[test]
    fn purge_registry_allows_reentrant_hooks_and_concurrent_lock_orders_without_deadlock() {
        let registry = PurgeRegistry::new();
        let initial_secret = registry.register_secret(SecretBuffer::new([0x11; 32]).unwrap());

        let hook_id_slot = Arc::new(Mutex::new(0u64));
        let hook_id_reader = Arc::clone(&hook_id_slot);
        let reg_inside_hook = registry.clone();

        let hook_id = registry.register_hook(move |_reason| {
            // Re-entrantly format Debug, register a new secret, and unregister self inside trigger().
            let dbg = format!("{reg_inside_hook:?}");
            assert!(dbg.contains("PurgeRegistry"));
            let _nested = reg_inside_hook.register_secret(SecretBuffer::new([0x22; 16]).unwrap());
            let my_id = *hook_id_reader.lock().unwrap();
            assert!(reg_inside_hook.unregister_hook(my_id));
        });
        *hook_id_slot.lock().unwrap() = hook_id;

        let first_report = registry.on_file_close();
        assert_eq!(first_report.purged_targets, 1);
        assert_eq!(first_report.callbacks_invoked, 1);
        assert!(initial_secret.is_purged());

        // Because the hook unregistered itself re-entrantly, a second trigger invokes 0 hooks.
        let second_report = registry.on_file_close();
        assert_eq!(second_report.callbacks_invoked, 0);

        // Concurrent opposite-order stress: Thread A holds target lock while calling registry methods,
        // while Thread B repeatedly calls registry.trigger(...).
        let shared_handle = registry.register_secret(SecretBuffer::new([0x33; 32]).unwrap());
        let reg_thread_a = registry.clone();
        let handle_thread_a = shared_handle.clone();
        let reg_thread_b = registry.clone();

        let t_a = std::thread::spawn(move || {
            for _ in 0..100 {
                handle_thread_a.with_lock(|_| {
                    let _extra =
                        reg_thread_a.register_secret(SecretBuffer::new([0x44; 16]).unwrap());
                });
            }
        });

        let t_b = std::thread::spawn(move || {
            for _ in 0..100 {
                let _ = reg_thread_b.on_idle_timeout();
            }
        });

        t_a.join().unwrap();
        t_b.join().unwrap();
    }

    #[test]
    fn overlapping_signal_purge_guards_ref_count_and_restore_original_os_disposition() {
        #[cfg(unix)]
        #[allow(unsafe_code)]
        fn current_sigterm_handler() -> usize {
            use core::mem::MaybeUninit;
            let mut current = MaybeUninit::<libc::sigaction>::zeroed();
            let out_ptr = current.as_mut_ptr();
            // SAFETY: Querying current `SIGTERM` disposition with null new-action pointer is valid.
            let rc = unsafe { libc::sigaction(libc::SIGTERM, core::ptr::null(), out_ptr) };
            assert_eq!(rc, 0);
            // SAFETY: `sigaction` populated `current` on `rc == 0`.
            let initialized = unsafe { current.assume_init() };
            initialized.sa_sigaction
        }

        let _serial = SIGNAL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let registry = PurgeRegistry::new();
        let secret = registry.register_secret(SecretBuffer::new([0x55; 32]).unwrap());

        #[cfg(unix)]
        let original_handler = current_sigterm_handler();

        let guard_first = SignalPurgeGuard::install().unwrap();
        let guard_second = SignalPurgeGuard::install().unwrap();

        // Drop the first guard out-of-order while `guard_second` remains active.
        drop(guard_first);

        #[cfg(unix)]
        {
            assert_eq!(
                current_sigterm_handler(),
                handle_posix_termination_signal as *const () as usize
            );
            #[allow(unsafe_code)]
            // SAFETY: `guard_second` keeps our async-signal-safe `SIGTERM` handler active.
            let rc = unsafe { libc::raise(libc::SIGTERM) };
            assert_eq!(rc, 0);
        }
        #[cfg(not(unix))]
        {
            record_termination_signal(15);
        }

        let (_sig, report) = registry
            .poll_signal_and_purge()
            .expect("second guard must keep signal flag active");
        assert_eq!(report.purged_targets, 1);
        assert!(secret.is_purged());

        // Dropping the final guard transitions ref_count 1 -> 0 and restores the original OS handler.
        drop(guard_second);

        #[cfg(unix)]
        assert_eq!(current_sigterm_handler(), original_handler);
    }

    #[test]
    fn no_lock_policy_skips_os_pinning_while_preserving_page_isolation_and_scrubbing() {
        assert_eq!(
            MemoryLockPolicy::NoLock.strictest(MemoryLockPolicy::NoLock),
            MemoryLockPolicy::NoLock
        );
        assert_eq!(
            MemoryLockPolicy::NoLock.strictest(MemoryLockPolicy::BestEffort),
            MemoryLockPolicy::BestEffort
        );
        assert_eq!(
            MemoryLockPolicy::NoLock.strictest(MemoryLockPolicy::Required),
            MemoryLockPolicy::Required
        );

        let mut locker_invoked = false;
        let mut buf =
            LockedBuffer::allocate_with_locker(64 * 1024, MemoryLockPolicy::NoLock, |_, _| {
                locker_invoked = true;
                Err("locker must not be called for NoLock".to_owned())
            })
            .unwrap();

        assert!(!locker_invoked);
        assert!(!buf.is_locked());
        assert_eq!(buf.policy(), MemoryLockPolicy::NoLock);
        assert!(buf.allocated_bytes() >= 64 * 1024);
        assert_eq!(buf.as_slice().as_ptr() as usize % system_page_size(), 0);
        #[cfg(target_os = "linux")]
        assert!(buf.is_core_dump_excluded());

        buf.as_mut_slice().fill(0xA5);
        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        buf.purge();
        assert!(buf.is_purged());
        assert_eq!(buf.try_as_slice(), Err(CryptoError::SecretPurged));
        assert_eq!(buf.try_as_mut_slice(), Err(CryptoError::SecretPurged));
    }

    #[test]
    fn secret_buffer_with_lock_and_with_lock_mut_enforce_purge_and_error_propagation() {
        let mut buf =
            SecretBuffer::with_policy([0x11u8; 32], MemoryLockPolicy::BestEffort).unwrap();
        let sum = buf
            .with_lock(|bytes| Ok(bytes.iter().map(|&b| u32::from(b)).sum::<u32>()))
            .unwrap();
        assert_eq!(sum, 32 * 0x11);

        buf.with_lock_mut(|bytes| {
            bytes[0] = 0x22;
            Ok(())
        })
        .unwrap();
        assert_eq!(buf.as_slice()[0], 0x22);

        // Closure error propagates cleanly
        let err: Result<(), CryptoError> =
            buf.with_lock(|_| Err(CryptoError::AuthenticationFailed));
        assert_eq!(err, Err(CryptoError::AuthenticationFailed));

        // Empty non-purged buffer invokes closure with empty slice
        let empty = SecretBuffer::zeroed(0, MemoryLockPolicy::BestEffort).unwrap();
        let empty_len = empty.with_lock(|slice| Ok(slice.len())).unwrap();
        assert_eq!(empty_len, 0);

        // Purged buffer fails closed WITHOUT invoking closure
        buf.purge();
        let mut called = false;
        let purged_read = buf.with_lock(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(purged_read, Err(CryptoError::SecretPurged));
        assert!(!called);

        let purged_write = buf.with_lock_mut(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(purged_write, Err(CryptoError::SecretPurged));
        assert!(!called);
    }

    #[cfg(windows)]
    #[test]
    fn windows_virtual_lock_expands_default_working_set_quota_for_many_concurrent_keys() {
        // Default Windows processes allow ~30 locked pages (~120 KiB) before `VirtualLock`
        // returns `ERROR_WORKING_SET_QUOTA` (1453). Pinning 64 distinct page-aligned key
        // buffers concurrently proves bounded working-set expansion succeeds cleanly.
        let mut buffers = Vec::with_capacity(64);
        for idx in 0..64u8 {
            let mut buf = LockedBuffer::new_zeroed(32, MemoryLockPolicy::Required).unwrap();
            assert!(buf.is_locked());
            buf.as_mut_slice().fill(idx.wrapping_add(1));
            buffers.push(buf);
        }
        for (idx, buf) in buffers.iter_mut().enumerate() {
            let expected = u8::try_from(idx).unwrap().wrapping_add(1);
            assert!(buf.as_slice().iter().all(|&b| b == expected));
            buf.purge();
            assert!(buf.is_purged());
        }
    }
}
