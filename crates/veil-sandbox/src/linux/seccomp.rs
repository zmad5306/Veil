//! Linux `seccomp-bpf` strict allowlist compiler, deterministic cross-platform
//! BPF evaluator, and Linux kernel installer (HLR §5, §7; Phase 3 Story `#60`).
//!
//! # Architecture
//! - **Pure-Rust Compiler & Verifier (all OSes):** Compiles classic BPF (`sock_filter`)
//!   allowlist filters for both `x86_64` (`AUDIT_ARCH_X86_64`) and `aarch64`
//!   (`AUDIT_ARCH_AARCH64`), validates DAG jump bounds and program length (`<= 4096`),
//!   and evaluates programs deterministically via [`evaluate_seccomp_program`] on Linux,
//!   macOS, and Windows.
//! - **Two-Stage Stacked Profiles:**
//!   - [`SeccompProfile::PreExecLauncher`]: strict allowlist permitting `execve` plus
//!     strictly argument-checked `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` and
//!     `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0)` solely so
//!     [`crate::linux::LinuxNamespaceSandboxExecutor`] can install the filter inside
//!     `pre_exec` immediately prior to `execve("/veil-worker")` and the worker can then
//!     stack [`SeccompProfile::StrictWorker`] on startup. All other `prctl` options and
//!     arguments, `execveat`, `clone`/`fork`/`vfork`, `socket`, `connect`, `bind`,
//!     `ptrace`, `mount`, and all file writes remain blocked.
//!   - [`SeccompProfile::StrictWorker`]: blocks `execve`, `execveat`, and ALL `prctl`
//!     calls in addition to `socket`, `connect`, `bind`, `ptrace`, `mount`, `clone`/`fork`,
//!     `openat2`, `creat`, `unlink*`, `rename*`, `mkdir*`, `bpf`, `io_uring_setup`,
//!     `ioctl`, and write/create `openat`/`open` flags. Veil worker binaries MUST stack
//!     `StrictWorker` immediately on startup via [`install_seccomp_filter`] to permanently
//!     seal both post-launch self-`execve` and `prctl`.
//! - **PID-Namespace Pairing Invariant (`PRLIMIT64` / `TGKILL`):**
//!   - `prlimit64` and `tgkill` are permitted for libc/runtime thread and stack
//!     self-management. Inside [`crate::linux::LinuxNamespaceSandboxExecutor`]'s isolated
//!     PID namespace (where only PID 1 exists), both syscalls are strictly self-scoped.
//!     Standalone callers installing [`SeccompProfile::StrictWorker`] outside a PID
//!     namespace should pair it with PID namespace isolation.
//! - **Anti-Architecture-Confusion & Flag-Smuggling Defenses:**
//!   - First verifies `seccomp_data.arch == expected_arch`, killing mismatched ABI
//!     attempts immediately with `SECCOMP_RET_KILL_PROCESS`.
//!   - On `x86_64`, rejects any syscall with `X32_SYSCALL_BIT` (`0x4000_0000`) set.
//!   - For `openat` (and `open` on `x86_64`), verifies the upper 32 bits of the `flags`
//!     argument are zero AND `(flags_lo & FORBIDDEN_OPEN_FLAGS_MASK) == 0` where
//!     `FORBIDDEN_OPEN_FLAGS_MASK` covers `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC |
//!     O_APPEND | __O_TMPFILE` identically across `x86_64` and `aarch64`.

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Classic BPF instruction class: load into accumulator `A`.
pub const BPF_LD: u16 = 0x00;
/// Classic BPF load width: 32-bit word.
pub const BPF_W: u16 = 0x00;
/// Classic BPF addressing mode: absolute packet/`seccomp_data` byte offset.
pub const BPF_ABS: u16 = 0x20;
/// Classic BPF instruction class: jump.
pub const BPF_JMP: u16 = 0x05;
/// Classic BPF jump op: jump if `A == k`.
pub const BPF_JEQ: u16 = 0x10;
/// Classic BPF jump op: jump if `(A & k) != 0`.
pub const BPF_JSET: u16 = 0x40;
/// Classic BPF operand source: immediate constant `k`.
pub const BPF_K: u16 = 0x00;
/// Classic BPF instruction class: return.
pub const BPF_RET: u16 = 0x06;

/// Combined opcode: load 32-bit word from absolute `seccomp_data` offset.
pub const BPF_OP_LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
/// Combined opcode: jump if accumulator equals constant `k`.
pub const BPF_OP_JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
/// Combined opcode: jump if `(A & k) != 0`.
pub const BPF_OP_JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
/// Combined opcode: return immediate constant `k`.
pub const BPF_OP_RET_K: u16 = BPF_RET | BPF_K;

/// Linux kernel classic BPF program instruction limit (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;

/// `SECCOMP_RET_KILL_PROCESS` — immediately terminates the entire thread group with `SIGSYS`.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_KILL_THREAD` — immediately terminates the offending thread with `SIGSYS`.
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
/// `SECCOMP_RET_TRAP` — delivers catchable `SIGSYS`.
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
/// `SECCOMP_RET_ERRNO` — returns `-errno` (low 16 bits) without executing the syscall.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_ALLOW` — permits the syscall to proceed.
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// Mask extracting the 16-bit data field (e.g. errno) from a `SECCOMP_RET_*` return code.
pub const SECCOMP_RET_DATA_MASK: u32 = 0x0000_ffff;

/// Linux `AUDIT_ARCH_X86_64` (`__AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE | EM_X86_64`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Linux `AUDIT_ARCH_AARCH64` (`__AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE | EM_AARCH64`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Linux `x86_64` x32 ABI syscall marker bit (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Linux `EPERM` errno value (identical on `x86_64` and `aarch64`).
pub const LINUX_EPERM: u16 = 1;

/// `O_WRONLY` open flag (identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_WRONLY: u32 = 0x0001;
/// `O_RDWR` open flag (identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_RDWR: u32 = 0x0002;
/// `O_CREAT` open flag (identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_CREAT: u32 = 0x0040;
/// `O_TRUNC` open flag (identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_TRUNC: u32 = 0x0200;
/// `O_APPEND` open flag (identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_APPEND: u32 = 0x0400;
/// `__O_TMPFILE` flag bit (`0o20000000`, identical on Linux `x86_64` and `aarch64`).
pub const LINUX_O_TMPFILE_BIT: u32 = 0x0040_0000;

/// Bitmask of forbidden write/create/truncate/append/tmpfile `open`/`openat` flags.
///
/// Any `openat`/`open` call setting any bit in this mask (or any bit in the upper
/// 32 bits of `flags`) is rejected by the seccomp filter. Read-only flags such as
/// `O_RDONLY`, `O_CLOEXEC`, `O_NONBLOCK`, `O_DIRECTORY`, `O_NOFOLLOW`, and `O_PATH`
/// remain permitted.
pub const FORBIDDEN_OPEN_FLAGS_MASK: u32 = LINUX_O_WRONLY
    | LINUX_O_RDWR
    | LINUX_O_CREAT
    | LINUX_O_TRUNC
    | LINUX_O_APPEND
    | LINUX_O_TMPFILE_BIT;

/// Linux `PR_SET_SECCOMP` `prctl` option (identical on `x86_64` and `aarch64`).
pub const LINUX_PR_SET_SECCOMP: u32 = 22;
/// Linux `PR_SET_NO_NEW_PRIVS` `prctl` option (identical on `x86_64` and `aarch64`).
pub const LINUX_PR_SET_NO_NEW_PRIVS: u32 = 38;
/// Linux `SECCOMP_MODE_FILTER` value for `prctl(PR_SET_SECCOMP, ...)` (identical on `x86_64` and `aarch64`).
pub const LINUX_SECCOMP_MODE_FILTER: u32 = 2;

/// Byte offset of `seccomp_data.nr` (`u32`).
pub const SECCOMP_DATA_OFFSET_NR: u32 = 0;
/// Byte offset of `seccomp_data.arch` (`u32`).
pub const SECCOMP_DATA_OFFSET_ARCH: u32 = 4;
/// Byte offset of `seccomp_data.instruction_pointer` low 32 bits.
pub const SECCOMP_DATA_OFFSET_IP_LO: u32 = 8;
/// Byte offset of `seccomp_data.instruction_pointer` high 32 bits.
pub const SECCOMP_DATA_OFFSET_IP_HI: u32 = 12;
/// Byte offset of `seccomp_data.args[0]` low 32 bits (`prctl` option).
pub const SECCOMP_DATA_OFFSET_ARG0_LO: u32 = 16;
/// Byte offset of `seccomp_data.args[0]` high 32 bits (`prctl` option high word).
pub const SECCOMP_DATA_OFFSET_ARG0_HI: u32 = 20;
/// Byte offset of `seccomp_data.args[1]` low 32 bits (`open` flags on `x86_64` / `prctl` arg2).
pub const SECCOMP_DATA_OFFSET_ARG1_LO: u32 = 24;
/// Byte offset of `seccomp_data.args[1]` high 32 bits (`open` flags high word / `prctl` arg2 high word).
pub const SECCOMP_DATA_OFFSET_ARG1_HI: u32 = 28;
/// Byte offset of `seccomp_data.args[2]` low 32 bits (`openat` flags / `prctl` arg3).
pub const SECCOMP_DATA_OFFSET_ARG2_LO: u32 = 32;
/// Byte offset of `seccomp_data.args[2]` high 32 bits (`openat` flags high word / `prctl` arg3 high word).
pub const SECCOMP_DATA_OFFSET_ARG2_HI: u32 = 36;
/// Byte offset of `seccomp_data.args[3]` low 32 bits (`prctl` arg4).
pub const SECCOMP_DATA_OFFSET_ARG3_LO: u32 = 40;
/// Byte offset of `seccomp_data.args[3]` high 32 bits (`prctl` arg4 high word).
pub const SECCOMP_DATA_OFFSET_ARG3_HI: u32 = 44;
/// Byte offset of `seccomp_data.args[4]` low 32 bits (`prctl` arg5).
pub const SECCOMP_DATA_OFFSET_ARG4_LO: u32 = 48;
/// Byte offset of `seccomp_data.args[4]` high 32 bits (`prctl` arg5 high word).
pub const SECCOMP_DATA_OFFSET_ARG4_HI: u32 = 52;
/// Total size of Linux `struct seccomp_data` in bytes.
pub const SECCOMP_DATA_SIZE_BYTES: u32 = 64;

/// Verified Linux `x86_64` syscall numbers (`libc 0.2.191`).
#[allow(missing_docs)]
pub mod nr_x86_64 {
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const OPEN: u32 = 2;
    pub const CLOSE: u32 = 3;
    pub const STAT: u32 = 4;
    pub const FSTAT: u32 = 5;
    pub const LSTAT: u32 = 6;
    pub const POLL: u32 = 7;
    pub const LSEEK: u32 = 8;
    pub const MMAP: u32 = 9;
    pub const MPROTECT: u32 = 10;
    pub const MUNMAP: u32 = 11;
    pub const BRK: u32 = 12;
    pub const RT_SIGACTION: u32 = 13;
    pub const RT_SIGPROCMASK: u32 = 14;
    pub const RT_SIGRETURN: u32 = 15;
    pub const IOCTL: u32 = 16;
    pub const PREAD64: u32 = 17;
    pub const PWRITE64: u32 = 18;
    pub const READV: u32 = 19;
    pub const WRITEV: u32 = 20;
    pub const ACCESS: u32 = 21;
    pub const PIPE: u32 = 22;
    pub const SCHED_YIELD: u32 = 24;
    pub const MREMAP: u32 = 25;
    pub const MADVISE: u32 = 28;
    pub const DUP: u32 = 32;
    pub const DUP2: u32 = 33;
    pub const NANOSLEEP: u32 = 35;
    pub const GETPID: u32 = 39;
    pub const SOCKET: u32 = 41;
    pub const CONNECT: u32 = 42;
    pub const ACCEPT: u32 = 43;
    pub const BIND: u32 = 49;
    pub const LISTEN: u32 = 50;
    pub const SOCKETPAIR: u32 = 53;
    pub const CLONE: u32 = 56;
    pub const FORK: u32 = 57;
    pub const VFORK: u32 = 58;
    pub const EXECVE: u32 = 59;
    pub const EXIT: u32 = 60;
    pub const UNAME: u32 = 63;
    pub const FCNTL: u32 = 72;
    pub const GETCWD: u32 = 79;
    pub const RENAME: u32 = 82;
    pub const MKDIR: u32 = 83;
    pub const CREAT: u32 = 85;
    pub const UNLINK: u32 = 87;
    pub const READLINK: u32 = 89;
    pub const GETTIMEOFDAY: u32 = 96;
    pub const GETRLIMIT: u32 = 97;
    pub const PTRACE: u32 = 101;
    pub const GETUID: u32 = 102;
    pub const GETGID: u32 = 104;
    pub const GETEUID: u32 = 107;
    pub const GETEGID: u32 = 108;
    pub const GETPPID: u32 = 110;
    pub const GETPGRP: u32 = 111;
    pub const GETPGID: u32 = 121;
    pub const SIGALTSTACK: u32 = 131;
    pub const FSTATFS: u32 = 138;
    pub const MLOCK: u32 = 149;
    pub const MUNLOCK: u32 = 150;
    pub const PIVOT_ROOT: u32 = 155;
    pub const PRCTL: u32 = 157;
    pub const ARCH_PRCTL: u32 = 158;
    pub const CHROOT: u32 = 161;
    pub const MOUNT: u32 = 165;
    pub const UMOUNT2: u32 = 166;
    pub const GETTID: u32 = 186;
    pub const FUTEX: u32 = 202;
    pub const SCHED_GETAFFINITY: u32 = 204;
    pub const GETDENTS64: u32 = 217;
    pub const SET_TID_ADDRESS: u32 = 218;
    pub const RESTART_SYSCALL: u32 = 219;
    pub const CLOCK_GETTIME: u32 = 228;
    pub const CLOCK_GETRES: u32 = 229;
    pub const CLOCK_NANOSLEEP: u32 = 230;
    pub const EXIT_GROUP: u32 = 231;
    pub const EPOLL_WAIT: u32 = 232;
    pub const EPOLL_CTL: u32 = 233;
    pub const TGKILL: u32 = 234;
    pub const OPENAT: u32 = 257;
    pub const MKDIRAT: u32 = 258;
    pub const NEWFSTATAT: u32 = 262;
    pub const UNLINKAT: u32 = 263;
    pub const RENAMEAT: u32 = 264;
    pub const READLINKAT: u32 = 267;
    pub const FACCESSAT: u32 = 269;
    pub const PPOLL: u32 = 271;
    pub const UNSHARE: u32 = 272;
    pub const SET_ROBUST_LIST: u32 = 273;
    pub const GET_ROBUST_LIST: u32 = 274;
    pub const EPOLL_PWAIT: u32 = 281;
    pub const ACCEPT4: u32 = 288;
    pub const EVENTFD2: u32 = 290;
    pub const EPOLL_CREATE1: u32 = 291;
    pub const DUP3: u32 = 292;
    pub const PIPE2: u32 = 293;
    pub const PERF_EVENT_OPEN: u32 = 298;
    pub const PRLIMIT64: u32 = 302;
    pub const SETNS: u32 = 308;
    pub const PROCESS_VM_READV: u32 = 310;
    pub const PROCESS_VM_WRITEV: u32 = 311;
    pub const RENAMEAT2: u32 = 316;
    pub const SECCOMP: u32 = 317;
    pub const GETRANDOM: u32 = 318;
    pub const MEMFD_CREATE: u32 = 319;
    pub const BPF: u32 = 321;
    pub const EXECVEAT: u32 = 322;
    pub const USERFAULTFD: u32 = 323;
    pub const MLOCK2: u32 = 325;
    pub const STATX: u32 = 332;
    pub const RSEQ: u32 = 334;
    pub const IO_URING_SETUP: u32 = 425;
    pub const CLONE3: u32 = 435;
    pub const OPENAT2: u32 = 437;
    pub const FACCESSAT2: u32 = 439;
}

/// Verified Linux `aarch64` syscall numbers (`libc 0.2.191`).
#[allow(missing_docs)]
pub mod nr_aarch64 {
    pub const GETCWD: u32 = 17;
    pub const EVENTFD2: u32 = 19;
    pub const EPOLL_CREATE1: u32 = 20;
    pub const EPOLL_CTL: u32 = 21;
    pub const EPOLL_PWAIT: u32 = 22;
    pub const DUP: u32 = 23;
    pub const DUP3: u32 = 24;
    pub const FCNTL: u32 = 25;
    pub const IOCTL: u32 = 29;
    pub const MKDIRAT: u32 = 34;
    pub const UNLINKAT: u32 = 35;
    pub const UMOUNT2: u32 = 39;
    pub const MOUNT: u32 = 40;
    pub const PIVOT_ROOT: u32 = 41;
    pub const FSTATFS: u32 = 44;
    pub const FACCESSAT: u32 = 48;
    pub const CHROOT: u32 = 51;
    pub const OPENAT: u32 = 56;
    pub const CLOSE: u32 = 57;
    pub const PIPE2: u32 = 59;
    pub const GETDENTS64: u32 = 61;
    pub const LSEEK: u32 = 62;
    pub const READ: u32 = 63;
    pub const WRITE: u32 = 64;
    pub const READV: u32 = 65;
    pub const WRITEV: u32 = 66;
    pub const PREAD64: u32 = 67;
    pub const PWRITE64: u32 = 68;
    pub const PPOLL: u32 = 73;
    pub const READLINKAT: u32 = 78;
    pub const NEWFSTATAT: u32 = 79;
    pub const FSTAT: u32 = 80;
    pub const EXIT: u32 = 93;
    pub const EXIT_GROUP: u32 = 94;
    pub const SET_TID_ADDRESS: u32 = 96;
    pub const UNSHARE: u32 = 97;
    pub const FUTEX: u32 = 98;
    pub const SET_ROBUST_LIST: u32 = 99;
    pub const GET_ROBUST_LIST: u32 = 100;
    pub const NANOSLEEP: u32 = 101;
    pub const CLOCK_GETTIME: u32 = 113;
    pub const CLOCK_GETRES: u32 = 114;
    pub const CLOCK_NANOSLEEP: u32 = 115;
    pub const PTRACE: u32 = 117;
    pub const SCHED_GETAFFINITY: u32 = 123;
    pub const SCHED_YIELD: u32 = 124;
    pub const RESTART_SYSCALL: u32 = 128;
    pub const TGKILL: u32 = 131;
    pub const SIGALTSTACK: u32 = 132;
    pub const RT_SIGACTION: u32 = 134;
    pub const RT_SIGPROCMASK: u32 = 135;
    pub const RT_SIGRETURN: u32 = 139;
    pub const GETPGID: u32 = 155;
    pub const UNAME: u32 = 160;
    pub const PRCTL: u32 = 167;
    pub const GETTIMEOFDAY: u32 = 169;
    pub const GETPID: u32 = 172;
    pub const GETPPID: u32 = 173;
    pub const GETUID: u32 = 174;
    pub const GETEUID: u32 = 175;
    pub const GETGID: u32 = 176;
    pub const GETEGID: u32 = 177;
    pub const GETTID: u32 = 178;
    pub const SOCKET: u32 = 198;
    pub const SOCKETPAIR: u32 = 199;
    pub const BIND: u32 = 200;
    pub const LISTEN: u32 = 201;
    pub const ACCEPT: u32 = 202;
    pub const CONNECT: u32 = 203;
    pub const BRK: u32 = 214;
    pub const MUNMAP: u32 = 215;
    pub const MREMAP: u32 = 216;
    pub const CLONE: u32 = 220;
    pub const EXECVE: u32 = 221;
    pub const MMAP: u32 = 222;
    pub const MPROTECT: u32 = 226;
    pub const MLOCK: u32 = 228;
    pub const MUNLOCK: u32 = 229;
    pub const MADVISE: u32 = 233;
    pub const PERF_EVENT_OPEN: u32 = 241;
    pub const ACCEPT4: u32 = 242;
    pub const PRLIMIT64: u32 = 261;
    pub const SETNS: u32 = 268;
    pub const PROCESS_VM_READV: u32 = 270;
    pub const PROCESS_VM_WRITEV: u32 = 271;
    pub const RENAMEAT2: u32 = 276;
    pub const SECCOMP: u32 = 277;
    pub const GETRANDOM: u32 = 278;
    pub const MEMFD_CREATE: u32 = 279;
    pub const BPF: u32 = 280;
    pub const EXECVEAT: u32 = 281;
    pub const USERFAULTFD: u32 = 282;
    pub const MLOCK2: u32 = 284;
    pub const STATX: u32 = 291;
    pub const RSEQ: u32 = 293;
    pub const IO_URING_SETUP: u32 = 425;
    pub const CLONE3: u32 = 435;
    pub const OPENAT2: u32 = 437;
    pub const FACCESSAT2: u32 = 439;
}

const ALLOWED_SYSCALLS_X86_64: &[u32] = &[
    nr_x86_64::READ,
    nr_x86_64::WRITE,
    nr_x86_64::READV,
    nr_x86_64::WRITEV,
    nr_x86_64::PREAD64,
    nr_x86_64::PWRITE64,
    nr_x86_64::CLOSE,
    nr_x86_64::LSEEK,
    nr_x86_64::STAT,
    nr_x86_64::FSTAT,
    nr_x86_64::LSTAT,
    nr_x86_64::NEWFSTATAT,
    nr_x86_64::STATX,
    nr_x86_64::FSTATFS,
    nr_x86_64::FCNTL,
    nr_x86_64::DUP,
    nr_x86_64::DUP2,
    nr_x86_64::DUP3,
    nr_x86_64::PIPE,
    nr_x86_64::PIPE2,
    nr_x86_64::POLL,
    nr_x86_64::PPOLL,
    nr_x86_64::EPOLL_CREATE1,
    nr_x86_64::EPOLL_CTL,
    nr_x86_64::EPOLL_WAIT,
    nr_x86_64::EPOLL_PWAIT,
    nr_x86_64::EVENTFD2,
    nr_x86_64::GETDENTS64,
    nr_x86_64::READLINK,
    nr_x86_64::READLINKAT,
    nr_x86_64::ACCESS,
    nr_x86_64::FACCESSAT,
    nr_x86_64::FACCESSAT2,
    nr_x86_64::GETCWD,
    nr_x86_64::BRK,
    nr_x86_64::MMAP,
    nr_x86_64::MUNMAP,
    nr_x86_64::MPROTECT,
    nr_x86_64::MREMAP,
    nr_x86_64::MADVISE,
    nr_x86_64::MLOCK,
    nr_x86_64::MUNLOCK,
    nr_x86_64::MLOCK2,
    nr_x86_64::EXIT,
    nr_x86_64::EXIT_GROUP,
    nr_x86_64::FUTEX,
    nr_x86_64::SET_TID_ADDRESS,
    nr_x86_64::SET_ROBUST_LIST,
    nr_x86_64::GET_ROBUST_LIST,
    nr_x86_64::RSEQ,
    nr_x86_64::ARCH_PRCTL,
    nr_x86_64::RT_SIGACTION,
    nr_x86_64::RT_SIGPROCMASK,
    nr_x86_64::RT_SIGRETURN,
    nr_x86_64::SIGALTSTACK,
    nr_x86_64::TGKILL,
    nr_x86_64::GETPID,
    nr_x86_64::GETTID,
    nr_x86_64::GETUID,
    nr_x86_64::GETEUID,
    nr_x86_64::GETGID,
    nr_x86_64::GETEGID,
    nr_x86_64::GETPPID,
    nr_x86_64::GETPGRP,
    nr_x86_64::GETPGID,
    nr_x86_64::CLOCK_GETTIME,
    nr_x86_64::CLOCK_GETRES,
    nr_x86_64::CLOCK_NANOSLEEP,
    nr_x86_64::NANOSLEEP,
    nr_x86_64::GETTIMEOFDAY,
    nr_x86_64::GETRANDOM,
    nr_x86_64::SCHED_YIELD,
    nr_x86_64::SCHED_GETAFFINITY,
    nr_x86_64::PRLIMIT64,
    nr_x86_64::GETRLIMIT,
    nr_x86_64::UNAME,
    nr_x86_64::RESTART_SYSCALL,
];

const ALLOWED_SYSCALLS_AARCH64: &[u32] = &[
    nr_aarch64::READ,
    nr_aarch64::WRITE,
    nr_aarch64::READV,
    nr_aarch64::WRITEV,
    nr_aarch64::PREAD64,
    nr_aarch64::PWRITE64,
    nr_aarch64::CLOSE,
    nr_aarch64::LSEEK,
    nr_aarch64::FSTAT,
    nr_aarch64::NEWFSTATAT,
    nr_aarch64::STATX,
    nr_aarch64::FSTATFS,
    nr_aarch64::FCNTL,
    nr_aarch64::DUP,
    nr_aarch64::DUP3,
    nr_aarch64::PIPE2,
    nr_aarch64::PPOLL,
    nr_aarch64::EPOLL_CREATE1,
    nr_aarch64::EPOLL_CTL,
    nr_aarch64::EPOLL_PWAIT,
    nr_aarch64::EVENTFD2,
    nr_aarch64::GETDENTS64,
    nr_aarch64::READLINKAT,
    nr_aarch64::FACCESSAT,
    nr_aarch64::FACCESSAT2,
    nr_aarch64::GETCWD,
    nr_aarch64::BRK,
    nr_aarch64::MMAP,
    nr_aarch64::MUNMAP,
    nr_aarch64::MPROTECT,
    nr_aarch64::MREMAP,
    nr_aarch64::MADVISE,
    nr_aarch64::MLOCK,
    nr_aarch64::MUNLOCK,
    nr_aarch64::MLOCK2,
    nr_aarch64::EXIT,
    nr_aarch64::EXIT_GROUP,
    nr_aarch64::FUTEX,
    nr_aarch64::SET_TID_ADDRESS,
    nr_aarch64::SET_ROBUST_LIST,
    nr_aarch64::GET_ROBUST_LIST,
    nr_aarch64::RSEQ,
    nr_aarch64::RT_SIGACTION,
    nr_aarch64::RT_SIGPROCMASK,
    nr_aarch64::RT_SIGRETURN,
    nr_aarch64::SIGALTSTACK,
    nr_aarch64::TGKILL,
    nr_aarch64::GETPID,
    nr_aarch64::GETTID,
    nr_aarch64::GETUID,
    nr_aarch64::GETEUID,
    nr_aarch64::GETGID,
    nr_aarch64::GETEGID,
    nr_aarch64::GETPPID,
    nr_aarch64::GETPGID,
    nr_aarch64::CLOCK_GETTIME,
    nr_aarch64::CLOCK_GETRES,
    nr_aarch64::CLOCK_NANOSLEEP,
    nr_aarch64::NANOSLEEP,
    nr_aarch64::GETTIMEOFDAY,
    nr_aarch64::GETRANDOM,
    nr_aarch64::SCHED_YIELD,
    nr_aarch64::SCHED_GETAFFINITY,
    nr_aarch64::PRLIMIT64,
    nr_aarch64::UNAME,
    nr_aarch64::RESTART_SYSCALL,
];

/// Supported Linux CPU architectures for `seccomp-bpf` compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompArch {
    /// 64-bit x86 (`AUDIT_ARCH_X86_64`).
    X86_64,
    /// 64-bit ARM (`AUDIT_ARCH_AARCH64`).
    Aarch64,
}

impl SeccompArch {
    /// Returns the Linux kernel `AUDIT_ARCH_*` constant for this architecture.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    /// Returns the [`SeccompArch`] matching the current compile target, or `None` on unsupported arches.
    #[must_use]
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }
}

/// Default action returned by the BPF filter when a syscall is not on the allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompDefaultAction {
    /// Return `-errno` (default `EPERM = 1`) without executing the syscall.
    Errno(u16),
    /// Immediately terminate the entire process with `SIGSYS` (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
    /// Immediately terminate the offending thread with `SIGSYS` (`SECCOMP_RET_KILL_THREAD`).
    KillThread,
}

impl Default for SeccompDefaultAction {
    fn default() -> Self {
        Self::Errno(LINUX_EPERM)
    }
}

impl SeccompDefaultAction {
    /// Encodes this action into the 32-bit `SECCOMP_RET_*` return word.
    #[must_use]
    pub const fn to_ret_code(self) -> u32 {
        match self {
            Self::Errno(errno) => SECCOMP_RET_ERRNO | (errno as u32),
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::KillThread => SECCOMP_RET_KILL_THREAD,
        }
    }
}

/// Syscall allowlist profile compiled into the `seccomp-bpf` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompProfile {
    /// Strictest post-exec worker allowlist: blocks `execve` and `execveat` in
    /// addition to network, ptrace, mount, process-creation, and write syscalls.
    #[default]
    StrictWorker,
    /// Identical strict allowlist except permitting `execve` plus strictly argument-checked
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` and `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0)`
    /// so a parent sandbox launcher can install the BPF filter inside `pre_exec` immediately before
    /// `execve("/veil-worker")` and the worker can then stack [`Self::StrictWorker`] on startup
    /// (all other `prctl` calls, `execveat`, `clone`, `fork`, `socket`, `connect`, `bind`, `ptrace`,
    /// `mount`, and all file writes remain blocked).
    PreExecLauncher,
}

/// High-level `seccomp-bpf` configuration attached to a Linux sandbox executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompConfig {
    /// Allowlist profile (`StrictWorker` or `PreExecLauncher`).
    pub profile: SeccompProfile,
    /// Default action for syscalls outside the allowlist (`Errno(EPERM)` or `KillProcess`).
    pub default_action: SeccompDefaultAction,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self::pre_exec_launcher()
    }
}

impl SeccompConfig {
    /// Strict worker profile denying `execve`/`execveat` with `EPERM`.
    #[must_use]
    pub const fn strict_worker() -> Self {
        Self {
            profile: SeccompProfile::StrictWorker,
            default_action: SeccompDefaultAction::Errno(LINUX_EPERM),
        }
    }

    /// Pre-exec launcher profile permitting initial `execve` while denying all other forbidden syscalls.
    #[must_use]
    pub const fn pre_exec_launcher() -> Self {
        Self {
            profile: SeccompProfile::PreExecLauncher,
            default_action: SeccompDefaultAction::Errno(LINUX_EPERM),
        }
    }

    /// Overrides the default deny action (e.g. `SeccompDefaultAction::KillProcess`).
    #[must_use]
    pub const fn with_default_action(mut self, action: SeccompDefaultAction) -> Self {
        self.default_action = action;
        self
    }
}

/// ABI-compatible classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfInstruction {
    /// Classic BPF opcode (`BPF_LD | ...`, `BPF_JMP | ...`, `BPF_RET | ...`).
    pub code: u16,
    /// Jump offset when condition is true (relative to `pc + 1`).
    pub jt: u8,
    /// Jump offset when condition is false (relative to `pc + 1`).
    pub jf: u8,
    /// Generic 32-bit immediate operand / offset / return value.
    pub k: u32,
}

impl BpfInstruction {
    /// Creates a `BPF_LD | BPF_W | BPF_ABS` instruction loading a 32-bit word from `seccomp_data`.
    #[must_use]
    pub const fn ld_w_abs(offset: u32) -> Self {
        Self {
            code: BPF_OP_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }

    /// Creates a `BPF_JMP | BPF_JEQ | BPF_K` conditional branch instruction.
    #[must_use]
    pub const fn jmp_jeq_k(k: u32, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_OP_JMP_JEQ_K,
            jt,
            jf,
            k,
        }
    }

    /// Creates a `BPF_JMP | BPF_JSET | BPF_K` bitmask branch instruction.
    #[must_use]
    pub const fn jmp_jset_k(mask: u32, jt: u8, jf: u8) -> Self {
        Self {
            code: BPF_OP_JMP_JSET_K,
            jt,
            jf,
            k: mask,
        }
    }

    /// Creates a `BPF_RET | BPF_K` immediate return instruction.
    #[must_use]
    pub const fn ret_k(action: u32) -> Self {
        Self {
            code: BPF_OP_RET_K,
            jt: 0,
            jf: 0,
            k: action,
        }
    }
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(core::mem::size_of::<BpfInstruction>() == core::mem::size_of::<libc::sock_filter>());
    assert!(core::mem::align_of::<BpfInstruction>() == core::mem::align_of::<libc::sock_filter>());
    assert!(
        core::mem::offset_of!(BpfInstruction, code)
            == core::mem::offset_of!(libc::sock_filter, code)
    );
    assert!(
        core::mem::offset_of!(BpfInstruction, jt) == core::mem::offset_of!(libc::sock_filter, jt)
    );
    assert!(
        core::mem::offset_of!(BpfInstruction, jf) == core::mem::offset_of!(libc::sock_filter, jf)
    );
    assert!(
        core::mem::offset_of!(BpfInstruction, k) == core::mem::offset_of!(libc::sock_filter, k)
    );
    assert!(libc::PR_SET_SECCOMP == 22);
    assert!(libc::PR_SET_NO_NEW_PRIVS == 38);
    assert!(libc::SECCOMP_MODE_FILTER == 2);
};

/// Compiled and validated classic BPF `seccomp` program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSeccompFilter {
    arch: SeccompArch,
    profile: SeccompProfile,
    default_action: SeccompDefaultAction,
    instructions: Vec<BpfInstruction>,
}

impl CompiledSeccompFilter {
    /// Target architecture enforced by the filter's `AUDIT_ARCH_*` prologue.
    #[must_use]
    pub const fn arch(&self) -> SeccompArch {
        self.arch
    }

    /// Profile used to compile this filter.
    #[must_use]
    pub const fn profile(&self) -> SeccompProfile {
        self.profile
    }

    /// Default deny action emitted by this filter.
    #[must_use]
    pub const fn default_action(&self) -> SeccompDefaultAction {
        self.default_action
    }

    /// Slice of compiled classic BPF instructions.
    #[must_use]
    pub fn instructions(&self) -> &[BpfInstruction] {
        &self.instructions
    }

    /// Number of BPF instructions in this program.
    #[must_use]
    pub fn len(&self) -> usize {
        self.instructions.len()
    }

    /// Returns `true` if the program has zero instructions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.instructions.is_empty()
    }

    /// Validates program length, instruction opcodes, `seccomp_data` alignment/bounds,
    /// and DAG forward-only jump targets.
    pub fn validate(&self) -> Result<(), SandboxError> {
        validate_bpf_program(&self.instructions)
    }
}

/// Validates a classic BPF instruction sequence against Linux `seccomp-bpf` invariants.
pub fn validate_bpf_program(instructions: &[BpfInstruction]) -> Result<(), SandboxError> {
    if instructions.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "seccomp-bpf program must contain at least one instruction".to_owned(),
        ));
    }
    if instructions.len() > BPF_MAXINSNS {
        return Err(SandboxError::InvalidPolicy(format!(
            "seccomp-bpf program exceeds BPF_MAXINSNS ({BPF_MAXINSNS}): got {}",
            instructions.len()
        )));
    }
    let Some(last) = instructions.last() else {
        return Err(SandboxError::InvalidPolicy(
            "seccomp-bpf program must terminate with BPF_RET".to_owned(),
        ));
    };
    if last.code != BPF_OP_RET_K {
        return Err(SandboxError::InvalidPolicy(
            "seccomp-bpf program must end with a BPF_RET | BPF_K instruction".to_owned(),
        ));
    }

    let len = instructions.len();
    for (pc, insn) in instructions.iter().enumerate() {
        match insn.code {
            BPF_OP_LD_W_ABS => {
                if insn.k % 4 != 0 || insn.k >= SECCOMP_DATA_SIZE_BYTES {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "invalid seccomp_data load offset {} at pc {pc}",
                        insn.k
                    )));
                }
            }
            BPF_OP_JMP_JEQ_K | BPF_OP_JMP_JSET_K => {
                let target_t = pc
                    .checked_add(1)
                    .and_then(|v| v.checked_add(usize::from(insn.jt)));
                let target_f = pc
                    .checked_add(1)
                    .and_then(|v| v.checked_add(usize::from(insn.jf)));
                if !matches!(target_t, Some(t) if t < len)
                    || !matches!(target_f, Some(f) if f < len)
                {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "out-of-bounds BPF jump at pc {pc} (jt={}, jf={}, len={len})",
                        insn.jt, insn.jf
                    )));
                }
            }
            BPF_OP_RET_K => {}
            other => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unsupported BPF opcode 0x{other:04x} at pc {pc}"
                )));
            }
        }
    }
    Ok(())
}

/// Compiles a strict allowlist `seccomp-bpf` filter for `(arch, profile, default_action)`.
///
/// Rejects [`SeccompDefaultAction::Errno(0)`] because Linux `SECCOMP_RET_ERRNO | 0`
/// skips the denied syscall and returns fake success (`0`) instead of failing closed.
pub fn compile_seccomp_filter(
    arch: SeccompArch,
    profile: SeccompProfile,
    default_action: SeccompDefaultAction,
) -> Result<CompiledSeccompFilter, SandboxError> {
    if matches!(default_action, SeccompDefaultAction::Errno(0)) {
        return Err(SandboxError::InvalidPolicy(
            "SeccompDefaultAction::Errno(0) is forbidden because Linux SECCOMP_RET_ERRNO | 0 returns fake success (0) instead of failing closed".to_owned(),
        ));
    }
    let deny_ret = default_action.to_ret_code();
    let mut insns = Vec::with_capacity(128);

    // 1. Architecture check: immediately KILL_PROCESS on AUDIT_ARCH mismatch.
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARCH));
    insns.push(BpfInstruction::jmp_jeq_k(arch.audit_arch(), 1, 0));
    insns.push(BpfInstruction::ret_k(SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number into accumulator `A`.
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_NR));

    // 3. On x86_64, reject x32 ABI syscalls (bit 30 set).
    if arch == SeccompArch::X86_64 {
        insns.push(BpfInstruction::jmp_jset_k(X32_SYSCALL_BIT, 0, 1));
        insns.push(BpfInstruction::ret_k(deny_ret));
    }

    // 4. Conditional read-only `openat` (and `open` on x86_64).
    //    If `nr` does not match, jump past the 6-instruction check with `A` still holding `nr`.
    match arch {
        SeccompArch::X86_64 => {
            emit_readonly_open_check(
                &mut insns,
                nr_x86_64::OPENAT,
                SECCOMP_DATA_OFFSET_ARG2_HI,
                SECCOMP_DATA_OFFSET_ARG2_LO,
                deny_ret,
            );
            emit_readonly_open_check(
                &mut insns,
                nr_x86_64::OPEN,
                SECCOMP_DATA_OFFSET_ARG1_HI,
                SECCOMP_DATA_OFFSET_ARG1_LO,
                deny_ret,
            );
        }
        SeccompArch::Aarch64 => {
            emit_readonly_open_check(
                &mut insns,
                nr_aarch64::OPENAT,
                SECCOMP_DATA_OFFSET_ARG2_HI,
                SECCOMP_DATA_OFFSET_ARG2_LO,
                deny_ret,
            );
        }
    }

    // 4b. In `PreExecLauncher`, permit ONLY the two exact `prctl` calls required for
    //     stage-2 stacking of `StrictWorker` (`PR_SET_NO_NEW_PRIVS(1, 0, 0, 0)` and
    //     `PR_SET_SECCOMP(SECCOMP_MODE_FILTER, &fprog, 0, 0)`). All other `prctl`
    //     options/arguments fall through to `deny_ret`, and `StrictWorker` denies ALL `prctl`.
    if profile == SeccompProfile::PreExecLauncher {
        let prctl_nr = match arch {
            SeccompArch::X86_64 => nr_x86_64::PRCTL,
            SeccompArch::Aarch64 => nr_aarch64::PRCTL,
        };
        emit_pre_exec_prctl_check(&mut insns, prctl_nr, deny_ret);
    }

    // 5. Build exact allowlist table for the target architecture and profile.
    let base_allowlist = match arch {
        SeccompArch::X86_64 => ALLOWED_SYSCALLS_X86_64,
        SeccompArch::Aarch64 => ALLOWED_SYSCALLS_AARCH64,
    };
    let mut allowed: Vec<u32> = Vec::with_capacity(base_allowlist.len() + 1);
    allowed.extend_from_slice(base_allowlist);
    if profile == SeccompProfile::PreExecLauncher {
        let execve_nr = match arch {
            SeccompArch::X86_64 => nr_x86_64::EXECVE,
            SeccompArch::Aarch64 => nr_aarch64::EXECVE,
        };
        allowed.push(execve_nr);
    }

    let allow_count = allowed.len();
    for (idx, &nr) in allowed.iter().enumerate() {
        // Layout:
        //   [allow_start + 0 .. allow_start + allow_count - 1]: JEQ checks
        //   [allow_start + allow_count]:                        RET deny_ret
        //   [allow_start + allow_count + 1]:                    RET SECCOMP_RET_ALLOW
        // Distance from (pc + 1) to `RET SECCOMP_RET_ALLOW` is `allow_count - idx`.
        let dist = allow_count - idx;
        let jt = u8::try_from(dist).map_err(|_| {
            SandboxError::InvalidPolicy(format!(
                "seccomp allowlist jump offset {dist} exceeds u8 classic BPF jump limit"
            ))
        })?;
        insns.push(BpfInstruction::jmp_jeq_k(nr, jt, 0));
    }

    // 6. Default deny fallthrough + shared allow return.
    insns.push(BpfInstruction::ret_k(deny_ret));
    insns.push(BpfInstruction::ret_k(SECCOMP_RET_ALLOW));

    let filter = CompiledSeccompFilter {
        arch,
        profile,
        default_action,
        instructions: insns,
    };
    filter.validate()?;
    Ok(filter)
}

fn emit_readonly_open_check(
    insns: &mut Vec<BpfInstruction>,
    syscall_nr: u32,
    flags_hi_offset: u32,
    flags_lo_offset: u32,
    deny_ret: u32,
) {
    // If `A != syscall_nr`, skip the next 6 instructions while preserving `A == nr`.
    insns.push(BpfInstruction::jmp_jeq_k(syscall_nr, 0, 6));
    // Verify high 32 bits of `flags` are zero (prevent upper-bit smuggling).
    insns.push(BpfInstruction::ld_w_abs(flags_hi_offset));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 2));
    // Verify low 32 bits contain none of FORBIDDEN_OPEN_FLAGS_MASK.
    insns.push(BpfInstruction::ld_w_abs(flags_lo_offset));
    insns.push(BpfInstruction::jmp_jset_k(FORBIDDEN_OPEN_FLAGS_MASK, 0, 1));
    insns.push(BpfInstruction::ret_k(deny_ret));
    insns.push(BpfInstruction::ret_k(SECCOMP_RET_ALLOW));
}

/// Emits a 26-instruction argument-checked `prctl` rule for [`SeccompProfile::PreExecLauncher`].
///
/// Permits **only**:
/// 1. `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`
/// 2. `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0)`
///
/// If `A != prctl_nr`, jumps past the entire block with `A` still holding `seccomp_data.nr`.
fn emit_pre_exec_prctl_check(insns: &mut Vec<BpfInstruction>, prctl_nr: u32, deny_ret: u32) {
    // 0: If `A != prctl_nr`, skip the remaining 25 instructions (preserving `A == nr`).
    insns.push(BpfInstruction::jmp_jeq_k(prctl_nr, 0, 25));

    // Common invariants for both allowed calls:
    //   arg0_hi == 0, arg1_hi == 0, arg3_hi == 0, arg3_lo == 0, arg4_hi == 0, arg4_lo == 0.
    // Any mismatch jumps to relative pc 24 (`RET deny_ret`).
    // 1..=2
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG0_HI));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 21));
    // 3..=4
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG1_HI));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 19));
    // 5..=6
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG3_HI));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 17));
    // 7..=8
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG3_LO));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 15));
    // 9..=10
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG4_HI));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 13));
    // 11..=12
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG4_LO));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 11));

    // 13..=14: Dispatch on `arg0_lo`.
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG0_LO));
    insns.push(BpfInstruction::jmp_jeq_k(LINUX_PR_SET_NO_NEW_PRIVS, 0, 6));

    // Branch 1: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` -> require arg1_lo == 1, arg2 == 0.
    // 15..=16
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG1_LO));
    insns.push(BpfInstruction::jmp_jeq_k(1, 0, 7));
    // 17..=18
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG2_HI));
    insns.push(BpfInstruction::jmp_jeq_k(0, 0, 5));
    // 19..=20 (true -> pc 25 ALLOW; false -> pc 24 DENY)
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG2_LO));
    insns.push(BpfInstruction::jmp_jeq_k(0, 4, 3));

    // Branch 2: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0)`.
    // Accumulator `A` still holds `arg0_lo` loaded at relative pc 13.
    // 21
    insns.push(BpfInstruction::jmp_jeq_k(LINUX_PR_SET_SECCOMP, 0, 2));
    // 22..=23 (true -> pc 25 ALLOW; false -> pc 24 DENY)
    insns.push(BpfInstruction::ld_w_abs(SECCOMP_DATA_OFFSET_ARG1_LO));
    insns.push(BpfInstruction::jmp_jeq_k(LINUX_SECCOMP_MODE_FILTER, 1, 0));

    // 24: DENY, 25: ALLOW
    insns.push(BpfInstruction::ret_k(deny_ret));
    insns.push(BpfInstruction::ret_k(SECCOMP_RET_ALLOW));
}

/// Pure-Rust representation of Linux `struct seccomp_data` for deterministic
/// cross-platform BPF verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    /// Syscall number (`seccomp_data.nr`).
    pub nr: u32,
    /// `AUDIT_ARCH_*` identifier (`seccomp_data.arch`).
    pub arch: u32,
    /// User-space instruction pointer (`seccomp_data.instruction_pointer`).
    pub instruction_pointer: u64,
    /// Six 64-bit syscall arguments (`seccomp_data.args[0..6]`).
    pub args: [u64; 6],
}

impl SeccompData {
    /// Creates a [`SeccompData`] payload with zeroed arguments for `(arch, nr)`.
    #[must_use]
    pub const fn new(arch: SeccompArch, nr: u32) -> Self {
        Self {
            nr,
            arch: arch.audit_arch(),
            instruction_pointer: 0,
            args: [0; 6],
        }
    }

    /// Creates a [`SeccompData`] payload with an arbitrary raw `AUDIT_ARCH_*` value.
    #[must_use]
    pub const fn with_raw_arch(arch: u32, nr: u32) -> Self {
        Self {
            nr,
            arch,
            instruction_pointer: 0,
            args: [0; 6],
        }
    }

    /// Populates the six syscall argument registers.
    #[must_use]
    pub const fn with_args(mut self, args: [u64; 6]) -> Self {
        self.args = args;
        self
    }

    #[allow(clippy::cast_possible_truncation)]
    fn read_u32_le(&self, offset: u32) -> Result<u32, SandboxError> {
        if offset % 4 != 0 || offset >= SECCOMP_DATA_SIZE_BYTES {
            return Err(SandboxError::InvalidPolicy(format!(
                "out-of-bounds or unaligned seccomp_data offset: {offset}"
            )));
        }
        let word = match offset {
            SECCOMP_DATA_OFFSET_NR => self.nr,
            SECCOMP_DATA_OFFSET_ARCH => self.arch,
            SECCOMP_DATA_OFFSET_IP_LO => self.instruction_pointer as u32,
            SECCOMP_DATA_OFFSET_IP_HI => (self.instruction_pointer >> 32) as u32,
            16..=60 => {
                let arg_byte = offset - 16;
                let arg_index = (arg_byte / 8) as usize;
                let is_hi = (arg_byte % 8) == 4;
                let val = self.args[arg_index];
                if is_hi {
                    (val >> 32) as u32
                } else {
                    val as u32
                }
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected seccomp_data offset: {offset}"
                )));
            }
        };
        Ok(word)
    }
}

/// Evaluates a classic BPF `seccomp` program against `data` in pure Rust.
///
/// Mirrors the Linux kernel's classic BPF seccomp execution semantics for the
/// validated instruction subset so `x86_64` and `aarch64` filters can be
/// exhaustively verified on Linux, macOS, and Windows.
pub fn evaluate_seccomp_program(
    instructions: &[BpfInstruction],
    data: &SeccompData,
) -> Result<u32, SandboxError> {
    validate_bpf_program(instructions)?;

    let mut acc: u32 = 0;
    let mut pc: usize = 0;
    let max_steps = instructions.len();

    for _step in 0..max_steps {
        let insn = instructions.get(pc).ok_or_else(|| {
            SandboxError::InvalidPolicy(format!("BPF execution fell out of bounds at pc {pc}"))
        })?;
        match insn.code {
            BPF_OP_LD_W_ABS => {
                acc = data.read_u32_le(insn.k)?;
                pc += 1;
            }
            BPF_OP_JMP_JEQ_K => {
                let delta = if acc == insn.k { insn.jt } else { insn.jf };
                pc = pc + 1 + usize::from(delta);
            }
            BPF_OP_JMP_JSET_K => {
                let delta = if (acc & insn.k) != 0 {
                    insn.jt
                } else {
                    insn.jf
                };
                pc = pc + 1 + usize::from(delta);
            }
            BPF_OP_RET_K => return Ok(insn.k),
            other => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unsupported BPF opcode 0x{other:04x} during evaluation"
                )));
            }
        }
    }

    Err(SandboxError::InvalidPolicy(
        "BPF program did not reach BPF_RET within instruction bound".to_owned(),
    ))
}

/// Returns `true` if `seccomp-bpf` (`SECCOMP_MODE_FILTER`) is supported on the current host.
#[must_use]
pub fn is_seccomp_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        if SeccompArch::host().is_none() {
            return false;
        }
        // Linux kernels with CONFIG_SECCOMP_FILTER expose `/proc/sys/kernel/seccomp/actions_avail`
        // (since 4.14) or report a `Seccomp:` line in `/proc/self/status`.
        if std::path::Path::new("/proc/sys/kernel/seccomp/actions_avail").is_file() {
            return true;
        }
        std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| status.lines().any(|line| line.starts_with("Seccomp:")))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Zero-allocation structural validator for classic BPF instruction slices.
///
/// Used on async-signal-safe post-`fork()` paths where constructing formatted
/// [`SandboxError`] strings is forbidden.
#[cfg(any(target_os = "linux", test))]
fn validate_bpf_program_noalloc(instructions: &[BpfInstruction]) -> Result<(), i32> {
    const EINVAL_RAW: i32 = 22;

    if instructions.is_empty() || instructions.len() > BPF_MAXINSNS {
        return Err(EINVAL_RAW);
    }
    let Some(last) = instructions.last() else {
        return Err(EINVAL_RAW);
    };
    if last.code != BPF_OP_RET_K {
        return Err(EINVAL_RAW);
    }
    let len = instructions.len();
    for (pc, insn) in instructions.iter().enumerate() {
        match insn.code {
            BPF_OP_LD_W_ABS => {
                if insn.k % 4 != 0 || insn.k >= SECCOMP_DATA_SIZE_BYTES {
                    return Err(EINVAL_RAW);
                }
            }
            BPF_OP_JMP_JEQ_K | BPF_OP_JMP_JSET_K => {
                let target_t = pc
                    .checked_add(1)
                    .and_then(|v| v.checked_add(usize::from(insn.jt)));
                let target_f = pc
                    .checked_add(1)
                    .and_then(|v| v.checked_add(usize::from(insn.jf)));
                if !matches!(target_t, Some(t) if t < len)
                    || !matches!(target_f, Some(f) if f < len)
                {
                    return Err(EINVAL_RAW);
                }
            }
            BPF_OP_RET_K => {}
            _ => return Err(EINVAL_RAW),
        }
    }
    Ok(())
}

/// Async-signal-safe, zero-allocation `seccomp-bpf` installer returning raw `errno` on failure.
///
/// Safe to invoke after `fork()` in multithreaded processes (zero heap allocations on both
/// success and error paths). On non-Linux hosts, returns `Err(38)` (`ENOSYS`).
pub fn install_seccomp_filter_raw(filter: &CompiledSeccompFilter) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        validate_bpf_program_noalloc(filter.instructions())?;
        if SeccompArch::host() != Some(filter.arch()) {
            return Err(libc::EINVAL);
        }
        install_bpf_instructions_raw(filter.instructions())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = filter;
        Err(38) // ENOSYS
    }
}

/// Installs `filter` into the calling Linux thread/process via `PR_SET_NO_NEW_PRIVS`
/// and `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &sock_fprog)`.
///
/// Performs zero heap allocation on the happy path by passing the layout-verified
/// `#[repr(C)]` [`BpfInstruction`] slice directly to the kernel. Fails closed with
/// [`SandboxError::SpawnFailed`] if the kernel rejects the filter. On non-Linux targets,
/// validates `filter` and returns [`SandboxError::UnsupportedPlatform`].
pub fn install_seccomp_filter(filter: &CompiledSeccompFilter) -> Result<(), SandboxError> {
    filter.validate()?;

    #[cfg(target_os = "linux")]
    {
        if SeccompArch::host() != Some(filter.arch()) {
            return Err(SandboxError::InvalidPolicy(format!(
                "cannot install {:?} seccomp filter on host architecture {:?}",
                filter.arch(),
                SeccompArch::host()
            )));
        }
        install_bpf_instructions_raw(filter.instructions()).map_err(|errno| {
            let os_err = std::io::Error::from_raw_os_error(errno);
            SandboxError::SpawnFailed(format!("failed to install seccomp-bpf filter: {os_err}"))
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(SandboxError::UnsupportedPlatform(
            "seccomp-bpf kernel installation is only supported on Linux".to_owned(),
        ))
    }
}

/// Async-signal-safe `seccomp-bpf` installer for `pre_exec` and direct kernel calls.
///
/// Performs zero heap allocation by reinterpreting the `#[repr(C)]` layout-verified
/// [`BpfInstruction`] slice directly as `libc::sock_filter` and returns raw `errno` on failure.
#[cfg(target_os = "linux")]
pub(crate) fn install_bpf_instructions_raw(instructions: &[BpfInstruction]) -> Result<(), i32> {
    if instructions.is_empty() || instructions.len() > BPF_MAXINSNS {
        return Err(libc::EINVAL);
    }
    let Ok(len) = u16::try_from(instructions.len()) else {
        return Err(libc::EINVAL);
    };

    set_no_new_privs_raw()?;

    // `BpfInstruction` is `#[repr(C)]` with compile-time verified identical size,
    // alignment, and field offsets to `libc::sock_filter`. The Linux kernel only reads
    // `sock_fprog.filter` (never mutates user memory); `libc::sock_fprog` uses
    // `*mut libc::sock_filter` solely due to the C header definition.
    let fprog = libc::sock_fprog {
        len,
        filter: instructions.as_ptr().cast::<libc::sock_filter>().cast_mut(),
    };
    prctl_set_seccomp_filter_raw(&fprog)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn set_no_new_privs_raw() -> Result<(), i32> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is async-signal-safe, passes all
    // 5 arguments with explicit `c_ulong` variadic widths, and prevents privilege escalation
    // prior to installing seccomp.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(last_errno_raw());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn prctl_set_seccomp_filter_raw(fprog: &libc::sock_fprog) -> Result<(), i32> {
    let fprog_ptr = core::ptr::from_ref(fprog);
    // SAFETY: `fprog` is a valid, stack-allocated `libc::sock_fprog` pointing to a live
    // slice of `fprog.len` validated `libc::sock_filter`-compatible instructions for the
    // duration of the synchronous 5-argument `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`
    // syscall with properly typed `c_ulong` variadic arguments.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
            fprog_ptr,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(last_errno_raw());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn last_errno_raw() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn compiled_filters_validate_for_both_arches_and_profiles() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            for profile in [
                SeccompProfile::StrictWorker,
                SeccompProfile::PreExecLauncher,
            ] {
                for action in [
                    SeccompDefaultAction::Errno(LINUX_EPERM),
                    SeccompDefaultAction::KillProcess,
                    SeccompDefaultAction::KillThread,
                ] {
                    let filter =
                        compile_seccomp_filter(arch, profile, action).expect("filter must compile");
                    filter.validate().expect("compiled filter must validate");
                    assert!(filter.len() > 10 && filter.len() <= BPF_MAXINSNS);
                    assert_eq!(filter.arch(), arch);
                    assert_eq!(filter.profile(), profile);
                    assert_eq!(filter.default_action(), action);
                }
            }
        }
    }

    #[test]
    fn evaluator_enforces_arch_check_and_x32_rejection() {
        let x86_filter = compile_seccomp_filter(
            SeccompArch::X86_64,
            SeccompProfile::StrictWorker,
            SeccompDefaultAction::Errno(LINUX_EPERM),
        )
        .expect("compile x86_64");

        // Wrong architecture must trigger SECCOMP_RET_KILL_PROCESS regardless of default_action.
        let wrong_arch = SeccompData::new(SeccompArch::Aarch64, nr_aarch64::READ);
        assert_eq!(
            evaluate_seccomp_program(x86_filter.instructions(), &wrong_arch).expect("eval"),
            SECCOMP_RET_KILL_PROCESS
        );

        // X32 syscall bit on x86_64 must be denied.
        let x32_read = SeccompData::new(SeccompArch::X86_64, nr_x86_64::READ | X32_SYSCALL_BIT);
        assert_eq!(
            evaluate_seccomp_program(x86_filter.instructions(), &x32_read).expect("eval"),
            SECCOMP_RET_ERRNO | u32::from(LINUX_EPERM)
        );
    }

    #[test]
    fn evaluator_allows_readonly_openat_and_blocks_all_write_create_flags() {
        for (arch, openat_nr) in [
            (SeccompArch::X86_64, nr_x86_64::OPENAT),
            (SeccompArch::Aarch64, nr_aarch64::OPENAT),
        ] {
            let filter = compile_seccomp_filter(
                arch,
                SeccompProfile::StrictWorker,
                SeccompDefaultAction::Errno(LINUX_EPERM),
            )
            .expect("compile");
            let deny = SECCOMP_RET_ERRNO | u32::from(LINUX_EPERM);

            // O_RDONLY | O_CLOEXEC (0x80000) | O_NONBLOCK (0x800) must be allowed.
            let ro = SeccompData::new(arch, openat_nr).with_args([0, 0, 0x0008_0800, 0, 0, 0]);
            assert_eq!(
                evaluate_seccomp_program(filter.instructions(), &ro).expect("eval"),
                SECCOMP_RET_ALLOW
            );

            // Every forbidden write/create/truncate/append/tmpfile flag must be denied.
            for bad_flag in [
                u64::from(LINUX_O_WRONLY),
                u64::from(LINUX_O_RDWR),
                u64::from(LINUX_O_CREAT),
                u64::from(LINUX_O_TRUNC),
                u64::from(LINUX_O_APPEND),
                u64::from(LINUX_O_TMPFILE_BIT),
                u64::from(LINUX_O_WRONLY | LINUX_O_CREAT),
                1u64 << 32, // Upper-32-bit smuggling
            ] {
                let attempt =
                    SeccompData::new(arch, openat_nr).with_args([0, 0, bad_flag, 0, 0, 0]);
                assert_eq!(
                    evaluate_seccomp_program(filter.instructions(), &attempt).expect("eval"),
                    deny,
                    "openat with flags 0x{bad_flag:x} must be denied on {arch:?}"
                );
            }
        }
    }

    #[test]
    fn evaluator_distinguishes_strict_worker_vs_pre_exec_launcher_for_execve() {
        for (arch, execve_nr, execveat_nr) in [
            (SeccompArch::X86_64, nr_x86_64::EXECVE, nr_x86_64::EXECVEAT),
            (
                SeccompArch::Aarch64,
                nr_aarch64::EXECVE,
                nr_aarch64::EXECVEAT,
            ),
        ] {
            let strict = compile_seccomp_filter(
                arch,
                SeccompProfile::StrictWorker,
                SeccompDefaultAction::KillProcess,
            )
            .expect("strict");
            let launcher = compile_seccomp_filter(
                arch,
                SeccompProfile::PreExecLauncher,
                SeccompDefaultAction::KillProcess,
            )
            .expect("launcher");

            let execve = SeccompData::new(arch, execve_nr);
            let execveat = SeccompData::new(arch, execveat_nr);

            assert_eq!(
                evaluate_seccomp_program(strict.instructions(), &execve).expect("eval"),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                evaluate_seccomp_program(strict.instructions(), &execveat).expect("eval"),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                evaluate_seccomp_program(launcher.instructions(), &execve).expect("eval"),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                evaluate_seccomp_program(launcher.instructions(), &execveat).expect("eval"),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    #[test]
    fn compile_seccomp_filter_rejects_errno_zero_fake_success() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            for profile in [
                SeccompProfile::StrictWorker,
                SeccompProfile::PreExecLauncher,
            ] {
                let err = compile_seccomp_filter(arch, profile, SeccompDefaultAction::Errno(0))
                    .expect_err("Errno(0) must be rejected");
                assert!(matches!(err, SandboxError::InvalidPolicy(_)));
            }
        }
    }

    #[test]
    fn noalloc_bpf_validator_rejects_malformed_programs() {
        assert!(validate_bpf_program_noalloc(&[]).is_err());
        assert!(validate_bpf_program_noalloc(&[BpfInstruction::ld_w_abs(0)]).is_err());
        assert!(
            validate_bpf_program_noalloc(&[
                BpfInstruction::ld_w_abs(1),
                BpfInstruction::ret_k(SECCOMP_RET_ALLOW),
            ])
            .is_err()
        );
        assert!(
            validate_bpf_program_noalloc(&[
                BpfInstruction::jmp_jeq_k(0, 5, 0),
                BpfInstruction::ret_k(SECCOMP_RET_ALLOW),
            ])
            .is_err()
        );
        let valid = compile_seccomp_filter(
            SeccompArch::X86_64,
            SeccompProfile::StrictWorker,
            SeccompDefaultAction::Errno(LINUX_EPERM),
        )
        .expect("compile");
        assert!(validate_bpf_program_noalloc(valid.instructions()).is_ok());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluator_pre_exec_launcher_allows_only_exact_seccomp_stacking_prctl_calls() {
        const PR_SET_PDEATHSIG_VAL: u64 = 1;
        const PR_SET_DUMPABLE_VAL: u64 = 4;
        const PR_SET_NAME_VAL: u64 = 15;
        const SECCOMP_MODE_STRICT_VAL: u64 = 1;
        const FAKE_FPROG_PTR: u64 = 0x0000_7fff_dead_beef;

        let nnp = u64::from(LINUX_PR_SET_NO_NEW_PRIVS);
        let set_seccomp = u64::from(LINUX_PR_SET_SECCOMP);
        let mode_filter = u64::from(LINUX_SECCOMP_MODE_FILTER);

        for (arch, prctl_nr) in [
            (SeccompArch::X86_64, nr_x86_64::PRCTL),
            (SeccompArch::Aarch64, nr_aarch64::PRCTL),
        ] {
            for action in [
                SeccompDefaultAction::Errno(LINUX_EPERM),
                SeccompDefaultAction::KillProcess,
            ] {
                let deny = action.to_ret_code();
                let launcher =
                    compile_seccomp_filter(arch, SeccompProfile::PreExecLauncher, action)
                        .expect("launcher compiles");
                let strict = compile_seccomp_filter(arch, SeccompProfile::StrictWorker, action)
                    .expect("strict compiles");

                // 1. Exact two permitted calls under PreExecLauncher (and DENIED under StrictWorker).
                let allowed_cases: &[(&str, [u64; 6])] = &[
                    ("PR_SET_NO_NEW_PRIVS(1,0,0,0)", [nnp, 1, 0, 0, 0, 0]),
                    (
                        "PR_SET_SECCOMP(FILTER,&fprog,0,0)",
                        [set_seccomp, mode_filter, FAKE_FPROG_PTR, 0, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP(FILTER,0,0,0)",
                        [set_seccomp, mode_filter, 0, 0, 0, 0],
                    ),
                ];
                for &(label, args) in allowed_cases {
                    let data = SeccompData::new(arch, prctl_nr).with_args(args);
                    assert_eq!(
                        evaluate_seccomp_program(launcher.instructions(), &data).expect("eval"),
                        SECCOMP_RET_ALLOW,
                        "PreExecLauncher must allow `{label}` on {arch:?}"
                    );
                    assert_eq!(
                        evaluate_seccomp_program(strict.instructions(), &data).expect("eval"),
                        deny,
                        "StrictWorker must deny `{label}` on {arch:?}"
                    );
                }

                // 2. All other prctl options, invalid arguments, and upper-32-bit smuggling
                //    MUST be denied by BOTH PreExecLauncher and StrictWorker.
                let denied_cases: &[(&str, [u64; 6])] = &[
                    ("PR_SET_DUMPABLE(1)", [PR_SET_DUMPABLE_VAL, 1, 0, 0, 0, 0]),
                    ("PR_SET_NAME", [PR_SET_NAME_VAL, FAKE_FPROG_PTR, 0, 0, 0, 0]),
                    ("PR_SET_PDEATHSIG", [PR_SET_PDEATHSIG_VAL, 9, 0, 0, 0, 0]),
                    ("PR_SET_NO_NEW_PRIVS(0)", [nnp, 0, 0, 0, 0, 0]),
                    ("PR_SET_NO_NEW_PRIVS(2)", [nnp, 2, 0, 0, 0, 0]),
                    ("PR_SET_NO_NEW_PRIVS(1,1,0,0)", [nnp, 1, 1, 0, 0, 0]),
                    (
                        "PR_SET_NO_NEW_PRIVS(1,1<<32,0,0)",
                        [nnp, 1, 1 << 32, 0, 0, 0],
                    ),
                    ("PR_SET_NO_NEW_PRIVS(1,0,1,0)", [nnp, 1, 0, 1, 0, 0]),
                    (
                        "PR_SET_NO_NEW_PRIVS(1,0,1<<32,0)",
                        [nnp, 1, 0, 1 << 32, 0, 0],
                    ),
                    ("PR_SET_NO_NEW_PRIVS(1,0,0,1)", [nnp, 1, 0, 0, 1, 0]),
                    (
                        "PR_SET_NO_NEW_PRIVS(1,0,0,1<<32)",
                        [nnp, 1, 0, 0, 1 << 32, 0],
                    ),
                    (
                        "PR_SET_NO_NEW_PRIVS arg0 upper-32 smuggle",
                        [nnp | (1 << 32), 1, 0, 0, 0, 0],
                    ),
                    (
                        "PR_SET_NO_NEW_PRIVS arg1 upper-32 smuggle",
                        [nnp, 1 | (1 << 32), 0, 0, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP(STRICT)",
                        [set_seccomp, SECCOMP_MODE_STRICT_VAL, 0, 0, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP(0)",
                        [set_seccomp, 0, FAKE_FPROG_PTR, 0, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP arg0 upper-32 smuggle",
                        [
                            set_seccomp | (1 << 32),
                            mode_filter,
                            FAKE_FPROG_PTR,
                            0,
                            0,
                            0,
                        ],
                    ),
                    (
                        "PR_SET_SECCOMP arg1 upper-32 smuggle",
                        [
                            set_seccomp,
                            mode_filter | (1 << 32),
                            FAKE_FPROG_PTR,
                            0,
                            0,
                            0,
                        ],
                    ),
                    (
                        "PR_SET_SECCOMP non-zero arg3 lo",
                        [set_seccomp, mode_filter, FAKE_FPROG_PTR, 1, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP non-zero arg3 hi",
                        [set_seccomp, mode_filter, FAKE_FPROG_PTR, 1 << 32, 0, 0],
                    ),
                    (
                        "PR_SET_SECCOMP non-zero arg4 lo",
                        [set_seccomp, mode_filter, FAKE_FPROG_PTR, 0, 1, 0],
                    ),
                    (
                        "PR_SET_SECCOMP non-zero arg4 hi",
                        [set_seccomp, mode_filter, FAKE_FPROG_PTR, 0, 1 << 32, 0],
                    ),
                ];
                for &(label, args) in denied_cases {
                    let data = SeccompData::new(arch, prctl_nr).with_args(args);
                    assert_eq!(
                        evaluate_seccomp_program(launcher.instructions(), &data).expect("eval"),
                        deny,
                        "PreExecLauncher must deny `{label}` on {arch:?}"
                    );
                    assert_eq!(
                        evaluate_seccomp_program(strict.instructions(), &data).expect("eval"),
                        deny,
                        "StrictWorker must deny `{label}` on {arch:?}"
                    );
                }
            }
        }
    }
}
