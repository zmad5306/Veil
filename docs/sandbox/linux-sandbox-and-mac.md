# Linux Sandbox Isolation, `seccomp-bpf`, and MAC Deployment Guide

- **Traceability:** HLR §5 (*Linux Security Posture*), §7 (*Phase 3 — Linux Module*); Stories `#59` & `#60` (Feature `#58`, Epic `#48`).
- **Crate:** `crates/veil-sandbox/src/linux/`

## 1. Architecture Overview

Veil's Linux sandbox backend (`veil_sandbox::linux`) layers four independent kernel isolation boundaries around every document worker process, while keeping all document traffic strictly inside zero-disk anonymous pipes (`MemoryPipeChannel`) and zeroizing anonymous shared memory (`SharedMemoryRegion`):

1. **Linux Namespaces (`namespaces.rs`):**
   - `CLONE_NEWUSER`: Unprivileged user namespace mapping `0 -> euid` and `0 -> egid` after writing `"deny"` to `/proc/self/setgroups`.
   - `CLONE_NEWNS` + `pivot_root`: Remounts host mounts `MS_REC | MS_PRIVATE`, constructs an ephemeral `tmpfs` newroot on a dynamically selected non-conflicting host staging directory (`["/mnt", "/media", "/srv", "/var/tmp", "/tmp"]`), read-only bind-mounts `/usr` (preserving locked `statvfs` mount flags), recreates usrmerge symlinks (`/bin`, `/lib`, `/lib64`, `/sbin`), single-file read-only bind-mounts `/etc/ld.so.cache`, `/dev/null`, read-only `/dev/urandom`, canonical `spec.program` at `/veil-worker`, and validated `policy.readonly_mounts` (regular files and directories only, blocking symlinks to sensitive host paths, special files, and duplicate targets), mounts a fresh `proc` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`), executes `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)`, and remounts `/` read-only (`MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV`). Host `/home`, `/root`, `/var`, and host `/tmp` are never mounted or visible.
     - *Submount note:* Linux `mount(2)` applies `MS_BIND | MS_REMOUNT | MS_RDONLY` to the target mountpoint only (not recursively to nested submounts beneath a `MS_BIND | MS_REC` directory). Deployers exposing host directories via `policy.readonly_mounts` should only pass flat read-only asset trees without writable nested submounts.
   - `CLONE_NEWPID`: Double-fork inside `pre_exec` places the worker as **PID 1** in its own PID namespace (`Child A` acts as outer supervisor closing all FDs other than a private `O_CLOEXEC` sync pipe so `Command::spawn()` never deadlocks; `Child B` runs as PID 1 and verifies parent liveness via `poll(sync_r, POLLIN, 0)` for `POLLHUP` rather than `getppid()`, which is `0` in a new PID namespace).
     - *Signal exit wrapping:* When `Child B` is terminated by a signal (for example `SIGSYS` under `SeccompDefaultAction::KillProcess`), `Child A` exits with standard POSIX shell status `128 + sig` (e.g., `159` for `SIGSYS = 31`), so `SandboxExitStatus.code` reports `Some(128 + sig)` while `terminated_by_signal` reflects signals delivered directly to `Child A`.
   - `CLONE_NEWNET`: Empty network namespace with zero external interfaces and zero routes.
   - **Process Hardening, FD Hygiene, Capability Drop & Deterministic Teardown:** `PR_SET_PDEATHSIG(SIGKILL)` (remember: Linux delivers `PDEATHSIG` when the *spawning OS thread* exits — never invoke `spawn()` from an ephemeral thread such as `tokio::task::spawn_blocking`), `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` (applied strictly *after* `uid_map`/`gid_map` writes so `/proc/self/uid_map` remains writable), marking all inherited FDs `>= 3` as `FD_CLOEXEC` in `Child B` (`SYS_close_range(..., CLOSE_RANGE_CLOEXEC)` with `fcntl` fallback) so zero non-`O_CLOEXEC` host descriptors leak across `execve`, dropping **all** user-namespace capabilities after `pivot_root` (`PR_CAPBSET_DROP` `0..=63`, `PR_CAP_AMBIENT_CLEAR_ALL`, and `SYS_capset` zeroing `CapEff`/`CapPrm`/`CapInh`/`CapBnd`/`CapAmb`), `PR_SET_NO_NEW_PRIVS = 1`, `env_clear()` + explicit `env_allowlist`, RAII `Drop` reaping, and `PurgeRegistry` hook killing/reaping `Child A` (which immediately kills PID 1 `Child B` via `PDEATHSIG`) before scrubbing `SharedMemoryRegion`.
   - **Async-Signal-Safety:** All `CString`s, `uid_map`/`gid_map` byte buffers, `cgroup.procs` path, `statvfs` preserved flags, `readonly_mounts` target paths, and compiled `BpfInstruction` instructions are allocated in the parent process *prior* to `Command::spawn()`. Zero heap allocations, mutexes, or `std::fs` calls occur inside `pre_exec`.

2. **cgroups v2 Resource & Swap Ceilings (`cgroups.rs`):**
   - `CgroupV2Limits::from_policy(&SandboxPolicy)` translates policy bounds into `memory.max`, `memory.swap.max` (`0` when `disable_swap = true` to prevent swap leakage of decrypted document pages), `cpu.max` (`"<quota_us> 100000"` or `"max 100000"`), and `pids.max`.
   - **Pre-fork Atomic Attachment:** `LinuxNamespaceSandboxExecutor` creates `CgroupV2Guard` *before* `Command::spawn()` (adjusting `pids.max` by `+1` to account for the idle `Child A` supervisor so `policy.max_pids == 1` never breaks `Child A`'s `fork()`), and `Child A` writes `"0"` to `<scope>/cgroup.procs` **before** `unshare(CLONE_NEWUSER)` and **before** `fork()` of `Child B`. `Child B` atomically inherits all cgroups v2 limits from birth with zero TOCTOU window.
   - **Kernel `cgroup2fs` Verification:** `probe_cgroup_v2_capabilities` verifies `statfs(dir).f_type == CGROUP2_SUPER_MAGIC` (`0x6367_7270`) and reads `cgroup.subtree_control` (child-enforceable controllers) so `CgroupEnforcementMode::Required` fails closed (`SandboxError::SpawnFailed`) against non-`cgroup2fs` directories.

3. **`seccomp-bpf` Syscall Allowlist (`seccomp.rs`):**
   - Pure-Rust classic BPF (`sock_filter`) compiler targeting both `x86_64` (`AUDIT_ARCH_X86_64`) and `aarch64` (`AUDIT_ARCH_AARCH64`), paired with a pure-Rust deterministic BPF evaluator (`evaluate_seccomp_program`) verified across Linux, macOS, and Windows.
   - **Anti-architecture-confusion:** Immediately kills mismatched `AUDIT_ARCH_*` invocations with `SECCOMP_RET_KILL_PROCESS`, and rejects `X32_SYSCALL_BIT` (`0x4000_0000`) on `x86_64`.
   - **Conditional read-only opens:** Permits `openat` (and `open` on `x86_64`) *only* when the upper 32 bits of `flags` are zero AND `(flags_lo & 0x0040_0643) == 0` (`O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE` — portable across `x86_64` and `aarch64`).
   - **Two-Stage Stacked Profiles (Blocking Post-Launch `execve`):**
     - Classic `seccomp-bpf` is stateless, so `SeccompProfile::PreExecLauncher` permits `execve` alongside the two strictly argument-checked `prctl` stacking calls (`PR_SET_NO_NEW_PRIVS(1, 0, 0, 0)` and `PR_SET_SECCOMP(SECCOMP_MODE_FILTER, &fprog, 0, 0)`) solely so `LinuxNamespaceSandboxExecutor` can install the filter inside `pre_exec` immediately before `execve("/veil-worker")` and allow the worker to stack its Stage 2 filter on startup (while blocking all other `prctl` options, `seccomp(2)`, `execveat`, `clone`/`clone3`/`fork`/`vfork`, `socket`, `connect`, `bind`, `ptrace`, `mount`, and all write/create syscalls).
     - Because `PreExecLauncher` leaves `execve` and those two `prctl` stacking calls allowed after startup, Veil worker binaries **MUST** stack `SeccompProfile::StrictWorker` immediately upon entering `main()` via `install_seccomp_filter(...)` (which stacks cleanly under `NO_NEW_PRIVS` and permanently denies 100% of `prctl` and post-launch `execve` calls). `LinuxNamespaceConfig::validate()` rejects `SeccompProfile::StrictWorker` directly in `pre_exec` since it would block the initial `execve("/veil-worker")`.
   - **PID-Namespace Pairing Invariant (`PRLIMIT64` / `TGKILL`):** `prlimit64` and `tgkill` are included in the allowlist for libc/runtime thread and stack self-management. Inside `LinuxNamespaceSandboxExecutor`'s isolated PID namespace (where only PID 1 exists), both syscalls are strictly self-scoped; standalone callers installing `StrictWorker` outside a PID namespace should pair it with PID namespace isolation.
   - **Default Actions:** `SeccompDefaultAction::Errno(LINUX_EPERM)` (default; `Errno(0)` is rejected because `SECCOMP_RET_ERRNO | 0` returns fake success `0`), `SeccompDefaultAction::KillProcess`, or `SeccompDefaultAction::KillThread`.

4. **Mandatory Access Control Profiles (`mac_profiles.rs` + `profiles/linux/`):**
   - AppArmor profile: `crates/veil-sandbox/profiles/linux/apparmor-veil-worker` (covers `/veil-worker` for `pivot_root` execution alongside installed host paths).
   - SELinux Type Enforcement & file contexts: `crates/veil-sandbox/profiles/linux/veil_worker.te`, `crates/veil-sandbox/profiles/linux/veil_worker.fc`.
   - Runtime LSM detection (`detect_linux_mac_status`) and ABAC posture evaluation (`assess_linux_isolation_posture` reports `HardwareIsolationPosture::LinuxKernelHardened` when unprivileged namespaces + `pivot_root` + `seccomp-bpf` are all verified available, surfacing cgroups v2 delegation and AppArmor/SELinux enforcement status explicitly in `details`).

---

## 2. Host Prerequisites

### Kernel & Unprivileged User Namespaces
- Linux kernel **5.15+** recommended (requires `CONFIG_USER_NS=y`, `CONFIG_PID_NS=y`, `CONFIG_NET_NS=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_CGROUPS=y`).
- Verify unprivileged user namespaces are permitted:
  ```bash
  sysctl kernel.unprivileged_userns_clone 2>/dev/null || true
  sysctl user.max_user_namespaces
  ```
- **Ubuntu 24.04+ (`apparmor_restrict_unprivileged_userns = 1`):**
  Ubuntu 24.04 enables `kernel.apparmor_restrict_unprivileged_userns=1` by default, which blocks unprivileged `unshare(CLONE_NEWUSER)` unless the launching binary has an AppArmor profile granting `userns,`. `probe_linux_namespace_capabilities()` detects this dynamically via sysctl inspection and a live forked `unshare` probe. On Ubuntu 24.04 deployments, ship an AppArmor profile for the Veil desktop launcher containing `userns,` alongside `apparmor-veil-worker` for child workers.

### Delegated cgroups v2 (systemd)
To run `LinuxNamespaceSandboxExecutor` with `CgroupEnforcementMode::Required` as an unprivileged user, delegate the `memory`, `cpu`, and `pids` controllers via a systemd user slice or service unit:

```ini
# /etc/systemd/system/user@.service.d/delegate.conf
[Service]
Delegate=cpu cpuset io memory pids
```

Reload systemd and start Veil inside a delegated scope:
```bash
sudo systemctl daemon-reload
systemd-run --user --scope -p Delegate=yes -- veil-desktop
```

---

## 3. Installing AppArmor and SELinux MAC Profiles

### AppArmor (Debian / Ubuntu / SUSE)
```bash
sudo install -m 0644 crates/veil-sandbox/profiles/linux/apparmor-veil-worker /etc/apparmor.d/veil-worker
sudo apparmor_parser -r -W /etc/apparmor.d/veil-worker
sudo aa-status | grep veil-worker
```

To verify profile syntax without loading into the kernel:
```bash
apparmor_parser -Q -W crates/veil-sandbox/profiles/linux/apparmor-veil-worker
```

> **Note on `pivot_root` and `aa_change_onexec`:** AppArmor resolves profile attachment paths inside the process's active mount namespace. Because `LinuxNamespaceSandboxExecutor` bind-mounts the worker binary at `/veil-worker` inside its `pivot_root` rootfs, `apparmor-veil-worker` includes `/veil-worker` in both the profile attachment glob and `/veil-worker mr,` rule. Deployers launching workers from a confined AppArmor supervisor can additionally invoke `aa_change_onexec("veil-worker")` (via `/proc/self/attr/apparmor/exec`) prior to `execve` for explicit profile transition regardless of mount path.

### SELinux (RHEL / Fedora / Rocky / AlmaLinux)
`veil_worker.te` and `veil_worker.fc` use Reference Policy `m4` macros (`policy_module`, `domain_type`, `domain_entry_file`, `gen_context`) and **must** be compiled with the Reference Policy `Makefile` (requires `policycoreutils`, `checkpolicy`, and `selinux-policy-devel`):

```bash
cd crates/veil-sandbox/profiles/linux
make -f /usr/share/selinux/devel/Makefile veil_worker.pp
sudo semodule -i veil_worker.pp
sudo restorecon -Fv /usr/bin/veil-worker /usr/libexec/veil/veil-worker /opt/veil/bin/veil-worker
semodule -l | grep veil_worker
```

---

## 4. Verification Commands

Run all cross-platform and live unprivileged Linux kernel tests:
```bash
cargo test -p veil-sandbox --test linux_sandbox_integration -- --nocapture
```

Run privileged host verification (on hosts with delegated cgroups v2 and active AppArmor/SELinux):
```bash
cargo test -p veil-sandbox --test linux_sandbox_integration -- --ignored --nocapture
```

Run the workspace safety, formatting, and lint suite:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash scripts/audit-unsafe.sh
cargo check -p veil-core
cargo test --workspace
```
