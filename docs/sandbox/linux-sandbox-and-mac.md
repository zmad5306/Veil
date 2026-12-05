# Linux Sandbox Isolation, `seccomp-bpf`, and MAC Deployment Guide

- **Traceability:** HLR §5 (*Linux Security Posture*), §7 (*Phase 3 — Linux Module*); Stories `#59` & `#60` (Feature `#58`, Epic `#48`).
- **Crate:** `crates/veil-sandbox/src/linux/`

## 1. Architecture Overview

Veil's Linux sandbox backend (`veil_sandbox::linux`) layers four independent kernel isolation boundaries around every document worker process, while keeping all document traffic strictly inside zero-disk anonymous pipes (`MemoryPipeChannel`) and zeroizing anonymous shared memory (`SharedMemoryRegion`):

1. **Linux Namespaces (`namespaces.rs`):**
   - `CLONE_NEWUSER`: Unprivileged user namespace mapping `0 -> euid` and `0 -> egid` after writing `"deny"` to `/proc/self/setgroups`.
   - `CLONE_NEWNS` + `pivot_root`: Remounts host mounts `MS_REC | MS_PRIVATE`, constructs an ephemeral `tmpfs` newroot, read-only bind-mounts `/usr` (preserving locked `statvfs` mount flags), recreates usrmerge symlinks (`/bin`, `/lib`, `/lib64`, `/sbin`), single-file read-only bind-mounts `/etc/ld.so.cache`, `/dev/null`, read-only `/dev/urandom`, canonical `spec.program` at `/veil-worker`, and explicit `policy.readonly_mounts`, mounts a fresh `proc` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`), executes `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)`, and remounts `/` read-only (`MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV`). Host `/home`, `/root`, `/var`, and host `/tmp` are never mounted or visible.
   - `CLONE_NEWPID`: Double-fork inside `pre_exec` places the worker as **PID 1** in its own PID namespace (`Child A` acts as outer supervisor closing all FDs other than a private `O_CLOEXEC` sync pipe so `Command::spawn()` never deadlocks; `Child B` runs as PID 1 and verifies parent liveness via `poll(sync_r, POLLIN, 0)` for `POLLHUP` rather than `getppid()`, which is `0` in a new PID namespace).
   - `CLONE_NEWNET`: Empty network namespace with zero external interfaces and zero routes.
   - **Process Hardening & Deterministic Teardown:** `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` (applied strictly *after* `uid_map`/`gid_map` writes so `/proc/self/uid_map` remains writable), `PR_SET_NO_NEW_PRIVS = 1`, `env_clear()` + explicit `env_allowlist`, RAII `Drop` reaping, and `PurgeRegistry` hook killing/reaping `Child A` (which immediately kills PID 1 `Child B` via `PDEATHSIG`) before scrubbing `SharedMemoryRegion`.
   - **Async-Signal-Safety:** All `CString`s, `uid_map`/`gid_map` byte buffers, `statvfs` preserved flags, `readonly_mounts` target paths, and compiled `Vec<libc::sock_filter>` instructions are allocated in the parent process *prior* to `Command::spawn()`. Zero heap allocations, mutexes, or `std::fs` calls occur inside `pre_exec`.

2. **cgroups v2 Resource & Swap Ceilings (`cgroups.rs`):**
   - `CgroupV2Limits::from_policy(&SandboxPolicy)` translates policy bounds into `memory.max`, `memory.swap.max` (`0` when `disable_swap = true` to prevent swap leakage of decrypted document pages), `cpu.max` (`"<quota_us> 100000"` or `"max 100000"`), and `pids.max`.
   - `CgroupV2Guard` creates an isolated validated child scope directory (`[A-Za-z0-9_-]+`, zero path traversal), writes all control files + `cgroup.procs`, cleans up on partial failure, and removes the cgroup directory on `Drop`.
   - `CgroupEnforcementMode::BestEffort` (default for unprivileged workstations/CI) attaches cgroups v2 whenever a delegated writable subtree is available; `CgroupEnforcementMode::Required` fails closed (`SandboxError::SpawnFailed`) for hardened enterprise deployments.

3. **`seccomp-bpf` Syscall Allowlist (`seccomp.rs`):**
   - Pure-Rust classic BPF (`sock_filter`) compiler targeting both `x86_64` (`AUDIT_ARCH_X86_64`) and `aarch64` (`AUDIT_ARCH_AARCH64`), paired with a pure-Rust deterministic BPF evaluator (`evaluate_seccomp_program`) verified across Linux, macOS, and Windows.
   - **Anti-architecture-confusion:** Immediately kills mismatched `AUDIT_ARCH_*` invocations with `SECCOMP_RET_KILL_PROCESS`, and rejects `X32_SYSCALL_BIT` (`0x4000_0000`) on `x86_64`.
   - **Conditional read-only opens:** Permits `openat` (and `open` on `x86_64`) *only* when the upper 32 bits of `flags` are zero AND `(flags_lo & 0x0040_0643) == 0` (`O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE` — portable across `x86_64` and `aarch64`).
   - **Dual Profiles:**
     - `SeccompProfile::StrictWorker`: Denies `execve` and `execveat` in addition to `socket`, `connect`, `bind`, `listen`, `accept*`, `socketpair`, `ptrace`, `process_vm_*`, `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `clone`/`clone3`/`fork`/`vfork`, `openat2`, `creat`, `unlink*`, `rename*`, `mkdir*`, `bpf`, `io_uring_setup`, `userfaultfd`, `perf_event_open`, `seccomp`, `memfd_create`, `ioctl`, and `prctl`.
     - `SeccompProfile::PreExecLauncher`: Identical strict allowlist except permitting `execve` solely so `LinuxNamespaceSandboxExecutor` can load the filter inside `pre_exec` immediately before `execve("/veil-worker")`.
   - **Default Actions:** `SeccompDefaultAction::Errno(LINUX_EPERM)` (default), `SeccompDefaultAction::KillProcess`, or `SeccompDefaultAction::KillThread`.

4. **Mandatory Access Control Profiles (`mac_profiles.rs` + `profiles/linux/`):**
   - AppArmor profile: `crates/veil-sandbox/profiles/linux/apparmor-veil-worker`
   - SELinux Type Enforcement & file contexts: `crates/veil-sandbox/profiles/linux/veil_worker.te`, `crates/veil-sandbox/profiles/linux/veil_worker.fc`
   - Runtime LSM detection (`detect_linux_mac_status`) and ABAC posture evaluation (`assess_linux_isolation_posture` -> `HardwareIsolationPosture::LinuxKernelHardened`).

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

### SELinux (RHEL / Fedora / Rocky / AlmaLinux)
Requires `policycoreutils`, `checkpolicy`, and `selinux-policy-devel`:

```bash
checkmodule -M -m -o /tmp/veil_worker.mod crates/veil-sandbox/profiles/linux/veil_worker.te
semodule_package -o /tmp/veil_worker.pp \
  -m /tmp/veil_worker.mod \
  -f crates/veil-sandbox/profiles/linux/veil_worker.fc
sudo semodule -i /tmp/veil_worker.pp
sudo restorecon -v /usr/bin/veil-worker /usr/libexec/veil/veil-worker /opt/veil/bin/veil-worker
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
