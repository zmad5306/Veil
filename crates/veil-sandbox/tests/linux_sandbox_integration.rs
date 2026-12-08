//! Cross-platform and live Linux kernel integration tests for Veil Linux sandboxing
//! (HLR §5, §7; Phase 3 Stories `#59` & `#60`).
//!
//! Covers:
//! - Cross-platform `seccomp-bpf` compilation, validation, and deterministic evaluation
//!   for both `x86_64` and `aarch64` (`StrictWorker` vs `PreExecLauncher`, `Errno(EPERM)`
//!   vs `KillProcess`, anti-arch-confusion, x32 rejection, `openat`/`open` flag filtering)
//! - Cross-platform cgroups v2 limit rendering, validation, simulated `tempfile` RAII
//!   guard lifecycle, and fail-closed `CgroupEnforcementMode::Required`
//! - Cross-platform `AppArmor` & `SELinux` shipped profile validation and tampering rejection
//! - Cross-platform `assess_linux_isolation_posture` and `detect_linux_mac_status`
//! - Real Linux kernel namespace isolation (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
//!   CLONE_NEWNET` + `pivot_root` + VFS read-only rootfs + `PreExecLauncher` seccomp +
//!   `MemoryPipeChannel` IPC + `PurgeRegistry` termination & shared-memory scrubbing)
//! - Real Linux kernel fork-isolated `seccomp-bpf` enforcement proving allowed syscalls
//!   succeed while `socket`, unauthorized `openat` write/create, `ptrace`, `mount`,
//!   `execve`, `connect`, and `bind` fail with `EPERM` or terminate with `SIGSYS`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;

use veil_crypto::PurgeRegistry;
use veil_sandbox::linux::cgroups::{
    CgroupEnforcementMode, CgroupV2Capabilities, CgroupV2Guard, CgroupV2Limits,
    validate_cgroup_scope_name,
};
use veil_sandbox::linux::mac_profiles::{
    APPARMOR_VEIL_WORKER_PROFILE, LinuxMacFramework, LinuxMacStatus, SELINUX_VEIL_WORKER_FC,
    SELINUX_VEIL_WORKER_TE, assess_linux_isolation_posture, detect_linux_mac_status,
    validate_apparmor_profile, validate_selinux_policy,
};
use veil_sandbox::linux::namespaces::{
    LinuxNamespaceCapabilities, LinuxNamespaceConfig, LinuxNamespaceSandboxExecutor,
    probe_linux_namespace_capabilities,
};
use veil_sandbox::linux::seccomp::{
    LINUX_EPERM, LINUX_O_APPEND, LINUX_O_CREAT, LINUX_O_RDWR, LINUX_O_TMPFILE_BIT, LINUX_O_TRUNC,
    LINUX_O_WRONLY, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SeccompArch,
    SeccompData, SeccompDefaultAction, SeccompProfile, X32_SYSCALL_BIT, compile_seccomp_filter,
    evaluate_seccomp_program, nr_aarch64, nr_x86_64,
};
use veil_sandbox::{
    HardwareIsolationPosture, SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec,
};

// ---------------------------------------------------------------------------
// Cross-Platform Tests (Linux, macOS, Windows)
// ---------------------------------------------------------------------------

#[test]
fn seccomp_compiler_and_evaluator_enforce_strict_allowlist_x86_64_and_aarch64() {
    let x86_allowed = [
        nr_x86_64::READ,
        nr_x86_64::WRITE,
        nr_x86_64::CLOSE,
        nr_x86_64::MMAP,
        nr_x86_64::MUNMAP,
        nr_x86_64::MPROTECT,
        nr_x86_64::BRK,
        nr_x86_64::FUTEX,
        nr_x86_64::GETPID,
        nr_x86_64::GETPGRP,
        nr_x86_64::GETPGID,
        nr_x86_64::GETRANDOM,
        nr_x86_64::CLOCK_GETTIME,
        nr_x86_64::MLOCK,
        nr_x86_64::MUNLOCK,
        nr_x86_64::POLL,
        nr_x86_64::PPOLL,
        nr_x86_64::EPOLL_CREATE1,
        nr_x86_64::PIPE2,
        nr_x86_64::FCNTL,
        nr_x86_64::EXIT_GROUP,
    ];
    let x86_denied = [
        nr_x86_64::SOCKET,
        nr_x86_64::CONNECT,
        nr_x86_64::BIND,
        nr_x86_64::LISTEN,
        nr_x86_64::ACCEPT,
        nr_x86_64::ACCEPT4,
        nr_x86_64::SOCKETPAIR,
        nr_x86_64::PTRACE,
        nr_x86_64::PROCESS_VM_READV,
        nr_x86_64::PROCESS_VM_WRITEV,
        nr_x86_64::MOUNT,
        nr_x86_64::UMOUNT2,
        nr_x86_64::PIVOT_ROOT,
        nr_x86_64::CHROOT,
        nr_x86_64::UNSHARE,
        nr_x86_64::SETNS,
        nr_x86_64::CLONE,
        nr_x86_64::CLONE3,
        nr_x86_64::FORK,
        nr_x86_64::VFORK,
        nr_x86_64::OPENAT2,
        nr_x86_64::CREAT,
        nr_x86_64::UNLINK,
        nr_x86_64::UNLINKAT,
        nr_x86_64::RENAME,
        nr_x86_64::RENAMEAT,
        nr_x86_64::RENAMEAT2,
        nr_x86_64::MKDIR,
        nr_x86_64::MKDIRAT,
        nr_x86_64::BPF,
        nr_x86_64::IO_URING_SETUP,
        nr_x86_64::USERFAULTFD,
        nr_x86_64::PERF_EVENT_OPEN,
        nr_x86_64::SECCOMP,
        nr_x86_64::MEMFD_CREATE,
        nr_x86_64::IOCTL,
        nr_x86_64::PRCTL,
        nr_x86_64::EXECVEAT,
    ];

    let arm_allowed = [
        nr_aarch64::READ,
        nr_aarch64::WRITE,
        nr_aarch64::CLOSE,
        nr_aarch64::MMAP,
        nr_aarch64::MUNMAP,
        nr_aarch64::MPROTECT,
        nr_aarch64::BRK,
        nr_aarch64::FUTEX,
        nr_aarch64::GETPID,
        nr_aarch64::GETPGID,
        nr_aarch64::GETRANDOM,
        nr_aarch64::CLOCK_GETTIME,
        nr_aarch64::MLOCK,
        nr_aarch64::MUNLOCK,
        nr_aarch64::PPOLL,
        nr_aarch64::EPOLL_CREATE1,
        nr_aarch64::PIPE2,
        nr_aarch64::FCNTL,
        nr_aarch64::EXIT_GROUP,
    ];
    let arm_denied = [
        nr_aarch64::SOCKET,
        nr_aarch64::CONNECT,
        nr_aarch64::BIND,
        nr_aarch64::LISTEN,
        nr_aarch64::ACCEPT,
        nr_aarch64::ACCEPT4,
        nr_aarch64::SOCKETPAIR,
        nr_aarch64::PTRACE,
        nr_aarch64::PROCESS_VM_READV,
        nr_aarch64::PROCESS_VM_WRITEV,
        nr_aarch64::MOUNT,
        nr_aarch64::UMOUNT2,
        nr_aarch64::PIVOT_ROOT,
        nr_aarch64::CHROOT,
        nr_aarch64::UNSHARE,
        nr_aarch64::SETNS,
        nr_aarch64::CLONE,
        nr_aarch64::CLONE3,
        nr_aarch64::OPENAT2,
        nr_aarch64::UNLINKAT,
        nr_aarch64::RENAMEAT2,
        nr_aarch64::MKDIRAT,
        nr_aarch64::BPF,
        nr_aarch64::IO_URING_SETUP,
        nr_aarch64::USERFAULTFD,
        nr_aarch64::PERF_EVENT_OPEN,
        nr_aarch64::SECCOMP,
        nr_aarch64::MEMFD_CREATE,
        nr_aarch64::IOCTL,
        nr_aarch64::PRCTL,
        nr_aarch64::EXECVEAT,
    ];

    for (arch, other_arch, allowed, denied, openat_nr, execve_nr) in [
        (
            SeccompArch::X86_64,
            SeccompArch::Aarch64,
            x86_allowed.as_slice(),
            x86_denied.as_slice(),
            nr_x86_64::OPENAT,
            nr_x86_64::EXECVE,
        ),
        (
            SeccompArch::Aarch64,
            SeccompArch::X86_64,
            arm_allowed.as_slice(),
            arm_denied.as_slice(),
            nr_aarch64::OPENAT,
            nr_aarch64::EXECVE,
        ),
    ] {
        for action in [
            SeccompDefaultAction::Errno(LINUX_EPERM),
            SeccompDefaultAction::KillProcess,
        ] {
            let expected_deny = action.to_ret_code();
            let strict = compile_seccomp_filter(arch, SeccompProfile::StrictWorker, action)
                .expect("strict filter compiles");
            let launcher = compile_seccomp_filter(arch, SeccompProfile::PreExecLauncher, action)
                .expect("launcher filter compiles");

            for &nr in allowed {
                let d = SeccompData::new(arch, nr);
                assert_eq!(
                    evaluate_seccomp_program(strict.instructions(), &d).unwrap(),
                    SECCOMP_RET_ALLOW,
                    "allowed syscall {nr} denied on {arch:?}"
                );
                assert_eq!(
                    evaluate_seccomp_program(launcher.instructions(), &d).unwrap(),
                    SECCOMP_RET_ALLOW
                );
            }

            for &nr in denied {
                let d = SeccompData::new(arch, nr);
                assert_eq!(
                    evaluate_seccomp_program(strict.instructions(), &d).unwrap(),
                    expected_deny,
                    "denied syscall {nr} unexpectedly allowed on {arch:?}"
                );
                assert_eq!(
                    evaluate_seccomp_program(launcher.instructions(), &d).unwrap(),
                    expected_deny
                );
            }

            // `execve` is denied in StrictWorker and permitted in PreExecLauncher.
            let execve_data = SeccompData::new(arch, execve_nr);
            assert_eq!(
                evaluate_seccomp_program(strict.instructions(), &execve_data).unwrap(),
                expected_deny
            );
            assert_eq!(
                evaluate_seccomp_program(launcher.instructions(), &execve_data).unwrap(),
                SECCOMP_RET_ALLOW
            );

            // `openat` read-only vs forbidden write/create flags + upper-32-bit smuggling.
            let openat_ro =
                SeccompData::new(arch, openat_nr).with_args([0, 0, 0x0008_0000, 0, 0, 0]);
            assert_eq!(
                evaluate_seccomp_program(strict.instructions(), &openat_ro).unwrap(),
                SECCOMP_RET_ALLOW
            );
            for bad_flag in [
                u64::from(LINUX_O_WRONLY),
                u64::from(LINUX_O_RDWR),
                u64::from(LINUX_O_CREAT),
                u64::from(LINUX_O_TRUNC),
                u64::from(LINUX_O_APPEND),
                u64::from(LINUX_O_TMPFILE_BIT),
                1u64 << 33,
            ] {
                let openat_bad =
                    SeccompData::new(arch, openat_nr).with_args([0, 0, bad_flag, 0, 0, 0]);
                assert_eq!(
                    evaluate_seccomp_program(strict.instructions(), &openat_bad).unwrap(),
                    expected_deny
                );
            }

            // Anti-arch-confusion ALWAYS returns SECCOMP_RET_KILL_PROCESS.
            let wrong_arch = SeccompData::new(other_arch, allowed[0]);
            assert_eq!(
                evaluate_seccomp_program(strict.instructions(), &wrong_arch).unwrap(),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    // Legacy `open(path, flags)` on x86_64 also enforces read-only flags on args[1],
    // and x32 bit is always denied.
    let x86_strict = compile_seccomp_filter(
        SeccompArch::X86_64,
        SeccompProfile::StrictWorker,
        SeccompDefaultAction::Errno(LINUX_EPERM),
    )
    .unwrap();
    let eperm = SECCOMP_RET_ERRNO | u32::from(LINUX_EPERM);
    assert_eq!(
        evaluate_seccomp_program(
            x86_strict.instructions(),
            &SeccompData::new(SeccompArch::X86_64, nr_x86_64::OPEN).with_args([
                0,
                0x0008_0000,
                0,
                0,
                0,
                0
            ])
        )
        .unwrap(),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        evaluate_seccomp_program(
            x86_strict.instructions(),
            &SeccompData::new(SeccompArch::X86_64, nr_x86_64::OPEN).with_args([
                0,
                u64::from(LINUX_O_WRONLY | LINUX_O_CREAT),
                0,
                0,
                0,
                0
            ])
        )
        .unwrap(),
        eperm
    );
    assert_eq!(
        evaluate_seccomp_program(
            x86_strict.instructions(),
            &SeccompData::new(SeccompArch::X86_64, nr_x86_64::GETPID | X32_SYSCALL_BIT)
        )
        .unwrap(),
        eperm
    );
}

#[test]
fn cgroups_v2_limits_rendering_validation_and_simulated_guard_lifecycle() {
    let mut policy = SandboxPolicy::hardened_default();
    policy.memory_limit_bytes = 256 * 1024 * 1024;
    policy.cpu_quota_percent = Some(50);
    policy.max_pids = 16;
    policy.disable_swap = true;

    let limits = CgroupV2Limits::from_policy(&policy).expect("limits build");
    assert_eq!(limits.render_memory_max(), "268435456");
    assert_eq!(limits.render_memory_swap_max().as_deref(), Some("0"));
    assert_eq!(limits.render_cpu_max(), "50000 100000");
    assert_eq!(limits.render_pids_max(), "16");

    assert!(validate_cgroup_scope_name("../escape").is_err());
    assert!(validate_cgroup_scope_name("veil/nested").is_err());

    let temp_parent = tempfile::tempdir().expect("tempdir");
    let scope_dir;
    {
        let mut guard = CgroupV2Guard::create_and_attach(
            temp_parent.path(),
            "veil-integration-scope_1",
            &limits,
            None,
        )
        .expect("create simulated cgroup");
        scope_dir = guard.path().to_path_buf();
        assert_eq!(guard.attached_pid(), None);
        guard.attach_pid(4242).expect("attach pid");
        assert_eq!(guard.attached_pid(), Some(4242));
        assert_eq!(
            fs::read_to_string(scope_dir.join("memory.max")).unwrap(),
            "268435456"
        );
        assert_eq!(
            fs::read_to_string(scope_dir.join("memory.swap.max")).unwrap(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(scope_dir.join("cpu.max")).unwrap(),
            "50000 100000"
        );
        assert_eq!(
            fs::read_to_string(scope_dir.join("pids.max")).unwrap(),
            "16"
        );
        assert_eq!(
            fs::read_to_string(scope_dir.join("cgroup.procs")).unwrap(),
            "4242"
        );
    }
    assert!(
        !scope_dir.exists(),
        "CgroupV2Guard drop must clean up simulated scope directory"
    );
}

#[test]
fn cgroups_required_mode_fails_closed_on_missing_or_unwritable_parent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_parent = dir.path().join("nonexistent-cgroup-parent");
    let cfg = LinuxNamespaceConfig::hardened_default()
        .with_cgroup_mode(CgroupEnforcementMode::Required)
        .with_cgroup_parent(Some(missing_parent));
    let exec = LinuxNamespaceSandboxExecutor::new(cfg);
    let registry = PurgeRegistry::new();
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new("/bin/sh", "cgroup-required-fail-closed");

    let err = exec
        .spawn(spec, &policy, &registry)
        .expect_err("Required cgroup mode must fail closed on missing parent");

    #[cfg(target_os = "linux")]
    assert!(
        matches!(err, SandboxError::SpawnFailed(_)),
        "expected SpawnFailed on Linux, got {err:?}"
    );
    #[cfg(not(target_os = "linux"))]
    assert!(
        matches!(err, SandboxError::UnsupportedPlatform(_)),
        "expected UnsupportedPlatform on non-Linux, got {err:?}"
    );
}

#[test]
fn cgroups_required_mode_fails_closed_on_writable_non_cgroup2fs_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Seed fake controller files to confirm `statfs` `CGROUP2_SUPER_MAGIC` enforcement.
    fs::write(dir.path().join("cgroup.controllers"), "memory cpu pids\n").expect("write");
    fs::write(
        dir.path().join("cgroup.subtree_control"),
        "memory cpu pids\n",
    )
    .expect("write");

    let cfg = LinuxNamespaceConfig::hardened_default()
        .with_cgroup_mode(CgroupEnforcementMode::Required)
        .with_cgroup_parent(Some(dir.path().to_path_buf()));
    let exec = LinuxNamespaceSandboxExecutor::new(cfg);
    let registry = PurgeRegistry::new();
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new("/bin/sh", "cgroup-required-non-cgroup2fs");

    let err = exec
        .spawn(spec, &policy, &registry)
        .expect_err("Required cgroup mode must reject writable non-cgroup2fs directory");

    #[cfg(target_os = "linux")]
    assert!(
        matches!(err, SandboxError::SpawnFailed(_)),
        "expected SpawnFailed on Linux for non-cgroup2fs dir, got {err:?}"
    );
    #[cfg(not(target_os = "linux"))]
    assert!(
        matches!(err, SandboxError::UnsupportedPlatform(_)),
        "expected UnsupportedPlatform on non-Linux, got {err:?}"
    );
}

#[test]
fn mac_profiles_shipped_validate_and_reject_tampering() {
    validate_apparmor_profile(APPARMOR_VEIL_WORKER_PROFILE)
        .expect("shipped AppArmor profile validates");
    validate_selinux_policy(SELINUX_VEIL_WORKER_TE, SELINUX_VEIL_WORKER_FC)
        .expect("shipped SELinux policy validates");

    // AppArmor negative tampering cases
    for removed in [
        "deny network,",
        "deny capability,",
        "deny mount,",
        "deny ptrace,",
        "deny @{HOME}/** rwlkmx,",
        "deny /home/** rwlkmx,",
        "deny /root/** rwlkmx,",
        "deny /** w,",
    ] {
        let tampered = APPARMOR_VEIL_WORKER_PROFILE.replace(removed, "");
        assert!(
            validate_apparmor_profile(&tampered).is_err(),
            "removing `{removed}` must fail AppArmor validation"
        );
    }

    let granted_net =
        APPARMOR_VEIL_WORKER_PROFILE.replace("deny network,", "deny network,\n  network inet,");
    assert!(validate_apparmor_profile(&granted_net).is_err());

    // SELinux negative tampering cases
    let permissive = format!("{SELINUX_VEIL_WORKER_TE}\npermissive veil_worker_t;\n");
    assert!(validate_selinux_policy(&permissive, SELINUX_VEIL_WORKER_FC).is_err());

    let missing_neverallow = SELINUX_VEIL_WORKER_TE.replace(
        "neverallow veil_worker_t fs_t:filesystem { mount remount unmount };",
        "",
    );
    assert!(validate_selinux_policy(&missing_neverallow, SELINUX_VEIL_WORKER_FC).is_err());

    let missing_fc = SELINUX_VEIL_WORKER_FC.replace("/opt/veil/bin/veil-worker", "");
    assert!(validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &missing_fc).is_err());
}

#[test]
fn linux_isolation_posture_assessment_and_lsm_detection() {
    let status = detect_linux_mac_status();
    assert_ne!(status.detail, "");

    let ns_caps = probe_linux_namespace_capabilities();
    assert_ne!(ns_caps.detail, "");

    let synthetic_ns = LinuxNamespaceCapabilities {
        supported: true,
        unprivileged_userns: true,
        mount_ns: true,
        pid_ns: true,
        net_ns: true,
        pivot_root_ready: true,
        apparmor_userns_restricted: false,
        detail: "verified".to_owned(),
    };
    let synthetic_cg = CgroupV2Capabilities {
        unified_v2_mounted: true,
        available_controllers: vec!["memory".to_owned(), "cpu".to_owned(), "pids".to_owned()],
        current_cgroup_relpath: Some("veil.slice".to_owned()),
        delegated_writable: true,
        parent_dir: None,
        detail: "delegated".to_owned(),
    };
    let synthetic_mac = LinuxMacStatus {
        framework: LinuxMacFramework::SELinux,
        enforcing: true,
        current_label: Some("system_u:system_r:veil_worker_t:s0".to_owned()),
        apparmor_enabled: false,
        selinux_enforcing: true,
        detail: "enforcing".to_owned(),
    };

    let report = assess_linux_isolation_posture(&synthetic_ns, &synthetic_cg, &synthetic_mac, true);
    assert_eq!(
        report.posture,
        HardwareIsolationPosture::LinuxKernelHardened
    );
    assert!(report.verified);
    assert!(report.details.contains("selinux=enforcing"));

    let fallback =
        assess_linux_isolation_posture(&synthetic_ns, &synthetic_cg, &synthetic_mac, false);
    assert_eq!(fallback.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(!fallback.verified);
}

#[test]
fn selinux_shipped_profile_declares_and_validates_process2_nnp_nosuid_transitions() {
    assert!(
        SELINUX_VEIL_WORKER_TE.contains("class process2 { nnp_transition nosuid_transition };"),
        "shipped veil_worker.te must declare class process2 {{ nnp_transition nosuid_transition }} in require"
    );
    assert!(
        SELINUX_VEIL_WORKER_TE.contains(
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };"
        ),
        "shipped veil_worker.te must allow supervisor process2 nnp_transition + nosuid_transition"
    );
    validate_selinux_policy(SELINUX_VEIL_WORKER_TE, SELINUX_VEIL_WORKER_FC)
        .expect("shipped SELinux policy with process2 transition rules must validate");

    let without_process2_allow = SELINUX_VEIL_WORKER_TE.replace(
        "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
        "",
    );
    assert!(
        validate_selinux_policy(&without_process2_allow, SELINUX_VEIL_WORKER_FC).is_err(),
        "SELinux policy omitting process2 transition rule must fail closed"
    );

    let worker_self_process2 = format!(
        "{SELINUX_VEIL_WORKER_TE}\nallow veil_worker_t self:process2 {{ nnp_transition nosuid_transition }};\n"
    );
    assert!(
        validate_selinux_policy(&worker_self_process2, SELINUX_VEIL_WORKER_FC).is_err(),
        "SELinux policy granting process2 to veil_worker_t as subject must fail closed"
    );
}

// ---------------------------------------------------------------------------
// Live Linux Kernel Namespace & `seccomp-bpf` Integration Tests
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_kernel_tests {
    use core::ffi::{c_char, c_int, c_void};
    use core::ptr;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::time::{Duration, Instant};

    use veil_crypto::{PurgeReason, PurgeRegistry};
    use veil_sandbox::linux::namespaces::{
        LinuxNamespaceConfig, LinuxNamespaceSandboxExecutor, probe_linux_namespace_capabilities,
    };
    use veil_sandbox::linux::seccomp::{
        LINUX_EPERM, SeccompArch, SeccompDefaultAction, SeccompProfile, compile_seccomp_filter,
        install_seccomp_filter_raw,
    };
    use veil_sandbox::{
        IPC_FLAG_CONTROL, SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec,
    };

    /// Pure-POSIX-builtin helper emitting a valid framed `VSPC` `IPC_FLAG_CONTROL` message
    /// to stdout without spawning any child processes (`fork`/`clone` free!).
    const POSIX_EMIT_VSPC_FRAME_FN: &str = r#"
to_oct() {
  _n=$1
  _d0=$((_n % 8)); _n=$((_n / 8))
  _d1=$((_n % 8)); _n=$((_n / 8))
  _d2=$((_n % 8))
  eval "$2=\"\\\\${_d2}${_d1}${_d0}\""
}
emit_frame() {
  _msg="$1"
  _len=${#_msg}
  _b0=$((_len % 256))
  _b1=$(((_len / 256) % 256))
  _b2=$(((_len / 65536) % 256))
  _b3=$(((_len / 16777216) % 256))
  to_oct "$_b3" _o3
  to_oct "$_b2" _o2
  to_oct "$_b1" _o1
  to_oct "$_b0" _o0
  printf "VSPC\000\001\000\001${_o3}${_o2}${_o1}${_o0}%s" "$_msg"
}
"#;

    const ALLOWED_KERNEL_PLACEHOLDER_IFACES: &[&str] = &[
        "lo", "sit0", "tunl0", "gre0", "gretap0", "ip6tnl0", "ip6gre0", "erspan0",
    ];

    fn parse_kv_payload(payload: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for pair in payload.split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
        map
    }

    #[test]
    fn linux_namespace_executor_enforces_pid_mount_net_isolation_and_vfs_readonly() {
        let caps = probe_linux_namespace_capabilities();
        if !caps.supported {
            eprintln!(
                "SKIPPED live namespace test on restricted runner: {}",
                caps.detail
            );
            return;
        }

        // Disable seccomp and /tmp tmpfs here so we directly observe VFS-layer EROFS
        // on `/` and `/usr` alongside PID, mount, and network namespace isolation.
        let cfg = LinuxNamespaceConfig::hardened_default()
            .with_seccomp(None)
            .with_mount_tmpfs(None);
        let executor =
            LinuxNamespaceSandboxExecutor::new(cfg).with_io_timeout(Duration::from_secs(5));

        let executor_caps = executor.capabilities();
        assert!(executor_caps.network_isolation);
        assert!(executor_caps.filesystem_isolation);
        assert!(executor_caps.pid_isolation);
        assert!(executor_caps.anonymous_memory_pipe);

        let script = format!(
            r#"{POSIX_EMIT_VSPC_FRAME_FN}
pids=""
for p in /proc/[0-9]*; do
  if [ -d "$p" ]; then
    pids="${{pids}}${{p#/proc/}},"
  fi
done

home_exists="no"
if [ -d /home ]; then
  home_exists="yes"
fi

routes=0
first=1
while IFS= read -r line; do
  if [ "$first" -eq 1 ]; then
    first=0
    continue
  fi
  if [ -n "$line" ]; then
    routes=$((routes + 1))
  fi
done < /proc/net/route

devs=""
while IFS= read -r line; do
  case "$line" in
    *:*)
      iface=${{line%%:*}}
      iface=${{iface#"${{iface%%[! ]*}}"}}
      devs="${{devs}}${{iface}},"
      ;;
  esac
done < /proc/net/dev

root_ro="no"
if ! true > /veil_root_write_probe 2>/dev/null; then
  root_ro="yes"
fi

usr_ro="no"
if ! true > /usr/veil_usr_write_probe 2>/dev/null; then
  usr_ro="yes"
fi

cap_eff="missing"
cap_prm="missing"
cap_inh="missing"
cap_bnd="missing"
cap_amb="missing"
while IFS= read -r line; do
  case "$line" in
    CapEff:*) cap_eff=${{line#CapEff:}} ;;
    CapPrm:*) cap_prm=${{line#CapPrm:}} ;;
    CapInh:*) cap_inh=${{line#CapInh:}} ;;
    CapBnd:*) cap_bnd=${{line#CapBnd:}} ;;
    CapAmb:*) cap_amb=${{line#CapAmb:}} ;;
  esac
done < /proc/self/status

emit_frame "pid=$$;proc_pids=$pids;home_exists=$home_exists;routes=$routes;net_devs=$devs;root_ro=$root_ro;usr_ro=$usr_ro;cap_eff=$cap_eff;cap_prm=$cap_prm;cap_inh=$cap_inh;cap_bnd=$cap_bnd;cap_amb=$cap_amb"
"#
        );

        let registry = PurgeRegistry::new();
        let policy = SandboxPolicy::hardened_default();
        let spec =
            SandboxSpawnSpec::new("/bin/sh", "linux-ns-isolation-probe").with_args(["-c", &script]);

        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("namespaced worker must spawn");
        let frame = proc
            .channel()
            .recv_frame()
            .expect("must receive VSPC isolation report frame");
        assert_eq!(frame.flags(), IPC_FLAG_CONTROL);

        let payload = String::from_utf8(frame.payload().to_vec()).expect("valid utf8");
        let kv = parse_kv_payload(&payload);
        eprintln!("linux_namespace_isolation_probe payload: {payload}");

        // 1. Child is PID 1 in its own PID namespace and sees ZERO host PIDs in `/proc`.
        assert_eq!(kv.get("pid").map(String::as_str), Some("1"));
        let proc_pids: Vec<&str> = kv
            .get("proc_pids")
            .expect("proc_pids present")
            .split(',')
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(
            proc_pids,
            vec!["1"],
            "child /proc must expose ONLY PID 1, observed: {proc_pids:?}"
        );

        // 2. Host `/home` is completely hidden inside the `pivot_root` mount namespace.
        assert_eq!(kv.get("home_exists").map(String::as_str), Some("no"));

        // 3. Empty network namespace: 0 routes and ONLY kernel placeholder devices (no eth*/enp*).
        assert_eq!(kv.get("routes").map(String::as_str), Some("0"));
        let devs: Vec<&str> = kv
            .get("net_devs")
            .expect("net_devs present")
            .split(',')
            .filter(|s| !s.is_empty())
            .collect();
        for dev in &devs {
            assert!(
                ALLOWED_KERNEL_PLACEHOLDER_IFACES.contains(dev),
                "unexpected external network device `{dev}` visible in empty netns (devs={devs:?})"
            );
        }

        // 4. `/` and `/usr` are read-only at the VFS layer.
        assert_eq!(kv.get("root_ro").map(String::as_str), Some("yes"));
        assert_eq!(kv.get("usr_ro").map(String::as_str), Some("yes"));

        // 5. ALL user-namespace capabilities must be dropped to zero across `execve`.
        assert_eq!(
            kv.get("cap_eff").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_prm").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_inh").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_bnd").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_amb").map(String::as_str),
            Some("0000000000000000")
        );

        let exit_status = proc.terminate_and_reap().expect("reap worker");
        assert!(exit_status.reaped);
    }

    #[test]
    fn linux_namespace_executor_with_default_pre_exec_seccomp_and_readonly_mount() {
        let caps = probe_linux_namespace_capabilities();
        if !caps.supported {
            eprintln!(
                "SKIPPED live namespace+seccomp test on restricted runner: {}",
                caps.detail
            );
            return;
        }

        // Create a temporary host file mounted read-only into the isolated rootfs via policy.
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let ro_file = temp_dir.path().join("policy_ro_fixture.txt");
        fs::write(&ro_file, "veil-ro-fixture-ok\n").expect("write ro fixture");

        let executor =
            LinuxNamespaceSandboxExecutor::default().with_io_timeout(Duration::from_secs(5));
        assert!(executor.capabilities().syscall_filtering);

        let ro_path_str = ro_file.to_string_lossy().into_owned();
        let script = format!(
            r#"{POSIX_EMIT_VSPC_FRAME_FN}
seccomp_mode="missing"
nnp_mode="missing"
cap_eff="missing"
cap_prm="missing"
cap_inh="missing"
cap_bnd="missing"
cap_amb="missing"
while IFS= read -r line; do
  case "$line" in
    Seccomp:*) seccomp_mode=${{line#Seccomp:}} ;;
    NoNewPrivs:*) nnp_mode=${{line#NoNewPrivs:}} ;;
    CapEff:*) cap_eff=${{line#CapEff:}} ;;
    CapPrm:*) cap_prm=${{line#CapPrm:}} ;;
    CapInh:*) cap_inh=${{line#CapInh:}} ;;
    CapBnd:*) cap_bnd=${{line#CapBnd:}} ;;
    CapAmb:*) cap_amb=${{line#CapAmb:}} ;;
  esac
done < /proc/self/status

ro_content=""
IFS= read -r ro_content < "{ro_path_str}"

tmp_write_blocked="no"
if ! true > /tmp/veil_seccomp_write_attempt 2>/dev/null; then
  tmp_write_blocked="yes"
fi

home_exists="no"
if [ -d /home ]; then
  home_exists="yes"
fi

emit_frame "pid=$$;seccomp=$seccomp_mode;nnp=$nnp_mode;ro=$ro_content;tmp_write_blocked=$tmp_write_blocked;home_exists=$home_exists;cap_eff=$cap_eff;cap_prm=$cap_prm;cap_inh=$cap_inh;cap_bnd=$cap_bnd;cap_amb=$cap_amb"
"#
        );

        let registry = PurgeRegistry::new();
        let mut policy = SandboxPolicy::hardened_default();
        policy.readonly_mounts.push(ro_file.clone());
        let spec =
            SandboxSpawnSpec::new("/bin/sh", "linux-ns-seccomp-default").with_args(["-c", &script]);

        let mut proc = executor.spawn(spec, &policy, &registry).expect(
            "default LinuxNamespaceSandboxExecutor (with PreExecLauncher seccomp) must spawn",
        );
        let frame = proc
            .channel()
            .recv_frame()
            .expect("must receive VSPC frame over MemoryPipeChannel under seccomp");
        let payload = String::from_utf8(frame.payload().to_vec()).expect("valid utf8");
        let kv = parse_kv_payload(&payload);
        eprintln!("linux_namespace_seccomp_default payload: {payload}");

        assert_eq!(kv.get("pid").map(String::as_str), Some("1"));
        // Linux kernel reports `Seccomp: 2` (`SECCOMP_MODE_FILTER`) and `NoNewPrivs: 1`.
        assert_eq!(kv.get("seccomp").map(String::as_str), Some("2"));
        assert_eq!(kv.get("nnp").map(String::as_str), Some("1"));
        assert_eq!(kv.get("ro").map(String::as_str), Some("veil-ro-fixture-ok"));
        // Even though `/tmp` is a writable tmpfs mount, `PreExecLauncher` seccomp blocks
        // `openat(O_WRONLY|O_CREAT|O_TRUNC)` with EPERM!
        assert_eq!(kv.get("tmp_write_blocked").map(String::as_str), Some("yes"));
        assert_eq!(kv.get("home_exists").map(String::as_str), Some("no"));
        assert_eq!(
            kv.get("cap_eff").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_prm").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_inh").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_bnd").map(String::as_str),
            Some("0000000000000000")
        );
        assert_eq!(
            kv.get("cap_amb").map(String::as_str),
            Some("0000000000000000")
        );

        let exit_status = proc.terminate_and_reap().expect("reap worker");
        assert!(exit_status.reaped);
    }

    #[test]
    fn linux_namespace_executor_closes_non_cloexec_parent_fds_across_execve() {
        struct RawFdGuard(c_int);
        impl Drop for RawFdGuard {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    let _ = test_close(self.0);
                }
            }
        }

        let caps = probe_linux_namespace_capabilities();
        if !caps.supported {
            eprintln!(
                "SKIPPED live FD-leak test on restricted runner: {}",
                caps.detail
            );
            return;
        }

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let host_file = temp_dir.path().join("host_secret.txt");
        let dir_secret = temp_dir.path().join("dir_secret.txt");
        fs::write(&host_file, "TOP-SECRET-HOST-FILE\n").expect("write host_file");
        fs::write(&dir_secret, "TOP-SECRET-HOST-DIR\n").expect("write dir_secret");

        let file_cstr = CString::new(host_file.to_string_lossy().as_bytes()).unwrap();
        let dir_cstr = CString::new(temp_dir.path().to_string_lossy().as_bytes()).unwrap();

        // Intentionally open BOTH host file and host directory WITHOUT `O_CLOEXEC`.
        let file_fd = test_open_no_cloexec(&file_cstr, libc::O_RDONLY);
        assert!(file_fd >= 3, "expected host file fd >= 3, got {file_fd}");
        let file_guard = RawFdGuard(file_fd);

        let dir_fd = test_open_no_cloexec(&dir_cstr, libc::O_RDONLY | libc::O_DIRECTORY);
        assert!(dir_fd >= 3, "expected host dir fd >= 3, got {dir_fd}");
        let dir_guard = RawFdGuard(dir_fd);

        let executor =
            LinuxNamespaceSandboxExecutor::default().with_io_timeout(Duration::from_secs(5));
        let registry = PurgeRegistry::new();
        let policy = SandboxPolicy::hardened_default();

        let script = format!(
            r#"{POSIX_EMIT_VSPC_FRAME_FN}
file_fd_exists="no"
if [ -e "/proc/self/fd/{file_fd}" ]; then
  file_fd_exists="yes"
fi

dir_fd_exists="no"
if [ -e "/proc/self/fd/{dir_fd}" ]; then
  dir_fd_exists="yes"
fi

file_read="blocked"
if IFS= read -r _line < "/proc/self/fd/{file_fd}" 2>/dev/null; then
  file_read="leaked:$_line"
fi

dir_read="blocked"
if IFS= read -r _line < "/proc/self/fd/{dir_fd}/dir_secret.txt" 2>/dev/null; then
  dir_read="leaked:$_line"
fi

emit_frame "file_fd_exists=$file_fd_exists;dir_fd_exists=$dir_fd_exists;file_read=$file_read;dir_read=$dir_read"
"#
        );

        let spec =
            SandboxSpawnSpec::new("/bin/sh", "linux-ns-fd-leak-probe").with_args(["-c", &script]);
        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn worker with non-CLOEXEC parent FDs open");

        // Close parent FDs immediately after spawn.
        drop(dir_guard);
        drop(file_guard);

        let frame = proc
            .channel()
            .recv_frame()
            .expect("must receive VSPC FD audit frame");
        let payload = String::from_utf8(frame.payload().to_vec()).expect("valid utf8");
        let kv = parse_kv_payload(&payload);
        eprintln!("linux_namespace_fd_leak_probe payload: {payload}");

        assert_eq!(kv.get("file_fd_exists").map(String::as_str), Some("no"));
        assert_eq!(kv.get("dir_fd_exists").map(String::as_str), Some("no"));
        assert_eq!(kv.get("file_read").map(String::as_str), Some("blocked"));
        assert_eq!(kv.get("dir_read").map(String::as_str), Some("blocked"));

        let exit_status = proc.terminate_and_reap().expect("reap worker");
        assert!(exit_status.reaped);
    }

    #[test]
    fn linux_namespace_executor_rejects_symlink_escape_special_files_and_reserved_readonly_mounts()
    {
        use std::os::unix::fs::symlink;
        use std::path::PathBuf;

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let sym_root = temp_dir.path().join("sym_to_root");
        let sym_proc = temp_dir.path().join("sym_to_proc");
        let sym_home = temp_dir.path().join("sym_to_home");
        symlink("/", &sym_root).expect("symlink /");
        symlink("/proc", &sym_proc).expect("symlink /proc");
        symlink("/home", &sym_home).expect("symlink /home");

        let fifo_path = temp_dir.path().join("host_fifo");
        let fifo_cstr = CString::new(fifo_path.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(test_mkfifo(&fifo_cstr, 0o600), 0, "mkfifo must succeed");

        let dup_file = temp_dir.path().join("dup_fixture.txt");
        fs::write(&dup_file, "ok\n").expect("write dup_fixture");
        let dup_file_dot = temp_dir.path().join(".").join("dup_fixture.txt");

        let executor = LinuxNamespaceSandboxExecutor::default();
        let registry = PurgeRegistry::new();

        let forbidden_single_mounts: Vec<(&str, PathBuf)> = vec![
            ("symlink_to_root", sym_root),
            ("symlink_to_proc", sym_proc),
            ("symlink_to_home", sym_home),
            ("fifo_special_file", fifo_path),
            ("exact_tmp_with_tmpfs", PathBuf::from("/tmp")),
            ("veil_worker_subpath", PathBuf::from("/veil-worker/sub")),
            ("dev_null", PathBuf::from("/dev/null")),
            ("usr_bin_env", PathBuf::from("/usr/bin/env")),
        ];

        for (label, mount) in forbidden_single_mounts {
            let mut policy = SandboxPolicy::hardened_default();
            policy.readonly_mounts.push(mount);
            let spec = SandboxSpawnSpec::new("/bin/sh", format!("reject-{label}"));
            let err = executor
                .spawn(spec, &policy, &registry)
                .expect_err(&format!("readonly_mount `{label}` must be rejected"));
            assert!(
                matches!(err, SandboxError::InvalidPolicy(_)),
                "expected InvalidPolicy for `{label}`, got {err:?}"
            );
        }

        // Duplicate mount targets (exact and lexically-equivalent `/./`).
        for (label, mounts) in [
            ("exact_duplicate", vec![dup_file.clone(), dup_file.clone()]),
            ("lexical_duplicate", vec![dup_file, dup_file_dot]),
        ] {
            let mut policy = SandboxPolicy::hardened_default();
            policy.readonly_mounts.extend(mounts);
            let spec = SandboxSpawnSpec::new("/bin/sh", format!("reject-{label}"));
            let err = executor
                .spawn(spec, &policy, &registry)
                .expect_err(&format!("duplicate mount `{label}` must be rejected"));
            assert!(
                matches!(err, SandboxError::InvalidPolicy(_)),
                "expected InvalidPolicy for `{label}`, got {err:?}"
            );
        }
    }

    #[test]
    fn linux_namespace_executor_purge_registry_terminates_worker_and_scrubs_shm() {
        let caps = probe_linux_namespace_capabilities();
        if !caps.supported {
            eprintln!(
                "SKIPPED live namespace purge test on restricted runner: {}",
                caps.detail
            );
            return;
        }

        let executor =
            LinuxNamespaceSandboxExecutor::default().with_io_timeout(Duration::from_secs(5));
        let registry = PurgeRegistry::new();
        let policy = SandboxPolicy::hardened_default();

        // Worker blocks waiting on stdin (`read` built-in, zero forks) after emitting a ready frame.
        let script = format!(
            r#"{POSIX_EMIT_VSPC_FRAME_FN}
emit_frame "ready=1"
IFS= read -r _wait_forever
"#
        );
        let spec =
            SandboxSpawnSpec::new("/bin/sh", "linux-ns-purge-target").with_args(["-c", &script]);

        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn long-lived namespaced worker");

        let ready = proc.channel().recv_frame().expect("ready frame");
        assert_eq!(ready.payload(), b"ready=1");
        assert!(proc.is_alive().expect("is_alive"));

        // Write sensitive bytes into attached SharedMemoryRegion.
        let shm_handle = proc.shared_memory().expect("shared memory present").clone();
        shm_handle
            .with_lock(|region| region.write_at(0, b"TOP-SECRET-PLAINTEXT-BYTES"))
            .expect("write shm");

        // Trigger PurgeRegistry -> must kill & reap supervisor + PID 1 worker AND scrub SHM!
        let start = Instant::now();
        registry.trigger(PurgeReason::AppTermination);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "PurgeRegistry teardown must complete promptly"
        );

        assert!(
            !proc.is_alive().expect("is_alive after purge"),
            "worker must be dead after PurgeRegistry::trigger"
        );
        let status = proc.terminate_and_reap().expect("idempotent reap");
        assert!(status.reaped);

        let shm_res = shm_handle.with_lock(|region| region.read_at(0, 26));
        assert!(
            matches!(shm_res, Err(SandboxError::SharedMemoryPurged)),
            "SharedMemoryRegion must be purged/scrubbed after trigger, got {shm_res:?}"
        );
    }

    #[test]
    fn linux_namespace_executor_recursive_ro_directory_mount_and_clean_child_b_teardown() {
        let caps = probe_linux_namespace_capabilities();
        if !caps.supported {
            eprintln!(
                "SKIPPED live recursive RO + teardown test on restricted runner: {}",
                caps.detail
            );
            return;
        }

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let ro_root = temp_dir.path().join("ro_tree");
        let ro_nested = ro_root.join("nested");
        fs::create_dir_all(&ro_nested).expect("create ro_tree/nested");
        fs::write(ro_nested.join("fixture.txt"), "veil-nested-ro-ok\n")
            .expect("write nested fixture");

        // Disable seccomp so VFS EROFS on `/usr` and the recursive `readonly_mounts` directory
        // is verified directly at the Linux VFS layer, and verify clean `terminate_and_reap`
        // kills + reaps Child B and scrubs shared memory.
        let config = LinuxNamespaceConfig::hardened_default().with_seccomp(None);
        let executor =
            LinuxNamespaceSandboxExecutor::new(config).with_io_timeout(Duration::from_secs(5));
        let registry = PurgeRegistry::new();
        let mut policy = SandboxPolicy::hardened_default();
        policy.readonly_mounts.push(ro_root.clone());

        let ro_nested_str = ro_nested.to_string_lossy().into_owned();
        let script = format!(
            r#"{POSIX_EMIT_VSPC_FRAME_FN}
content=""
IFS= read -r content < "{ro_nested_str}/fixture.txt"

ro_write_blocked="no"
if ! true > "{ro_nested_str}/escape.txt" 2>/dev/null; then
  ro_write_blocked="yes"
fi

usr_write_blocked="no"
if ! true > /usr/veil_ro_escape_probe 2>/dev/null; then
  usr_write_blocked="yes"
fi

emit_frame "content=$content;ro_write_blocked=$ro_write_blocked;usr_write_blocked=$usr_write_blocked"
IFS= read -r _hold_child_b_alive
"#
        );
        let spec = SandboxSpawnSpec::new("/bin/sh", "linux-ns-recursive-ro-teardown")
            .with_args(["-c", &script]);

        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn worker with directory readonly_mount");

        let frame = proc
            .channel()
            .recv_frame()
            .expect("receive VSPC verification frame");
        let payload = String::from_utf8(frame.payload().to_vec()).expect("valid utf8");
        let kv = parse_kv_payload(&payload);
        assert_eq!(
            kv.get("content").map(String::as_str),
            Some("veil-nested-ro-ok")
        );
        assert_eq!(kv.get("ro_write_blocked").map(String::as_str), Some("yes"));
        assert_eq!(kv.get("usr_write_blocked").map(String::as_str), Some("yes"));
        assert!(!ro_nested.join("escape.txt").exists());

        let shm_handle = proc.shared_memory().expect("shared memory present").clone();
        shm_handle
            .with_lock(|region| region.write_at(0, b"SENSITIVE-TEARDOWN-CHECK"))
            .expect("write shm");

        // Explicit terminate_and_reap must terminate Child B via cgroup.kill or Child A SIGTERM
        // handler and scrub shared memory cleanly.
        let start = Instant::now();
        let status = proc.terminate_and_reap().expect("terminate_and_reap");
        assert!(status.reaped);
        assert!(status.forced_termination);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "terminate_and_reap must complete promptly"
        );
        assert!(!proc.is_alive().expect("is_alive after terminate_and_reap"));

        let shm_res = shm_handle.with_lock(|region| region.read_at(0, 24));
        assert!(
            matches!(shm_res, Err(SandboxError::SharedMemoryPurged)),
            "SharedMemoryRegion must be scrubbed after terminate_and_reap, got {shm_res:?}"
        );
    }

    #[test]
    fn linux_seccomp_strict_worker_blocks_prohibited_syscalls_with_eperm() {
        let arch = SeccompArch::host().expect("supported Linux arch");
        let filter = compile_seccomp_filter(
            arch,
            SeccompProfile::StrictWorker,
            SeccompDefaultAction::Errno(LINUX_EPERM),
        )
        .expect("compile StrictWorker filter");

        // Pre-allocate all CStrings BEFORE `fork()` for strict async-signal-safety.
        let dev_null = CString::new("/dev/null").unwrap();
        let deny_write_path = CString::new("/tmp/veil-seccomp-eperm-deny-test").unwrap();
        let nonexistent = CString::new("/nonexistent-veil-mount").unwrap();
        let tmpfs_str = CString::new("tmpfs").unwrap();
        let exec_target = CString::new("/bin/true").unwrap();

        let pid = test_fork();
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());

        if pid == 0 {
            if install_seccomp_filter_raw(&filter).is_err() {
                test_exit(10);
            }

            // Allowed: `getpid()` and read-only `openat("/dev/null", O_RDONLY | O_CLOEXEC)` + `close()`.
            if test_getpid() <= 0 {
                test_exit(11);
            }
            let ro_fd = test_openat(&dev_null, libc::O_RDONLY | libc::O_CLOEXEC, 0);
            if ro_fd < 0 {
                test_exit(12);
            }
            let _ = test_close(ro_fd);

            // Prohibited 1: `socket(AF_INET, SOCK_STREAM, 0)` -> EPERM
            let (rc, err) = test_socket_inet();
            if rc != -1 || err != libc::EPERM {
                test_exit(20);
            }

            // Prohibited 2: `openat(AT_FDCWD, ..., O_CREAT | O_WRONLY | O_CLOEXEC, 0o600)` -> EPERM
            let (rc, err) = test_openat_with_errno(
                &deny_write_path,
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            );
            if rc != -1 || err != libc::EPERM {
                test_exit(21);
            }

            // Prohibited 3: `ptrace(PTRACE_TRACEME, ...)` -> EPERM
            let (rc, err) = test_ptrace_traceme();
            if rc != -1 || err != libc::EPERM {
                test_exit(22);
            }

            // Prohibited 4: `mount(...)` -> EPERM
            let (rc, err) = test_mount(&nonexistent, &tmpfs_str);
            if rc != -1 || err != libc::EPERM {
                test_exit(23);
            }

            // Prohibited 5: `execve("/bin/true", ...)` -> EPERM (StrictWorker!)
            let (rc, err) = test_execve(&exec_target);
            if rc != -1 || err != libc::EPERM {
                test_exit(24);
            }

            // Prohibited 6: `connect(...)` -> EPERM
            let (rc, err) = test_connect_dummy();
            if rc != -1 || err != libc::EPERM {
                test_exit(25);
            }

            // Prohibited 7: `bind(...)` -> EPERM
            let (rc, err) = test_bind_dummy();
            if rc != -1 || err != libc::EPERM {
                test_exit(26);
            }

            test_exit(0);
        }

        let status = test_waitpid(pid).expect("waitpid");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "seccomp EPERM verification child failed: exited={} code={} signaled={} sig={}",
            libc::WIFEXITED(status),
            libc::WEXITSTATUS(status),
            libc::WIFSIGNALED(status),
            libc::WTERMSIG(status)
        );
    }

    #[test]
    fn linux_seccomp_strict_worker_kill_process_terminates_socket_and_openat_write_with_sigsys() {
        let arch = SeccompArch::host().expect("supported Linux arch");
        let filter = compile_seccomp_filter(
            arch,
            SeccompProfile::StrictWorker,
            SeccompDefaultAction::KillProcess,
        )
        .expect("compile KillProcess filter");

        // Case 1: `socket(AF_INET, SOCK_STREAM, 0)` must terminate child with SIGSYS.
        let pid_sock = test_fork();
        assert!(pid_sock >= 0);
        if pid_sock == 0 {
            if install_seccomp_filter_raw(&filter).is_err() {
                test_exit(10);
            }
            let _ = test_socket_inet();
            test_exit(99);
        }
        let status_sock = test_waitpid(pid_sock).expect("waitpid socket child");
        assert!(
            libc::WIFSIGNALED(status_sock) && libc::WTERMSIG(status_sock) == libc::SIGSYS,
            "expected SIGSYS for prohibited socket(), got exited={} code={} signaled={} sig={}",
            libc::WIFEXITED(status_sock),
            libc::WEXITSTATUS(status_sock),
            libc::WIFSIGNALED(status_sock),
            libc::WTERMSIG(status_sock)
        );

        // Case 2: unauthorized `openat(O_CREAT | O_WRONLY)` must terminate child with SIGSYS.
        let deny_write_path = CString::new("/tmp/veil-seccomp-sigsys-deny-test").unwrap();
        let pid_open = test_fork();
        assert!(pid_open >= 0);
        if pid_open == 0 {
            if install_seccomp_filter_raw(&filter).is_err() {
                test_exit(10);
            }
            let _ = test_openat_with_errno(
                &deny_write_path,
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            );
            test_exit(99);
        }
        let status_open = test_waitpid(pid_open).expect("waitpid openat child");
        assert!(
            libc::WIFSIGNALED(status_open) && libc::WTERMSIG(status_open) == libc::SIGSYS,
            "expected SIGSYS for prohibited openat(O_CREAT|O_WRONLY), got exited={} code={} signaled={} sig={}",
            libc::WIFEXITED(status_open),
            libc::WEXITSTATUS(status_open),
            libc::WIFSIGNALED(status_open),
            libc::WTERMSIG(status_open)
        );
    }

    #[test]
    fn linux_seccomp_two_stage_stacking_pre_exec_launcher_to_strict_worker() {
        let arch = SeccompArch::host().expect("supported Linux arch");
        let launcher_eperm = compile_seccomp_filter(
            arch,
            SeccompProfile::PreExecLauncher,
            SeccompDefaultAction::Errno(LINUX_EPERM),
        )
        .expect("compile PreExecLauncher(EPERM)");
        let launcher_kill = compile_seccomp_filter(
            arch,
            SeccompProfile::PreExecLauncher,
            SeccompDefaultAction::KillProcess,
        )
        .expect("compile PreExecLauncher(KillProcess)");
        let strict_eperm = compile_seccomp_filter(
            arch,
            SeccompProfile::StrictWorker,
            SeccompDefaultAction::Errno(LINUX_EPERM),
        )
        .expect("compile StrictWorker(EPERM)");

        let dev_null = CString::new("/dev/null").unwrap();
        let deny_write_path = CString::new("/tmp/veil-seccomp-stack-deny-test").unwrap();
        let exec_target = CString::new("/bin/true").unwrap();

        // Case 1: PreExecLauncher(EPERM) -> StrictWorker(EPERM)
        let pid = test_fork();
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());
        if pid == 0 {
            // Stage 1: install PreExecLauncher.
            if install_seccomp_filter_raw(&launcher_eperm).is_err() {
                test_exit(10);
            }
            // Non-stacking prctl (e.g. PR_SET_DUMPABLE) must already be blocked in Stage 1.
            let (rc, err) = test_prctl_set_dumpable(1);
            if rc != -1 || err != libc::EPERM {
                test_exit(11);
            }
            // Stage 2: stack StrictWorker on top of PreExecLauncher -> MUST succeed!
            if install_seccomp_filter_raw(&strict_eperm).is_err() {
                test_exit(12);
            }
            // Allowed: getpid() and read-only openat("/dev/null", O_RDONLY | O_CLOEXEC).
            if test_getpid() <= 0 {
                test_exit(13);
            }
            let ro_fd = test_openat(&dev_null, libc::O_RDONLY | libc::O_CLOEXEC, 0);
            if ro_fd < 0 {
                test_exit(14);
            }
            let _ = test_close(ro_fd);

            // Blocked after stacking: execve -> EPERM.
            let (rc, err) = test_execve(&exec_target);
            if rc != -1 || err != libc::EPERM {
                test_exit(20);
            }
            // Blocked after stacking: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) -> EPERM.
            let (rc, err) = test_prctl_set_no_new_privs();
            if rc != -1 || err != libc::EPERM {
                test_exit(21);
            }
            // Blocked after stacking: prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...) -> EPERM.
            let (rc, err) = test_prctl_set_seccomp_null();
            if rc != -1 || err != libc::EPERM {
                test_exit(22);
            }
            // Blocked after stacking: socket -> EPERM.
            let (rc, err) = test_socket_inet();
            if rc != -1 || err != libc::EPERM {
                test_exit(23);
            }
            // Blocked after stacking: openat(O_CREAT | O_WRONLY) -> EPERM.
            let (rc, err) = test_openat_with_errno(
                &deny_write_path,
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            );
            if rc != -1 || err != libc::EPERM {
                test_exit(24);
            }

            test_exit(0);
        }
        let status = test_waitpid(pid).expect("waitpid stacked child");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "two-stage seccomp stacking (EPERM) child failed: exited={} code={} signaled={} sig={}",
            libc::WIFEXITED(status),
            libc::WEXITSTATUS(status),
            libc::WIFSIGNALED(status),
            libc::WTERMSIG(status)
        );

        // Case 2: PreExecLauncher(KillProcess) -> StrictWorker(EPERM) must NOT kill during Stage 2!
        let pid_kill = test_fork();
        assert!(pid_kill >= 0, "fork failed: {}", io::Error::last_os_error());
        if pid_kill == 0 {
            if install_seccomp_filter_raw(&launcher_kill).is_err() {
                test_exit(30);
            }
            if install_seccomp_filter_raw(&strict_eperm).is_err() {
                test_exit(31);
            }
            // Read-only openat succeeds; execve now fails with EPERM from StrictWorker.
            let ro_fd = test_openat(&dev_null, libc::O_RDONLY | libc::O_CLOEXEC, 0);
            if ro_fd < 0 {
                test_exit(32);
            }
            let _ = test_close(ro_fd);
            let (rc, err) = test_execve(&exec_target);
            if rc != -1 || err != libc::EPERM {
                test_exit(33);
            }
            test_exit(0);
        }
        let status_kill = test_waitpid(pid_kill).expect("waitpid kill-stage1 stacked child");
        assert!(
            libc::WIFEXITED(status_kill) && libc::WEXITSTATUS(status_kill) == 0,
            "two-stage seccomp stacking (KillProcess->EPERM) child failed: exited={} code={} signaled={} sig={}",
            libc::WIFEXITED(status_kill),
            libc::WEXITSTATUS(status_kill),
            libc::WIFSIGNALED(status_kill),
            libc::WTERMSIG(status_kill)
        );
    }

    #[test]
    #[ignore = "requires privileged cgroup v2 delegation or host AppArmor/SELinux enforcement"]
    fn linux_privileged_cgroup_and_mac_enforcement_smoke() {
        let cg = veil_sandbox::linux::probe_cgroup_v2_capabilities(None);
        assert!(
            cg.can_enforce_limits(),
            "expected delegated writable cgroups v2 subtree on privileged host: {}",
            cg.detail
        );
        let mac = veil_sandbox::linux::detect_linux_mac_status();
        assert!(
            mac.apparmor_enabled || mac.selinux_enforcing,
            "expected AppArmor or SELinux active on hardened host: {}",
            mac.detail
        );
    }

    // -----------------------------------------------------------------------
    // Single-Op Audited Raw Linux Syscall Helpers for Fork-Isolated Tests
    // -----------------------------------------------------------------------

    #[allow(unsafe_code)]
    fn test_fork() -> libc::pid_t {
        // SAFETY: Test-only fork; child executes only raw syscalls and `_exit`.
        unsafe { libc::fork() }
    }

    #[allow(unsafe_code)]
    fn test_exit(code: c_int) -> ! {
        // SAFETY: `_exit` terminates the forked test child without running parent atexit hooks.
        unsafe { libc::_exit(code) }
    }

    #[allow(unsafe_code)]
    fn test_waitpid(pid: libc::pid_t) -> io::Result<c_int> {
        let mut status: c_int = 0;
        loop {
            let status_ptr = &raw mut status;
            // SAFETY: `status_ptr` points to valid stack storage.
            let rc = unsafe { libc::waitpid(pid, status_ptr, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(status);
        }
    }

    #[allow(unsafe_code)]
    fn test_getpid() -> libc::pid_t {
        // SAFETY: `getpid` is always safe and async-signal-safe.
        unsafe { libc::getpid() }
    }

    #[allow(unsafe_code)]
    fn test_openat(path: &CString, flags: c_int, mode: libc::mode_t) -> c_int {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string.
        unsafe { libc::openat(libc::AT_FDCWD, ptr, flags, mode) }
    }

    fn test_openat_with_errno(path: &CString, flags: c_int, mode: libc::mode_t) -> (c_int, c_int) {
        let rc = test_openat(path, flags, mode);
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_open_no_cloexec(path: &CString, flags: c_int) -> c_int {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string; intentionally omits `O_CLOEXEC`
        // to test FD sanitization across `execve`.
        unsafe { libc::open(ptr, flags) }
    }

    #[allow(unsafe_code)]
    fn test_mkfifo(path: &CString, mode: libc::mode_t) -> c_int {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string.
        unsafe { libc::mkfifo(ptr, mode) }
    }

    #[allow(unsafe_code)]
    fn test_close(fd: c_int) -> c_int {
        // SAFETY: `close` is async-signal-safe.
        unsafe { libc::close(fd) }
    }

    #[allow(unsafe_code)]
    fn test_socket_inet() -> (c_int, c_int) {
        // SAFETY: `socket` takes integer arguments and is async-signal-safe.
        let rc = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_ptrace_traceme() -> (libc::c_long, c_int) {
        // SAFETY: `ptrace(PTRACE_TRACEME, 0, 0, 0)` takes integer/null arguments.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_TRACEME,
                0 as libc::pid_t,
                ptr::null_mut::<c_void>(),
                ptr::null_mut::<c_void>(),
            )
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_mount(path: &CString, fstype: &CString) -> (c_int, c_int) {
        let p = path.as_ptr();
        let fs_p = fstype.as_ptr();
        // SAFETY: Both pointers are valid NUL-terminated C strings.
        let rc = unsafe { libc::mount(p, p, fs_p, 0, ptr::null()) };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_execve(path: &CString) -> (c_int, c_int) {
        let argv: [*const c_char; 2] = [path.as_ptr(), ptr::null()];
        let envp: [*const c_char; 1] = [ptr::null()];
        let path_ptr = path.as_ptr();
        let argv_ptr = argv.as_ptr();
        let envp_ptr = envp.as_ptr();
        // SAFETY: `path_ptr`, `argv_ptr`, and `envp_ptr` are valid NUL-terminated pointers.
        let rc = unsafe { libc::execve(path_ptr, argv_ptr, envp_ptr) };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_connect_dummy() -> (c_int, c_int) {
        let addr = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap_or(2),
            sin_port: 80u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            },
            sin_zero: [0; 8],
        };
        let addr_ptr = core::ptr::from_ref(&addr).cast::<libc::sockaddr>();
        let addr_len = u32::try_from(core::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
        // SAFETY: `addr_ptr` points to a valid `sockaddr_in` of length `addr_len`.
        let rc = unsafe { libc::connect(999, addr_ptr, addr_len) };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_bind_dummy() -> (c_int, c_int) {
        let addr = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap_or(2),
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            },
            sin_zero: [0; 8],
        };
        let addr_ptr = core::ptr::from_ref(&addr).cast::<libc::sockaddr>();
        let addr_len = u32::try_from(core::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
        // SAFETY: `addr_ptr` points to a valid `sockaddr_in` of length `addr_len`.
        let rc = unsafe { libc::bind(999, addr_ptr, addr_len) };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_prctl_set_dumpable(val: libc::c_ulong) -> (c_int, c_int) {
        // SAFETY: `prctl(PR_SET_DUMPABLE, val, 0, 0, 0)` passes all 5 integer arguments
        // with explicit `c_ulong` variadic widths and is async-signal-safe.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                val,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_prctl_set_no_new_privs() -> (c_int, c_int) {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` passes all 5 integer arguments
        // with explicit `c_ulong` variadic widths and is async-signal-safe.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }

    #[allow(unsafe_code)]
    fn test_prctl_set_seccomp_null() -> (c_int, c_int) {
        // SAFETY: `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, NULL, 0, 0)` passes explicit
        // `c_ulong` variadic widths; seccomp denies this syscall before the kernel reads arg2.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (rc, err)
    }
}
