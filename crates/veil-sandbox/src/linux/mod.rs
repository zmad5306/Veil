//! Linux sandbox primitives: unprivileged namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` +
//! `pivot_root`, `CLONE_NEWPID`, `CLONE_NEWNET`), cgroups v2 resource limits,
//! `seccomp-bpf` strict syscall allowlist filters, and `AppArmor` / `SELinux` MAC profiles
//! (HLR §5, §7; Phase 3 Stories `#59` & `#60`).

pub mod cgroups;
pub mod mac_profiles;
pub mod namespaces;
pub mod seccomp;

pub use cgroups::{
    CgroupEnforcementMode, CgroupV2Capabilities, CgroupV2Guard, CgroupV2Limits,
    DEFAULT_CGROUP_V2_ROOT, DEFAULT_CPU_PERIOD_US, probe_cgroup_v2_capabilities,
    validate_cgroup_scope_name,
};
pub use mac_profiles::{
    APPARMOR_VEIL_WORKER_PROFILE, LinuxMacFramework, LinuxMacStatus, SELINUX_VEIL_WORKER_FC,
    SELINUX_VEIL_WORKER_TE, assess_linux_isolation_posture, detect_linux_mac_status,
    validate_apparmor_profile, validate_selinux_policy,
};
pub use namespaces::{
    DEFAULT_ISOLATED_TMPFS_BYTES, LinuxNamespaceCapabilities, LinuxNamespaceConfig,
    LinuxNamespaceProcess, LinuxNamespaceSandboxExecutor, probe_linux_namespace_capabilities,
};
pub use seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, BPF_MAXINSNS, BpfInstruction, CompiledSeccompFilter,
    FORBIDDEN_OPEN_FLAGS_MASK, LINUX_EPERM, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SeccompArch, SeccompConfig, SeccompData,
    SeccompDefaultAction, SeccompProfile, X32_SYSCALL_BIT, compile_seccomp_filter,
    evaluate_seccomp_program, install_seccomp_filter, install_seccomp_filter_raw,
    is_seccomp_supported, validate_bpf_program,
};
