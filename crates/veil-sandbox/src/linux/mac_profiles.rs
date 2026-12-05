//! Linux Mandatory Access Control (`AppArmor` and `SELinux`) shipped policy profiles,
//! strict pure-Rust validators, runtime LSM status detection, and kernel isolation
//! posture reporting (HLR §5, §7; Phase 3 Story `#60`).

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;
use crate::linux::cgroups::CgroupV2Capabilities;
use crate::linux::namespaces::LinuxNamespaceCapabilities;
use crate::posture::{HardwareAttestationReport, HardwareIsolationPosture};

/// Enforceable `AppArmor` profile shipped for Veil worker binaries.
pub const APPARMOR_VEIL_WORKER_PROFILE: &str =
    include_str!("../../profiles/linux/apparmor-veil-worker");

/// Enforceable `SELinux` Type Enforcement (`.te`) module shipped for Veil worker binaries.
pub const SELINUX_VEIL_WORKER_TE: &str = include_str!("../../profiles/linux/veil_worker.te");

/// Matching `SELinux` file contexts (`.fc`) definitions shipped for Veil worker binaries.
pub const SELINUX_VEIL_WORKER_FC: &str = include_str!("../../profiles/linux/veil_worker.fc");

/// Active Linux Mandatory Access Control (LSM) framework detected on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxMacFramework {
    /// `AppArmor` LSM is enabled on the host.
    AppArmor,
    /// `SELinux` LSM is enabled on the host.
    SELinux,
    /// Neither `AppArmor` nor `SELinux` was detected (or non-Linux host).
    #[default]
    None,
}

/// Non-secret runtime Linux MAC / LSM detection summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxMacStatus {
    /// Primary detected MAC framework (`AppArmor`, `SELinux`, or `None`).
    pub framework: LinuxMacFramework,
    /// `true` when the detected MAC framework is actively enforcing on the current process/host.
    pub enforcing: bool,
    /// Current process LSM security label (e.g. `AppArmor` profile or `SELinux` context), if readable.
    pub current_label: Option<String>,
    /// `true` if `/sys/module/apparmor/parameters/enabled` reports `Y`.
    pub apparmor_enabled: bool,
    /// `true` if `/sys/fs/selinux/enforce` reports `1`.
    pub selinux_enforcing: bool,
    /// Human-readable non-secret diagnostic detail.
    pub detail: String,
}

/// Validates an `AppArmor` profile for structural correctness and Veil's mandatory
/// zero-trust denials (network, capabilities, mounts, ptrace, home directories, and writes).
#[allow(clippy::too_many_lines)]
pub fn validate_apparmor_profile(profile: &str) -> Result<(), SandboxError> {
    if profile.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must not be empty".to_owned(),
        ));
    }

    let mut brace_depth: i32 = 0;
    let mut saw_profile_block = false;
    let mut has_deny_network = false;
    let mut has_deny_capability = false;
    let mut has_deny_mount = false;
    let mut has_deny_ptrace = false;
    let mut has_deny_home_var = false;
    let mut has_deny_home_dir = false;
    let mut has_deny_root_dir = false;
    let mut has_deny_writes = false;

    for (line_idx, raw_line) in profile.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Preserve `#include` directives; ignore comments starting with `#`.
        if trimmed.starts_with('#') && !trimmed.starts_with("#include") {
            continue;
        }

        // Track brace balance on non-comment lines.
        let open_count = i32::try_from(trimmed.bytes().filter(|&b| b == b'{').count()).unwrap_or(0);
        let close_count =
            i32::try_from(trimmed.bytes().filter(|&b| b == b'}').count()).unwrap_or(0);

        if trimmed.starts_with("profile ") && trimmed.ends_with('{') {
            saw_profile_block = true;
            // Forbid complain/unconfined profile flags.
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("complain") || lower.contains("unconfined") {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {} uses forbidden permissive flag (`complain`/`unconfined`)",
                    line_idx + 1
                )));
            }
        }

        brace_depth += open_count - close_count;
        if brace_depth < 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "unbalanced closing brace `}}` in AppArmor profile at line {}",
                line_idx + 1
            )));
        }

        // Check mandatory denials (normalized internal whitespace).
        let normalized = normalize_whitespace(trimmed);
        if normalized == "deny network," {
            has_deny_network = true;
        } else if normalized == "deny capability," {
            has_deny_capability = true;
        } else if normalized == "deny mount," {
            has_deny_mount = true;
        } else if normalized == "deny ptrace," {
            has_deny_ptrace = true;
        } else if normalized.starts_with("deny @{HOME}/**") {
            has_deny_home_var = true;
        } else if normalized.starts_with("deny /home/**") {
            has_deny_home_dir = true;
        } else if normalized.starts_with("deny /root/**") {
            has_deny_root_dir = true;
        } else if normalized == "deny /** w," {
            has_deny_writes = true;
        }

        // Reject dangerous non-deny grants.
        if !normalized.starts_with("deny ")
            && !normalized.starts_with("signal ")
            && !normalized.starts_with("profile ")
            && !normalized.starts_with("#include")
            && !normalized.starts_with("include ")
            && !normalized.starts_with("abi ")
        {
            let lower = normalized.to_ascii_lowercase();
            if lower.contains("network inet")
                || lower.contains("network raw")
                || lower.contains("network packet")
                || lower.contains("capability sys_admin")
                || lower.contains("capability sys_ptrace")
                || lower.contains("capability net_admin")
                || lower.contains("unconfined")
                || lower.ends_with(" ux,")
                || lower.ends_with(" pux,")
                || lower.ends_with(" ix,")
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {} contains forbidden grant `{normalized}`",
                    line_idx + 1
                )));
            }
        }

        // Verify rule termination inside profile body.
        let is_directive = !normalized.starts_with("#include")
            && !normalized.starts_with("include ")
            && !normalized.ends_with('{')
            && normalized != "}";
        if is_directive && !normalized.ends_with(',') {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {} is missing trailing comma: `{normalized}`",
                line_idx + 1
            )));
        }
    }

    if brace_depth != 0 || !saw_profile_block {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must contain a balanced `profile ... { ... }` block".to_owned(),
        ));
    }

    let missing: &[(&str, bool)] = &[
        ("deny network,", has_deny_network),
        ("deny capability,", has_deny_capability),
        ("deny mount,", has_deny_mount),
        ("deny ptrace,", has_deny_ptrace),
        ("deny @{HOME}/**", has_deny_home_var),
        ("deny /home/**", has_deny_home_dir),
        ("deny /root/**", has_deny_root_dir),
        ("deny /** w,", has_deny_writes),
    ];
    for &(rule, present) in missing {
        if !present {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile is missing mandatory denial rule `{rule}`"
            )));
        }
    }

    Ok(())
}

/// Validates an `SELinux` Type Enforcement (`.te`) module and matching file contexts (`.fc`)
/// for structural correctness, mandatory `neverallow` invariants, and absence of permissive
/// or unconfined escapes.
#[allow(clippy::too_many_lines)]
pub fn validate_selinux_policy(te_source: &str, fc_source: &str) -> Result<(), SandboxError> {
    if te_source.trim().is_empty() || fc_source.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te and .fc policy sources must not be empty".to_owned(),
        ));
    }

    let mut brace_depth: i32 = 0;
    let mut has_policy_module = false;
    let mut has_worker_type = false;
    let mut has_exec_type = false;
    let mut has_neverallow_sockets = false;
    let mut has_neverallow_ptrace = false;
    let mut has_neverallow_mount = false;
    let mut has_neverallow_home = false;
    let mut has_neverallow_file_write = false;

    for (line_idx, raw_line) in te_source.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let open_count = i32::try_from(trimmed.bytes().filter(|&b| b == b'{').count()).unwrap_or(0);
        let close_count =
            i32::try_from(trimmed.bytes().filter(|&b| b == b'}').count()).unwrap_or(0);
        brace_depth += open_count - close_count;
        if brace_depth < 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "unbalanced closing brace `}}` in SELinux .te module at line {}",
                line_idx + 1
            )));
        }

        let normalized = normalize_whitespace(trimmed);
        let lower = normalized.to_ascii_lowercase();

        // Forbid permissive domains, unconfined grants, and dangerous allow rules.
        if lower.starts_with("permissive ")
            || lower.contains("unconfined_domain(veil_worker_t)")
            || (lower.starts_with("allow veil_worker_t ")
                && (lower.contains("tcp_socket")
                    || lower.contains("udp_socket")
                    || lower.contains("rawip_socket")
                    || lower.contains("ptrace")
                    || lower.contains("user_home_t")
                    || lower.contains(":filesystem")))
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te line {} contains forbidden permissive/unconfined/network grant `{normalized}`",
                line_idx + 1
            )));
        }

        if normalized.starts_with("policy_module(veil_worker,") {
            has_policy_module = true;
        }
        if normalized == "type veil_worker_t;" {
            has_worker_type = true;
        }
        if normalized == "type veil_worker_exec_t;" {
            has_exec_type = true;
        }
        if normalized.starts_with("neverallow veil_worker_t ") {
            if normalized.contains("tcp_socket")
                && normalized.contains("udp_socket")
                && normalized.contains("rawip_socket")
            {
                has_neverallow_sockets = true;
            }
            if normalized.contains("ptrace") {
                has_neverallow_ptrace = true;
            }
            if normalized.contains("mount") {
                has_neverallow_mount = true;
            }
            if normalized.contains("user_home_t") {
                has_neverallow_home = true;
            }
            if normalized.contains("write")
                && normalized.contains("create")
                && normalized.contains("unlink")
            {
                has_neverallow_file_write = true;
            }
        }
    }

    if brace_depth != 0 {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te module has unbalanced braces".to_owned(),
        ));
    }

    let te_requirements: &[(&str, bool)] = &[
        ("policy_module(veil_worker, ...)", has_policy_module),
        ("type veil_worker_t;", has_worker_type),
        ("type veil_worker_exec_t;", has_exec_type),
        ("neverallow socket creation", has_neverallow_sockets),
        ("neverallow ptrace", has_neverallow_ptrace),
        ("neverallow mount", has_neverallow_mount),
        ("neverallow user_home_t", has_neverallow_home),
        (
            "neverallow file write/create/unlink",
            has_neverallow_file_write,
        ),
    ];
    for &(item, present) in te_requirements {
        if !present {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te policy is missing mandatory directive `{item}`"
            )));
        }
    }

    // Validate `.fc` file contexts cover all expected Veil worker binary paths.
    let expected_paths = [
        "/usr/bin/veil-worker",
        "/usr/libexec/veil/veil-worker",
        "/opt/veil/bin/veil-worker",
    ];
    for expected in expected_paths {
        let matched = fc_source.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && trimmed.starts_with(expected)
                && trimmed.contains("veil_worker_exec_t")
                && trimmed.contains("s0")
        });
        if !matched {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .fc file contexts missing `veil_worker_exec_t` label for `{expected}`"
            )));
        }
    }

    Ok(())
}

/// Detects active Linux `AppArmor` / `SELinux` status from kernel sysfs/procfs interfaces.
#[must_use]
pub fn detect_linux_mac_status() -> LinuxMacStatus {
    #[cfg(target_os = "linux")]
    {
        detect_linux_mac_status_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxMacStatus {
            framework: LinuxMacFramework::None,
            enforcing: false,
            current_label: None,
            apparmor_enabled: false,
            selinux_enforcing: false,
            detail: "Linux LSM detection is only supported on Linux".to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_mac_status_linux() -> LinuxMacStatus {
    use std::fs;

    let apparmor_enabled = fs::read_to_string("/sys/module/apparmor/parameters/enabled")
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("Y"));

    let selinux_enforce_raw = fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .map(|v| v.trim().to_owned());
    let selinux_mounted = selinux_enforce_raw.is_some();
    let selinux_enforcing = selinux_enforce_raw.as_deref() == Some("1");

    // `/proc/self/attr/current` returns `EINVAL` when no LSM occupies it; treat any read error as None.
    let current_label = fs::read_to_string("/proc/self/attr/apparmor/current")
        .or_else(|_| fs::read_to_string("/proc/self/attr/current"))
        .ok()
        .map(|raw| raw.trim_end_matches(['\0', '\n', '\r']).trim().to_owned())
        .filter(|s| !s.is_empty());

    if selinux_mounted {
        let detail = if selinux_enforcing {
            format!(
                "SELinux active in enforcing mode (context: {})",
                current_label.as_deref().unwrap_or("unknown")
            )
        } else {
            format!(
                "SELinux mounted in permissive mode (context: {})",
                current_label.as_deref().unwrap_or("unknown")
            )
        };
        return LinuxMacStatus {
            framework: LinuxMacFramework::SELinux,
            enforcing: selinux_enforcing,
            current_label,
            apparmor_enabled,
            selinux_enforcing,
            detail,
        };
    }

    if apparmor_enabled {
        let confined_enforcing = current_label
            .as_deref()
            .is_some_and(|lbl| lbl != "unconfined" && !lbl.contains("(complain)"));
        let detail = format!(
            "AppArmor kernel module enabled (profile: {}, confined_enforcing: {confined_enforcing})",
            current_label.as_deref().unwrap_or("unreadable")
        );
        return LinuxMacStatus {
            framework: LinuxMacFramework::AppArmor,
            enforcing: confined_enforcing,
            current_label,
            apparmor_enabled,
            selinux_enforcing: false,
            detail,
        };
    }

    LinuxMacStatus {
        framework: LinuxMacFramework::None,
        enforcing: false,
        current_label,
        apparmor_enabled: false,
        selinux_enforcing: false,
        detail: "no active AppArmor or SELinux LSM detected on host".to_owned(),
    }
}

/// Evaluates Linux kernel isolation posture (`LinuxKernelHardened` vs `SoftwareOnly`)
/// for reporting to `veil-server` ABAC policies (HLR §5).
#[must_use]
pub fn assess_linux_isolation_posture(
    namespaces: &LinuxNamespaceCapabilities,
    cgroups: &CgroupV2Capabilities,
    mac: &LinuxMacStatus,
    seccomp_available: bool,
) -> HardwareAttestationReport {
    let kernel_isolated = namespaces.supported
        && namespaces.unprivileged_userns
        && namespaces.mount_ns
        && namespaces.pid_ns
        && namespaces.net_ns
        && namespaces.pivot_root_ready
        && seccomp_available;

    let posture = if kernel_isolated {
        HardwareIsolationPosture::LinuxKernelHardened
    } else {
        HardwareIsolationPosture::SoftwareOnly
    };

    let mac_summary = match mac.framework {
        LinuxMacFramework::AppArmor => {
            if mac.enforcing {
                "apparmor=enforcing"
            } else {
                "apparmor=enabled_unconfined"
            }
        }
        LinuxMacFramework::SELinux => {
            if mac.enforcing {
                "selinux=enforcing"
            } else {
                "selinux=permissive"
            }
        }
        LinuxMacFramework::None => "mac=none",
    };

    let cgroup_summary = if cgroups.can_enforce_limits() {
        "cgroups_v2=delegated"
    } else if cgroups.unified_v2_mounted {
        "cgroups_v2=mounted_undelegated"
    } else {
        "cgroups_v2=unavailable"
    };

    let details = format!(
        "namespaces={} seccomp={} {} {}",
        if namespaces.supported {
            "ready"
        } else {
            "unavailable"
        },
        if seccomp_available {
            "available"
        } else {
            "unavailable"
        },
        cgroup_summary,
        mac_summary
    );

    HardwareAttestationReport {
        posture,
        verified: kernel_isolated,
        platform: "linux".to_owned(),
        key_algorithm: if kernel_isolated {
            "x25519-kernel-hardened".to_owned()
        } else {
            "x25519".to_owned()
        },
        details,
    }
}

fn normalize_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn shipped_apparmor_and_selinux_profiles_validate() {
        validate_apparmor_profile(APPARMOR_VEIL_WORKER_PROFILE)
            .expect("shipped AppArmor profile must validate");
        validate_selinux_policy(SELINUX_VEIL_WORKER_TE, SELINUX_VEIL_WORKER_FC)
            .expect("shipped SELinux policy must validate");
    }

    #[test]
    fn apparmor_validator_rejects_missing_denials_and_dangerous_grants() {
        let missing_network = APPARMOR_VEIL_WORKER_PROFILE.replace("deny network,", "");
        assert!(validate_apparmor_profile(&missing_network).is_err());

        let missing_ptrace = APPARMOR_VEIL_WORKER_PROFILE.replace("deny ptrace,", "");
        assert!(validate_apparmor_profile(&missing_ptrace).is_err());

        let missing_home = APPARMOR_VEIL_WORKER_PROFILE.replace("deny /home/** rwlkmx,", "");
        assert!(validate_apparmor_profile(&missing_home).is_err());

        let injected_net =
            APPARMOR_VEIL_WORKER_PROFILE.replace("deny network,", "deny network,\n  network inet,");
        assert!(validate_apparmor_profile(&injected_net).is_err());

        let complain_flag = APPARMOR_VEIL_WORKER_PROFILE.replace(
            "flags=(attach_disconnected,mediate_deleted)",
            "flags=(complain)",
        );
        assert!(validate_apparmor_profile(&complain_flag).is_err());
    }

    #[test]
    fn selinux_validator_rejects_permissive_and_missing_neverallow() {
        let permissive = format!("{SELINUX_VEIL_WORKER_TE}\npermissive veil_worker_t;\n");
        assert!(validate_selinux_policy(&permissive, SELINUX_VEIL_WORKER_FC).is_err());

        let missing_ptrace = SELINUX_VEIL_WORKER_TE.replace(
            "neverallow veil_worker_t domain:process ptrace;",
            "# removed",
        );
        assert!(validate_selinux_policy(&missing_ptrace, SELINUX_VEIL_WORKER_FC).is_err());

        let missing_fc_path = SELINUX_VEIL_WORKER_FC.replace("/usr/bin/veil-worker", "# removed");
        assert!(validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &missing_fc_path).is_err());
    }

    #[test]
    fn assess_linux_isolation_posture_transitions_between_hardened_and_software_only() {
        let ready_ns = LinuxNamespaceCapabilities {
            supported: true,
            unprivileged_userns: true,
            mount_ns: true,
            pid_ns: true,
            net_ns: true,
            pivot_root_ready: true,
            apparmor_userns_restricted: false,
            detail: "ok".to_owned(),
        };
        let cgroups = CgroupV2Capabilities {
            unified_v2_mounted: true,
            available_controllers: vec!["memory".to_owned(), "cpu".to_owned(), "pids".to_owned()],
            current_cgroup_relpath: Some("veil.slice".to_owned()),
            delegated_writable: true,
            parent_dir: None,
            detail: "delegated".to_owned(),
        };
        let mac = LinuxMacStatus {
            framework: LinuxMacFramework::AppArmor,
            enforcing: true,
            current_label: Some("veil-worker (enforce)".to_owned()),
            apparmor_enabled: true,
            selinux_enforcing: false,
            detail: "enforcing".to_owned(),
        };

        let hardened = assess_linux_isolation_posture(&ready_ns, &cgroups, &mac, true);
        assert_eq!(
            hardened.posture,
            HardwareIsolationPosture::LinuxKernelHardened
        );
        assert!(hardened.verified);
        assert_eq!(hardened.platform, "linux");
        assert!(hardened.details.contains("apparmor=enforcing"));

        let degraded_no_seccomp = assess_linux_isolation_posture(&ready_ns, &cgroups, &mac, false);
        assert_eq!(
            degraded_no_seccomp.posture,
            HardwareIsolationPosture::SoftwareOnly
        );
        assert!(!degraded_no_seccomp.verified);

        let mut no_ns = ready_ns;
        no_ns.supported = false;
        let degraded_no_ns = assess_linux_isolation_posture(&no_ns, &cgroups, &mac, true);
        assert_eq!(
            degraded_no_ns.posture,
            HardwareIsolationPosture::SoftwareOnly
        );
        assert!(!degraded_no_ns.verified);
    }
}
