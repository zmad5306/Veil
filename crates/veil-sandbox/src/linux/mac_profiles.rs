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

/// Mandatory denial checklist tracked per `AppArmor` profile block (`brace_depth > 0`).
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct AppArmorProfileDenials {
    network: bool,
    capability: bool,
    mount: bool,
    ptrace: bool,
    home_var: bool,
    home_dir: bool,
    root_dir: bool,
    writes: bool,
    exec: bool,
}

impl AppArmorProfileDenials {
    fn verify_complete(&self) -> Result<(), SandboxError> {
        let missing: &[(&str, bool)] = &[
            ("deny network,", self.network),
            ("deny capability,", self.capability),
            ("deny mount,", self.mount),
            ("deny ptrace,", self.ptrace),
            ("deny @{HOME}/**", self.home_var),
            ("deny /home/**", self.home_dir),
            ("deny /root/**", self.root_dir),
            ("deny /** w,", self.writes),
            ("deny /** x,", self.exec),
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
}

/// Validates an `AppArmor` profile for structural correctness and Veil's mandatory
/// zero-trust denials (network, capabilities, mounts, ptrace, home directories, writes,
/// and arbitrary child execution).
#[allow(clippy::too_many_lines)]
pub fn validate_apparmor_profile(profile: &str) -> Result<(), SandboxError> {
    if profile.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must not be empty".to_owned(),
        ));
    }

    let mut brace_depth: i32 = 0;
    let mut profile_count: usize = 0;
    let mut in_profile_block = false;
    let mut denials = AppArmorProfileDenials::default();

    for (line_idx, raw_line) in profile.lines().enumerate() {
        let cleaned = strip_apparmor_comment(raw_line);
        if cleaned.is_empty() {
            continue;
        }

        let normalized = normalize_whitespace(cleaned);
        let open_count = i32::try_from(cleaned.bytes().filter(|&b| b == b'{').count()).unwrap_or(0);
        let close_count =
            i32::try_from(cleaned.bytes().filter(|&b| b == b'}').count()).unwrap_or(0);
        let prev_depth = brace_depth;
        brace_depth += open_count - close_count;
        if brace_depth < 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "unbalanced closing brace `}}` in AppArmor profile at line {}",
                line_idx + 1
            )));
        }

        let lower = normalized.to_ascii_lowercase();
        let is_profile_header = prev_depth == 0
            && (normalized.starts_with("profile ")
                || normalized.starts_with('/')
                || normalized.starts_with('^'))
            && open_count > 0;
        let is_nested_header = prev_depth > 0 && normalized.ends_with('{');

        if is_profile_header || is_nested_header {
            if lower.contains("complain") || lower.contains("unconfined") {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {} uses forbidden permissive flag (`complain`/`unconfined`)",
                    line_idx + 1
                )));
            }
            if is_profile_header {
                in_profile_block = true;
                denials = AppArmorProfileDenials::default();
                // Single-line empty profile such as `profile dummy { }` closes immediately.
                if brace_depth == 0 {
                    denials.verify_complete()?;
                    profile_count += 1;
                    in_profile_block = false;
                }
            }
            continue;
        }

        if normalized == "}" {
            if prev_depth > 0 && brace_depth == 0 && in_profile_block {
                denials.verify_complete()?;
                profile_count += 1;
                in_profile_block = false;
            }
            continue;
        }

        // Directives allowed at top-level or inside a profile without trailing comma.
        if normalized.starts_with("#include")
            || normalized.starts_with("include ")
            || normalized.starts_with("abi ")
        {
            if normalized.starts_with("abi ") && !normalized.ends_with(',') {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {} is missing trailing comma: `{normalized}`",
                    line_idx + 1
                )));
            }
            continue;
        }

        // Reject rule lines missing trailing comma.
        if !normalized.ends_with(',') {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {} is missing trailing comma: `{normalized}`",
                line_idx + 1
            )));
        }

        // Reject `deny` or access rules placed outside a profile block.
        if prev_depth == 0 || !in_profile_block {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor rule at line {} must appear inside a `profile {{ ... }}` block: `{normalized}`",
                line_idx + 1
            )));
        }

        let body = normalized.strip_suffix(',').unwrap_or(&normalized).trim();

        // Handle explicit `deny` / `audit deny` rules strictly inside the profile block.
        if let Some(denied_rule) = strip_apparmor_deny_prefix(body) {
            record_apparmor_denial(denied_rule, &mut denials);
            continue;
        }

        // `signal` rules are permitted for supervisor teardown (`term`/`kill`).
        if body.starts_with("signal ") || body == "signal" {
            continue;
        }

        // Reject any dangerous non-`deny` rule (stripping optional `audit`/`allow`/`owner`).
        validate_apparmor_non_deny_rule(body, line_idx + 1, &normalized)?;
    }

    if brace_depth != 0 || profile_count == 0 {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must contain a balanced `profile ... { ... }` block".to_owned(),
        ));
    }

    Ok(())
}

fn strip_apparmor_comment(raw_line: &str) -> &str {
    let trimmed = raw_line.trim();
    if let Some(rest) = trimmed.strip_prefix("#include") {
        match rest.find('#') {
            Some(idx) => trimmed[..("#include".len() + idx)].trim(),
            None => trimmed,
        }
    } else {
        match trimmed.find('#') {
            Some(idx) => trimmed[..idx].trim(),
            None => trimmed,
        }
    }
}

fn strip_apparmor_deny_prefix(body: &str) -> Option<&str> {
    if let Some(rest) = body.strip_prefix("deny ") {
        return Some(rest.trim());
    }
    if let Some(rest) = body.strip_prefix("audit deny ") {
        return Some(rest.trim());
    }
    None
}

fn record_apparmor_denial(denied_rule: &str, denials: &mut AppArmorProfileDenials) {
    match denied_rule {
        "network" => denials.network = true,
        "capability" => denials.capability = true,
        "mount" => denials.mount = true,
        "ptrace" => denials.ptrace = true,
        "/** w" => denials.writes = true,
        "/** x" => denials.exec = true,
        other => {
            let tokens: Vec<&str> = other.split_whitespace().collect();
            if tokens.len() == 2 {
                let target = tokens[0];
                let perms = tokens[1];
                let has_rwx = perms.contains('r') && perms.contains('w') && perms.contains('x');
                if has_rwx {
                    match target {
                        "@{HOME}/**" => denials.home_var = true,
                        "/home/**" => denials.home_dir = true,
                        "/root/**" => denials.root_dir = true,
                        _ => {}
                    }
                }
            }
        }
    }
}

fn validate_apparmor_non_deny_rule(
    body: &str,
    line_no: usize,
    original: &str,
) -> Result<(), SandboxError> {
    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "network",
        "capability",
        "mount",
        "remount",
        "umount",
        "pivot_root",
        "ptrace",
        "userns",
        "file",
        "dbus",
        "unix",
        "change_profile",
    ];

    let mut effective = body.trim();
    loop {
        if let Some(rest) = effective.strip_prefix("audit ") {
            effective = rest.trim();
        } else if let Some(rest) = effective.strip_prefix("allow ") {
            effective = rest.trim();
        } else if let Some(rest) = effective.strip_prefix("owner ") {
            effective = rest.trim();
        } else {
            break;
        }
    }

    let tokens: Vec<&str> = effective.split_whitespace().collect();
    let Some(&first_raw) = tokens.first() else {
        return Ok(());
    };
    let first = first_raw.to_ascii_lowercase();
    let lower = effective.to_ascii_lowercase();

    if FORBIDDEN_KEYWORDS.contains(&first.as_str()) || lower.contains("unconfined") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains forbidden grant `{original}`"
        )));
    }

    // Check path-based rules (e.g. `/usr/lib/** mr`, `@{...} r`, `"/path" r`) for write/append/exec modes.
    if first_raw.starts_with('/') || first_raw.starts_with("@{") || first_raw.starts_with('"') {
        if tokens.len() < 2 {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} has malformed path rule `{original}`"
            )));
        }
        let perms = tokens[tokens.len() - 1];
        let perms_lower = perms.to_ascii_lowercase();
        if perms_lower.contains('w') || perms_lower.contains('a') || perms_lower.contains('x') {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} grants forbidden write/append/exec mode `{perms}` in `{original}`"
            )));
        }
    }

    Ok(())
}

#[derive(Debug)]
struct SelinuxAvRule<'a> {
    keyword: &'a str,
    subjects: Vec<&'a str>,
    targets: Vec<&'a str>,
    classes: Vec<&'a str>,
    perms: Vec<&'a str>,
}

/// Validates an `SELinux` Type Enforcement (`.te`) module and matching file contexts (`.fc`)
/// for structural correctness, valid class/permission pairings, mandatory `neverallow`
/// invariants, and absence of permissive or unconfined escapes.
#[allow(clippy::too_many_lines)]
pub fn validate_selinux_policy(te_source: &str, fc_source: &str) -> Result<(), SandboxError> {
    if te_source.trim().is_empty() || fc_source.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te and .fc policy sources must not be empty".to_owned(),
        ));
    }

    let mut brace_depth: i32 = 0;
    let mut in_require_block = false;
    let mut has_policy_module = false;
    let mut has_worker_type = false;
    let mut has_exec_type = false;
    let mut has_neverallow_sockets = false;
    let mut has_neverallow_ptrace = false;
    let mut has_neverallow_mount = false;
    let mut has_neverallow_home_dir = false;
    let mut has_neverallow_home_file = false;
    let mut has_neverallow_file_write = false;

    for (line_idx, raw_line) in te_source.lines().enumerate() {
        let cleaned = strip_selinux_comment(raw_line);
        if cleaned.is_empty() {
            continue;
        }

        let open_count = i32::try_from(cleaned.bytes().filter(|&b| b == b'{').count()).unwrap_or(0);
        let close_count =
            i32::try_from(cleaned.bytes().filter(|&b| b == b'}').count()).unwrap_or(0);
        let prev_depth = brace_depth;
        brace_depth += open_count - close_count;
        if brace_depth < 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "unbalanced closing brace `}}` in SELinux .te module at line {}",
                line_idx + 1
            )));
        }

        let normalized = normalize_whitespace(cleaned);
        if prev_depth == 0 && normalized.starts_with("require") && normalized.ends_with('{') {
            in_require_block = true;
            continue;
        }
        if in_require_block {
            if brace_depth == 0 {
                in_require_block = false;
            }
            continue;
        }

        // Split multiple `;`-delimited statements on the same line after comment stripping.
        for stmt_raw in split_selinux_statements(&normalized) {
            let stmt = stmt_raw.trim();
            if stmt.is_empty() {
                continue;
            }
            let lower = stmt.to_ascii_lowercase();
            let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();

            // Reject permissive domains, unconfined macros (whitespace-insensitive), and unconfined attributes.
            if lower.starts_with("permissive ")
                || compact.contains("unconfined_domain(veil_worker_t)")
                || (lower.starts_with("typeattribute ")
                    && lower.contains("veil_worker_t")
                    && lower.contains("unconfined"))
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te line {} contains forbidden permissive/unconfined directive `{stmt}`",
                    line_idx + 1
                )));
            }

            if stmt.starts_with("policy_module(veil_worker,") {
                has_policy_module = true;
            }
            if stmt == "type veil_worker_t;" {
                has_worker_type = true;
            }
            if stmt == "type veil_worker_exec_t;" {
                has_exec_type = true;
            }

            let first_word = stmt.split_whitespace().next().unwrap_or("");
            if matches!(
                first_word,
                "allow" | "dontaudit" | "auditallow" | "neverallow"
            ) {
                let Some(rule) = parse_selinux_av_rule(stmt) else {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "SELinux .te line {} contains malformed AV rule `{stmt}`",
                        line_idx + 1
                    )));
                };

                // Reject invalid SELinux syntax: `search` is only valid on `class dir`, never `class file`.
                if rule.classes.contains(&"file") && rule.perms.contains(&"search") {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "SELinux .te line {} applies invalid permission `search` to `class file` in `{stmt}`",
                        line_idx + 1
                    )));
                }

                if rule.keyword == "allow" && rule.subjects.contains(&"veil_worker_t") {
                    validate_selinux_worker_allow_rule(&rule, line_idx + 1, stmt)?;
                }

                if rule.keyword == "neverallow" && rule.subjects.contains(&"veil_worker_t") {
                    record_selinux_neverallow(
                        &rule,
                        &mut has_neverallow_sockets,
                        &mut has_neverallow_ptrace,
                        &mut has_neverallow_mount,
                        &mut has_neverallow_home_dir,
                        &mut has_neverallow_home_file,
                        &mut has_neverallow_file_write,
                    );
                }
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
        (
            "neverallow user_home_t/user_home_dir_t/admin_home_t :dir",
            has_neverallow_home_dir,
        ),
        (
            "neverallow user_home_t/user_home_dir_t/admin_home_t :file",
            has_neverallow_home_file,
        ),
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

    // Validate `.fc` file contexts cover all expected Veil worker binary paths (comments stripped,
    // exact field-0 path match, and valid `:veil_worker_exec_t` + `s0` context field).
    let expected_paths = [
        "/usr/bin/veil-worker",
        "/usr/libexec/veil/veil-worker",
        "/opt/veil/bin/veil-worker",
    ];
    for expected in expected_paths {
        let matched = fc_source.lines().any(|raw_line| {
            let cleaned = strip_selinux_comment(raw_line);
            if cleaned.is_empty() {
                return false;
            }
            let fields: Vec<&str> = cleaned.split_whitespace().collect();
            if fields.len() < 2 {
                return false;
            }
            let path_field = fields[0];
            let context_field = fields[fields.len() - 1];
            path_field == expected
                && context_field.contains(":veil_worker_exec_t")
                && context_field.contains("s0")
        });
        if !matched {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .fc file contexts missing `veil_worker_exec_t` label for `{expected}`"
            )));
        }
    }

    Ok(())
}

fn strip_selinux_comment(raw_line: &str) -> &str {
    let trimmed = raw_line.trim();
    match trimmed.find('#') {
        Some(idx) => trimmed[..idx].trim(),
        None => trimmed,
    }
}

fn split_selinux_statements(normalized_line: &str) -> Vec<String> {
    if !normalized_line.contains(';') {
        return vec![normalized_line.to_owned()];
    }
    normalized_line
        .split(';')
        .filter_map(|part| {
            let t = part.trim();
            if t.is_empty() {
                None
            } else {
                Some(format!("{t};"))
            }
        })
        .collect()
}

fn take_selinux_token_set(input: &str, stop_at_colon: bool) -> Option<(Vec<&str>, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_tilde) = trimmed.strip_prefix('~') {
        return take_selinux_token_set(after_tilde, stop_at_colon);
    }
    if let Some(after_open) = trimmed.strip_prefix('{') {
        let close_idx = after_open.find('}')?;
        let items: Vec<&str> = after_open[..close_idx].split_whitespace().collect();
        if items.is_empty() {
            return None;
        }
        return Some((items, &after_open[close_idx + 1..]));
    }
    let end = trimmed
        .find(|c: char| c.is_whitespace() || (stop_at_colon && c == ':'))
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    Some((vec![&trimmed[..end]], &trimmed[end..]))
}

fn parse_selinux_av_rule(stmt: &str) -> Option<SelinuxAvRule<'_>> {
    let body = stmt.trim().strip_suffix(';')?.trim();
    let ws_idx = body.find(char::is_whitespace)?;
    let keyword = &body[..ws_idx];
    let rest = &body[ws_idx..];

    let (subjects, rest) = take_selinux_token_set(rest, false)?;
    let (targets, rest) = take_selinux_token_set(rest, true)?;
    let rest = rest.trim_start().strip_prefix(':')?;
    let (classes, rest) = take_selinux_token_set(rest, false)?;
    let (perms, rem) = take_selinux_token_set(rest, false)?;
    if !rem.trim().is_empty() {
        return None;
    }
    Some(SelinuxAvRule {
        keyword,
        subjects,
        targets,
        classes,
        perms,
    })
}

fn validate_selinux_worker_allow_rule(
    rule: &SelinuxAvRule<'_>,
    line_no: usize,
    stmt: &str,
) -> Result<(), SandboxError> {
    const FORBIDDEN_SOCKET_CLASSES: &[&str] = &[
        "tcp_socket",
        "udp_socket",
        "rawip_socket",
        "packet_socket",
        "netlink_socket",
        "unix_stream_socket",
        "unix_dgram_socket",
        "socket",
    ];
    const FORBIDDEN_HOME_TYPES: &[&str] = &["user_home_t", "user_home_dir_t", "admin_home_t"];
    const FORBIDDEN_FILE_WRITE_PERMS: &[&str] =
        &["write", "create", "unlink", "append", "rename", "*"];

    let forbidden_class = rule.classes.iter().any(|&cls| {
        FORBIDDEN_SOCKET_CLASSES.contains(&cls)
            || cls.ends_with("_socket")
            || cls == "filesystem"
            || cls == "capability"
            || cls == "capability2"
    });
    let forbidden_home_target = rule
        .targets
        .iter()
        .any(|&tgt| FORBIDDEN_HOME_TYPES.contains(&tgt));
    let forbidden_ptrace = rule.perms.contains(&"ptrace")
        || (rule.classes.contains(&"process") && rule.perms.contains(&"*"));
    let forbidden_file_write = (rule.classes.contains(&"file") || rule.classes.contains(&"dir"))
        && rule
            .perms
            .iter()
            .any(|&p| FORBIDDEN_FILE_WRITE_PERMS.contains(&p));

    if forbidden_class || forbidden_home_target || forbidden_ptrace || forbidden_file_write {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te line {line_no} contains forbidden `veil_worker_t` allow rule `{stmt}`"
        )));
    }
    Ok(())
}

fn record_selinux_neverallow(
    rule: &SelinuxAvRule<'_>,
    has_sockets: &mut bool,
    has_ptrace: &mut bool,
    has_mount: &mut bool,
    has_home_dir: &mut bool,
    has_home_file: &mut bool,
    has_file_write: &mut bool,
) {
    let perm_covers = |p: &str| rule.perms.contains(&p) || rule.perms.contains(&"*");

    if rule.classes.contains(&"tcp_socket")
        && rule.classes.contains(&"udp_socket")
        && rule.classes.contains(&"rawip_socket")
        && perm_covers("create")
    {
        *has_sockets = true;
    }

    if rule.classes.contains(&"process") && perm_covers("ptrace") {
        *has_ptrace = true;
    }

    if rule.classes.contains(&"filesystem") && perm_covers("mount") {
        *has_mount = true;
    }

    let covers_all_homes = rule.targets.contains(&"user_home_t")
        && rule.targets.contains(&"user_home_dir_t")
        && rule.targets.contains(&"admin_home_t");
    if covers_all_homes && perm_covers("read") && perm_covers("write") && perm_covers("open") {
        if rule.classes.contains(&"dir") {
            *has_home_dir = true;
        }
        if rule.classes.contains(&"file") {
            *has_home_file = true;
        }
    }

    if rule.classes.contains(&"file")
        && perm_covers("write")
        && perm_covers("create")
        && perm_covers("unlink")
    {
        *has_file_write = true;
    }
}

/// Returns `true` when an `AppArmor` `/proc/self/attr/apparmor/current` label represents
/// an actively enforcing confined profile (rejecting `unconfined`, `(complain)`, and
/// `AppArmor` 4.0+ `(unconfined)` mode labels).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_apparmor_label_enforcing(label: &str) -> bool {
    let trimmed = label.trim();
    !trimmed.is_empty()
        && trimmed != "unconfined"
        && !trimmed.contains("(complain)")
        && !trimmed.contains("(unconfined)")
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

    // When SELinux is mounted, read `/proc/self/attr/current` first so SELinux security
    // contexts take precedence over AppArmor's stacked attribute path.
    // `/proc/self/attr/current` returns `EINVAL` when no LSM occupies it; treat any read error as None.
    let current_label = if selinux_mounted {
        fs::read_to_string("/proc/self/attr/current")
            .or_else(|_| fs::read_to_string("/proc/self/attr/apparmor/current"))
    } else {
        fs::read_to_string("/proc/self/attr/apparmor/current")
            .or_else(|_| fs::read_to_string("/proc/self/attr/current"))
    }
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
            .is_some_and(is_apparmor_label_enforcing);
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
///
/// # Posture Semantics
/// Reports [`HardwareIsolationPosture::LinuxKernelHardened`] (`verified = true`) when all
/// mandatory unprivileged kernel isolation layers are verified available: `CLONE_NEWUSER`,
/// `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, `CLONE_NEWNET`, and `seccomp-bpf`.
/// Delegated cgroups v2 availability and host `AppArmor`/`SELinux` enforcement status are
/// surfaced transparently in [`HardwareAttestationReport::details`] so server policy and
/// diagnostics can audit the full defense-in-depth posture without false negatives on
/// unprivileged workstations.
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

        let missing_exec_deny = APPARMOR_VEIL_WORKER_PROFILE.replace("deny /** x,", "");
        assert!(validate_apparmor_profile(&missing_exec_deny).is_err());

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
    fn apparmor_validator_blocks_all_adversarial_bypasses() {
        // 1 & 2: Trailing inline comment hiding `complain` / `unconfined` on profile header.
        for flag in ["complain", "unconfined"] {
            let bypass = APPARMOR_VEIL_WORKER_PROFILE.replace(
                "flags=(attach_disconnected,mediate_deleted) {",
                &format!("flags=({flag}) {{ # ,"),
            );
            assert!(
                validate_apparmor_profile(&bypass).is_err(),
                "trailing-comment {flag} header must be rejected"
            );
        }

        // 3: Path-based AppArmor profile header with `complain` flag.
        let path_based_complain = APPARMOR_VEIL_WORKER_PROFILE.replace(
            "profile veil-worker /{veil-worker,usr/libexec/veil/veil-worker,usr/bin/veil-worker,opt/veil/bin/veil-worker} flags=(attach_disconnected,mediate_deleted) {",
            "/usr/bin/veil-worker flags=(complain) {",
        );
        assert!(validate_apparmor_profile(&path_based_complain).is_err());

        // 4: Substring target spoofing & weak permissions on home/root denials.
        let fake_home_target = APPARMOR_VEIL_WORKER_PROFILE
            .replace("deny @{HOME}/** rwlkmx,", "deny @{HOME}/**_fake rwlkmx,")
            .replace("deny /home/** rwlkmx,", "deny /home/**_fake rwlkmx,")
            .replace("deny /root/** rwlkmx,", "deny /root/**_fake rwlkmx,");
        assert!(validate_apparmor_profile(&fake_home_target).is_err());

        let weak_home_perm =
            APPARMOR_VEIL_WORKER_PROFILE.replace("deny /home/** rwlkmx,", "deny /home/** r,");
        assert!(validate_apparmor_profile(&weak_home_perm).is_err());

        // 5: Removing `deny /** x,` and injecting combined exec/write modes (`rux`, `ix`, `px`, `cx`, `rw`).
        for bad_rule in [
            "/bin/sh rux,",
            "/bin/sh ix,",
            "/bin/sh px,",
            "/bin/sh cx,",
            "/bin/sh mrix,",
            "/** rw,",
            "/tmp/out a,",
        ] {
            let injected = APPARMOR_VEIL_WORKER_PROFILE
                .replace("deny /** x,", &format!("deny /** x,\n  {bad_rule}"));
            assert!(
                validate_apparmor_profile(&injected).is_err(),
                "path rule `{bad_rule}` must be rejected"
            );
        }

        // 6: Bare/broad grants (`network,`, `network unix,`, `capability,`, `capability dac_override,`, `mount,`, `ptrace,`, `userns,`).
        for bad_grant in [
            "network,",
            "network unix,",
            "capability,",
            "capability dac_override,",
            "mount,",
            "remount,",
            "umount,",
            "pivot_root,",
            "ptrace,",
            "userns,",
            "allow network,",
            "audit allow capability,",
        ] {
            let injected = APPARMOR_VEIL_WORKER_PROFILE
                .replace("deny network,", &format!("deny network,\n  {bad_grant}"));
            assert!(
                validate_apparmor_profile(&injected).is_err(),
                "grant `{bad_grant}` must be rejected"
            );
        }

        // 7: Denials placed outside the `profile { ... }` block while the profile grants `/** rw,`.
        let outside_denies = r"
abi <abi/3.0>,
deny network,
deny capability,
deny mount,
deny ptrace,
deny @{HOME}/** rwlkmx,
deny /home/** rwlkmx,
deny /root/** rwlkmx,
deny /** w,
deny /** x,
profile veil-worker /veil-worker {
  /** rw,
}
";
        assert!(validate_apparmor_profile(outside_denies).is_err());
    }

    #[test]
    fn selinux_validator_rejects_permissive_invalid_syntax_and_all_adversarial_bypasses() {
        let permissive = format!("{SELINUX_VEIL_WORKER_TE}\npermissive veil_worker_t;\n");
        assert!(validate_selinux_policy(&permissive, SELINUX_VEIL_WORKER_FC).is_err());

        let missing_ptrace = SELINUX_VEIL_WORKER_TE.replace(
            "neverallow veil_worker_t domain:process ptrace;",
            "# removed",
        );
        assert!(validate_selinux_policy(&missing_ptrace, SELINUX_VEIL_WORKER_FC).is_err());

        let missing_fc_path = SELINUX_VEIL_WORKER_FC.replace("/usr/bin/veil-worker", "# removed");
        assert!(validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &missing_fc_path).is_err());

        // Invalid SELinux syntax: `:file` or `:{ dir file }` with `search` permission.
        let invalid_file_search = format!(
            "{SELINUX_VEIL_WORKER_TE}\ndontaudit veil_worker_t user_home_t:{{ dir file }} {{ getattr search }};\n"
        );
        assert!(validate_selinux_policy(&invalid_file_search, SELINUX_VEIL_WORKER_FC).is_err());

        // Bypass 1: Single comment-stuffed `neverallow` trying to satisfy all 5 invariants.
        let comment_stuffed_neverallow = r"
policy_module(veil_worker, 1.0.0)
type veil_worker_t;
type veil_worker_exec_t;
neverallow veil_worker_t self:process transition; # tcp_socket udp_socket rawip_socket ptrace mount user_home_t user_home_dir_t admin_home_t write create unlink
";
        assert!(
            validate_selinux_policy(comment_stuffed_neverallow, SELINUX_VEIL_WORKER_FC).is_err()
        );

        // Bypass 2: Braced subject `allow { veil_worker_t } self:tcp_socket create;`.
        let braced_subject = format!(
            "{SELINUX_VEIL_WORKER_TE}\nallow {{ veil_worker_t }} self:tcp_socket create;\n"
        );
        assert!(validate_selinux_policy(&braced_subject, SELINUX_VEIL_WORKER_FC).is_err());

        // Bypass 3: Additional socket classes (`packet_socket`, `netlink_socket`, `unix_stream_socket`, `unix_dgram_socket`).
        for sock_class in [
            "packet_socket",
            "netlink_socket",
            "unix_stream_socket",
            "unix_dgram_socket",
            "socket",
        ] {
            let allow_sock = format!(
                "{SELINUX_VEIL_WORKER_TE}\nallow veil_worker_t self:{sock_class} create;\n"
            );
            assert!(
                validate_selinux_policy(&allow_sock, SELINUX_VEIL_WORKER_FC).is_err(),
                "allow `{sock_class}` must be rejected"
            );
        }

        // Bypass 4: Home types, capabilities, filesystem, and file writes.
        for bad_allow in [
            "allow veil_worker_t admin_home_t:file read;",
            "allow veil_worker_t user_home_dir_t:dir search;",
            "allow veil_worker_t file_type:file { write create unlink };",
            "allow veil_worker_t self:capability { sys_admin dac_override };",
            "allow veil_worker_t self:capability2 mac_admin;",
            "allow veil_worker_t fs_t : filesystem mount;",
        ] {
            let injected = format!("{SELINUX_VEIL_WORKER_TE}\n{bad_allow}\n");
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "bad allow `{bad_allow}` must be rejected"
            );
        }

        // Bypass 5: Whitespace-padded `unconfined_domain` and `typeattribute ... unconfined_domain_type`.
        for bad_unconfined in [
            "unconfined_domain( veil_worker_t )",
            "typeattribute veil_worker_t unconfined_domain_type;",
        ] {
            let injected = format!("{SELINUX_VEIL_WORKER_TE}\n{bad_unconfined}\n");
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "`{bad_unconfined}` must be rejected"
            );
        }

        // Bypass 6: `.fc` prefix match + comment spoofing.
        let spoofed_fc = SELINUX_VEIL_WORKER_FC.replace(
            "/usr/bin/veil-worker            --  gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            "/usr/bin/veil-worker-evil       --  gen_context(system_u:object_r:unconfined_exec_t,s0) # veil_worker_exec_t",
        );
        assert!(validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &spoofed_fc).is_err());
    }

    #[test]
    fn apparmor_label_enforcing_classifier_rejects_unconfined_and_complain_modes() {
        assert!(is_apparmor_label_enforcing("veil-worker (enforce)"));
        assert!(is_apparmor_label_enforcing("veil-worker"));
        assert!(!is_apparmor_label_enforcing("unconfined"));
        assert!(!is_apparmor_label_enforcing("veil-worker (complain)"));
        assert!(!is_apparmor_label_enforcing("veil-worker (unconfined)"));
        assert!(!is_apparmor_label_enforcing(""));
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
