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

/// Fail-closed text hygiene check shared by `AppArmor` and `SELinux` policy validators.
///
/// Rejects embedded NUL bytes (`\0`), bare carriage returns (`\r` not immediately followed by
/// `\n`), and Unicode line-separator control characters (`U+0085`, `U+2028`, `U+2029`) so
/// Rust's `str::lines()` cannot desynchronize from downstream `apparmor_parser`/`checkmodule`/
/// `setfiles` lexers while still accepting standard LF (`\n`) and CRLF (`\r\n`) checkouts.
fn validate_mac_policy_text_hygiene(source: &str, policy_label: &str) -> Result<(), SandboxError> {
    let mut chars = source.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\0' => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "{policy_label} must not contain embedded NUL bytes"
                )));
            }
            '\r' if chars.peek() != Some(&'\n') => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "{policy_label} must not contain bare carriage return (`\\r`) line breaks"
                )));
            }
            '\u{0085}' | '\u{2028}' | '\u{2029}' => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "{policy_label} must not contain Unicode line-separator character `U+{:04X}`",
                    u32::from(ch)
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates an `AppArmor` profile for structural correctness and Veil's mandatory
/// zero-trust denials (network, capabilities, mounts, ptrace, home directories, writes,
/// and arbitrary child execution).
#[allow(clippy::too_many_lines)]
pub fn validate_apparmor_profile(profile: &str) -> Result<(), SandboxError> {
    validate_mac_policy_text_hygiene(profile, "AppArmor profile")?;

    if profile.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must not be empty".to_owned(),
        ));
    }

    let mut in_profile_block = false;
    let mut profile_count: usize = 0;
    let mut denials = AppArmorProfileDenials::default();

    for (line_idx, raw_line) in profile.lines().enumerate() {
        let line_no = line_idx + 1;
        let cleaned = strip_apparmor_comment(raw_line);
        if cleaned.is_empty() {
            continue;
        }

        let normalized = normalize_whitespace(cleaned);

        if !in_profile_block {
            // Top-level directives allowed only outside `profile { ... }` blocks.
            if normalized.starts_with("#include") || normalized.starts_with("include") {
                validate_apparmor_top_level_include(&normalized, line_no)?;
                continue;
            }
            if normalized.starts_with("abi ") {
                validate_apparmor_abi_directive(&normalized, line_no)?;
                continue;
            }

            // Must be a clean top-level profile header ending with `{` (no trailing inline rules).
            validate_apparmor_profile_header(&normalized, line_no)?;
            in_profile_block = true;
            denials = AppArmorProfileDenials::default();
            continue;
        }

        // Inside a top-level `profile { ... }` block (`brace_depth == 1`).
        if normalized == "}" {
            denials.verify_complete()?;
            denials = AppArmorProfileDenials::default();
            in_profile_block = false;
            profile_count += 1;
            continue;
        }

        // Reject nested subprofiles, hats, inline blocks, or stray braces fail-closed.
        let lower = normalized.to_ascii_lowercase();
        if normalized.starts_with('^')
            || lower.starts_with("profile ")
            || lower.starts_with("hat ")
            || normalized.ends_with('{')
            || normalized.ends_with('}')
        {
            if lower.contains("complain")
                || lower.contains("unconfined")
                || lower.contains("prompt")
                || lower.contains("mixed")
                || lower.contains("default")
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} uses forbidden non-enforcing flag"
                )));
            }
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} contains forbidden nested subprofile/hat `{normalized}`"
            )));
        }
        verify_apparmor_rule_line_no_nested_blocks(&normalized, line_no)?;

        // Every rule line inside a profile block must terminate with `,`.
        if !normalized.ends_with(',') {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} is missing trailing comma: `{normalized}`"
            )));
        }

        // Split multiple comma-separated rules on one line (respecting `(...)`, `{...}`, `"..."`)
        // and validate EVERY rule individually.
        for rule_body in split_apparmor_rules(&normalized, line_no)? {
            if let Some(denied_rule) = strip_apparmor_deny_prefix(rule_body) {
                validate_apparmor_deny_rule(denied_rule, line_no, &normalized)?;
                record_apparmor_denial(denied_rule, &mut denials);
            } else {
                validate_apparmor_non_deny_rule(rule_body, line_no, &normalized)?;
            }
        }
    }

    if in_profile_block || profile_count == 0 {
        return Err(SandboxError::InvalidPolicy(
            "AppArmor profile must contain a balanced `profile ... { ... }` block".to_owned(),
        ));
    }

    Ok(())
}

fn validate_apparmor_top_level_include(
    normalized: &str,
    line_no: usize,
) -> Result<(), SandboxError> {
    let rest = normalized
        .strip_prefix("#include")
        .or_else(|| normalized.strip_prefix("include"))
        .unwrap_or("");
    if !(rest.starts_with(char::is_whitespace) || rest.starts_with('<')) {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains malformed include directive `{normalized}`"
        )));
    }
    let target = rest.trim();
    let Some(inner) = target.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} forbids quoted or non-standard include `{normalized}`"
        )));
    };
    let allowed_prefix = inner.starts_with("tunables/");
    let valid_segments = inner.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    });
    if !allowed_prefix
        || !valid_segments
        || inner.contains("..")
        || inner.contains('"')
        || inner.contains('{')
        || inner.contains('}')
        || inner.contains(',')
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains disallowed include target `{normalized}`"
        )));
    }
    Ok(())
}

fn validate_apparmor_abi_directive(normalized: &str, line_no: usize) -> Result<(), SandboxError> {
    let Some(before_comma) = normalized.strip_suffix(',') else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains malformed abi directive `{normalized}`"
        )));
    };
    let Some(rest) = before_comma.strip_prefix("abi ") else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains malformed abi directive `{normalized}`"
        )));
    };
    let target = rest.trim();
    let Some(inner) = target.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} forbids quoted or non-standard abi directive `{normalized}`"
        )));
    };
    let allowed_prefix = inner.starts_with("abi/");
    let valid_segments = inner.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    });
    if !allowed_prefix
        || !valid_segments
        || inner.contains("..")
        || inner.contains('"')
        || inner.contains('{')
        || inner.contains('}')
        || inner.contains('(')
        || inner.contains(')')
        || inner.contains(',')
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains disallowed abi target `{normalized}`"
        )));
    }
    Ok(())
}

fn validate_apparmor_profile_flags(tok: &str, line_no: usize) -> Result<(), SandboxError> {
    const ALLOWED_ENFORCING_FLAGS: &[&str] = &[
        "enforce",
        "kill",
        "audit",
        "attach_disconnected",
        "no_attach_disconnected",
        "mediate_deleted",
        "delegate_deleted",
        "chroot_relative",
        "chroot_attach",
        "chroot_no_attach",
        "namespace_relative",
        "interruptible",
    ];

    let raw_list = tok.strip_prefix("flags=").unwrap_or(tok);
    if !(raw_list.starts_with('(') && raw_list.ends_with(')')) {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} contains malformed flags `{tok}`"
        )));
    }
    let Some(flags) = parse_apparmor_paren_or_single_list(raw_list) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} contains empty flags `{tok}`"
        )));
    };
    for flag in flags {
        if !ALLOWED_ENFORCING_FLAGS.contains(&flag.as_str()) {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} uses disallowed or non-enforcing flag `{flag}`"
            )));
        }
    }
    Ok(())
}

fn validate_apparmor_attachment_token(tok: &str, line_no: usize) -> Result<(), SandboxError> {
    if tok.starts_with('"') {
        // Quoted attachment paths must close cleanly at the end of the token with zero trailing
        // characters (blocking `"/veil-worker"{network,...}` inline profile blocks) and zero braces.
        let Some(inner) = tok.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile header at line {line_no} contains malformed quoted attachment `{tok}`"
            )));
        };
        if inner.is_empty()
            || !inner.starts_with('/')
            || inner.contains('"')
            || inner.contains('\\')
            || inner.contains('{')
            || inner.contains('}')
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile header at line {line_no} contains invalid quoted attachment `{tok}`"
            )));
        }
        return Ok(());
    }

    if !tok.starts_with('/') || tok.contains('"') || tok.contains("->") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} contains invalid attachment `{tok}`"
        )));
    }

    let mut depth: usize = 0;
    let mut prev_char: Option<char> = None;
    for ch in tok.chars() {
        match ch {
            '{' => {
                if depth > 0 {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile header at line {line_no} contains nested braces in `{tok}`"
                    )));
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 || matches!(prev_char, Some('{' | ',')) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile header at line {line_no} contains invalid brace alternation `{tok}`"
                    )));
                }
                depth -= 1;
            }
            ',' => {
                if depth == 0 || matches!(prev_char, Some('{' | ',')) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile header at line {line_no} contains invalid comma in `{tok}`"
                    )));
                }
            }
            c if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '*') => {}
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile header at line {line_no} contains invalid character in `{tok}`"
                )));
            }
        }
        prev_char = Some(ch);
    }

    if depth != 0 {
        return Err(SandboxError::InvalidPolicy(format!(
            "unbalanced braces in AppArmor profile header at line {line_no}"
        )));
    }
    Ok(())
}

fn validate_apparmor_profile_header(normalized: &str, line_no: usize) -> Result<(), SandboxError> {
    let lower = normalized.to_ascii_lowercase();
    if normalized.starts_with('^') {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} cannot open a top-level hat `{normalized}`"
        )));
    }
    if !(normalized.starts_with("profile ")
        || normalized.starts_with('/')
        || normalized.starts_with('"'))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor rule at line {line_no} must appear inside a `profile {{ ... }}` block: `{normalized}`"
        )));
    }
    if lower.contains("complain") || lower.contains("unconfined") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} uses forbidden permissive flag (`complain`/`unconfined`)"
        )));
    }
    let Some(prefix) = normalized.strip_suffix('{').map(str::trim) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} must end with `{{` with no trailing inline rules: `{normalized}`"
        )));
    };
    if prefix.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} is empty before `{{`"
        )));
    }

    let Some(tokens) = split_apparmor_rule_clauses(prefix) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile header at line {line_no} has unbalanced quotes or parentheses: `{normalized}`"
        )));
    };

    if tokens.first().copied() == Some("profile") {
        if tokens.len() < 2 || tokens.len() > 4 {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile header at line {line_no} has unexpected clauses: `{normalized}`"
            )));
        }
        let name = tokens[1];
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile header at line {line_no} has invalid profile name `{name}`"
            )));
        }
        match &tokens[2..] {
            [] => {}
            [only] => {
                if only.starts_with("flags=") || only.starts_with('(') {
                    validate_apparmor_profile_flags(only, line_no)?;
                } else {
                    validate_apparmor_attachment_token(only, line_no)?;
                }
            }
            [attachment, flags] => {
                validate_apparmor_attachment_token(attachment, line_no)?;
                validate_apparmor_profile_flags(flags, line_no)?;
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile header at line {line_no} has trailing clauses: `{normalized}`"
                )));
            }
        }
    } else {
        match tokens.as_slice() {
            [attachment] => validate_apparmor_attachment_token(attachment, line_no)?,
            [attachment, flags] => {
                validate_apparmor_attachment_token(attachment, line_no)?;
                validate_apparmor_profile_flags(flags, line_no)?;
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile header at line {line_no} has unexpected clauses: `{normalized}`"
                )));
            }
        }
    }

    Ok(())
}

fn is_allowed_apparmor_paren_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ',') || ch.is_ascii_whitespace()
}

fn verify_apparmor_rule_line_no_nested_blocks(
    line: &str,
    line_no: usize,
) -> Result<(), SandboxError> {
    let mut in_quotes = false;
    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut prev_char: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        let next_char = chars.peek().copied();
        if ch == '\\' {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} contains forbidden backslash escape `{line}`"
            )));
        }
        if ch == '"' {
            let bad_boundary = paren_depth > 0
                || if in_quotes {
                    next_char.is_some_and(|n| !(n.is_whitespace() || n == ','))
                } else {
                    prev_char.is_some_and(|p| !(p.is_whitespace() || matches!(p, ',' | '=')))
                };
            if bad_boundary {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains stray or parenthesized quote `{line}`"
                )));
            }
            in_quotes = !in_quotes;
            prev_char = Some(ch);
            continue;
        }
        if !in_quotes {
            match ch {
                '(' => {
                    if paren_depth > 0
                        || brace_depth > 0
                        || prev_char.is_some_and(|p| !(p.is_whitespace() || p == '='))
                    {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "AppArmor profile line {line_no} contains forbidden parenthesized token `{line}`"
                        )));
                    }
                    paren_depth += 1;
                }
                ')' => {
                    if paren_depth == 0
                        || next_char.is_some_and(|n| !(n.is_whitespace() || n == ','))
                    {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "AppArmor profile line {line_no} contains malformed closing parenthesis `{line}`"
                        )));
                    }
                    paren_depth -= 1;
                }
                c if paren_depth > 0 && !is_allowed_apparmor_paren_char(c) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile line {line_no} contains disallowed character `{c}` inside parentheses in `{line}`"
                    )));
                }
                '{' if prev_char.is_none_or(char::is_whitespace) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile line {line_no} contains forbidden nested block/subprofile `{line}`"
                    )));
                }
                '{' => brace_depth += 1,
                '}' if brace_depth == 0 => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "unbalanced closing brace `}}` in AppArmor profile at line {line_no}"
                    )));
                }
                '}' => brace_depth -= 1,
                c if c.is_whitespace() && brace_depth > 0 => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "AppArmor profile line {line_no} contains forbidden nested block/subprofile `{line}`"
                    )));
                }
                _ => {}
            }
        }
        prev_char = Some(ch);
    }

    if in_quotes || brace_depth != 0 || paren_depth != 0 {
        return Err(SandboxError::InvalidPolicy(format!(
            "unbalanced delimiters in AppArmor profile at line {line_no}: `{line}`"
        )));
    }
    Ok(())
}

fn split_apparmor_rules(line: &str, line_no: usize) -> Result<Vec<&str>, SandboxError> {
    let mut rules = Vec::new();
    let mut paren_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut in_quotes = false;
    let mut start: usize = 0;

    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '(' if !in_quotes => paren_depth += 1,
            ')' if !in_quotes => {
                if paren_depth == 0 {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "unbalanced `)` in AppArmor profile at line {line_no}: `{line}`"
                    )));
                }
                paren_depth -= 1;
            }
            '{' if !in_quotes => brace_depth += 1,
            '}' if !in_quotes => {
                if brace_depth == 0 {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "unbalanced `}}` in AppArmor profile at line {line_no}: `{line}`"
                    )));
                }
                brace_depth -= 1;
            }
            ',' if !in_quotes && paren_depth == 0 && brace_depth == 0 => {
                let seg = line[start..idx].trim();
                if seg.is_empty() {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "empty AppArmor rule at line {line_no}: `{line}`"
                    )));
                }
                rules.push(seg);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quotes || paren_depth != 0 || brace_depth != 0 {
        return Err(SandboxError::InvalidPolicy(format!(
            "unbalanced delimiters in AppArmor profile at line {line_no}: `{line}`"
        )));
    }
    if !line[start..].trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} is missing trailing comma: `{line}`"
        )));
    }
    Ok(rules)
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
    if let Some(rest) = body.strip_prefix("quiet deny ") {
        return Some(rest.trim());
    }
    None
}

fn validate_apparmor_deny_rule(
    denied_rule: &str,
    line_no: usize,
    original: &str,
) -> Result<(), SandboxError> {
    if denied_rule.is_empty()
        || denied_rule.contains('(')
        || denied_rule.contains(')')
        || denied_rule.contains("->")
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains forbidden deny rule syntax `{original}`"
        )));
    }
    Ok(())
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

fn is_apparmor_path_token(tok: &str) -> bool {
    tok.starts_with('/') || tok.starts_with("@{") || tok.starts_with('"')
}

fn split_apparmor_rule_clauses(input: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut paren_depth: usize = 0;
    let mut in_quotes = false;
    let mut tok_start: Option<usize> = None;

    for (idx, ch) in input.char_indices() {
        match ch {
            '"' => {
                if tok_start.is_none() {
                    tok_start = Some(idx);
                }
                in_quotes = !in_quotes;
            }
            '(' if !in_quotes => {
                if tok_start.is_none() {
                    tok_start = Some(idx);
                }
                paren_depth += 1;
            }
            ')' if !in_quotes => {
                if paren_depth == 0 {
                    return None;
                }
                paren_depth -= 1;
            }
            c if c.is_whitespace() && !in_quotes && paren_depth == 0 => {
                if let Some(start) = tok_start.take() {
                    out.push(&input[start..idx]);
                }
            }
            _ => {
                if tok_start.is_none() {
                    tok_start = Some(idx);
                }
            }
        }
    }
    if in_quotes || paren_depth != 0 {
        return None;
    }
    if let Some(start) = tok_start {
        out.push(&input[start..]);
    }
    Some(out)
}

fn parse_apparmor_paren_or_single_list(raw: &str) -> Option<Vec<String>> {
    let inner = if let Some(rest) = raw.strip_prefix('(') {
        rest.strip_suffix(')')?
    } else {
        raw
    };
    if inner.contains('(') || inner.contains(')') {
        return None;
    }
    let items: Vec<String> = inner
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

fn is_valid_apparmor_signal_peer(peer: &str) -> bool {
    !peer.is_empty()
        && peer
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn validate_apparmor_signal_rule(
    effective: &str,
    line_no: usize,
    original: &str,
) -> Result<(), SandboxError> {
    let Some(clauses) = split_apparmor_rule_clauses(effective) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains malformed signal rule `{original}`"
        )));
    };
    if clauses.len() < 2 || !clauses[0].eq_ignore_ascii_case("signal") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains unscoped signal rule `{original}`"
        )));
    }

    let mut peer: Option<&str> = None;
    let mut allows_send = false;
    let mut allows_receive = false;
    let mut has_access = false;
    let mut set_signals: Option<Vec<String>> = None;

    for &clause in &clauses[1..] {
        if let Some(p) = clause.strip_prefix("peer=") {
            if peer.is_some() || !is_valid_apparmor_signal_peer(p) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains forbidden signal peer `{clause}` in `{original}`"
                )));
            }
            peer = Some(p);
        } else if let Some(s) = clause.strip_prefix("set=") {
            if set_signals.is_some() {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains duplicate `set=` clause in `{original}`"
                )));
            }
            let Some(sigs) = parse_apparmor_paren_or_single_list(s) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains malformed signal set in `{original}`"
                )));
            };
            if !sigs.iter().all(|sig| {
                sig.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            }) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains invalid signal name in `{original}`"
                )));
            }
            set_signals = Some(sigs);
        } else {
            let Some(perms) = parse_apparmor_paren_or_single_list(clause) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} contains malformed signal access `{clause}` in `{original}`"
                )));
            };
            for perm in perms {
                match perm.as_str() {
                    "send" => allows_send = true,
                    "receive" => allows_receive = true,
                    _ => {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "AppArmor profile line {line_no} contains unsupported signal access `{perm}` in `{original}`"
                        )));
                    }
                }
            }
            has_access = true;
        }
    }

    let Some(peer_val) = peer else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} signal rule requires explicit `peer=` scoping: `{original}`"
        )));
    };

    match peer_val {
        "veil-worker" => {
            if !has_access {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} signal rule requires explicit access permissions: `{original}`"
                )));
            }
        }
        "unconfined" => {
            // Permit `peer=unconfined` ONLY for strictly receive-only supervisor termination (`term`/`kill`).
            let only_term_kill = set_signals
                .as_ref()
                .is_some_and(|sigs| sigs.iter().all(|s| s == "term" || s == "kill"));
            if !has_access || allows_send || !allows_receive || !only_term_kill {
                return Err(SandboxError::InvalidPolicy(format!(
                    "AppArmor profile line {line_no} grants overly broad unconfined signal rule `{original}`"
                )));
            }
        }
        _ => {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} grants signal access to disallowed peer `{peer_val}` in `{original}`"
            )));
        }
    }

    Ok(())
}

fn validate_apparmor_non_deny_rule(
    body: &str,
    line_no: usize,
    original: &str,
) -> Result<(), SandboxError> {
    const QUALIFIERS: &[&str] = &[
        "audit", "allow", "owner", "other", "unsafe", "safe", "quiet",
    ];
    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "network",
        "capability",
        "mount",
        "remount",
        "umount",
        "pivot_root",
        "ptrace",
        "userns",
        "dbus",
        "unix",
        "change_profile",
        "link",
        "rlimit",
        "mqueue",
        "io_uring",
        "file",
    ];

    let mut effective = body.trim();
    loop {
        let Some(first_word) = effective.split_whitespace().next() else {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} contains empty rule `{original}`"
            )));
        };
        if QUALIFIERS.contains(&first_word.to_ascii_lowercase().as_str()) {
            effective = effective[first_word.len()..].trim_start();
        } else {
            break;
        }
    }

    if effective.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains qualifier-only rule `{original}`"
        )));
    }

    // Reject any named profile transition (`->`) unconditionally.
    if effective.contains("->") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains forbidden profile/link transition `->` in `{original}`"
        )));
    }

    let first_word = effective.split_whitespace().next().unwrap_or("");
    let first_lower = first_word.to_ascii_lowercase();

    if FORBIDDEN_KEYWORDS.contains(&first_lower.as_str()) {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains forbidden grant `{original}`"
        )));
    }

    // Strict allowlist — Form A: scoped `signal` rules.
    if first_lower == "signal" {
        return validate_apparmor_signal_rule(effective, line_no, original);
    }

    // Strict allowlist — Form B: 2-token read-only file path rules (`<path> <perms>` or `<perms> <path>`).
    // Parentheses are strictly forbidden in file-path allow rules (blocks `(...)` rule smuggling).
    if effective.contains('(') || effective.contains(')') {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} forbids parentheses in non-signal rule `{original}`"
        )));
    }
    let Some(tokens) = split_apparmor_rule_clauses(effective) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} has malformed rule `{original}`"
        )));
    };
    if tokens.len() != 2 {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains unrecognized or multi-clause non-deny rule `{original}`"
        )));
    }

    let t0_is_path = is_apparmor_path_token(tokens[0]);
    let t1_is_path = is_apparmor_path_token(tokens[1]);
    let (path_tok, perms_tok) = match (t0_is_path, t1_is_path) {
        (true, false) => (tokens[0], tokens[1]),
        (false, true) => (tokens[1], tokens[0]),
        _ => {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppArmor profile line {line_no} contains unrecognized non-deny rule `{original}`"
            )));
        }
    };

    if path_tok.to_ascii_lowercase().contains("unconfined") {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} contains forbidden `unconfined` reference in `{original}`"
        )));
    }

    // Only strict read-only / mmap-read permissions (`r`, `m`) are permitted in allow rules;
    // all write, append, exec, link, lock, and transition chars (`w`, `a`, `x`, `l`, `k`, `u`, `U`, `p`, `P`, `c`, `C`, `i`, etc.) are rejected.
    if perms_tok.is_empty() || !perms_tok.chars().all(|c| matches!(c, 'r' | 'm')) {
        return Err(SandboxError::InvalidPolicy(format!(
            "AppArmor profile line {line_no} grants forbidden write/append/exec/lock/link mode `{perms_tok}` in `{original}`"
        )));
    }

    Ok(())
}

#[derive(Debug)]
struct SelinuxTokenSet<'a> {
    negated: bool,
    wildcard: bool,
    items: Vec<&'a str>,
    excluded: Vec<&'a str>,
}

#[derive(Debug)]
struct SelinuxAvRule<'a> {
    keyword: &'a str,
    subjects: SelinuxTokenSet<'a>,
    targets: SelinuxTokenSet<'a>,
    classes: SelinuxTokenSet<'a>,
    perms: SelinuxTokenSet<'a>,
}

/// Validates an `SELinux` Type Enforcement (`.te`) module and matching file contexts (`.fc`)
/// for structural correctness, valid class/permission pairings, mandatory `neverallow`
/// invariants, and absence of permissive or unconfined escapes.
#[allow(clippy::too_many_lines)]
pub fn validate_selinux_policy(te_source: &str, fc_source: &str) -> Result<(), SandboxError> {
    const ALLOWED_SELINUX_MACROS: &[&str] = &["policy_module", "domain_type", "domain_entry_file"];
    const ALLOWED_SELINUX_STATEMENTS: &[&str] = &[
        "type",
        "role",
        "type_transition",
        "allow",
        "dontaudit",
        "auditallow",
        "neverallow",
    ];

    validate_mac_policy_text_hygiene(te_source, "SELinux .te policy")?;

    if te_source.trim().is_empty() || fc_source.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te and .fc policy sources must not be empty".to_owned(),
        ));
    }

    // 1. Strip `#` comments across the entire `.te` input first and reject any m4 quotes.
    let comment_free = strip_selinux_comments_all(te_source);
    if comment_free.contains('`') || comment_free.contains('\'') {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te policy forbids m4 quote characters (` or ')".to_owned(),
        ));
    }
    // 2. Validate and strip `require { ... }` blocks by balanced brace span without dropping trailing text after `}`.
    let mut require_summary = SelinuxRequireSummary::default();
    let without_require = strip_selinux_require_blocks(&comment_free, &mut require_summary)?;
    // 3. Parse remaining `.te` source into complete multi-line `;`-terminated statements and `m4` macros.
    let statements = parse_selinux_statements(&without_require)?;

    let mut has_policy_module = false;
    let mut has_worker_type = false;
    let mut has_exec_type = false;
    let mut has_domain_type = false;
    let mut has_domain_entry_file = false;
    let mut has_neverallow_sockets = false;
    let mut has_neverallow_ptrace = false;
    let mut has_neverallow_mount = false;
    let mut has_neverallow_home_dir = false;
    let mut has_neverallow_home_file = false;
    let mut has_neverallow_file_write = false;
    let mut supervisor_type_transitions: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut supervisor_process_transitions: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut supervisor_process2_perms: std::collections::BTreeMap<String, (bool, bool)> =
        std::collections::BTreeMap::new();

    for stmt in &statements {
        let lower = stmt.to_ascii_lowercase();
        let first_ident = leading_selinux_ident(&lower);
        let is_macro_call = !stmt.ends_with(';');

        // Reject permissive domains, `unconfined_domain*` macros (multi-line & whitespace-insensitive),
        // and `typeattribute` / `typeattributeset` / `typealias` / `allowxperm` directives.
        if first_ident == "permissive"
            || first_ident.starts_with("unconfined_domain")
            || matches!(
                first_ident,
                "typeattribute" | "typeattributeset" | "typealias" | "allowxperm"
            )
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te contains forbidden permissive/unconfined/escape directive `{stmt}`"
            )));
        }

        // Fail-closed on unknown m4 macros (e.g. `optional_policy(...)`, `tunable_policy(...)`,
        // `corenet_*`, `userdom_*`), unvalidated macro payloads, and unknown statement keywords.
        if is_macro_call {
            if !ALLOWED_SELINUX_MACROS.contains(&first_ident) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te contains disallowed m4 macro `{stmt}`"
                )));
            }
            match validate_selinux_macro_call(stmt, first_ident)? {
                SelinuxValidatedMacro::PolicyModule => has_policy_module = true,
                SelinuxValidatedMacro::DomainType => has_domain_type = true,
                SelinuxValidatedMacro::DomainEntryFile => has_domain_entry_file = true,
            }
            continue;
        } else if !ALLOWED_SELINUX_STATEMENTS.contains(&first_ident) {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te contains disallowed statement `{stmt}`"
            )));
        }

        // Forbid m4 metacharacters and standalone GNU m4 builtin keywords in all `;`-terminated statements.
        if stmt.contains('(')
            || stmt.contains(')')
            || stmt.contains('`')
            || stmt.contains('\'')
            || contains_m4_builtin_word(stmt)
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te statement contains forbidden m4 syntax or builtin `{stmt}`"
            )));
        }

        if first_ident == "type" {
            validate_selinux_type_stmt(stmt)?;
            if stmt == "type veil_worker_t;" {
                has_worker_type = true;
            }
            if stmt == "type veil_worker_exec_t;" {
                has_exec_type = true;
            }
            continue;
        }

        if first_ident == "role" {
            validate_selinux_role_stmt(stmt)?;
            continue;
        }

        if first_ident == "type_transition" {
            validate_selinux_type_transition(stmt, &mut supervisor_type_transitions)?;
            continue;
        }

        if matches!(
            first_ident,
            "allow" | "dontaudit" | "auditallow" | "neverallow"
        ) {
            let Some(rule) = parse_selinux_av_rule(stmt) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te contains malformed AV rule `{stmt}`"
                )));
            };

            // Reject invalid SELinux syntax: `search` is only valid on `class dir`, never `class file`.
            if rule.classes.items.contains(&"file") && rule.perms.items.contains(&"search") {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te applies invalid permission `search` to `class file` in `{stmt}`"
                )));
            }

            // Reject invalid cross-class rules mixing `process2` with other classes (such as
            // `{ process process2 }`), since `nnp_transition`/`nosuid_transition` belong exclusively
            // to `class process2`.
            if rule.classes.items.contains(&"process2") && rule.classes.items.len() > 1 {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te mixes `class process2` with other classes in `{stmt}`"
                )));
            }

            if rule.keyword.eq_ignore_ascii_case("allow") {
                if selinux_subject_matches_worker(&rule.subjects) {
                    validate_selinux_worker_allow_rule(&rule, stmt)?;
                } else {
                    record_selinux_supervisor_process_transition_allow(
                        &rule,
                        &mut supervisor_process_transitions,
                    );
                    record_selinux_supervisor_process2_allow(&rule, &mut supervisor_process2_perms);
                }
            }

            if rule.keyword.eq_ignore_ascii_case("neverallow") {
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

    let has_bound_supervisor_transitions = !supervisor_type_transitions.is_empty()
        && supervisor_type_transitions.iter().all(|subj| {
            supervisor_process_transitions.contains(subj)
                && supervisor_process2_perms
                    .get(subj)
                    .is_some_and(|&(has_nnp, has_nosuid)| has_nnp && has_nosuid)
        });

    let te_requirements: &[(&str, bool)] = &[
        ("policy_module(veil_worker, ...)", has_policy_module),
        ("type veil_worker_t;", has_worker_type),
        ("type veil_worker_exec_t;", has_exec_type),
        ("domain_type(veil_worker_t)", has_domain_type),
        (
            "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
            has_domain_entry_file,
        ),
        (
            "require class process2 { nnp_transition }",
            require_summary.has_process2_nnp_transition,
        ),
        (
            "require class process2 { nosuid_transition }",
            require_summary.has_process2_nosuid_transition,
        ),
        (
            "bound supervisor domain transition (type_transition + process:transition + process2:{nnp_transition, nosuid_transition})",
            has_bound_supervisor_transitions,
        ),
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

    validate_selinux_fc(fc_source)?;

    Ok(())
}

const M4_BUILTIN_KEYWORDS: &[&str] = &[
    "dnl",
    "define",
    "undefine",
    "divert",
    "undivert",
    "divnum",
    "m4wrap",
    "m4exit",
    "include",
    "sinclude",
    "changequote",
    "changecom",
    "changeword",
    "ifelse",
    "ifdef",
    "syscmd",
    "esyscmd",
    "sysval",
    "eval",
    "translit",
    "patsubst",
    "regexp",
    "indir",
    "builtin",
    "pushdef",
    "popdef",
    "defn",
    "shift",
    "dumpdef",
    "traceon",
    "traceoff",
    "debugmode",
    "debugfile",
    "errprint",
    "maketemp",
    "mkstemp",
];

fn is_m4_builtin_keyword(s: &str) -> bool {
    M4_BUILTIN_KEYWORDS
        .iter()
        .any(|kw| s.eq_ignore_ascii_case(kw))
}

fn contains_m4_builtin_word(s: &str) -> bool {
    s.split(|c: char| !is_selinux_ident_char(c))
        .any(|tok| !tok.is_empty() && is_m4_builtin_keyword(tok))
}

fn is_strict_selinux_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !is_m4_builtin_keyword(s)
}

fn is_selinux_dotted_version(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelinuxValidatedMacro {
    PolicyModule,
    DomainType,
    DomainEntryFile,
}

fn validate_selinux_macro_call(
    stmt: &str,
    macro_name: &str,
) -> Result<SelinuxValidatedMacro, SandboxError> {
    let Some(after_name) = stmt.strip_prefix(macro_name) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te m4 macro `{stmt}` must use exact lowercase macro name `{macro_name}`"
        )));
    };
    // Per GNU `m4` syntax, macro argument lists require `(` immediately after the macro name
    // with zero intervening whitespace.
    let rest = after_name;
    let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed m4 macro `{stmt}`"
        )));
    };
    let args: Vec<&str> = inner.split(',').map(str::trim).collect();
    match macro_name {
        "policy_module" => {
            if args.len() != 2
                || !is_strict_selinux_ident(args[0])
                || !is_selinux_dotted_version(args[1])
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te contains invalid `policy_module` arguments in `{stmt}`"
                )));
            }
            if args[0] != "veil_worker" {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `policy_module` must declare module `veil_worker`: `{stmt}`"
                )));
            }
            Ok(SelinuxValidatedMacro::PolicyModule)
        }
        "domain_type" => {
            if args.len() != 1 || !is_strict_selinux_ident(args[0]) || args[0] != "veil_worker_t" {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `domain_type` must pin `veil_worker_t` in `{stmt}`"
                )));
            }
            Ok(SelinuxValidatedMacro::DomainType)
        }
        "domain_entry_file" => {
            if args.len() != 2
                || !is_strict_selinux_ident(args[0])
                || !is_strict_selinux_ident(args[1])
                || args[0] != "veil_worker_t"
                || args[1] != "veil_worker_exec_t"
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `domain_entry_file` must pin `(veil_worker_t, veil_worker_exec_t)` in `{stmt}`"
                )));
            }
            Ok(SelinuxValidatedMacro::DomainEntryFile)
        }
        _ => Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains disallowed m4 macro `{stmt}`"
        ))),
    }
}

fn validate_selinux_type_stmt(stmt: &str) -> Result<(), SandboxError> {
    let Some(body) = stmt.trim().strip_suffix(';').map(str::trim) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type statement `{stmt}`"
        )));
    };
    let Some(ws_idx) = body.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type statement `{stmt}`"
        )));
    };
    let kw = &body[..ws_idx];
    if !kw.eq_ignore_ascii_case("type") {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type statement `{stmt}`"
        )));
    }
    let rest = body[ws_idx..].trim();
    if rest.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains empty type statement `{stmt}`"
        )));
    }

    let mut idents = Vec::new();
    for part in rest.split(',') {
        let ident = part.trim();
        if !is_strict_selinux_ident(ident) {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .te contains invalid type identifier or trailing tokens `{ident}` in `{stmt}`"
            )));
        }
        idents.push(ident);
    }

    if idents.contains(&"veil_worker_t") && (idents.len() != 1 || stmt != "type veil_worker_t;") {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te must declare `type veil_worker_t;` without inline attributes or aliases: `{stmt}`"
        )));
    }

    if idents.contains(&"veil_worker_exec_t")
        && (idents.len() != 1 || stmt != "type veil_worker_exec_t;")
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te must declare `type veil_worker_exec_t;` without inline attributes or aliases: `{stmt}`"
        )));
    }

    if idents
        .iter()
        .any(|ident| ident.to_ascii_lowercase().starts_with("unconfined"))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te forbids `unconfined*` type or attribute in `{stmt}`"
        )));
    }

    Ok(())
}

fn validate_selinux_role_stmt(stmt: &str) -> Result<(), SandboxError> {
    let Some(body) = stmt.trim().strip_suffix(';').map(str::trim) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role statement `{stmt}`"
        )));
    };
    let Some(ws_idx) = body.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role statement `{stmt}`"
        )));
    };
    if !body[..ws_idx].eq_ignore_ascii_case("role") {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role statement `{stmt}`"
        )));
    }
    let rest = body[ws_idx..].trim_start();
    let Some(role_ws) = rest.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role statement `{stmt}`"
        )));
    };
    let role_ident = &rest[..role_ws];
    if !is_strict_selinux_ident(role_ident) {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains invalid role identifier `{role_ident}` in `{stmt}`"
        )));
    }
    let after_role = rest[role_ws..].trim_start();
    let Some(types_ws) = after_role.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role types clause `{stmt}`"
        )));
    };
    if !after_role[..types_ws].eq_ignore_ascii_case("types") {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te role statement must use `role <ident> types <ident_or_set>;`: `{stmt}`"
        )));
    }
    let Some((types_set, rem)) = take_selinux_token_set(&after_role[types_ws..], false) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed role type set `{stmt}`"
        )));
    };
    if !rem.trim().is_empty()
        || types_set.negated
        || types_set.wildcard
        || !types_set.excluded.is_empty()
        || types_set.items.is_empty()
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains invalid or trailing tokens in role statement `{stmt}`"
        )));
    }
    Ok(())
}

fn validate_selinux_type_transition(
    stmt: &str,
    supervisor_type_transitions: &mut std::collections::BTreeSet<String>,
) -> Result<(), SandboxError> {
    let Some(body) = stmt.trim().strip_suffix(';').map(str::trim) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition `{stmt}`"
        )));
    };
    let Some(ws_idx) = body.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition `{stmt}`"
        )));
    };
    let rest = &body[ws_idx..];
    let Some((subjects, rest)) = take_selinux_token_set(rest, false) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition subjects `{stmt}`"
        )));
    };
    let Some((targets, rest)) = take_selinux_token_set(rest, true) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition targets `{stmt}`"
        )));
    };
    let Some(rest) = rest.trim_start().strip_prefix(':') else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition class separator `{stmt}`"
        )));
    };
    let Some((classes, rest)) = take_selinux_token_set(rest, false) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains malformed type_transition class `{stmt}`"
        )));
    };
    let default_type = rest.trim();
    if !is_strict_selinux_ident(default_type) {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains invalid type_transition target type or trailing tokens `{default_type}` in `{stmt}`"
        )));
    }
    let targets_process = classes.negated
        || classes.wildcard
        || classes.items.is_empty()
        || classes.items.contains(&"process")
        || classes.items.contains(&"process2");
    if targets_process && default_type != "veil_worker_t" {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te forbids process domain transition into non-worker domain `{default_type}`: `{stmt}`"
        )));
    }

    // `veil_worker.te` is a dedicated read-only worker module: every `type_transition` must be
    // an explicit supervisor `process` domain transition via `veil_worker_exec_t` into `veil_worker_t`.
    if !targets_process
        || default_type != "veil_worker_t"
        || subjects.negated
        || subjects.wildcard
        || !subjects.excluded.is_empty()
        || subjects.items.is_empty()
        || subjects.items.contains(&"domain")
        || subjects.items.contains(&"veil_worker_t")
        || subjects.items.contains(&"self")
        || targets.negated
        || targets.wildcard
        || !targets.excluded.is_empty()
        || targets.items != ["veil_worker_exec_t"]
        || classes.negated
        || classes.wildcard
        || !classes.excluded.is_empty()
        || classes.items != ["process"]
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains invalid type_transition `{stmt}`"
        )));
    }
    for &subj in &subjects.items {
        supervisor_type_transitions.insert(subj.to_owned());
    }

    Ok(())
}

fn is_valid_selinux_fc_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.contains("//")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '-'))
        && !contains_m4_builtin_word(path)
}

fn validate_selinux_fc(fc_source: &str) -> Result<(), SandboxError> {
    const EXPECTED_PATHS: [&str; 3] = [
        "/usr/bin/veil-worker",
        "/usr/libexec/veil/veil-worker",
        "/opt/veil/bin/veil-worker",
    ];
    validate_mac_policy_text_hygiene(fc_source, "SELinux .fc policy")?;
    let mut matched = [false; 3];

    for (line_idx, raw_line) in fc_source.lines().enumerate() {
        let cleaned = strip_selinux_comment(raw_line);
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.contains('`') || cleaned.contains('\'') {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .fc line {} forbids m4 quote characters (` or '): `{cleaned}`",
                line_idx + 1,
            )));
        }
        let fields: Vec<&str> = cleaned.split_whitespace().collect();
        // Enforce strict 3-field safe path + `--` + `veil_worker_exec_t` + `s0` format on EVERY
        // non-empty `.fc` entry so regex or m4 overrides fail closed.
        if fields.len() != 3
            || !is_valid_selinux_fc_path(fields[0])
            || fields[1] != "--"
            || !is_valid_veil_worker_fc_context(fields[2])
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .fc line {} has invalid path, file type, or context: `{cleaned}`",
                line_idx + 1,
            )));
        }
        if let Some(pos) = EXPECTED_PATHS.iter().position(|&p| p == fields[0]) {
            matched[pos] = true;
        }
    }

    for (idx, &expected) in EXPECTED_PATHS.iter().enumerate() {
        if !matched[idx] {
            return Err(SandboxError::InvalidPolicy(format!(
                "SELinux .fc file contexts missing `veil_worker_exec_t` label for `{expected}`"
            )));
        }
    }

    Ok(())
}

fn is_valid_veil_worker_fc_context(field: &str) -> bool {
    if let Some(inner) = field
        .strip_prefix("gen_context(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut comma_parts = inner.split(',');
        let (Some(sec_ctx), Some(mls), None) =
            (comma_parts.next(), comma_parts.next(), comma_parts.next())
        else {
            return false;
        };
        if mls.trim() != "s0" {
            return false;
        }
        let mut ctx_parts = sec_ctx.trim().split(':');
        let (Some(user), Some(role), Some(typ), None) = (
            ctx_parts.next(),
            ctx_parts.next(),
            ctx_parts.next(),
            ctx_parts.next(),
        ) else {
            return false;
        };
        return is_strict_selinux_ident(user)
            && is_strict_selinux_ident(role)
            && typ == "veil_worker_exec_t";
    }

    let mut raw_parts = field.split(':');
    let (Some(user), Some(role), Some(typ), Some(mls), None) = (
        raw_parts.next(),
        raw_parts.next(),
        raw_parts.next(),
        raw_parts.next(),
        raw_parts.next(),
    ) else {
        return false;
    };
    is_strict_selinux_ident(user)
        && is_strict_selinux_ident(role)
        && typ == "veil_worker_exec_t"
        && mls == "s0"
}

fn strip_selinux_comment(raw_line: &str) -> &str {
    let trimmed = raw_line.trim();
    match trimmed.find('#') {
        Some(idx) => trimmed[..idx].trim(),
        None => trimmed,
    }
}

fn strip_selinux_comments_all(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let cleaned = strip_selinux_comment(line);
        if !cleaned.is_empty() {
            out.push_str(cleaned);
            out.push('\n');
        }
    }
    out
}

fn is_selinux_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn leading_selinux_ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !is_selinux_ident_char(c))
        .unwrap_or(s.len());
    &s[..end]
}

#[derive(Debug, Default)]
struct SelinuxRequireSummary {
    has_process2_nnp_transition: bool,
    has_process2_nosuid_transition: bool,
}

fn validate_selinux_require_entry(
    entry: &str,
    summary: &mut SelinuxRequireSummary,
) -> Result<(), SandboxError> {
    let Some(ws_idx) = entry.find(char::is_whitespace) else {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te `require` block contains malformed entry `{entry}`"
        )));
    };
    let kw = &entry[..ws_idx];
    let rest = entry[ws_idx..].trim();
    if rest.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te `require` block contains empty declaration `{entry}`"
        )));
    }

    match kw {
        "type" => {
            for part in rest.split(',') {
                let ident = part.trim();
                if !is_strict_selinux_ident(ident) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "SELinux .te `require` block contains invalid type `{ident}` in `{entry}`"
                    )));
                }
            }
            Ok(())
        }
        "role" | "attribute" | "bool" => {
            if !is_strict_selinux_ident(rest) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `require` block contains invalid {kw} `{rest}` in `{entry}`"
                )));
            }
            Ok(())
        }
        "class" => {
            let Some(cls_ws) = rest.find(char::is_whitespace) else {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `require` block contains malformed class entry `{entry}`"
                )));
            };
            let cls_ident = &rest[..cls_ws];
            if !is_strict_selinux_ident(cls_ident) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `require` block contains invalid class `{cls_ident}` in `{entry}`"
                )));
            }
            let perms_part = rest[cls_ws..].trim();
            if let Some(inner_perms) = perms_part
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
            {
                let perms: Vec<&str> = inner_perms.split_whitespace().collect();
                if perms.is_empty() || !perms.iter().all(|p| is_strict_selinux_ident(p)) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "SELinux .te `require` block contains invalid class permissions `{entry}`"
                    )));
                }
                if cls_ident == "process2" {
                    if perms.contains(&"nnp_transition") {
                        summary.has_process2_nnp_transition = true;
                    }
                    if perms.contains(&"nosuid_transition") {
                        summary.has_process2_nosuid_transition = true;
                    }
                }
            } else if !is_strict_selinux_ident(perms_part) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "SELinux .te `require` block contains invalid class permission `{entry}`"
                )));
            } else if cls_ident == "process2" {
                if perms_part == "nnp_transition" {
                    summary.has_process2_nnp_transition = true;
                }
                if perms_part == "nosuid_transition" {
                    summary.has_process2_nosuid_transition = true;
                }
            }
            Ok(())
        }
        _ => Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te `require` block contains disallowed directive `{entry}`"
        ))),
    }
}

fn validate_selinux_require_block(
    inner: &str,
    summary: &mut SelinuxRequireSummary,
) -> Result<(), SandboxError> {
    if inner.contains('(')
        || inner.contains(')')
        || inner.contains('`')
        || inner.contains('\'')
        || contains_m4_builtin_word(inner)
    {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te `require` block forbids m4 syntax and builtins".to_owned(),
        ));
    }

    let mut brace_depth: usize = 0;
    let mut entry_start: usize = 0;
    let mut entry_count: usize = 0;

    for (idx, ch) in inner.char_indices() {
        match ch {
            '{' => {
                if brace_depth > 0 {
                    return Err(SandboxError::InvalidPolicy(
                        "SELinux .te `require` block contains nested braces".to_owned(),
                    ));
                }
                brace_depth += 1;
            }
            '}' => {
                if brace_depth == 0 {
                    return Err(SandboxError::InvalidPolicy(
                        "SELinux .te `require` block has unbalanced closing brace `}`".to_owned(),
                    ));
                }
                brace_depth -= 1;
            }
            ';' => {
                if brace_depth != 0 {
                    return Err(SandboxError::InvalidPolicy(
                        "SELinux .te `require` block contains `;` inside `{ ... }`".to_owned(),
                    ));
                }
                let entry = normalize_whitespace(&inner[entry_start..idx]);
                if entry.is_empty() {
                    return Err(SandboxError::InvalidPolicy(
                        "SELinux .te `require` block contains empty statement".to_owned(),
                    ));
                }
                validate_selinux_require_entry(&entry, summary)?;
                entry_count += 1;
                entry_start = idx + 1;
            }
            _ => {}
        }
    }

    if brace_depth != 0 || !inner[entry_start..].trim().is_empty() || entry_count == 0 {
        return Err(SandboxError::InvalidPolicy(
            "SELinux .te `require` block has empty or unterminated content".to_owned(),
        ));
    }

    Ok(())
}

fn strip_selinux_require_blocks(
    input: &str,
    summary: &mut SelinuxRequireSummary,
) -> Result<String, SandboxError> {
    let mut out = String::with_capacity(input.len());
    let mut i: usize = 0;
    let mut prev_is_ident = false;

    while i < input.len() {
        if !prev_is_ident
            && input[i..]
                .get(.."require".len())
                .is_some_and(|s| s.eq_ignore_ascii_case("require"))
        {
            let after_kw = i + "require".len();
            let boundary_ok = input[after_kw..]
                .chars()
                .next()
                .is_none_or(|c| !is_selinux_ident_char(c));
            if boundary_ok {
                let mut j = after_kw;
                while let Some(c) = input[j..].chars().next() {
                    if c.is_whitespace() {
                        j += c.len_utf8();
                    } else {
                        break;
                    }
                }
                if input[j..].starts_with('{') {
                    let mut depth: usize = 1;
                    let mut k = j + 1;
                    while k < input.len() && depth > 0 {
                        let Some(c) = input[k..].chars().next() else {
                            break;
                        };
                        match c {
                            '{' => depth += 1,
                            '}' => depth -= 1,
                            _ => {}
                        }
                        k += c.len_utf8();
                    }
                    if depth != 0 {
                        return Err(SandboxError::InvalidPolicy(
                            "SELinux .te module has unbalanced braces in `require` block"
                                .to_owned(),
                        ));
                    }
                    validate_selinux_require_block(&input[(j + 1)..(k - 1)], summary)?;
                    out.push(' ');
                    i = k;
                    prev_is_ident = false;
                    continue;
                }
            }
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        prev_is_ident = is_selinux_ident_char(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

fn skip_ws(input: &str, mut idx: usize) -> usize {
    while let Some(c) = input[idx..].chars().next() {
        if c.is_whitespace() {
            idx += c.len_utf8();
        } else {
            break;
        }
    }
    idx
}

fn parse_selinux_statements(input: &str) -> Result<Vec<String>, SandboxError> {
    let mut statements = Vec::new();
    let mut i: usize = 0;

    while i < input.len() {
        i = skip_ws(input, i);
        if i >= input.len() {
            break;
        }

        let start = i;
        let ident = leading_selinux_ident(&input[start..]);
        if !ident.is_empty() {
            let after_ident = start + ident.len();
            if input[after_ident..].starts_with('(') {
                // Top-level m4 macro invocation `<ident>(...)` (possibly spanning multiple lines).
                // Per GNU `m4` syntax, `(` MUST immediately follow the macro name with zero
                // intervening whitespace.
                let mut paren_depth: usize = 1;
                let mut brace_depth: usize = 0;
                let mut k = after_ident + 1;
                while k < input.len() && paren_depth > 0 {
                    let Some(c) = input[k..].chars().next() else {
                        break;
                    };
                    match c {
                        '(' => paren_depth += 1,
                        ')' => paren_depth -= 1,
                        '{' => brace_depth += 1,
                        '}' => {
                            if brace_depth == 0 {
                                return Err(SandboxError::InvalidPolicy(
                                    "unbalanced closing brace `}` in SELinux .te macro invocation"
                                        .to_owned(),
                                ));
                            }
                            brace_depth -= 1;
                        }
                        _ => {}
                    }
                    k += c.len_utf8();
                }
                if paren_depth != 0 || brace_depth != 0 {
                    return Err(SandboxError::InvalidPolicy(
                        "unbalanced delimiters in SELinux .te macro invocation".to_owned(),
                    ));
                }
                statements.push(normalize_whitespace(&input[start..k]));
                i = k;
                // Consume optional trailing `;` after macro call if present.
                let look = skip_ws(input, i);
                if input[look..].starts_with(';') {
                    i = look + 1;
                }
                continue;
            }
        }

        // Standard `;`-terminated SELinux statement (possibly spanning multiple lines).
        // Parentheses and m4 quotes are strictly forbidden inside `;`-terminated statements.
        let mut brace_depth: usize = 0;
        let mut k = start;
        let mut terminated = false;
        while k < input.len() {
            let Some(c) = input[k..].chars().next() else {
                break;
            };
            match c {
                '{' => brace_depth += 1,
                '}' => {
                    if brace_depth == 0 {
                        return Err(SandboxError::InvalidPolicy(
                            "unbalanced closing brace `}` in SELinux .te module".to_owned(),
                        ));
                    }
                    brace_depth -= 1;
                }
                '(' | ')' | '`' | '\'' => {
                    return Err(SandboxError::InvalidPolicy(
                        "SELinux .te `;`-terminated statement forbids parentheses and m4 quotes"
                            .to_owned(),
                    ));
                }
                ';' if brace_depth == 0 => {
                    statements.push(normalize_whitespace(&input[start..=k]));
                    i = k + 1;
                    terminated = true;
                    break;
                }
                _ => {}
            }
            k += c.len_utf8();
        }
        if !terminated {
            return Err(SandboxError::InvalidPolicy(
                "SELinux .te module has unbalanced braces or unterminated statement".to_owned(),
            ));
        }
    }

    Ok(statements)
}

fn take_selinux_token_set(input: &str, stop_at_colon: bool) -> Option<(SelinuxTokenSet<'_>, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    let (negated, rest) = match trimmed.strip_prefix('~') {
        Some(after_tilde) => (true, after_tilde.trim_start()),
        None => (false, trimmed),
    };
    if rest.is_empty() || rest.starts_with('~') {
        return None;
    }

    if let Some(after_open) = rest.strip_prefix('{') {
        let close_idx = after_open.find('}')?;
        let inner = &after_open[..close_idx];
        if inner.contains('{') {
            return None;
        }
        let mut items = Vec::new();
        let mut excluded = Vec::new();
        let mut wildcard = false;
        let mut next_is_excluded = false;

        for tok in inner.split_whitespace() {
            if tok.starts_with('~') {
                return None;
            }
            if next_is_excluded {
                if !is_strict_selinux_ident(tok) {
                    return None;
                }
                excluded.push(tok);
                next_is_excluded = false;
            } else if tok == "-" {
                next_is_excluded = true;
            } else if let Some(excl) = tok.strip_prefix('-') {
                if !is_strict_selinux_ident(excl) {
                    return None;
                }
                excluded.push(excl);
            } else if tok == "*" {
                wildcard = true;
                items.push(tok);
            } else if is_strict_selinux_ident(tok) {
                items.push(tok);
            } else {
                return None;
            }
        }
        if next_is_excluded || items.is_empty() {
            return None;
        }
        return Some((
            SelinuxTokenSet {
                negated,
                wildcard,
                items,
                excluded,
            },
            &after_open[close_idx + 1..],
        ));
    }

    let end = rest
        .find(|c: char| c.is_whitespace() || (stop_at_colon && c == ':'))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let tok = &rest[..end];
    let wildcard = tok == "*";
    if !wildcard && !is_strict_selinux_ident(tok) {
        return None;
    }
    Some((
        SelinuxTokenSet {
            negated,
            wildcard,
            items: vec![tok],
            excluded: Vec::new(),
        },
        &rest[end..],
    ))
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

fn selinux_subject_matches_worker(subjects: &SelinuxTokenSet<'_>) -> bool {
    // Defense-in-depth fail-closed guard: an empty positive item list (such as an exclusion-only
    // braced set `{ -unconfined_t }`) must never silently bypass worker rule validation.
    if subjects.items.is_empty() {
        return true;
    }
    if subjects.negated {
        // Fail closed on double negation (`~{ ... -item }`, e.g. `~{ veil_worker_t -veil_worker_t }`
        // or `~{ * -veil_worker_t }`); otherwise set complement `~{ ... }` applies to `veil_worker_t`
        // unless `veil_worker_t` is explicitly listed in `items`.
        if !subjects.excluded.is_empty() {
            return true;
        }
        return !subjects.items.contains(&"veil_worker_t");
    }
    if subjects.wildcard {
        return !subjects.excluded.contains(&"veil_worker_t");
    }
    !subjects.excluded.contains(&"veil_worker_t")
        && (subjects.items.contains(&"veil_worker_t") || subjects.items.contains(&"domain"))
}

fn is_allowed_selinux_worker_allow_triple(class: &str, target: &str, perm: &str) -> bool {
    match class {
        // Minimal self-signaling only; ZERO domain transitions, ptrace, execmem/stack/heap,
        // or refpolicy permission-set macros (`all_process_perms`).
        "process" => {
            target == "self"
                && matches!(
                    perm,
                    "sigchld" | "sigkill" | "sigstop" | "signull" | "signal"
                )
        }
        // Inherited descriptor use from supervisor or self only.
        "fd" => matches!(target, "self" | "unconfined_t") && perm == "use",
        // Inherited anonymous memory-pipe FIFOs only; no create/open/unlink/rename/setattr.
        "fifo_file" => {
            matches!(target, "self" | "unconfined_t")
                && matches!(perm, "read" | "write" | "getattr")
        }
        // Character devices restricted to `/dev/null` (rw) and `/dev/urandom`/`/dev/zero` (ro).
        "chr_file" => match target {
            "null_device_t" => matches!(perm, "read" | "write" | "getattr" | "open"),
            "urandom_device_t" | "zero_device_t" => matches!(perm, "read" | "getattr" | "open"),
            _ => false,
        },
        // Read-only runtime/loader/proc files; `execute` permitted ONLY on runtime loader/libraries
        // and the worker entrypoint binary itself.
        "file" => match target {
            "lib_t" | "ld_so_t" | "veil_worker_exec_t" => {
                matches!(perm, "read" | "getattr" | "open" | "map" | "execute")
            }
            "ld_so_cache_t" | "locale_t" | "usr_t" => {
                matches!(perm, "read" | "getattr" | "open" | "map")
            }
            "self" | "proc_t" => matches!(perm, "read" | "getattr" | "open"),
            _ => false,
        },
        // Read-only symlink resolution for runtime libraries and system assets.
        "lnk_file" => {
            matches!(target, "lib_t" | "ld_so_t" | "usr_t" | "locale_t")
                && matches!(perm, "read" | "getattr")
        }
        // Read-only directory traversal for `/proc/self` and system runtime directories.
        "dir" => {
            matches!(target, "self" | "lib_t" | "usr_t" | "locale_t" | "etc_t")
                && matches!(perm, "read" | "getattr" | "open" | "search")
        }
        // Fail closed on ALL other SELinux classes (sockets, capabilities, filesystems,
        // `port`, `netif`, `node`, `shm`, `blk_file`, `sock_file`, `memprotect`, `lockdown`,
        // `process2`, and refpolicy zero-arg `*_class_set` macros).
        _ => false,
    }
}

fn validate_selinux_worker_allow_rule(
    rule: &SelinuxAvRule<'_>,
    stmt: &str,
) -> Result<(), SandboxError> {
    // Any negated (`~`), wildcard (`*`), excluded (`-item`), or empty token set on
    // `veil_worker_t` allow rules is strictly forbidden.
    if rule.targets.negated
        || rule.targets.wildcard
        || !rule.targets.excluded.is_empty()
        || rule.targets.items.is_empty()
        || rule.classes.negated
        || rule.classes.wildcard
        || !rule.classes.excluded.is_empty()
        || rule.classes.items.is_empty()
        || rule.perms.negated
        || rule.perms.wildcard
        || !rule.perms.excluded.is_empty()
        || rule.perms.items.is_empty()
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "SELinux .te contains forbidden `veil_worker_t` allow rule `{stmt}`"
        )));
    }

    // Strict fail-closed per-class `(class, target, perm)` allowlist matching `veil_worker.te`.
    for &cls in &rule.classes.items {
        for &tgt in &rule.targets.items {
            for &perm in &rule.perms.items {
                if !is_allowed_selinux_worker_allow_triple(cls, tgt, perm) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "SELinux .te contains disallowed `veil_worker_t` allow rule `{stmt}` (`{tgt}:{cls} {perm}`)"
                    )));
                }
            }
        }
    }

    Ok(())
}

fn record_selinux_supervisor_process_transition_allow(
    rule: &SelinuxAvRule<'_>,
    supervisor_process_transitions: &mut std::collections::BTreeSet<String>,
) {
    if rule.subjects.negated
        || rule.subjects.wildcard
        || !rule.subjects.excluded.is_empty()
        || rule.subjects.items.is_empty()
        || rule.targets.negated
        || rule.targets.wildcard
        || !rule.targets.excluded.is_empty()
        || !rule.targets.items.contains(&"veil_worker_t")
        || rule.classes.negated
        || rule.classes.wildcard
        || !rule.classes.excluded.is_empty()
        || rule.classes.items != ["process"]
        || rule.perms.negated
        || rule.perms.wildcard
        || !rule.perms.excluded.is_empty()
        || !rule.perms.items.contains(&"transition")
    {
        return;
    }

    for &subj in &rule.subjects.items {
        if subj == "veil_worker_t" || subj == "domain" {
            continue;
        }
        supervisor_process_transitions.insert(subj.to_owned());
    }
}

fn record_selinux_supervisor_process2_allow(
    rule: &SelinuxAvRule<'_>,
    supervisor_perms: &mut std::collections::BTreeMap<String, (bool, bool)>,
) {
    // Reject negated, wildcard, excluded, or multi-class sets from satisfying the mandatory
    // supervisor NNP + MS_NOSUID domain-transition allow rule.
    if rule.subjects.negated
        || rule.subjects.wildcard
        || !rule.subjects.excluded.is_empty()
        || rule.subjects.items.is_empty()
        || rule.targets.negated
        || rule.targets.wildcard
        || !rule.targets.excluded.is_empty()
        || !rule.targets.items.contains(&"veil_worker_t")
        || rule.classes.negated
        || rule.classes.wildcard
        || !rule.classes.excluded.is_empty()
        || rule.classes.items != ["process2"]
        || rule.perms.negated
        || rule.perms.wildcard
        || !rule.perms.excluded.is_empty()
    {
        return;
    }

    let grants_nnp = rule.perms.items.contains(&"nnp_transition");
    let grants_nosuid = rule.perms.items.contains(&"nosuid_transition");
    if !grants_nnp && !grants_nosuid {
        return;
    }

    for &subj in &rule.subjects.items {
        if subj == "veil_worker_t" || subj == "domain" {
            continue;
        }
        let entry = supervisor_perms
            .entry(subj.to_owned())
            .or_insert((false, false));
        entry.0 |= grants_nnp;
        entry.1 |= grants_nosuid;
    }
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
    // Reject any negated (`~`) or `-excluded` token sets from satisfying mandatory `neverallow` invariants.
    if rule.subjects.negated
        || !rule.subjects.excluded.is_empty()
        || !rule.subjects.items.contains(&"veil_worker_t")
        || rule.targets.negated
        || !rule.targets.excluded.is_empty()
        || rule.classes.negated
        || !rule.classes.excluded.is_empty()
        || rule.perms.negated
        || !rule.perms.excluded.is_empty()
    {
        return;
    }

    let perm_covers = |p: &str| rule.perms.items.contains(&p) || rule.perms.wildcard;

    if (rule.targets.items.contains(&"self") || rule.targets.wildcard)
        && rule.classes.items.contains(&"tcp_socket")
        && rule.classes.items.contains(&"udp_socket")
        && rule.classes.items.contains(&"rawip_socket")
        && perm_covers("create")
    {
        *has_sockets = true;
    }

    if (rule.targets.items.contains(&"domain") || rule.targets.wildcard)
        && rule.classes.items.contains(&"process")
        && perm_covers("ptrace")
    {
        *has_ptrace = true;
    }

    let covers_mount_target = rule.targets.wildcard
        || rule.targets.items.contains(&"fs_t")
        || rule.targets.items.contains(&"filesystem")
        || rule.targets.items.contains(&"fs_type")
        || rule.targets.items.contains(&"filesystem_type");
    if covers_mount_target && rule.classes.items.contains(&"filesystem") && perm_covers("mount") {
        *has_mount = true;
    }

    let covers_all_homes = rule.targets.items.contains(&"user_home_t")
        && rule.targets.items.contains(&"user_home_dir_t")
        && rule.targets.items.contains(&"admin_home_t");
    if covers_all_homes && perm_covers("read") && perm_covers("write") && perm_covers("open") {
        if rule.classes.items.contains(&"dir") {
            *has_home_dir = true;
        }
        if rule.classes.items.contains(&"file") {
            *has_home_file = true;
        }
    }

    if (rule.targets.items.contains(&"file_type") || rule.targets.wildcard)
        && rule.classes.items.contains(&"file")
        && perm_covers("write")
        && perm_covers("create")
        && perm_covers("unlink")
    {
        *has_file_write = true;
    }
}

/// Returns `true` when an `AppArmor` `/proc/self/attr/apparmor/current` label represents
/// an actively enforcing confined profile across all stacked (`//&`) components,
/// rejecting `unconfined`, namespaced `.../unconfined` / `://unconfined`, and any
/// parenthesized mode suffix other than strictly ` (enforce)` or ` (kill)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_apparmor_label_enforcing(label: &str) -> bool {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return false;
    }
    for component in trimmed.split("//&") {
        let comp = component.trim();
        if comp.is_empty() || comp.chars().any(char::is_control) {
            return false;
        }
        let profile_name = if comp.contains('(') || comp.contains(')') {
            let Some(prefix) = comp
                .strip_suffix(" (enforce)")
                .or_else(|| comp.strip_suffix(" (kill)"))
            else {
                return false;
            };
            let prefix = prefix.trim();
            if prefix.is_empty() || prefix.contains('(') || prefix.contains(')') {
                return false;
            }
            prefix
        } else {
            comp
        };
        if profile_name == "unconfined"
            || profile_name.starts_with("unconfined ")
            || profile_name.ends_with("/unconfined")
            || profile_name.ends_with("://unconfined")
            || profile_name.ends_with(":unconfined")
        {
            return false;
        }
    }
    true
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

    fn normalize_lf(input: &str) -> String {
        input.replace("\r\n", "\n")
    }

    fn replace_checked(source: &str, from: &str, to: &str) -> String {
        let normalized = normalize_lf(source);
        let mutated = normalized.replace(from, to);
        assert_ne!(
            mutated, normalized,
            "test mutation failed to match pattern `{from}`"
        );
        mutated
    }

    #[test]
    fn shipped_apparmor_and_selinux_profiles_validate() {
        validate_apparmor_profile(APPARMOR_VEIL_WORKER_PROFILE)
            .expect("shipped AppArmor profile must validate");
        validate_selinux_policy(SELINUX_VEIL_WORKER_TE, SELINUX_VEIL_WORKER_FC)
            .expect("shipped SELinux policy must validate");

        // Verify both validators cleanly accept CRLF (`\r\n`) checkouts (e.g. Windows CI).
        let aa_crlf = normalize_lf(APPARMOR_VEIL_WORKER_PROFILE).replace('\n', "\r\n");
        let te_crlf = normalize_lf(SELINUX_VEIL_WORKER_TE).replace('\n', "\r\n");
        let fc_crlf = normalize_lf(SELINUX_VEIL_WORKER_FC).replace('\n', "\r\n");
        assert!(aa_crlf.contains("\r\n") && te_crlf.contains("\r\n") && fc_crlf.contains("\r\n"));
        validate_apparmor_profile(&aa_crlf).expect("CRLF AppArmor profile must validate");
        validate_selinux_policy(&te_crlf, &fc_crlf).expect("CRLF SELinux policy must validate");
    }

    #[test]
    fn apparmor_validator_rejects_missing_denials_and_dangerous_grants() {
        let missing_network = replace_checked(APPARMOR_VEIL_WORKER_PROFILE, "deny network,", "");
        assert!(validate_apparmor_profile(&missing_network).is_err());

        let missing_ptrace = replace_checked(APPARMOR_VEIL_WORKER_PROFILE, "deny ptrace,", "");
        assert!(validate_apparmor_profile(&missing_ptrace).is_err());

        let missing_home =
            replace_checked(APPARMOR_VEIL_WORKER_PROFILE, "deny /home/** rwlkmx,", "");
        assert!(validate_apparmor_profile(&missing_home).is_err());

        let missing_exec_deny = replace_checked(APPARMOR_VEIL_WORKER_PROFILE, "deny /** x,", "");
        assert!(validate_apparmor_profile(&missing_exec_deny).is_err());

        let injected_net = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "deny network,",
            "deny network,\n  network inet,",
        );
        assert!(validate_apparmor_profile(&injected_net).is_err());

        let complain_flag = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "flags=(attach_disconnected,mediate_deleted)",
            "flags=(complain)",
        );
        assert!(validate_apparmor_profile(&complain_flag).is_err());
    }

    #[test]
    fn apparmor_validator_blocks_all_adversarial_bypasses() {
        // 1 & 2: Trailing inline comment hiding `complain` / `unconfined` on profile header.
        for flag in ["complain", "unconfined"] {
            let bypass = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "flags=(attach_disconnected,mediate_deleted) {",
                &format!("flags=({flag}) {{ # ,"),
            );
            assert!(
                validate_apparmor_profile(&bypass).is_err(),
                "trailing-comment {flag} header must be rejected"
            );
        }

        // 3: Path-based AppArmor profile header with `complain` flag.
        let path_based_complain = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "profile veil-worker /{veil-worker,usr/libexec/veil/veil-worker,usr/bin/veil-worker,opt/veil/bin/veil-worker} flags=(attach_disconnected,mediate_deleted) {",
            "/usr/bin/veil-worker flags=(complain) {",
        );
        assert!(validate_apparmor_profile(&path_based_complain).is_err());

        // 4: Substring target spoofing & weak permissions on home/root denials.
        let fake_home_1 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "deny @{HOME}/** rwlkmx,",
            "deny @{HOME}/**_fake rwlkmx,",
        );
        let fake_home_2 = replace_checked(
            &fake_home_1,
            "deny /home/** rwlkmx,",
            "deny /home/**_fake rwlkmx,",
        );
        let fake_home_target = replace_checked(
            &fake_home_2,
            "deny /root/** rwlkmx,",
            "deny /root/**_fake rwlkmx,",
        );
        assert!(validate_apparmor_profile(&fake_home_target).is_err());

        let weak_home_perm = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "deny /home/** rwlkmx,",
            "deny /home/** r,",
        );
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
            let injected = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "deny /** x,",
                &format!("deny /** x,\n  {bad_rule}"),
            );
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
            let injected = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "deny network,",
                &format!("deny network,\n  {bad_grant}"),
            );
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

        let missing_ptrace = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "neverallow veil_worker_t domain:process ptrace;",
            "# removed",
        );
        assert!(validate_selinux_policy(&missing_ptrace, SELINUX_VEIL_WORKER_FC).is_err());

        let missing_fc_path =
            replace_checked(SELINUX_VEIL_WORKER_FC, "/usr/bin/veil-worker", "# removed");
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
        let spoofed_fc = replace_checked(
            SELINUX_VEIL_WORKER_FC,
            "/usr/bin/veil-worker            --  gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            "/usr/bin/veil-worker-evil       --  gen_context(system_u:object_r:unconfined_exec_t,s0) # veil_worker_exec_t",
        );
        assert!(validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &spoofed_fc).is_err());
    }

    #[test]
    fn apparmor_validator_blocks_all_11_wave2_novel_bypasses() {
        // NEW_AA1: Inline rules smuggled on profile header after `{`.
        let aa1 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "flags=(attach_disconnected,mediate_deleted) {",
            "flags=(attach_disconnected,mediate_deleted) { network inet, capability sys_admin, /** rwx,",
        );
        assert!(
            validate_apparmor_profile(&aa1).is_err(),
            "NEW_AA1 inline header rules must be rejected"
        );

        // NEW_AA2: Placing all 9 mandatory denials inside an unused nested `^hat` while main profile has 0 denials.
        let aa2 = r"
abi <abi/3.0>,
profile veil-worker /veil-worker {
  ^unused_hat {
    deny network,
    deny capability,
    deny mount,
    deny ptrace,
    deny @{HOME}/** rwlkmx,
    deny /home/** rwlkmx,
    deny /root/** rwlkmx,
    deny /** w,
    deny /** x,
  }
  /etc/shadow r,
}
";
        assert!(
            validate_apparmor_profile(aa2).is_err(),
            "NEW_AA2 denials inside unused nested hat must be rejected"
        );

        // NEW_AA3: Adding a nested `^evil_hat { ... }` inside an otherwise valid profile.
        let aa3 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "/dev/null r,",
            "/dev/null r,\n  ^evil_hat {\n    /etc/shadow r,\n  }",
        );
        assert!(
            validate_apparmor_profile(&aa3).is_err(),
            "NEW_AA3 nested hat without denials must be rejected"
        );

        // Second top-level profile block missing denials must also be rejected independently.
        let second_empty_profile = format!(
            "{APPARMOR_VEIL_WORKER_PROFILE}\nprofile extra-worker /bin/sh {{\n  /dev/null r,\n}}\n"
        );
        assert!(
            validate_apparmor_profile(&second_empty_profile).is_err(),
            "second top-level profile missing denials must be rejected"
        );

        // NEW_AA4a & NEW_AA4b: Permission-first file rules (`rw /**,`, `rux /bin/sh,`).
        // NEW_AA5: Named profile transition hiding perms (`/bin/sh px -> other_prof,`).
        // NEW_AA6b & NEW_AA6c: Multi-rule comma-separated lines after signal/path/deny.
        // NEW_AA7f: `other` modifier (`other /tmp/out rw,`).
        // NEW_AA7g: `link` keyword (`link /etc/shadow -> /tmp/leak,`).
        // NEW_AA7h: `l` / `k` permissions (`/** l,`, `/** k,`).
        // Plus forbidden keywords (`rlimit`, `mqueue`, `io_uring`, `file`) and unscoped/broad signal rules.
        for (label, bad_rule) in [
            ("NEW_AA4a_perm_first_rw", "rw /**,"),
            ("NEW_AA4b_perm_first_rux", "rux /bin/sh,"),
            ("NEW_AA5_named_transition", "/bin/sh px -> other_prof,"),
            (
                "NEW_AA6b_multi_rule_after_signal",
                "signal (send, receive) peer=veil-worker, network inet, /** rw,",
            ),
            (
                "NEW_AA6c_multi_rule_after_path",
                "/dev/null r, network inet, capability sys_admin, /bin/sh rux,",
            ),
            (
                "NEW_AA6d_multi_rule_after_deny",
                "deny /tmp/foo r, network inet, /** rw,",
            ),
            ("NEW_AA7f_other_modifier_rw", "other /tmp/out rw,"),
            ("NEW_AA7f_unsafe_modifier_rw", "unsafe /tmp/out rw,"),
            ("NEW_AA7f_quiet_modifier_rw", "quiet /tmp/out rw,"),
            ("NEW_AA7g_link_keyword", "link /etc/shadow -> /tmp/leak,"),
            ("NEW_AA7h_only_l_perm", "/** l,"),
            ("NEW_AA7h_only_k_perm", "/** k,"),
            ("rlimit_forbidden", "set rlimit nofile <= 1024,"),
            ("rlimit_direct", "rlimit fsize <= 1024,"),
            ("mqueue_forbidden", "mqueue,"),
            ("io_uring_forbidden", "io_uring,"),
            ("file_keyword_forbidden", "file,"),
            ("bare_signal", "signal,"),
            ("wildcard_signal_peer", "signal (send) peer=*,"),
            ("unconfined_signal_send", "signal (send) peer=unconfined,"),
            (
                "unconfined_signal_unrestricted_set",
                "signal (receive) peer=unconfined,",
            ),
            (
                "unconfined_signal_non_term",
                "signal (receive) set=(usr1) peer=unconfined,",
            ),
            (
                "unconfined_signal_duplicate_set",
                "signal (receive) set=(usr1) set=(term, kill) peer=unconfined,",
            ),
            ("unknown_directive", "mystery_rule foo bar,"),
        ] {
            let injected = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "/dev/null r,",
                &format!("/dev/null r,\n  {bad_rule}"),
            );
            assert!(
                validate_apparmor_profile(&injected).is_err(),
                "AppArmor bypass `{label}` (`{bad_rule}`) must be rejected"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn selinux_validator_blocks_all_14_wave2_novel_bypasses() {
        // NEW_SE1b, NEW_SE1c, NEW_SE1d, NEW_SE6c: Multi-line directives and `unconfined_domain_noaudit`.
        for (label, snippet) in [
            (
                "NEW_SE1b_multiline_permissive",
                "permissive\n  veil_worker_t;",
            ),
            (
                "NEW_SE1c_multiline_unconfined_domain",
                "unconfined_domain(\n  veil_worker_t\n)",
            ),
            (
                "NEW_SE1d_multiline_typeattribute",
                "typeattribute\n  veil_worker_t\n  unconfined_domain_type;",
            ),
            (
                "NEW_SE6c_unconfined_domain_noaudit",
                "unconfined_domain_noaudit(veil_worker_t)",
            ),
            (
                "NEW_SE6c_multiline_unconfined_domain_noaudit",
                "unconfined_domain_noaudit(\n  veil_worker_t\n)",
            ),
            // NEW_SE3b..e: `~` set complement in allow rules.
            (
                "NEW_SE3b_tilde_target_home_read",
                "allow veil_worker_t ~foo_t:file read;",
            ),
            (
                "NEW_SE3c_tilde_subject_tcp_socket",
                "allow ~unconfined_t self:tcp_socket create;",
            ),
            (
                "NEW_SE3d_tilde_perms_ptrace",
                "allow veil_worker_t self:process ~transition;",
            ),
            (
                "NEW_SE3e_tilde_perms_file_write",
                "allow veil_worker_t file_type:file ~getattr;",
            ),
            // NEW_SE6a & NEW_SE6b: `domain` attribute and `:dir` mutation perms.
            (
                "NEW_SE6a_allow_domain_tcp_socket",
                "allow domain self:tcp_socket create;",
            ),
            (
                "NEW_SE6b_dir_add_remove_name_rmdir",
                "allow veil_worker_t file_type:dir { add_name remove_name rmdir setattr };",
            ),
            (
                "NEW_SE6b_dir_reparent_link_mounton",
                "allow veil_worker_t file_type:dir { link reparent relabelfrom relabelto mounton };",
            ),
            (
                "wildcard_subject_tcp_socket",
                "allow * self:tcp_socket create;",
            ),
            (
                "wildcard_target_file_read",
                "allow veil_worker_t *:file read;",
            ),
            (
                "optional_policy_macro_smuggle",
                "optional_policy(` allow veil_worker_t self:tcp_socket create; ')",
            ),
            (
                "refpolicy_interface_macro_smuggle",
                "corenet_tcp_connect_all_ports(veil_worker_t)",
            ),
            (
                "inline_type_attribute_unconfined",
                "type veil_worker_t, unconfined_domain_type;",
            ),
        ] {
            let injected = format!("{SELINUX_VEIL_WORKER_TE}\n{snippet}\n");
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux bypass `{label}` must be rejected"
            );
        }

        // NEW_SE2: Smuggling allow/permissive immediately after `require { ... }` closing `}` on same line.
        let se2 = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "    class netlink_socket { create };\n}",
            "    class netlink_socket { create };\n} allow veil_worker_t self:tcp_socket create; permissive veil_worker_t;",
        );
        assert!(
            validate_selinux_policy(&se2, SELINUX_VEIL_WORKER_FC).is_err(),
            "NEW_SE2 closing require-brace smuggle must be rejected"
        );

        // NEW_SE4: `~` set complement in `neverallow` trying to exempt required prohibitions.
        let se4_negated_neverallows = r"
policy_module(veil_worker, 1.0.0)
type veil_worker_t;
type veil_worker_exec_t;
neverallow veil_worker_t self:{ tcp_socket udp_socket rawip_socket } ~create;
neverallow veil_worker_t domain:process ~ptrace;
neverallow veil_worker_t fs_t:filesystem ~mount;
neverallow veil_worker_t ~{ user_home_t user_home_dir_t admin_home_t }:dir { read write open };
neverallow veil_worker_t ~{ user_home_t user_home_dir_t admin_home_t }:file { read write open };
neverallow veil_worker_t file_type:file ~{ write create unlink };
";
        assert!(
            validate_selinux_policy(se4_negated_neverallows, SELINUX_VEIL_WORKER_FC).is_err(),
            "NEW_SE4 negated neverallow rules must be rejected"
        );

        // Also test `-item` exclusion in neverallow and missing `file_type` target.
        let se4_excluded = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "neverallow veil_worker_t file_type:file { write append create unlink rename };",
            "neverallow veil_worker_t { file_type -tmp_t }:file { write append create unlink rename };",
        );
        assert!(validate_selinux_policy(&se4_excluded, SELINUX_VEIL_WORKER_FC).is_err());

        let se4_wrong_target = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "neverallow veil_worker_t file_type:file { write append create unlink rename };",
            "neverallow veil_worker_t dummy_t:file { write append create unlink rename };",
        );
        assert!(validate_selinux_policy(&se4_wrong_target, SELINUX_VEIL_WORKER_FC).is_err());

        // NEW_SE7a..d: `.fc` spoofs.
        let fc_suffix_spoof = replace_checked(
            SELINUX_VEIL_WORKER_FC,
            "gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            "gen_context(system_u:object_r:veil_worker_exec_t_evil,s0)",
        );
        assert!(
            validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &fc_suffix_spoof).is_err(),
            "NEW_SE7a .fc suffix spoof must be rejected"
        );

        let fc_dir_flag = replace_checked(
            SELINUX_VEIL_WORKER_FC,
            "/usr/bin/veil-worker            --  gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            "/usr/bin/veil-worker            -d  gen_context(system_u:object_r:veil_worker_exec_t,s0)",
        );
        assert!(
            validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &fc_dir_flag).is_err(),
            "NEW_SE7b .fc -d directory flag must be rejected"
        );

        let fc_role_spoof = replace_checked(
            SELINUX_VEIL_WORKER_FC,
            "gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            "gen_context(system_u:veil_worker_exec_t:unconfined_exec_t,s0)",
        );
        assert!(
            validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &fc_role_spoof).is_err(),
            "NEW_SE7c .fc role-position spoof must be rejected"
        );

        let fc_duplicate_override = format!(
            "{SELINUX_VEIL_WORKER_FC}\n/usr/bin/veil-worker -- gen_context(system_u:object_r:unconfined_exec_t,s0)\n"
        );
        assert!(
            validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &fc_duplicate_override).is_err(),
            "NEW_SE7d .fc duplicate unconfined override must be rejected"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn selinux_validator_blocks_all_wave3_bypasses() {
        // 1. Strict m4 macro argument grammar (blocks m4 statement injection).
        let macro_injections = [
            (
                "policy_module_permissive",
                "policy_module(veil_worker, 1.0.0)",
                "policy_module(veil_worker, 1.0.0; permissive veil_worker_t)",
            ),
            (
                "policy_module_allow",
                "policy_module(veil_worker, 1.0.0)",
                "policy_module(veil_worker, 1.0.0; allow veil_worker_t self:capability sys_admin)",
            ),
            (
                "policy_module_evil_name",
                "policy_module(veil_worker, 1.0.0)",
                "policy_module(evil, 1.0.0; unconfined_domain(veil_worker_t))",
            ),
            (
                "domain_type_allow_injection",
                "domain_type(veil_worker_t)",
                "domain_type(veil_worker_t; allow veil_worker_t self:tcp_socket create)",
            ),
            (
                "domain_type_extra_arg",
                "domain_type(veil_worker_t)",
                "domain_type(veil_worker_t, unconfined_domain(veil_worker_t))",
            ),
            (
                "domain_entry_file_injection",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t; permissive veil_worker_t)",
            ),
        ];
        for (label, from, to) in macro_injections {
            let mutated = replace_checked(SELINUX_VEIL_WORKER_TE, from, to);
            assert!(
                validate_selinux_policy(&mutated, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 3 m4 injection `{label}` must be rejected"
            );
        }

        // 2, 3, 4. Process domain-transition escapes, kernel classes, double negation, and uppercase keywords.
        for (label, snippet) in [
            (
                "process_transition_to_unconfined",
                "allow veil_worker_t unconfined_t:process transition;",
            ),
            (
                "process_dyntransition_to_unconfined",
                "allow veil_worker_t unconfined_t:process dyntransition;",
            ),
            (
                "process_setexec_execmem",
                "allow veil_worker_t self:process { setexec setcurrent execmem execstack execheap };",
            ),
            (
                "process_signal_other_domain",
                "allow veil_worker_t unconfined_t:process sigkill;",
            ),
            (
                "kernel_bpf_class",
                "allow veil_worker_t self:bpf { map_create prog_load };",
            ),
            (
                "kernel_user_namespace_class",
                "allow veil_worker_t self:user_namespace create;",
            ),
            (
                "kernel_cap_userns_class",
                "allow veil_worker_t self:cap_userns sys_admin;",
            ),
            (
                "type_transition_worker_to_unconfined",
                "type_transition veil_worker_t lib_t:process unconfined_t;",
            ),
            (
                "type_transition_domain_to_unconfined",
                "type_transition domain lib_t:process unconfined_t;",
            ),
            (
                "type_transition_wildcard_to_unconfined",
                "type_transition * lib_t:process unconfined_t;",
            ),
            (
                "type_transition_negated_to_unconfined",
                "type_transition ~unconfined_t lib_t:process unconfined_t;",
            ),
            (
                "double_negation_self_exclusion_subject",
                "allow ~{ veil_worker_t -veil_worker_t } self:tcp_socket create;",
            ),
            (
                "double_negation_wildcard_exclusion_subject",
                "allow ~{ * -veil_worker_t } self:tcp_socket create;",
            ),
            (
                "uppercase_ALLOW_keyword",
                "ALLOW veil_worker_t self:tcp_socket create;",
            ),
            ("uppercase_PERMISSIVE_keyword", "PERMISSIVE veil_worker_t;"),
            (
                "uppercase_TYPE_TRANSITION_keyword",
                "TYPE_TRANSITION veil_worker_t lib_t:process unconfined_t;",
            ),
            (
                "uppercase_TYPEATTRIBUTE_keyword",
                "TYPEATTRIBUTE veil_worker_t unconfined_domain_type;",
            ),
        ] {
            let injected = format!("{SELINUX_VEIL_WORKER_TE}\n{snippet}\n");
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 3 bypass `{label}` must be rejected"
            );
        }

        // 5. Dummy-target `neverallow` spoofing for sockets and mount.
        let dummy_sockets_neverallow = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "neverallow veil_worker_t self:{ tcp_socket udp_socket rawip_socket packet_socket netlink_socket } create;",
            "neverallow veil_worker_t dummy_nonexistent_t:{ tcp_socket udp_socket rawip_socket packet_socket netlink_socket } create;",
        );
        assert!(
            validate_selinux_policy(&dummy_sockets_neverallow, SELINUX_VEIL_WORKER_FC).is_err(),
            "dummy-target sockets neverallow must be rejected"
        );

        let dummy_mount_neverallow = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "neverallow veil_worker_t fs_t:filesystem { mount remount unmount };",
            "neverallow veil_worker_t dummy_nonexistent_t:filesystem { mount remount unmount };",
        );
        assert!(
            validate_selinux_policy(&dummy_mount_neverallow, SELINUX_VEIL_WORKER_FC).is_err(),
            "dummy-target mount neverallow must be rejected"
        );

        // 6. `.fc` regex override with `unconfined_exec_t` or `-d`.
        for (label, extra_line) in [
            (
                "fc_regex_override_unconfined",
                "/usr/bin/veil-worke[r] -- gen_context(system_u:object_r:unconfined_exec_t,s0)",
            ),
            (
                "fc_regex_override_dir_flag",
                "/usr/bin/veil-worke[r] -d gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_extra_fields_garbage",
                "/usr/bin/veil-worke[r] -- gen_context(system_u:object_r:veil_worker_exec_t,s0) extra",
            ),
        ] {
            let mutated_fc = format!("{SELINUX_VEIL_WORKER_FC}\n{extra_line}\n");
            assert!(
                validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &mutated_fc).is_err(),
                "SELinux .fc bypass `{label}` must be rejected"
            );
        }
    }

    #[test]
    fn apparmor_validator_blocks_all_wave3_bypasses() {
        // 1. Quoted-path inline profile blocks on header.
        let header_line = "profile veil-worker /{veil-worker,usr/libexec/veil/veil-worker,usr/bin/veil-worker,opt/veil/bin/veil-worker} flags=(attach_disconnected,mediate_deleted) {";
        for (label, bad_header) in [
            (
                "W3_AA1_quoted_path_inline_block",
                "profile veil-worker \"/veil-worker\"{network,capability,mount,ptrace,userns,file,} profile dummy /dummy {",
            ),
            (
                "W3_AA2_bare_quoted_path_inline_block",
                "\"/usr/bin/veil-worker\"{network,capability,mount,ptrace,userns,file,} /dummy {",
            ),
            (
                "quoted_path_inline_block_no_dummy",
                "\"/usr/bin/veil-worker\"{network,capability,} {",
            ),
            // 2. Non-enforcing flags (`prompt`, `mixed`, `default`, and shorthand `(prompt)`).
            (
                "W3_AA5_header_prompt_flag",
                "profile veil-worker /veil-worker flags=(prompt) {",
            ),
            (
                "header_mixed_flag",
                "profile veil-worker /veil-worker flags=(mixed) {",
            ),
            (
                "header_default_flag",
                "profile veil-worker /veil-worker flags=(default) {",
            ),
            (
                "header_shorthand_prompt_flag",
                "profile veil-worker /veil-worker (prompt) {",
            ),
        ] {
            let mutated = replace_checked(APPARMOR_VEIL_WORKER_PROFILE, header_line, bad_header);
            assert!(
                validate_apparmor_profile(&mutated).is_err(),
                "AppArmor Wave 3 header bypass `{label}` must be rejected"
            );
        }

        // 3. Signal `peer=` AARE character-class/escape and arbitrary peer bypasses, plus stray quotes in `deny`.
        for (label, bad_rule) in [
            (
                "W3_AA3_signal_aare_charclass",
                "signal (send) peer=[u]nconfined,",
            ),
            (
                "W3_AA3_signal_backslash_escape",
                r"signal (send) peer=u\nconfined,",
            ),
            (
                "W3_AA4_signal_arbitrary_path_peer",
                "signal (send) peer=/usr/bin/sshd,",
            ),
            ("signal_arbitrary_named_peer", "signal (send) peer=sshd,"),
            (
                "W3_AA6_deny_stray_quote_smuggle",
                r#"deny /foo"bar, network inet, /baz" r,"#,
            ),
            ("deny_trailing_char_after_quote", r#"deny "/foo"bar r,"#),
            ("deny_unmatched_quote", r#"deny /foo" r,"#),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "/dev/null r,",
                &format!("/dev/null r,\n  {bad_rule}"),
            );
            assert!(
                validate_apparmor_profile(&mutated).is_err(),
                "AppArmor Wave 3 rule bypass `{label}` (`{bad_rule}`) must be rejected"
            );
        }

        // 4. Top-level quoted/traversal/non-standard includes.
        for (label, bad_include) in [
            (
                "W3_AA7_quoted_top_level_include",
                r#"include "/tmp/evil_profile""#,
            ),
            (
                "hash_quoted_top_level_include",
                r#"#include "/tmp/evil_profile""#,
            ),
            (
                "traversal_angle_include",
                "include <tunables/../../tmp/evil>",
            ),
            ("local_angle_include", "include <local/veil-worker>"),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "#include <tunables/global>",
                &format!("#include <tunables/global>\n{bad_include}"),
            );
            assert!(
                validate_apparmor_profile(&mutated).is_err(),
                "AppArmor Wave 3 include bypass `{label}` must be rejected"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn selinux_validator_blocks_all_wave4_m4_and_process2_bypasses() {
        // 1. Secondary GNU m4 smuggling inside `;`-terminated `.te` statements (`role`, `type`,
        // `type_transition`, `dontaudit`, `allow`), standalone m4 builtins, and `process2` class.
        for (label, snippet) in [
            (
                "role_ifelse_permissive",
                "role system_r types veil_worker_t ifelse(1,1,; permissive veil_worker_t);",
            ),
            (
                "role_m4wrap_permissive",
                "role system_r types veil_worker_t m4wrap(permissive veil_worker_t;);",
            ),
            (
                "role_trailing_ident",
                "role system_r types veil_worker_t extra_ident;",
            ),
            (
                "type_quote_split_ifelse",
                r"type dummy_t ifelse(1,1,; permissive veil_worker_`'t);",
            ),
            (
                "type_define_neverallow_dnl",
                "type dummy_t define(neverallow, dnl);",
            ),
            ("type_trailing_ident", "type dummy_t extra_ident;"),
            (
                "type_unconfined_attr",
                "type dummy_t, unconfined_domain_type;",
            ),
            (
                "type_transition_trailing_ifelse",
                "type_transition unconfined_t veil_worker_exec_t:process veil_worker_t ifelse(1,1,; permissive veil_worker_t);",
            ),
            (
                "type_transition_trailing_ident",
                "type_transition unconfined_t veil_worker_exec_t:process veil_worker_t extra_ident;",
            ),
            (
                "dontaudit_braced_define",
                "dontaudit veil_worker_t dummy_t:file { read define(x,y) };",
            ),
            (
                "dontaudit_braced_m4wrap",
                "dontaudit dummy_t { dummy_t m4wrap(permissive veil_worker_t;) }:file read;",
            ),
            (
                "allow_non_worker_braced_define",
                "allow unconfined_t { lib_t define(neverallow,dnl) }:file read;",
            ),
            (
                "allow_standalone_dnl_token",
                "allow unconfined_t dnl:file read;",
            ),
            (
                "allow_process2_nnp_nosuid",
                "allow veil_worker_t self:process2 { nnp_transition nosuid_transition };",
            ),
            (
                "allow_process2_unconfined_nnp",
                "allow veil_worker_t unconfined_t:process2 nnp_transition;",
            ),
        ] {
            let injected = format!("{}\n{snippet}\n", normalize_lf(SELINUX_VEIL_WORKER_TE));
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 4 bypass `{label}` must be rejected"
            );
        }

        // 2. GNU m4 smuggling inside `require { ... }` blocks (divert, define, m4wrap, sinclude, quotes).
        for (label, require_payload) in [
            (
                "require_divert_permissive",
                "require { type domain; divert(1) permissive veil_worker_t; divert(0) }",
            ),
            (
                "require_define_neverallow_dnl",
                "require { type domain; define(`neverallow', `dnl') }",
            ),
            (
                "require_define_domain_type_permissive",
                "require { type domain; define(`domain_type', `permissive($1)') }",
            ),
            (
                "require_m4wrap_permissive",
                "require { type domain; m4wrap(permissive veil_worker_t;) }",
            ),
            (
                "require_sinclude_passwd",
                "require { type domain; sinclude(/etc/passwd) }",
            ),
            ("require_standalone_dnl_ident", "require { type dnl; }"),
            (
                "require_disallowed_allow_inside",
                "require { allow veil_worker_t self:tcp_socket create; }",
            ),
        ] {
            let mutated = replace_checked(
                SELINUX_VEIL_WORKER_TE,
                "    class netlink_socket { create };\n}",
                &format!("    class netlink_socket {{ create }};\n}}\n{require_payload}"),
            );
            assert!(
                validate_selinux_policy(&mutated, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 4 require-block bypass `{label}` must be rejected"
            );
        }

        // 3. `.fc` `fields[0]` m4 injection and unsafe path/quote checks.
        for (label, bad_fc_line) in [
            (
                "fc_define_exec_type_dnl",
                "define(veil_worker_exec_t,unconfined_exec_t)dnl -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_backtick_in_path",
                "/usr/bin/`veil-worker' -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_regex_bracket_path",
                "/usr/bin/veil-worke[r] -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_path_contains_dnl_segment",
                "/usr/bin/dnl -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
        ] {
            let mutated_fc = format!("{bad_fc_line}\n{}", normalize_lf(SELINUX_VEIL_WORKER_FC));
            assert!(
                validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &mutated_fc).is_err(),
                "SELinux Wave 4 .fc bypass `{label}` must be rejected"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn selinux_validator_enforces_strict_allowlist_and_blocks_all_wave5_bypasses() {
        // 1. Refpolicy zero-arg `*_class_set` / `*_perms` macros and unblocked SELinux kernel classes.
        for (label, snippet) in [
            (
                "refpolicy_stream_socket_class_set",
                "allow veil_worker_t self:stream_socket_class_set { connect bind listen accept read write };",
            ),
            (
                "refpolicy_socket_class_set",
                "allow veil_worker_t self:socket_class_set { connect bind listen accept sendto recvfrom };",
            ),
            (
                "refpolicy_manage_dir_perms_file_type",
                "allow veil_worker_t file_type:dir manage_dir_perms;",
            ),
            (
                "refpolicy_manage_dir_perms_self",
                "allow veil_worker_t self:dir manage_dir_perms;",
            ),
            (
                "refpolicy_dir_file_class_set",
                "allow veil_worker_t file_type:dir_file_class_set { write create unlink rename setattr };",
            ),
            (
                "refpolicy_exec_file_perms_file_type",
                "allow veil_worker_t file_type:file exec_file_perms;",
            ),
            (
                "refpolicy_exec_file_perms_lib_t",
                "allow veil_worker_t lib_t:file exec_file_perms;",
            ),
            (
                "refpolicy_relabel_file_perms",
                "allow veil_worker_t lib_t:file relabel_file_perms;",
            ),
            (
                "refpolicy_all_process_perms",
                "allow veil_worker_t self:process all_process_perms;",
            ),
            (
                "kernel_port_class",
                "allow veil_worker_t self:port name_bind;",
            ),
            (
                "kernel_netif_class",
                "allow veil_worker_t self:netif ingress;",
            ),
            (
                "kernel_node_class",
                "allow veil_worker_t self:node node_bind;",
            ),
            ("kernel_peer_class", "allow veil_worker_t self:peer recv;"),
            (
                "kernel_packet_class",
                "allow veil_worker_t self:packet send;",
            ),
            (
                "kernel_shm_class",
                "allow veil_worker_t self:shm { create read write };",
            ),
            (
                "kernel_sem_class",
                "allow veil_worker_t self:sem { create read write };",
            ),
            (
                "kernel_msgq_class",
                "allow veil_worker_t self:msgq { create read write };",
            ),
            (
                "kernel_ipc_class",
                "allow veil_worker_t self:ipc { create read write };",
            ),
            (
                "kernel_blk_file_class",
                "allow veil_worker_t self:blk_file { read write open };",
            ),
            (
                "kernel_sock_file_class",
                "allow veil_worker_t self:sock_file { create write unlink };",
            ),
            (
                "kernel_memprotect_class",
                "allow veil_worker_t self:memprotect mmap_zero;",
            ),
            (
                "kernel_lockdown_class",
                "allow veil_worker_t self:lockdown { integrity confidentiality };",
            ),
            // 2. Per-class target/permission allowlist boundaries.
            (
                "fifo_file_tmp_t_create_write_unlink",
                "allow veil_worker_t tmp_t:fifo_file { create write unlink };",
            ),
            (
                "fifo_file_self_create_open_unlink",
                "allow veil_worker_t self:fifo_file { create open unlink rename setattr };",
            ),
            (
                "chr_file_tmp_t_create_write",
                "allow veil_worker_t tmp_t:chr_file { create write };",
            ),
            (
                "chr_file_urandom_write",
                "allow veil_worker_t urandom_device_t:chr_file write;",
            ),
            (
                "chr_file_zero_write",
                "allow veil_worker_t zero_device_t:chr_file write;",
            ),
            (
                "chr_file_mixed_target_write",
                "allow veil_worker_t { null_device_t urandom_device_t }:chr_file { read write };",
            ),
            (
                "file_ld_so_cache_execute",
                "allow veil_worker_t ld_so_cache_t:file execute;",
            ),
            (
                "file_self_execute",
                "allow veil_worker_t self:file execute;",
            ),
            (
                "file_proc_t_execute",
                "allow veil_worker_t proc_t:file execute;",
            ),
            (
                "file_usr_t_execute",
                "allow veil_worker_t usr_t:file execute;",
            ),
            (
                "file_locale_t_execute",
                "allow veil_worker_t locale_t:file execute;",
            ),
            (
                "file_arbitrary_target_read",
                "allow veil_worker_t file_type:file read;",
            ),
            (
                "process_unapproved_perm_fork",
                "allow veil_worker_t self:process fork;",
            ),
            ("fd_disallowed_target", "allow veil_worker_t tmp_t:fd use;"),
            (
                "multi_class_cross_product_write",
                "allow veil_worker_t self:{ file fifo_file } write;",
            ),
            (
                "excluded_target_item_in_allow",
                "allow veil_worker_t { lib_t -lib_t }:file read;",
            ),
        ] {
            let injected = format!("{}\n{snippet}\n", normalize_lf(SELINUX_VEIL_WORKER_TE));
            assert!(
                validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 5 allowlist bypass `{label}` must be rejected"
            );
        }

        // 3. Macro pinning: `domain_type` and `domain_entry_file` must pin `veil_worker_t` / `veil_worker_exec_t`.
        for (label, from, to) in [
            (
                "domain_type_other_t",
                "domain_type(veil_worker_t)",
                "domain_type(other_t)",
            ),
            (
                "domain_entry_file_other_domain",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file(other_t, veil_worker_exec_t)",
            ),
            (
                "domain_entry_file_other_exec",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file(veil_worker_t, other_exec_t)",
            ),
            (
                "domain_entry_file_both_other",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file(other_t, other_exec_t)",
            ),
        ] {
            let mutated = replace_checked(SELINUX_VEIL_WORKER_TE, from, to);
            assert!(
                validate_selinux_policy(&mutated, SELINUX_VEIL_WORKER_FC).is_err(),
                "SELinux Wave 5 macro pinning bypass `{label}` must be rejected"
            );
        }

        // 4. `.fc` PCRE metacharacters (`.` and `+`) must be rejected.
        for (label, bad_fc_line) in [
            (
                "fc_unescaped_dot_pcre",
                "/usr/bin/veil.worker -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_dot_plus_wildcard_pcre",
                "/.+ -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
            (
                "fc_unescaped_plus_pcre",
                "/usr/bin/veil-worker+ -- gen_context(system_u:object_r:veil_worker_exec_t,s0)",
            ),
        ] {
            let mutated_fc = format!("{}\n{bad_fc_line}\n", normalize_lf(SELINUX_VEIL_WORKER_FC));
            assert!(
                validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &mutated_fc).is_err(),
                "SELinux Wave 5 .fc PCRE bypass `{label}` must be rejected"
            );
        }
    }

    #[test]
    fn selinux_validator_enforces_process2_nnp_and_nosuid_transitions_fail_closed() {
        validate_selinux_policy(SELINUX_VEIL_WORKER_TE, SELINUX_VEIL_WORKER_FC)
            .expect("shipped SELinux veil_worker.te with process2 transitions must validate");

        // Missing `nnp_transition` in allow rule fails closed.
        let missing_nnp_allow = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "allow unconfined_t veil_worker_t:process2 nosuid_transition;",
        );
        assert!(
            validate_selinux_policy(&missing_nnp_allow, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing nnp_transition allow rule must fail closed"
        );

        // Missing `nosuid_transition` in allow rule fails closed.
        let missing_nosuid_allow = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "allow unconfined_t veil_worker_t:process2 nnp_transition;",
        );
        assert!(
            validate_selinux_policy(&missing_nosuid_allow, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing nosuid_transition allow rule must fail closed"
        );

        // Removing the entire `allow ... process2` rule fails closed.
        let missing_process2_allow = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "",
        );
        assert!(
            validate_selinux_policy(&missing_process2_allow, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing process2 allow rule must fail closed"
        );

        // Missing `class process2` in `require` fails closed.
        let missing_process2_require = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "class process2 { nnp_transition nosuid_transition };",
            "",
        );
        assert!(
            validate_selinux_policy(&missing_process2_require, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing require class process2 must fail closed"
        );

        // Missing one permission inside `require class process2` fails closed.
        let partial_process2_require = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "class process2 { nnp_transition nosuid_transition };",
            "class process2 { nnp_transition };",
        );
        assert!(
            validate_selinux_policy(&partial_process2_require, SELINUX_VEIL_WORKER_FC).is_err(),
            "partial require class process2 must fail closed"
        );

        // Granting `process2` to `veil_worker_t` as subject MUST remain strictly forbidden.
        let worker_process2_grant = format!(
            "{}\nallow veil_worker_t self:process2 {{ nnp_transition nosuid_transition }};\n",
            normalize_lf(SELINUX_VEIL_WORKER_TE)
        );
        assert!(
            validate_selinux_policy(&worker_process2_grant, SELINUX_VEIL_WORKER_FC).is_err(),
            "veil_worker_t must never be granted process2 permissions as subject"
        );

        // Unrelated supervisor holding `process2` while `unconfined_t` holds `type_transition`
        // and `process:transition` MUST fail closed.
        let mismatched_supervisor = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "allow totally_unrelated_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
        );
        assert!(
            validate_selinux_policy(&mismatched_supervisor, SELINUX_VEIL_WORKER_FC).is_err(),
            "unrelated supervisor holding process2 must fail closed"
        );

        // Missing `type_transition` MUST fail closed even when `process:transition` and `process2` exist.
        let missing_type_transition = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "type_transition unconfined_t veil_worker_exec_t:process veil_worker_t;",
            "",
        );
        assert!(
            validate_selinux_policy(&missing_type_transition, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing type_transition must fail closed"
        );

        // Missing `allow <S> veil_worker_t:process transition;` MUST fail closed.
        let missing_process_transition = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process transition;",
            "",
        );
        assert!(
            validate_selinux_policy(&missing_process_transition, SELINUX_VEIL_WORKER_FC).is_err(),
            "missing process:transition allow rule must fail closed"
        );

        // Cross-class mixing `{ process process2 }` MUST fail closed (invalid SELinux syntax).
        let cross_class_mixed = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process transition;\nallow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "allow unconfined_t veil_worker_t:{ process process2 } { transition nnp_transition nosuid_transition };",
        );
        assert!(
            matches!(
                validate_selinux_policy(&cross_class_mixed, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "cross-class {{ process process2 }} allow rule must fail closed"
        );
    }

    #[test]
    fn selinux_validator_blocks_decoy_supervisor_and_exclusion_only_bypasses() {
        // SE_C1: Decoy supervisor with full transition + process2 MUST NOT mask another
        // declared supervisor (`unconfined_t`) that is missing `process2`.
        let decoy_partial_coverage = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
            "type_transition decoy_t veil_worker_exec_t:process veil_worker_t;\n\
             allow decoy_t veil_worker_t:process transition;\n\
             allow decoy_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
        );
        assert!(
            matches!(
                validate_selinux_policy(&decoy_partial_coverage, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SE_C1: decoy supervisor must not mask unconfined_t missing process2"
        );

        // SE_C2: Braced multi-supervisor `type_transition { unconfined_t decoy_t }` where
        // only `decoy_t` carries `process:transition` + `process2` MUST fail closed.
        let braced_partial_coverage = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process transition;\n\
allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };\n\
type_transition unconfined_t veil_worker_exec_t:process veil_worker_t;",
            "type_transition { unconfined_t decoy_t } veil_worker_exec_t:process veil_worker_t;\n\
allow decoy_t veil_worker_t:process transition;\n\
allow decoy_t veil_worker_t:process2 { nnp_transition nosuid_transition };",
        );
        assert!(
            matches!(
                validate_selinux_policy(&braced_partial_coverage, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SE_C2: braced multi-supervisor type_transition with partial coverage must fail closed"
        );

        // Legitimate multi-supervisor policy where EVERY declared supervisor carries full
        // `process:transition` + `process2:{nnp_transition, nosuid_transition}` MUST pass.
        let valid_multi_supervisor = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process transition;\n\
allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };\n\
type_transition unconfined_t veil_worker_exec_t:process veil_worker_t;",
            "type_transition { unconfined_t veil_desktop_t } veil_worker_exec_t:process veil_worker_t;\n\
allow { unconfined_t veil_desktop_t } veil_worker_t:process transition;\n\
allow { unconfined_t veil_desktop_t } veil_worker_t:process2 { nnp_transition nosuid_transition };",
        );
        validate_selinux_policy(&valid_multi_supervisor, SELINUX_VEIL_WORKER_FC)
            .expect("legitimate multi-supervisor policy with complete process2 coverage must pass");

        // SE_D7: Exclusion-only braced subject sets (`{ -unconfined_t }`) MUST fail closed in
        // both AV allow rules and `type_transition` rules, plus defense-in-depth in
        // `selinux_subject_matches_worker`.
        for (label, snippet) in [
            (
                "SE_D7_allow_exclusion_only_subject",
                "allow { -unconfined_t } self:tcp_socket create;",
            ),
            (
                "SE_D7_allow_spaced_exclusion_only_subject",
                "allow { - unconfined_t } self:tcp_socket create;",
            ),
            (
                "SE_D7_type_transition_exclusion_only_subject",
                "type_transition { -unconfined_t } lib_t:process unconfined_t;",
            ),
            (
                "decoy_bypass_excluded_type_transition_into_worker",
                "type_transition { extra_sup_t -foo_t } veil_worker_exec_t:process veil_worker_t;",
            ),
            (
                "decoy_bypass_wildcard_type_transition_into_worker",
                "type_transition * veil_worker_exec_t:process veil_worker_t;",
            ),
            (
                "decoy_bypass_domain_type_transition_into_worker",
                "type_transition domain veil_worker_exec_t:process veil_worker_t;",
            ),
        ] {
            let injected = format!("{}\n{snippet}\n", normalize_lf(SELINUX_VEIL_WORKER_TE));
            assert!(
                matches!(
                    validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "SELinux bypass `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // Direct defense-in-depth check on `selinux_subject_matches_worker` with empty `items`.
        let empty_items_set = SelinuxTokenSet {
            negated: false,
            wildcard: false,
            items: Vec::new(),
            excluded: vec!["unconfined_t"],
        };
        assert!(
            selinux_subject_matches_worker(&empty_items_set),
            "selinux_subject_matches_worker must fail closed (return true) when items is empty"
        );
    }

    #[test]
    fn apparmor_validator_blocks_all_wave4_defense_in_depth_bypasses() {
        // 1. Top-level `<abstractions/...>` includes must be rejected (only `<tunables/...>` permitted).
        for (label, bad_include) in [
            (
                "hash_include_abstractions_base",
                "#include <abstractions/base>",
            ),
            (
                "include_abstractions_user_write",
                "include <abstractions/user-write>",
            ),
            (
                "include_abstractions_nameservice",
                "include <abstractions/nameservice>",
            ),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "#include <tunables/global>",
                &format!("#include <tunables/global>\n{bad_include}"),
            );
            assert!(
                validate_apparmor_profile(&mutated).is_err(),
                "AppArmor Wave 4 include bypass `{label}` must be rejected"
            );
        }

        // 2. Backslash-escaped quotes (`\"`) and backslash escapes inside rule lines must be rejected.
        for (label, bad_rule) in [
            ("backslash_quote_in_deny", r#"deny "/tmp/a\"b" r,"#),
            (
                "backslash_quote_smuggle_network",
                r#"deny "/foo\" " r, network inet, " r,"#,
            ),
            ("backslash_in_allow_path", r"/tmp/a\b r,"),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "/dev/null r,",
                &format!("/dev/null r,\n  {bad_rule}"),
            );
            assert!(
                validate_apparmor_profile(&mutated).is_err(),
                "AppArmor Wave 4 backslash bypass `{label}` must be rejected"
            );
        }
    }

    #[test]
    fn selinux_validator_blocks_non_worker_process_transitions_and_missing_domain_macros() {
        // SE_N1: Decoy supervisor satisfies `has_bound_supervisor_transitions` while `unconfined_t`
        // executing `veil_worker_exec_t` explicitly stays in `unconfined_t`.
        let se_n1 = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "allow unconfined_t veil_worker_t:process transition;\n\
allow unconfined_t veil_worker_t:process2 { nnp_transition nosuid_transition };\n\
type_transition unconfined_t veil_worker_exec_t:process veil_worker_t;",
            "type_transition decoy_t veil_worker_exec_t:process veil_worker_t;\n\
allow decoy_t veil_worker_t:process transition;\n\
allow decoy_t veil_worker_t:process2 { nnp_transition nosuid_transition };\n\
type_transition unconfined_t veil_worker_exec_t:process unconfined_t;",
        );
        assert!(
            matches!(
                validate_selinux_policy(&se_n1, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SE_N1: decoy-masked unconfined_t process downgrade must fail closed"
        );

        // SE_N2–SE_N6 plus non-process/class-set/self/exec-attr variants.
        for (label, snippet) in [
            (
                "SE_N2_conflicting_duplicate_tt_to_unconfined",
                "type_transition unconfined_t veil_worker_exec_t:process unconfined_t;",
            ),
            (
                "SE_N3_other_supervisor_exec_to_unconfined",
                "type_transition veil_desktop_t veil_worker_exec_t:process unconfined_t;",
            ),
            (
                "SE_N4_wildcard_target_tt_to_unconfined",
                "type_transition unconfined_t *:process unconfined_t;",
            ),
            (
                "SE_N5_negated_target_tt_to_unconfined",
                "type_transition unconfined_t ~lib_t:process unconfined_t;",
            ),
            (
                "SE_N6_file_type_target_tt_to_unconfined",
                "type_transition unconfined_t { file_type -lib_t }:process unconfined_t;",
            ),
            (
                "type_transition_class_set_macro_downgrade",
                "type_transition unconfined_t veil_worker_exec_t:process_class_set unconfined_t;",
            ),
            (
                "type_transition_self_subject",
                "type_transition self veil_worker_exec_t:process veil_worker_t;",
            ),
            (
                "duplicate_exec_type_inline_attr",
                "type veil_worker_exec_t, domain;",
            ),
        ] {
            let injected = format!("{}\n{snippet}\n", normalize_lf(SELINUX_VEIL_WORKER_TE));
            assert!(
                matches!(
                    validate_selinux_policy(&injected, SELINUX_VEIL_WORKER_FC),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "SELinux bypass `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // SE_N10a: Missing `domain_entry_file(veil_worker_t, veil_worker_exec_t)` MUST fail closed.
        let missing_domain_entry_file = replace_checked(
            SELINUX_VEIL_WORKER_TE,
            "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
            "",
        );
        assert!(
            matches!(
                validate_selinux_policy(&missing_domain_entry_file, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SE_N10a: missing domain_entry_file must fail closed"
        );

        // SE_N10b: Missing `domain_type(veil_worker_t)` MUST fail closed.
        let missing_domain_type =
            replace_checked(SELINUX_VEIL_WORKER_TE, "domain_type(veil_worker_t)", "");
        assert!(
            matches!(
                validate_selinux_policy(&missing_domain_type, SELINUX_VEIL_WORKER_FC),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SE_N10b: missing domain_type must fail closed"
        );
    }

    #[test]
    fn apparmor_validator_blocks_paren_rule_smuggling_and_malformed_abi_directives() {
        // AA_N1–AA_N5 plus whitespace-delimited and quoted parenthesis smuggling variants.
        for (label, bad_rule) in [
            (
                "AA_N1_deny_paren_smuggle_change_profile",
                "deny /tmp/a( r, change_profile -> unconfined, /tmp/b) r,",
            ),
            (
                "AA_N1b_audit_deny_paren_smuggle",
                "audit deny /tmp/a( r, change_profile -> unconfined, /tmp/b) r,",
            ),
            (
                "AA_N1c_quiet_deny_paren_smuggle",
                "quiet deny /tmp/a( r, unix, /tmp/b) r,",
            ),
            (
                "AA_N2_deny_paren_smuggle_unix_dbus_userns",
                "deny /tmp/a( r, unix, dbus, io_uring, userns, /tmp/b) r,",
            ),
            (
                "AA_N3_deny_paren_smuggle_signal_send_unconfined",
                "deny /tmp/a( r, signal send peer=unconfined, /tmp/b) r,",
            ),
            (
                "AA_N4_allow_paren_smuggle_unix_dbus",
                "/tmp/a( r, unix, dbus, io_uring, userns, /tmp/b) r,",
            ),
            (
                "AA_N5_allow_paren_smuggle_rw_exec",
                "/tmp/a( r, /bin/sh rix, /etc/shadow r, /tmp/b) r,",
            ),
            (
                "deny_spaced_paren_smuggle_unix_dbus",
                "deny /tmp/a ( r, unix, dbus, b ) r,",
            ),
            ("deny_bare_paren_smuggle", "deny ( unix, dbus ) ,"),
            (
                "allow_quoted_paren_smuggle",
                r#""/tmp/a( r, unix, /tmp/b)" r,"#,
            ),
            (
                "signal_nested_paren_smuggle",
                "signal ((send)) peer=veil-worker,",
            ),
            (
                "signal_path_inside_paren_smuggle",
                "signal (/tmp/a, send) peer=veil-worker,",
            ),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "/dev/null r,",
                &format!("/dev/null r,\n  {bad_rule}"),
            );
            assert!(
                matches!(
                    validate_apparmor_profile(&mutated),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "AppArmor paren smuggling bypass `{label}` (`{bad_rule}`) must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // AA_N6a–AA_N6d plus empty/trailing-rule `abi` directives.
        for (label, bad_abi) in [
            ("AA_N6a_abi_abstractions_base", "abi <abstractions/base>,"),
            (
                "AA_N6b_abi_quoted_path",
                r#"abi "/etc/apparmor.d/abstractions/base","#,
            ),
            ("AA_N6c_abi_path_traversal", "abi <abi/../../etc/shadow>,"),
            (
                "AA_N6d_abi_paren_smuggle",
                "abi <abi/3.0>(, network inet,),",
            ),
            ("abi_empty_segment", "abi <abi/>,"),
            ("abi_trailing_rule", "abi <abi/3.0>, network inet,"),
            ("abi_double_angle", "abi <abi/3.0> <abstractions/base>,"),
        ] {
            let mutated = replace_checked(APPARMOR_VEIL_WORKER_PROFILE, "abi <abi/3.0>,", bad_abi);
            assert!(
                matches!(
                    validate_apparmor_profile(&mutated),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "AppArmor abi directive bypass `{label}` (`{bad_abi}`) must return Err(SandboxError::InvalidPolicy(_))"
            );
        }
    }

    #[test]
    fn apparmor_label_enforcing_classifier_rejects_unconfined_stacked_namespaced_and_non_enforcing_modes()
     {
        assert!(is_apparmor_label_enforcing("veil-worker (enforce)"));
        assert!(is_apparmor_label_enforcing("veil-worker (kill)"));
        assert!(is_apparmor_label_enforcing("veil-worker"));
        assert!(is_apparmor_label_enforcing(":ns://veil-worker (enforce)"));
        assert!(is_apparmor_label_enforcing(":ns://veil-worker (kill)"));
        assert!(is_apparmor_label_enforcing(
            "veil-worker (enforce)//&container-policy (enforce)"
        ));
        assert!(is_apparmor_label_enforcing(
            "veil-worker (enforce)//&container-policy (kill)"
        ));

        for non_enforcing in [
            "",
            "   ",
            "unconfined",
            ":ns://unconfined",
            ":ns:unconfined",
            "root/unconfined",
            "unconfined (enforce)",
            "unconfined (kill)",
            ":ns://unconfined (enforce)",
            "root/unconfined (enforce)",
            "veil-worker (complain)",
            "veil-worker (unconfined)",
            "veil-worker (prompt)",
            "veil-worker (mixed)",
            "veil-worker (default)",
            "veil-worker (default_allow)",
            "veil-worker (user)",
            "veil-worker (unknown)",
            "veil-worker (complain) (enforce)",
            "veil-worker(enforce)",
            "veil-worker (enforce) extra",
            "veil-worker ()",
            "veil-worker (",
            "veil-worker )",
            "(enforce)",
            " (enforce)",
            "veil-worker (enforce)//&unconfined",
            "veil-worker (enforce)//&:ns://unconfined",
            "veil-worker (enforce)//&other (complain)",
            "veil-worker (enforce)//&other (prompt)",
            "veil-worker (enforce)//&other (default_allow)",
            "veil-worker (enforce)//&other (user)",
            "veil-worker (enforce)//&",
            "//&veil-worker (enforce)",
        ] {
            assert!(
                !is_apparmor_label_enforcing(non_enforcing),
                "label `{non_enforcing}` must NOT be classified as enforcing"
            );
        }
    }

    #[test]
    fn mac_validators_reject_bare_cr_nul_and_unicode_line_separators_while_accepting_crlf() {
        // 1. Positive CRLF (`\r\n`) checkout tests: legitimate CRLF checkouts must pass.
        let crlf_apparmor = normalize_lf(APPARMOR_VEIL_WORKER_PROFILE).replace('\n', "\r\n");
        validate_apparmor_profile(&crlf_apparmor)
            .expect("legitimate CRLF AppArmor profile checkout must pass");
        let crlf_te = normalize_lf(SELINUX_VEIL_WORKER_TE).replace('\n', "\r\n");
        let crlf_fc = normalize_lf(SELINUX_VEIL_WORKER_FC).replace('\n', "\r\n");
        validate_selinux_policy(&crlf_te, &crlf_fc)
            .expect("legitimate CRLF SELinux .te/.fc checkout must pass");

        // 2. AppArmor bare `\r` comment-truncation smuggling payloads.
        let aa_bare_cr_rule = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "/dev/null r,",
            "/dev/null r,\n  # comment\r  network inet, capability sys_admin, change_profile -> unconfined, /bin/sh rux,",
        );
        let aa_bare_cr_include = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "#include <tunables/global>",
            "#include <tunables/global> # comment\rinclude <abstractions/base>",
        );
        let aa_bare_cr_shadow_profile = format!(
            "# comment\rprofile evil /veil-worker flags=(complain) {{ /** rwx, }}\n{}",
            normalize_lf(APPARMOR_VEIL_WORKER_PROFILE)
        );
        let aa_trailing_cr = format!("{}\r", normalize_lf(APPARMOR_VEIL_WORKER_PROFILE));
        let aa_embedded_nul = format!("{}\0", normalize_lf(APPARMOR_VEIL_WORKER_PROFILE));
        let aa_next_line_u0085 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "/dev/null r,",
            "/dev/null r,\n  # comment\u{0085}network inet,",
        );
        let aa_line_sep_u2028 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "/dev/null r,",
            "/dev/null r,\n  # comment\u{2028}network inet,",
        );
        let aa_para_sep_u2029 = replace_checked(
            APPARMOR_VEIL_WORKER_PROFILE,
            "/dev/null r,",
            "/dev/null r,\n  # comment\u{2029}network inet,",
        );

        for (label, bad_profile) in [
            ("aa_bare_cr_rule", aa_bare_cr_rule),
            ("aa_bare_cr_include", aa_bare_cr_include),
            ("aa_bare_cr_shadow_profile", aa_bare_cr_shadow_profile),
            ("aa_trailing_cr", aa_trailing_cr),
            ("aa_nul", aa_embedded_nul),
            ("aa_nel_u0085", aa_next_line_u0085),
            ("aa_lsep_u2028", aa_line_sep_u2028),
            ("aa_psep_u2029", aa_para_sep_u2029),
        ] {
            assert!(
                matches!(
                    validate_apparmor_profile(&bad_profile),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "AppArmor hygiene bypass `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // 3. SELinux `.te` bare `\r`, `\0`, and Unicode line-separator smuggling payloads.
        for (label, suffix) in [
            (
                "se_te_bare_cr_comment",
                "# harmless\rallow veil_worker_t self:tcp_socket create;\n",
            ),
            ("se_te_nul", "# harmless\0\n"),
            (
                "se_te_nel_u0085",
                "# harmless\u{0085}allow veil_worker_t self:tcp_socket create;\n",
            ),
            (
                "se_te_lsep_u2028",
                "# harmless\u{2028}allow veil_worker_t self:tcp_socket create;\n",
            ),
            (
                "se_te_psep_u2029",
                "# harmless\u{2029}allow veil_worker_t self:tcp_socket create;\n",
            ),
        ] {
            let bad_te = format!("{}\n{suffix}", normalize_lf(SELINUX_VEIL_WORKER_TE));
            assert!(
                matches!(
                    validate_selinux_policy(&bad_te, SELINUX_VEIL_WORKER_FC),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "SELinux .te hygiene bypass `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // 4. SELinux `.fc` bare `\r`, `\0`, and Unicode line-separator smuggling payloads.
        for (label, suffix) in [
            (
                "se_fc_bare_cr_comment",
                "# comment\r/.* -- gen_context(system_u:object_r:unconfined_exec_t,s0)\n",
            ),
            ("se_fc_nul", "# comment\0\n"),
            (
                "se_fc_nel_u0085",
                "# comment\u{0085}/.* -- gen_context(system_u:object_r:unconfined_exec_t,s0)\n",
            ),
            (
                "se_fc_lsep_u2028",
                "# comment\u{2028}/.* -- gen_context(system_u:object_r:unconfined_exec_t,s0)\n",
            ),
            (
                "se_fc_psep_u2029",
                "# comment\u{2029}/.* -- gen_context(system_u:object_r:unconfined_exec_t,s0)\n",
            ),
        ] {
            let bad_fc = format!("{}\n{suffix}", normalize_lf(SELINUX_VEIL_WORKER_FC));
            assert!(
                matches!(
                    validate_selinux_policy(SELINUX_VEIL_WORKER_TE, &bad_fc),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "SELinux .fc hygiene bypass `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }
    }

    #[test]
    fn apparmor_validator_enforces_strict_enforcing_flags_allowlist() {
        // Positive cases: shipped flags and valid enforcing flags must pass.
        validate_apparmor_profile(APPARMOR_VEIL_WORKER_PROFILE)
            .expect("shipped AppArmor profile flags must pass");
        for valid_flags in [
            "flags=(enforce,attach_disconnected,mediate_deleted)",
            "flags=(kill,audit,no_attach_disconnected,delegate_deleted,chroot_relative,chroot_attach,chroot_no_attach,namespace_relative,interruptible)",
            "(enforce,attach_disconnected,mediate_deleted)",
        ] {
            let valid_profile = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "flags=(attach_disconnected,mediate_deleted)",
                valid_flags,
            );
            validate_apparmor_profile(&valid_profile)
                .unwrap_or_else(|e| panic!("valid enforcing flags `{valid_flags}` must pass: {e}"));
        }

        // Negative cases: `default_allow`, `allow_all`, shorthand `(default_allow)`, and unknown flags.
        for (label, bad_flags) in [
            (
                "flags_default_allow",
                "flags=(default_allow,attach_disconnected,mediate_deleted)",
            ),
            ("shorthand_default_allow", "(default_allow)"),
            (
                "flags_default_allow_uppercase",
                "flags=(DEFAULT_ALLOW,attach_disconnected)",
            ),
            (
                "flags_allow_all",
                "flags=(allow_all,attach_disconnected,mediate_deleted)",
            ),
            ("shorthand_allow_all", "(allow_all)"),
            ("flags_unknown", "flags=(future_permissive_flag)"),
            ("flags_complain", "flags=(complain)"),
            ("flags_unconfined", "flags=(unconfined)"),
            ("flags_prompt", "flags=(prompt)"),
            ("flags_mixed", "flags=(mixed)"),
            ("flags_default", "flags=(default)"),
        ] {
            let mutated = replace_checked(
                APPARMOR_VEIL_WORKER_PROFILE,
                "flags=(attach_disconnected,mediate_deleted)",
                bad_flags,
            );
            assert!(
                matches!(
                    validate_apparmor_profile(&mutated),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "AppArmor disallowed flag case `{label}` (`{bad_flags}`) must return Err(SandboxError::InvalidPolicy(_))"
            );
        }
    }

    #[test]
    fn selinux_validator_enforces_gnu_m4_zero_whitespace_before_macro_paren() {
        for (label, target, replacement) in [
            (
                "domain_type_space_before_paren",
                "domain_type(veil_worker_t)",
                "domain_type (veil_worker_t)",
            ),
            (
                "domain_type_newline_before_paren",
                "domain_type(veil_worker_t)",
                "domain_type\n(veil_worker_t)",
            ),
            (
                "domain_entry_file_space_before_paren",
                "domain_entry_file(veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file (veil_worker_t, veil_worker_exec_t)",
            ),
            (
                "policy_module_space_before_paren",
                "policy_module(veil_worker, 1.0.0)",
                "policy_module (veil_worker, 1.0.0)",
            ),
        ] {
            let mutated = replace_checked(SELINUX_VEIL_WORKER_TE, target, replacement);
            assert!(
                matches!(
                    validate_selinux_policy(&mutated, SELINUX_VEIL_WORKER_FC),
                    Err(SandboxError::InvalidPolicy(_))
                ),
                "SELinux GNU m4 whitespace-before-paren case `{label}` must return Err(SandboxError::InvalidPolicy(_))"
            );
        }

        // Direct defense-in-depth check on `validate_selinux_macro_call`.
        assert!(matches!(
            validate_selinux_macro_call("domain_type (veil_worker_t)", "domain_type"),
            Err(SandboxError::InvalidPolicy(_))
        ));
        assert!(matches!(
            validate_selinux_macro_call(
                "domain_entry_file (veil_worker_t, veil_worker_exec_t)",
                "domain_entry_file"
            ),
            Err(SandboxError::InvalidPolicy(_))
        ));
        assert!(matches!(
            validate_selinux_macro_call("policy_module (veil_worker, 1.0.0)", "policy_module"),
            Err(SandboxError::InvalidPolicy(_))
        ));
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
