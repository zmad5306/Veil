//! Hardened Tauri v2 Content Security Policy (CSP) and capability invariants.
//!
//! Enforces HLR §4 / §5 / Issue #33 security requirements:
//! - Strict CSP blocking remote scripts, external network fetches (`connect-src 'self'`),
//!   `'unsafe-eval'`, `'unsafe-inline'`, wildcard sources, and untrusted frames.
//! - Minimized Tauri v2 capability permissions with zero ambient host filesystem,
//!   shell, arbitrary HTTP, clipboard, dialog, or OS plugin access from `WebView` JS.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::DesktopError;

/// Compile-time snapshot of `crates/veil-desktop/tauri.conf.json`.
pub const TAURI_CONFIG_JSON: &str = include_str!("../tauri.conf.json");

/// Compile-time snapshot of `crates/veil-desktop/capabilities/desktop-core.json`.
pub const DESKTOP_CAPABILITY_JSON: &str = include_str!("../capabilities/desktop-core.json");

/// Exact allowlist of minimized Tauri v2 permissions granted to the main `WebView` window.
pub const ALLOWED_CAPABILITY_PERMISSIONS: &[&str] =
    &["core:event:allow-listen", "core:event:allow-unlisten"];

/// Forbidden substrings in any hardened Veil `WebView` Content Security Policy.
const FORBIDDEN_CSP_TOKENS: &[&str] = &[
    "'unsafe-eval'",
    "'unsafe-inline'",
    "http://",
    "https://",
    "ws://",
    "wss://",
    "blob:",
    "filesystem:",
];

/// Forbidden permission prefixes indicating ambient host filesystem, shell, network,
/// dialog, clipboard, path, or broad default access.
const FORBIDDEN_PERMISSION_PREFIXES: &[&str] = &[
    "fs:",
    "shell:",
    "http:",
    "dialog:",
    "opener:",
    "clipboard",
    "process:",
    "os:",
    "core:path:",
    "core:default",
    "core:app:",
    "core:window:",
    "core:webview:",
    "core:resources:",
];

/// Validates both the embedded `tauri.conf.json` and `capabilities/desktop-core.json`
/// against Veil's strict zero-knowledge `WebView` isolation policy.
pub fn validate_embedded_security_configs() -> Result<(), DesktopError> {
    validate_tauri_security_config(TAURI_CONFIG_JSON)?;
    validate_capability_config(DESKTOP_CAPABILITY_JSON)?;
    Ok(())
}

/// Validates a `tauri.conf.json` JSON document for strict CSP, disabled global Tauri
/// injection, frozen JS prototypes, and scoped capability binding.
pub fn validate_tauri_security_config(raw_json: &str) -> Result<(), DesktopError> {
    let root: Value = serde_json::from_str(raw_json).map_err(|_| {
        DesktopError::SecurityPolicyViolation("tauri.conf.json is not valid JSON".to_owned())
    })?;

    let app = root.get("app").ok_or_else(|| {
        DesktopError::SecurityPolicyViolation("tauri.conf.json missing `app` object".to_owned())
    })?;

    if app.get("withGlobalTauri").and_then(Value::as_bool) != Some(false) {
        return Err(DesktopError::SecurityPolicyViolation(
            "`app.withGlobalTauri` must be explicitly `false`".to_owned(),
        ));
    }

    let security = app.get("security").ok_or_else(|| {
        DesktopError::SecurityPolicyViolation(
            "tauri.conf.json missing `app.security` object".to_owned(),
        )
    })?;

    if security.get("freezePrototype").and_then(Value::as_bool) != Some(true) {
        return Err(DesktopError::SecurityPolicyViolation(
            "`app.security.freezePrototype` must be explicitly `true`".to_owned(),
        ));
    }

    if security.get("devCsp").is_some() {
        return Err(DesktopError::SecurityPolicyViolation(
            "`app.security.devCsp` must not weaken the primary strict CSP".to_owned(),
        ));
    }

    let csp = security.get("csp").and_then(Value::as_str).ok_or_else(|| {
        DesktopError::SecurityPolicyViolation(
            "`app.security.csp` must be a non-null policy string".to_owned(),
        )
    })?;
    validate_csp_policy(csp)?;

    let caps = security
        .get("capabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "`app.security.capabilities` must explicitly list enabled capabilities".to_owned(),
            )
        })?;
    let cap_names: Vec<&str> = caps.iter().filter_map(Value::as_str).collect();
    if cap_names != ["desktop-core"] {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "`app.security.capabilities` must contain only `[\"desktop-core\"]`, got {cap_names:?}"
        )));
    }

    Ok(())
}

/// Parses and validates a `WebView` Content Security Policy string.
pub fn validate_csp_policy(csp: &str) -> Result<(), DesktopError> {
    let lower = csp.to_ascii_lowercase();
    for forbidden in FORBIDDEN_CSP_TOKENS {
        if lower.contains(forbidden) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "CSP contains forbidden token `{forbidden}`"
            )));
        }
    }

    let directives = parse_csp_directives(csp)?;

    let required_exact: &[(&str, &[&str])] = &[
        ("default-src", &["'none'"]),
        ("script-src", &["'self'"]),
        ("style-src", &["'self'"]),
        ("connect-src", &["'self'"]),
        ("font-src", &["'self'"]),
        ("form-action", &["'self'"]),
        ("base-uri", &["'none'"]),
        ("object-src", &["'none'"]),
        ("frame-src", &["'none'"]),
        ("frame-ancestors", &["'none'"]),
        ("worker-src", &["'none'"]),
    ];

    for (directive, expected_sources) in required_exact {
        let Some(actual) = directives.get(*directive) else {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "CSP is missing required directive `{directive}`"
            )));
        };
        let actual_refs: Vec<&str> = actual.iter().map(String::as_str).collect();
        if actual_refs.as_slice() != *expected_sources {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "CSP directive `{directive}` must be `{expected_sources:?}`, got `{actual_refs:?}`"
            )));
        }
    }

    // Verify no directive uses a wildcard source (`*`).
    for (directive, sources) in &directives {
        for source in sources {
            if source == "*" || source.contains('*') {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "CSP directive `{directive}` contains forbidden wildcard `{source}`"
                )));
            }
        }
    }

    Ok(())
}

/// Validates a Tauri v2 capability JSON document for minimized permissions,
/// local-only binding, and main-window scoping.
pub fn validate_capability_config(raw_json: &str) -> Result<(), DesktopError> {
    let root: Value = serde_json::from_str(raw_json).map_err(|_| {
        DesktopError::SecurityPolicyViolation("capability file is not valid JSON".to_owned())
    })?;

    if root.get("identifier").and_then(Value::as_str) != Some("desktop-core") {
        return Err(DesktopError::SecurityPolicyViolation(
            "capability `identifier` must be `desktop-core`".to_owned(),
        ));
    }

    if root.get("local").and_then(Value::as_bool) != Some(true) {
        return Err(DesktopError::SecurityPolicyViolation(
            "capability `local` must be explicitly `true`".to_owned(),
        ));
    }

    if let Some(remote) = root.get("remote")
        && !remote.is_null()
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "capability must not grant `remote` URL access".to_owned(),
        ));
    }

    let windows = root
        .get("windows")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "capability must explicitly scope `windows`".to_owned(),
            )
        })?;
    let window_labels: Vec<&str> = windows.iter().filter_map(Value::as_str).collect();
    if window_labels != ["main"] {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "capability `windows` must be strictly `[\"main\"]`, got {window_labels:?}"
        )));
    }

    let permissions = root
        .get("permissions")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "capability must specify a `permissions` array".to_owned(),
            )
        })?;
    if permissions.is_empty() {
        return Err(DesktopError::SecurityPolicyViolation(
            "capability `permissions` array must not be empty".to_owned(),
        ));
    }

    for entry in permissions {
        let perm = entry.as_str().ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "capability permissions must be explicit string identifiers (no scoped objects)"
                    .to_owned(),
            )
        })?;
        let lower = perm.to_ascii_lowercase();
        if lower.contains('*') {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "capability permission `{perm}` contains forbidden wildcard"
            )));
        }
        for prefix in FORBIDDEN_PERMISSION_PREFIXES {
            if lower.starts_with(prefix) {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "capability permission `{perm}` violates least-privilege boundary (`{prefix}`)"
                )));
            }
        }
        if !ALLOWED_CAPABILITY_PERMISSIONS.contains(&perm) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "capability permission `{perm}` is outside the minimized allowlist"
            )));
        }
    }

    Ok(())
}

fn parse_csp_directives(csp: &str) -> Result<BTreeMap<String, Vec<String>>, DesktopError> {
    let mut map = BTreeMap::new();
    for raw_part in csp.split(';') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let mut tokens = part.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        let key = name.to_ascii_lowercase();
        let sources: Vec<String> = tokens.map(str::to_ascii_lowercase).collect();
        if sources.is_empty() {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "CSP directive `{key}` has no source expressions"
            )));
        }
        if map.insert(key.clone(), sources).is_some() {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "CSP contains duplicate directive `{key}`"
            )));
        }
    }
    Ok(map)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn embedded_tauri_and_capability_configs_pass_hardened_policy() {
        validate_embedded_security_configs().unwrap();
    }

    #[test]
    fn rejects_weakened_csp_with_unsafe_eval_or_remote_connect_or_frames() {
        let with_eval =
            TAURI_CONFIG_JSON.replace("script-src 'self'", "script-src 'self' 'unsafe-eval'");
        assert!(matches!(
            validate_tauri_security_config(&with_eval),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_remote_connect = TAURI_CONFIG_JSON.replace(
            "connect-src 'self'",
            "connect-src 'self' https://evil.example",
        );
        assert!(matches!(
            validate_tauri_security_config(&with_remote_connect),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_frame = TAURI_CONFIG_JSON.replace("frame-src 'none'", "frame-src 'self'");
        assert!(matches!(
            validate_tauri_security_config(&with_frame),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_global_tauri =
            TAURI_CONFIG_JSON.replace("\"withGlobalTauri\": false", "\"withGlobalTauri\": true");
        assert!(matches!(
            validate_tauri_security_config(&with_global_tauri),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    fn rejects_broadened_capabilities_with_fs_shell_http_or_remote() {
        let with_fs = DESKTOP_CAPABILITY_JSON.replace(
            "\"core:event:allow-unlisten\"",
            "\"core:event:allow-unlisten\", \"fs:default\"",
        );
        assert!(matches!(
            validate_capability_config(&with_fs),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_shell = DESKTOP_CAPABILITY_JSON.replace(
            "\"core:event:allow-unlisten\"",
            "\"core:event:allow-unlisten\", \"shell:allow-execute\"",
        );
        assert!(matches!(
            validate_capability_config(&with_shell),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_http = DESKTOP_CAPABILITY_JSON.replace(
            "\"core:event:allow-unlisten\"",
            "\"core:event:allow-unlisten\", \"http:default\"",
        );
        assert!(matches!(
            validate_capability_config(&with_http),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_core_default =
            DESKTOP_CAPABILITY_JSON.replace("\"core:event:allow-unlisten\"", "\"core:default\"");
        assert!(matches!(
            validate_capability_config(&with_core_default),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let with_remote = DESKTOP_CAPABILITY_JSON.replace(
            "\"local\": true,",
            "\"local\": true, \"remote\": { \"urls\": [\"https://example.com/*\"] },",
        );
        assert!(matches!(
            validate_capability_config(&with_remote),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }
}
