//! macOS App Sandbox entitlements auditing, hardened Seatbelt (SBPL) profile generation,
//! `codesign` verification, and [`MacOsAppSandboxExecutor`] (HLR §5, §7; Story `#56`).
//!
//! All entitlements XML parsing/auditing and Seatbelt profile building/validation are
//! implemented in pure safe Rust so they compile and run identically across Linux,
//! Windows, and macOS CI pipelines.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use veil_crypto::PurgeRegistry;

use crate::error::SandboxError;
use crate::executor::{
    DEFAULT_WORKER_SHM_BYTES, SandboxCapabilities, SandboxExecutor, SandboxPlatform, SandboxProcess,
};
use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

/// Shipped macOS App Sandbox entitlements manifest for the main `veil-desktop` bundle.
pub const DEFAULT_DESKTOP_ENTITLEMENTS: &str =
    include_str!("../../profiles/macos/veil-desktop.entitlements");

/// Shipped macOS App Sandbox entitlements manifest for isolated `veil-helper` children.
pub const DEFAULT_HELPER_ENTITLEMENTS: &str =
    include_str!("../../profiles/macos/veil-helper.entitlements");

/// Shipped default-deny Seatbelt (SBPL) profile template for isolated helper processes.
pub const DEFAULT_HELPER_SEATBELT_PROFILE: &str =
    include_str!("../../profiles/macos/veil-helper.sb");

const KEY_APP_SANDBOX: &str = "com.apple.security.app-sandbox";
const KEY_INHERIT: &str = "com.apple.security.inherit";
const KEY_NETWORK_CLIENT: &str = "com.apple.security.network.client";
#[cfg(target_os = "macos")]
const KEY_NETWORK_SERVER: &str = "com.apple.security.network.server";
#[cfg(target_os = "macos")]
const KEY_TEMP_EXCEPTION_SBPL: &str = "com.apple.security.temporary-exception.sbpl";

const MAX_PLIST_NESTING_DEPTH: usize = 8;
const MAX_ENTITLEMENTS_BYTES: usize = 256 * 1024;
const MAX_SBPL_BYTES: usize = 256 * 1024;
const MAX_SBPL_NESTING_DEPTH: usize = 32;

const FORBIDDEN_EXACT_ENTITLEMENTS: &[&str] = &[
    "com.apple.security.files.user-selected.read-write",
    "com.apple.security.files.user-selected.read-only",
    "com.apple.security.files.downloads.read-write",
    "com.apple.security.files.downloads.read-only",
    "com.apple.security.files.all",
    "com.apple.security.network.server",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.debugger",
    "com.apple.security.get-task-allow",
    "com.apple.security.automation.apple-events",
];

const FORBIDDEN_ENTITLEMENT_PREFIXES: &[&str] = &[
    "com.apple.security.temporary-exception.",
    "com.apple.security.device.",
    "com.apple.security.files.",
    "com.apple.security.cs.",
];

/// Binary role audited against Veil's macOS App Sandbox entitlements policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementsRole {
    /// Main `veil-desktop` application bundle (`app-sandbox` + outbound `network.client` only).
    Desktop,
    /// Isolated helper/editor child binary (`app-sandbox` + `inherit` ONLY; declares zero
    /// additional network/FS entitlements — note that under macOS App Sandbox `inherit` inherits
    /// the parent container's entitlements, so strict zero-network isolation uses a standalone XPC
    /// Service without `inherit`/`network.client` or Seatbelt `veil-helper.sb`).
    Helper,
}

impl EntitlementsRole {
    /// Returns the canonical lowercase role label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Helper => "helper",
        }
    }
}

impl fmt::Display for EntitlementsRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed value parsed from an Apple XML Property List (`plist`) entitlements dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntitlementValue {
    /// `<true/>` or `<false/>`.
    Bool(bool),
    /// `<string>...</string>`.
    String(String),
    /// `<integer>...</integer>`.
    Integer(i64),
    /// `<array>...</array>`.
    Array(Vec<Self>),
    /// Nested `<dict>...</dict>`.
    Dict(BTreeMap<String, Self>),
}

/// Parsed top-level Apple XML plist entitlements dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EntitlementsManifest {
    entries: BTreeMap<String, EntitlementValue>,
}

impl EntitlementsManifest {
    /// Returns a read-only view of all parsed entitlement key/value entries.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, EntitlementValue> {
        &self.entries
    }

    /// Looks up an entitlement value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&EntitlementValue> {
        self.entries.get(key)
    }

    /// Returns `true` if `key` is present with boolean value `true`.
    #[must_use]
    pub fn is_enabled(&self, key: &str) -> bool {
        matches!(self.entries.get(key), Some(EntitlementValue::Bool(true)))
    }

    /// Returns the number of top-level entitlement entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the entitlements dictionary is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Classification of an entitlements policy violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementViolationKind {
    /// A mandatory security entitlement is absent or disabled.
    MissingRequired,
    /// An explicitly forbidden/dangerous entitlement is present.
    ForbiddenEntitlement,
    /// An unknown entitlement not on the strict role allowlist is present (fail-closed).
    UnallowlistedEntitlement,
    /// An allowlisted entitlement has an unexpected type or disabled value.
    InvalidValue,
}

/// Structured diagnostic returned when an entitlements manifest violates Veil's policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementViolation {
    /// Category of violation.
    pub kind: EntitlementViolationKind,
    /// Offending entitlement key name, when applicable.
    pub key: Option<String>,
    /// Human-readable non-secret diagnostic message.
    pub message: String,
}

impl fmt::Display for EntitlementViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(key) = &self.key {
            write!(f, "[{:?}] `{key}`: {}", self.kind, self.message)
        } else {
            write!(f, "[{:?}] {}", self.kind, self.message)
        }
    }
}

/// Parses an Apple XML Property List entitlements document (including optional
/// `codesign -d --entitlements :-` diagnostic preamble lines before `<?xml` or `<plist`).
///
/// Rejects NUL bytes, malformed XML, unclosed or mismatched tags, duplicate `<key>` entries,
/// excessive nesting depth, trailing non-whitespace garbage, and non-`<dict>` plist roots.
pub fn parse_entitlements_plist(raw: &str) -> Result<EntitlementsManifest, SandboxError> {
    if raw.len() > MAX_ENTITLEMENTS_BYTES {
        return Err(SandboxError::InvalidPolicy(format!(
            "entitlements plist exceeds maximum allowed size ({MAX_ENTITLEMENTS_BYTES} bytes)"
        )));
    }
    if raw.contains('\0') {
        return Err(SandboxError::InvalidPolicy(
            "entitlements plist must not contain NUL bytes".to_owned(),
        ));
    }

    let xml_body = strip_codesign_preamble(raw)?;
    let mut parser = PlistXmlParser::new(xml_body);
    let entries = parser.parse_root()?;
    Ok(EntitlementsManifest { entries })
}

/// Validates a parsed [`EntitlementsManifest`] against Veil's strict fail-closed allowlist
/// and explicit forbidden-entitlement rules for `role`.
pub fn validate_entitlements(
    manifest: &EntitlementsManifest,
    role: EntitlementsRole,
) -> Result<(), Vec<EntitlementViolation>> {
    let mut violations = Vec::new();

    if !manifest.is_enabled(KEY_APP_SANDBOX) {
        violations.push(EntitlementViolation {
            kind: EntitlementViolationKind::MissingRequired,
            key: Some(KEY_APP_SANDBOX.to_owned()),
            message: format!(
                "role `{role}` requires `{KEY_APP_SANDBOX}` to be explicitly enabled (<true/>)"
            ),
        });
    }

    if role == EntitlementsRole::Helper && !manifest.is_enabled(KEY_INHERIT) {
        violations.push(EntitlementViolation {
            kind: EntitlementViolationKind::MissingRequired,
            key: Some(KEY_INHERIT.to_owned()),
            message: format!(
                "role `{role}` requires `{KEY_INHERIT}` to be explicitly enabled (<true/>)"
            ),
        });
    }

    for (key, value) in &manifest.entries {
        if is_globally_forbidden_entitlement(key) {
            violations.push(EntitlementViolation {
                kind: EntitlementViolationKind::ForbiddenEntitlement,
                key: Some(key.clone()),
                message: format!("entitlement `{key}` is explicitly forbidden for role `{role}`"),
            });
            continue;
        }

        match role {
            EntitlementsRole::Desktop => {
                if key == KEY_APP_SANDBOX || key == KEY_NETWORK_CLIENT {
                    if !matches!(value, EntitlementValue::Bool(true)) {
                        violations.push(EntitlementViolation {
                            kind: EntitlementViolationKind::InvalidValue,
                            key: Some(key.clone()),
                            message: format!(
                                "allowlisted entitlement `{key}` must have boolean value <true/>"
                            ),
                        });
                    }
                } else {
                    violations.push(EntitlementViolation {
                        kind: EntitlementViolationKind::UnallowlistedEntitlement,
                        key: Some(key.clone()),
                        message: format!(
                            "entitlement `{key}` is not in the strict allowlist for role `{role}`"
                        ),
                    });
                }
            }
            EntitlementsRole::Helper => {
                if key == KEY_NETWORK_CLIENT {
                    violations.push(EntitlementViolation {
                        kind: EntitlementViolationKind::ForbiddenEntitlement,
                        key: Some(key.clone()),
                        message: "helper role must not hold outbound network entitlement (`com.apple.security.network.client`)".to_owned(),
                    });
                } else if key == KEY_APP_SANDBOX || key == KEY_INHERIT {
                    if !matches!(value, EntitlementValue::Bool(true)) {
                        violations.push(EntitlementViolation {
                            kind: EntitlementViolationKind::InvalidValue,
                            key: Some(key.clone()),
                            message: format!(
                                "allowlisted entitlement `{key}` must have boolean value <true/>"
                            ),
                        });
                    }
                } else {
                    violations.push(EntitlementViolation {
                        kind: EntitlementViolationKind::UnallowlistedEntitlement,
                        key: Some(key.clone()),
                        message: format!(
                            "entitlement `{key}` is not in the strict allowlist for role `{role}`"
                        ),
                    });
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Parses and audits an Apple XML plist entitlements payload (or raw `codesign -d --entitlements :-`
/// output) against `role`, failing closed on malformed XML or any policy violation.
pub fn audit_entitlements_xml(
    raw: &str,
    role: EntitlementsRole,
) -> Result<EntitlementsManifest, SandboxError> {
    let manifest = parse_entitlements_plist(raw)?;
    if let Err(violations) = validate_entitlements(&manifest, role) {
        let summary = violations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(SandboxError::InvalidPolicy(format!(
            "macOS entitlements audit failed for role `{role}`: {summary}"
        )));
    }
    Ok(manifest)
}

/// Invokes `/usr/bin/codesign -d --entitlements :- <binary_path>` on macOS and audits
/// the embedded entitlements XML against `role`.
///
/// On non-macOS hosts this fails closed with [`SandboxError::UnsupportedPlatform`].
pub fn verify_binary_entitlements_via_codesign(
    binary_path: &Path,
    role: EntitlementsRole,
) -> Result<EntitlementsManifest, SandboxError> {
    let path_str = binary_path.to_str().ok_or_else(|| {
        SandboxError::InvalidPolicy("binary path for codesign audit must be valid UTF-8".to_owned())
    })?;
    if path_str.trim().is_empty() || path_str.contains('\0') {
        return Err(SandboxError::InvalidPolicy(
            "binary path for codesign audit must be non-empty and free of NUL bytes".to_owned(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/usr/bin/codesign")
            .arg("-d")
            .arg("--entitlements")
            .arg(":-")
            .arg("--")
            .arg(binary_path)
            .output()
            .map_err(|err| {
                SandboxError::InvalidPolicy(format!(
                    "failed to invoke /usr/bin/codesign for `{path_str}`: {err}"
                ))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let sanitized = stderr.lines().take(3).collect::<Vec<_>>().join(" | ");
            return Err(SandboxError::InvalidPolicy(format!(
                "codesign entitlement extraction failed for `{path_str}` (status {}): {sanitized}",
                output.status
            )));
        }

        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            SandboxError::InvalidPolicy(
                "codesign entitlements output was not valid UTF-8".to_owned(),
            )
        })?;
        audit_entitlements_xml(&stdout, role)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = role;
        Err(SandboxError::UnsupportedPlatform(
            "codesign entitlements verification is only supported on macOS".to_owned(),
        ))
    }
}

fn is_globally_forbidden_entitlement(key: &str) -> bool {
    FORBIDDEN_EXACT_ENTITLEMENTS.contains(&key)
        || FORBIDDEN_ENTITLEMENT_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

fn strip_codesign_preamble(raw: &str) -> Result<&str, SandboxError> {
    let xml_pos = raw.find("<?xml");
    let plist_pos = raw.find("<plist");
    let start = match (xml_pos, plist_pos) {
        (Some(x), Some(p)) => Some(x.min(p)),
        (Some(x), None) => Some(x),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };

    let Some(offset) = start else {
        return Err(SandboxError::InvalidPolicy(
            "entitlements payload does not contain an XML <plist> document".to_owned(),
        ));
    };

    // Ensure preamble (if any) only consists of diagnostic header lines, never stray `<` XML tags.
    let preamble = &raw[..offset];
    if preamble.contains('<') || preamble.contains('>') {
        return Err(SandboxError::InvalidPolicy(
            "entitlements payload contains unexpected XML markup before <plist>".to_owned(),
        ));
    }

    Ok(&raw[offset..])
}

const fn is_xml_ascii_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn trim_start_xml_ws(s: &str) -> &str {
    s.trim_start_matches(is_xml_ascii_whitespace)
}

fn trim_end_xml_ws(s: &str) -> &str {
    s.trim_end_matches(is_xml_ascii_whitespace)
}

fn trim_xml_ws(s: &str) -> &str {
    s.trim_matches(is_xml_ascii_whitespace)
}

fn parse_xml_decl_attr(rest: &str) -> Result<(&str, &str, &str), SandboxError> {
    let name_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
    if name_len == 0 {
        return Err(SandboxError::InvalidPolicy(
            "malformed attribute in <?xml ...?> declaration".to_owned(),
        ));
    }
    let name = &rest[..name_len];
    let after_name = trim_start_xml_ws(&rest[name_len..]);
    let Some(after_eq_raw) = after_name.strip_prefix('=') else {
        return Err(SandboxError::InvalidPolicy(
            "missing `=` in <?xml ...?> declaration attribute".to_owned(),
        ));
    };
    let after_eq = trim_start_xml_ws(after_eq_raw);
    let Some(quote) = after_eq.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return Err(SandboxError::InvalidPolicy(
            "missing quoted value in <?xml ...?> declaration attribute".to_owned(),
        ));
    };
    let val_start = &after_eq[quote.len_utf8()..];
    let Some(close_idx) = val_start.find(quote) else {
        return Err(SandboxError::InvalidPolicy(
            "unterminated quoted value in <?xml ...?> declaration attribute".to_owned(),
        ));
    };
    let value = &val_start[..close_idx];
    let tail = &val_start[close_idx + quote.len_utf8()..];
    Ok((name, value, tail))
}

fn is_valid_xml_encoding_name(enc: &str) -> bool {
    let mut bytes = enc.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_xml_declaration(body: &str) -> Result<(), SandboxError> {
    if !body.starts_with(is_xml_ascii_whitespace) {
        return Err(SandboxError::InvalidPolicy(
            "malformed <?xml ...?> declaration in entitlements plist".to_owned(),
        ));
    }
    let rest = trim_start_xml_ws(body);
    let (ver_name, ver_val, mut rem) = parse_xml_decl_attr(rest)?;
    if ver_name != "version" || ver_val != "1.0" {
        return Err(SandboxError::InvalidPolicy(
            "<?xml ...?> declaration must specify version=\"1.0\"".to_owned(),
        ));
    }

    let mut seen_encoding = false;
    let mut seen_standalone = false;
    while !trim_start_xml_ws(rem).is_empty() {
        if !rem.starts_with(is_xml_ascii_whitespace) {
            return Err(SandboxError::InvalidPolicy(
                "<?xml ...?> attributes must be separated by XML whitespace".to_owned(),
            ));
        }
        let next = trim_start_xml_ws(rem);
        let (attr_name, attr_val, after_attr) = parse_xml_decl_attr(next)?;
        match attr_name {
            "encoding" if !seen_encoding && !seen_standalone => {
                if !is_valid_xml_encoding_name(attr_val) {
                    return Err(SandboxError::InvalidPolicy(
                        "invalid encoding name in <?xml ...?> declaration".to_owned(),
                    ));
                }
                seen_encoding = true;
            }
            "standalone" if !seen_standalone => {
                if attr_val != "yes" && attr_val != "no" {
                    return Err(SandboxError::InvalidPolicy(
                        "standalone attribute in <?xml ...?> declaration must be `yes` or `no`"
                            .to_owned(),
                    ));
                }
                seen_standalone = true;
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected or out-of-order attribute `{attr_name}` in <?xml ...?> declaration"
                )));
            }
        }
        rem = after_attr;
    }

    Ok(())
}

struct PlistXmlParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> PlistXmlParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), SandboxError> {
        loop {
            let trimmed_len = trim_start_xml_ws(self.remaining()).len();
            self.pos = self.input.len().saturating_sub(trimmed_len);

            if self.remaining().starts_with("<!--") {
                let Some(end_rel) = self.remaining()[4..].find("-->") else {
                    return Err(SandboxError::InvalidPolicy(
                        "unterminated XML comment in entitlements plist".to_owned(),
                    ));
                };
                let comment_body = &self.remaining()[4..4 + end_rel];
                if comment_body.contains("--") || comment_body.ends_with('-') {
                    return Err(SandboxError::InvalidPolicy(
                        "XML comment must not contain `--` or end with `-`".to_owned(),
                    ));
                }
                self.pos += 4 + end_rel + 3;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_prolog(&mut self) -> Result<(), SandboxError> {
        self.skip_ws_and_comments()?;
        if self.remaining().starts_with("<?xml") {
            let Some(end_rel) = self.remaining()[5..].find("?>") else {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated <?xml ...?> declaration in entitlements plist".to_owned(),
                ));
            };
            let decl_body = &self.remaining()[5..5 + end_rel];
            validate_xml_declaration(decl_body)?;
            self.pos += 5 + end_rel + 2;
        }
        self.skip_ws_and_comments()?;
        if self.remaining().starts_with("<!DOCTYPE") {
            let rem = self.remaining();
            if !rem[9..].starts_with(is_xml_ascii_whitespace) {
                return Err(SandboxError::InvalidPolicy(
                    "malformed <!DOCTYPE ...> declaration in entitlements plist".to_owned(),
                ));
            }
            let mut in_quote: Option<char> = None;
            let mut end_rel = None;
            for (idx, ch) in rem.char_indices().skip(9) {
                match in_quote {
                    Some(q) => {
                        if ch == q {
                            in_quote = None;
                        }
                    }
                    None => match ch {
                        '"' | '\'' => in_quote = Some(ch),
                        '[' => {
                            return Err(SandboxError::InvalidPolicy(
                                "entitlements plist must not contain internal DTD entity subsets"
                                    .to_owned(),
                            ));
                        }
                        '>' => {
                            end_rel = Some(idx);
                            break;
                        }
                        _ => {}
                    },
                }
            }
            let Some(end) = end_rel else {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated <!DOCTYPE ...> declaration in entitlements plist".to_owned(),
                ));
            };
            self.pos += end + 1;
        }
        self.skip_ws_and_comments()
    }

    fn parse_root(&mut self) -> Result<BTreeMap<String, EntitlementValue>, SandboxError> {
        self.skip_prolog()?;
        let (tag_name, self_closing) = self.parse_open_tag()?;
        if tag_name != "plist" {
            return Err(SandboxError::InvalidPolicy(format!(
                "expected root <plist> element, found <{tag_name}>"
            )));
        }
        if self_closing {
            return Err(SandboxError::InvalidPolicy(
                "root <plist/> element must contain a top-level <dict>".to_owned(),
            ));
        }

        self.skip_ws_and_comments()?;
        let (dict_tag, dict_self_closing) = self.parse_open_tag()?;
        if dict_tag != "dict" {
            return Err(SandboxError::InvalidPolicy(format!(
                "expected top-level <dict> inside <plist>, found <{dict_tag}>"
            )));
        }
        let entries = if dict_self_closing {
            BTreeMap::new()
        } else {
            self.parse_dict_body(1)?
        };

        self.skip_ws_and_comments()?;
        self.expect_close_tag("plist")?;
        self.skip_ws_and_comments()?;
        if !self.remaining().is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "unexpected trailing content after </plist>".to_owned(),
            ));
        }
        Ok(entries)
    }

    fn parse_dict_body(
        &mut self,
        depth: usize,
    ) -> Result<BTreeMap<String, EntitlementValue>, SandboxError> {
        if depth > MAX_PLIST_NESTING_DEPTH {
            return Err(SandboxError::InvalidPolicy(format!(
                "entitlements plist exceeds maximum nesting depth ({MAX_PLIST_NESTING_DEPTH})"
            )));
        }

        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.remaining().starts_with("</dict") {
                self.expect_close_tag("dict")?;
                return Ok(map);
            }
            if self.remaining().is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed <dict> element in entitlements plist".to_owned(),
                ));
            }

            let (key_tag, key_self_closing) = self.parse_open_tag()?;
            if key_tag != "key" {
                return Err(SandboxError::InvalidPolicy(format!(
                    "expected <key> inside <dict>, found <{key_tag}>"
                )));
            }
            if key_self_closing {
                return Err(SandboxError::InvalidPolicy(
                    "empty self-closing <key/> inside <dict>".to_owned(),
                ));
            }
            let raw_key = self.parse_text_until_close("key")?;
            let key = decode_xml_entities(raw_key)?;
            if key.is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "entitlements plist contains empty <key>".to_owned(),
                ));
            }
            if key != key.trim() {
                return Err(SandboxError::InvalidPolicy(
                    "entitlements plist <key> must not contain leading or trailing whitespace"
                        .to_owned(),
                ));
            }
            if key.chars().any(char::is_control) {
                return Err(SandboxError::InvalidPolicy(
                    "entitlements plist <key> must not contain control characters".to_owned(),
                ));
            }
            if map.contains_key(&key) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "duplicate entitlement key `{key}` in plist <dict>"
                )));
            }

            self.skip_ws_and_comments()?;
            if self.remaining().starts_with("</dict") {
                return Err(SandboxError::InvalidPolicy(format!(
                    "missing value element for entitlement key `{key}`"
                )));
            }
            let value = self.parse_value(depth + 1)?;
            map.insert(key, value);
        }
    }

    fn parse_array_body(&mut self, depth: usize) -> Result<Vec<EntitlementValue>, SandboxError> {
        if depth > MAX_PLIST_NESTING_DEPTH {
            return Err(SandboxError::InvalidPolicy(format!(
                "entitlements plist exceeds maximum nesting depth ({MAX_PLIST_NESTING_DEPTH})"
            )));
        }

        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.remaining().starts_with("</array") {
                self.expect_close_tag("array")?;
                return Ok(items);
            }
            if self.remaining().is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed <array> element in entitlements plist".to_owned(),
                ));
            }
            items.push(self.parse_value(depth + 1)?);
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<EntitlementValue, SandboxError> {
        let (tag, self_closing) = self.parse_open_tag()?;
        match tag.as_str() {
            "true" => {
                if !self_closing {
                    let body = self.parse_text_until_close("true")?;
                    if !body.is_empty() {
                        return Err(SandboxError::InvalidPolicy(
                            "malformed <true> element with text or whitespace content".to_owned(),
                        ));
                    }
                }
                Ok(EntitlementValue::Bool(true))
            }
            "false" => {
                if !self_closing {
                    let body = self.parse_text_until_close("false")?;
                    if !body.is_empty() {
                        return Err(SandboxError::InvalidPolicy(
                            "malformed <false> element with text or whitespace content".to_owned(),
                        ));
                    }
                }
                Ok(EntitlementValue::Bool(false))
            }
            "string" => {
                if self_closing {
                    Ok(EntitlementValue::String(String::new()))
                } else {
                    let raw = self.parse_text_until_close("string")?;
                    Ok(EntitlementValue::String(decode_xml_entities(raw)?))
                }
            }
            "integer" => {
                if self_closing {
                    return Err(SandboxError::InvalidPolicy(
                        "empty self-closing <integer/> element in entitlements plist".to_owned(),
                    ));
                }
                let raw = self.parse_text_until_close("integer")?;
                let parsed = trim_xml_ws(raw).parse::<i64>().map_err(|_| {
                    SandboxError::InvalidPolicy("invalid <integer> value in entitlements".into())
                })?;
                Ok(EntitlementValue::Integer(parsed))
            }
            "array" => {
                if self_closing {
                    Ok(EntitlementValue::Array(Vec::new()))
                } else {
                    Ok(EntitlementValue::Array(self.parse_array_body(depth)?))
                }
            }
            "dict" => {
                if self_closing {
                    Ok(EntitlementValue::Dict(BTreeMap::new()))
                } else {
                    Ok(EntitlementValue::Dict(self.parse_dict_body(depth)?))
                }
            }
            other => Err(SandboxError::InvalidPolicy(format!(
                "unsupported or unexpected XML tag <{other}> in entitlements plist"
            ))),
        }
    }

    fn parse_open_tag(&mut self) -> Result<(String, bool), SandboxError> {
        let rem = self.remaining();
        if !rem.starts_with('<') || rem.starts_with("</") || rem.starts_with("<!") {
            return Err(SandboxError::InvalidPolicy(
                "expected opening XML tag in entitlements plist".to_owned(),
            ));
        }

        let mut in_quote: Option<char> = None;
        let mut end_idx = None;
        for (idx, ch) in rem.char_indices().skip(1) {
            match in_quote {
                Some(q) => {
                    if ch == q {
                        in_quote = None;
                    }
                }
                None => match ch {
                    '"' | '\'' => in_quote = Some(ch),
                    '<' => {
                        return Err(SandboxError::InvalidPolicy(
                            "unexpected `<` inside XML opening tag".to_owned(),
                        ));
                    }
                    '>' => {
                        end_idx = Some(idx);
                        break;
                    }
                    _ => {}
                },
            }
        }

        let Some(end) = end_idx else {
            return Err(SandboxError::InvalidPolicy(
                "unterminated XML opening tag in entitlements plist".to_owned(),
            ));
        };

        let raw_inner = &rem[1..end];
        if raw_inner.is_empty() || raw_inner.starts_with(is_xml_ascii_whitespace) {
            return Err(SandboxError::InvalidPolicy(
                "malformed XML opening tag in entitlements plist".to_owned(),
            ));
        }
        let (content, self_closing) = if let Some(stripped) = raw_inner.strip_suffix('/') {
            (stripped, true)
        } else {
            (raw_inner, false)
        };

        let tag_name: String = content
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if tag_name.is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "malformed XML tag name in entitlements plist".to_owned(),
            ));
        }

        let rest = &content[tag_name.len()..];
        if !rest.is_empty() && !rest.starts_with(is_xml_ascii_whitespace) {
            return Err(SandboxError::InvalidPolicy(format!(
                "malformed XML opening tag `<{tag_name}>` in entitlements plist"
            )));
        }
        let attrs = trim_xml_ws(rest);
        if tag_name == "plist" {
            if !attrs.is_empty() && attrs != r#"version="1.0""# && attrs != "version='1.0'" {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected or invalid attributes on <plist> in entitlements plist: `{attrs}`"
                )));
            }
        } else if !attrs.is_empty() {
            return Err(SandboxError::InvalidPolicy(format!(
                "unexpected attributes on <{tag_name}> in entitlements plist"
            )));
        }

        self.pos += end + 1;
        Ok((tag_name, self_closing))
    }

    fn expect_close_tag(&mut self, expected: &str) -> Result<(), SandboxError> {
        let rem = self.remaining();
        if !rem.starts_with("</") {
            return Err(SandboxError::InvalidPolicy(format!(
                "expected closing tag </{expected}> in entitlements plist"
            )));
        }
        let Some(end) = rem.find('>') else {
            return Err(SandboxError::InvalidPolicy(format!(
                "unterminated closing tag </{expected}> in entitlements plist"
            )));
        };
        let raw_actual = &rem[2..end];
        if raw_actual.starts_with(is_xml_ascii_whitespace) {
            return Err(SandboxError::InvalidPolicy(format!(
                "malformed closing tag </{raw_actual}> with leading whitespace in entitlements plist"
            )));
        }
        let actual = trim_end_xml_ws(raw_actual);
        if actual != expected {
            return Err(SandboxError::InvalidPolicy(format!(
                "mismatched closing tag: expected </{expected}>, found </{actual}>"
            )));
        }
        self.pos += end + 1;
        Ok(())
    }

    fn parse_text_until_close(&mut self, expected: &str) -> Result<&'a str, SandboxError> {
        let rem = self.remaining();
        let Some(lt_idx) = rem.find('<') else {
            return Err(SandboxError::InvalidPolicy(format!(
                "unclosed <{expected}> element in entitlements plist"
            )));
        };
        let text = &rem[..lt_idx];
        self.pos += lt_idx;
        self.expect_close_tag(expected)?;
        Ok(text)
    }
}

fn decode_xml_entities(input: &str) -> Result<String, SandboxError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(SandboxError::InvalidPolicy(
                "unterminated XML entity reference in entitlements plist".to_owned(),
            ));
        };
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unsupported XML entity `&{other};` in entitlements plist"
                )));
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Validates a POSIX path before embedding it into a Seatbelt (SBPL) string literal.
///
/// Rejects empty, relative, root (`/`), trailing-slash, current/parent-directory (`.` / `..`),
/// NUL/newline/control-character, and SBPL metacharacter (`"`, `\`, `(`, `)`, `;`) paths to
/// prevent Seatbelt profile injection and runtime compilation errors.
pub fn validate_sbpl_path(path: &Path) -> Result<String, SandboxError> {
    let raw = path.to_str().ok_or_else(|| {
        SandboxError::InvalidPolicy("Seatbelt path must be valid UTF-8".to_owned())
    })?;
    validate_sbpl_posix_path_str(raw)?;
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not contain `.` or `..` directory traversal segments".to_owned(),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_sbpl_posix_path_str(raw: &str) -> Result<(), SandboxError> {
    if raw.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not be empty".to_owned(),
        ));
    }
    if !raw.starts_with('/') {
        return Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt path must be an absolute POSIX path starting with `/`, got `{raw}`"
        )));
    }
    if raw == "/" {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not be the root directory `/`".to_owned(),
        ));
    }
    if raw.ends_with('/') {
        return Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt path must not have a trailing `/`, got `{raw}`"
        )));
    }
    for ch in raw.chars() {
        if matches!(ch, '"' | '\\' | '(' | ')' | ';' | '\0' | '\n' | '\r') || ch.is_control() {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt path contains forbidden control or SBPL metacharacters".to_owned(),
            ));
        }
    }
    if raw
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not contain empty, `.`, or `..` path segments".to_owned(),
        ));
    }
    Ok(())
}

/// Validates that a target executable path exists, resolves to a regular file, and (on Unix)
/// has at least one execute permission bit set before wrapping it inside `/usr/bin/sandbox-exec`.
///
/// Because `/usr/bin/sandbox-exec` itself exists on macOS, `Command::spawn` succeeds
/// synchronously even when the wrapped target binary is missing or non-executable, allowing
/// callers to observe a transient live wrapper process before `sandbox-exec` fails its
/// internal `execve`. Failing closed here guarantees synchronous [`SandboxError::SpawnFailed`]
/// behavior matching direct `execve` / `CreateProcessW` executors.
pub fn validate_seatbelt_target_executable(path: &Path) -> Result<(), SandboxError> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        SandboxError::SpawnFailed(format!(
            "target executable `{}` is not accessible: {err}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(SandboxError::SpawnFailed(format!(
            "target executable `{}` is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "target executable `{}` does not have execute permission bits set",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Builder for hardened per-spawn macOS Seatbelt (SBPL) profiles.
#[derive(Debug, Clone, Default)]
pub struct SeatbeltProfileBuilder;

impl SeatbeltProfileBuilder {
    /// Constructs a hardened per-spawn Seatbelt SBPL profile for `spec` and `policy`.
    ///
    /// Starts from [`DEFAULT_HELPER_SEATBELT_PROFILE`] and appends strictly validated
    /// read-only + executable-mapping rules for `spec.program` (plus its canonicalized
    /// realpath on macOS when symlinks such as `/var` -> `/private/var` apply) and
    /// `policy.readonly_mounts`.
    pub fn build_for_spec(
        spec: &SandboxSpawnSpec,
        policy: &SandboxPolicy,
    ) -> Result<String, SandboxError> {
        policy.validate_hardened()?;
        spec.validate()?;

        let program_path = validate_sbpl_path(&spec.program)?;
        #[cfg(target_os = "macos")]
        let program_paths = {
            let mut paths = vec![program_path];
            if let Ok(canonical) = std::fs::canonicalize(&spec.program)
                && let Ok(canonical_str) = validate_sbpl_path(&canonical)
                && !paths.contains(&canonical_str)
            {
                paths.push(canonical_str);
            }
            paths
        };
        #[cfg(not(target_os = "macos"))]
        let program_paths = vec![program_path];

        let mut mount_paths = Vec::with_capacity(policy.readonly_mounts.len());
        for mount in &policy.readonly_mounts {
            let validated = validate_sbpl_path(mount)?;
            if !mount_paths.contains(&validated) {
                mount_paths.push(validated);
            }
            #[cfg(target_os = "macos")]
            if let Ok(canonical) = std::fs::canonicalize(mount)
                && let Ok(canonical_str) = validate_sbpl_path(&canonical)
                && !mount_paths.contains(&canonical_str)
            {
                mount_paths.push(canonical_str);
            }
        }

        let profile = render_seatbelt_profile(&program_paths, &mount_paths);
        validate_seatbelt_profile(&profile)?;
        Ok(profile)
    }

    /// Constructs a hardened Seatbelt SBPL profile from explicit POSIX path strings
    /// (useful for cross-platform profile generation and verification on Linux/Windows CI).
    pub fn build_for_posix_paths(
        program: &str,
        readonly_mounts: &[&str],
        policy: &SandboxPolicy,
    ) -> Result<String, SandboxError> {
        policy.validate_hardened()?;
        validate_sbpl_posix_path_str(program)?;

        let mut mount_paths = Vec::with_capacity(readonly_mounts.len());
        for mount in readonly_mounts {
            validate_sbpl_posix_path_str(mount)?;
            let owned = (*mount).to_owned();
            if !mount_paths.contains(&owned) {
                mount_paths.push(owned);
            }
        }

        let profile = render_seatbelt_profile(&[program.to_owned()], &mount_paths);
        validate_seatbelt_profile(&profile)?;
        Ok(profile)
    }
}

fn render_seatbelt_profile(program_paths: &[String], mount_paths: &[String]) -> String {
    let mut out = String::from(DEFAULT_HELPER_SEATBELT_PROFILE.trim_end());
    out.push('\n');

    out.push_str("\n;; Strictly allowlisted executable literal(s) for initial spawn only.\n");
    out.push_str(";; Seatbelt SBPL requires one operation per `(allow ...)` form.\n");
    for exe in program_paths {
        out.push_str("(allow file-read* (literal \"");
        out.push_str(exe);
        out.push_str("\"))\n");
        out.push_str("(allow file-map-executable (literal \"");
        out.push_str(exe);
        out.push_str("\"))\n");
        out.push_str("(allow process-exec (literal \"");
        out.push_str(exe);
        out.push_str("\"))\n");
    }

    if !mount_paths.is_empty() {
        out.push_str("\n;; Policy-validated read-only mounts (zero write permissions).\n");
        for mount in mount_paths {
            out.push_str("(allow file-read* (subpath \"");
            out.push_str(mount);
            out.push_str("\"))\n");
        }
    }

    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SExpr {
    Atom(String),
    Str(String),
    List(Vec<Self>),
}

/// Validates a macOS Seatbelt (SBPL) profile against Veil's strict default-deny allowlist.
///
/// Enforces:
/// - Bounded size, bounded nesting depth (`<= 32`), no NUL bytes, balanced parentheses, and
///   well-formed string literals.
/// - Strict top-level form allowlist: first form MUST be `(version 1)`; all remaining top-level
///   forms MUST be `(deny ...)` or `(allow ...)` (rejecting `(import ...)`, `(define ...)`,
///   `(let ...)`, `(lambda ...)`, `(eval ...)`, `(apply ...)`, `(load ...)`, `(with-filter ...)`,
///   and bare atoms/strings).
/// - `(deny default)` MUST appear unconditionally before any `(allow ...)` directive.
/// - Every `(deny ...)` form MUST be a strictly unconditional two-element `(deny <operation>)`
///   directive (preventing `TinyScheme` call-by-value side-effect smuggling in filter positions),
///   and all 8 mandatory denies (`default`, `network*`, `file-write*`, `ipc-posix-shm*`,
///   `mach-lookup`, `sysctl-write`, `process-fork`, `process-exec*`) MUST be present.
/// - Every `(allow ...)` form MUST name a single allowlisted helper operation with strictly
///   allowlisted filter expressions (`file-read*`, `file-read-data`, `file-map-executable`,
///   `file-read-metadata`, `sysctl-read`, `signal (target self)`, `process-info* (target self)`,
///   and `process-exec` restricted strictly to validated `(literal "/...")` paths).
pub fn validate_seatbelt_profile(profile: &str) -> Result<(), SandboxError> {
    if profile.len() > MAX_SBPL_BYTES {
        return Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt profile exceeds maximum allowed size ({MAX_SBPL_BYTES} bytes)"
        )));
    }
    if profile.contains('\0') {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt profile must not contain NUL bytes".to_owned(),
        ));
    }

    let forms = parse_sbpl_forms(profile)?;
    if forms.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt profile must not be empty".to_owned(),
        ));
    }

    if !is_version_1(&forms[0]) {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt profile must begin with `(version 1)`".to_owned(),
        ));
    }

    let mut denies = RequiredDenies::default();
    for form in forms.iter().skip(1) {
        let SExpr::List(items) = form else {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt profile top-level entries must be S-expression lists".to_owned(),
            ));
        };
        let Some(SExpr::Atom(head)) = items.first() else {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt profile top-level form must start with an operation keyword".to_owned(),
            ));
        };
        match head.as_str() {
            "deny" => audit_sbpl_deny_form(items, &mut denies)?,
            "allow" => {
                if !denies.default {
                    return Err(SandboxError::InvalidPolicy(
                        "Seatbelt `(deny default)` must appear before any `(allow ...)` directive"
                            .to_owned(),
                    ));
                }
                audit_sbpl_allow_form(items)?;
            }
            other => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "Seatbelt profile contains unallowlisted top-level form `({other} ...)`"
                )));
            }
        }
        check_forbidden_pasteboard_ref(form)?;
    }

    denies.ensure_all_present()
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct RequiredDenies {
    default: bool,
    network: bool,
    file_write: bool,
    process_fork: bool,
    ipc_shm: bool,
    mach_lookup: bool,
    sysctl_write: bool,
    process_exec: bool,
}

impl RequiredDenies {
    fn ensure_all_present(&self) -> Result<(), SandboxError> {
        let missing: Vec<&str> = [
            (!self.default, "(deny default)"),
            (!self.network, "(deny network*)"),
            (!self.file_write, "(deny file-write*)"),
            (!self.process_fork, "(deny process-fork)"),
            (!self.ipc_shm, "(deny ipc-posix-shm*)"),
            (!self.mach_lookup, "(deny mach-lookup)"),
            (!self.sysctl_write, "(deny sysctl-write)"),
            (!self.process_exec, "(deny process-exec*)"),
        ]
        .into_iter()
        .filter_map(|(is_missing, label)| is_missing.then_some(label))
        .collect();

        if !missing.is_empty() {
            return Err(SandboxError::InvalidPolicy(format!(
                "Seatbelt profile missing required unconditional deny directives: {}",
                missing.join(", ")
            )));
        }
        Ok(())
    }
}

fn is_version_1(expr: &SExpr) -> bool {
    matches!(
        expr,
        SExpr::List(items)
            if items.len() == 2
                && matches!(&items[0], SExpr::Atom(a) if a == "version")
                && matches!(&items[1], SExpr::Atom(v) if v == "1")
    )
}

fn is_valid_sbpl_atom(atom: &str) -> bool {
    let mut bytes = atom.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'*' | b'-'))
}

fn is_valid_sbpl_identifier(atom: &str) -> bool {
    let mut bytes = atom.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'*' | b'-'))
}

#[derive(Clone, Copy)]
enum SbplPathFilterPolicy {
    NonRootLiteralOrSubpath,
    AllowRootLiteralAndSubpath,
    NonRootLiteralOnly,
}

fn audit_sbpl_deny_form(items: &[SExpr], denies: &mut RequiredDenies) -> Result<(), SandboxError> {
    if items.len() != 2 {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(deny ...)` forms must be strictly unconditional two-element `(deny <operation>)` directives"
                .to_owned(),
        ));
    }
    let SExpr::Atom(action) = &items[1] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(deny ...)` operation must be an atom".to_owned(),
        ));
    };
    if !is_valid_sbpl_identifier(action) {
        return Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt `(deny ...)` operation `{action}` is not a valid ASCII identifier"
        )));
    }

    match action.as_str() {
        "default" => denies.default = true,
        "network*" => denies.network = true,
        "file-write*" => denies.file_write = true,
        "process-fork" => denies.process_fork = true,
        "ipc-posix-shm*" => denies.ipc_shm = true,
        "mach-lookup" => denies.mach_lookup = true,
        "sysctl-write" => denies.sysctl_write = true,
        "process-exec*" => denies.process_exec = true,
        _ => {}
    }

    Ok(())
}

fn audit_sbpl_allow_form(items: &[SExpr]) -> Result<(), SandboxError> {
    if items.len() < 2 {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(allow ...)` form must specify a single allowlisted operation".to_owned(),
        ));
    }
    let SExpr::Atom(action) = &items[1] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(allow ...)` operation must be an atom".to_owned(),
        ));
    };

    let filters = &items[2..];
    match action.as_str() {
        "file-read*" | "file-map-executable" => {
            if filters.is_empty() {
                return Err(SandboxError::InvalidPolicy(format!(
                    "Seatbelt `(allow {action})` must include at least one explicit `(literal ...)` or `(subpath ...)` filter"
                )));
            }
            for filter in filters {
                validate_sbpl_path_filter(filter, SbplPathFilterPolicy::NonRootLiteralOrSubpath)?;
            }
            Ok(())
        }
        "file-read-data" => {
            if filters.is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "Seatbelt `(allow file-read-data)` must include at least one explicit `(literal ...)` or `(subpath ...)` filter"
                        .to_owned(),
                ));
            }
            for filter in filters {
                validate_sbpl_path_filter(
                    filter,
                    SbplPathFilterPolicy::AllowRootLiteralAndSubpath,
                )?;
            }
            Ok(())
        }
        "file-read-metadata" => {
            for filter in filters {
                validate_sbpl_path_filter(
                    filter,
                    SbplPathFilterPolicy::AllowRootLiteralAndSubpath,
                )?;
            }
            Ok(())
        }
        "sysctl-read" => {
            for filter in filters {
                validate_sbpl_sysctl_filter(filter)?;
            }
            Ok(())
        }
        "signal" | "process-info*" => {
            if filters.len() != 1 || !is_target_self_filter(&filters[0]) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "Seatbelt `(allow {action} ...)` must be scoped strictly to `(target self)`"
                )));
            }
            Ok(())
        }
        "process-exec" => {
            if filters.is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "Seatbelt `(allow process-exec ...)` must include at least one explicit `(literal \"/...\")` filter"
                        .to_owned(),
                ));
            }
            for filter in filters {
                validate_sbpl_path_filter(filter, SbplPathFilterPolicy::NonRootLiteralOnly)?;
            }
            Ok(())
        }
        other => Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt profile contains unallowlisted or forbidden allow action `{other}`"
        ))),
    }
}

fn validate_sbpl_path_filter(
    expr: &SExpr,
    policy: SbplPathFilterPolicy,
) -> Result<(), SandboxError> {
    let SExpr::List(sub) = expr else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt file/exec allow filter must be a `(literal \"/...\")` or `(subpath \"/...\")` list"
                .to_owned(),
        ));
    };
    if sub.len() != 2 {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path filter must contain exactly a filter kind and a path string literal"
                .to_owned(),
        ));
    }
    let SExpr::Atom(kind) = &sub[0] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path filter kind must be an atom".to_owned(),
        ));
    };
    let SExpr::Str(path) = &sub[1] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path filter target must be a string literal".to_owned(),
        ));
    };

    match kind.as_str() {
        "literal"
            if matches!(policy, SbplPathFilterPolicy::AllowRootLiteralAndSubpath)
                && path == "/" =>
        {
            Ok(())
        }
        "literal" => validate_sbpl_posix_path_str(path),
        "subpath"
            if matches!(
                policy,
                SbplPathFilterPolicy::NonRootLiteralOrSubpath
                    | SbplPathFilterPolicy::AllowRootLiteralAndSubpath
            ) =>
        {
            validate_sbpl_posix_path_str(path)
        }
        "subpath" => Err(SandboxError::InvalidPolicy(
            "Seatbelt `(allow process-exec ...)` must not use `(subpath ...)`; only `(literal \"/...\")` is permitted"
                .to_owned(),
        )),
        other => Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt allow form contains unallowlisted filter `({other} ...)`"
        ))),
    }
}

fn validate_sbpl_sysctl_filter(expr: &SExpr) -> Result<(), SandboxError> {
    let SExpr::List(sub) = expr else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(allow sysctl-read ...)` filter must be `(sysctl-name \"...\")`".to_owned(),
        ));
    };
    if sub.len() != 2 {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(sysctl-name ...)` filter must contain exactly one string argument"
                .to_owned(),
        ));
    }
    let SExpr::Atom(kind) = &sub[0] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt sysctl filter kind must be an atom".to_owned(),
        ));
    };
    let SExpr::Str(name) = &sub[1] else {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(sysctl-name ...)` target must be a string literal".to_owned(),
        ));
    };
    if kind != "sysctl-name" || name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt `(allow sysctl-read ...)` only permits non-empty `(sysctl-name \"...\")` filters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn is_target_self_filter(expr: &SExpr) -> bool {
    matches!(
        expr,
        SExpr::List(sub)
            if sub.len() == 2
                && matches!(&sub[0], SExpr::Atom(k) if k == "target")
                && matches!(&sub[1], SExpr::Atom(v) if v == "self")
    )
}

fn check_forbidden_pasteboard_ref(expr: &SExpr) -> Result<(), SandboxError> {
    match expr {
        SExpr::Str(s) if s.contains("com.apple.pasteboard") => Err(SandboxError::InvalidPolicy(
            "Seatbelt profile must not allow pasteboard Mach lookup".to_owned(),
        )),
        SExpr::List(items) => {
            for item in items {
                check_forbidden_pasteboard_ref(item)?;
            }
            Ok(())
        }
        SExpr::Atom(_) | SExpr::Str(_) => Ok(()),
    }
}

const fn is_sbpl_ascii_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn push_sbpl_expr(stack: &mut [Vec<SExpr>], top_level: &mut Vec<SExpr>, expr: SExpr) {
    if let Some(parent) = stack.last_mut() {
        parent.push(expr);
    } else {
        top_level.push(expr);
    }
}

fn parse_sbpl_forms(input: &str) -> Result<Vec<SExpr>, SandboxError> {
    let mut stack: Vec<Vec<SExpr>> = Vec::new();
    let mut top_level = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if is_sbpl_ascii_whitespace(ch) {
            let _ = chars.next();
            continue;
        }
        if ch.is_whitespace() {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt profile must not contain non-ASCII or vertical whitespace".to_owned(),
            ));
        }
        if ch == ';' {
            for c in chars.by_ref() {
                if matches!(c, '\n' | '\r') {
                    break;
                }
            }
            continue;
        }
        if ch == '(' {
            let _ = chars.next();
            if stack.len() >= MAX_SBPL_NESTING_DEPTH {
                return Err(SandboxError::InvalidPolicy(format!(
                    "Seatbelt profile exceeds maximum nesting depth ({MAX_SBPL_NESTING_DEPTH})"
                )));
            }
            stack.push(Vec::new());
            continue;
        }
        if ch == ')' {
            let _ = chars.next();
            let Some(completed) = stack.pop() else {
                return Err(SandboxError::InvalidPolicy(
                    "unbalanced closing parenthesis `)` in Seatbelt profile".to_owned(),
                ));
            };
            push_sbpl_expr(&mut stack, &mut top_level, SExpr::List(completed));
            continue;
        }
        if ch == '"' {
            let _ = chars.next();
            let mut literal = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '\\' {
                    return Err(SandboxError::InvalidPolicy(
                        "Seatbelt string literals must not contain backslash escape sequences"
                            .to_owned(),
                    ));
                }
                if c == '"' {
                    closed = true;
                    break;
                }
                literal.push(c);
            }
            if !closed {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated string literal in Seatbelt profile".to_owned(),
                ));
            }
            push_sbpl_expr(&mut stack, &mut top_level, SExpr::Str(literal));
            continue;
        }

        let mut atom = String::new();
        while let Some(&c) = chars.peek() {
            if is_sbpl_ascii_whitespace(c) || matches!(c, '(' | ')' | ';' | '"') {
                break;
            }
            if c.is_whitespace() {
                return Err(SandboxError::InvalidPolicy(
                    "Seatbelt profile must not contain non-ASCII or vertical whitespace".to_owned(),
                ));
            }
            atom.push(c);
            let _ = chars.next();
        }
        if !is_valid_sbpl_atom(&atom) {
            return Err(SandboxError::InvalidPolicy(format!(
                "Seatbelt profile contains invalid atom `{atom}`"
            )));
        }
        push_sbpl_expr(&mut stack, &mut top_level, SExpr::Atom(atom));
    }

    if !stack.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "unbalanced opening parenthesis `(` in Seatbelt profile".to_owned(),
        ));
    }

    Ok(top_level)
}

/// Observed state of a single macOS code-signing entitlement queried from the kernel via
/// `Security.framework`'s `SecTaskCopyValueForEntitlement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentEntitlementState {
    /// Entitlement key is absent from the process's kernel-verified code signature.
    Absent,
    /// Entitlement is present with explicit Core Foundation boolean value `false`.
    BoolFalse,
    /// Entitlement is present with Core Foundation boolean value `true`.
    BoolTrue,
    /// Entitlement is present with a non-boolean value (e.g., string, array, dict, or number).
    PresentNonFalse,
    /// Querying the entitlement failed (`SecTask` error or null task handle); fails closed.
    Error,
}

/// Evaluates whether the current process's kernel-verified App Sandbox entitlements **and**
/// Seatbelt probe jointly prove that outbound networking is strictly denied.
///
/// Apple's App Sandbox system profile (`application.sb`) implements
/// `com.apple.security.network.client` using filtered rules such as
/// `(allow network-outbound (remote ip))`, which causes unfiltered
/// `sandbox_check(pid, "network-outbound", SANDBOX_FILTER_NONE)` to return `1` (denied) even
/// when outbound TCP/UDP connections are actually permitted. To prevent that false positive,
/// this helper fails closed (`false`) unless:
/// 1. `com.apple.security.app-sandbox` is explicitly `CFBoolean(true)`,
/// 2. `com.apple.security.inherit`, `com.apple.security.network.client`,
///    `com.apple.security.network.server`, and `com.apple.security.temporary-exception.sbpl`
///    are each [`ParentEntitlementState::Absent`] or [`ParentEntitlementState::BoolFalse`]
///    (requiring `com.apple.security.inherit` to be disabled prevents an inherited helper from
///    falsely reporting outbound network denial when its parent held `network.client`), and
/// 3. `sandbox_check_denied` is `true` (`sandbox_check` with `SANDBOX_CHECK_NO_REPORT` returned `> 0`).
#[must_use]
pub const fn parent_entitlements_deny_outbound_network(
    app_sandbox: Option<bool>,
    inherit: ParentEntitlementState,
    network_client: ParentEntitlementState,
    network_server: ParentEntitlementState,
    temp_exception_sbpl: ParentEntitlementState,
    sandbox_check_denied: bool,
) -> bool {
    const fn is_explicitly_disabled(state: ParentEntitlementState) -> bool {
        matches!(
            state,
            ParentEntitlementState::Absent | ParentEntitlementState::BoolFalse
        )
    }

    matches!(app_sandbox, Some(true))
        && is_explicitly_disabled(inherit)
        && is_explicitly_disabled(network_client)
        && is_explicitly_disabled(network_server)
        && is_explicitly_disabled(temp_exception_sbpl)
        && sandbox_check_denied
}

#[cfg(target_os = "macos")]
const SANDBOX_FILTER_NONE: libc::c_int = 0;

#[cfg(target_os = "macos")]
const SANDBOX_CHECK_NO_REPORT: libc::c_int = 0x4000_0000;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn sandbox_check(
        pid: libc::pid_t,
        operation: *const libc::c_char,
        filter_type: libc::c_int,
        ...
    ) -> libc::c_int;
}

#[cfg(target_os = "macos")]
mod macos_sec_task {
    use core::ffi::c_void;
    use core::ptr;

    use core_foundation::base::{CFAllocatorRef, CFEqual, CFRelease, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::error::CFErrorRef;
    use core_foundation::string::{CFString, CFStringRef};

    use super::ParentEntitlementState;

    #[repr(C)]
    struct __SecTask {
        _private: [u8; 0],
    }
    type SecTaskRef = *mut __SecTask;

    #[link(name = "Security", kind = "framework")]
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn SecTaskCreateFromSelf(allocator: CFAllocatorRef) -> SecTaskRef;
        fn SecTaskCopyValueForEntitlement(
            task: SecTaskRef,
            entitlement: CFStringRef,
            error: *mut CFErrorRef,
        ) -> CFTypeRef;
    }

    pub(super) struct OwnedSecTask(SecTaskRef);

    impl Drop for OwnedSecTask {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let raw: CFTypeRef = self.0.cast::<c_void>().cast_const();
            // SAFETY: `self.0` is a valid non-null `SecTaskRef` returned by
            // `SecTaskCreateFromSelf` under the Core Foundation Create Rule and is released
            // exactly once on drop.
            unsafe { CFRelease(raw) };
        }
    }

    struct OwnedCfType(CFTypeRef);

    impl Drop for OwnedCfType {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid non-null `CFTypeRef` returned by
            // `SecTaskCopyValueForEntitlement` under the Core Foundation Copy Rule and is
            // released exactly once on drop.
            unsafe { CFRelease(self.0) };
        }
    }

    #[allow(unsafe_code)]
    fn release_cf_error(err: CFErrorRef) {
        if !err.is_null() {
            let raw: CFTypeRef = err.cast::<c_void>().cast_const();
            // SAFETY: `err` is a non-null `CFErrorRef` written by
            // `SecTaskCopyValueForEntitlement` under the Core Foundation Create Rule.
            unsafe { CFRelease(raw) };
        }
    }

    #[allow(unsafe_code)]
    fn cf_type_equals(lhs: CFTypeRef, rhs: CFTypeRef) -> bool {
        // SAFETY: Both `lhs` and `rhs` are valid non-null Core Foundation object references.
        unsafe { CFEqual(lhs, rhs) != 0 }
    }

    #[allow(unsafe_code)]
    pub(super) fn create_self_task() -> Option<OwnedSecTask> {
        // SAFETY: Passing NULL selects the default Core Foundation allocator and queries the
        // current process's kernel-verified code-signature task object.
        let task = unsafe { SecTaskCreateFromSelf(ptr::null()) };
        if task.is_null() {
            None
        } else {
            Some(OwnedSecTask(task))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn copy_entitlement_state(task: &OwnedSecTask, key: &str) -> ParentEntitlementState {
        let cf_key = CFString::new(key);
        let key_ref: CFStringRef = cf_key.as_concrete_TypeRef();
        let mut error: CFErrorRef = ptr::null_mut();

        // SAFETY: `task.0` is a valid non-null `SecTaskRef`, `key_ref` is a valid `CFStringRef`
        // alive for the duration of the call, and `&raw mut error` points to an initialized
        // local `CFErrorRef` out-parameter.
        let raw_val = unsafe { SecTaskCopyValueForEntitlement(task.0, key_ref, &raw mut error) };
        let owned_val = if raw_val.is_null() {
            None
        } else {
            Some(OwnedCfType(raw_val))
        };
        let had_error = !error.is_null();
        release_cf_error(error);

        if had_error {
            return ParentEntitlementState::Error;
        }
        let Some(val) = owned_val else {
            return ParentEntitlementState::Absent;
        };

        let cf_true = CFBoolean::true_value();
        let cf_false = CFBoolean::false_value();
        if cf_type_equals(val.0, cf_true.as_CFTypeRef()) {
            ParentEntitlementState::BoolTrue
        } else if cf_type_equals(val.0, cf_false.as_CFTypeRef()) {
            ParentEntitlementState::BoolFalse
        } else {
            ParentEntitlementState::PresentNonFalse
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn kernel_process_is_sandboxed() -> bool {
    // SAFETY: `libc::getpid` is always safe to call and returns the current process PID.
    let pid = unsafe { libc::getpid() };
    // SAFETY: Passing a NULL operation and `SANDBOX_FILTER_NONE` (`0`) with zero variadic
    // arguments queries kernel sandbox status for `pid` without dereferencing any pointer
    // argument. `sandbox_check` returns >0 when sandboxed, 0 when unsandboxed, and -1 on
    // error (fail closed).
    let rc = unsafe { sandbox_check(pid, core::ptr::null(), SANDBOX_FILTER_NONE) };
    rc > 0
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn kernel_parent_denies_outbound_network() -> bool {
    let Some(task) = macos_sec_task::create_self_task() else {
        return false;
    };
    let app_sandbox = match macos_sec_task::copy_entitlement_state(&task, KEY_APP_SANDBOX) {
        ParentEntitlementState::BoolTrue => Some(true),
        ParentEntitlementState::BoolFalse => Some(false),
        ParentEntitlementState::Absent
        | ParentEntitlementState::PresentNonFalse
        | ParentEntitlementState::Error => None,
    };
    let inherit = macos_sec_task::copy_entitlement_state(&task, KEY_INHERIT);
    let network_client = macos_sec_task::copy_entitlement_state(&task, KEY_NETWORK_CLIENT);
    let network_server = macos_sec_task::copy_entitlement_state(&task, KEY_NETWORK_SERVER);
    let temp_exception_sbpl =
        macos_sec_task::copy_entitlement_state(&task, KEY_TEMP_EXCEPTION_SBPL);

    // SAFETY: `libc::getpid` is always safe to call and returns the current process PID.
    let pid = unsafe { libc::getpid() };
    let op = c"network-outbound".as_ptr();
    // SAFETY: `op` is a valid static NUL-terminated C string and
    // `SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT` takes zero variadic arguments while
    // suppressing noisy kernel sandbox violation log entries. `sandbox_check` returns >0
    // when denied, 0 when permitted, and -1 on error (fail closed to `false`).
    let rc = unsafe { sandbox_check(pid, op, SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT) };
    let sandbox_check_denied = rc > 0;

    parent_entitlements_deny_outbound_network(
        app_sandbox,
        inherit,
        network_client,
        network_server,
        temp_exception_sbpl,
        sandbox_check_denied,
    )
}

#[cfg(target_os = "macos")]
fn has_non_empty_sandbox_container_env() -> bool {
    std::env::var_os("APP_SANDBOX_CONTAINER_ID")
        .is_some_and(|val| val.to_str().is_some_and(|s| !s.trim().is_empty()))
}

/// Returns `true` strictly when the current process is verified to be running inside an active
/// macOS App Sandbox container.
///
/// On macOS this requires **both** a non-empty, non-whitespace `APP_SANDBOX_CONTAINER_ID`
/// environment variable **and** a positive kernel `sandbox_check(getpid(), NULL, 0)` result,
/// preventing environment-variable spoofing from downgrading sandbox confinement. On non-macOS
/// hosts this always returns `false`.
#[must_use]
pub fn is_inside_app_sandbox() -> bool {
    #[cfg(target_os = "macos")]
    {
        has_non_empty_sandbox_container_env() && kernel_process_is_sandboxed()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Observed or injected macOS App Sandbox confinement environment for the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacOsSandboxEnvironment {
    /// `true` when the current process is verified to run inside an active macOS App Sandbox container.
    pub inside_app_sandbox: bool,
    /// `true` when the current process is kernel-verified via both `Security.framework` `SecTask`
    /// entitlements (`com.apple.security.app-sandbox = true`, with `com.apple.security.inherit`,
    /// `network.client`, `network.server`, and `temporary-exception.sbpl` all absent or explicitly
    /// `false`) **and**
    /// `sandbox_check(getpid(), "network-outbound", SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT) > 0`
    /// to strictly deny outbound networking.
    pub parent_denies_outbound_network: bool,
}

impl MacOsSandboxEnvironment {
    /// Probes the live host environment.
    ///
    /// On non-macOS hosts this always returns both flags as `false`.
    #[must_use]
    pub fn detect() -> Self {
        let inside_app_sandbox = is_inside_app_sandbox();
        #[cfg(target_os = "macos")]
        let parent_denies_outbound_network =
            inside_app_sandbox && kernel_parent_denies_outbound_network();
        #[cfg(not(target_os = "macos"))]
        let parent_denies_outbound_network = false;
        Self {
            inside_app_sandbox,
            parent_denies_outbound_network,
        }
    }
}

/// Strategy used by [`MacOsAppSandboxExecutor`] to isolate helper child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacOsSandboxMode {
    /// Selects [`Self::AppSandboxInherit`] only when [`is_inside_app_sandbox`] verifies both a
    /// non-empty `APP_SANDBOX_CONTAINER_ID` and active kernel confinement; otherwise falls back
    /// to [`Self::SeatbeltProfile`].
    #[default]
    Auto,
    /// Relies on the inherited macOS App Sandbox container (`com.apple.security.inherit`).
    /// Fails closed if invoked outside an active App Sandbox container or if the parent sandbox
    /// allows outbound networking (such as `com.apple.security.network.client`) while the worker
    /// policy requires zero-network isolation.
    AppSandboxInherit,
    /// Wraps helper execution inside `/usr/bin/sandbox-exec` using a validated SBPL profile.
    SeatbeltProfile,
}

/// macOS App Sandbox & Seatbelt [`SandboxExecutor`] enforcing zero-network, zero-write
/// helper isolation over anonymous zero-disk memory pipes.
#[derive(Debug, Clone)]
pub struct MacOsAppSandboxExecutor {
    mode: MacOsSandboxMode,
    shared_memory_bytes: usize,
    verify_helper_codesign: Option<bool>,
    environment_override: Option<MacOsSandboxEnvironment>,
}

impl MacOsAppSandboxExecutor {
    /// Creates an executor using [`MacOsSandboxMode::Auto`] and default shared-memory sizing.
    ///
    /// Pre-spawn `codesign` entitlement verification defaults to `true` whenever the
    /// effective mode resolves to [`MacOsSandboxMode::AppSandboxInherit`] (including via
    /// [`MacOsSandboxMode::Auto`] inside an active App Sandbox container) and `false` for
    /// [`MacOsSandboxMode::SeatbeltProfile`], unless explicitly overridden via
    /// [`Self::with_verify_helper_codesign`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: MacOsSandboxMode::Auto,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            verify_helper_codesign: None,
            environment_override: None,
        }
    }

    /// Creates an executor configured with an explicit [`MacOsSandboxMode`].
    ///
    /// When the effective mode resolves to [`MacOsSandboxMode::AppSandboxInherit`],
    /// pre-spawn `codesign` entitlement verification defaults to `true` (fail-closed)
    /// unless explicitly overridden via [`Self::with_verify_helper_codesign`].
    #[must_use]
    pub const fn with_mode(mode: MacOsSandboxMode) -> Self {
        Self {
            mode,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            verify_helper_codesign: None,
            environment_override: None,
        }
    }

    /// Overrides the anonymous shared-memory region size allocated per spawned worker.
    #[must_use]
    pub const fn with_shared_memory_bytes(mut self, bytes: usize) -> Self {
        self.shared_memory_bytes = bytes;
        self
    }

    /// Explicitly enables or disables pre-spawn `codesign -d --entitlements :-` verification
    /// of helper binaries, overriding the effective-mode default.
    #[must_use]
    pub const fn with_verify_helper_codesign(mut self, verify: bool) -> Self {
        self.verify_helper_codesign = Some(verify);
        self
    }

    /// Injects a deterministic [`MacOsSandboxEnvironment`] probe result for cross-platform
    /// posture and fail-closed testing.
    #[must_use]
    pub const fn with_environment_override(mut self, environment: MacOsSandboxEnvironment) -> Self {
        self.environment_override = Some(environment);
        self
    }

    /// Returns the active [`MacOsSandboxEnvironment`] (either the explicit override or a live
    /// host probe via [`MacOsSandboxEnvironment::detect`]).
    #[must_use]
    pub fn effective_environment(&self) -> MacOsSandboxEnvironment {
        self.environment_override
            .unwrap_or_else(MacOsSandboxEnvironment::detect)
    }

    /// Returns the configured [`MacOsSandboxMode`].
    #[must_use]
    pub const fn mode(&self) -> MacOsSandboxMode {
        self.mode
    }

    /// Returns whether pre-spawn `codesign` entitlement auditing is enabled for the
    /// currently resolved effective sandbox mode.
    #[must_use]
    pub fn verify_helper_codesign(&self) -> bool {
        self.effective_verify_helper_codesign(self.resolve_effective_mode())
    }

    /// Returns whether pre-spawn `codesign` entitlement auditing is enabled for a given
    /// resolved [`MacOsSandboxMode`].
    #[must_use]
    pub const fn effective_verify_helper_codesign(&self, effective_mode: MacOsSandboxMode) -> bool {
        match self.verify_helper_codesign {
            Some(explicit) => explicit,
            None => matches!(effective_mode, MacOsSandboxMode::AppSandboxInherit),
        }
    }

    /// Resolves [`MacOsSandboxMode::Auto`] based on verified macOS App Sandbox confinement
    /// ([`MacOsSandboxEnvironment::inside_app_sandbox`]).
    #[must_use]
    pub fn resolve_effective_mode(&self) -> MacOsSandboxMode {
        self.resolve_effective_mode_for_environment(self.effective_environment())
    }

    #[must_use]
    const fn resolve_effective_mode_for_environment(
        &self,
        env: MacOsSandboxEnvironment,
    ) -> MacOsSandboxMode {
        match self.mode {
            MacOsSandboxMode::Auto => {
                if env.inside_app_sandbox {
                    MacOsSandboxMode::AppSandboxInherit
                } else {
                    MacOsSandboxMode::SeatbeltProfile
                }
            }
            explicit => explicit,
        }
    }
}

impl Default for MacOsAppSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxExecutor for MacOsAppSandboxExecutor {
    fn name(&self) -> &'static str {
        "macos-app-sandbox"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::Macos
    }

    /// Reports the executor's honest macOS capability posture for the resolved sandbox mode
    /// and parent App Sandbox environment.
    ///
    /// - In [`MacOsSandboxMode::SeatbeltProfile`], the worker runs under a strict SBPL profile
    ///   enforcing zero-network, read-only filesystem, and Seatbelt syscall/operation filtering.
    /// - In [`MacOsSandboxMode::AppSandboxInherit`], no separate Seatbelt profile is attached
    ///   (`syscall_filtering: false`), `filesystem_isolation` holds only inside an active App
    ///   Sandbox container, and `network_isolation` holds **only** when the parent container is
    ///   kernel-verified to deny outbound networking (`parent_denies_outbound_network == true`).
    fn capabilities(&self) -> SandboxCapabilities {
        let env = self.effective_environment();
        let effective_mode = self.resolve_effective_mode_for_environment(env);
        match effective_mode {
            MacOsSandboxMode::SeatbeltProfile | MacOsSandboxMode::Auto => SandboxCapabilities {
                network_isolation: true,
                filesystem_isolation: true,
                pid_isolation: false,
                memory_limit: false,
                cpu_quota: false,
                syscall_filtering: true,
                hardware_key_isolation: false,
                anonymous_memory_pipe: true,
            },
            MacOsSandboxMode::AppSandboxInherit => SandboxCapabilities {
                network_isolation: env.inside_app_sandbox && env.parent_denies_outbound_network,
                filesystem_isolation: env.inside_app_sandbox,
                pid_isolation: false,
                memory_limit: false,
                cpu_quota: false,
                syscall_filtering: false,
                hardware_key_isolation: false,
                anonymous_memory_pipe: true,
            },
        }
    }

    fn spawn(
        &self,
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        policy.validate_hardened()?;
        if policy.allowed_inherited_fds < 2 {
            return Err(SandboxError::InvalidPolicy(format!(
                "MacOsAppSandboxExecutor requires at least 2 inherited stdio pipe FDs, got {}",
                policy.allowed_inherited_fds
            )));
        }
        spec.validate()?;

        // Always construct and validate the Seatbelt profile before OS dispatch so
        // policy/path violations fail closed identically across all platforms.
        let sbpl_profile = SeatbeltProfileBuilder::build_for_spec(&spec, policy)?;
        validate_seatbelt_profile(&sbpl_profile)?;

        let env = self.effective_environment();
        let effective_mode = self.resolve_effective_mode_for_environment(env);
        if effective_mode == MacOsSandboxMode::AppSandboxInherit {
            if !env.inside_app_sandbox {
                return Err(SandboxError::SpawnFailed(
                    "MacOsSandboxMode::AppSandboxInherit requires an active macOS App Sandbox container (verified via APP_SANDBOX_CONTAINER_ID and kernel sandbox_check)".to_owned(),
                ));
            }
            if !policy.allow_network && !env.parent_denies_outbound_network {
                return Err(SandboxError::SpawnFailed(
                    "MacOsSandboxMode::AppSandboxInherit cannot enforce zero-network isolation because the parent App Sandbox permits outbound networking (e.g. com.apple.security.network.client); use a standalone non-inheriting XPC Service or MacOsSandboxMode::SeatbeltProfile".to_owned(),
                ));
            }
        }

        #[cfg(target_os = "macos")]
        {
            if self.effective_verify_helper_codesign(effective_mode) {
                verify_binary_entitlements_via_codesign(&spec.program, EntitlementsRole::Helper)?;
            }

            let pipe_executor = crate::executor::OsPipeSandboxExecutor::new()
                .with_shared_memory_bytes(self.shared_memory_bytes);

            match effective_mode {
                MacOsSandboxMode::AppSandboxInherit => {
                    validate_seatbelt_target_executable(&spec.program)?;
                    pipe_executor.spawn(spec, policy, purge_registry)
                }
                MacOsSandboxMode::SeatbeltProfile | MacOsSandboxMode::Auto => {
                    let program_str = spec.program.to_str().ok_or_else(|| {
                        SandboxError::InvalidSpawnSpec(
                            "program path must be valid UTF-8 for macOS Seatbelt spawn".to_owned(),
                        )
                    })?;
                    if !program_str.starts_with('/') {
                        return Err(SandboxError::InvalidSpawnSpec(
                            "program path must be an absolute POSIX path starting with `/`"
                                .to_owned(),
                        ));
                    }
                    validate_seatbelt_target_executable(&spec.program)?;

                    // `program_str` is guaranteed to begin with `/` so it can never be parsed
                    // as a `sandbox-exec` option flag; omit `--` to avoid macOS `sandbox-exec`
                    // option-terminator quirks.
                    let mut wrapped_args = Vec::with_capacity(spec.args.len() + 3);
                    wrapped_args.push("-p".to_owned());
                    wrapped_args.push(sbpl_profile);
                    wrapped_args.push(program_str.to_owned());
                    wrapped_args.extend(spec.args);

                    let wrapped_spec = SandboxSpawnSpec {
                        program: std::path::PathBuf::from("/usr/bin/sandbox-exec"),
                        args: wrapped_args,
                        env_allowlist: spec.env_allowlist,
                        working_dir: spec.working_dir,
                        label: spec.label,
                    };

                    pipe_executor.spawn(wrapped_spec, policy, purge_registry)
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = purge_registry;
            Err(SandboxError::UnsupportedPlatform(
                "MacOsAppSandboxExecutor is only supported on macOS".to_owned(),
            ))
        }
    }
}
