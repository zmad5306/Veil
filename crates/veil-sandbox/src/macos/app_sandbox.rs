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

const MAX_PLIST_NESTING_DEPTH: usize = 8;
const MAX_ENTITLEMENTS_BYTES: usize = 256 * 1024;
const MAX_SBPL_BYTES: usize = 256 * 1024;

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
    /// Isolated helper/editor child binary (`app-sandbox` + `inherit` ONLY; zero network/FS).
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
            let trimmed_len = self.remaining().trim_start().len();
            self.pos = self.input.len().saturating_sub(trimmed_len);

            if self.remaining().starts_with("<!--") {
                let Some(end_rel) = self.remaining()[4..].find("-->") else {
                    return Err(SandboxError::InvalidPolicy(
                        "unterminated XML comment in entitlements plist".to_owned(),
                    ));
                };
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
            let Some(end_rel) = self.remaining().find("?>") else {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated <?xml ...?> declaration in entitlements plist".to_owned(),
                ));
            };
            self.pos += end_rel + 2;
        }
        self.skip_ws_and_comments()?;
        if self.remaining().starts_with("<!DOCTYPE") {
            let Some(end_rel) = self.remaining().find('>') else {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated <!DOCTYPE ...> declaration in entitlements plist".to_owned(),
                ));
            };
            // Reject internal DTD subset `[` entity definitions to prevent entity expansion tricks.
            if self.remaining()[..end_rel].contains('[') {
                return Err(SandboxError::InvalidPolicy(
                    "entitlements plist must not contain internal DTD entity subsets".to_owned(),
                ));
            }
            self.pos += end_rel + 1;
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
            let key = decode_xml_entities(raw_key.trim())?;
            if key.is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "entitlements plist contains empty <key>".to_owned(),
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
                    if !body.trim().is_empty() {
                        return Err(SandboxError::InvalidPolicy(
                            "malformed <true> element with text content".to_owned(),
                        ));
                    }
                }
                Ok(EntitlementValue::Bool(true))
            }
            "false" => {
                if !self_closing {
                    let body = self.parse_text_until_close("false")?;
                    if !body.trim().is_empty() {
                        return Err(SandboxError::InvalidPolicy(
                            "malformed <false> element with text content".to_owned(),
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
                let parsed = raw.trim().parse::<i64>().map_err(|_| {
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

        let inner = rem[1..end].trim();
        let (content, self_closing) = if let Some(stripped) = inner.strip_suffix('/') {
            (stripped.trim_end(), true)
        } else {
            (inner, false)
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

        let attrs = content[tag_name.len()..].trim();
        if !attrs.is_empty() && tag_name != "plist" {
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
        let actual = rem[2..end].trim();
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
/// Rejects empty, relative, parent-traversing (`..`), NUL/newline/control-character, and
/// SBPL metacharacter (`"`, `\`, `(`, `)`, `;`) paths to prevent Seatbelt profile injection.
pub fn validate_sbpl_path(path: &Path) -> Result<String, SandboxError> {
    let raw = path.to_str().ok_or_else(|| {
        SandboxError::InvalidPolicy("Seatbelt path must be valid UTF-8".to_owned())
    })?;
    validate_sbpl_posix_path_str(raw)?;
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not contain parent directory traversal (`..`)".to_owned(),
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
    for ch in raw.chars() {
        if matches!(ch, '"' | '\\' | '(' | ')' | ';' | '\0' | '\n' | '\r') || ch.is_control() {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt path contains forbidden control or SBPL metacharacters".to_owned(),
            ));
        }
    }
    if raw.split('/').any(|segment| segment == "..") {
        return Err(SandboxError::InvalidPolicy(
            "Seatbelt path must not contain parent directory traversal (`..`)".to_owned(),
        ));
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
    for exe in program_paths {
        out.push_str("(allow file-read* file-map-executable process-exec (literal \"");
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

/// Validates a macOS Seatbelt (SBPL) profile against Veil's default-deny helper policy.
///
/// Enforces:
/// - No NUL bytes, balanced parentheses, and well-formed string literals.
/// - First top-level form is `(version 1)`.
/// - Explicit `(deny default)`, `(deny network*)`, `(deny file-write*)`, `(deny process-fork)`,
///   `(deny ipc-posix-shm*)`, `(deny mach-lookup)`, `(deny sysctl-write)`, and `(deny process-exec*)`.
/// - Zero `(allow ...)` directives granting `default`, `network*`, `file-write*`, `file*`,
///   `process-fork`, `ipc-posix-shm*`, `sysctl-write`, `mach-lookup` (including pasteboard),
///   or unscoped `process-exec*` / `process-exec` without a `(literal "...")` filter.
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

    let mut has_deny_default = false;
    let mut has_deny_network = false;
    let mut has_deny_file_write = false;
    let mut has_deny_process_fork = false;
    let mut has_deny_ipc_shm = false;
    let mut has_deny_mach_lookup = false;
    let mut has_deny_sysctl_write = false;
    let mut has_deny_process_exec = false;

    for form in &forms {
        if let SExpr::List(items) = form
            && let Some(SExpr::Atom(head)) = items.first()
            && head == "deny"
        {
            for item in items.iter().skip(1) {
                if let SExpr::Atom(action) = item {
                    match action.as_str() {
                        "default" => has_deny_default = true,
                        "network*" => has_deny_network = true,
                        "file-write*" => has_deny_file_write = true,
                        "process-fork" => has_deny_process_fork = true,
                        "ipc-posix-shm*" => has_deny_ipc_shm = true,
                        "mach-lookup" => has_deny_mach_lookup = true,
                        "sysctl-write" => has_deny_sysctl_write = true,
                        "process-exec*" => has_deny_process_exec = true,
                        _ => {}
                    }
                }
            }
        }
        audit_sbpl_expr(form)?;
    }

    let missing: Vec<&str> = [
        (!has_deny_default, "(deny default)"),
        (!has_deny_network, "(deny network*)"),
        (!has_deny_file_write, "(deny file-write*)"),
        (!has_deny_process_fork, "(deny process-fork)"),
        (!has_deny_ipc_shm, "(deny ipc-posix-shm*)"),
        (!has_deny_mach_lookup, "(deny mach-lookup)"),
        (!has_deny_sysctl_write, "(deny sysctl-write)"),
        (!has_deny_process_exec, "(deny process-exec*)"),
    ]
    .into_iter()
    .filter_map(|(is_missing, label)| is_missing.then_some(label))
    .collect();

    if !missing.is_empty() {
        return Err(SandboxError::InvalidPolicy(format!(
            "Seatbelt profile missing required deny directives: {}",
            missing.join(", ")
        )));
    }

    Ok(())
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

fn audit_sbpl_expr(expr: &SExpr) -> Result<(), SandboxError> {
    let SExpr::List(items) = expr else {
        return Ok(());
    };

    if let Some(SExpr::Atom(head)) = items.first()
        && head == "allow"
    {
        let mut has_process_exec = false;
        let mut has_literal_filter = false;
        for item in items.iter().skip(1) {
            match item {
                SExpr::Atom(action) => {
                    if action == "default"
                        || action.starts_with("network")
                        || action.starts_with("file-write")
                        || action == "file*"
                        || action == "process-fork"
                        || action.starts_with("ipc-posix-shm")
                        || action == "sysctl-write"
                        || action == "mach-lookup"
                        || action == "process-exec*"
                    {
                        return Err(SandboxError::InvalidPolicy(format!(
                            "Seatbelt profile contains forbidden allow action `{action}`"
                        )));
                    }
                    if action == "process-exec" {
                        has_process_exec = true;
                    }
                }
                SExpr::List(sub) => {
                    if let Some(SExpr::Atom(sub_head)) = sub.first()
                        && sub_head == "literal"
                        && sub.len() == 2
                        && matches!(&sub[1], SExpr::Str(path) if path.starts_with('/'))
                    {
                        has_literal_filter = true;
                    }
                    check_forbidden_pasteboard_ref(item)?;
                }
                SExpr::Str(_) => {}
            }
        }
        if has_process_exec && !has_literal_filter {
            return Err(SandboxError::InvalidPolicy(
                "Seatbelt `(allow process-exec ...)` must be scoped to an explicit `(literal \"/...\")` executable path".to_owned(),
            ));
        }
    }

    for child in items {
        audit_sbpl_expr(child)?;
    }
    Ok(())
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

fn parse_sbpl_forms(input: &str) -> Result<Vec<SExpr>, SandboxError> {
    let mut stack: Vec<Vec<SExpr>> = Vec::new();
    let mut top_level = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if ch == ';' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        if ch == '(' {
            let _ = chars.next();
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
            let expr = SExpr::List(completed);
            if let Some(parent) = stack.last_mut() {
                parent.push(expr);
            } else {
                top_level.push(expr);
            }
            continue;
        }
        if ch == '"' {
            let _ = chars.next();
            let mut literal = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let Some(escaped) = chars.next() else {
                        return Err(SandboxError::InvalidPolicy(
                            "unterminated escape sequence in Seatbelt string literal".to_owned(),
                        ));
                    };
                    literal.push(escaped);
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    literal.push(c);
                }
            }
            if !closed {
                return Err(SandboxError::InvalidPolicy(
                    "unterminated string literal in Seatbelt profile".to_owned(),
                ));
            }
            let expr = SExpr::Str(literal);
            if let Some(parent) = stack.last_mut() {
                parent.push(expr);
            } else {
                top_level.push(expr);
            }
            continue;
        }

        let mut atom = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || matches!(c, '(' | ')' | ';' | '"') {
                break;
            }
            atom.push(c);
            let _ = chars.next();
        }
        let expr = SExpr::Atom(atom);
        if let Some(parent) = stack.last_mut() {
            parent.push(expr);
        } else {
            top_level.push(expr);
        }
    }

    if !stack.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "unbalanced opening parenthesis `(` in Seatbelt profile".to_owned(),
        ));
    }

    Ok(top_level)
}

/// Strategy used by [`MacOsAppSandboxExecutor`] to isolate helper child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacOsSandboxMode {
    /// Selects [`Self::AppSandboxInherit`] when `APP_SANDBOX_CONTAINER_ID` is present in
    /// the parent process environment; otherwise falls back to [`Self::SeatbeltProfile`].
    #[default]
    Auto,
    /// Relies on the inherited macOS App Sandbox container (`com.apple.security.inherit`).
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
    verify_helper_codesign: bool,
}

impl MacOsAppSandboxExecutor {
    /// Creates an executor using [`MacOsSandboxMode::Auto`] and default shared-memory sizing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: MacOsSandboxMode::Auto,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            verify_helper_codesign: false,
        }
    }

    /// Creates an executor configured with an explicit [`MacOsSandboxMode`].
    #[must_use]
    pub const fn with_mode(mode: MacOsSandboxMode) -> Self {
        Self {
            mode,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            verify_helper_codesign: false,
        }
    }

    /// Overrides the anonymous shared-memory region size allocated per spawned worker.
    #[must_use]
    pub const fn with_shared_memory_bytes(mut self, bytes: usize) -> Self {
        self.shared_memory_bytes = bytes;
        self
    }

    /// Enables or disables pre-spawn `codesign -d --entitlements :-` verification of helper binaries.
    #[must_use]
    pub const fn with_verify_helper_codesign(mut self, verify: bool) -> Self {
        self.verify_helper_codesign = verify;
        self
    }

    /// Returns the configured [`MacOsSandboxMode`].
    #[must_use]
    pub const fn mode(&self) -> MacOsSandboxMode {
        self.mode
    }

    /// Returns whether pre-spawn `codesign` entitlement auditing is enabled.
    #[must_use]
    pub const fn verify_helper_codesign(&self) -> bool {
        self.verify_helper_codesign
    }

    /// Resolves [`MacOsSandboxMode::Auto`] based on whether the current process is already
    /// running inside a macOS App Sandbox container (`APP_SANDBOX_CONTAINER_ID`).
    #[must_use]
    pub fn resolve_effective_mode(&self) -> MacOsSandboxMode {
        match self.mode {
            MacOsSandboxMode::Auto => {
                if std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some() {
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

    fn capabilities(&self) -> SandboxCapabilities {
        SandboxCapabilities {
            network_isolation: true,
            filesystem_isolation: true,
            pid_isolation: false,
            memory_limit: false,
            cpu_quota: false,
            syscall_filtering: true,
            hardware_key_isolation: false,
            anonymous_memory_pipe: true,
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

        #[cfg(target_os = "macos")]
        {
            if self.verify_helper_codesign {
                verify_binary_entitlements_via_codesign(&spec.program, EntitlementsRole::Helper)?;
            }

            let pipe_executor = crate::executor::OsPipeSandboxExecutor::new()
                .with_shared_memory_bytes(self.shared_memory_bytes);

            match self.resolve_effective_mode() {
                MacOsSandboxMode::AppSandboxInherit => {
                    pipe_executor.spawn(spec, policy, purge_registry)
                }
                MacOsSandboxMode::SeatbeltProfile | MacOsSandboxMode::Auto => {
                    let program_str = spec.program.to_str().ok_or_else(|| {
                        SandboxError::InvalidSpawnSpec(
                            "program path must be valid UTF-8 for macOS Seatbelt spawn".to_owned(),
                        )
                    })?;

                    let mut wrapped_args = Vec::with_capacity(spec.args.len() + 4);
                    wrapped_args.push("-p".to_owned());
                    wrapped_args.push(sbpl_profile);
                    wrapped_args.push("--".to_owned());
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
