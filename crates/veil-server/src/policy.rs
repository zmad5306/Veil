//! Granular RBAC and ABAC policy model and pure deterministic evaluation engine
//! (Phase 1 Story #18; HLR §3).
//!
//! # Security & Determinism Guarantees
//! - **100% Pure Evaluation**: [`evaluate_policy`] takes `context.now: DateTime<Utc>`
//!   explicitly and performs zero wall-clock reads, zero randomness, and zero DB I/O.
//! - **Explicit Deny-by-Default**: requests without an active applicable role binding,
//!   with insufficient role privileges, with an inactive account or revoked device,
//!   or failing applicable ABAC `Allow` policies are deterministically denied.
//! - **Deny-Overrides-Allow**: any matching enabled ABAC `Deny` rule ALWAYS overrides
//!   any matching `Allow` rule and any RBAC role binding, regardless of rule priority.
//! - **Monotonic Capability Narrowing**: ABAC capability constraints can only narrow
//!   effective capabilities (e.g. downgrading `Editable` to `ViewOnly`, enabling
//!   watermarking, or tightening `max_session_ttl_secs`) — never escalate privileges.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use chrono::{DateTime, Datelike as _, Timelike as _, Utc, Weekday};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};

use crate::auth::{AccountRole, AccountStatus};
use crate::error::ServerError;
use crate::keys::{
    DeviceKeyStatus, DeviceTrustPosture, HardwareIsolationPosture, validate_classification_tags,
};

/// Maximum recursion depth allowed for nested `All` / `Any` / `Not` ABAC conditions.
pub const MAX_CONDITION_DEPTH: usize = 16;

/// Maximum length of an optional watermark label string.
pub const MAX_WATERMARK_LABEL_LEN: usize = 128;

/// Workspace- or resource-scoped RBAC role with strict total ordering:
/// `Viewer < Editor < Admin < Owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRole {
    /// Read-only access to workspace metadata and view-only key unwrapping.
    Viewer,
    /// Read/write access including creating wrapped keys and editable unwrapping.
    Editor,
    /// Workspace governance: manage policies, share, rotate, and revoke keys.
    Admin,
    /// Highest authority in the workspace hierarchy (superset of `Admin`).
    Owner,
}

impl WorkspaceRole {
    /// Returns `true` if `self` is at least as privileged as `required` in the
    /// explicit hierarchy (`Owner > Admin > Editor > Viewer`).
    #[must_use]
    pub const fn implies(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    /// Numeric hierarchy rank (`Viewer=1`, `Editor=2`, `Admin=3`, `Owner=4`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Editor => 2,
            Self::Admin => 3,
            Self::Owner => 4,
        }
    }

    /// Returns `true` if this role permits `action` under baseline RBAC rules.
    #[must_use]
    pub const fn allows_action(self, action: PolicyAction) -> bool {
        match action {
            PolicyAction::WorkspaceRead | PolicyAction::KeyUnwrapRead => self.implies(Self::Viewer),
            PolicyAction::KeyWrapCreate | PolicyAction::KeyUnwrapEdit => self.implies(Self::Editor),
            PolicyAction::WorkspaceManage
            | PolicyAction::KeyShare
            | PolicyAction::KeyRotate
            | PolicyAction::KeyRevoke => self.implies(Self::Admin),
        }
    }

    /// Returns the baseline [`AccessMode`] granted by this role before ABAC narrowing.
    #[must_use]
    pub const fn default_access_mode(self) -> AccessMode {
        match self {
            Self::Viewer => AccessMode::ViewOnly,
            Self::Editor | Self::Admin | Self::Owner => AccessMode::Editable,
        }
    }

    /// Returns the baseline [`CapabilityConstraints`] for this role before ABAC narrowing.
    #[must_use]
    pub const fn default_capabilities(self) -> CapabilityConstraints {
        CapabilityConstraints {
            access_mode: self.default_access_mode(),
            watermark_required: false,
            watermark_label: None,
            max_session_ttl_secs: None,
        }
    }

    /// Serializes the role to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    /// Parses a database role string into [`WorkspaceRole`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "viewer" => Ok(Self::Viewer),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            "owner" => Ok(Self::Owner),
            other => Err(ServerError::Internal(format!(
                "unknown workspace role in database: `{other}`"
            ))),
        }
    }
}

/// Action being authorized by the RBAC + ABAC policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Read workspace membership / resource index metadata.
    WorkspaceRead,
    /// Manage workspace roles, ABAC rules, and workspace governance settings.
    WorkspaceManage,
    /// Create and upload newly wrapped document key envelopes.
    KeyWrapCreate,
    /// Retrieve wrapped key envelopes for read/view access.
    KeyUnwrapRead,
    /// Retrieve wrapped key envelopes for read/write editing.
    KeyUnwrapEdit,
    /// Share a resource by uploading wrapped envelopes for additional recipients.
    KeyShare,
    /// Rotate a resource key version and replace wrapped envelopes.
    KeyRotate,
    /// Revoke wrapped key envelopes for a user or device.
    KeyRevoke,
}

/// Target scope of a policy evaluation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyScope {
    /// Operation targeting a workspace as a whole.
    Workspace {
        /// Opaque workspace identifier.
        workspace_id: WorkspaceId,
    },
    /// Operation targeting a specific opaque resource inside a workspace.
    Resource {
        /// Opaque workspace identifier owning the resource.
        workspace_id: WorkspaceId,
        /// Opaque resource identifier.
        resource_id: ResourceId,
    },
}

impl PolicyScope {
    /// Returns the opaque [`WorkspaceId`] of this scope.
    #[must_use]
    pub const fn workspace_id(&self) -> &WorkspaceId {
        match self {
            Self::Workspace { workspace_id } | Self::Resource { workspace_id, .. } => workspace_id,
        }
    }

    /// Returns the opaque [`ResourceId`] if this is a resource-level scope.
    #[must_use]
    pub const fn resource_id(&self) -> Option<&ResourceId> {
        match self {
            Self::Workspace { .. } => None,
            Self::Resource { resource_id, .. } => Some(resource_id),
        }
    }

    /// Returns the [`PolicyScopeKind`] discriminant for this scope.
    #[must_use]
    pub const fn kind(&self) -> PolicyScopeKind {
        match self {
            Self::Workspace { .. } => PolicyScopeKind::Workspace,
            Self::Resource { .. } => PolicyScopeKind::Resource,
        }
    }
}

/// Scope granularity selector used inside [`AbacCondition::ScopeKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeKind {
    /// Matches workspace-level requests.
    Workspace,
    /// Matches resource-level requests.
    Resource,
}

/// Effective client access mode returned in [`CapabilityConstraints`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Client must enforce view-only rendering (no save/export/modify).
    ViewOnly,
    /// Client may open the document in editable mode.
    Editable,
}

impl AccessMode {
    /// Returns the more restrictive of `self` and `other` (`ViewOnly` always wins).
    #[must_use]
    pub const fn narrow(self, other: Self) -> Self {
        match (self, other) {
            (Self::Editable, Self::Editable) => Self::Editable,
            _ => Self::ViewOnly,
        }
    }
}

/// Effective capability constraints returned with an [`PolicyDecision::Allow`]
/// decision or attached to an [`AbacRule`] to narrow granted access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityConstraints {
    /// Effective access mode (`view_only` or `editable`).
    pub access_mode: AccessMode,
    /// Whether the client must render a visible/forensic watermark overlay.
    #[serde(default)]
    pub watermark_required: bool,
    /// Optional non-secret watermark policy label (e.g. `"CONFIDENTIAL"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Optional maximum key-session lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_ttl_secs: Option<u64>,
}

impl CapabilityConstraints {
    /// Monotonically narrows `self` with `other`, always picking the stricter constraint.
    #[must_use]
    pub fn narrow(&self, other: &Self) -> Self {
        let access_mode = self.access_mode.narrow(other.access_mode);
        let watermark_required = self.watermark_required || other.watermark_required;
        let watermark_label = self
            .watermark_label
            .clone()
            .or_else(|| other.watermark_label.clone());
        let max_session_ttl_secs = match (self.max_session_ttl_secs, other.max_session_ttl_secs) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self {
            access_mode,
            watermark_required,
            watermark_label,
            max_session_ttl_secs,
        }
    }

    /// Validates capability constraint fields before persisting an ABAC rule.
    pub fn validate(&self) -> Result<(), ServerError> {
        if let Some(label) = &self.watermark_label
            && (label.is_empty()
                || label.len() > MAX_WATERMARK_LABEL_LEN
                || label.chars().any(char::is_control))
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_POLICY_CAPABILITIES",
                message: format!(
                    "watermark_label must be 1..={MAX_WATERMARK_LABEL_LEN} printable characters"
                ),
            });
        }
        if let Some(ttl) = self.max_session_ttl_secs
            && ttl == 0
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_POLICY_CAPABILITIES",
                message: "max_session_ttl_secs must be >= 1 when specified".to_owned(),
            });
        }
        Ok(())
    }
}

/// Effect of an ABAC policy rule (`Deny` always overrides `Allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbacEffect {
    /// Explicitly permits matching requests (subject to RBAC and no matching `Deny`).
    Allow,
    /// Explicitly forbids matching requests (unconditionally overrides `Allow` and RBAC).
    Deny,
}

impl AbacEffect {
    /// Serializes the effect to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    /// Parses a database effect string into [`AbacEffect`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(ServerError::Internal(format!(
                "unknown abac effect in database: `{other}`"
            ))),
        }
    }
}

/// Validated IPv4 or IPv6 CIDR block (e.g. `10.0.0.0/8`, `2001:db8::/32`, `192.0.2.1/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    /// IPv4 network prefix (`prefix_len` in `0..=32`, host bits canonicalized to 0).
    V4 {
        /// Canonicalized network address.
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`prefix_len` in `0..=128`, host bits canonicalized to 0).
    V6 {
        /// Canonicalized network address.
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpCidr {
    /// Constructs a canonicalized IPv4 CIDR block.
    pub fn new_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, ServerError> {
        if prefix_len > 32 {
            return Err(ServerError::BadRequest {
                code: "INVALID_CIDR",
                message: format!("IPv4 prefix length {prefix_len} exceeds 32"),
            });
        }
        let mask = ipv4_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self::V4 {
            network,
            prefix_len,
        })
    }

    /// Constructs a canonicalized IPv6 CIDR block.
    ///
    /// IPv4-mapped IPv6 CIDRs inside `::ffff:0:0/96` with `prefix_len >= 96`
    /// (e.g. `::ffff:10.0.0.0/104`, `::ffff:192.0.2.1/128`, `::ffff:0:0/96`)
    /// are canonicalized to [`Self::V4`] so trusted-proxy and ABAC CIDR checks
    /// match canonicalized `IpAddr::V4` addresses consistently.
    pub fn new_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, ServerError> {
        if prefix_len > 128 {
            return Err(ServerError::BadRequest {
                code: "INVALID_CIDR",
                message: format!("IPv6 prefix length {prefix_len} exceeds 128"),
            });
        }
        let mask = ipv6_mask(prefix_len);
        let network = Ipv6Addr::from(u128::from(addr) & mask);
        if prefix_len >= 96
            && let Some(v4) = network.to_ipv4_mapped()
        {
            return Self::new_v4(v4, prefix_len - 96);
        }
        Ok(Self::V6 {
            network,
            prefix_len,
        })
    }

    /// Returns `true` if `ip` falls within this CIDR block.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(candidate),
            ) => {
                let mask = ipv4_mask(prefix_len);
                (u32::from(candidate) & mask) == u32::from(network)
            }
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(candidate),
            ) => candidate.to_ipv4_mapped().is_some_and(|v4| {
                let mask = ipv4_mask(prefix_len);
                (u32::from(v4) & mask) == u32::from(network)
            }),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(candidate),
            ) => {
                let mask = ipv6_mask(prefix_len);
                (u128::from(candidate) & mask) == u128::from(network)
            }
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

impl FromStr for IpCidr {
    type Err = ServerError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip = ip_part
                .parse::<IpAddr>()
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_CIDR",
                    message: format!("invalid IP address in CIDR `{raw}`"),
                })?;
            let prefix_len = prefix_part
                .parse::<u8>()
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_CIDR",
                    message: format!("invalid prefix length in CIDR `{raw}`"),
                })?;
            match ip {
                IpAddr::V4(v4) => Self::new_v4(v4, prefix_len),
                IpAddr::V6(v6) => Self::new_v6(v6, prefix_len),
            }
        } else {
            let ip = trimmed
                .parse::<IpAddr>()
                .map_err(|_| ServerError::BadRequest {
                    code: "INVALID_CIDR",
                    message: format!("invalid IP or CIDR `{raw}`"),
                })?;
            match ip {
                IpAddr::V4(v4) => Self::new_v4(v4, 32),
                IpAddr::V6(v6) => Self::new_v6(v6, 128),
            }
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
        }
    }
}

impl Serialize for IpCidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// UTC day-of-week selector for time-window ABAC rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UtcWeekday {
    /// Monday
    Mon,
    /// Tuesday
    Tue,
    /// Wednesday
    Wed,
    /// Thursday
    Thu,
    /// Friday
    Fri,
    /// Saturday
    Sat,
    /// Sunday
    Sun,
}

impl From<Weekday> for UtcWeekday {
    fn from(day: Weekday) -> Self {
        match day {
            Weekday::Mon => Self::Mon,
            Weekday::Tue => Self::Tue,
            Weekday::Wed => Self::Wed,
            Weekday::Thu => Self::Thu,
            Weekday::Fri => Self::Fri,
            Weekday::Sat => Self::Sat,
            Weekday::Sun => Self::Sun,
        }
    }
}

/// Deterministic UTC time window constraint evaluated purely against `context.now`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UtcTimeWindow {
    /// Inclusive lower bound timestamp (`now >= not_before`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<DateTime<Utc>>,
    /// Inclusive upper bound timestamp (`now <= not_after`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
    /// Optional list of allowed UTC hours of the day (`0..=23`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hours_utc: Option<Vec<u8>>,
    /// Optional list of allowed UTC weekdays (`mon`..=`sun`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_days_utc: Option<Vec<UtcWeekday>>,
}

impl UtcTimeWindow {
    /// Validates bounds and UTC hour values (`0..=23`).
    pub fn validate(&self) -> Result<(), ServerError> {
        if let (Some(start), Some(end)) = (self.not_before, self.not_after)
            && start > end
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_TIME_WINDOW",
                message: "not_before must be <= not_after".to_owned(),
            });
        }
        if let Some(hours) = &self.allowed_hours_utc {
            if hours.is_empty() {
                return Err(ServerError::BadRequest {
                    code: "INVALID_TIME_WINDOW",
                    message: "allowed_hours_utc must not be empty when specified".to_owned(),
                });
            }
            if hours.iter().any(|&h| h > 23) {
                return Err(ServerError::BadRequest {
                    code: "INVALID_TIME_WINDOW",
                    message: "allowed_hours_utc values must be in 0..=23".to_owned(),
                });
            }
        }
        if let Some(days) = &self.allowed_days_utc
            && days.is_empty()
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_TIME_WINDOW",
                message: "allowed_days_utc must not be empty when specified".to_owned(),
            });
        }
        Ok(())
    }

    /// Returns `true` if `now` falls inside this UTC time window.
    #[must_use]
    pub fn matches(&self, now: DateTime<Utc>) -> bool {
        if let Some(not_before) = self.not_before
            && now < not_before
        {
            return false;
        }
        if let Some(not_after) = self.not_after
            && now > not_after
        {
            return false;
        }
        if let Some(hours) = &self.allowed_hours_utc {
            let hour = u8::try_from(now.hour()).unwrap_or(24);
            if !hours.contains(&hour) {
                return false;
            }
        }
        if let Some(days) = &self.allowed_days_utc {
            let weekday = UtcWeekday::from(now.weekday());
            if !days.contains(&weekday) {
                return false;
            }
        }
        true
    }
}

/// Composable, deterministic ABAC predicate evaluated purely over
/// `(EvaluationContext, PolicyAction, PolicyScope)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AbacCondition {
    /// Matches unconditionally (useful for baseline catch-all rules).
    Always,
    /// Logical AND: all child conditions must match (non-empty).
    All {
        /// Child conditions that must all hold.
        conditions: Vec<AbacCondition>,
    },
    /// Logical OR: at least one child condition must match (non-empty).
    Any {
        /// Child conditions of which at least one must hold.
        conditions: Vec<AbacCondition>,
    },
    /// Logical NOT: negates the inner condition.
    ///
    /// Because all leaf predicates return `false` when their required context
    /// attribute is absent (`None`), use `Deny(Not(IpInCidrs { ... }))` to
    /// enforce fail-closed IP allowlists when `client_ip` is unknown.
    Not {
        /// Inner condition to negate.
        condition: Box<AbacCondition>,
    },
    /// Matches when the requested [`PolicyAction`] is in `actions`.
    ActionIn {
        /// Allowed action list.
        actions: Vec<PolicyAction>,
    },
    /// Matches when `context.device_status == Some(status)`.
    DeviceStatusIs {
        /// Required device key status.
        status: DeviceKeyStatus,
    },
    /// Matches when `context.device_posture` is in `postures`.
    DevicePostureIn {
        /// Matching device trust postures.
        postures: Vec<DeviceTrustPosture>,
    },
    /// Matches when `context.device_posture >= Some(min_posture)`.
    MinDevicePosture {
        /// Minimum required trust posture (`Untrusted < Trusted < Managed`).
        min_posture: DeviceTrustPosture,
    },
    /// Matches when `context.device_hardware_isolation` is present and in `postures`.
    HardwareIsolationIn {
        /// Allowed hardware/kernel isolation postures.
        postures: Vec<HardwareIsolationPosture>,
    },
    /// Matches when `context.client_ip` is present and inside at least one CIDR in `cidrs`.
    IpInCidrs {
        /// Network CIDR allowlist / match list.
        cidrs: Vec<IpCidr>,
    },
    /// Matches when `context.client_ip` is present and NOT inside any CIDR in `cidrs`.
    ///
    /// Returns `false` when `client_ip` is `None` so `Allow(IpNotInCidrs { ... })`
    /// blocklist rules fail closed. For `Deny` rules rejecting traffic outside
    /// trusted CIDRs (including unknown IPs), use `Not(IpInCidrs { ... })` instead.
    IpNotInCidrs {
        /// Network CIDR denylist.
        cidrs: Vec<IpCidr>,
    },
    /// Matches when `context.now` satisfies the UTC time window.
    UtcTimeWindow(UtcTimeWindow),
    /// Matches when `context.resource_tags` contains at least one tag in `tags`.
    ResourceHasAnyTag {
        /// Opaque classification tags.
        tags: Vec<String>,
    },
    /// Matches when `context.resource_tags` contains every tag in `tags`.
    ResourceHasAllTags {
        /// Opaque classification tags.
        tags: Vec<String>,
    },
    /// Matches when `context.mfa_verified_at` is present and within `max_age_secs`
    /// of `context.now` (`0 <= now - mfa_verified_at <= max_age_secs`).
    MfaFreshWithinSecs {
        /// Maximum permitted MFA assertion age in seconds.
        max_age_secs: u64,
    },
    /// Matches workspace-level or resource-level scope granularity.
    ScopeKind {
        /// Required scope kind (`workspace` or `resource`).
        kind: PolicyScopeKind,
    },
}

impl AbacCondition {
    /// Validates syntax, bounds, and nesting depth before persisting a rule.
    pub fn validate(&self) -> Result<(), ServerError> {
        self.validate_depth(0)
    }

    fn validate_depth(&self, depth: usize) -> Result<(), ServerError> {
        if depth > MAX_CONDITION_DEPTH {
            return Err(ServerError::BadRequest {
                code: "INVALID_POLICY_CONDITION",
                message: format!("ABAC condition nesting exceeds max depth {MAX_CONDITION_DEPTH}"),
            });
        }
        match self {
            Self::Always
            | Self::DeviceStatusIs { .. }
            | Self::MinDevicePosture { .. }
            | Self::ScopeKind { .. } => Ok(()),
            Self::All { conditions } | Self::Any { conditions } => {
                if conditions.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "All/Any ABAC condition must contain at least one child condition"
                            .to_owned(),
                    });
                }
                for child in conditions {
                    child.validate_depth(depth + 1)?;
                }
                Ok(())
            }
            Self::Not { condition } => condition.validate_depth(depth + 1),
            Self::ActionIn { actions } => {
                if actions.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "ActionIn condition must list at least one action".to_owned(),
                    });
                }
                Ok(())
            }
            Self::DevicePostureIn { postures } => {
                if postures.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "DevicePostureIn condition must list at least one posture"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            Self::HardwareIsolationIn { postures } => {
                if postures.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "HardwareIsolationIn condition must list at least one posture"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            Self::IpInCidrs { cidrs } | Self::IpNotInCidrs { cidrs } => {
                if cidrs.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "IP CIDR condition must list at least one CIDR block".to_owned(),
                    });
                }
                Ok(())
            }
            Self::UtcTimeWindow(window) => window.validate(),
            Self::ResourceHasAnyTag { tags } | Self::ResourceHasAllTags { tags } => {
                if tags.is_empty() {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "resource tag condition must list at least one tag".to_owned(),
                    });
                }
                validate_classification_tags(tags)
            }
            Self::MfaFreshWithinSecs { max_age_secs } => {
                if *max_age_secs == 0 {
                    return Err(ServerError::BadRequest {
                        code: "INVALID_POLICY_CONDITION",
                        message: "max_age_secs must be >= 1".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Purely evaluates whether this condition holds for `(context, action, scope)`.
    #[must_use]
    pub fn matches(
        &self,
        context: &EvaluationContext,
        action: PolicyAction,
        scope: &PolicyScope,
    ) -> bool {
        match self {
            Self::Always => true,
            Self::All { conditions } => conditions
                .iter()
                .all(|child| child.matches(context, action, scope)),
            Self::Any { conditions } => conditions
                .iter()
                .any(|child| child.matches(context, action, scope)),
            Self::Not { condition } => !condition.matches(context, action, scope),
            Self::ActionIn { actions } => actions.contains(&action),
            Self::DeviceStatusIs { status } => context.device_status == Some(*status),
            Self::DevicePostureIn { postures } => context
                .device_posture
                .is_some_and(|posture| postures.contains(&posture)),
            Self::MinDevicePosture { min_posture } => context
                .device_posture
                .is_some_and(|posture| posture >= *min_posture),
            Self::HardwareIsolationIn { postures } => context
                .device_hardware_isolation
                .is_some_and(|posture| postures.contains(&posture)),
            Self::IpInCidrs { cidrs } => context
                .client_ip
                .is_some_and(|ip| cidrs.iter().any(|cidr| cidr.contains(ip))),
            Self::IpNotInCidrs { cidrs } => context
                .client_ip
                .is_some_and(|ip| cidrs.iter().all(|cidr| !cidr.contains(ip))),
            Self::UtcTimeWindow(window) => window.matches(context.now),
            Self::ResourceHasAnyTag { tags } => tags
                .iter()
                .any(|required| context.resource_tags.iter().any(|tag| tag == required)),
            Self::ResourceHasAllTags { tags } => tags
                .iter()
                .all(|required| context.resource_tags.iter().any(|tag| tag == required)),
            Self::MfaFreshWithinSecs { max_age_secs } => {
                let Some(verified_at) = context.mfa_verified_at else {
                    return false;
                };
                let elapsed = (context.now - verified_at).num_seconds();
                elapsed >= 0 && u64::try_from(elapsed).is_ok_and(|secs| secs <= *max_age_secs)
            }
            Self::ScopeKind { kind } => scope.kind() == *kind,
        }
    }

    /// Returns `true` if this condition tree inspects `context.resource_tags`.
    #[must_use]
    pub fn references_resource_tags(&self) -> bool {
        match self {
            Self::ResourceHasAnyTag { .. } | Self::ResourceHasAllTags { .. } => true,
            Self::All { conditions } | Self::Any { conditions } => {
                conditions.iter().any(Self::references_resource_tags)
            }
            Self::Not { condition } => condition.references_resource_tags(),
            Self::Always
            | Self::ActionIn { .. }
            | Self::DeviceStatusIs { .. }
            | Self::DevicePostureIn { .. }
            | Self::MinDevicePosture { .. }
            | Self::HardwareIsolationIn { .. }
            | Self::IpInCidrs { .. }
            | Self::IpNotInCidrs { .. }
            | Self::UtcTimeWindow(_)
            | Self::MfaFreshWithinSecs { .. }
            | Self::ScopeKind { .. } => false,
        }
    }

    /// Returns `true` if this condition tree inspects the requested action or scope kind.
    #[must_use]
    pub fn references_resource_scope_or_action(&self) -> bool {
        match self {
            Self::ActionIn { .. } | Self::ScopeKind { .. } => true,
            Self::All { conditions } | Self::Any { conditions } => conditions
                .iter()
                .any(Self::references_resource_scope_or_action),
            Self::Not { condition } => condition.references_resource_scope_or_action(),
            Self::Always
            | Self::DeviceStatusIs { .. }
            | Self::DevicePostureIn { .. }
            | Self::MinDevicePosture { .. }
            | Self::HardwareIsolationIn { .. }
            | Self::IpInCidrs { .. }
            | Self::IpNotInCidrs { .. }
            | Self::UtcTimeWindow(_)
            | Self::ResourceHasAnyTag { .. }
            | Self::ResourceHasAllTags { .. }
            | Self::MfaFreshWithinSecs { .. } => false,
        }
    }
}

/// Persisted workspace- or resource-level RBAC role assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoleAssignment {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// `None` for workspace-wide binding; `Some(resource_id)` for resource-scoped binding.
    pub resource_id: Option<ResourceId>,
    /// Target user granted the role.
    pub user_id: UserId,
    /// Assigned RBAC role.
    pub role: WorkspaceRole,
    /// Administrator who granted or updated the role.
    pub granted_by: UserId,
    /// Grant timestamp.
    pub granted_at: DateTime<Utc>,
    /// Revocation timestamp (`None` while active).
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Persisted ABAC policy rule scoped to a workspace or specific opaque resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbacRule {
    /// Unique rule identifier.
    pub rule_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// `None` applies to the whole workspace & all resources; `Some(id)` applies to one resource.
    pub resource_id: Option<ResourceId>,
    /// `Allow` or `Deny` (`Deny` unconditionally overrides `Allow`).
    pub effect: AbacEffect,
    /// Deterministic evaluation priority (higher evaluated first; ties broken by `rule_id`).
    pub priority: i32,
    /// Composable deterministic ABAC predicate.
    pub condition: AbacCondition,
    /// Optional capability constraints applied when an `Allow` rule matches.
    pub capabilities: Option<CapabilityConstraints>,
    /// Disabled rules are ignored during evaluation.
    pub enabled: bool,
    /// Administrator who created the rule.
    pub created_by: UserId,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

impl AbacRule {
    /// Validates the rule's scope target, condition tree, and optional capability constraints.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self
            .resource_id
            .as_ref()
            .is_some_and(|res_id| is_workspace_manifest_resource_id(res_id.as_str()))
        {
            return Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                message: "resource-scoped ABAC rules cannot target the workspace manifest; omit resource_id to create a workspace-scoped rule instead".to_owned(),
            });
        }
        self.condition.validate()?;
        if let Some(caps) = &self.capabilities {
            caps.validate()?;
        }
        Ok(())
    }

    fn applies_to_scope(&self, scope: &PolicyScope) -> bool {
        if !self.enabled || self.workspace_id != *scope.workspace_id() {
            return false;
        }
        match (&self.resource_id, scope) {
            (None, _) => true,
            (Some(rule_res), PolicyScope::Resource { resource_id, .. }) => rule_res == resource_id,
            (Some(_), PolicyScope::Workspace { .. }) => false,
        }
    }
}

/// Authenticated principal submitted to [`evaluate_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPrincipal {
    /// Opaque user identifier.
    pub user_id: UserId,
    /// Platform account role (`user` or `admin`).
    pub account_role: AccountRole,
    /// Current account lifecycle status (must be `Active` for any access).
    pub account_status: AccountStatus,
}

/// Pure, explicit request context passed to [`evaluate_policy`].
///
/// Contains zero wall-clock calls or database handles so evaluation is
/// 100% deterministic and reproducible in unit tests and audits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationContext {
    /// Explicit evaluation timestamp in UTC.
    pub now: DateTime<Utc>,
    /// Optional observed client IP address (IPv4 or IPv6).
    pub client_ip: Option<IpAddr>,
    /// Optional opaque client device identifier.
    pub device_id: Option<DeviceId>,
    /// Optional registered key status for the calling device.
    pub device_status: Option<DeviceKeyStatus>,
    /// Optional trust posture for the calling device.
    pub device_posture: Option<DeviceTrustPosture>,
    /// Optional server-controlled hardware isolation posture for the calling device.
    pub device_hardware_isolation: Option<HardwareIsolationPosture>,
    /// Optional timestamp of the most recent verified TOTP step-up assertion.
    pub mfa_verified_at: Option<DateTime<Utc>>,
    /// Opaque classification tags attached to the target resource.
    pub resource_tags: Vec<String>,
}

/// Deterministic authorization outcome returned by [`evaluate_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Principal is authorized with effective capability constraints.
    Allow {
        /// Effective narrowed capability constraints enforced by the client/server.
        capabilities: CapabilityConstraints,
        /// Deterministically ordered IDs of all matched `Allow` rules.
        matched_rule_ids: Vec<Uuid>,
    },
    /// Principal is denied with an auditable reason code.
    Deny {
        /// Machine-readable reason code (never contains sensitive payload data).
        reason: &'static str,
        /// Deterministically ordered IDs of matching rules explaining the denial.
        matched_rule_ids: Vec<Uuid>,
    },
}

/// Type alias matching the HLR / Story #18 policy evaluation output name.
pub type PolicyEvaluationResult = PolicyDecision;

/// Pure, deterministic RBAC + ABAC policy evaluation engine.
///
/// Evaluation order:
/// 1. Account must be `Active` (`ACCOUNT_INACTIVE`).
/// 2. Filter enabled rules applicable to `scope` and sort deterministically by
///    `(priority DESC, rule_id ASC)`.
/// 3. Evaluate all applicable `Deny` rules; if ANY match, return
///    `Deny { reason: "EXPLICIT_ABAC_DENY", matched_rule_ids }`.
/// 4. Reject explicitly revoked devices (`DEVICE_REVOKED`).
/// 5. Resolve highest active RBAC role for `principal.user_id` over `scope`
///    (workspace-level roles inherit down to resources; resource-only roles
///    do NOT elevate workspace-level scope). If none -> `NO_ROLE_ASSIGNMENT`;
///    if role does not permit `action` -> `ROLE_INSUFFICIENT`.
/// 6. Evaluate applicable `Allow` rules:
///    - If enabled applicable `Allow` rules exist and NONE match ->
///      `ABAC_POLICY_NOT_SATISFIED` (explicit deny-by-default).
///    - Otherwise compute effective capabilities by monotonically narrowing
///      `effective_role.default_capabilities()` across every matched `Allow` rule.
/// 7. If `action == PolicyAction::KeyUnwrapRead`, cap `capabilities.access_mode`
///    at `AccessMode::ViewOnly` while preserving ABAC-narrowed `watermark_required`,
///    `watermark_label`, and `max_session_ttl_secs`.
/// 8. If `action == PolicyAction::KeyUnwrapEdit` and effective `access_mode`
///    was narrowed to `AccessMode::ViewOnly` -> `VIEW_ONLY_CONSTRAINT`.
/// 9. Return `Allow { capabilities, matched_rule_ids }`.
#[must_use]
pub fn evaluate_policy(
    principal: &PolicyPrincipal,
    context: &EvaluationContext,
    action: PolicyAction,
    scope: &PolicyScope,
    role_assignments: &[WorkspaceRoleAssignment],
    rules: &[AbacRule],
) -> PolicyDecision {
    if principal.account_status != AccountStatus::Active {
        return PolicyDecision::Deny {
            reason: "ACCOUNT_INACTIVE",
            matched_rule_ids: Vec::new(),
        };
    }

    let mut applicable_rules: Vec<&AbacRule> = rules
        .iter()
        .filter(|rule| rule.applies_to_scope(scope))
        .collect();
    applicable_rules.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    // Explicit ABAC Deny ALWAYS overrides Allow and RBAC.
    let matched_denies: Vec<Uuid> = applicable_rules
        .iter()
        .filter(|rule| rule.effect == AbacEffect::Deny)
        .filter(|rule| rule.condition.matches(context, action, scope))
        .map(|rule| rule.rule_id)
        .collect();
    if !matched_denies.is_empty() {
        return PolicyDecision::Deny {
            reason: "EXPLICIT_ABAC_DENY",
            matched_rule_ids: matched_denies,
        };
    }

    match context.device_status {
        Some(DeviceKeyStatus::Revoked) => {
            return PolicyDecision::Deny {
                reason: "DEVICE_REVOKED",
                matched_rule_ids: Vec::new(),
            };
        }
        Some(DeviceKeyStatus::PendingApproval) => {
            return PolicyDecision::Deny {
                reason: "DEVICE_PENDING_APPROVAL",
                matched_rule_ids: Vec::new(),
            };
        }
        Some(DeviceKeyStatus::Active) | None => {}
    }

    let effective_role = resolve_effective_role(&principal.user_id, scope, role_assignments);
    let Some(role) = effective_role else {
        return PolicyDecision::Deny {
            reason: "NO_ROLE_ASSIGNMENT",
            matched_rule_ids: Vec::new(),
        };
    };

    if !role.allows_action(action) {
        return PolicyDecision::Deny {
            reason: "ROLE_INSUFFICIENT",
            matched_rule_ids: Vec::new(),
        };
    }

    let allow_rules: Vec<&AbacRule> = applicable_rules
        .into_iter()
        .filter(|rule| rule.effect == AbacEffect::Allow)
        .collect();

    let mut capabilities = role.default_capabilities();
    let mut matched_allow_ids = Vec::new();

    if !allow_rules.is_empty() {
        for rule in &allow_rules {
            if rule.condition.matches(context, action, scope) {
                matched_allow_ids.push(rule.rule_id);
                if let Some(rule_caps) = &rule.capabilities {
                    capabilities = capabilities.narrow(rule_caps);
                }
            }
        }
        if matched_allow_ids.is_empty() {
            return PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: Vec::new(),
            };
        }
    }

    if action == PolicyAction::KeyUnwrapRead {
        capabilities.access_mode = AccessMode::ViewOnly;
    }

    if action == PolicyAction::KeyUnwrapEdit && capabilities.access_mode == AccessMode::ViewOnly {
        return PolicyDecision::Deny {
            reason: "VIEW_ONLY_CONSTRAINT",
            matched_rule_ids: matched_allow_ids,
        };
    }

    PolicyDecision::Allow {
        capabilities,
        matched_rule_ids: matched_allow_ids,
    }
}

/// Pure, deterministic RBAC + ABAC policy evaluation for Editor lazy team-pool
/// (`workspace_wrapped_dek`) rotation when baseline `PolicyAction::KeyRotate` was
/// denied solely due to `ROLE_INSUFFICIENT` (Story #160.2).
///
/// Enforces BOTH `PolicyAction::KeyUnwrapEdit` authorization (Editor+ role, explicit
/// `Deny` rules, `Allow` allowlists, and `VIEW_ONLY_CONSTRAINT`) AND the complete
/// `PolicyAction::KeyRotate` ABAC policy (explicit `Deny` rules AND `Allow` allowlists)
/// under the exact same `principal`, `context`, `scope`, `role_assignments`, and `rules`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate_editor_team_pool_rotation_policy(
    principal: &PolicyPrincipal,
    context: &EvaluationContext,
    scope: &PolicyScope,
    role_assignments: &[WorkspaceRoleAssignment],
    rules: &[AbacRule],
) -> PolicyDecision {
    if principal.account_status != AccountStatus::Active {
        return PolicyDecision::Deny {
            reason: "ACCOUNT_INACTIVE",
            matched_rule_ids: Vec::new(),
        };
    }

    let mut applicable_rules: Vec<&AbacRule> = rules
        .iter()
        .filter(|rule| rule.applies_to_scope(scope))
        .collect();
    applicable_rules.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    // Explicit ABAC Deny matching EITHER KeyRotate OR KeyUnwrapEdit ALWAYS overrides.
    let matched_denies: Vec<Uuid> = applicable_rules
        .iter()
        .filter(|rule| rule.effect == AbacEffect::Deny)
        .filter(|rule| {
            rule.condition
                .matches(context, PolicyAction::KeyRotate, scope)
                || rule
                    .condition
                    .matches(context, PolicyAction::KeyUnwrapEdit, scope)
        })
        .map(|rule| rule.rule_id)
        .collect();
    if !matched_denies.is_empty() {
        return PolicyDecision::Deny {
            reason: "EXPLICIT_ABAC_DENY",
            matched_rule_ids: matched_denies,
        };
    }

    match context.device_status {
        Some(DeviceKeyStatus::Revoked) => {
            return PolicyDecision::Deny {
                reason: "DEVICE_REVOKED",
                matched_rule_ids: Vec::new(),
            };
        }
        Some(DeviceKeyStatus::PendingApproval) => {
            return PolicyDecision::Deny {
                reason: "DEVICE_PENDING_APPROVAL",
                matched_rule_ids: Vec::new(),
            };
        }
        Some(DeviceKeyStatus::Active) | None => {}
    }

    let effective_role = resolve_effective_role(&principal.user_id, scope, role_assignments);
    let Some(role) = effective_role else {
        return PolicyDecision::Deny {
            reason: "NO_ROLE_ASSIGNMENT",
            matched_rule_ids: Vec::new(),
        };
    };

    if !role.allows_action(PolicyAction::KeyUnwrapEdit) {
        return PolicyDecision::Deny {
            reason: "ROLE_INSUFFICIENT",
            matched_rule_ids: Vec::new(),
        };
    }

    let allow_rules: Vec<&AbacRule> = applicable_rules
        .into_iter()
        .filter(|rule| rule.effect == AbacEffect::Allow)
        .collect();

    let mut capabilities = role.default_capabilities();
    let mut matched_allow_ids = Vec::new();

    if !allow_rules.is_empty() {
        let mut matched_edit = false;
        let mut matched_rotate = false;

        for rule in &allow_rules {
            let is_edit_match = rule
                .condition
                .matches(context, PolicyAction::KeyUnwrapEdit, scope);
            let is_rotate_match = rule
                .condition
                .matches(context, PolicyAction::KeyRotate, scope);

            if is_edit_match {
                matched_edit = true;
            }
            if is_rotate_match {
                matched_rotate = true;
            }
            if is_edit_match || is_rotate_match {
                matched_allow_ids.push(rule.rule_id);
                if let Some(rule_caps) = &rule.capabilities {
                    capabilities = capabilities.narrow(rule_caps);
                }
            }
        }

        if !matched_edit || !matched_rotate {
            return PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: Vec::new(),
            };
        }
    }

    if capabilities.access_mode == AccessMode::ViewOnly {
        return PolicyDecision::Deny {
            reason: "VIEW_ONLY_CONSTRAINT",
            matched_rule_ids: matched_allow_ids,
        };
    }

    PolicyDecision::Allow {
        capabilities,
        matched_rule_ids: matched_allow_ids,
    }
}

fn resolve_effective_role(
    user_id: &UserId,
    scope: &PolicyScope,
    role_assignments: &[WorkspaceRoleAssignment],
) -> Option<WorkspaceRole> {
    role_assignments
        .iter()
        .filter(|binding| {
            binding.user_id == *user_id
                && binding.revoked_at.is_none()
                && binding.workspace_id == *scope.workspace_id()
                && match (&binding.resource_id, scope) {
                    (None, _) => true,
                    (Some(b_res), PolicyScope::Resource { resource_id, .. }) => {
                        b_res == resource_id
                    }
                    (Some(_), PolicyScope::Workspace { .. }) => false,
                }
        })
        .map(|binding| binding.role)
        .max()
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;

    use super::*;

    fn ts(year: i32, month: u32, day: u32, hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, min, 0)
            .single()
            .unwrap()
    }

    fn principal(user: &str, status: AccountStatus) -> PolicyPrincipal {
        PolicyPrincipal {
            user_id: UserId::new(user).unwrap(),
            account_role: AccountRole::User,
            account_status: status,
        }
    }

    fn base_context(now: DateTime<Utc>) -> EvaluationContext {
        EvaluationContext {
            now,
            client_ip: Some("10.20.30.40".parse().unwrap()),
            device_id: Some(DeviceId::new("dev_laptop_01").unwrap()),
            device_status: Some(DeviceKeyStatus::Active),
            device_posture: Some(DeviceTrustPosture::Managed),
            device_hardware_isolation: Some(HardwareIsolationPosture::SoftwareOnly),
            mfa_verified_at: Some(now),
            resource_tags: vec!["tier:confidential".to_owned(), "dept:finance".to_owned()],
        }
    }

    fn role_binding(
        ws: &str,
        res: Option<&str>,
        user: &str,
        role: WorkspaceRole,
    ) -> WorkspaceRoleAssignment {
        WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(ws).unwrap(),
            resource_id: res.map(|r| ResourceId::new(r).unwrap()),
            user_id: UserId::new(user).unwrap(),
            role,
            granted_by: UserId::new("usr_admin").unwrap(),
            granted_at: ts(2026, 6, 1, 9, 0),
            revoked_at: None,
        }
    }

    fn make_rule(
        ws: &str,
        res: Option<&str>,
        effect: AbacEffect,
        priority: i32,
        condition: AbacCondition,
        capabilities: Option<CapabilityConstraints>,
    ) -> AbacRule {
        AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(ws).unwrap(),
            resource_id: res.map(|r| ResourceId::new(r).unwrap()),
            effect,
            priority,
            condition,
            capabilities,
            enabled: true,
            created_by: UserId::new("usr_admin").unwrap(),
            created_at: ts(2026, 6, 1, 9, 0),
            updated_at: ts(2026, 6, 1, 9, 0),
        }
    }

    #[test]
    fn deny_by_default_when_no_role_or_inactive_account_or_revoked_device() {
        let now = ts(2026, 6, 3, 14, 0);
        let ws = WorkspaceId::new("ws_alpha").unwrap();
        let res = ResourceId::new("res_01").unwrap();
        let scope = PolicyScope::Resource {
            workspace_id: ws,
            resource_id: res,
        };
        let ctx = base_context(now);

        // No role bindings -> explicit deny-by-default.
        let decision = evaluate_policy(
            &principal("usr_alice", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &[],
            &[],
        );
        assert_eq!(
            decision,
            PolicyDecision::Deny {
                reason: "NO_ROLE_ASSIGNMENT",
                matched_rule_ids: vec![],
            }
        );

        // Suspended/revoked account -> denied even with Owner role.
        let bindings = vec![role_binding(
            "ws_alpha",
            None,
            "usr_alice",
            WorkspaceRole::Owner,
        )];
        let suspended = evaluate_policy(
            &principal("usr_alice", AccountStatus::Suspended),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &bindings,
            &[],
        );
        assert_eq!(
            suspended,
            PolicyDecision::Deny {
                reason: "ACCOUNT_INACTIVE",
                matched_rule_ids: vec![],
            }
        );

        // Revoked device -> denied even with Owner role.
        let mut revoked_ctx = ctx;
        revoked_ctx.device_status = Some(DeviceKeyStatus::Revoked);
        let revoked_dev = evaluate_policy(
            &principal("usr_alice", AccountStatus::Active),
            &revoked_ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &bindings,
            &[],
        );
        assert_eq!(
            revoked_dev,
            PolicyDecision::Deny {
                reason: "DEVICE_REVOKED",
                matched_rule_ids: vec![],
            }
        );
    }

    #[test]
    fn role_hierarchy_and_workspace_to_resource_inheritance() {
        let now = ts(2026, 6, 3, 14, 0);
        let ctx = base_context(now);
        let ws = WorkspaceId::new("ws_alpha").unwrap();
        let res1 = ResourceId::new("res_01").unwrap();
        let res1_scope = PolicyScope::Resource {
            workspace_id: ws,
            resource_id: res1,
        };

        assert!(WorkspaceRole::Owner > WorkspaceRole::Admin);
        assert!(WorkspaceRole::Admin > WorkspaceRole::Editor);
        assert!(WorkspaceRole::Editor > WorkspaceRole::Viewer);

        let viewer_bindings = vec![role_binding(
            "ws_alpha",
            None,
            "usr_v",
            WorkspaceRole::Viewer,
        )];
        let v_read = evaluate_policy(
            &principal("usr_v", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &res1_scope,
            &viewer_bindings,
            &[],
        );
        assert!(matches!(
            v_read,
            PolicyDecision::Allow {
                capabilities: CapabilityConstraints {
                    access_mode: AccessMode::ViewOnly,
                    ..
                },
                ..
            }
        ));
        let v_edit = evaluate_policy(
            &principal("usr_v", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapEdit,
            &res1_scope,
            &viewer_bindings,
            &[],
        );
        assert_eq!(
            v_edit,
            PolicyDecision::Deny {
                reason: "ROLE_INSUFFICIENT",
                matched_rule_ids: vec![],
            }
        );
    }

    #[test]
    fn resource_scoped_role_does_not_leak_to_other_resources_or_workspace_and_ignores_revoked() {
        let now = ts(2026, 6, 3, 14, 0);
        let ctx = base_context(now);
        let ws = WorkspaceId::new("ws_alpha").unwrap();
        let ws_scope = PolicyScope::Workspace {
            workspace_id: ws.clone(),
        };
        let res1_scope = PolicyScope::Resource {
            workspace_id: ws.clone(),
            resource_id: ResourceId::new("res_01").unwrap(),
        };
        let res2_scope = PolicyScope::Resource {
            workspace_id: ws,
            resource_id: ResourceId::new("res_02").unwrap(),
        };

        let res_only_bindings = vec![role_binding(
            "ws_alpha",
            Some("res_01"),
            "usr_r",
            WorkspaceRole::Admin,
        )];
        assert!(matches!(
            evaluate_policy(
                &principal("usr_r", AccountStatus::Active),
                &ctx,
                PolicyAction::KeyRotate,
                &res1_scope,
                &res_only_bindings,
                &[],
            ),
            PolicyDecision::Allow { .. }
        ));
        assert_eq!(
            evaluate_policy(
                &principal("usr_r", AccountStatus::Active),
                &ctx,
                PolicyAction::KeyUnwrapRead,
                &res2_scope,
                &res_only_bindings,
                &[],
            ),
            PolicyDecision::Deny {
                reason: "NO_ROLE_ASSIGNMENT",
                matched_rule_ids: vec![],
            }
        );
        assert_eq!(
            evaluate_policy(
                &principal("usr_r", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceManage,
                &ws_scope,
                &res_only_bindings,
                &[],
            ),
            PolicyDecision::Deny {
                reason: "NO_ROLE_ASSIGNMENT",
                matched_rule_ids: vec![],
            }
        );

        let mut revoked_binding = role_binding("ws_alpha", None, "usr_rev", WorkspaceRole::Owner);
        revoked_binding.revoked_at = Some(now);
        assert_eq!(
            evaluate_policy(
                &principal("usr_rev", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceRead,
                &ws_scope,
                &[revoked_binding],
                &[],
            ),
            PolicyDecision::Deny {
                reason: "NO_ROLE_ASSIGNMENT",
                matched_rule_ids: vec![],
            }
        );
    }

    #[test]
    fn explicit_deny_always_overrides_higher_priority_allow() {
        let now = ts(2026, 6, 3, 14, 0);
        let ctx = base_context(now);
        let scope = PolicyScope::Resource {
            workspace_id: WorkspaceId::new("ws_alpha").unwrap(),
            resource_id: ResourceId::new("res_01").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_alpha",
            None,
            "usr_owner",
            WorkspaceRole::Owner,
        )];

        let high_allow = make_rule(
            "ws_alpha",
            None,
            AbacEffect::Allow,
            1000,
            AbacCondition::Always,
            None,
        );
        let low_deny = make_rule(
            "ws_alpha",
            Some("res_01"),
            AbacEffect::Deny,
            -50,
            AbacCondition::ResourceHasAnyTag {
                tags: vec!["tier:confidential".to_owned()],
            },
            None,
        );
        let deny_id = low_deny.rule_id;

        let decision = evaluate_policy(
            &principal("usr_owner", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &bindings,
            &[high_allow, low_deny],
        );
        assert_eq!(
            decision,
            PolicyDecision::Deny {
                reason: "EXPLICIT_ABAC_DENY",
                matched_rule_ids: vec![deny_id],
            }
        );
    }

    #[test]
    fn cidr_allowlist_and_denylist_cover_ipv4_and_ipv6() {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Workspace {
            workspace_id: WorkspaceId::new("ws_net").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_net",
            None,
            "usr_net",
            WorkspaceRole::Editor,
        )];

        let allow_corp = make_rule(
            "ws_net",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::All {
                conditions: vec![
                    AbacCondition::IpInCidrs {
                        cidrs: vec![
                            "10.0.0.0/8".parse().unwrap(),
                            "2001:db8:abcd::/48".parse().unwrap(),
                        ],
                    },
                    AbacCondition::IpNotInCidrs {
                        cidrs: vec!["10.99.0.0/16".parse().unwrap()],
                    },
                ],
            },
            None,
        );

        let mut ctx = base_context(now);
        ctx.client_ip = Some("10.1.2.3".parse().unwrap());
        assert!(matches!(
            evaluate_policy(
                &principal("usr_net", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_corp),
            ),
            PolicyDecision::Allow { .. }
        ));

        // Denied sub-block inside 10.0.0.0/8 -> fails IpNotInCidrs.
        ctx.client_ip = Some("10.99.5.6".parse().unwrap());
        assert_eq!(
            evaluate_policy(
                &principal("usr_net", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_corp),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: vec![],
            }
        );

        // Matching IPv6 CIDR.
        ctx.client_ip = Some("2001:db8:abcd:1::42".parse().unwrap());
        assert!(matches!(
            evaluate_policy(
                &principal("usr_net", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_corp),
            ),
            PolicyDecision::Allow { .. }
        ));

        // Missing client IP -> denied.
        ctx.client_ip = None;
        assert_eq!(
            evaluate_policy(
                &principal("usr_net", AccountStatus::Active),
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                &[allow_corp],
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: vec![],
            }
        );
    }

    #[test]
    fn utc_time_window_enforces_bounds_hours_and_weekdays() {
        // 2026-06-03 is a Wednesday.
        let wed_business = ts(2026, 6, 3, 14, 30);
        let wed_after_hours = ts(2026, 6, 3, 21, 0);
        // 2026-06-06 is a Saturday.
        let sat_noon = ts(2026, 6, 6, 12, 0);
        let before_start = ts(2026, 5, 31, 14, 0);

        let scope = PolicyScope::Workspace {
            workspace_id: WorkspaceId::new("ws_time").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_time",
            None,
            "usr_t",
            WorkspaceRole::Viewer,
        )];
        let window_rule = make_rule(
            "ws_time",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::UtcTimeWindow(UtcTimeWindow {
                not_before: Some(ts(2026, 6, 1, 0, 0)),
                not_after: Some(ts(2026, 6, 30, 23, 59)),
                allowed_hours_utc: Some((9..=17).collect()),
                allowed_days_utc: Some(vec![
                    UtcWeekday::Mon,
                    UtcWeekday::Tue,
                    UtcWeekday::Wed,
                    UtcWeekday::Thu,
                    UtcWeekday::Fri,
                ]),
            }),
            None,
        );

        let p = principal("usr_t", AccountStatus::Active);
        assert!(matches!(
            evaluate_policy(
                &p,
                &base_context(wed_business),
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&window_rule),
            ),
            PolicyDecision::Allow { .. }
        ));
        assert!(matches!(
            evaluate_policy(
                &p,
                &base_context(wed_after_hours),
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&window_rule),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));
        assert!(matches!(
            evaluate_policy(
                &p,
                &base_context(sat_noon),
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                std::slice::from_ref(&window_rule),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));
        assert!(matches!(
            evaluate_policy(
                &p,
                &base_context(before_start),
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                &[window_rule],
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));
    }

    #[test]
    fn device_posture_mfa_freshness_and_classification_tags() {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Resource {
            workspace_id: WorkspaceId::new("ws_board").unwrap(),
            resource_id: ResourceId::new("res_ma_01").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_board",
            None,
            "usr_exec",
            WorkspaceRole::Admin,
        )];

        let rule = make_rule(
            "ws_board",
            None,
            AbacEffect::Allow,
            20,
            AbacCondition::All {
                conditions: vec![
                    AbacCondition::DeviceStatusIs {
                        status: DeviceKeyStatus::Active,
                    },
                    AbacCondition::MinDevicePosture {
                        min_posture: DeviceTrustPosture::Managed,
                    },
                    AbacCondition::ResourceHasAllTags {
                        tags: vec!["tier:confidential".to_owned(), "dept:finance".to_owned()],
                    },
                    AbacCondition::MfaFreshWithinSecs { max_age_secs: 300 },
                ],
            },
            None,
        );

        let p = principal("usr_exec", AccountStatus::Active);
        let ctx_ok = base_context(now);
        assert!(matches!(
            evaluate_policy(
                &p,
                &ctx_ok,
                PolicyAction::KeyRotate,
                &scope,
                &bindings,
                std::slice::from_ref(&rule),
            ),
            PolicyDecision::Allow { .. }
        ));

        // Lower posture (Trusted < Managed) -> denied.
        let mut ctx_trusted = ctx_ok.clone();
        ctx_trusted.device_posture = Some(DeviceTrustPosture::Trusted);
        assert!(matches!(
            evaluate_policy(
                &p,
                &ctx_trusted,
                PolicyAction::KeyRotate,
                &scope,
                &bindings,
                std::slice::from_ref(&rule),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));

        // Stale MFA (301s old) -> denied.
        let mut ctx_stale_mfa = ctx_ok.clone();
        ctx_stale_mfa.mfa_verified_at = Some(now - chrono::TimeDelta::seconds(301));
        assert!(matches!(
            evaluate_policy(
                &p,
                &ctx_stale_mfa,
                PolicyAction::KeyRotate,
                &scope,
                &bindings,
                std::slice::from_ref(&rule),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));

        // Missing one required classification tag -> denied.
        let mut ctx_missing_tag = ctx_ok;
        ctx_missing_tag.resource_tags = vec!["tier:confidential".to_owned()];
        assert!(matches!(
            evaluate_policy(
                &p,
                &ctx_missing_tag,
                PolicyAction::KeyRotate,
                &scope,
                &bindings,
                &[rule],
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                ..
            }
        ));
    }

    #[test]
    fn capability_narrowing_downgrades_editable_to_view_only_and_never_escalates_viewer() {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Resource {
            workspace_id: WorkspaceId::new("ws_cap").unwrap(),
            resource_id: ResourceId::new("res_doc").unwrap(),
        };
        let bindings = vec![
            role_binding("ws_cap", None, "usr_editor", WorkspaceRole::Editor),
            role_binding("ws_cap", None, "usr_viewer", WorkspaceRole::Viewer),
        ];

        let downgrade_rule = make_rule(
            "ws_cap",
            None,
            AbacEffect::Allow,
            100,
            AbacCondition::ResourceHasAnyTag {
                tags: vec!["tier:confidential".to_owned()],
            },
            Some(CapabilityConstraints {
                access_mode: AccessMode::ViewOnly,
                watermark_required: true,
                watermark_label: Some("CONFIDENTIAL".to_owned()),
                max_session_ttl_secs: Some(600),
            }),
        );
        let ttl_rule = make_rule(
            "ws_cap",
            Some("res_doc"),
            AbacEffect::Allow,
            50,
            AbacCondition::ScopeKind {
                kind: PolicyScopeKind::Resource,
            },
            Some(CapabilityConstraints {
                access_mode: AccessMode::Editable,
                watermark_required: false,
                watermark_label: None,
                max_session_ttl_secs: Some(120),
            }),
        );

        let ctx = base_context(now);
        let rules = vec![downgrade_rule.clone(), ttl_rule.clone()];

        // Editor reading confidential doc gets downgraded to ViewOnly + watermark + min TTL (120s).
        let editor_read = evaluate_policy(
            &principal("usr_editor", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &bindings,
            &rules,
        );
        assert_eq!(
            editor_read,
            PolicyDecision::Allow {
                capabilities: CapabilityConstraints {
                    access_mode: AccessMode::ViewOnly,
                    watermark_required: true,
                    watermark_label: Some("CONFIDENTIAL".to_owned()),
                    max_session_ttl_secs: Some(120),
                },
                matched_rule_ids: vec![downgrade_rule.rule_id, ttl_rule.rule_id],
            }
        );

        // Editor attempting KeyUnwrapEdit under ViewOnly capability narrowing is denied.
        let editor_edit = evaluate_policy(
            &principal("usr_editor", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapEdit,
            &scope,
            &bindings,
            &rules,
        );
        assert_eq!(
            editor_edit,
            PolicyDecision::Deny {
                reason: "VIEW_ONLY_CONSTRAINT",
                matched_rule_ids: vec![downgrade_rule.rule_id, ttl_rule.rule_id],
            }
        );

        // Viewer with ONLY an `Editable` Allow rule still stays strictly `ViewOnly` (no escalation!).
        let viewer_read = evaluate_policy(
            &principal("usr_viewer", AccountStatus::Active),
            &ctx,
            PolicyAction::KeyUnwrapRead,
            &scope,
            &bindings,
            &[ttl_rule],
        );
        assert!(matches!(
            viewer_read,
            PolicyDecision::Allow {
                capabilities: CapabilityConstraints {
                    access_mode: AccessMode::ViewOnly,
                    max_session_ttl_secs: Some(120),
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Workspace {
            workspace_id: WorkspaceId::new("ws_dis").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_dis",
            None,
            "usr_owner",
            WorkspaceRole::Owner,
        )];
        let mut disabled_deny = make_rule(
            "ws_dis",
            None,
            AbacEffect::Deny,
            100,
            AbacCondition::Always,
            None,
        );
        disabled_deny.enabled = false;

        let decision = evaluate_policy(
            &principal("usr_owner", AccountStatus::Active),
            &base_context(now),
            PolicyAction::WorkspaceManage,
            &scope,
            &bindings,
            &[disabled_deny],
        );
        assert!(matches!(decision, PolicyDecision::Allow { .. }));
    }

    #[test]
    fn missing_client_ip_fails_closed_for_allow_blocklist_and_deny_not_allowlist() {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Workspace {
            workspace_id: WorkspaceId::new("ws_ip_none").unwrap(),
        };
        let bindings = vec![role_binding(
            "ws_ip_none",
            None,
            "usr_ip",
            WorkspaceRole::Editor,
        )];
        let p = principal("usr_ip", AccountStatus::Active);
        let mut ctx = base_context(now);
        ctx.client_ip = None;

        // Allow(IpNotInCidrs) fails closed when client_ip is absent.
        let allow_blocklist = make_rule(
            "ws_ip_none",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::IpNotInCidrs {
                cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            },
            None,
        );
        assert_eq!(
            evaluate_policy(
                &p,
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                &[allow_blocklist],
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: vec![],
            }
        );

        // Deny(Not(IpInCidrs)) fails closed when client_ip is absent.
        let deny_outside_corp = make_rule(
            "ws_ip_none",
            None,
            AbacEffect::Deny,
            10,
            AbacCondition::Not {
                condition: Box::new(AbacCondition::IpInCidrs {
                    cidrs: vec!["10.0.0.0/8".parse().unwrap()],
                }),
            },
            None,
        );
        let deny_id = deny_outside_corp.rule_id;
        assert_eq!(
            evaluate_policy(
                &p,
                &ctx,
                PolicyAction::WorkspaceRead,
                &scope,
                &bindings,
                &[deny_outside_corp],
            ),
            PolicyDecision::Deny {
                reason: "EXPLICIT_ABAC_DENY",
                matched_rule_ids: vec![deny_id],
            }
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_cidrs_canonicalize_to_v4_and_match_v4_and_mapped_v6()
    -> Result<(), Box<dyn std::error::Error>> {
        let mapped_net: IpCidr = "::ffff:10.1.2.3/104".parse()?;
        assert_eq!(
            mapped_net,
            IpCidr::V4 {
                network: Ipv4Addr::new(10, 0, 0, 0),
                prefix_len: 8,
            }
        );
        assert_eq!(mapped_net.to_string(), "10.0.0.0/8");
        assert!(mapped_net.contains("10.20.30.40".parse()?));
        assert!(mapped_net.contains("::ffff:10.20.30.40".parse()?));
        assert!(!mapped_net.contains("192.168.1.1".parse()?));
        assert!(!mapped_net.contains("::ffff:192.168.1.1".parse()?));

        let mapped_host: IpCidr = "::ffff:127.0.0.1".parse()?;
        assert_eq!(
            mapped_host,
            IpCidr::V4 {
                network: Ipv4Addr::LOCALHOST,
                prefix_len: 32,
            }
        );
        assert!(mapped_host.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let mapped_all_v4: IpCidr = "::ffff:0:0/96".parse()?;
        assert_eq!(
            mapped_all_v4,
            IpCidr::V4 {
                network: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
            }
        );

        // Prefix < 96 spans beyond `::ffff:0:0/96`, so it remains IPv6.
        let broad_v6: IpCidr = "::ffff:10.0.0.0/64".parse()?;
        assert!(matches!(broad_v6, IpCidr::V6 { prefix_len: 64, .. }));

        // ABAC `IpInCidrs` configured with `::ffff:10.0.0.0/104` matches canonicalized IPv4 client_ip.
        let now = ts(2026, 6, 3, 14, 0);
        let p = principal("user_mapped_v4", AccountStatus::Active);
        let scope = PolicyScope::Workspace {
            workspace_id: WorkspaceId::new("ws_mapped_v4")?,
        };
        let bindings = vec![role_binding(
            "ws_mapped_v4",
            None,
            "user_mapped_v4",
            WorkspaceRole::Viewer,
        )];
        let allow_mapped = make_rule(
            "ws_mapped_v4",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::IpInCidrs {
                cidrs: vec!["::ffff:10.0.0.0/104".parse()?],
            },
            None,
        );
        let rule_id = allow_mapped.rule_id;
        let mut ctx = base_context(now);
        ctx.client_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)));
        let decision = evaluate_policy(
            &p,
            &ctx,
            PolicyAction::WorkspaceRead,
            &scope,
            &bindings,
            &[allow_mapped],
        );
        assert!(matches!(
            decision,
            PolicyDecision::Allow {
                ref matched_rule_ids,
                ..
            } if matched_rule_ids == &[rule_id]
        ));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn key_unwrap_read_always_caps_access_mode_at_view_only_for_editor_and_owner()
    -> Result<(), ServerError> {
        let now = ts(2026, 6, 3, 14, 0);
        let ctx = base_context(now);
        let scope = PolicyScope::Resource {
            workspace_id: WorkspaceId::new("ws_read_cap")?,
            resource_id: ResourceId::new("res_doc_cap")?,
        };

        for role in [
            WorkspaceRole::Editor,
            WorkspaceRole::Admin,
            WorkspaceRole::Owner,
        ] {
            let p = principal("user_priv", AccountStatus::Active);
            let bindings = vec![role_binding("ws_read_cap", None, "user_priv", role)];

            // 1. RBAC-only workspace (no ABAC rules): KeyUnwrapRead caps access_mode at ViewOnly.
            let decision = evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapRead,
                &scope,
                &bindings,
                &[],
            );
            assert_eq!(
                decision,
                PolicyDecision::Allow {
                    capabilities: CapabilityConstraints {
                        access_mode: AccessMode::ViewOnly,
                        watermark_required: false,
                        watermark_label: None,
                        max_session_ttl_secs: None,
                    },
                    matched_rule_ids: Vec::new(),
                }
            );

            // 2. Allow(ActionIn([KeyUnwrapRead])) with explicit Editable + watermark + TTL:
            //    access_mode is capped at ViewOnly while watermark & TTL are preserved.
            let allow_read = make_rule(
                "ws_read_cap",
                None,
                AbacEffect::Allow,
                10,
                AbacCondition::ActionIn {
                    actions: vec![PolicyAction::KeyUnwrapRead],
                },
                Some(CapabilityConstraints {
                    access_mode: AccessMode::Editable,
                    watermark_required: true,
                    watermark_label: Some("CONFIDENTIAL".to_owned()),
                    max_session_ttl_secs: Some(900),
                }),
            );
            let allow_read_id = allow_read.rule_id;
            let read_decision = evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapRead,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_read),
            );
            assert_eq!(
                read_decision,
                PolicyDecision::Allow {
                    capabilities: CapabilityConstraints {
                        access_mode: AccessMode::ViewOnly,
                        watermark_required: true,
                        watermark_label: Some("CONFIDENTIAL".to_owned()),
                        max_session_ttl_secs: Some(900),
                    },
                    matched_rule_ids: vec![allow_read_id],
                }
            );

            // 3. KeyUnwrapEdit against read-only allowlist fails closed.
            let edit_denied = evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapEdit,
                &scope,
                &bindings,
                &[allow_read],
            );
            assert_eq!(
                edit_denied,
                PolicyDecision::Deny {
                    reason: "ABAC_POLICY_NOT_SATISFIED",
                    matched_rule_ids: Vec::new(),
                }
            );

            // 4. KeyUnwrapEdit when allowed still returns Editable.
            let edit_allowed = evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapEdit,
                &scope,
                &bindings,
                &[],
            );
            assert!(matches!(
                edit_allowed,
                PolicyDecision::Allow { capabilities, .. }
                    if capabilities.access_mode == AccessMode::Editable
            ));
        }

        // 5. Explicit Deny(ActionIn([KeyUnwrapEdit])) still allows KeyUnwrapRead as ViewOnly
        //    and denies KeyUnwrapEdit with EXPLICIT_ABAC_DENY.
        let p = principal("user_editor", AccountStatus::Active);
        let bindings = vec![role_binding(
            "ws_read_cap",
            None,
            "user_editor",
            WorkspaceRole::Editor,
        )];
        let deny_edit = make_rule(
            "ws_read_cap",
            None,
            AbacEffect::Deny,
            100,
            AbacCondition::ActionIn {
                actions: vec![PolicyAction::KeyUnwrapEdit],
            },
            None,
        );
        let deny_id = deny_edit.rule_id;
        assert!(matches!(
            evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapRead,
                &scope,
                &bindings,
                std::slice::from_ref(&deny_edit),
            ),
            PolicyDecision::Allow { capabilities, .. }
                if capabilities.access_mode == AccessMode::ViewOnly
        ));
        assert_eq!(
            evaluate_policy(
                &p,
                &ctx,
                PolicyAction::KeyUnwrapEdit,
                &scope,
                &bindings,
                &[deny_edit],
            ),
            PolicyDecision::Deny {
                reason: "EXPLICIT_ABAC_DENY",
                matched_rule_ids: vec![deny_id],
            }
        );

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn editor_team_pool_rotation_policy_enforces_key_rotate_abac_allowlists_and_preserves_rbac_only()
    -> Result<(), ServerError> {
        let now = ts(2026, 6, 3, 14, 0);
        let scope = PolicyScope::Resource {
            workspace_id: WorkspaceId::new("ws_team_rot")?,
            resource_id: ResourceId::new("res_team_doc")?,
        };
        let editor = principal("user_editor", AccountStatus::Active);
        let viewer = principal("user_viewer", AccountStatus::Active);
        let bindings = vec![
            role_binding("ws_team_rot", None, "user_editor", WorkspaceRole::Editor),
            role_binding("ws_team_rot", None, "user_viewer", WorkspaceRole::Viewer),
        ];

        let mut unmanaged_ctx = base_context(now);
        unmanaged_ctx.device_posture = Some(DeviceTrustPosture::Untrusted);
        let mut managed_ctx = base_context(now);
        managed_ctx.device_posture = Some(DeviceTrustPosture::Managed);

        // 1. RBAC-only workspace (no ABAC rules): Editor allowed, Viewer denied ROLE_INSUFFICIENT.
        assert!(matches!(
            evaluate_editor_team_pool_rotation_policy(&editor, &unmanaged_ctx, &scope, &bindings, &[]),
            PolicyDecision::Allow {
                ref matched_rule_ids,
                ..
            } if matched_rule_ids.is_empty()
        ));
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &viewer,
                &managed_ctx,
                &scope,
                &bindings,
                &[],
            ),
            PolicyDecision::Deny {
                reason: "ROLE_INSUFFICIENT",
                matched_rule_ids: Vec::new(),
            }
        );

        // 2. Allow(ActionIn([KeyUnwrapRead, KeyUnwrapEdit])) ONLY -> denied ABAC_POLICY_NOT_SATISFIED.
        let allow_read_edit = make_rule(
            "ws_team_rot",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::ActionIn {
                actions: vec![PolicyAction::KeyUnwrapRead, PolicyAction::KeyUnwrapEdit],
            },
            None,
        );
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_read_edit),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: Vec::new(),
            }
        );

        // 3. Add Allow(All([ActionIn([KeyRotate]), MinDevicePosture(Managed)])):
        //    Unmanaged device denied, Managed device allowed with deterministic rule ordering.
        let allow_rotate_managed = make_rule(
            "ws_team_rot",
            None,
            AbacEffect::Allow,
            20,
            AbacCondition::All {
                conditions: vec![
                    AbacCondition::ActionIn {
                        actions: vec![PolicyAction::KeyRotate],
                    },
                    AbacCondition::MinDevicePosture {
                        min_posture: DeviceTrustPosture::Managed,
                    },
                ],
            },
            None,
        );
        let both_rules = vec![allow_read_edit.clone(), allow_rotate_managed.clone()];
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &unmanaged_ctx,
                &scope,
                &bindings,
                &both_rules,
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: Vec::new(),
            }
        );
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                &both_rules,
            ),
            PolicyDecision::Allow {
                capabilities: WorkspaceRole::Editor.default_capabilities(),
                matched_rule_ids: vec![allow_rotate_managed.rule_id, allow_read_edit.rule_id],
            }
        );

        // 4. Allow(ActionIn([KeyRotate])) ONLY (without KeyUnwrapEdit) -> denied.
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_rotate_managed),
            ),
            PolicyDecision::Deny {
                reason: "ABAC_POLICY_NOT_SATISFIED",
                matched_rule_ids: Vec::new(),
            }
        );

        // 5. Explicit Deny(ActionIn([KeyRotate])) -> EXPLICIT_ABAC_DENY.
        let deny_rotate = make_rule(
            "ws_team_rot",
            None,
            AbacEffect::Deny,
            50,
            AbacCondition::ActionIn {
                actions: vec![PolicyAction::KeyRotate],
            },
            None,
        );
        let mut rules_with_deny_rotate = both_rules.clone();
        rules_with_deny_rotate.push(deny_rotate.clone());
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                &rules_with_deny_rotate,
            ),
            PolicyDecision::Deny {
                reason: "EXPLICIT_ABAC_DENY",
                matched_rule_ids: vec![deny_rotate.rule_id],
            }
        );

        // 6. Explicit Deny(ActionIn([KeyUnwrapEdit])) -> EXPLICIT_ABAC_DENY.
        let deny_edit = make_rule(
            "ws_team_rot",
            None,
            AbacEffect::Deny,
            50,
            AbacCondition::ActionIn {
                actions: vec![PolicyAction::KeyUnwrapEdit],
            },
            None,
        );
        let mut rules_with_deny_edit = both_rules;
        rules_with_deny_edit.push(deny_edit.clone());
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                &rules_with_deny_edit,
            ),
            PolicyDecision::Deny {
                reason: "EXPLICIT_ABAC_DENY",
                matched_rule_ids: vec![deny_edit.rule_id],
            }
        );

        // 7. Allow(Always) with ViewOnly capability -> VIEW_ONLY_CONSTRAINT.
        let allow_view_only = make_rule(
            "ws_team_rot",
            None,
            AbacEffect::Allow,
            5,
            AbacCondition::Always,
            Some(CapabilityConstraints {
                access_mode: AccessMode::ViewOnly,
                watermark_required: false,
                watermark_label: None,
                max_session_ttl_secs: None,
            }),
        );
        assert_eq!(
            evaluate_editor_team_pool_rotation_policy(
                &editor,
                &managed_ctx,
                &scope,
                &bindings,
                std::slice::from_ref(&allow_view_only),
            ),
            PolicyDecision::Deny {
                reason: "VIEW_ONLY_CONSTRAINT",
                matched_rule_ids: vec![allow_view_only.rule_id],
            }
        );

        Ok(())
    }

    #[test]
    fn abac_rule_validate_rejects_reserved_manifest_resource_ids() -> Result<(), ServerError> {
        for manifest_id in [
            veil_core::WORKSPACE_MANIFEST_RESOURCE_ID,
            veil_core::LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
        ] {
            for effect in [AbacEffect::Allow, AbacEffect::Deny] {
                for enabled in [true, false] {
                    let mut rule = make_rule(
                        "ws_manifest_abac",
                        Some(manifest_id),
                        effect,
                        10,
                        AbacCondition::Always,
                        None,
                    );
                    rule.enabled = enabled;
                    let err = rule.validate().unwrap_err();
                    assert!(
                        matches!(
                            err,
                            ServerError::BadRequest {
                                code: "RESERVED_MANIFEST_RESOURCE_ID",
                                ref message,
                            } if message.contains("omit resource_id")
                                && message.contains("workspace-scoped")
                        ),
                        "expected RESERVED_MANIFEST_RESOURCE_ID for {manifest_id} ({effect:?}, enabled={enabled}), got {err:?}"
                    );
                }
            }
        }

        // Workspace-scoped (resource_id = None) and normal resource-scoped rules remain valid.
        let ws_rule = make_rule(
            "ws_manifest_abac",
            None,
            AbacEffect::Allow,
            10,
            AbacCondition::Always,
            None,
        );
        ws_rule.validate()?;

        let doc_rule = make_rule(
            "ws_manifest_abac",
            Some("res_normal_doc_01"),
            AbacEffect::Deny,
            10,
            AbacCondition::Always,
            None,
        );
        doc_rule.validate()?;
        Ok(())
    }
}
