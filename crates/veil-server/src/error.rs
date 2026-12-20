//! Structured error types and deterministic HTTP protocol error mapping for
//! the Veil Orchestration Server.

use core::fmt;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::CoreError;

use crate::auth::AccountStatus;

/// Structured JSON error envelope returned by all HTTP handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    /// Structured error details.
    pub error: ErrorBody,
}

/// Machine-readable error details returned to HTTP clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable, deterministic machine-readable error code.
    pub code: String,
    /// Human-readable error summary (never includes secrets or internal stack details).
    pub message: String,
    /// Optional retry delay in seconds for rate-limited requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Optional authoritative server UTC timestamp (populated on `401 DPOP_CLOCK_SKEW_EXCEEDED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_time_utc: Option<DateTime<Utc>>,
}

/// Top-level error enum returned by `veil-server` handlers and services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// Underlying core validation or configuration error.
    Core(CoreError),
    /// Malformed request payload or validation failure.
    BadRequest {
        /// Deterministic error code.
        code: &'static str,
        /// Safe client-facing description.
        message: String,
    },
    /// Resource or uniqueness conflict (e.g. duplicate username or already enrolled TOTP).
    Conflict {
        /// Deterministic error code.
        code: &'static str,
        /// Safe client-facing description.
        message: String,
    },
    /// Request body exceeded the server's configured byte limit.
    PayloadTooLarge(String),
    /// Caller failed identity or TOTP authentication.
    Unauthorized(String),
    /// Credentials did not match.
    InvalidCredentials,
    /// Bearer or refresh session token was invalid or unrecognized.
    SessionInvalid,
    /// Session access or refresh token expired.
    SessionExpired,
    /// Session was explicitly revoked (logout, credential rotation, or account disable).
    SessionRevoked,
    /// Required per-request `X-Veil-Device-Id` or `X-Veil-DPoP` proof header is missing.
    DpopProofMissing,
    /// Per-request `DPoP` proof, duplicate auth/DPoP header, URI canonicalization, or Ed25519 signature is invalid.
    DpopProofInvalid(String),
    /// Per-request `DPoP` timestamp exceeded the server's allowed clock-skew window.
    DpopClockSkewExceeded {
        /// Authoritative UTC timestamp from the server clock for client skew recovery.
        server_time_utc: DateTime<Utc>,
    },
    /// Per-request `DPoP` nonce was already consumed within its TTL window (replay).
    DpopReplayDetected,
    /// `DPoP` device is revoked, nonexistent, or not owned by the authenticated user.
    DpopDeviceRevoked,
    /// Body or query `device_id` differed from the cryptographically proved `X-Veil-Device-Id`.
    DpopDeviceMismatch,
    /// Session is already bound to a different `sessions.device_id`.
    DpopSessionDeviceMismatch,
    /// Account is suspended or permanently revoked.
    AccountInactive {
        /// Current non-active account lifecycle status.
        status: AccountStatus,
    },
    /// Authenticated caller was denied by RBAC/ABAC policy enforcement.
    Forbidden(String),
    /// Authenticated caller was denied by deterministic policy or key-exchange
    /// enforcement with a structured auditable reason code.
    PolicyDenied {
        /// Stable machine-readable denial reason code (e.g. `EXPLICIT_ABAC_DENY`).
        code: &'static str,
        /// Safe client-facing description (zero secret or envelope data).
        message: String,
    },
    /// Administrative privileges are required for this endpoint.
    AdminRequired,
    /// Sensitive route requires the account to complete TOTP enrollment first.
    TotpEnrollmentRequired,
    /// Sensitive route requires a fresh TOTP step-up token in `X-Veil-Step-Up`.
    TotpStepUpRequired,
    /// Supplied TOTP step-up token is unrecognized or bound to a different session.
    TotpStepUpInvalid,
    /// Supplied TOTP step-up token has expired beyond its freshness window.
    TotpStepUpExpired,
    /// Supplied TOTP code did not match the permitted RFC 6238 window.
    TotpInvalidCode,
    /// Supplied TOTP code was already consumed within its validity window (replay).
    TotpReplayDetected,
    /// Too many failed TOTP attempts; caller must wait before retrying.
    TotpRateLimited {
        /// Seconds remaining until the rate-limit lockout expires.
        retry_after_secs: u64,
    },
    /// Request rejected because a bounded rate or capacity limit was exceeded.
    TooManyRequests {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Safe client-facing description.
        message: String,
        /// Seconds recommended before retrying.
        retry_after_secs: u64,
    },
    /// Requested opaque resource or account was not found.
    NotFound(String),
    /// Requested resource was not found, with a deterministic machine-readable code
    /// (e.g. `ROOT_IDENTITY_NOT_FOUND`).
    NotFoundCoded {
        /// Deterministic error code.
        code: &'static str,
        /// Safe client-facing description.
        message: String,
    },
    /// Required external durability or anchoring dependency is unavailable (fail-closed `503`).
    ServiceUnavailable {
        /// Deterministic error code (e.g. `AUDIT_ANCHORING_UNAVAILABLE`).
        code: &'static str,
        /// Safe client-facing description.
        message: String,
    },
    /// Internal server or database failure (safe to log, redacted externally).
    Internal(String),
}

impl ServerError {
    /// Returns the deterministic HTTP status code and machine-readable error code.
    #[must_use]
    pub const fn http_parts(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Core(_) => (StatusCode::BAD_REQUEST, "INVALID_REQUEST"),
            Self::BadRequest { code, .. } => (StatusCode::BAD_REQUEST, code),
            Self::Conflict { code, .. } => (StatusCode::CONFLICT, code),
            Self::PayloadTooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::InvalidCredentials => (StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS"),
            Self::SessionInvalid => (StatusCode::UNAUTHORIZED, "SESSION_INVALID"),
            Self::SessionExpired => (StatusCode::UNAUTHORIZED, "SESSION_EXPIRED"),
            Self::SessionRevoked => (StatusCode::UNAUTHORIZED, "SESSION_REVOKED"),
            Self::DpopProofMissing => (StatusCode::UNAUTHORIZED, "DPOP_PROOF_MISSING"),
            Self::DpopProofInvalid(_) => (StatusCode::UNAUTHORIZED, "DPOP_PROOF_INVALID"),
            Self::DpopClockSkewExceeded { .. } => {
                (StatusCode::UNAUTHORIZED, "DPOP_CLOCK_SKEW_EXCEEDED")
            }
            Self::DpopReplayDetected => (StatusCode::UNAUTHORIZED, "DPOP_REPLAY_DETECTED"),
            Self::DpopDeviceRevoked => (StatusCode::FORBIDDEN, "DPOP_DEVICE_REVOKED"),
            Self::DpopDeviceMismatch => (StatusCode::FORBIDDEN, "DPOP_DEVICE_MISMATCH"),
            Self::DpopSessionDeviceMismatch => {
                (StatusCode::FORBIDDEN, "DPOP_SESSION_DEVICE_MISMATCH")
            }
            Self::AccountInactive {
                status: AccountStatus::Suspended,
            } => (StatusCode::FORBIDDEN, "ACCOUNT_SUSPENDED"),
            Self::AccountInactive {
                status: AccountStatus::Revoked,
            } => (StatusCode::FORBIDDEN, "ACCOUNT_REVOKED"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            Self::PolicyDenied { code, .. } => (StatusCode::FORBIDDEN, code),
            Self::AdminRequired => (StatusCode::FORBIDDEN, "ADMIN_REQUIRED"),
            Self::TotpEnrollmentRequired => (StatusCode::FORBIDDEN, "TOTP_ENROLLMENT_REQUIRED"),
            Self::TotpStepUpRequired => (StatusCode::FORBIDDEN, "TOTP_STEP_UP_REQUIRED"),
            Self::TotpStepUpInvalid => (StatusCode::FORBIDDEN, "TOTP_STEP_UP_INVALID"),
            Self::TotpStepUpExpired => (StatusCode::FORBIDDEN, "TOTP_STEP_UP_EXPIRED"),
            Self::TotpInvalidCode => (StatusCode::UNAUTHORIZED, "TOTP_INVALID_CODE"),
            Self::TotpReplayDetected => (StatusCode::UNAUTHORIZED, "TOTP_REPLAY_DETECTED"),
            Self::TotpRateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "TOTP_RATE_LIMITED"),
            Self::TooManyRequests { code, .. } => (StatusCode::TOO_MANY_REQUESTS, code),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::NotFoundCoded { code, .. } => (StatusCode::NOT_FOUND, code),
            Self::ServiceUnavailable { code, .. } => (StatusCode::SERVICE_UNAVAILABLE, code),
            Self::AccountInactive {
                status: AccountStatus::Active,
            }
            | Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR"),
        }
    }

    /// Returns a client-safe message, redacting internal failure details.
    #[must_use]
    pub fn client_message(&self) -> String {
        if matches!(self, Self::Internal(_)) {
            "internal server error".to_owned()
        } else {
            self.to_string()
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, code) = self.http_parts();
        let retry_after_seconds = match self {
            Self::TotpRateLimited { retry_after_secs }
            | Self::TooManyRequests {
                retry_after_secs, ..
            } => Some(retry_after_secs),
            _ => None,
        };
        let server_time_utc = match self {
            Self::DpopClockSkewExceeded { server_time_utc } => Some(server_time_utc),
            _ => None,
        };

        if let Self::Internal(detail) = &self {
            tracing::error!(error_code = code, detail = %detail, "internal server error");
        }

        let body = ErrorEnvelope {
            error: ErrorBody {
                code: code.to_owned(),
                message: self.client_message(),
                retry_after_seconds,
                server_time_utc,
            },
        };

        let mut response = (status, Json(body)).into_response();
        if let Some(retry_after) = retry_after_seconds
            && let Ok(header_val) = HeaderValue::from_str(&retry_after.to_string())
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header_val);
        }
        if let Some(ts) = server_time_utc {
            let formatted = ts.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
            if let Ok(header_val) = HeaderValue::from_str(&formatted) {
                response.headers_mut().insert(header::DATE, header_val);
            }
        }
        response
    }
}

impl From<CoreError> for ServerError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => write!(f, "core error: {err}"),
            Self::BadRequest { message, .. }
            | Self::Conflict { message, .. }
            | Self::PolicyDenied { message, .. }
            | Self::TooManyRequests { message, .. }
            | Self::NotFoundCoded { message, .. }
            | Self::ServiceUnavailable { message, .. } => f.write_str(message),
            Self::PayloadTooLarge(detail) => write!(f, "payload too large: {detail}"),
            Self::Unauthorized(detail) => write!(f, "unauthorized: {detail}"),
            Self::InvalidCredentials => f.write_str("invalid username or password"),
            Self::SessionInvalid => f.write_str("invalid session token"),
            Self::SessionExpired => f.write_str("session has expired"),
            Self::SessionRevoked => f.write_str("session has been revoked"),
            Self::DpopProofMissing => {
                f.write_str("device proof-of-possession headers are required")
            }
            Self::DpopProofInvalid(detail) => write!(f, "invalid device DPoP proof: {detail}"),
            Self::DpopClockSkewExceeded { .. } => {
                f.write_str("device DPoP proof timestamp exceeded allowed clock skew")
            }
            Self::DpopReplayDetected => {
                f.write_str("device DPoP proof nonce has already been used")
            }
            Self::DpopDeviceRevoked => {
                f.write_str("device is revoked, unknown, or not owned by the authenticated user")
            }
            Self::DpopDeviceMismatch => {
                f.write_str("request device_id does not match the DPoP-authenticated device")
            }
            Self::DpopSessionDeviceMismatch => {
                f.write_str("session is already bound to a different device")
            }
            Self::AccountInactive {
                status: AccountStatus::Suspended,
            } => f.write_str("account is suspended"),
            Self::AccountInactive {
                status: AccountStatus::Revoked,
            } => f.write_str("account has been permanently revoked"),
            Self::AccountInactive {
                status: AccountStatus::Active,
            } => f.write_str("unexpected active account error"),
            Self::Forbidden(detail) => write!(f, "forbidden: {detail}"),
            Self::AdminRequired => f.write_str("administrator role required"),
            Self::TotpEnrollmentRequired => {
                f.write_str("TOTP enrollment is required before accessing this endpoint")
            }
            Self::TotpStepUpRequired => f.write_str("fresh TOTP step-up verification is required"),
            Self::TotpStepUpInvalid => f.write_str("invalid TOTP step-up token"),
            Self::TotpStepUpExpired => f.write_str("TOTP step-up token has expired"),
            Self::TotpInvalidCode => f.write_str("invalid TOTP verification code"),
            Self::TotpReplayDetected => {
                f.write_str("TOTP code for this time-step has already been used")
            }
            Self::TotpRateLimited { retry_after_secs } => {
                write!(
                    f,
                    "too many failed TOTP attempts; retry in {retry_after_secs}s"
                )
            }
            Self::NotFound(detail) => write!(f, "not found: {detail}"),
            Self::Internal(detail) => write!(f, "internal server error: {detail}"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Core(err) = self {
            Some(err)
        } else {
            None
        }
    }
}
