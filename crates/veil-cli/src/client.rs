//! Secret-safe HTTP client for the Veil Orchestration Server (`/v1/*`).
//!
//! # Security Guarantees
//! - All secret fields returned by the server (`access_token`, `refresh_token`,
//!   `otpauth_uri`, `secret_base32`, `step_up_token`) are immediately deserialized
//!   into [`SecretText`] (zeroized on drop, redacted in `Debug`, non-`Display`,
//!   non-`Serialize`).
//! - Outgoing request bodies containing credentials or TOTP codes are serialized
//!   into [`Zeroizing<Vec<u8>>`] buffers and `Authorization` / `X-Veil-Step-Up`
//!   headers are marked sensitive.
//! - Tracing logs record ONLY HTTP method, route path, and response status —
//!   never headers, query strings, tokens, passwords, or bodies.

use core::fmt;
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{self, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Method, Response, Url};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use veil_core::DeviceId;
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::secret::SecretText;

/// HTTP header name carrying the fresh TOTP step-up assertion token.
pub const STEP_UP_HEADER: &str = "x-veil-step-up";

const DEFAULT_TIMEOUT_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Response DTOs
// ---------------------------------------------------------------------------

/// Public account summary returned by `POST /v1/auth/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummaryDto {
    /// Opaque Veil user identifier.
    pub user_id: String,
    /// Normalized account username/email.
    pub username: String,
    /// Assigned account role.
    pub role: String,
    /// Current lifecycle status (`active`, `suspended`, `revoked`).
    pub status: String,
    /// Monotonic credential version counter.
    pub credentials_version: i64,
    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Session token pair returned by `POST /v1/auth/login` or `POST /v1/auth/refresh`.
///
/// Intentionally omits `Serialize` and redacts tokens in `Debug`.
#[derive(Clone, Deserialize)]
pub struct IssuedSessionDto {
    /// Opaque Veil user identifier.
    pub user_id: String,
    /// Active session identifier.
    pub session_id: Uuid,
    /// Assigned account role.
    pub role: String,
    /// Short-lived opaque bearer access token.
    pub access_token: SecretText,
    /// Opaque refresh token.
    pub refresh_token: SecretText,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Access token expiration timestamp.
    pub access_expires_at: DateTime<Utc>,
    /// Refresh token expiration timestamp.
    pub refresh_expires_at: DateTime<Utc>,
    /// Whether the account has confirmed TOTP MFA enrollment.
    pub totp_enrolled: bool,
}

impl fmt::Debug for IssuedSessionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSessionDto")
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("role", &self.role)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("totp_enrolled", &self.totp_enrolled)
            .finish()
    }
}

/// Active session profile returned by `GET /v1/auth/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProfileDto {
    /// Opaque user identifier.
    pub user_id: String,
    /// Normalized username/email.
    pub username: String,
    /// Active session identifier.
    pub session_id: Uuid,
    /// Assigned account role.
    pub role: String,
    /// Whether TOTP MFA is confirmed for this account.
    pub totp_enrolled: bool,
    /// Whether the request itself carried TOTP step-up verification.
    pub totp_verified: bool,
    /// Access token expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

/// One-time TOTP provisioning payload returned by `POST /v1/auth/totp/enroll`.
///
/// Intentionally omits `Serialize` and redacts `otpauth_uri` and `secret_base32` in `Debug`.
#[derive(Clone, Deserialize)]
pub struct TotpEnrollmentDto {
    /// RFC 6238 `otpauth://totp/...` provisioning URI.
    pub otpauth_uri: SecretText,
    /// Base32-encoded TOTP secret for manual authenticator setup.
    pub secret_base32: SecretText,
    /// Issuer embedded in the provisioning URI.
    pub issuer: String,
    /// Account label embedded in the provisioning URI.
    pub account_name: String,
    /// Number of decimal digits (6).
    pub digits: usize,
    /// Time-step period in seconds (30).
    pub period_seconds: u64,
    /// Hash algorithm name (`SHA1`).
    pub algorithm: String,
}

impl fmt::Debug for TotpEnrollmentDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollmentDto")
            .field("otpauth_uri", &"[REDACTED]")
            .field("secret_base32", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("digits", &self.digits)
            .field("period_seconds", &self.period_seconds)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Fresh TOTP step-up assertion returned by `/v1/auth/totp/confirm` and `/v1/auth/totp/verify`.
///
/// Intentionally omits `Serialize` and redacts `step_up_token` in `Debug`.
#[derive(Clone, Deserialize)]
pub struct StepUpAssertionDto {
    /// Opaque step-up token to send in `X-Veil-Step-Up`.
    pub step_up_token: SecretText,
    /// Freshness lifetime in seconds.
    pub expires_in: i64,
    /// Verification timestamp.
    pub verified_at: DateTime<Utc>,
    /// Expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Whether TOTP enrollment is confirmed.
    pub totp_confirmed: bool,
}

impl fmt::Debug for StepUpAssertionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpAssertionDto")
            .field("step_up_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("verified_at", &self.verified_at)
            .field("expires_at", &self.expires_at)
            .field("totp_confirmed", &self.totp_confirmed)
            .finish()
    }
}

/// Registered device public key summary returned by `POST /v1/devices/enroll` and `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyDto {
    /// Opaque device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Standard Base64-encoded 32-byte X25519 public key.
    pub public_key_b64: String,
    /// Asymmetric key algorithm (`x25519`).
    pub algorithm: String,
    /// Device trust posture (`untrusted`, `trusted`, `managed`).
    pub trust_posture: String,
    /// Optional human-readable device label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Device key lifecycle status (`active`, `revoked`).
    pub status: String,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
    /// Optional revocation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Device list wrapper returned by `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListDto {
    /// Registered devices owned by the authenticated user.
    pub devices: Vec<DeviceKeyDto>,
}

/// Device revocation acknowledgement returned by `POST /v1/devices/{device_id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevokeDto {
    /// Revoked device identifier.
    pub device_id: String,
    /// Owning user identifier.
    pub user_id: String,
    /// Updated device status (`revoked`).
    pub status: String,
    /// Revocation timestamp.
    pub revoked_at: DateTime<Utc>,
    /// Number of wrapped key envelopes cascade-revoked for this device.
    pub revoked_envelopes: u64,
}

// ---------------------------------------------------------------------------
// Private Request DTOs & Error Envelope
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct AuthCredentialsPayload<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Serialize)]
struct RefreshTokenPayload<'a> {
    refresh_token: &'a str,
}

#[derive(Serialize)]
struct TotpCodePayload<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct DeviceEnrollPayload<'a> {
    device_id: &'a str,
    public_key_b64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

#[derive(Deserialize)]
struct ServerErrorEnvelope {
    error: ServerErrorBody,
}

#[derive(Deserialize)]
struct ServerErrorBody {
    code: String,
    message: String,
    #[serde(default)]
    retry_after_seconds: Option<u64>,
}

// ---------------------------------------------------------------------------
// HTTP Client
// ---------------------------------------------------------------------------

/// Async HTTP client for the Veil Orchestration Server.
#[derive(Debug, Clone)]
pub struct VeilApiClient {
    base_url: String,
    http: Client,
}

impl VeilApiClient {
    /// Constructs a new [`VeilApiClient`] targeting `server_url`.
    ///
    /// # Transport Security
    /// - Automatic HTTP redirects are disabled (`Policy::none()`) so custom headers
    ///   (`X-Veil-Step-Up`) and credential JSON bodies are never forwarded across redirects.
    /// - Plaintext `http://` is permitted strictly for loopback addresses (`localhost`,
    ///   `127.0.0.0/8`, `[::1]`); all remote endpoints must use `https://`.
    pub fn new(server_url: &str) -> Result<Self, CliError> {
        let normalized = validate_server_url(server_url)?;

        let http = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|err| {
                CliError::Transport(format!("failed to initialize HTTP client: {err}"))
            })?;

        Ok(Self {
            base_url: normalized,
            http,
        })
    }

    /// Returns the normalized Orchestration Server base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Registers a new user account via `POST /v1/auth/register`.
    pub async fn register(
        &self,
        email: &str,
        password: &SecretText,
    ) -> Result<AccountSummaryDto, CliError> {
        let payload = AuthCredentialsPayload {
            username: email,
            password: password.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/register", None, None, &payload)
            .await?;
        parse_json_response(resp).await
    }

    /// Authenticates via `POST /v1/auth/login`.
    pub async fn login(
        &self,
        email: &str,
        password: &SecretText,
    ) -> Result<IssuedSessionDto, CliError> {
        let payload = AuthCredentialsPayload {
            username: email,
            password: password.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/login", None, None, &payload)
            .await?;
        parse_json_response(resp).await
    }

    /// Rotates a session token pair via `POST /v1/auth/refresh`.
    pub async fn refresh(&self, refresh_token: &SecretText) -> Result<IssuedSessionDto, CliError> {
        let payload = RefreshTokenPayload {
            refresh_token: refresh_token.expose_secret(),
        };
        let resp = self
            .send_json(Method::POST, "/v1/auth/refresh", None, None, &payload)
            .await?;
        parse_json_response(resp).await
    }

    /// Revokes the active session on the server via `POST /v1/auth/logout`.
    pub async fn logout(&self, access_token: &SecretText) -> Result<(), CliError> {
        let resp = self
            .send_empty(Method::POST, "/v1/auth/logout", Some(access_token), None)
            .await?;
        ensure_success(resp).await?;
        Ok(())
    }

    /// Retrieves active session profile metadata via `GET /v1/auth/me`.
    pub async fn me(&self, access_token: &SecretText) -> Result<SessionProfileDto, CliError> {
        let resp = self
            .send_empty(Method::GET, "/v1/auth/me", Some(access_token), None)
            .await?;
        parse_json_response(resp).await
    }

    /// Initiates RFC 6238 TOTP MFA enrollment via `POST /v1/auth/totp/enroll`.
    pub async fn totp_enroll(
        &self,
        access_token: &SecretText,
    ) -> Result<TotpEnrollmentDto, CliError> {
        let resp = self
            .send_empty(
                Method::POST,
                "/v1/auth/totp/enroll",
                Some(access_token),
                None,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Confirms pending TOTP MFA enrollment via `POST /v1/auth/totp/confirm`.
    pub async fn totp_confirm(
        &self,
        access_token: &SecretText,
        code: &SecretText,
    ) -> Result<StepUpAssertionDto, CliError> {
        let payload = TotpCodePayload {
            code: code.expose_secret(),
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/auth/totp/confirm",
                Some(access_token),
                None,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Verifies a live RFC 6238 TOTP code via `POST /v1/auth/totp/verify` and returns
    /// a fresh session-bound step-up assertion.
    pub async fn totp_verify(
        &self,
        access_token: &SecretText,
        code: &SecretText,
    ) -> Result<StepUpAssertionDto, CliError> {
        let payload = TotpCodePayload {
            code: code.expose_secret(),
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/auth/totp/verify",
                Some(access_token),
                None,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Enrolls a client's 32-byte X25519 public key via `POST /v1/devices/enroll`.
    ///
    /// Strictly transmits ONLY `device_id`, `public_key_b64`, and optional `label`.
    pub async fn enroll_device(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
        public_key_b64: &str,
        label: Option<&str>,
    ) -> Result<DeviceKeyDto, CliError> {
        let payload = DeviceEnrollPayload {
            device_id: device_id.as_str(),
            public_key_b64,
            label,
        };
        let resp = self
            .send_json(
                Method::POST,
                "/v1/devices/enroll",
                Some(access_token),
                step_up_token,
                &payload,
            )
            .await?;
        parse_json_response(resp).await
    }

    /// Lists enrolled devices for the authenticated user via `GET /v1/devices`.
    pub async fn list_devices(&self, access_token: &SecretText) -> Result<DeviceListDto, CliError> {
        let resp = self
            .send_empty(Method::GET, "/v1/devices", Some(access_token), None)
            .await?;
        parse_json_response(resp).await
    }

    /// Revokes an enrolled device key via `POST /v1/devices/{device_id}/revoke`.
    pub async fn revoke_device(
        &self,
        access_token: &SecretText,
        step_up_token: Option<&SecretText>,
        device_id: &DeviceId,
    ) -> Result<DeviceRevokeDto, CliError> {
        let path = format!("/v1/devices/{}/revoke", device_id.as_str());
        let resp = self
            .send_empty(Method::POST, &path, Some(access_token), step_up_token)
            .await?;
        parse_json_response(resp).await
    }

    async fn send_empty(
        &self,
        method: Method,
        path: &str,
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
    ) -> Result<Response, CliError> {
        let headers = build_auth_headers(access_token, step_up_token)?;
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .request(method.clone(), &url)
            .headers(headers)
            .send()
            .await
            .map_err(|err| sanitize_reqwest_error(path, &err))?;

        tracing::debug!(
            method = %method,
            path = path,
            status = resp.status().as_u16(),
            "received server response"
        );
        Ok(resp)
    }

    async fn send_json<T: Serialize>(
        &self,
        method: Method,
        path: &str,
        access_token: Option<&SecretText>,
        step_up_token: Option<&SecretText>,
        payload: &T,
    ) -> Result<Response, CliError> {
        let mut headers = build_auth_headers(access_token, step_up_token)?;
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        let body_bytes = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| {
            CliError::Serialization(format!("failed to encode request body for {path}"))
        })?);
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .request(method.clone(), &url)
            .headers(headers)
            .body(body_bytes.as_slice().to_vec())
            .send()
            .await
            .map_err(|err| sanitize_reqwest_error(path, &err))?;

        tracing::debug!(
            method = %method,
            path = path,
            status = resp.status().as_u16(),
            "received server response"
        );
        Ok(resp)
    }
}

fn build_auth_headers(
    access_token: Option<&SecretText>,
    step_up_token: Option<&SecretText>,
) -> Result<HeaderMap, CliError> {
    let mut headers = HeaderMap::new();
    if let Some(tok) = access_token {
        let bearer = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
        let mut val = HeaderValue::from_str(bearer.as_str()).map_err(|_| {
            CliError::InvalidInput(
                "stored access token contains invalid header characters".to_owned(),
            )
        })?;
        val.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, val);
    }
    if let Some(step_up) = step_up_token {
        let mut val = HeaderValue::from_str(step_up.expose_secret()).map_err(|_| {
            CliError::InvalidInput(
                "stored step-up token contains invalid header characters".to_owned(),
            )
        })?;
        val.set_sensitive(true);
        headers.insert(HeaderName::from_static(STEP_UP_HEADER), val);
    }
    Ok(headers)
}

async fn ensure_success(resp: Response) -> Result<Response, CliError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    Err(parse_error_response(resp).await)
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(resp: Response) -> Result<T, CliError> {
    let resp = ensure_success(resp).await?;
    let bytes = Zeroizing::new(
        resp.bytes()
            .await
            .map_err(|err| CliError::Transport(format!("failed to read response body: {err}")))?
            .to_vec(),
    );
    serde_json::from_slice(bytes.as_slice()).map_err(|_| {
        CliError::Serialization("unexpected JSON structure returned by server".to_owned())
    })
}

async fn parse_error_response(resp: Response) -> CliError {
    let status = resp.status().as_u16();
    let fallback_reason = resp
        .status()
        .canonical_reason()
        .unwrap_or("request failed")
        .to_owned();

    let Ok(bytes) = resp.bytes().await else {
        return CliError::Server {
            status,
            code: "HTTP_ERROR".to_owned(),
            message: fallback_reason,
            retry_after_seconds: None,
        };
    };

    if let Ok(env) = serde_json::from_slice::<ServerErrorEnvelope>(&bytes) {
        return CliError::Server {
            status,
            code: env.error.code,
            message: env.error.message,
            retry_after_seconds: env.error.retry_after_seconds,
        };
    }

    CliError::Server {
        status,
        code: "HTTP_ERROR".to_owned(),
        message: fallback_reason,
        retry_after_seconds: None,
    }
}

fn sanitize_reqwest_error(path: &str, err: &reqwest::Error) -> CliError {
    let kind = if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection refused or server unreachable"
    } else if err.is_request() {
        "request construction failed"
    } else {
        "network transport failed"
    };
    CliError::Transport(format!("{kind} while calling {path}"))
}

fn validate_server_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CliError::Config("server URL must not be empty".to_owned()));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| CliError::Config("invalid server URL syntax".to_owned()))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::Config(
            "server URL must not contain embedded credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::Config(
            "server URL must not contain query parameters or fragments".to_owned(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| CliError::Config("server URL must include a host".to_owned()))?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_host(host) {
                return Err(CliError::Config(format!(
                    "refusing insecure plaintext http:// server URL for non-loopback host `{host}`; \
                     use https:// for remote servers (http:// is only permitted for localhost, 127.0.0.1, or [::1])"
                )));
            }
        }
        scheme => {
            return Err(CliError::Config(format!(
                "unsupported server URL scheme `{scheme}`: expected https:// (or http:// for loopback)"
            )));
        }
    }

    Ok(trimmed.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip_str = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ip_str.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_and_loopback_http_server_urls() {
        assert_eq!(
            validate_server_url("https://api.veil.example.com/").unwrap(),
            "https://api.veil.example.com"
        );
        assert_eq!(
            validate_server_url("http://127.0.0.1:8443/").unwrap(),
            "http://127.0.0.1:8443"
        );
        assert_eq!(
            validate_server_url("http://localhost:8443").unwrap(),
            "http://localhost:8443"
        );
        assert_eq!(
            validate_server_url("http://[::1]:8443").unwrap(),
            "http://[::1]:8443"
        );
    }

    #[test]
    fn rejects_remote_plaintext_http_and_malformed_server_urls() {
        assert!(validate_server_url("http://remote.example.com:8443").is_err());
        assert!(validate_server_url("http://localhost.evil.com:8443").is_err());
        assert!(validate_server_url("http://192.168.1.10:8443").is_err());
        assert!(validate_server_url("http://[2001:db8::1]:8443").is_err());
        assert!(validate_server_url("ftp://127.0.0.1:8443").is_err());
        assert!(validate_server_url("https://api.veil.example.com?foo=bar").is_err());
        assert!(validate_server_url("https://api.veil.example.com#frag").is_err());

        // Embedded credentials must be rejected without echoing them into the error message.
        let cred_err =
            validate_server_url("https://user:super_secret_pw@api.veil.example.com").unwrap_err();
        assert!(!cred_err.to_string().contains("super_secret_pw"));
    }
}
