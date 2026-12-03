//! Async Axum HTTP router, protocol-level authentication & TOTP step-up
//! middleware, and secret-safe request/response handlers.

// Axum extractors (`State`, `Extension`, `Json`, `Path`, `HeaderMap`) must be taken by value.
#![allow(clippy::needless_pass_by_value)]

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};

use crate::auth::{
    AccountRole, AccountStatus, AccountSummary, AuthService, CredentialRotationResult,
    IssuedSession, SessionClaims,
};
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::health::HealthStatus;
use crate::secret::{SecretString, constant_time_str_eq};
use crate::store::{Clock, IdentityStore, StatusTransitionResult};
use crate::totp::{StepUpAssertionResponse, StepUpClaims, TotpEnrollmentPayload, TotpService};

/// HTTP request header carrying a fresh TOTP step-up assertion token.
pub const STEP_UP_HEADER: &str = "x-veil-step-up";

/// HTTP request header carrying the configured bootstrap secret for initial admin provisioning.
pub const BOOTSTRAP_TOKEN_HEADER: &str = "x-veil-bootstrap-token";

/// Shared application state injected into Axum handlers and middleware.
#[derive(Clone)]
pub struct AppState {
    /// Server configuration (with redacted secrets).
    pub config: Arc<ServerConfig>,
    /// Persistence backend (`PostgresIdentityStore` or `InMemoryIdentityStore`).
    pub store: Arc<dyn IdentityStore>,
    /// Clock source (`SystemClock` or `TestClock`).
    pub clock: Arc<dyn Clock>,
    /// Identity and session service.
    pub auth: Arc<AuthService>,
    /// RFC 6238 TOTP MFA and step-up assertion service.
    pub totp: Arc<TotpService>,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("clock", &self.clock)
            .field("auth", &self.auth)
            .field("totp", &self.totp)
            .finish()
    }
}

impl AppState {
    /// Constructs a wired [`AppState`] from configuration, store, and clock.
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let auth = Arc::new(AuthService::new(
            Arc::clone(&config),
            Arc::clone(&store),
            Arc::clone(&clock),
        )?);
        let totp = Arc::new(TotpService::new(
            Arc::clone(&config),
            Arc::clone(&store),
            Arc::clone(&clock),
        )?);
        Ok(Self {
            config,
            store,
            clock,
            auth,
            totp,
        })
    }
}

// ---------------------------------------------------------------------------
// Request & Response DTOs (all secret fields wrapped in SecretString)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    password: SecretString,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: SecretString,
}

#[derive(Debug, Deserialize)]
struct RefreshRequest {
    refresh_token: SecretString,
}

#[derive(Debug, Deserialize)]
struct RotateCredentialsRequest {
    current_password: SecretString,
    new_password: SecretString,
}

#[derive(Debug, Deserialize)]
struct TotpCodeRequest {
    code: SecretString,
}

#[derive(Debug, Deserialize)]
struct AdminCreateAccountRequest {
    username: String,
    password: SecretString,
    role: AccountRole,
}

#[derive(Debug, Deserialize)]
struct DeviceEnrollRequest {
    device_id: String,
    public_key_b64: String,
}

#[derive(Debug, Deserialize)]
struct KeyRotateRequest {
    resource_id: String,
    target_key_version: u32,
}

#[derive(Debug, Deserialize)]
struct PolicyUpdateRequest {
    policy_revision: u32,
}

#[derive(Debug, Serialize)]
struct SessionProfileResponse {
    user_id: String,
    username: String,
    session_id: uuid::Uuid,
    role: AccountRole,
    totp_enrolled: bool,
    totp_verified: bool,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct AccountStatusResponse {
    user_id: String,
    status: AccountStatus,
    revoked_sessions: u64,
}

#[derive(Debug, Serialize)]
struct KeyEnvelopeAccessResponse {
    resource_id: String,
    user_id: String,
    totp_verified: bool,
    totp_verified_at: DateTime<Utc>,
    envelopes: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct SensitiveActionAck {
    action: &'static str,
    target_id: String,
    actor_user_id: String,
    totp_verified: bool,
    totp_verified_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Router Construction
// ---------------------------------------------------------------------------

/// Builds the complete Axum HTTP router for `veil-server` with secret-safe
/// tracing, security headers, session authentication, admin authorization, and
/// mandatory protocol-level TOTP step-up enforcement on sensitive routes.
#[must_use]
pub fn build_router(state: AppState) -> Router {
    let public_routes = Router::new()
        .route("/v1/health", get(health_handler))
        .route("/v1/auth/register", post(register_handler))
        .route("/v1/auth/login", post(login_handler))
        .route("/v1/auth/refresh", post(refresh_handler))
        .route("/v1/admin/bootstrap", post(bootstrap_admin_handler));

    let session_routes = Router::new()
        .route("/v1/auth/me", get(me_handler))
        .route("/v1/auth/logout", post(logout_handler))
        .route(
            "/v1/auth/rotate-credentials",
            post(rotate_credentials_handler),
        )
        .route("/v1/auth/totp/enroll", post(totp_enroll_handler))
        .route("/v1/auth/totp/confirm", post(totp_confirm_handler))
        .route("/v1/auth/totp/verify", post(totp_verify_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Secret-safe HTTP tracing: logs ONLY method, path (no query string), status, and latency.
    // Never logs Authorization, X-Veil-Step-Up, X-Veil-Bootstrap-Token, or request/response bodies.
    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!(
                "http_request",
                method = %request.method(),
                path = %request.uri().path(),
            )
        })
        .on_request(|_request: &axum::http::Request<axum::body::Body>, _span: &tracing::Span| {})
        .on_response(
            |response: &axum::http::Response<axum::body::Body>,
             latency: Duration,
             _span: &tracing::Span| {
                tracing::info!(
                    status = response.status().as_u16(),
                    latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
                    "completed request"
                );
            },
        );

    Router::new()
        .merge(public_routes)
        .merge(session_routes)
        .merge(admin_routes(&state))
        .merge(sensitive_routes(&state))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(trace_layer)
        .with_state(state)
}

fn admin_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/admin/accounts", post(admin_create_account_handler))
        .route(
            "/v1/admin/accounts/{user_id}",
            get(admin_get_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/suspend",
            post(admin_suspend_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/revoke",
            post(admin_revoke_account_handler),
        )
        .route(
            "/v1/admin/accounts/{user_id}/activate",
            post(admin_activate_account_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ))
}

fn sensitive_routes(state: &AppState) -> Router<AppState> {
    // Sensitive operational flows gated behind protocol-level TOTP step-up MFA (Story #16):
    // key envelope retrieval, key rotation, device enrollment.
    let sensitive_user_routes = Router::new()
        .route(
            "/v1/keys/envelopes/{resource_id}",
            get(get_key_envelopes_handler),
        )
        .route("/v1/keys/rotate", post(rotate_keys_handler))
        .route("/v1/devices/enroll", post(enroll_device_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Sensitive administrative policy mutations require Admin role + fresh TOTP step-up MFA.
    let sensitive_policy_routes = Router::new()
        .route("/v1/policies/{workspace_id}", put(update_policy_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    Router::new()
        .merge(sensitive_user_routes)
        .merge(sensitive_policy_routes)
}

// ---------------------------------------------------------------------------
// Protocol-Level Middleware
// ---------------------------------------------------------------------------

async fn security_headers_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if state.config.behind_tls_proxy {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }

    response
}

/// Authenticates the `Authorization: Bearer <token>` header, verifies live
/// session and account status, and attaches [`SessionClaims`] to the request.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    let raw_token = extract_bearer_token(request.headers())?;
    let claims = state.auth.authenticate_access_token(raw_token).await?;
    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

/// Rejects authenticated non-admin callers with deterministic `403 ADMIN_REQUIRED`.
pub async fn require_admin(request: Request, next: Next) -> Result<Response, ServerError> {
    let claims = request
        .extensions()
        .get::<SessionClaims>()
        .ok_or(ServerError::SessionInvalid)?;
    if claims.role != AccountRole::Admin {
        return Err(ServerError::AdminRequired);
    }
    Ok(next.run(request).await)
}

/// Protocol-level TOTP MFA step-up enforcement middleware.
///
/// Rejects sensitive requests unless the authenticated user has confirmed TOTP
/// enrollment and presents a valid, unexpired, session-bound step-up token in
/// the `X-Veil-Step-Up` header.
pub async fn require_totp_step_up(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    let mut claims = request
        .extensions()
        .get::<SessionClaims>()
        .cloned()
        .ok_or(ServerError::SessionInvalid)?;

    let header_name = HeaderName::from_static(STEP_UP_HEADER);
    let raw_step_up = request
        .headers()
        .get(&header_name)
        .and_then(|val| val.to_str().ok())
        .map(str::trim);

    let step_up = state
        .totp
        .validate_step_up_token(&claims.user_id, claims.session_id, raw_step_up)
        .await?;

    claims.totp_verified = true;
    claims.totp_verified_at = Some(step_up.verified_at);
    request.extensions_mut().insert(claims);
    request.extensions_mut().insert(step_up);

    Ok(next.run(request).await)
}

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Result<&str, ServerError> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .ok_or(ServerError::SessionInvalid)?;
    let value = auth_header
        .to_str()
        .map_err(|_| ServerError::SessionInvalid)?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .ok_or(ServerError::SessionInvalid)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Public & Authentication Handlers (Story #15)
// ---------------------------------------------------------------------------

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn health_handler(State(state): State<AppState>) -> Json<HealthStatus> {
    Json(HealthStatus::with_tls_proxy(
        true,
        state.config.behind_tls_proxy,
    ))
}

async fn register_handler(
    State(state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let summary = state
        .auth
        .register(&payload.username, &payload.password, AccountRole::User)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn bootstrap_admin_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let Some(expected) = state.config.admin_bootstrap_token.as_ref() else {
        return Err(ServerError::Forbidden(
            "admin bootstrap is disabled".to_owned(),
        ));
    };

    let provided = headers
        .get(HeaderName::from_static(BOOTSTRAP_TOKEN_HEADER))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !constant_time_str_eq(provided, expected.expose_secret()) {
        return Err(ServerError::Unauthorized(
            "invalid bootstrap token".to_owned(),
        ));
    }

    let summary = state
        .auth
        .bootstrap_initial_admin(&payload.username, &payload.password)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn login_handler(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<IssuedSession>, ServerError> {
    let session = state
        .auth
        .login(&payload.username, &payload.password)
        .await?;
    Ok(Json(session))
}

async fn refresh_handler(
    State(state): State<AppState>,
    Json(payload): Json<RefreshRequest>,
) -> Result<Json<IssuedSession>, ServerError> {
    let session = state.auth.refresh_session(&payload.refresh_token).await?;
    Ok(Json(session))
}

async fn me_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
) -> Result<Json<SessionProfileResponse>, ServerError> {
    let totp_enrolled = state
        .store
        .find_totp_enrollment(&claims.user_id)
        .await?
        .is_some_and(|rec| rec.confirmed);

    Ok(Json(SessionProfileResponse {
        user_id: claims.user_id.as_str().to_owned(),
        username: claims.username,
        session_id: claims.session_id,
        role: claims.role,
        totp_enrolled,
        totp_verified: claims.totp_verified,
        expires_at: claims.expires_at,
    }))
}

async fn logout_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
) -> Result<StatusCode, ServerError> {
    state.auth.logout(&claims).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_credentials_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<RotateCredentialsRequest>,
) -> Result<Json<CredentialRotationResult>, ServerError> {
    let result = state
        .auth
        .rotate_credentials(&claims, &payload.current_password, &payload.new_password)
        .await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// TOTP Provisioning & Verification Handlers (Story #16)
// ---------------------------------------------------------------------------

async fn totp_enroll_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
) -> Result<Json<TotpEnrollmentPayload>, ServerError> {
    let payload = state
        .totp
        .begin_enrollment(&claims.user_id, &claims.username)
        .await?;
    Ok(Json(payload))
}

async fn totp_confirm_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<StepUpAssertionResponse>, ServerError> {
    let assertion = state
        .totp
        .confirm_enrollment(
            &claims.user_id,
            &claims.username,
            claims.session_id,
            &payload.code,
        )
        .await?;
    Ok(Json(assertion))
}

async fn totp_verify_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<StepUpAssertionResponse>, ServerError> {
    let assertion = state
        .totp
        .verify_step_up(
            &claims.user_id,
            &claims.username,
            claims.session_id,
            &payload.code,
        )
        .await?;
    Ok(Json(assertion))
}

// ---------------------------------------------------------------------------
// Administrative Account Lifecycle Handlers (Story #15)
// ---------------------------------------------------------------------------

async fn admin_create_account_handler(
    State(state): State<AppState>,
    Json(payload): Json<AdminCreateAccountRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let summary = state
        .auth
        .register(&payload.username, &payload.password, payload.role)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn admin_get_account_handler(
    State(state): State<AppState>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountSummary>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let summary = state.auth.get_account_summary(&user_id).await?;
    Ok(Json(summary))
}

async fn admin_suspend_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Suspended)
        .await?;
    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
    }))
}

async fn admin_revoke_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Revoked)
        .await?;
    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
    }))
}

async fn admin_activate_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Active)
        .await?;
    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
    }))
}

// ---------------------------------------------------------------------------
// Sensitive Operational Flows Protected by TOTP Step-Up Middleware (Story #16)
// ---------------------------------------------------------------------------

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn get_key_envelopes_handler(
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    Path(raw_resource_id): Path<String>,
) -> Result<Json<KeyEnvelopeAccessResponse>, ServerError> {
    let resource_id = ResourceId::new(raw_resource_id)?;
    Ok(Json(KeyEnvelopeAccessResponse {
        resource_id: resource_id.as_str().to_owned(),
        user_id: claims.user_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
        envelopes: Vec::new(),
    }))
}

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn rotate_keys_handler(
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    Json(payload): Json<KeyRotateRequest>,
) -> Result<Json<SensitiveActionAck>, ServerError> {
    let resource_id = ResourceId::new(payload.resource_id)?;
    if payload.target_key_version == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: "target_key_version must be >= 1".to_owned(),
        });
    }
    Ok(Json(SensitiveActionAck {
        action: "key_rotate",
        target_id: resource_id.as_str().to_owned(),
        actor_user_id: claims.user_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
    }))
}

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn enroll_device_handler(
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    Json(payload): Json<DeviceEnrollRequest>,
) -> Result<Json<SensitiveActionAck>, ServerError> {
    let device_id = DeviceId::new(payload.device_id)?;
    if payload.public_key_b64.trim().is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_b64 must not be empty".to_owned(),
        });
    }
    Ok(Json(SensitiveActionAck {
        action: "device_enroll",
        target_id: device_id.as_str().to_owned(),
        actor_user_id: claims.user_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
    }))
}

#[allow(clippy::unused_async)] // Axum route handlers must be async
async fn update_policy_handler(
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<PolicyUpdateRequest>,
) -> Result<Json<SensitiveActionAck>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    if payload.policy_revision == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_POLICY_REVISION",
            message: "policy_revision must be >= 1".to_owned(),
        });
    }
    Ok(Json(SensitiveActionAck {
        action: "policy_update",
        target_id: workspace_id.as_str().to_owned(),
        actor_user_id: claims.user_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
    }))
}
