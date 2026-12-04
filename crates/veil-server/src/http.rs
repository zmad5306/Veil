//! Async Axum HTTP router, protocol-level authentication & TOTP step-up
//! middleware, admin policy APIs, device public-key registry endpoints, and
//! secret-safe request/response handlers.

// Axum extractors (`State`, `Extension`, `Json`, `Path`, `Query`, `HeaderMap`) must be taken by value.
#![allow(clippy::needless_pass_by_value)]

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::trace::TraceLayer;
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};

use crate::audit::{AuditLogEntry, NewAuditEvent};
use crate::auth::{
    AccountRole, AccountStatus, AccountSummary, AuthService, CredentialRotationResult,
    IssuedSession, SessionClaims,
};
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::health::HealthStatus;
use crate::keys::{
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
    WrappedEnvelopeStatus, WrappedKeyEnvelopeRecord, decode_and_validate_x25519_b64,
    validate_device_label,
};
use crate::policy::{
    AbacCondition, AbacEffect, AbacRule, CapabilityConstraints, WorkspaceRole,
    WorkspaceRoleAssignment,
};
use crate::secret::{SecretString, constant_time_str_eq};
use crate::store::{
    AuditStore, Clock, IdentityStore, InMemoryAuditStore, InMemoryKeyVaultStore,
    InMemoryPolicyStore, KeyVaultStore, PolicyStore, PostgresAuditStore, PostgresIdentityStore,
    PostgresKeyVaultStore, PostgresPolicyStore, StatusTransitionResult,
};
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
    /// Identity persistence backend (`PostgresIdentityStore` or `InMemoryIdentityStore`).
    pub store: Arc<dyn IdentityStore>,
    /// RBAC/ABAC policy persistence backend.
    pub policy_store: Arc<dyn PolicyStore>,
    /// Client public-key registry and wrapped-only key envelope persistence backend.
    pub key_vault: Arc<dyn KeyVaultStore>,
    /// Tamper-evident hash-chained audit log persistence backend.
    pub audit_store: Arc<dyn AuditStore>,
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
            .field("policy_store", &self.policy_store)
            .field("key_vault", &self.key_vault)
            .field("audit_store", &self.audit_store)
            .field("clock", &self.clock)
            .field("auth", &self.auth)
            .field("totp", &self.totp)
            .finish()
    }
}

impl AppState {
    /// Constructs a wired [`AppState`] using default in-memory policy, key-vault,
    /// and audit stores alongside the supplied [`IdentityStore`] and [`Clock`].
    pub fn new(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        Self::with_stores(
            config,
            store,
            Arc::new(InMemoryPolicyStore::new()),
            Arc::new(InMemoryKeyVaultStore::new()),
            Arc::new(InMemoryAuditStore::new()),
            clock,
        )
    }

    /// Constructs a fully wired [`AppState`] with explicit store implementations.
    pub fn with_stores(
        config: Arc<ServerConfig>,
        store: Arc<dyn IdentityStore>,
        policy_store: Arc<dyn PolicyStore>,
        key_vault: Arc<dyn KeyVaultStore>,
        audit_store: Arc<dyn AuditStore>,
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
            policy_store,
            key_vault,
            audit_store,
            clock,
            auth,
            totp,
        })
    }

    /// Constructs a production PostgreSQL-backed [`AppState`] sharing the
    /// migrated `PgPool` across identity, policy, key-vault, and audit stores.
    pub fn with_postgres(
        config: Arc<ServerConfig>,
        identity_store: Arc<PostgresIdentityStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let pool = identity_store.pool().clone();
        let policy_store: Arc<dyn PolicyStore> = Arc::new(PostgresPolicyStore::new(pool.clone()));
        let key_vault: Arc<dyn KeyVaultStore> = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
        let audit_store: Arc<dyn AuditStore> = Arc::new(PostgresAuditStore::new(pool));
        Self::with_stores(
            config,
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            clock,
        )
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
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    trust_posture: Option<DeviceTrustPosture>,
}

#[derive(Debug, Serialize)]
struct DeviceKeyResponse {
    device_id: String,
    user_id: String,
    public_key_b64: String,
    algorithm: DevicePublicKeyAlgorithm,
    trust_posture: DeviceTrustPosture,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    status: DeviceKeyStatus,
    enrolled_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl From<&DevicePublicKeyRecord> for DeviceKeyResponse {
    fn from(rec: &DevicePublicKeyRecord) -> Self {
        Self {
            device_id: rec.device_id.as_str().to_owned(),
            user_id: rec.user_id.as_str().to_owned(),
            public_key_b64: rec.public_key_b64(),
            algorithm: rec.algorithm,
            trust_posture: rec.trust_posture,
            label: rec.label.clone(),
            status: rec.status,
            enrolled_at: rec.enrolled_at,
            revoked_at: rec.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct DeviceListResponse {
    devices: Vec<DeviceKeyResponse>,
}

#[derive(Debug, Serialize)]
struct DeviceRevokeResponse {
    device_id: String,
    user_id: String,
    status: DeviceKeyStatus,
    revoked_at: DateTime<Utc>,
    revoked_envelopes: u64,
}

#[derive(Debug, Deserialize)]
struct KeyRotateRequest {
    resource_id: String,
    target_key_version: u32,
}

#[derive(Debug, Deserialize)]
struct AssignRoleRequest {
    user_id: String,
    #[serde(default)]
    resource_id: Option<String>,
    role: WorkspaceRole,
}

#[derive(Debug, Deserialize)]
struct RevokeRoleRequest {
    user_id: String,
    #[serde(default)]
    resource_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct RoleScopeQuery {
    #[serde(default)]
    resource_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct IncludeAllQuery {
    #[serde(default)]
    include_revoked: bool,
    #[serde(default)]
    include_disabled: bool,
}

#[derive(Debug, Deserialize, Default)]
struct AuditLogQuery {
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AbacRuleInput {
    #[serde(default)]
    rule_id: Option<Uuid>,
    #[serde(default)]
    resource_id: Option<String>,
    effect: AbacEffect,
    #[serde(default)]
    priority: i32,
    condition: AbacCondition,
    #[serde(default)]
    capabilities: Option<CapabilityConstraints>,
    #[serde(default = "default_true")]
    enabled: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct ReplaceWorkspacePolicyRequest {
    rules: Vec<AbacRuleInput>,
}

#[derive(Debug, Serialize)]
struct RoleAssignmentResponse {
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    user_id: String,
    role: WorkspaceRole,
    granted_by: String,
    granted_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<DateTime<Utc>>,
}

impl From<&WorkspaceRoleAssignment> for RoleAssignmentResponse {
    fn from(r: &WorkspaceRoleAssignment) -> Self {
        Self {
            workspace_id: r.workspace_id.as_str().to_owned(),
            resource_id: r.resource_id.as_ref().map(|id| id.as_str().to_owned()),
            user_id: r.user_id.as_str().to_owned(),
            role: r.role,
            granted_by: r.granted_by.as_str().to_owned(),
            granted_at: r.granted_at,
            revoked_at: r.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct AbacRuleResponse {
    rule_id: Uuid,
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    effect: AbacEffect,
    priority: i32,
    condition: AbacCondition,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<CapabilityConstraints>,
    enabled: bool,
    created_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<&AbacRule> for AbacRuleResponse {
    fn from(r: &AbacRule) -> Self {
        Self {
            rule_id: r.rule_id,
            workspace_id: r.workspace_id.as_str().to_owned(),
            resource_id: r.resource_id.as_ref().map(|id| id.as_str().to_owned()),
            effect: r.effect,
            priority: r.priority,
            condition: r.condition.clone(),
            capabilities: r.capabilities.clone(),
            enabled: r.enabled,
            created_by: r.created_by.as_str().to_owned(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkspacePolicyResponse {
    workspace_id: String,
    roles: Vec<RoleAssignmentResponse>,
    rules: Vec<AbacRuleResponse>,
}

#[derive(Debug, Serialize)]
struct WorkspaceRolesListResponse {
    workspace_id: String,
    roles: Vec<RoleAssignmentResponse>,
}

#[derive(Debug, Serialize)]
struct RoleRevokeResponse {
    workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    user_id: String,
    revoked: bool,
    revoked_envelopes: u64,
}

#[derive(Debug, Serialize)]
struct AbacRulesListResponse {
    workspace_id: String,
    rules: Vec<AbacRuleResponse>,
}

#[derive(Debug, Serialize)]
struct AbacRuleDeleteResponse {
    workspace_id: String,
    rule_id: Uuid,
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct AuditLogListResponse {
    verified_entries: u64,
    entries: Vec<AuditLogEntry>,
}

#[derive(Debug, Serialize)]
struct SessionProfileResponse {
    user_id: String,
    username: String,
    session_id: Uuid,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_devices: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_envelopes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct WrappedEnvelopeDto {
    envelope_id: Uuid,
    workspace_id: String,
    resource_id: String,
    recipient_user_id: String,
    recipient_device_id: String,
    key_version: u32,
    wrap_algorithm: String,
    payload_cipher_suite: String,
    ephemeral_public_key_b64: String,
    nonce_b64: String,
    wrapped_key_ciphertext_b64: String,
    integrity_tag_b64: String,
    aad_context_b64: String,
    status: WrappedEnvelopeStatus,
    created_at: DateTime<Utc>,
}

impl From<&WrappedKeyEnvelopeRecord> for WrappedEnvelopeDto {
    fn from(rec: &WrappedKeyEnvelopeRecord) -> Self {
        Self {
            envelope_id: rec.envelope_id,
            workspace_id: rec.workspace_id.as_str().to_owned(),
            resource_id: rec.resource_id.as_str().to_owned(),
            recipient_user_id: rec.recipient_user_id.as_str().to_owned(),
            recipient_device_id: rec.recipient_device_id.as_str().to_owned(),
            key_version: rec.key_version,
            wrap_algorithm: rec.wrap_algorithm.as_str().to_owned(),
            payload_cipher_suite: rec.payload_cipher_suite.as_str().to_owned(),
            ephemeral_public_key_b64: BASE64_STANDARD.encode(rec.ephemeral_public_key),
            nonce_b64: BASE64_STANDARD.encode(rec.nonce),
            wrapped_key_ciphertext_b64: BASE64_STANDARD.encode(&rec.wrapped_key_ciphertext),
            integrity_tag_b64: BASE64_STANDARD.encode(rec.integrity_tag),
            aad_context_b64: BASE64_STANDARD.encode(&rec.aad_context),
            status: rec.status,
            created_at: rec.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct KeyEnvelopeAccessResponse {
    resource_id: String,
    user_id: String,
    totp_verified: bool,
    totp_verified_at: DateTime<Utc>,
    envelopes: Vec<WrappedEnvelopeDto>,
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
        .route("/v1/devices", get(list_devices_handler))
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
        .route("/v1/admin/audit-log", get(admin_list_audit_log_handler))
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
    // Sensitive operational flows gated behind protocol-level TOTP step-up MFA (Stories #16, #21):
    // key envelope retrieval, key rotation, device key enrollment & revocation.
    let sensitive_user_routes = Router::new()
        .route(
            "/v1/keys/envelopes/{resource_id}",
            get(get_key_envelopes_handler),
        )
        .route("/v1/keys/rotate", post(rotate_keys_handler))
        .route("/v1/devices/enroll", post(enroll_device_handler))
        .route(
            "/v1/devices/{device_id}/revoke",
            post(revoke_device_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_totp_step_up,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));

    // Sensitive administrative policy endpoints require Admin role + fresh TOTP step-up MFA (#18).
    let sensitive_policy_routes = Router::new()
        .route(
            "/v1/policies/{workspace_id}",
            get(get_workspace_policy_handler).put(replace_workspace_policy_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/roles",
            get(list_workspace_roles_handler).post(assign_workspace_role_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/roles/revoke",
            post(revoke_workspace_role_post_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/roles/{user_id}",
            delete(revoke_workspace_role_delete_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/rules",
            get(list_abac_rules_handler).post(create_abac_rule_handler),
        )
        .route(
            "/v1/policies/{workspace_id}/rules/{rule_id}",
            put(update_abac_rule_handler).delete(delete_abac_rule_handler),
        )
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
// Administrative Account Lifecycle & Audit Handlers (Stories #15, #18, #21)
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
        revoked_devices: None,
        revoked_envelopes: None,
    }))
}

async fn admin_revoke_account_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_user_id): Path<String>,
) -> Result<Json<AccountStatusResponse>, ServerError> {
    let user_id = UserId::new(raw_user_id)?;
    let now = state.clock.now();
    let StatusTransitionResult {
        status,
        revoked_sessions,
    } = state
        .auth
        .set_account_status(&actor, &user_id, AccountStatus::Revoked)
        .await?;
    let key_revocation = state.key_vault.revoke_all_user_keys(&user_id, now).await?;

    state
        .audit_store
        .append_audit_event(NewAuditEvent::new(
            now,
            actor.user_id,
            "account_revoke",
            "allow",
            "ACCOUNT_REVOKED",
            json!({
                "target_user_id": user_id.as_str(),
                "revoked_sessions": revoked_sessions,
                "revoked_devices": key_revocation.revoked_devices,
                "revoked_envelopes": key_revocation.revoked_envelopes,
            }),
        ))
        .await?;

    Ok(Json(AccountStatusResponse {
        user_id: user_id.as_str().to_owned(),
        status,
        revoked_sessions,
        revoked_devices: Some(key_revocation.revoked_devices),
        revoked_envelopes: Some(key_revocation.revoked_envelopes),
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
        revoked_devices: None,
        revoked_envelopes: None,
    }))
}

async fn admin_list_audit_log_handler(
    State(state): State<AppState>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<AuditLogListResponse>, ServerError> {
    let workspace_id = query.workspace_id.map(WorkspaceId::new).transpose()?;
    let verified_entries = state.audit_store.verify_chain().await?;
    let entries = state
        .audit_store
        .list_audit_entries(workspace_id.as_ref())
        .await?;
    Ok(Json(AuditLogListResponse {
        verified_entries,
        entries,
    }))
}

// ---------------------------------------------------------------------------
// Client Device Public-Key Registry Handlers (Story #21)
// ---------------------------------------------------------------------------

async fn enroll_device_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Json(payload): Json<DeviceEnrollRequest>,
) -> Result<Json<DeviceKeyResponse>, ServerError> {
    let device_id = DeviceId::new(payload.device_id)?;
    let public_key_x25519 = decode_and_validate_x25519_b64(&payload.public_key_b64)?;
    let label = validate_device_label(payload.label)?;
    let now = state.clock.now();

    let record = DevicePublicKeyRecord {
        device_id: device_id.clone(),
        user_id: claims.user_id.clone(),
        public_key_x25519,
        algorithm: DevicePublicKeyAlgorithm::X25519,
        trust_posture: payload.trust_posture.unwrap_or_default(),
        label,
        status: DeviceKeyStatus::Active,
        enrolled_at: now,
        revoked_at: None,
    };

    let persisted = state.key_vault.register_device_key(record).await?;
    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_enroll",
                "allow",
                "ENROLLED",
                json!({
                    "algorithm": persisted.algorithm.as_db_str(),
                    "trust_posture": persisted.trust_posture.as_db_str(),
                    "public_key_sha256": persisted.fingerprint_hex(),
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceKeyResponse::from(&persisted)))
}

async fn list_devices_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
) -> Result<Json<DeviceListResponse>, ServerError> {
    let devices = state.key_vault.list_user_devices(&claims.user_id).await?;
    Ok(Json(DeviceListResponse {
        devices: devices.iter().map(DeviceKeyResponse::from).collect(),
    }))
}

async fn revoke_device_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Path(raw_device_id): Path<String>,
) -> Result<Json<DeviceRevokeResponse>, ServerError> {
    let device_id = DeviceId::new(raw_device_id)?;
    let existing = state
        .key_vault
        .find_device_key(&device_id)
        .await?
        .ok_or_else(|| ServerError::NotFound("device key not found".to_owned()))?;

    if existing.user_id != claims.user_id && claims.role != AccountRole::Admin {
        return Err(ServerError::Forbidden(
            "caller is not permitted to revoke another user's device".to_owned(),
        ));
    }

    let now = state.clock.now();
    let result = state.key_vault.revoke_device_key(&device_id, now).await?;

    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                claims.user_id,
                "device_revoke",
                "allow",
                "REVOKED",
                json!({
                    "target_user_id": result.user_id.as_str(),
                    "revoked_envelopes": result.revoked_envelopes,
                }),
            )
            .with_device(Some(device_id)),
        )
        .await?;

    Ok(Json(DeviceRevokeResponse {
        device_id: result.device_id.as_str().to_owned(),
        user_id: result.user_id.as_str().to_owned(),
        status: DeviceKeyStatus::Revoked,
        revoked_at: result.revoked_at,
        revoked_envelopes: result.revoked_envelopes,
    }))
}

// ---------------------------------------------------------------------------
// Admin RBAC & ABAC Policy APIs (Story #18)
// ---------------------------------------------------------------------------

async fn get_workspace_policy_handler(
    State(state): State<AppState>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<WorkspacePolicyResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let role_bindings = state
        .policy_store
        .list_role_assignments(&workspace_id, query.include_revoked)
        .await?;
    let abac_rules = state
        .policy_store
        .list_abac_rules(&workspace_id, query.include_disabled)
        .await?;
    Ok(Json(WorkspacePolicyResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        roles: role_bindings
            .iter()
            .map(RoleAssignmentResponse::from)
            .collect(),
        rules: abac_rules.iter().map(AbacRuleResponse::from).collect(),
    }))
}

async fn replace_workspace_policy_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<ReplaceWorkspacePolicyRequest>,
) -> Result<Json<AbacRulesListResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let mut rules = Vec::with_capacity(payload.rules.len());
    for item in payload.rules {
        rules.push(build_abac_rule(&workspace_id, &actor.user_id, now, item)?);
    }

    let persisted = state
        .policy_store
        .replace_workspace_abac_rules(&workspace_id, rules)
        .await?;
    let rule_ids: Vec<Uuid> = persisted.iter().map(|r| r.rule_id).collect();

    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_replace",
                "allow",
                "UPDATED",
                json!({
                    "rule_count": persisted.len(),
                    "rule_ids": rule_ids,
                }),
            )
            .with_workspace(Some(workspace_id.clone())),
        )
        .await?;

    Ok(Json(AbacRulesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rules: persisted.iter().map(AbacRuleResponse::from).collect(),
    }))
}

async fn assign_workspace_role_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<AssignRoleRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let target_user_id = UserId::new(payload.user_id)?;
    let resource_id = payload.resource_id.map(ResourceId::new).transpose()?;

    if state
        .store
        .find_account_by_id(&target_user_id)
        .await?
        .is_none()
    {
        return Err(ServerError::NotFound(
            "target user account not found".to_owned(),
        ));
    }

    let now = state.clock.now();
    let binding = WorkspaceRoleAssignment {
        workspace_id: workspace_id.clone(),
        resource_id: resource_id.clone(),
        user_id: target_user_id.clone(),
        role: payload.role,
        granted_by: actor.user_id.clone(),
        granted_at: now,
        revoked_at: None,
    };

    let persisted = state.policy_store.upsert_role_assignment(binding).await?;
    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_role_assign",
                "allow",
                "ASSIGNED",
                json!({
                    "target_user_id": target_user_id.as_str(),
                    "role": persisted.role.as_db_str(),
                }),
            )
            .with_workspace(Some(workspace_id))
            .with_resource(resource_id),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RoleAssignmentResponse::from(&persisted)),
    ))
}

async fn list_workspace_roles_handler(
    State(state): State<AppState>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<WorkspaceRolesListResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let roles = state
        .policy_store
        .list_role_assignments(&workspace_id, query.include_revoked)
        .await?;
    Ok(Json(WorkspaceRolesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        roles: roles.iter().map(RoleAssignmentResponse::from).collect(),
    }))
}

async fn revoke_workspace_role_delete_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path((raw_workspace_id, raw_user_id)): Path<(String, String)>,
    Query(query): Query<RoleScopeQuery>,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let user_id = UserId::new(raw_user_id)?;
    let resource_id = query.resource_id.map(ResourceId::new).transpose()?;
    execute_role_revocation(&state, &actor, workspace_id, resource_id, user_id).await
}

async fn revoke_workspace_role_post_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<RevokeRoleRequest>,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let user_id = UserId::new(payload.user_id)?;
    let resource_id = payload.resource_id.map(ResourceId::new).transpose()?;
    execute_role_revocation(&state, &actor, workspace_id, resource_id, user_id).await
}

async fn execute_role_revocation(
    state: &AppState,
    actor: &SessionClaims,
    workspace_id: WorkspaceId,
    resource_id: Option<ResourceId>,
    target_user_id: UserId,
) -> Result<Json<RoleRevokeResponse>, ServerError> {
    let now = state.clock.now();
    let revoked = state
        .policy_store
        .revoke_role_assignment(&workspace_id, resource_id.as_ref(), &target_user_id, now)
        .await?;

    let revoked_envelopes = state
        .key_vault
        .revoke_user_envelopes_in_scope(&target_user_id, &workspace_id, resource_id.as_ref(), now)
        .await?;

    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id.clone(),
                "policy_role_revoke",
                "allow",
                if revoked { "REVOKED" } else { "NO_ACTIVE_ROLE" },
                json!({
                    "target_user_id": target_user_id.as_str(),
                    "revoked": revoked,
                    "revoked_envelopes": revoked_envelopes,
                }),
            )
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(resource_id.clone()),
        )
        .await?;

    Ok(Json(RoleRevokeResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.map(|id| id.as_str().to_owned()),
        user_id: target_user_id.as_str().to_owned(),
        revoked,
        revoked_envelopes,
    }))
}

async fn create_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path(raw_workspace_id): Path<String>,
    Json(payload): Json<AbacRuleInput>,
) -> Result<impl IntoResponse, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let now = state.clock.now();
    let rule = build_abac_rule(&workspace_id, &actor.user_id, now, payload)?;
    let persisted = state.policy_store.create_abac_rule(rule).await?;

    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_create",
                "allow",
                "CREATED",
                json!({
                    "rule_id": persisted.rule_id,
                    "effect": persisted.effect.as_db_str(),
                    "priority": persisted.priority,
                    "enabled": persisted.enabled,
                }),
            )
            .with_workspace(Some(workspace_id))
            .with_resource(persisted.resource_id.clone()),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(AbacRuleResponse::from(&persisted)),
    ))
}

async fn list_abac_rules_handler(
    State(state): State<AppState>,
    Path(raw_workspace_id): Path<String>,
    Query(query): Query<IncludeAllQuery>,
) -> Result<Json<AbacRulesListResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let rules = state
        .policy_store
        .list_abac_rules(&workspace_id, query.include_disabled)
        .await?;
    Ok(Json(AbacRulesListResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rules: rules.iter().map(AbacRuleResponse::from).collect(),
    }))
}

async fn update_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path((raw_workspace_id, rule_id)): Path<(String, Uuid)>,
    Json(mut payload): Json<AbacRuleInput>,
) -> Result<Json<AbacRuleResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    payload.rule_id = Some(rule_id);
    let now = state.clock.now();
    let rule = build_abac_rule(&workspace_id, &actor.user_id, now, payload)?;
    let persisted = state.policy_store.update_abac_rule(rule).await?;

    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_update",
                "allow",
                "UPDATED",
                json!({
                    "rule_id": persisted.rule_id,
                    "effect": persisted.effect.as_db_str(),
                    "priority": persisted.priority,
                    "enabled": persisted.enabled,
                }),
            )
            .with_workspace(Some(workspace_id))
            .with_resource(persisted.resource_id.clone()),
        )
        .await?;

    Ok(Json(AbacRuleResponse::from(&persisted)))
}

async fn delete_abac_rule_handler(
    State(state): State<AppState>,
    Extension(actor): Extension<SessionClaims>,
    Path((raw_workspace_id, rule_id)): Path<(String, Uuid)>,
) -> Result<Json<AbacRuleDeleteResponse>, ServerError> {
    let workspace_id = WorkspaceId::new(raw_workspace_id)?;
    let existing = state
        .policy_store
        .find_abac_rule(&workspace_id, rule_id)
        .await?
        .ok_or_else(|| ServerError::NotFound("ABAC rule not found".to_owned()))?;
    let deleted = state
        .policy_store
        .delete_abac_rule(&workspace_id, rule_id)
        .await?;

    let now = state.clock.now();
    state
        .audit_store
        .append_audit_event(
            NewAuditEvent::new(
                now,
                actor.user_id,
                "policy_rule_delete",
                "allow",
                "DELETED",
                json!({
                    "rule_id": rule_id,
                    "deleted": deleted,
                }),
            )
            .with_workspace(Some(workspace_id.clone()))
            .with_resource(existing.resource_id),
        )
        .await?;

    Ok(Json(AbacRuleDeleteResponse {
        workspace_id: workspace_id.as_str().to_owned(),
        rule_id,
        deleted,
    }))
}

fn build_abac_rule(
    workspace_id: &WorkspaceId,
    actor_user_id: &UserId,
    now: DateTime<Utc>,
    input: AbacRuleInput,
) -> Result<AbacRule, ServerError> {
    let resource_id = input.resource_id.map(ResourceId::new).transpose()?;
    let rule = AbacRule {
        rule_id: input.rule_id.unwrap_or_else(Uuid::new_v4),
        workspace_id: workspace_id.clone(),
        resource_id,
        effect: input.effect,
        priority: input.priority,
        condition: input.condition,
        capabilities: input.capabilities,
        enabled: input.enabled,
        created_by: actor_user_id.clone(),
        created_at: now,
        updated_at: now,
    };
    rule.validate()?;
    Ok(rule)
}

// ---------------------------------------------------------------------------
// Key Vault Operational Flows Protected by TOTP Step-Up Middleware
// ---------------------------------------------------------------------------

async fn get_key_envelopes_handler(
    State(state): State<AppState>,
    Extension(claims): Extension<SessionClaims>,
    Extension(step_up): Extension<StepUpClaims>,
    Path(raw_resource_id): Path<String>,
) -> Result<Json<KeyEnvelopeAccessResponse>, ServerError> {
    let resource_id = ResourceId::new(raw_resource_id)?;
    let envelopes = state
        .key_vault
        .list_user_envelopes_for_resource(&resource_id, &claims.user_id, true)
        .await?;
    Ok(Json(KeyEnvelopeAccessResponse {
        resource_id: resource_id.as_str().to_owned(),
        user_id: claims.user_id.as_str().to_owned(),
        totp_verified: claims.totp_verified,
        totp_verified_at: step_up.verified_at,
        envelopes: envelopes.iter().map(WrappedEnvelopeDto::from).collect(),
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
