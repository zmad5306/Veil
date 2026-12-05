//! Rust-side dynamic watermark specification and server-clock-anchored session cache
//! for Veil DLP overlays (Issue #44; HLR §6, §7).
//!
//! # Security Invariants
//! - All watermark identity (`user_id`, `username`), active client IP (`client_ip` /
//!   `observed_client_ip`), policy requirement (`watermark_required`, `watermark_label`),
//!   and UTC time baseline (`server_time_utc`, `server_time_utc_ms`) are assembled
//!   strictly inside Rust from the authenticated RAM-only session, `GET /v1/auth/me`,
//!   and the Ed25519-verified [`OpenDocumentSessionDto`].
//! - Timestamps are anchored to `veil-server`'s authoritative UTC clock and advance
//!   strictly via Rust's monotonic [`Instant`] while cached so local system wall-clock
//!   skew cannot forge watermark timestamps.
//! - **Fail-closed:** When `watermark_required == true`, any missing/locked/swapped
//!   session, identity mismatch, missing server UTC baseline, or `/v1/auth/me` failure
//!   returns an explicit [`DesktopError`] rather than degraded or unverified metadata.
//! - Cached watermark context is strictly scoped to `session_id: Uuid` and registers a
//!   [`PurgeRegistry`] cleanup hook so lock, logout, window close, and application exit
//!   immediately wipe cached identity and IP metadata.

use core::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::CapabilityAccessMode;
use veil_crypto::PurgeRegistry;
use zeroize::Zeroize as _;

use crate::error::DesktopError;
use crate::ipc::OpenDocumentSessionDto;
use crate::state::DesktopAppState;

/// Explicit non-empty Rust-side fallback label used when `veil-server` does not
/// report an observed client IP (e.g., direct unit-test router without `ConnectInfo`
/// or trusted reverse-proxy headers).
pub const UNAVAILABLE_CLIENT_IP_LABEL: &str = "ip-unavailable";

/// Default lifetime for a verified per-session `/v1/auth/me` watermark baseline
/// before Rust re-verifies against `veil-server`.
pub const DEFAULT_WATERMARK_CACHE_TTL: Duration = Duration::from_secs(30);

/// Request payload for `get_document_watermark_spec`.
#[derive(Debug, Clone, Deserialize)]
pub struct GetDocumentWatermarkSpecRequest {
    /// Active Rust-side document session identifier returned by `open_document_session`.
    pub document_session_id: Uuid,
    /// Optional flag to bypass the per-session verified cache and re-query `GET /v1/auth/me`.
    #[serde(default)]
    pub force_refresh: bool,
}

/// Immutable, Rust-assembled and server-verified watermark specification serialized
/// across Tauri IPC to drive the tamper-resistant `<canvas>` overlay over both
/// editable and view-only viewports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatermarkSpecDto {
    /// Active Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document.
    pub resource_id: String,
    /// Verified Ed25519 capability claim identifier.
    pub claim_id: Uuid,
    /// Enforced document access mode (`view_only` or `editable`).
    pub access_mode: CapabilityAccessMode,
    /// Whether policy mandates watermarking (fail-closed when `true`).
    pub watermark_required: bool,
    /// Optional non-secret policy watermark label from the verified capability claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Authenticated opaque user identifier verified by Rust and `veil-server`.
    pub user_id: String,
    /// Authenticated account username/email verified by Rust and `veil-server`.
    pub username: String,
    /// Active authenticated server session identifier.
    pub session_id: Uuid,
    /// Non-empty client IP label rendered on the overlay (authoritative server-observed
    /// IP when present, otherwise [`UNAVAILABLE_CLIENT_IP_LABEL`]).
    pub client_ip: String,
    /// Raw authoritative client IP observed by `veil-server`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_client_ip: Option<String>,
    /// Authoritative UTC baseline timestamp anchored to `veil-server`'s clock
    /// (monotonically advanced in Rust via [`Instant`] if served from session cache).
    pub server_time_utc: DateTime<Utc>,
    /// Authoritative UTC baseline in Unix epoch milliseconds so the `WebView` advances
    /// time strictly via `performance.now()` monotonic deltas (never `Date.now()`).
    pub server_time_utc_ms: i64,
    /// Timestamp when this document session was opened in Rust memory.
    pub opened_at: DateTime<Utc>,
    /// Expiration timestamp of the signed Ed25519 capability claim.
    pub claim_expires_at: DateTime<Utc>,
    /// Whether identity, client IP, and UTC clock baseline were verified against
    /// `GET /v1/auth/me` (guaranteed `true` whenever `watermark_required` is `true`).
    pub server_verified: bool,
}

/// Verified per-session server profile baseline anchored to Rust's monotonic [`Instant`].
struct CachedWatermarkContext {
    session_id: Uuid,
    user_id: String,
    username: String,
    observed_client_ip: Option<String>,
    server_time_utc: DateTime<Utc>,
    session_expires_at: DateTime<Utc>,
    anchored_at: Instant,
}

impl Drop for CachedWatermarkContext {
    fn drop(&mut self) {
        self.user_id.zeroize();
        self.username.zeroize();
        if let Some(ip) = self.observed_client_ip.as_mut() {
            ip.zeroize();
        }
    }
}

/// Managed Rust-side state caching server-verified watermark profile baselines
/// strictly per `session_id` and purging immediately on [`PurgeRegistry`] triggers.
pub struct WatermarkState {
    cache: Mutex<Option<CachedWatermarkContext>>,
    cache_ttl: Duration,
    purge_epoch: AtomicU64,
}

impl fmt::Debug for WatermarkState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_session = lock_unpoisoned(&self.cache).as_ref().map(|c| c.session_id);
        f.debug_struct("WatermarkState")
            .field("cache_ttl", &self.cache_ttl)
            .field("cached_session_id", &cached_session)
            .field("purge_epoch", &self.purge_epoch.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for WatermarkState {
    fn default() -> Self {
        Self::new()
    }
}

impl WatermarkState {
    /// Creates a new [`WatermarkState`] using [`DEFAULT_WATERMARK_CACHE_TTL`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_cache_ttl(DEFAULT_WATERMARK_CACHE_TTL)
    }

    /// Creates a new [`WatermarkState`] with an explicit per-session cache TTL.
    #[must_use]
    pub fn with_cache_ttl(cache_ttl: Duration) -> Self {
        Self {
            cache: Mutex::new(None),
            cache_ttl,
            purge_epoch: AtomicU64::new(0),
        }
    }

    /// Registers a [`PurgeRegistry`] cleanup hook using a [`std::sync::Weak`] reference
    /// so session lock, logout, window close, and app exit immediately purge cached
    /// watermark metadata without creating an `Arc` cycle.
    #[must_use]
    pub fn register_purge_hook(self: &Arc<Self>, registry: &PurgeRegistry) -> u64 {
        let weak = Arc::downgrade(self);
        registry.register_hook(move |_reason| {
            if let Some(state) = weak.upgrade() {
                state.purge();
            }
        })
    }

    /// Immediately clears and zeroizes any cached watermark profile context and
    /// advances the purge epoch so in-flight fetches cannot repopulate stale data.
    pub fn purge(&self) {
        self.purge_epoch.fetch_add(1, Ordering::SeqCst);
        let mut guard = lock_unpoisoned(&self.cache);
        let _ = guard.take();
    }

    /// Returns `true` if a verified session baseline is currently cached in memory.
    #[must_use]
    pub fn has_cached_context(&self) -> bool {
        lock_unpoisoned(&self.cache).is_some()
    }

    /// Builds an immutable, Rust-verified [`WatermarkSpecDto`] for the open document
    /// session identified by `request.document_session_id`.
    ///
    /// Enforces `expected_session_id` continuity across `.await`, monotonic server-clock
    /// anchoring, and strict fail-closed semantics whenever `watermark_required == true`.
    pub async fn build_document_watermark_spec(
        &self,
        state: &DesktopAppState,
        request: GetDocumentWatermarkSpecRequest,
    ) -> Result<WatermarkSpecDto, DesktopError> {
        let start_epoch = self.purge_epoch.load(Ordering::SeqCst);
        let (expected_session_id, doc_summary) =
            state.document_session_summary(request.document_session_id)?;
        let (expected_user_id, expected_username) =
            state.authenticated_session_identity(expected_session_id)?;

        // Fast path: reuse a fresh, same-session server-verified baseline with Rust
        // monotonic `Instant::elapsed()` offset when `force_refresh` is not set.
        if !request.force_refresh
            && let Some(cached_spec) = self.try_build_from_cache(
                state,
                &doc_summary,
                expected_session_id,
                &expected_user_id,
                &expected_username,
                start_epoch,
            )?
        {
            return Ok(cached_spec);
        }

        // Slow path: query `GET /v1/auth/me` with `expected_session_id` continuity check.
        match state.fetch_server_session_profile().await {
            Ok((fetched_session_id, profile)) => self.handle_verified_profile(
                state,
                request.document_session_id,
                expected_session_id,
                fetched_session_id,
                profile,
                Instant::now(),
                start_epoch,
            ),
            Err(err) => self.handle_profile_fetch_error(
                state,
                request.document_session_id,
                doc_summary.watermark_required,
                expected_session_id,
                start_epoch,
                err,
            ),
        }
    }

    fn verify_post_cache_document_session(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Uuid,
        start_epoch: u64,
        changed_message: &str,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        let (verify_session_id, verified_doc) =
            match state.document_session_summary(document_session_id) {
                Ok(summary) => summary,
                Err(err) => {
                    if !matches!(err, DesktopError::DocumentSessionNotFound(_))
                        || state
                            .authenticated_session_identity(expected_session_id)
                            .is_err()
                        || self.purge_epoch.load(Ordering::SeqCst) != start_epoch
                    {
                        self.purge();
                    }
                    return Err(err);
                }
            };
        if verify_session_id != expected_session_id
            || state
                .authenticated_session_identity(expected_session_id)
                .is_err()
            || self.purge_epoch.load(Ordering::SeqCst) != start_epoch
        {
            self.purge();
            return Err(DesktopError::SessionLocked(changed_message.to_owned()));
        }
        Ok(verified_doc)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_verified_profile(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Uuid,
        fetched_session_id: Uuid,
        profile: veil_cli::SessionProfileDto,
        anchored_at: Instant,
        start_epoch: u64,
    ) -> Result<WatermarkSpecDto, DesktopError> {
        if fetched_session_id != expected_session_id {
            self.purge();
            return Err(DesktopError::SessionLocked(
                "session changed while verifying watermark profile".to_owned(),
            ));
        }

        if profile.user_id.trim().is_empty() || profile.username.trim().is_empty() {
            self.purge();
            return Err(DesktopError::SecurityPolicyViolation(
                "server session profile returned empty user identity".to_owned(),
            ));
        }

        // Re-verify document session and active session continuity AFTER `.await`.
        let post_doc_summary = self.verify_post_cache_document_session(
            state,
            document_session_id,
            expected_session_id,
            start_epoch,
            "session changed while building watermark specification",
        )?;

        let observed_client_ip = normalize_observed_ip(profile.observed_client_ip.as_deref());
        let client_ip = observed_client_ip
            .clone()
            .unwrap_or_else(|| UNAVAILABLE_CLIENT_IP_LABEL.to_owned());

        let Some(server_time_utc) = profile.server_time_utc else {
            if post_doc_summary.watermark_required {
                self.purge();
                return Err(DesktopError::SecurityPolicyViolation(
                    "server did not provide authoritative server_time_utc for required watermark"
                        .to_owned(),
                ));
            }

            if self.purge_epoch.load(Ordering::SeqCst) != start_epoch {
                self.purge();
                return Err(DesktopError::SessionLocked(
                    "session purged while building watermark specification".to_owned(),
                ));
            }
            let fallback_utc = state.now();
            ensure_claim_not_expired(&post_doc_summary, fallback_utc)?;
            return Ok(assemble_spec(
                &post_doc_summary,
                expected_session_id,
                profile.user_id,
                profile.username,
                client_ip,
                observed_client_ip,
                fallback_utc,
                false,
            ));
        };

        if server_time_utc >= profile.expires_at {
            self.purge();
            return Err(DesktopError::NotAuthenticated(
                "authenticated server session has expired".to_owned(),
            ));
        }

        ensure_claim_not_expired(&post_doc_summary, server_time_utc)?;

        // Atomically verify no purge occurred mid-flight before populating the cache.
        {
            let mut guard = lock_unpoisoned(&self.cache);
            if self.purge_epoch.load(Ordering::SeqCst) != start_epoch {
                let _ = guard.take();
                return Err(DesktopError::SessionLocked(
                    "session purged while verifying watermark profile".to_owned(),
                ));
            }
            *guard = Some(CachedWatermarkContext {
                session_id: expected_session_id,
                user_id: profile.user_id.clone(),
                username: profile.username.clone(),
                observed_client_ip: observed_client_ip.clone(),
                server_time_utc,
                session_expires_at: profile.expires_at,
                anchored_at,
            });
        }

        // Final continuity check in case lock/logout/login swap raced immediately after caching.
        let final_doc_summary = self.verify_post_cache_document_session(
            state,
            document_session_id,
            expected_session_id,
            start_epoch,
            "session purged or changed while finalizing watermark specification",
        )?;
        ensure_claim_not_expired(&final_doc_summary, server_time_utc)?;

        Ok(assemble_spec(
            &final_doc_summary,
            expected_session_id,
            profile.user_id,
            profile.username,
            client_ip,
            observed_client_ip,
            server_time_utc,
            true,
        ))
    }

    fn handle_profile_fetch_error(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        watermark_required: bool,
        expected_session_id: Uuid,
        start_epoch: u64,
        err: DesktopError,
    ) -> Result<WatermarkSpecDto, DesktopError> {
        // Server-confirmed auth/revocation or policy/security errors ALWAYS purge cached
        // watermark context and fail closed regardless of `watermark_required`.
        if matches!(
            err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            } | DesktopError::NotAuthenticated(_)
                | DesktopError::SessionLocked(_)
                | DesktopError::TotpRequired(_)
                | DesktopError::SecurityPolicyViolation(_)
                | DesktopError::CapabilityDenied(_)
        ) {
            self.purge();
            return Err(err);
        }

        // Even on transient transport/5xx errors, never leave stale cached entries behind
        // if the active session identity or purge epoch changed mid-flight.
        if self.purge_epoch.load(Ordering::SeqCst) != start_epoch
            || state
                .authenticated_session_identity(expected_session_id)
                .is_err()
        {
            self.purge();
            return Err(DesktopError::SessionLocked(
                "session changed or purged during watermark check".to_owned(),
            ));
        }

        if watermark_required || matches!(err, DesktopError::DocumentSessionNotFound(_)) {
            return Err(err);
        }

        // Optional-watermark offline fallback is strictly restricted to transient
        // transport outages or 5xx server unavailability.
        if !matches!(
            err,
            DesktopError::Transport(_)
                | DesktopError::Server {
                    status: 500..=599,
                    ..
                }
        ) {
            return Err(err);
        }

        let post_doc_summary = self.verify_post_cache_document_session(
            state,
            document_session_id,
            expected_session_id,
            start_epoch,
            "session changed or purged during watermark check",
        )?;
        if post_doc_summary.watermark_required {
            return Err(err);
        }

        let (user_id, username) = match state.authenticated_session_identity(expected_session_id) {
            Ok(identity) => identity,
            Err(auth_err) => {
                self.purge();
                return Err(auth_err);
            }
        };
        let fallback_utc = state.now();
        ensure_claim_not_expired(&post_doc_summary, fallback_utc)?;
        Ok(assemble_spec(
            &post_doc_summary,
            expected_session_id,
            user_id,
            username,
            UNAVAILABLE_CLIENT_IP_LABEL.to_owned(),
            None,
            fallback_utc,
            false,
        ))
    }

    fn try_build_from_cache(
        &self,
        state: &DesktopAppState,
        doc_summary: &OpenDocumentSessionDto,
        expected_session_id: Uuid,
        expected_user_id: &str,
        expected_username: &str,
        start_epoch: u64,
    ) -> Result<Option<WatermarkSpecDto>, DesktopError> {
        let snapshot = {
            let mut guard = lock_unpoisoned(&self.cache);
            match guard.as_ref() {
                Some(cached) if cached.session_id == expected_session_id => {
                    let elapsed = cached.anchored_at.elapsed();
                    if elapsed < self.cache_ttl
                        && cached.user_id == expected_user_id
                        && cached.username == expected_username
                    {
                        if let Ok(delta) = chrono::Duration::from_std(elapsed) {
                            let adjusted_utc = cached.server_time_utc + delta;
                            if adjusted_utc >= cached.session_expires_at {
                                // Cached server access token has expired: evict & force refresh.
                                let _ = guard.take();
                                None
                            } else {
                                Some((
                                    cached.user_id.clone(),
                                    cached.username.clone(),
                                    cached.observed_client_ip.clone(),
                                    adjusted_utc,
                                ))
                            }
                        } else {
                            let _ = guard.take();
                            None
                        }
                    } else {
                        let _ = guard.take();
                        None
                    }
                }
                Some(_) => {
                    // Evict any cached context belonging to a prior session immediately.
                    let _ = guard.take();
                    None
                }
                None => None,
            }
        };

        let Some((user_id, username, observed_client_ip, adjusted_utc)) = snapshot else {
            return Ok(None);
        };

        let verified_doc = self.verify_post_cache_document_session(
            state,
            doc_summary.document_session_id,
            expected_session_id,
            start_epoch,
            "session changed or purged while reading cached watermark context",
        )?;
        ensure_claim_not_expired(&verified_doc, adjusted_utc)?;

        let client_ip = observed_client_ip
            .clone()
            .unwrap_or_else(|| UNAVAILABLE_CLIENT_IP_LABEL.to_owned());

        Ok(Some(assemble_spec(
            &verified_doc,
            expected_session_id,
            user_id,
            username,
            client_ip,
            observed_client_ip,
            adjusted_utc,
            true,
        )))
    }
}

/// Returns a server-verified, Rust-assembled [`WatermarkSpecDto`] for an active
/// in-memory document session (`get_document_watermark_spec`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn get_document_watermark_spec(
    state: State<'_, Arc<DesktopAppState>>,
    watermark_state: State<'_, Arc<WatermarkState>>,
    request: GetDocumentWatermarkSpecRequest,
) -> Result<WatermarkSpecDto, DesktopError> {
    watermark_state
        .build_document_watermark_spec(&state, request)
        .await
}

#[allow(clippy::too_many_arguments)]
fn assemble_spec(
    doc: &OpenDocumentSessionDto,
    session_id: Uuid,
    user_id: String,
    username: String,
    client_ip: String,
    observed_client_ip: Option<String>,
    server_time_utc: DateTime<Utc>,
    server_verified: bool,
) -> WatermarkSpecDto {
    WatermarkSpecDto {
        document_session_id: doc.document_session_id,
        workspace_id: doc.workspace_id.clone(),
        resource_id: doc.resource_id.clone(),
        claim_id: doc.claim_id,
        access_mode: doc.access_mode,
        watermark_required: doc.watermark_required,
        watermark_label: doc.watermark_label.clone(),
        user_id,
        username,
        session_id,
        client_ip,
        observed_client_ip,
        server_time_utc,
        server_time_utc_ms: server_time_utc.timestamp_millis(),
        opened_at: doc.opened_at,
        claim_expires_at: doc.claim_expires_at,
        server_verified,
    }
}

fn ensure_claim_not_expired(
    doc: &OpenDocumentSessionDto,
    effective_utc: DateTime<Utc>,
) -> Result<(), DesktopError> {
    if effective_utc >= doc.claim_expires_at {
        return Err(DesktopError::CapabilityDenied(
            "document capability claim has expired; reopen document to re-verify access".to_owned(),
        ));
    }
    Ok(())
}

/// Validates that a server-provided `observed_client_ip` parses as a genuine IPv4 or IPv6
/// address, rejecting empty or malformed strings.
fn normalize_observed_ip(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn normalize_observed_ip_accepts_ipv4_and_ipv6_and_rejects_garbage() {
        assert_eq!(
            normalize_observed_ip(Some("203.0.113.42")),
            Some("203.0.113.42".to_owned())
        );
        assert_eq!(
            normalize_observed_ip(Some("  2001:db8::1  ")),
            Some("2001:db8::1".to_owned())
        );
        assert_eq!(normalize_observed_ip(Some("")), None);
        assert_eq!(normalize_observed_ip(Some("not-an-ip; <script>")), None);
        assert_eq!(normalize_observed_ip(None), None);
    }

    #[test]
    fn purge_hook_clears_cached_context_on_registry_trigger() {
        let registry = PurgeRegistry::new();
        let watermark_state = Arc::new(WatermarkState::new());
        let _hook_id = watermark_state.register_purge_hook(&registry);

        {
            let mut guard = lock_unpoisoned(&watermark_state.cache);
            let now = Utc::now();
            *guard = Some(CachedWatermarkContext {
                session_id: Uuid::new_v4(),
                user_id: "usr_test".to_owned(),
                username: "alice@veil.test".to_owned(),
                observed_client_ip: Some("198.51.100.7".to_owned()),
                server_time_utc: now,
                session_expires_at: now + chrono::Duration::seconds(3600),
                anchored_at: Instant::now(),
            });
        }
        assert!(watermark_state.has_cached_context());

        let _ = registry.on_file_close();
        assert!(!watermark_state.has_cached_context());
    }
}
