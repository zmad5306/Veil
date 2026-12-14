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
use std::collections::BTreeMap;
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

/// Request payload for `report_watermark_fail_closed`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReportWatermarkFailClosedRequest {
    /// Active Rust-side document session identifier whose runtime watermark failed closed.
    pub document_session_id: Uuid,
    /// Non-secret diagnostic reason describing why the runtime watermark failed closed.
    #[serde(default)]
    pub reason: String,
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

/// Per-document server-verified watermark attestation anchored to Rust's monotonic [`Instant`].
struct VerifiedDocumentWatermark {
    session_id: Uuid,
    claim_id: Uuid,
    user_id: String,
    username: String,
    server_time_utc: DateTime<Utc>,
    session_expires_at: DateTime<Utc>,
    claim_expires_at: DateTime<Utc>,
    anchored_at: Instant,
    purge_epoch: u64,
    server_verified: bool,
}

impl Drop for VerifiedDocumentWatermark {
    fn drop(&mut self) {
        self.user_id.zeroize();
        self.username.zeroize();
    }
}

#[derive(Default)]
struct WatermarkStateInner {
    cache: Option<CachedWatermarkContext>,
    verified_documents: BTreeMap<Uuid, VerifiedDocumentWatermark>,
    fail_closed_documents: BTreeMap<Uuid, String>,
}

type WatermarkFailClosedHook = Arc<dyn Fn(Uuid, &str) + Send + Sync>;

/// Managed Rust-side state caching server-verified watermark profile baselines
/// and per-document verification attestations strictly per `session_id`, purging
/// immediately on [`PurgeRegistry`] triggers and enforcing fail-closed latches.
pub struct WatermarkState {
    inner: Mutex<WatermarkStateInner>,
    fail_closed_hooks: Mutex<Vec<WatermarkFailClosedHook>>,
    cache_ttl: Duration,
    purge_epoch: AtomicU64,
}

impl fmt::Debug for WatermarkState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = lock_unpoisoned(&self.inner);
        let cached_session = inner.cache.as_ref().map(|c| c.session_id);
        let verified_count = inner.verified_documents.len();
        let fail_closed_count = inner.fail_closed_documents.len();
        drop(inner);
        let fail_closed_hooks_count = lock_unpoisoned(&self.fail_closed_hooks).len();
        f.debug_struct("WatermarkState")
            .field("cache_ttl", &self.cache_ttl)
            .field("cached_session_id", &cached_session)
            .field("verified_documents", &verified_count)
            .field("fail_closed_documents", &fail_closed_count)
            .field("fail_closed_hooks", &fail_closed_hooks_count)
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
            inner: Mutex::new(WatermarkStateInner::default()),
            fail_closed_hooks: Mutex::new(Vec::new()),
            cache_ttl,
            purge_epoch: AtomicU64::new(0),
        }
    }

    /// Registers a synchronous hook invoked whenever [`Self::mark_document_fail_closed`]
    /// latches a document into fail-closed mode (for example on runtime `#44` watermark
    /// tamper detection), enabling immediate teardown of sandboxed document workers.
    ///
    /// Hooks are always invoked AFTER releasing `self.inner` to preserve strictly acyclic
    /// lock ordering.
    pub fn register_fail_closed_hook<F>(&self, hook: F)
    where
        F: Fn(Uuid, &str) + Send + Sync + 'static,
    {
        lock_unpoisoned(&self.fail_closed_hooks).push(Arc::new(hook));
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

    /// Immediately clears and zeroizes any cached watermark profile context,
    /// per-document attestations, and fail-closed latches, advancing the purge epoch
    /// so in-flight fetches cannot repopulate stale data.
    pub fn purge(&self) {
        self.purge_epoch.fetch_add(1, Ordering::SeqCst);
        let mut guard = lock_unpoisoned(&self.inner);
        let _ = guard.cache.take();
        guard.verified_documents.clear();
        guard.fail_closed_documents.clear();
    }

    /// Clears per-document watermark verification and fail-closed state when a single
    /// document session is closed or purged.
    pub fn clear_document(&self, document_session_id: Uuid) -> bool {
        let mut guard = lock_unpoisoned(&self.inner);
        let removed_verified = guard
            .verified_documents
            .remove(&document_session_id)
            .is_some();
        let removed_fail_closed = guard
            .fail_closed_documents
            .remove(&document_session_id)
            .is_some();
        removed_verified || removed_fail_closed
    }

    /// Permanently latches `document_session_id` into fail-closed mode until the
    /// document session is closed or purged, revoking any verified attestation and
    /// invoking registered fail-closed teardown hooks after releasing the state lock.
    pub fn mark_document_fail_closed(&self, document_session_id: Uuid, reason: impl Into<String>) {
        let sanitized = sanitize_fail_closed_reason(&reason.into());
        {
            let mut guard = lock_unpoisoned(&self.inner);
            let _ = guard.verified_documents.remove(&document_session_id);
            guard
                .fail_closed_documents
                .insert(document_session_id, sanitized.clone());
        }
        let hooks: Vec<WatermarkFailClosedHook> = lock_unpoisoned(&self.fail_closed_hooks).clone();
        for hook in hooks {
            hook(document_session_id, &sanitized);
        }
    }

    /// Returns `true` if `document_session_id` has been latched fail-closed.
    #[must_use]
    pub fn is_document_fail_closed(&self, document_session_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .fail_closed_documents
            .contains_key(&document_session_id)
    }

    /// Returns `true` if a verified session baseline is currently cached in memory.
    #[must_use]
    pub fn has_cached_context(&self) -> bool {
        lock_unpoisoned(&self.inner).cache.is_some()
    }

    pub(crate) fn fail_closed_reason(&self, document_session_id: Uuid) -> Option<String> {
        lock_unpoisoned(&self.inner)
            .fail_closed_documents
            .get(&document_session_id)
            .cloned()
    }

    /// Leaf-lock synchronous verification gate checking that `summary` is permitted
    /// to release plaintext under `#44` mandatory watermark and fail-closed policy.
    ///
    /// Safe to invoke inside `DesktopAppState::with_active_document_plaintext` because
    /// it acquires ONLY `WatermarkState::inner` (leaf lock) and never calls back into
    /// `DesktopAppState`.
    pub fn ensure_document_watermark_verified_for_summary(
        &self,
        auth_session_id: Uuid,
        summary: &OpenDocumentSessionDto,
        now: DateTime<Utc>,
        require_fresh_ttl: bool,
    ) -> Result<(), DesktopError> {
        self.ensure_document_watermark_verified_internal(
            auth_session_id,
            summary,
            None,
            now,
            require_fresh_ttl,
        )
    }

    /// Standalone synchronous verification gate for editable runtime operations
    /// (`editor_open_session`, `editor_get_buffer`, `editor_apply_edit`).
    ///
    /// Acquires `DesktopAppState` locks first and releases them BEFORE acquiring the
    /// leaf `WatermarkState::inner` mutex (strictly acyclic lock order).
    pub fn ensure_document_watermark_verified(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        require_fresh_ttl: bool,
    ) -> Result<(), DesktopError> {
        let (active_session_id, summary) = state.document_session_summary(document_session_id)?;
        if let Some(expected) = expected_session_id
            && active_session_id != expected
        {
            return Err(DesktopError::SessionLocked(
                "active session changed; watermark verification invalidated".to_owned(),
            ));
        }
        let expected_identity = state.authenticated_session_identity(active_session_id)?;
        self.ensure_document_watermark_verified_internal(
            active_session_id,
            &summary,
            Some((expected_identity.0.as_str(), expected_identity.1.as_str())),
            state.now(),
            require_fresh_ttl,
        )
    }

    fn ensure_document_watermark_verified_internal(
        &self,
        auth_session_id: Uuid,
        summary: &OpenDocumentSessionDto,
        expected_identity: Option<(&str, &str)>,
        now: DateTime<Utc>,
        require_fresh_ttl: bool,
    ) -> Result<(), DesktopError> {
        let doc_id = summary.document_session_id;
        let current_epoch = self.purge_epoch.load(Ordering::SeqCst);
        let mut inner = lock_unpoisoned(&self.inner);

        if let Some(reason) = inner.fail_closed_documents.get(&doc_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        if !summary.watermark_required {
            return Ok(());
        }

        if let Some(cached) = inner.cache.as_ref()
            && cached.session_id != auth_session_id
        {
            let _ = inner.cache.take();
            inner.verified_documents.clear();
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark session cache belonged to another session; re-verify watermark"
                    .to_owned(),
            ));
        }

        let Some(entry) = inner.verified_documents.get(&doc_id) else {
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark verification is missing; verify watermark before accessing plaintext"
                    .to_owned(),
            ));
        };

        let identity_matches = expected_identity
            .is_none_or(|(uid, uname)| entry.user_id == uid && entry.username == uname);
        if !entry.server_verified
            || entry.session_id != auth_session_id
            || entry.claim_id != summary.claim_id
            || entry.purge_epoch != current_epoch
            || !identity_matches
        {
            let _ = inner.verified_documents.remove(&doc_id);
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark verification is no longer valid for active session or claim"
                    .to_owned(),
            ));
        }

        let elapsed = entry.anchored_at.elapsed();
        if require_fresh_ttl && elapsed >= self.cache_ttl {
            let _ = inner.verified_documents.remove(&doc_id);
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark verification is stale; refresh watermark before accessing plaintext"
                    .to_owned(),
            ));
        }

        let Ok(delta) = chrono::Duration::from_std(elapsed) else {
            let _ = inner.verified_documents.remove(&doc_id);
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark monotonic clock delta overflowed; refresh watermark"
                    .to_owned(),
            ));
        };
        let adjusted_utc = entry.server_time_utc + delta;
        if adjusted_utc >= entry.session_expires_at || now >= entry.session_expires_at {
            let _ = inner.verified_documents.remove(&doc_id);
            return Err(DesktopError::SecurityPolicyViolation(
                "mandatory watermark session baseline expired; re-authenticate and refresh watermark"
                    .to_owned(),
            ));
        }
        if adjusted_utc >= summary.claim_expires_at
            || adjusted_utc >= entry.claim_expires_at
            || now >= summary.claim_expires_at
        {
            let _ = inner.verified_documents.remove(&doc_id);
            return Err(DesktopError::CapabilityDenied(
                "document capability claim has expired; re-open document".to_owned(),
            ));
        }

        Ok(())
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

        if let Some(reason) = self.fail_closed_reason(request.document_session_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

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

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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

            if let Some(reason) = self.fail_closed_reason(document_session_id) {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "watermark fail-closed tripped for document: {reason}"
                )));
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

        // Atomically verify no purge or fail-closed latch occurred mid-flight before
        // populating both the session cache and the per-document verification record.
        {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(reason) = guard.fail_closed_documents.get(&document_session_id) {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "watermark fail-closed tripped for document: {reason}"
                )));
            }
            if self.purge_epoch.load(Ordering::SeqCst) != start_epoch {
                let _ = guard.cache.take();
                guard.verified_documents.clear();
                return Err(DesktopError::SessionLocked(
                    "session purged while verifying watermark profile".to_owned(),
                ));
            }
            guard.cache = Some(CachedWatermarkContext {
                session_id: expected_session_id,
                user_id: profile.user_id.clone(),
                username: profile.username.clone(),
                observed_client_ip: observed_client_ip.clone(),
                server_time_utc,
                session_expires_at: profile.expires_at,
                anchored_at,
            });
            guard.verified_documents.insert(
                document_session_id,
                VerifiedDocumentWatermark {
                    session_id: expected_session_id,
                    claim_id: post_doc_summary.claim_id,
                    user_id: profile.user_id.clone(),
                    username: profile.username.clone(),
                    server_time_utc,
                    session_expires_at: profile.expires_at,
                    claim_expires_at: post_doc_summary.claim_expires_at,
                    anchored_at,
                    purge_epoch: start_epoch,
                    server_verified: true,
                },
            );
        }

        // Final continuity check in case lock/logout/login swap or close raced immediately after caching.
        let final_doc_summary = match self.verify_post_cache_document_session(
            state,
            document_session_id,
            expected_session_id,
            start_epoch,
            "session purged or changed while finalizing watermark specification",
        ) {
            Ok(doc) => doc,
            Err(err) => {
                let _ = lock_unpoisoned(&self.inner)
                    .verified_documents
                    .remove(&document_session_id);
                return Err(err);
            }
        };
        if let Err(err) = ensure_claim_not_expired(&final_doc_summary, server_time_utc) {
            let _ = lock_unpoisoned(&self.inner)
                .verified_documents
                .remove(&document_session_id);
            return Err(err);
        }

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
        if let Some(reason) = self.fail_closed_reason(document_session_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }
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

    #[allow(clippy::too_many_lines)]
    fn try_build_from_cache(
        &self,
        state: &DesktopAppState,
        doc_summary: &OpenDocumentSessionDto,
        expected_session_id: Uuid,
        expected_user_id: &str,
        expected_username: &str,
        start_epoch: u64,
    ) -> Result<Option<WatermarkSpecDto>, DesktopError> {
        let now = state.now();
        let snapshot = {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(reason) = guard
                .fail_closed_documents
                .get(&doc_summary.document_session_id)
            {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "watermark fail-closed tripped for document: {reason}"
                )));
            }
            match guard.cache.as_ref() {
                Some(cached) if cached.session_id == expected_session_id => {
                    let elapsed = cached.anchored_at.elapsed();
                    if elapsed < self.cache_ttl
                        && cached.user_id == expected_user_id
                        && cached.username == expected_username
                    {
                        if let Ok(delta) = chrono::Duration::from_std(elapsed) {
                            let adjusted_utc = cached.server_time_utc + delta;
                            if adjusted_utc >= cached.session_expires_at
                                || now >= cached.session_expires_at
                            {
                                // Cached server access token has expired: evict & force refresh.
                                let _ = guard.cache.take();
                                guard.verified_documents.clear();
                                None
                            } else if adjusted_utc >= doc_summary.claim_expires_at
                                || now >= doc_summary.claim_expires_at
                            {
                                // Document capability claim has reached expiry according to either
                                // server-anchored UTC or local clock: evict per-doc attestation
                                // and force `/v1/auth/me` verification (or reject cleanly).
                                let _ = guard
                                    .verified_documents
                                    .remove(&doc_summary.document_session_id);
                                None
                            } else {
                                Some((
                                    cached.user_id.clone(),
                                    cached.username.clone(),
                                    cached.observed_client_ip.clone(),
                                    cached.server_time_utc,
                                    cached.session_expires_at,
                                    cached.anchored_at,
                                    adjusted_utc,
                                ))
                            }
                        } else {
                            let _ = guard.cache.take();
                            guard.verified_documents.clear();
                            None
                        }
                    } else {
                        let _ = guard.cache.take();
                        guard.verified_documents.clear();
                        None
                    }
                }
                Some(_) => {
                    // Evict any cached context belonging to a prior session immediately.
                    let _ = guard.cache.take();
                    guard.verified_documents.clear();
                    None
                }
                None => None,
            }
        };

        let Some((
            user_id,
            username,
            observed_client_ip,
            cached_server_time_utc,
            cached_session_expires_at,
            cached_anchored_at,
            adjusted_utc,
        )) = snapshot
        else {
            return Ok(None);
        };

        let verified_doc = self.verify_post_cache_document_session(
            state,
            doc_summary.document_session_id,
            expected_session_id,
            start_epoch,
            "session changed or purged while reading cached watermark context",
        )?;
        if let Err(err) = ensure_claim_not_expired(&verified_doc, adjusted_utc)
            .and_then(|()| ensure_claim_not_expired(&verified_doc, now))
        {
            let _ = lock_unpoisoned(&self.inner)
                .verified_documents
                .remove(&verified_doc.document_session_id);
            return Err(err);
        }

        // Record per-document verification attestation on the cache-hit path too so a
        // second document opened under the same verified session passes Rust plaintext gates.
        {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(reason) = guard
                .fail_closed_documents
                .get(&verified_doc.document_session_id)
            {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "watermark fail-closed tripped for document: {reason}"
                )));
            }
            if self.purge_epoch.load(Ordering::SeqCst) != start_epoch {
                let _ = guard.cache.take();
                guard.verified_documents.clear();
                return Err(DesktopError::SessionLocked(
                    "session changed or purged while recording cached watermark verification"
                        .to_owned(),
                ));
            }
            guard.verified_documents.insert(
                verified_doc.document_session_id,
                VerifiedDocumentWatermark {
                    session_id: expected_session_id,
                    claim_id: verified_doc.claim_id,
                    user_id: user_id.clone(),
                    username: username.clone(),
                    server_time_utc: cached_server_time_utc,
                    session_expires_at: cached_session_expires_at,
                    claim_expires_at: verified_doc.claim_expires_at,
                    anchored_at: cached_anchored_at,
                    purge_epoch: start_epoch,
                    server_verified: true,
                },
            );
        }

        // Final continuity check in case close/lock/logout/login swap raced immediately after insert.
        let final_doc_summary = match self.verify_post_cache_document_session(
            state,
            verified_doc.document_session_id,
            expected_session_id,
            start_epoch,
            "session purged or changed while finalizing cached watermark specification",
        ) {
            Ok(doc) => doc,
            Err(err) => {
                let _ = lock_unpoisoned(&self.inner)
                    .verified_documents
                    .remove(&verified_doc.document_session_id);
                return Err(err);
            }
        };
        let final_now = state.now();
        if let Err(err) = ensure_claim_not_expired(&final_doc_summary, adjusted_utc)
            .and_then(|()| ensure_claim_not_expired(&final_doc_summary, final_now))
        {
            let _ = lock_unpoisoned(&self.inner)
                .verified_documents
                .remove(&verified_doc.document_session_id);
            return Err(err);
        }

        let client_ip = observed_client_ip
            .clone()
            .unwrap_or_else(|| UNAVAILABLE_CLIENT_IP_LABEL.to_owned());

        Ok(Some(assemble_spec(
            &final_doc_summary,
            expected_session_id,
            user_id,
            username,
            client_ip,
            observed_client_ip,
            adjusted_utc,
            true,
        )))
    }

    /// Pre-verifies `#44` watermark attestation for an incoming capability claim (for example
    /// during `reload_document_session` or `force_overwrite_document_session`) STRICTLY BEFORE
    /// mutating `ActiveDocumentSession` or `verified_documents` (`H-3` / `M-3`).
    ///
    /// If `/v1/auth/me` fails transiently or rejects an escalated mandatory watermark, this
    /// returns `Err` cleanly pre-commit so the user's open dirty session and worker remain intact.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn prepare_document_watermark_spec_for_claim(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        candidate: &CandidateWatermarkClaim,
        force_refresh: bool,
    ) -> Result<PreparedDocumentWatermark, DesktopError> {
        let start_epoch = self.purge_epoch.load(Ordering::SeqCst);
        let (expected_session_id, mut candidate_doc) =
            state.document_session_summary(document_session_id)?;
        let (expected_user_id, expected_username) =
            state.authenticated_session_identity(expected_session_id)?;

        if let Some(reason) = self.fail_closed_reason(document_session_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        candidate_doc.claim_id = candidate.claim_id;
        candidate_doc.access_mode = candidate.access_mode;
        candidate_doc.watermark_required = candidate.watermark_required;
        candidate_doc
            .watermark_label
            .clone_from(&candidate.watermark_label);
        candidate_doc.claim_expires_at = candidate.claim_expires_at;

        if !force_refresh {
            let now = state.now();
            let cached_snap = {
                let guard = lock_unpoisoned(&self.inner);
                if let Some(reason) = guard.fail_closed_documents.get(&document_session_id) {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "watermark fail-closed tripped for document: {reason}"
                    )));
                }
                match guard.cache.as_ref() {
                    Some(cached)
                        if cached.session_id == expected_session_id
                            && cached.anchored_at.elapsed() < self.cache_ttl
                            && cached.user_id == expected_user_id
                            && cached.username == expected_username =>
                    {
                        let elapsed = cached.anchored_at.elapsed();
                        chrono::Duration::from_std(elapsed).ok().and_then(|delta| {
                            let adjusted_utc = cached.server_time_utc + delta;
                            if adjusted_utc >= cached.session_expires_at
                                || now >= cached.session_expires_at
                                || adjusted_utc >= candidate.claim_expires_at
                                || now >= candidate.claim_expires_at
                            {
                                None
                            } else {
                                Some((
                                    cached.user_id.clone(),
                                    cached.username.clone(),
                                    cached.observed_client_ip.clone(),
                                    cached.server_time_utc,
                                    cached.session_expires_at,
                                    cached.anchored_at,
                                    adjusted_utc,
                                ))
                            }
                        })
                    }
                    _ => None,
                }
            };
            if let Some((
                user_id,
                username,
                observed_client_ip,
                server_time_utc,
                session_expires_at,
                anchored_at,
                adjusted_utc,
            )) = cached_snap
            {
                let _ = self.verify_post_cache_document_session(
                    state,
                    document_session_id,
                    expected_session_id,
                    start_epoch,
                    "session changed or purged while preparing cached watermark attestation",
                )?;
                ensure_claim_not_expired(&candidate_doc, adjusted_utc)?;
                ensure_claim_not_expired(&candidate_doc, now)?;
                let client_ip = observed_client_ip
                    .clone()
                    .unwrap_or_else(|| UNAVAILABLE_CLIENT_IP_LABEL.to_owned());
                let spec = assemble_spec(
                    &candidate_doc,
                    expected_session_id,
                    user_id.clone(),
                    username.clone(),
                    client_ip,
                    observed_client_ip.clone(),
                    adjusted_utc,
                    true,
                );
                return Ok(PreparedDocumentWatermark {
                    document_session_id,
                    expected_session_id,
                    expected_claim_id: candidate.claim_id,
                    start_epoch,
                    spec,
                    attestation: Some(PreparedWatermarkAttestation {
                        cache: CachedWatermarkContext {
                            session_id: expected_session_id,
                            user_id: user_id.clone(),
                            username: username.clone(),
                            observed_client_ip,
                            server_time_utc,
                            session_expires_at,
                            anchored_at,
                        },
                        verified: VerifiedDocumentWatermark {
                            session_id: expected_session_id,
                            claim_id: candidate.claim_id,
                            user_id,
                            username,
                            server_time_utc,
                            session_expires_at,
                            claim_expires_at: candidate.claim_expires_at,
                            anchored_at,
                            purge_epoch: start_epoch,
                            server_verified: true,
                        },
                    }),
                });
            }
        }

        match state.fetch_server_session_profile().await {
            Ok((fetched_session_id, profile)) => {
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
                let _ = self.verify_post_cache_document_session(
                    state,
                    document_session_id,
                    expected_session_id,
                    start_epoch,
                    "session changed while building watermark specification",
                )?;
                let observed_client_ip =
                    normalize_observed_ip(profile.observed_client_ip.as_deref());
                let client_ip = observed_client_ip
                    .clone()
                    .unwrap_or_else(|| UNAVAILABLE_CLIENT_IP_LABEL.to_owned());
                let anchored_at = Instant::now();

                let Some(server_time_utc) = profile.server_time_utc else {
                    if candidate.watermark_required {
                        self.purge();
                        return Err(DesktopError::SecurityPolicyViolation(
                            "server did not provide authoritative server_time_utc for required watermark"
                                .to_owned(),
                        ));
                    }
                    if let Some(reason) = self.fail_closed_reason(document_session_id) {
                        return Err(DesktopError::SecurityPolicyViolation(format!(
                            "watermark fail-closed tripped for document: {reason}"
                        )));
                    }
                    if self.purge_epoch.load(Ordering::SeqCst) != start_epoch {
                        self.purge();
                        return Err(DesktopError::SessionLocked(
                            "session purged while building watermark specification".to_owned(),
                        ));
                    }
                    let fallback_utc = state.now();
                    ensure_claim_not_expired(&candidate_doc, fallback_utc)?;
                    let spec = assemble_spec(
                        &candidate_doc,
                        expected_session_id,
                        profile.user_id,
                        profile.username,
                        client_ip,
                        observed_client_ip,
                        fallback_utc,
                        false,
                    );
                    return Ok(PreparedDocumentWatermark {
                        document_session_id,
                        expected_session_id,
                        expected_claim_id: candidate.claim_id,
                        start_epoch,
                        spec,
                        attestation: None,
                    });
                };

                if server_time_utc >= profile.expires_at {
                    self.purge();
                    return Err(DesktopError::NotAuthenticated(
                        "authenticated server session has expired".to_owned(),
                    ));
                }
                ensure_claim_not_expired(&candidate_doc, server_time_utc)?;

                let spec = assemble_spec(
                    &candidate_doc,
                    expected_session_id,
                    profile.user_id.clone(),
                    profile.username.clone(),
                    client_ip,
                    observed_client_ip.clone(),
                    server_time_utc,
                    true,
                );
                Ok(PreparedDocumentWatermark {
                    document_session_id,
                    expected_session_id,
                    expected_claim_id: candidate.claim_id,
                    start_epoch,
                    spec,
                    attestation: Some(PreparedWatermarkAttestation {
                        cache: CachedWatermarkContext {
                            session_id: expected_session_id,
                            user_id: profile.user_id.clone(),
                            username: profile.username.clone(),
                            observed_client_ip,
                            server_time_utc,
                            session_expires_at: profile.expires_at,
                            anchored_at,
                        },
                        verified: VerifiedDocumentWatermark {
                            session_id: expected_session_id,
                            claim_id: candidate.claim_id,
                            user_id: profile.user_id,
                            username: profile.username,
                            server_time_utc,
                            session_expires_at: profile.expires_at,
                            claim_expires_at: candidate.claim_expires_at,
                            anchored_at,
                            purge_epoch: start_epoch,
                            server_verified: true,
                        },
                    }),
                })
            }
            Err(err) => {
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
                if candidate.watermark_required
                    || matches!(err, DesktopError::DocumentSessionNotFound(_))
                {
                    return Err(err);
                }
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
                let _ = self.verify_post_cache_document_session(
                    state,
                    document_session_id,
                    expected_session_id,
                    start_epoch,
                    "session changed or purged during watermark check",
                )?;
                let (user_id, username) =
                    match state.authenticated_session_identity(expected_session_id) {
                        Ok(identity) => identity,
                        Err(auth_err) => {
                            self.purge();
                            return Err(auth_err);
                        }
                    };
                let fallback_utc = state.now();
                ensure_claim_not_expired(&candidate_doc, fallback_utc)?;
                if let Some(reason) = self.fail_closed_reason(document_session_id) {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "watermark fail-closed tripped for document: {reason}"
                    )));
                }
                let spec = assemble_spec(
                    &candidate_doc,
                    expected_session_id,
                    user_id,
                    username,
                    UNAVAILABLE_CLIENT_IP_LABEL.to_owned(),
                    None,
                    fallback_utc,
                    false,
                );
                Ok(PreparedDocumentWatermark {
                    document_session_id,
                    expected_session_id,
                    expected_claim_id: candidate.claim_id,
                    start_epoch,
                    spec,
                    attestation: None,
                })
            }
        }
    }

    /// Synchronously commits a pre-verified [`PreparedDocumentWatermark`] into `WatermarkState`
    /// immediately after `ActiveDocumentSession` has committed the matching `claim_id`.
    pub(crate) fn commit_prepared_document_watermark(
        &self,
        state: &DesktopAppState,
        prepared: PreparedDocumentWatermark,
    ) -> Result<WatermarkSpecDto, DesktopError> {
        let verified_doc = self.verify_post_cache_document_session(
            state,
            prepared.document_session_id,
            prepared.expected_session_id,
            prepared.start_epoch,
            "session purged or changed while committing prepared watermark attestation",
        )?;
        if verified_doc.claim_id != prepared.expected_claim_id {
            return Err(DesktopError::SecurityPolicyViolation(
                "document capability claim changed before watermark attestation committed"
                    .to_owned(),
            ));
        }

        if let Some(attestation) = prepared.attestation {
            {
                let mut guard = lock_unpoisoned(&self.inner);
                if let Some(reason) = guard
                    .fail_closed_documents
                    .get(&prepared.document_session_id)
                {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "watermark fail-closed tripped for document: {reason}"
                    )));
                }
                if self.purge_epoch.load(Ordering::SeqCst) != prepared.start_epoch {
                    let _ = guard.cache.take();
                    guard.verified_documents.clear();
                    return Err(DesktopError::SessionLocked(
                        "session purged while committing prepared watermark attestation".to_owned(),
                    ));
                }
                guard.cache = Some(attestation.cache);
                guard
                    .verified_documents
                    .insert(prepared.document_session_id, attestation.verified);
            }
            if let Err(err) = self.verify_post_cache_document_session(
                state,
                prepared.document_session_id,
                prepared.expected_session_id,
                prepared.start_epoch,
                "session purged or changed while finalizing watermark specification",
            ) {
                let _ = lock_unpoisoned(&self.inner)
                    .verified_documents
                    .remove(&prepared.document_session_id);
                return Err(err);
            }
        } else if let Some(reason) = self.fail_closed_reason(prepared.document_session_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }

        Ok(prepared.spec)
    }
}

/// Incoming capability-claim parameters used to pre-verify `#44` watermark attestation
/// strictly before committing an in-place reload or force-overwrite into `ActiveDocumentSession`.
#[derive(Debug, Clone)]
pub(crate) struct CandidateWatermarkClaim {
    pub(crate) claim_id: Uuid,
    pub(crate) access_mode: CapabilityAccessMode,
    pub(crate) watermark_required: bool,
    pub(crate) watermark_label: Option<String>,
    pub(crate) claim_expires_at: DateTime<Utc>,
}

struct PreparedWatermarkAttestation {
    cache: CachedWatermarkContext,
    verified: VerifiedDocumentWatermark,
}

/// Pre-verified `#44` watermark specification and attestation awaiting synchronous commit after
/// `ActiveDocumentSession` commits the matching `claim_id`.
pub(crate) struct PreparedDocumentWatermark {
    document_session_id: Uuid,
    expected_session_id: Uuid,
    expected_claim_id: Uuid,
    start_epoch: u64,
    spec: WatermarkSpecDto,
    attestation: Option<PreparedWatermarkAttestation>,
}

/// Latches a document session into fail-closed watermark state in Rust after a runtime
/// DOM tamper / overlay failure is detected by the `WebView`, preventing any subsequent
/// plaintext fetches or edits for that document until reopened.
pub fn report_watermark_fail_closed_inner(
    state: &DesktopAppState,
    watermark_state: &WatermarkState,
    request: &ReportWatermarkFailClosedRequest,
) -> Result<(), DesktopError> {
    let _ = state.document_session_summary(request.document_session_id)?;
    watermark_state.mark_document_fail_closed(request.document_session_id, request.reason.clone());
    tracing::warn!(
        document_session_id = %request.document_session_id,
        "latched document into fail-closed watermark state after runtime failure report"
    );
    Ok(())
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

/// Latches an active document session into fail-closed watermark state (`report_watermark_fail_closed`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn report_watermark_fail_closed(
    state: State<'_, Arc<DesktopAppState>>,
    watermark_state: State<'_, Arc<WatermarkState>>,
    request: ReportWatermarkFailClosedRequest,
) -> Result<(), DesktopError> {
    report_watermark_fail_closed_inner(&state, &watermark_state, &request)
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

fn sanitize_fail_closed_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "runtime_watermark_fail_closed".to_owned();
    }
    trimmed.chars().take(256).collect()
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
        let doc_id = Uuid::new_v4();

        {
            let mut guard = lock_unpoisoned(&watermark_state.inner);
            let now = Utc::now();
            guard.cache = Some(CachedWatermarkContext {
                session_id: Uuid::new_v4(),
                user_id: "usr_test".to_owned(),
                username: "alice@veil.test".to_owned(),
                observed_client_ip: Some("198.51.100.7".to_owned()),
                server_time_utc: now,
                session_expires_at: now + chrono::Duration::seconds(3600),
                anchored_at: Instant::now(),
            });
            guard
                .fail_closed_documents
                .insert(doc_id, "tamper_detected".to_owned());
        }
        assert!(watermark_state.has_cached_context());
        assert!(watermark_state.is_document_fail_closed(doc_id));

        let _ = registry.on_file_close();
        assert!(!watermark_state.has_cached_context());
        assert!(!watermark_state.is_document_fail_closed(doc_id));
    }
}
