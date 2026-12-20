//! End-to-end HTTP integration tests for Phase 1 Stories #19 and #22:
//! - Full create -> ephemeral exchange -> retrieve (with offline Ed25519
//!   `SignedCapabilityClaim` verification and real client-side X25519/AEAD unwrap)
//!   -> share -> rotate -> revoke lifecycle
//! - Mandatory 7-step policy enforcement proving `wrapped_key_envelopes` is
//!   NEVER queried on any denial (role revocation, explicit ABAC Deny, IP CIDR,
//!   UTC time window, device trust posture, revoked/unowned device, missing/stale TOTP)
//! - Key-version monotonicity & rollback rejection on rotation
//! - Tamper-evident SHA-256 hash-chained audit log recording every allow & deny
//!   decision with zero secret/ciphertext/nonce leakage
//! - `OpenAPI` 3.1 contract synchronization against `build_router` (`API_ROUTES`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeZone as _, Utc};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_core::crypto::{
    CipherSuite, ClientKeyPair, EnvelopeScope, KEY_ENVELOPE_VERSION, KeyWrapAlgorithm,
    MemoryLockPolicy, NONCE_LEN, PayloadKey, SecretBuffer, TAG_LEN, WorkspaceWrappedDek,
    WrapOptions, WrappedKeyEnvelope, WrappedWorkspaceKeyLink, X25519PublicKey, decrypt_bytes,
    encrypt_bytes, generate_symmetric_key, resolve_workspace_key_version, unwrap_key,
    wrap_key_with_options,
};
use veil_core::storage::BlobId;
use veil_core::{
    DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
};
use veil_server::{
    API_ROUTES, AccessMode, AppState, Argon2Config, AuditStore as _, BOOTSTRAP_TOKEN_HEADER,
    CapabilityPublicKeyResponse, CapabilityVerifyingKey, Clock as _, DevicePublicKeyRecord,
    DeviceRevocationResult, DeviceTrustPosture, EpochWrapPosture, ExchangeSessionManager,
    ExchangeSessionStore, HardwareIsolationPosture, InMemoryAuditStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, IpCidr, KeyRotationResult, KeyVaultStore,
    OpaqueResourceRecord, PolicyStore as _, STEP_UP_HEADER, SecretBytes32, SecretString,
    ServerConfig, ServerError, SignedCapabilityClaim, TestClock, UserKeyRevocationResult,
    WkekEpochStatus, WorkspaceRole, WorkspaceRoleAssignment, WorkspaceWkekEpochState,
    WorkspaceWrappedDekRecord, WrappedKeyEnvelopeRecord, build_router, verify_audit_chain,
};

/// Spy wrapper around [`InMemoryKeyVaultStore`] that counts every invocation of
/// `list_wrapped_envelopes` to prove the policy engine runs BEFORE persistence
/// queries for wrapped keys.
#[derive(Debug)]
struct SpyKeyVaultStore {
    inner: InMemoryKeyVaultStore,
    list_envelopes_calls: AtomicUsize,
    unfiltered_list_envelopes_calls: AtomicUsize,
    epoch_posture_queries: AtomicUsize,
    epoch_recipient_queries: AtomicUsize,
    queried_posture_versions: Mutex<Vec<u32>>,
    queried_recipient_versions: Mutex<Vec<u32>>,
    workspace_wrapped_dek_reads: AtomicUsize,
}

impl SpyKeyVaultStore {
    fn new() -> Self {
        Self {
            inner: InMemoryKeyVaultStore::new(),
            list_envelopes_calls: AtomicUsize::new(0),
            unfiltered_list_envelopes_calls: AtomicUsize::new(0),
            epoch_posture_queries: AtomicUsize::new(0),
            epoch_recipient_queries: AtomicUsize::new(0),
            queried_posture_versions: Mutex::new(Vec::new()),
            queried_recipient_versions: Mutex::new(Vec::new()),
            workspace_wrapped_dek_reads: AtomicUsize::new(0),
        }
    }

    fn list_envelopes_count(&self) -> usize {
        self.list_envelopes_calls.load(Ordering::SeqCst)
    }

    fn unfiltered_list_envelopes_count(&self) -> usize {
        self.unfiltered_list_envelopes_calls.load(Ordering::SeqCst)
    }

    fn epoch_posture_queries_count(&self) -> usize {
        self.epoch_posture_queries.load(Ordering::SeqCst)
    }

    fn epoch_recipient_queries_count(&self) -> usize {
        self.epoch_recipient_queries.load(Ordering::SeqCst)
    }

    fn queried_posture_versions(&self) -> Vec<u32> {
        self.queried_posture_versions.lock().unwrap().clone()
    }

    fn queried_recipient_versions(&self) -> Vec<u32> {
        self.queried_recipient_versions.lock().unwrap().clone()
    }

    fn workspace_wrapped_dek_reads_count(&self) -> usize {
        self.workspace_wrapped_dek_reads.load(Ordering::SeqCst)
    }

    fn reset_list_envelopes_count(&self) {
        self.list_envelopes_calls.store(0, Ordering::SeqCst);
        self.unfiltered_list_envelopes_calls
            .store(0, Ordering::SeqCst);
        self.epoch_posture_queries.store(0, Ordering::SeqCst);
        self.epoch_recipient_queries.store(0, Ordering::SeqCst);
        self.queried_posture_versions.lock().unwrap().clear();
        self.queried_recipient_versions.lock().unwrap().clear();
        self.workspace_wrapped_dek_reads.store(0, Ordering::SeqCst);
    }
}

#[async_trait]
impl KeyVaultStore for SpyKeyVaultStore {
    fn as_in_memory_key_vault_store(&self) -> Option<&InMemoryKeyVaultStore> {
        Some(&self.inner)
    }

    async fn register_device_key(
        &self,
        record: DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        self.inner.register_device_key(record).await
    }

    async fn find_device_key(
        &self,
        device_id: &DeviceId,
    ) -> Result<Option<DevicePublicKeyRecord>, ServerError> {
        self.inner.find_device_key(device_id).await
    }

    async fn list_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<DevicePublicKeyRecord>, ServerError> {
        self.inner.list_user_devices(user_id).await
    }

    async fn list_user_devices_paginated(
        &self,
        user_id: &UserId,
        active_only: bool,
        limit: u32,
        offset: u64,
    ) -> Result<veil_server::DeviceListPage, ServerError> {
        self.inner
            .list_user_devices_paginated(user_id, active_only, limit, offset)
            .await
    }

    async fn summarize_user_active_dpop_devices(
        &self,
        user_id: &UserId,
    ) -> Result<veil_server::AccountDpopDeviceSummary, ServerError> {
        self.inner.summarize_user_active_dpop_devices(user_id).await
    }

    async fn update_device_trust_posture(
        &self,
        device_id: &DeviceId,
        trust_posture: DeviceTrustPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        self.inner
            .update_device_trust_posture(device_id, trust_posture)
            .await
    }

    async fn update_device_hardware_isolation_posture(
        &self,
        device_id: &DeviceId,
        hardware_isolation_posture: HardwareIsolationPosture,
    ) -> Result<DevicePublicKeyRecord, ServerError> {
        self.inner
            .update_device_hardware_isolation_posture(device_id, hardware_isolation_posture)
            .await
    }

    async fn revoke_device_key(
        &self,
        device_id: &DeviceId,
        now: DateTime<Utc>,
    ) -> Result<DeviceRevocationResult, ServerError> {
        self.inner.revoke_device_key(device_id, now).await
    }

    async fn create_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        self.inner.create_opaque_resource(resource).await
    }

    async fn find_opaque_resource(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Result<Option<OpaqueResourceRecord>, ServerError> {
        self.inner
            .find_opaque_resource(workspace_id, resource_id)
            .await
    }

    async fn update_opaque_resource(
        &self,
        resource: OpaqueResourceRecord,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        self.inner.update_opaque_resource(resource).await
    }

    async fn store_wrapped_envelope(
        &self,
        envelope: WrappedKeyEnvelopeRecord,
    ) -> Result<WrappedKeyEnvelopeRecord, ServerError> {
        self.inner.store_wrapped_envelope(envelope).await
    }

    async fn rotate_resource_keys(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        self.inner
            .rotate_resource_keys(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                new_envelopes,
                strict_pq,
                now,
            )
            .await
    }

    async fn list_wrapped_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        active_only: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        self.list_envelopes_calls.fetch_add(1, Ordering::SeqCst);
        self.unfiltered_list_envelopes_calls
            .fetch_add(1, Ordering::SeqCst);
        self.inner
            .list_wrapped_envelopes(workspace_id, resource_id, recipient_user_id, active_only)
            .await
    }

    async fn list_active_envelopes_for_device_version(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: &UserId,
        recipient_device_id: &DeviceId,
        key_version: u32,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        self.list_envelopes_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .list_active_envelopes_for_device_version(
                workspace_id,
                resource_id,
                recipient_user_id,
                recipient_device_id,
                key_version,
            )
            .await
    }

    async fn summarize_envelope_epoch_posture(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<EpochWrapPosture, ServerError> {
        self.epoch_posture_queries.fetch_add(1, Ordering::SeqCst);
        self.queried_posture_versions
            .lock()
            .unwrap()
            .push(key_version);
        self.inner
            .summarize_envelope_epoch_posture(workspace_id, resource_id, key_version)
            .await
    }

    async fn list_active_epoch_recipient_user_ids(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: u32,
    ) -> Result<Vec<UserId>, ServerError> {
        self.epoch_recipient_queries.fetch_add(1, Ordering::SeqCst);
        self.queried_recipient_versions
            .lock()
            .unwrap()
            .push(key_version);
        self.inner
            .list_active_epoch_recipient_user_ids(workspace_id, resource_id, key_version)
            .await
    }

    async fn list_active_envelope_resources_for_user(
        &self,
        workspace_id: &WorkspaceId,
        recipient_user_id: &UserId,
    ) -> Result<Vec<ResourceId>, ServerError> {
        self.inner
            .list_active_envelope_resources_for_user(workspace_id, recipient_user_id)
            .await
    }

    async fn create_resource_with_envelopes(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
    ) -> Result<(OpaqueResourceRecord, Vec<WrappedKeyEnvelopeRecord>), ServerError> {
        self.inner
            .create_resource_with_envelopes(resource, envelopes)
            .await
    }

    async fn store_wrapped_envelopes_batch(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        enforce_stale_wkek: bool,
    ) -> Result<Vec<WrappedKeyEnvelopeRecord>, ServerError> {
        self.inner
            .store_wrapped_envelopes_batch(workspace_id, resource_id, envelopes, enforce_stale_wkek)
            .await
    }

    async fn revoke_resource_envelopes(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        recipient_user_id: Option<&UserId>,
        recipient_device_id: Option<&DeviceId>,
        key_version: Option<u32>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        self.inner
            .revoke_resource_envelopes(
                workspace_id,
                resource_id,
                recipient_user_id,
                recipient_device_id,
                key_version,
                now,
            )
            .await
    }

    async fn revoke_user_envelopes_in_scope(
        &self,
        user_id: &UserId,
        workspace_id: &WorkspaceId,
        resource_id: Option<&ResourceId>,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        self.inner
            .revoke_user_envelopes_in_scope(user_id, workspace_id, resource_id, now)
            .await
    }

    async fn revoke_all_user_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<UserKeyRevocationResult, ServerError> {
        self.inner.revoke_all_user_keys(user_id, now).await
    }

    async fn revoke_account_and_all_keys(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<veil_server::AccountRevocationResult, ServerError> {
        self.inner.revoke_account_and_all_keys(user_id, now).await
    }

    async fn find_workspace_current_wk_version(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<u32>, ServerError> {
        self.inner
            .find_workspace_current_wk_version(workspace_id)
            .await
    }

    async fn find_workspace_wkek_epoch_state(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<WorkspaceWkekEpochState>, ServerError> {
        self.inner
            .find_workspace_wkek_epoch_state(workspace_id)
            .await
    }

    async fn create_resource_with_workspace_wrapped_dek(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        self.inner
            .create_resource_with_workspace_wrapped_dek(
                resource,
                wrapped_dek,
                require_pq_hybrid_wkek,
                enforce_stale_wkek,
            )
            .await
    }

    async fn rotate_resource_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        self.inner
            .rotate_resource_workspace_wrapped_dek(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                require_existing_team_pool,
                require_pq_hybrid_wkek,
                enforce_stale_wkek,
                new_wrapped_dek,
                now,
            )
            .await
    }

    async fn find_active_workspace_wrapped_dek(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        key_version: Option<u32>,
    ) -> Result<Option<WorkspaceWrappedDekRecord>, ServerError> {
        self.workspace_wrapped_dek_reads
            .fetch_add(1, Ordering::SeqCst);
        self.inner
            .find_active_workspace_wrapped_dek(workspace_id, resource_id, key_version)
            .await
    }

    async fn list_workspace_wrapped_deks(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        active_only: bool,
    ) -> Result<Vec<WorkspaceWrappedDekRecord>, ServerError> {
        self.workspace_wrapped_dek_reads
            .fetch_add(1, Ordering::SeqCst);
        self.inner
            .list_workspace_wrapped_deks(workspace_id, resource_id, active_only)
            .await
    }

    async fn find_account_root_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<veil_server::AccountRootIdentityRecord>, ServerError> {
        self.inner.find_account_root_identity(user_id).await
    }

    async fn register_account_root_identity(
        &self,
        req: veil_server::RegisterAccountRootRequest,
    ) -> Result<veil_server::RegisterAccountRootResult, ServerError> {
        self.inner.register_account_root_identity(req).await
    }

    async fn append_device_roster_statement(
        &self,
        req: veil_server::AppendDeviceRosterRequest,
    ) -> Result<veil_server::AppendDeviceRosterResult, ServerError> {
        self.inner.append_device_roster_statement(req).await
    }

    async fn reset_account_root_identity(
        &self,
        req: veil_server::ResetAccountRootRequest,
    ) -> Result<veil_server::ResetAccountRootResult, ServerError> {
        self.inner.reset_account_root_identity(req).await
    }

    async fn list_device_roster_statements(
        &self,
        user_id: &UserId,
        root_generation: Option<u64>,
        since_roster_seq: Option<u64>,
    ) -> Result<Vec<veil_server::DeviceRosterStatementRecord>, ServerError> {
        self.inner
            .list_device_roster_statements(user_id, root_generation, since_roster_seq)
            .await
    }

    async fn find_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        wk_version: Option<u32>,
    ) -> Result<Option<veil_server::WkekEpochCommitmentRecord>, ServerError> {
        self.inner
            .find_wkek_epoch_commitment(workspace_id, wk_version)
            .await
    }

    async fn store_wkek_epoch_commitment(
        &self,
        workspace_id: &WorkspaceId,
        submission: veil_server::WkekCommitmentSubmission,
    ) -> Result<veil_server::WkekEpochCommitmentRecord, ServerError> {
        self.inner
            .store_wkek_epoch_commitment(workspace_id, submission)
            .await
    }

    async fn create_resource_with_envelopes_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        commitment: Option<veil_server::WkekCommitmentSubmission>,
        require_signed_rosters: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<veil_server::WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.inner
            .create_resource_with_envelopes_and_commitment(
                resource,
                envelopes,
                commitment,
                require_signed_rosters,
            )
            .await
    }

    async fn rotate_resource_keys_with_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        commitment: Option<veil_server::WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        now: DateTime<Utc>,
    ) -> Result<
        (
            KeyRotationResult,
            Option<veil_server::WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.inner
            .rotate_resource_keys_with_commitment(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                new_envelopes,
                strict_pq,
                commitment,
                require_signed_rosters,
                now,
            )
            .await
    }

    async fn create_resource_with_workspace_wrapped_dek_and_commitment(
        &self,
        resource: OpaqueResourceRecord,
        wrapped_dek: WorkspaceWrappedDekRecord,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        blob_commitment: Option<veil_server::keys::BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<(OpaqueResourceRecord, WorkspaceWrappedDekRecord), ServerError> {
        self.inner
            .create_resource_with_workspace_wrapped_dek_and_commitment(
                resource,
                wrapped_dek,
                require_pq_hybrid_wkek,
                enforce_stale_wkek,
                blob_commitment,
                require_blob_commitments,
            )
            .await
    }

    #[allow(clippy::fn_params_excessive_bools)]
    async fn rotate_resource_workspace_wrapped_dek_and_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        require_existing_team_pool: bool,
        require_pq_hybrid_wkek: bool,
        enforce_stale_wkek: bool,
        new_wrapped_dek: WorkspaceWrappedDekRecord,
        blob_commitment: Option<veil_server::keys::BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<KeyRotationResult, ServerError> {
        self.inner
            .rotate_resource_workspace_wrapped_dek_and_commitment(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                require_existing_team_pool,
                require_pq_hybrid_wkek,
                enforce_stale_wkek,
                new_wrapped_dek,
                blob_commitment,
                require_blob_commitments,
                now,
            )
            .await
    }

    async fn create_resource_with_envelopes_and_blob_commitment(
        &self,
        resource: OpaqueResourceRecord,
        envelopes: Vec<WrappedKeyEnvelopeRecord>,
        wkek_commitment: Option<veil_server::WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<veil_server::keys::BlobCommitmentSubmission>,
        require_blob_commitments: bool,
    ) -> Result<
        (
            OpaqueResourceRecord,
            Vec<WrappedKeyEnvelopeRecord>,
            Option<veil_server::WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.inner
            .create_resource_with_envelopes_and_blob_commitment(
                resource,
                envelopes,
                wkek_commitment,
                require_signed_rosters,
                blob_commitment,
                require_blob_commitments,
            )
            .await
    }

    async fn rotate_resource_keys_with_blob_commitment(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        new_blob_id: BlobId,
        new_key_version: u32,
        expected_current_key_version: Option<u32>,
        new_envelopes: Vec<WrappedKeyEnvelopeRecord>,
        strict_pq: bool,
        wkek_commitment: Option<veil_server::WkekCommitmentSubmission>,
        require_signed_rosters: bool,
        blob_commitment: Option<veil_server::keys::BlobCommitmentSubmission>,
        require_blob_commitments: bool,
        now: DateTime<Utc>,
    ) -> Result<
        (
            KeyRotationResult,
            Option<veil_server::WkekEpochCommitmentRecord>,
        ),
        ServerError,
    > {
        self.inner
            .rotate_resource_keys_with_blob_commitment(
                workspace_id,
                resource_id,
                new_blob_id,
                new_key_version,
                expected_current_key_version,
                new_envelopes,
                strict_pq,
                wkek_commitment,
                require_signed_rosters,
                blob_commitment,
                require_blob_commitments,
                now,
            )
            .await
    }

    async fn commit_resource_blob(
        &self,
        input: veil_server::keys::CommitResourceBlobInput,
    ) -> Result<OpaqueResourceRecord, ServerError> {
        self.inner.commit_resource_blob(input).await
    }

    async fn acquire_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        holder_user_id: &UserId,
        holder_device_id: &DeviceId,
        holder_session_id: uuid::Uuid,
        ttl_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<veil_server::AcquireEditLeaseResult, ServerError> {
        self.inner
            .acquire_edit_lease(
                workspace_id,
                resource_id,
                holder_user_id,
                holder_device_id,
                holder_session_id,
                ttl_secs,
                now,
            )
            .await
    }

    async fn release_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        caller_user_id: &UserId,
        caller_device_id: &DeviceId,
        caller_session_id: uuid::Uuid,
        force: bool,
        step_up_assertion_id: Option<uuid::Uuid>,
        now: DateTime<Utc>,
    ) -> Result<veil_server::ReleaseEditLeaseResult, ServerError> {
        self.inner
            .release_edit_lease(
                workspace_id,
                resource_id,
                caller_user_id,
                caller_device_id,
                caller_session_id,
                force,
                step_up_assertion_id,
                now,
            )
            .await
    }

    async fn get_edit_lease(
        &self,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        now: DateTime<Utc>,
    ) -> Result<Option<veil_server::EditLeaseView>, ServerError> {
        self.inner
            .get_edit_lease(workspace_id, resource_id, now)
            .await
    }

    async fn list_workspace_edit_leases(
        &self,
        workspace_id: &WorkspaceId,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<veil_server::WorkspaceEditLeaseList, ServerError> {
        self.inner
            .list_workspace_edit_leases(workspace_id, limit, now)
            .await
    }
}

struct Actor {
    user_id: String,
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct KeyDistTestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    policy_store: Arc<InMemoryPolicyStore>,
    key_vault: Arc<SpyKeyVaultStore>,
    audit_store: Arc<InMemoryAuditStore>,
    bootstrap_token: String,
    _handle: tokio::task::JoinHandle<()>,
}

impl KeyDistTestServer {
    async fn spawn(behind_tls_proxy: bool) -> Self {
        Self::spawn_with_exchange_capacity(behind_tls_proxy, None).await
    }

    async fn spawn_with_pq_policy(behind_tls_proxy: bool, require_pq_hybrid_kem: bool) -> Self {
        Self::spawn_with_full_options(behind_tls_proxy, None, None, require_pq_hybrid_kem, true)
            .await
    }

    async fn spawn_with_stale_wkek_policy(
        enforce_stale_wkek: bool,
        require_pq_hybrid_kem: bool,
    ) -> Self {
        Self::spawn_with_full_options(false, None, None, require_pq_hybrid_kem, enforce_stale_wkek)
            .await
    }

    async fn spawn_with_exchange_capacity(
        behind_tls_proxy: bool,
        max_exchange_sessions: Option<usize>,
    ) -> Self {
        Self::spawn_with_full_options(behind_tls_proxy, max_exchange_sessions, None, false, true)
            .await
    }

    async fn spawn_with_trusted_proxies(
        behind_tls_proxy: bool,
        trusted_proxy_cidrs: Vec<IpCidr>,
    ) -> Self {
        Self::spawn_with_full_options(
            behind_tls_proxy,
            None,
            Some(trusted_proxy_cidrs),
            false,
            true,
        )
        .await
    }

    async fn spawn_with_full_options(
        behind_tls_proxy: bool,
        max_exchange_sessions: Option<usize>,
        trusted_proxy_cidrs: Option<Vec<IpCidr>>,
        require_pq_hybrid_kem: bool,
        enforce_stale_wkek_on_revocation: bool,
    ) -> Self {
        // 2026-06-03 14:00:00 UTC is a Wednesday during business hours.
        let initial_time = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).single().unwrap();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(SpyKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let exchange_sessions: Arc<dyn ExchangeSessionStore> = match max_exchange_sessions {
            Some(cap) => Arc::new(ExchangeSessionManager::with_max_sessions(cap)),
            None => Arc::new(ExchangeSessionManager::new()),
        };
        let bootstrap_token = "veil_key_dist_bootstrap_secret_2026".to_owned();

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "2d".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x2d; 32]);
        config.using_dev_totp_key = false;
        config.capability_signing_key = Some(SecretBytes32::new([0x77; 32]));
        config.capability_claim_ttl_secs = 300;
        config.exchange_session_ttl_secs = 60;
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.admin_bootstrap_token = Some(SecretString::new(bootstrap_token.clone()));
        config.behind_tls_proxy = behind_tls_proxy;
        config.require_pq_hybrid_kem = require_pq_hybrid_kem;
        config.enforce_stale_wkek_on_revocation = enforce_stale_wkek_on_revocation;
        if let Some(cidrs) = trusted_proxy_cidrs {
            config.trusted_proxy_cidrs = cidrs;
        }

        let state = AppState::with_all_stores(
            Arc::new(config),
            identity_store,
            Arc::clone(&policy_store) as Arc<dyn veil_server::PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&audit_store) as Arc<dyn veil_server::AuditStore>,
            exchange_sessions,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let router = build_router(state);

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        Self {
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            policy_store,
            key_vault,
            audit_store,
            bootstrap_token,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn generate_totp(&self, secret_base32: &str) -> String {
        let secret = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret,
            Some("Veil".to_owned()),
            "test".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    async fn provision_actor(&self, username: &str, password: &str, is_admin: bool) -> Actor {
        let user_id = if is_admin {
            let resp: Value = self
                .client
                .post(self.url("/v1/admin/bootstrap"))
                .header(BOOTSTRAP_TOKEN_HEADER, &self.bootstrap_token)
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            resp["user_id"].as_str().unwrap().to_owned()
        } else {
            let resp: Value = self
                .client
                .post(self.url("/v1/auth/register"))
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            resp["user_id"].as_str().unwrap().to_owned()
        };

        let login: Value = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access_token = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .client
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        let code = self.generate_totp(&totp_secret);

        let confirm: Value = self
            .client
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

        Actor {
            user_id,
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn refresh_step_up(&self, actor: &mut Actor) {
        let code = self.generate_totp(&actor.totp_secret);
        let resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&actor.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        body["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut actor.step_up_token);
    }

    async fn enroll_device(&self, actor: &Actor, device_id: &str, kp: &ClientKeyPair) {
        let pk_b64 = BASE64_STANDARD.encode(kp.public_key().as_bytes());
        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": device_id,
                "public_key_b64": pk_b64,
                "label": format!("device-{device_id}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn assign_role(&self, admin: &Actor, workspace_id: &str, user_id: &str, role: &str) {
        let resp = self
            .client
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "user_id": user_id, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
}

/// Wraps a real 256-bit DEK (`SecretBuffer`) for `recipient_pk` using `veil_core::crypto`
/// and formats the client-wrapped envelope JSON expected by the HTTP API.
fn build_real_wrapped_envelope_json(
    recipient_user_id: &str,
    recipient_device_id: &str,
    recipient_pk: &X25519PublicKey,
    dek: &SecretBuffer,
    key_version: u32,
    aad_context: &[u8],
) -> (Value, WrappedKeyEnvelope) {
    let wrapped = wrap_key_with_options(
        dek,
        recipient_pk,
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::File,
            key_version,
            aad: aad_context,
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    let payload = json!({
        "recipient_user_id": recipient_user_id,
        "recipient_device_id": recipient_device_id,
        "key_version": key_version,
        "wrap_algorithm": wrapped.algorithm.as_str(),
        "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
        "ephemeral_public_key_b64": BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
        "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
        "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(aad_context),
    });
    (payload, wrapped)
}

fn unwrap_response_envelope(env_json: &Value, recipient_kp: &ClientKeyPair) -> (Vec<u8>, Vec<u8>) {
    let eph = BASE64_STANDARD
        .decode(env_json["ephemeral_public_key_b64"].as_str().unwrap())
        .unwrap();
    let nonce = BASE64_STANDARD
        .decode(env_json["nonce_b64"].as_str().unwrap())
        .unwrap();
    let mut combined_ct = BASE64_STANDARD
        .decode(env_json["wrapped_key_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let tag = BASE64_STANDARD
        .decode(env_json["integrity_tag_b64"].as_str().unwrap())
        .unwrap();
    combined_ct.extend_from_slice(&tag);
    let aad = BASE64_STANDARD
        .decode(env_json["aad_context_b64"].as_str().unwrap())
        .unwrap();
    let key_version = u32::try_from(env_json["key_version"].as_u64().unwrap()).unwrap();

    let reconstructed = WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        scope: EnvelopeScope::File,
        key_version,
        ephemeral_public_key: eph,
        kem_ciphertext: None,
        nonce,
        wrapped_key_ciphertext: combined_ct,
    };
    let unwrapped = unwrap_key(&reconstructed, recipient_kp.secret_key(), &aad).unwrap();
    (unwrapped.try_as_slice().unwrap().to_vec(), aad)
}

#[tokio::test]
async fn full_lifecycle_create_ephemeral_retrieve_share_rotate_revoke_and_ed25519_verify() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_life@veil.test", "AdminLifecyclePass!1", true)
        .await;
    let alice = srv
        .provision_actor("alice_life@veil.test", "AliceLifecyclePass!1", false)
        .await;
    let bob = srv
        .provision_actor("bob_life@veil.test", "BobLifecyclePass!1", false)
        .await;

    // 1. Fetch public Ed25519 capability verifying key for offline verification.
    let pub_key_resp = srv
        .client
        .get(srv.url("/v1/keys/capability-public-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_key_resp.status(), StatusCode::OK);
    let pub_key_info: CapabilityPublicKeyResponse = pub_key_resp.json().await.unwrap();
    assert_eq!(pub_key_info.algorithm, "ed25519");
    let verifying_key = CapabilityVerifyingKey::from_b64(&pub_key_info.public_key_b64).unwrap();

    // Enroll real X25519 device keypairs for Alice and Bob.
    let alice_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&alice, "dev_alice_01", &alice_kp).await;
    srv.enroll_device(&bob, "dev_bob_01", &bob_kp).await;

    // Assign workspace roles: Alice = Admin, Bob = Viewer.
    srv.assign_role(&admin, "ws_alpha", &alice.user_id, "admin")
        .await;
    srv.assign_role(&admin, "ws_alpha", &bob.user_id, "viewer")
        .await;

    // 2. Create opaque resource + initial v1 wrapped envelope.
    let dek_v1_bytes = [0xA1u8; 32];
    let dek_v1 = SecretBuffer::with_policy(dek_v1_bytes, MemoryLockPolicy::NoLock).unwrap();
    let aad_v1 = b"ws_alpha:res_plan_01:dev_alice_01:v1";
    let (alice_env_v1, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_01",
        alice_kp.public_key(),
        &dek_v1,
        1,
        aad_v1,
    );

    // Bob (Viewer) is denied KeyWrapCreate.
    let bob_create = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_plan_01/envelopes"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_plan_v1",
            "key_version": 1,
            "classification_tags": ["tier:confidential"],
            "device_id": "dev_bob_01",
            "envelopes": [alice_env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_create.status(), StatusCode::FORBIDDEN);
    let bob_create_err: Value = bob_create.json().await.unwrap();
    assert_eq!(bob_create_err["error"]["code"], "ROLE_INSUFFICIENT");

    // Alice (Admin) creates resource + v1 wrapped envelope.
    let create_resp = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_plan_01/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_plan_v1",
            "key_version": 1,
            "classification_tags": ["tier:confidential"],
            "device_id": "dev_alice_01",
            "envelopes": [alice_env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_body: Value = create_resp.json().await.unwrap();
    assert_eq!(created_body["current_key_version"], 1);
    assert_eq!(created_body["stored_envelopes"], 1);

    // 3. Negotiate ephemeral retrieval session & retrieve wrapped envelope + signed capability claim.
    let exch_resp = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_plan_01",
            "device_id": "dev_alice_01",
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch_resp.status(), StatusCode::CREATED);
    let exch_body: Value = exch_resp.json().await.unwrap();
    let exch_id = exch_body["exchange_session_id"].as_str().unwrap();
    let retrieval_nonce = exch_body["retrieval_nonce"].as_str().unwrap();

    let retrieve_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_plan_01",
            "device_id": "dev_alice_01",
            "exchange_session_id": exch_id,
            "retrieval_nonce": retrieval_nonce,
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(retrieve_resp.status(), StatusCode::OK);
    let retrieve_body: Value = retrieve_resp.json().await.unwrap();
    assert_eq!(retrieve_body["current_key_version"], 1);
    assert_eq!(retrieve_body["envelopes"].as_array().unwrap().len(), 1);

    // Offline-verify Ed25519 SignedCapabilityClaim & check replay-nonce binding.
    let mut claim: SignedCapabilityClaim =
        serde_json::from_value(retrieve_body["capability_claim"].clone()).unwrap();
    assert_eq!(claim.claims.user_id, alice.user_id);
    assert_eq!(claim.claims.device_id, "dev_alice_01");
    assert_eq!(claim.claims.workspace_id, "ws_alpha");
    assert_eq!(claim.claims.resource_id, "res_plan_01");
    assert_eq!(claim.claims.key_version, 1);
    assert_eq!(claim.claims.access_mode, AccessMode::Editable);
    assert_eq!(claim.claims.server_key_id, pub_key_info.server_key_id);
    assert_eq!(
        claim.claims.retrieval_nonce.as_deref(),
        Some(retrieval_nonce)
    );
    assert!(claim.verify_at(&verifying_key, srv.clock.now()).is_ok());

    // Tampering capability claim fields MUST fail offline Ed25519 verification.
    claim.claims.watermark_required = true;
    assert!(claim.verify(&verifying_key).is_err());

    // Client-side unwrap proves zero-knowledge roundtrip recovers exact original DEK.
    let (unwrapped_v1, _) = unwrap_response_envelope(&retrieve_body["envelopes"][0], &alice_kp);
    assert_eq!(unwrapped_v1.as_slice(), &dek_v1_bytes);

    // Replaying the same ephemeral exchange session MUST fail with 403 EXCHANGE_SESSION_REPLAYED.
    let replay_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_plan_01",
            "device_id": "dev_alice_01",
            "exchange_session_id": exch_id,
            "retrieval_nonce": retrieval_nonce
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::FORBIDDEN);
    let replay_body: Value = replay_resp.json().await.unwrap();
    assert_eq!(replay_body["error"]["code"], "EXCHANGE_SESSION_REPLAYED");
    assert!(replay_body.get("envelopes").is_none());

    // 4. Share workflow: Alice fetches Bob's active X25519 public key and publishes re-wrapped envelope.
    let bob_keys_resp = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_alpha&device_id=dev_alice_01",
            bob.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_keys_resp.status(), StatusCode::OK);
    let bob_keys_body: Value = bob_keys_resp.json().await.unwrap();
    assert_eq!(bob_keys_body["devices"].as_array().unwrap().len(), 1);
    let bob_fetched_pk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(
            bob_keys_body["devices"][0]["public_key_b64"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
    let bob_fetched_pk = X25519PublicKey::from_bytes(bob_fetched_pk_bytes);

    let (bob_env_v1, _) = build_real_wrapped_envelope_json(
        &bob.user_id,
        "dev_bob_01",
        &bob_fetched_pk,
        &dek_v1,
        1,
        b"ws_alpha:res_plan_01:dev_bob_01:v1",
    );
    let share_resp = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_plan_01/share"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_alice_01",
            "envelopes": [bob_env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::CREATED);
    let share_body: Value = share_resp.json().await.unwrap();
    assert_eq!(share_body["shared_envelopes"], 1);

    // Bob (Viewer) retrieves via GET endpoint -> succeeds with AccessMode::ViewOnly & valid signature.
    let bob_get = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_plan_01?workspace_id=ws_alpha&device_id=dev_bob_01"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_get.status(), StatusCode::OK);
    let bob_get_body: Value = bob_get.json().await.unwrap();
    let bob_claim: SignedCapabilityClaim =
        serde_json::from_value(bob_get_body["capability_claim"].clone()).unwrap();
    assert_eq!(bob_claim.claims.access_mode, AccessMode::ViewOnly);
    assert!(bob_claim.verify(&verifying_key).is_ok());
    let (bob_unwrapped_v1, _) = unwrap_response_envelope(&bob_get_body["envelopes"][0], &bob_kp);
    assert_eq!(bob_unwrapped_v1.as_slice(), &dek_v1_bytes);

    // Bob requesting editable mode is denied with 403 ROLE_INSUFFICIENT.
    let bob_edit = srv
        .client
        .get(srv.url(
            "/v1/keys/envelopes/res_plan_01?workspace_id=ws_alpha&device_id=dev_bob_01&access_mode=editable",
        ))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_edit.status(), StatusCode::FORBIDDEN);
    let bob_edit_body: Value = bob_edit.json().await.unwrap();
    assert_eq!(bob_edit_body["error"]["code"], "ROLE_INSUFFICIENT");

    // 5. Key Rotation (v1 -> v2) with monotonic version enforcement & rollback rejection.
    let dek_v2_bytes = [0xB2u8; 32];
    let dek_v2 = SecretBuffer::with_policy(dek_v2_bytes, MemoryLockPolicy::NoLock).unwrap();
    let (alice_env_v2, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_01",
        alice_kp.public_key(),
        &dek_v2,
        2,
        b"ws_alpha:res_plan_01:dev_alice_01:v2",
    );
    let (bob_env_v2, _) = build_real_wrapped_envelope_json(
        &bob.user_id,
        "dev_bob_01",
        &bob_fetched_pk,
        &dek_v2,
        2,
        b"ws_alpha:res_plan_01:dev_bob_01:v2",
    );

    let rotate_resp = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_plan_01",
            "new_blob_id": "blob_plan_v2",
            "new_key_version": 2,
            "device_id": "dev_alice_01",
            "envelopes": [alice_env_v2, bob_env_v2]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);
    let rotate_body: Value = rotate_resp.json().await.unwrap();
    assert_eq!(rotate_body["current_key_version"], 2);
    assert_eq!(rotate_body["revoked_previous_envelopes"], 2);
    assert_eq!(rotate_body["stored_new_envelopes"], 2);

    // Duplicate/rollback key_version on rotate MUST be rejected with 409 KEY_VERSION_ROLLBACK.
    let (stale_env_v2, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_01",
        alice_kp.public_key(),
        &dek_v2,
        2,
        b"ws_alpha:res_plan_01:dev_alice_01:v2_dup",
    );
    let rollback_resp = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_plan_01",
            "new_blob_id": "blob_plan_v2_dup",
            "new_key_version": 2,
            "device_id": "dev_alice_01",
            "envelopes": [stale_env_v2]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rollback_resp.status(), StatusCode::CONFLICT);
    let rollback_body: Value = rollback_resp.json().await.unwrap();
    assert_eq!(rollback_body["error"]["code"], "KEY_VERSION_ROLLBACK");

    // Retrieve after rotation returns ONLY v2 envelope and unwraps dek_v2.
    let post_rot_get = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_plan_01?workspace_id=ws_alpha&device_id=dev_bob_01"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(post_rot_get.status(), StatusCode::OK);
    let post_rot_body: Value = post_rot_get.json().await.unwrap();
    assert_eq!(post_rot_body["envelopes"].as_array().unwrap().len(), 1);
    assert_eq!(post_rot_body["envelopes"][0]["key_version"], 2);
    assert_eq!(
        post_rot_body["capability_claim"]["claims"]["key_version"],
        2
    );
    let (bob_unwrapped_v2, _) = unwrap_response_envelope(&post_rot_body["envelopes"][0], &bob_kp);
    assert_eq!(bob_unwrapped_v2.as_slice(), &dek_v2_bytes);

    // 6. Revoke Bob's envelopes specifically, then revoke all remaining envelopes.
    let revoke_bob = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_plan_01/revoke"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "recipient_user_id": bob.user_id,
            "device_id": "dev_alice_01"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_bob.status(), StatusCode::OK);
    let revoke_bob_body: Value = revoke_bob.json().await.unwrap();
    assert_eq!(revoke_bob_body["revoked_envelopes"], 1);

    let bob_after_revoke: Value = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_plan_01?workspace_id=ws_alpha&device_id=dev_bob_01"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_after_revoke["envelopes"].as_array().unwrap().len(), 0);

    let revoke_all = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_plan_01/revoke"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "revoke_all": true, "device_id": "dev_alice_01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_all.status(), StatusCode::OK);
    let revoke_all_body: Value = revoke_all.json().await.unwrap();
    assert_eq!(revoke_all_body["revoked_envelopes"], 1);
}

#[tokio::test]
async fn policy_denials_never_query_wrapped_envelopes_and_audit_zero_secrets() {
    // Enable behind_tls_proxy so X-Forwarded-For exercises deterministic IP CIDR ABAC rules.
    let srv = KeyDistTestServer::spawn(true).await;
    let mut admin = srv
        .provision_actor("admin_gate@veil.test", "AdminGatePass!2026", true)
        .await;
    let mut editor = srv
        .provision_actor("editor_gate@veil.test", "EditorGatePass!2026", false)
        .await;
    let other_user = srv
        .provision_actor("other_gate@veil.test", "OtherGatePass!2026", false)
        .await;

    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let other_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&editor, "dev_editor_01", &editor_kp)
        .await;
    srv.enroll_device(&other_user, "dev_other_01", &other_kp)
        .await;

    srv.assign_role(&admin, "ws_strict", &editor.user_id, "editor")
        .await;

    // Create resource + wrapped envelope with distinctive sentinel ciphertext/nonce bytes.
    let dek_bytes = [0xC3u8; 32];
    let dek = SecretBuffer::with_policy(dek_bytes, MemoryLockPolicy::NoLock).unwrap();
    let (env_json, wrapped) = build_real_wrapped_envelope_json(
        &editor.user_id,
        "dev_editor_01",
        editor_kp.public_key(),
        &dek,
        1,
        b"ws_strict:res_secret_01:dev_editor_01:v1",
    );
    let (ct_raw, tag_raw) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    let ct_b64 = BASE64_STANDARD.encode(ct_raw);
    let nonce_b64 = BASE64_STANDARD.encode(&wrapped.nonce);
    let tag_b64 = BASE64_STANDARD.encode(tag_raw);
    let eph_b64 = BASE64_STANDARD.encode(&wrapped.ephemeral_public_key);

    let create = srv
        .client
        .post(srv.url("/v1/workspaces/ws_strict/resources/res_secret_01/envelopes"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_strict_v1",
            "key_version": 1,
            "classification_tags": ["tier:restricted"],
            "device_id": "dev_editor_01",
            "envelopes": [env_json]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);

    // Add ABAC Allow rule requiring:
    // - IP in 10.0.0.0/8
    // - Device posture >= Managed
    // - Business hours UTC (09..=17, Mon-Fri)
    // And narrowing capabilities to ViewOnly + watermark "BOARD_ONLY" + max_session_ttl_secs 120.
    let allow_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_strict/rules"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": {
                "type": "all",
                "conditions": [
                    { "type": "ip_in_cidrs", "cidrs": ["10.0.0.0/8"] },
                    { "type": "min_device_posture", "min_posture": "managed" },
                    {
                        "type": "utc_time_window",
                        "allowed_hours_utc": [9, 10, 11, 12, 13, 14, 15, 16, 17],
                        "allowed_days_utc": ["mon", "tue", "wed", "thu", "fri"]
                    }
                ]
            },
            "capabilities": {
                "access_mode": "view_only",
                "watermark_required": true,
                "watermark_label": "BOARD_ONLY",
                "max_session_ttl_secs": 120
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allow_rule_resp.status(), StatusCode::CREATED);

    srv.key_vault.reset_list_envelopes_count();

    // 1. Missing bearer token -> 401 before touching envelopes.
    let no_auth =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .send()
            .await
            .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 2. Missing TOTP step-up -> 403 TOTP_STEP_UP_REQUIRED before touching envelopes.
    let no_step_up =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .send()
            .await
            .unwrap();
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);
    let no_step_up_body: Value = no_step_up.json().await.unwrap();
    assert_eq!(no_step_up_body["error"]["code"], "TOTP_STEP_UP_REQUIRED");
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 3. Device ownership mismatch (editor trying to request other_user's device) -> 403, 0 queries.
    let wrong_dev =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_other_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.1.2.3")
            .send()
            .await
            .unwrap();
    assert_eq!(wrong_dev.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_dev.json::<Value>().await.unwrap()["error"]["code"],
        "DEVICE_ACCESS_DENIED"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 4. Device posture too low (Trusted < Managed) -> 403 ABAC_POLICY_NOT_SATISFIED, 0 queries.
    let low_posture =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.1.2.3")
            .send()
            .await
            .unwrap();
    assert_eq!(low_posture.status(), StatusCode::FORBIDDEN);
    let low_posture_body: Value = low_posture.json().await.unwrap();
    assert_eq!(
        low_posture_body["error"]["code"],
        "ABAC_POLICY_NOT_SATISFIED"
    );
    assert!(low_posture_body.get("envelopes").is_none());
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Elevate device posture to Managed via admin endpoint.
    let elevate = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_editor_01/posture"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({ "trust_posture": "managed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(elevate.status(), StatusCode::OK);

    // 5. Untrusted IP outside 10.0.0.0/8 -> 403 ABAC_POLICY_NOT_SATISFIED, 0 queries.
    let bad_ip =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "203.0.113.42")
            .send()
            .await
            .unwrap();
    assert_eq!(bad_ip.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bad_ip.json::<Value>().await.unwrap()["error"]["code"],
        "ABAC_POLICY_NOT_SATISFIED"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 6. All predicates satisfied -> 200 OK with narrowed ViewOnly + watermark + 120s TTL!
    let allowed =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
    let allowed_body: Value = allowed.json().await.unwrap();
    assert_eq!(allowed_body["envelopes"].as_array().unwrap().len(), 1);
    assert_eq!(
        allowed_body["capability_claim"]["claims"]["access_mode"],
        "view_only"
    );
    assert_eq!(
        allowed_body["capability_claim"]["claims"]["watermark_required"],
        true
    );
    assert_eq!(
        allowed_body["capability_claim"]["claims"]["watermark_label"],
        "BOARD_ONLY"
    );
    let issued_claim_id = allowed_body["capability_claim"]["claims"]["claim_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let issued_sig = allowed_body["capability_claim"]["signature_b64"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(srv.key_vault.list_envelopes_count(), 1);

    // 7. Add explicit ABAC Deny rule (lower priority than Allow) -> immediate 403 EXPLICIT_ABAC_DENY!
    let deny_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_strict/rules"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": -10,
            "condition": { "type": "resource_has_any_tag", "tags": ["tier:restricted"] },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_rule_resp.status(), StatusCode::CREATED);
    let deny_rule_id = deny_rule_resp.json::<Value>().await.unwrap()["rule_id"]
        .as_str()
        .unwrap()
        .to_owned();

    srv.key_vault.reset_list_envelopes_count();
    let explicit_deny =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(explicit_deny.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        explicit_deny.json::<Value>().await.unwrap()["error"]["code"],
        "EXPLICIT_ABAC_DENY"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Delete explicit deny rule so we can test time-window & stale step-up next.
    let del_deny = srv
        .client
        .delete(srv.url(&format!("/v1/policies/ws_strict/rules/{deny_rule_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_deny.status(), StatusCode::OK);

    // 8. Advance clock 305s -> stale TOTP step-up rejected with 403 TOTP_STEP_UP_EXPIRED, 0 queries.
    srv.clock.advance_secs(305);
    let stale_totp =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(stale_totp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        stale_totp.json::<Value>().await.unwrap()["error"]["code"],
        "TOTP_STEP_UP_EXPIRED"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 9. Advance clock to 21:00 UTC (outside allowed_hours_utc 09..=17) & refresh step-up -> 403!
    srv.clock
        .set(Utc.with_ymd_and_hms(2026, 6, 3, 21, 0, 0).single().unwrap());
    // Re-login because access_token TTL (3600s) elapsed across clock jump.
    let relogin_ed: Value = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({ "username": "editor_gate@veil.test", "password": "EditorGatePass!2026" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    editor.access_token = relogin_ed["access_token"].as_str().unwrap().to_owned();
    srv.refresh_step_up(&mut editor).await;

    let relogin_admin: Value = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({ "username": "admin_gate@veil.test", "password": "AdminGatePass!2026" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    admin.access_token = relogin_admin["access_token"].as_str().unwrap().to_owned();
    srv.refresh_step_up(&mut admin).await;

    let after_hours =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(after_hours.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        after_hours.json::<Value>().await.unwrap()["error"]["code"],
        "ABAC_POLICY_NOT_SATISFIED"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Return clock to business hours on next day (Thursday 14:00 UTC) and revoke role -> 403 NO_ROLE_ASSIGNMENT!
    srv.clock
        .set(Utc.with_ymd_and_hms(2026, 6, 4, 14, 0, 0).single().unwrap());
    let relogin_ed2: Value = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({ "username": "editor_gate@veil.test", "password": "EditorGatePass!2026" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    editor.access_token = relogin_ed2["access_token"].as_str().unwrap().to_owned();
    srv.refresh_step_up(&mut editor).await;

    let relogin_admin2: Value = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({ "username": "admin_gate@veil.test", "password": "AdminGatePass!2026" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    admin.access_token = relogin_admin2["access_token"].as_str().unwrap().to_owned();
    srv.refresh_step_up(&mut admin).await;

    let revoke_role = srv
        .client
        .delete(srv.url(&format!("/v1/policies/ws_strict/roles/{}", editor.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_role.status(), StatusCode::OK);

    let after_role_revoke =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(after_role_revoke.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        after_role_revoke.json::<Value>().await.unwrap()["error"]["code"],
        "NO_ROLE_ASSIGNMENT"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 10. Revoke device key -> immediate 403 DEVICE_REVOKED, 0 queries.
    let revoke_dev = srv
        .client
        .post(srv.url("/v1/devices/dev_editor_01/revoke"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_dev.status(), StatusCode::OK);

    let after_dev_revoke =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_secret_01?workspace_id=ws_strict&device_id=dev_editor_01",
            ))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .header("x-forwarded-for", "10.42.0.7")
            .send()
            .await
            .unwrap();
    assert_eq!(after_dev_revoke.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        after_dev_revoke.json::<Value>().await.unwrap()["error"]["code"],
        "DEVICE_REVOKED"
    );
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 11. Verify tamper-evident SHA-256 audit chain captures all allow & deny decisions
    //     with ZERO secret/ciphertext/nonce/tag/signature leakage!
    let audit_entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert_eq!(verify_audit_chain(&audit_entries), Ok(()));
    assert_eq!(
        srv.audit_store.verify_chain().await.unwrap(),
        u64::try_from(audit_entries.len()).unwrap()
    );

    let has_allow_claim = audit_entries.iter().any(|e| {
        e.action == "key_unwrap_read"
            && e.decision == "allow"
            && e.metadata_json.get("claim_id").and_then(Value::as_str)
                == Some(issued_claim_id.as_str())
    });
    assert!(
        has_allow_claim,
        "audit log must correlate allow decision with claim_id"
    );

    for expected_deny_code in [
        "DEVICE_OWNERSHIP_MISMATCH",
        "ABAC_POLICY_NOT_SATISFIED",
        "EXPLICIT_ABAC_DENY",
        "NO_ROLE_ASSIGNMENT",
        "DEVICE_REVOKED",
    ] {
        assert!(
            audit_entries
                .iter()
                .any(|e| e.decision == "deny" && e.reason_code == expected_deny_code),
            "audit log missing deny reason code `{expected_deny_code}`"
        );
    }

    let serialized_audit = serde_json::to_string(&audit_entries).unwrap();
    let ct_hex = hex::encode(ct_raw);
    let dek_hex = hex::encode(dek_bytes);
    for forbidden_secret in [
        ct_b64.as_str(),
        nonce_b64.as_str(),
        tag_b64.as_str(),
        eph_b64.as_str(),
        issued_sig.as_str(),
        ct_hex.as_str(),
        dek_hex.as_str(),
    ] {
        assert!(
            !serialized_audit.contains(forbidden_secret),
            "secret/ciphertext material leaked into audit log: {forbidden_secret}"
        );
    }
}

fn check_openapi_refs(
    val: &Value,
    schemas: &serde_json::Map<String, Value>,
    responses: Option<&serde_json::Map<String, Value>>,
) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref") {
                if let Some(name) = ref_str.strip_prefix("#/components/schemas/") {
                    assert!(
                        schemas.contains_key(name),
                        "unresolved OpenAPI schema ref: {ref_str}"
                    );
                } else if let Some(name) = ref_str.strip_prefix("#/components/responses/") {
                    assert!(
                        responses.is_some_and(|r| r.contains_key(name)),
                        "unresolved OpenAPI response ref: {ref_str}"
                    );
                } else {
                    panic!("expected local component schema/response $ref, got: {ref_str}");
                }
            }
            for child in map.values() {
                check_openapi_refs(child, schemas, responses);
            }
        }
        Value::Array(items) => {
            for child in items {
                check_openapi_refs(child, schemas, responses);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn openapi_3_1_contract_stays_in_sync_with_build_router_and_live_responses() {
    let raw_spec = include_str!("../../../docs/openapi/veil-server-v1.json");
    let spec: Value = serde_json::from_str(raw_spec).expect("valid OpenAPI JSON");

    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["components"]["securitySchemes"]["bearerAuth"].is_object());
    assert!(spec["components"]["securitySchemes"]["totpStepUp"].is_object());

    // 1. Bidirectional 1:1 sync check between API_ROUTES in http.rs and spec["paths"].
    let expected_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(method, path)| (method.to_ascii_uppercase(), (*path).to_owned()))
        .collect();

    let mut spec_routes = BTreeSet::new();
    let paths = spec["paths"].as_object().expect("paths object");
    for (path, path_item) in paths {
        let methods = path_item.as_object().expect("path item object");
        for method in methods.keys() {
            spec_routes.insert((method.to_ascii_uppercase(), path.clone()));
        }
    }

    assert_eq!(
        spec_routes, expected_routes,
        "OpenAPI 3.1 paths must stay in exact 1:1 sync with build_router (API_ROUTES)"
    );

    // 2. Verify every `$ref` inside paths/schemas/responses resolves inside components.
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    let responses = spec["components"]
        .get("responses")
        .and_then(Value::as_object);
    check_openapi_refs(&spec, schemas, responses);

    // 3. Validate live response from GET /v1/keys/capability-public-key matches OpenAPI schema.
    let srv = KeyDistTestServer::spawn(false).await;
    let resp: Value = srv
        .client
        .get(srv.url("/v1/keys/capability-public-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let required_fields = schemas["CapabilityPublicKeyResponse"]["required"]
        .as_array()
        .unwrap();
    for req in required_fields {
        let field = req.as_str().unwrap();
        assert!(
            resp.get(field).is_some(),
            "live response missing OpenAPI required field `{field}`"
        );
    }

    // 4. Verify Story #183 (ADR-005 Story 2) OpenAPI 3.1 schema additions.
    assert_eq!(
        schemas["WkekEpochStatus"]["enum"],
        json!(["active", "stale"])
    );
    assert!(
        schemas["DeviceRevokeResponse"]["properties"]["affected_stale_workspace_ids"].is_object()
    );
    assert!(
        schemas["DeviceRevokeResponse"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "affected_stale_workspace_ids")
    );
    assert!(
        schemas["AccountStatusResponse"]["properties"]["affected_stale_workspace_ids"].is_object()
    );
    let access_props = schemas["KeyEnvelopeAccessResponse"]["properties"]
        .as_object()
        .unwrap();
    assert_eq!(
        access_props["wkek_epoch_status"]["$ref"],
        "#/components/schemas/WkekEpochStatus"
    );
    assert!(access_props.contains_key("wkek_stale_reason"));
    assert!(access_props.contains_key("wkek_stale_since"));
    assert_eq!(
        schemas["KeyRotateRequest"]["properties"]["require_pq"]["type"],
        "boolean"
    );
    assert_eq!(
        spec["paths"]["/v1/devices/{device_id}/revoke"]["post"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/DeviceRevokeResponse"
    );
    assert_eq!(
        spec["paths"]["/v1/admin/accounts/{user_id}/revoke"]["post"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/AccountStatusResponse"
    );
}

#[tokio::test]
async fn validation_expired_exchange_session_and_recipient_device_isolation() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_edge@veil.test", "AdminEdgePass!2026", true)
        .await;
    let alice = srv
        .provision_actor("alice_edge@veil.test", "AliceEdgePass!2026", false)
        .await;
    let bob = srv
        .provision_actor("bob_edge@veil.test", "BobEdgePass!2026", false)
        .await;

    let alice_kp1 = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let alice_kp2 = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp_active = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp_revoked = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    srv.enroll_device(&alice, "dev_a1", &alice_kp1).await;
    srv.enroll_device(&alice, "dev_a2", &alice_kp2).await;
    srv.enroll_device(&bob, "dev_b_active", &bob_kp_active)
        .await;
    srv.enroll_device(&bob, "dev_b_revoked", &bob_kp_revoked)
        .await;

    // Revoke Bob's second device.
    let rev_dev = srv
        .client
        .post(srv.url("/v1/devices/dev_b_revoked/revoke"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_dev.status(), StatusCode::OK);

    srv.assign_role(&admin, "ws_edge", &alice.user_id, "admin")
        .await;
    srv.assign_role(&admin, "ws_edge", &bob.user_id, "viewer")
        .await;

    // Unauthorized Viewer cannot enumerate Alice's device public keys for sharing.
    let unauth_pks = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_edge&device_id=dev_b_active",
            alice.user_id
        )))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_pks.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        unauth_pks.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );

    // Non-admin without workspace_id cannot query another user's public keys.
    let missing_ws_pks = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_b_active",
            alice.user_id
        )))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_ws_pks.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        missing_ws_pks.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_ID_REQUIRED"
    );

    // Authorized sharer sees ONLY Bob's active device (never dev_b_revoked).
    let active_only: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_edge&device_id=dev_a1",
            bob.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_devs = active_only["devices"].as_array().unwrap();
    assert_eq!(bob_devs.len(), 1);
    assert_eq!(bob_devs[0]["device_id"], "dev_b_active");

    // Reject malformed envelope inputs (key_version=0, empty ciphertext, bad wrap_algorithm).
    let dek = SecretBuffer::with_policy([0x55u8; 32], MemoryLockPolicy::NoLock).unwrap();
    let (mut bad_env, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_a1",
        alice_kp1.public_key(),
        &dek,
        1,
        b"ws_edge:res_edge:dev_a1:v1",
    );
    bad_env["wrapped_key_ciphertext_b64"] = json!("");
    let bad_ct_resp = srv
        .client
        .post(srv.url("/v1/workspaces/ws_edge/resources/res_edge/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_edge_v1",
            "key_version": 1,
            "device_id": "dev_a1",
            "envelopes": [bad_env]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_ct_resp.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_WRAPPED_ENVELOPE"
    );

    let (valid_a1, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_a1",
        alice_kp1.public_key(),
        &dek,
        1,
        b"ws_edge:res_edge:dev_a1:v1",
    );
    let (valid_a2, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_a2",
        alice_kp2.public_key(),
        &dek,
        1,
        b"ws_edge:res_edge:dev_a2:v1",
    );
    let bad_ver = srv
        .client
        .post(srv.url("/v1/workspaces/ws_edge/resources/res_edge/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_edge_v1",
            "key_version": 0,
            "device_id": "dev_a1",
            "envelopes": [valid_a1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_ver.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_KEY_VERSION"
    );

    // Create resource with envelopes for BOTH of Alice's active devices.
    let create_ok = srv
        .client
        .post(srv.url("/v1/workspaces/ws_edge/resources/res_edge/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_edge_v1",
            "key_version": 1,
            "device_id": "dev_a1",
            "envelopes": [valid_a1, valid_a2]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_ok.status(), StatusCode::CREATED);

    // Retrieving for dev_a1 returns ONLY dev_a1's envelope (never dev_a2).
    let dev_a1_get: Value = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_edge?workspace_id=ws_edge&device_id=dev_a1"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let envs = dev_a1_get["envelopes"].as_array().unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0]["recipient_device_id"], "dev_a1");

    // Sharing to Bob's revoked device MUST fail with 409 DEVICE_KEY_REVOKED.
    let (revoked_bob_env, _) = build_real_wrapped_envelope_json(
        &bob.user_id,
        "dev_b_revoked",
        bob_kp_revoked.public_key(),
        &dek,
        1,
        b"ws_edge:res_edge:dev_b_revoked:v1",
    );
    let share_revoked = srv
        .client
        .post(srv.url("/v1/workspaces/ws_edge/resources/res_edge/share"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "device_id": "dev_a1", "envelopes": [revoked_bob_env] }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_revoked.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_revoked.json::<Value>().await.unwrap()["error"]["code"],
        "DEVICE_KEY_REVOKED"
    );

    // Sharing with mismatched recipient_user_id vs device owner MUST fail with 409 DEVICE_OWNERSHIP_MISMATCH.
    let (mismatched_env, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_b_active",
        bob_kp_active.public_key(),
        &dek,
        1,
        b"ws_edge:res_edge:dev_b_active:v1",
    );
    let share_mismatch = srv
        .client
        .post(srv.url("/v1/workspaces/ws_edge/resources/res_edge/share"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "device_id": "dev_a1", "envelopes": [mismatched_env] }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_mismatch.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_mismatch.json::<Value>().await.unwrap()["error"]["code"],
        "DEVICE_OWNERSHIP_MISMATCH"
    );

    // Expired ephemeral exchange session MUST fail with 403 EXCHANGE_SESSION_EXPIRED and zero envelopes.
    let exch: Value = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_edge",
            "resource_id": "res_edge",
            "device_id": "dev_a1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    srv.clock.advance_secs(65);
    let expired_retrieve = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": "ws_edge",
            "resource_id": "res_edge",
            "device_id": "dev_a1",
            "exchange_session_id": exch["exchange_session_id"],
            "retrieval_nonce": exch["retrieval_nonce"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_retrieve.status(), StatusCode::FORBIDDEN);
    let expired_body: Value = expired_retrieve.json().await.unwrap();
    assert_eq!(expired_body["error"]["code"], "EXCHANGE_SESSION_EXPIRED");
    assert!(expired_body.get("envelopes").is_none());
}

#[tokio::test]
async fn security_review_hardening_xff_spoofing_device_binding_cross_workspace_and_capacity() {
    let srv = KeyDistTestServer::spawn_with_exchange_capacity(true, Some(1)).await;
    let admin = srv
        .provision_actor("admin_sec@veil.test", "AdminSecPass!2026", true)
        .await;
    let alice = srv
        .provision_actor("alice_sec@veil.test", "AliceSecPass!2026", false)
        .await;
    let bob_other_ws = srv
        .provision_actor("bob_other_ws@veil.test", "BobOtherPass!2026", false)
        .await;

    let alice_managed_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let alice_untrusted_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    srv.enroll_device(&alice, "dev_alice_managed", &alice_managed_kp)
        .await;
    srv.enroll_device(&alice, "dev_alice_untrusted", &alice_untrusted_kp)
        .await;
    srv.enroll_device(&bob_other_ws, "dev_bob_beta", &bob_kp)
        .await;

    // Set dev_alice_managed -> Managed and dev_alice_untrusted -> Untrusted.
    for (dev_id, posture) in [
        ("dev_alice_managed", "managed"),
        ("dev_alice_untrusted", "untrusted"),
    ] {
        let posture_resp = srv
            .client
            .put(srv.url(&format!("/v1/admin/devices/{dev_id}/posture")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "trust_posture": posture }))
            .send()
            .await
            .unwrap();
        assert_eq!(posture_resp.status(), StatusCode::OK);
    }

    // Alice is Owner in ws_alpha; Bob is ONLY a member of ws_beta.
    srv.assign_role(&admin, "ws_alpha", &alice.user_id, "owner")
        .await;
    srv.assign_role(&admin, "ws_beta", &bob_other_ws.user_id, "viewer")
        .await;

    // Add ABAC rules: require corporate IP 10.0.0.0/8 AND block Untrusted devices.
    let ip_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_alpha/rules"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 10,
            "condition": {
                "type": "not",
                "condition": { "type": "ip_in_cidrs", "cidrs": ["10.0.0.0/8"] }
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ip_rule_resp.status(), StatusCode::CREATED);

    let posture_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_alpha/rules"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 20,
            "condition": {
                "type": "device_posture_in",
                "postures": ["untrusted"]
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(posture_rule_resp.status(), StatusCode::CREATED);

    let dek = SecretBuffer::with_policy([0x7Au8; 32], MemoryLockPolicy::NoLock).unwrap();
    let (env_v1, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_managed",
        alice_managed_kp.public_key(),
        &dek,
        1,
        b"ws_alpha:res_sec_01:dev_alice_managed:v1",
    );

    // 1. Omitting device_id on create/share/rotate/revoke/public-keys MUST fail (no ABAC device bypass).
    let create_no_dev = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_sec_01/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "current_blob_id": "blob_sec_v1",
            "key_version": 1,
            "envelopes": [env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_no_dev.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let pks_no_dev = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_alpha",
            bob_other_ws.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .send()
        .await
        .unwrap();
    assert_eq!(pks_no_dev.status(), StatusCode::BAD_REQUEST);

    // Untrusted device is blocked by ABAC Deny on create (cannot bypass by omitting or using untrusted device).
    let create_untrusted = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_sec_01/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "current_blob_id": "blob_sec_v1",
            "key_version": 1,
            "device_id": "dev_alice_untrusted",
            "envelopes": [env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_untrusted.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        create_untrusted.json::<Value>().await.unwrap()["error"]["code"],
        "EXPLICIT_ABAC_DENY"
    );

    // Managed device from trusted corporate IP succeeds in creating the resource.
    let create_ok = srv
        .client
        .post(srv.url("/v1/workspaces/ws_alpha/resources/res_sec_01/envelopes"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "current_blob_id": "blob_sec_v1",
            "key_version": 1,
            "device_id": "dev_alice_managed",
            "envelopes": [env_v1]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_ok.status(), StatusCode::CREATED);

    // 2. Spoofed leftmost X-Forwarded-For MUST NOT bypass IpNotInCidrs ABAC Deny!
    // Attacker sends "10.0.0.1"; proxy appends real external IP "198.51.100.77" on the right.
    let spoofed_xff =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-forwarded-for", "10.0.0.1, 198.51.100.77")
            .send()
            .await
            .unwrap();
    assert_eq!(spoofed_xff.status(), StatusCode::FORBIDDEN);
    let spoofed_body: Value = spoofed_xff.json().await.unwrap();
    assert_eq!(spoofed_body["error"]["code"], "EXPLICIT_ABAC_DENY");
    assert!(spoofed_body.get("envelopes").is_none());

    // Spoofed X-Real-IP MUST NOT override proxy-appended external X-Forwarded-For!
    let spoofed_x_real_ip =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-forwarded-for", "198.51.100.77")
            .header("x-real-ip", "10.0.0.42")
            .send()
            .await
            .unwrap();
    assert_eq!(spoofed_x_real_ip.status(), StatusCode::FORBIDDEN);
    let spoofed_real_body: Value = spoofed_x_real_ip.json().await.unwrap();
    assert_eq!(spoofed_real_body["error"]["code"], "EXPLICIT_ABAC_DENY");
    assert!(spoofed_real_body.get("envelopes").is_none());

    // Non-UTF-8 `obs-text` byte in leftmost X-Forwarded-For MUST NOT poison extraction or
    // fall back to the trusted loopback proxy's IP!
    let obs_text_xff =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header(
                "x-forwarded-for",
                reqwest::header::HeaderValue::from_bytes(b"\xfe, 198.51.100.77").unwrap(),
            )
            .send()
            .await
            .unwrap();
    assert_eq!(obs_text_xff.status(), StatusCode::FORBIDDEN);
    let obs_text_body: Value = obs_text_xff.json().await.unwrap();
    assert_eq!(obs_text_body["error"]["code"], "EXPLICIT_ABAC_DENY");

    // Malformed rightmost X-Forwarded-For from trusted proxy MUST fail closed to client_ip=None
    // (triggering EXPLICIT_ABAC_DENY) rather than falling back to the proxy's own IP!
    let malformed_right_xff =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-forwarded-for", "10.0.0.1, not-an-ip")
            .send()
            .await
            .unwrap();
    assert_eq!(malformed_right_xff.status(), StatusCode::FORBIDDEN);
    let malformed_body: Value = malformed_right_xff.json().await.unwrap();
    assert_eq!(malformed_body["error"]["code"], "EXPLICIT_ABAC_DENY");

    // IPv4-mapped IPv6 client IP (`::ffff:198.51.100.77`) MUST canonicalize to `198.51.100.77`
    // and be denied by IPv4 corporate CIDR policy rather than bypassing IPv4 rules!
    let mapped_v6_xff =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-forwarded-for", "::ffff:198.51.100.77")
            .send()
            .await
            .unwrap();
    assert_eq!(mapped_v6_xff.status(), StatusCode::FORBIDDEN);
    let mapped_v6_body: Value = mapped_v6_xff.json().await.unwrap();
    assert_eq!(mapped_v6_body["error"]["code"], "EXPLICIT_ABAC_DENY");

    // Legitimate solo X-Real-IP (no X-Forwarded-For) from trusted loopback proxy succeeds.
    let real_ip_ok =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-real-ip", "10.0.0.42")
            .send()
            .await
            .unwrap();
    assert_eq!(real_ip_ok.status(), StatusCode::OK);

    // Legitimate rightmost corporate X-Forwarded-For hop from trusted loopback proxy succeeds.
    let xff_corp_ok =
        srv.client
            .get(srv.url(
                "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed",
            ))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header("x-forwarded-for", "198.51.100.77, 10.0.0.42")
            .send()
            .await
            .unwrap();
    assert_eq!(xff_corp_ok.status(), StatusCode::OK);

    // 3. Cross-workspace user/device enumeration via GET /v1/users/{id}/devices/public-keys is blocked
    // with a uniform 404 identical to querying a nonexistent user.
    let cross_ws_resp = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_alpha&device_id=dev_alice_managed",
            bob_other_ws.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_ws_resp.status(), StatusCode::NOT_FOUND);
    let cross_ws_body: Value = cross_ws_resp.json().await.unwrap();

    let nonexistent_resp = srv
        .client
        .get(srv.url(
            "/v1/users/usr_nonexistent_probe/devices/public-keys?workspace_id=ws_alpha&device_id=dev_alice_managed",
        ))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .send()
        .await
        .unwrap();
    assert_eq!(nonexistent_resp.status(), StatusCode::NOT_FOUND);
    let nonexistent_body: Value = nonexistent_resp.json().await.unwrap();
    assert_eq!(
        cross_ws_body, nonexistent_body,
        "out-of-workspace and nonexistent user responses must be indistinguishable"
    );

    // Once Bob is actually granted a role in ws_alpha, lookup succeeds.
    srv.assign_role(&admin, "ws_alpha", &bob_other_ws.user_id, "viewer")
        .await;
    let same_ws_ok = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id=ws_alpha&device_id=dev_alice_managed",
            bob_other_ws.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .send()
        .await
        .unwrap();
    assert_eq!(same_ws_ok.status(), StatusCode::OK);
    let same_ws_body: Value = same_ws_ok.json().await.unwrap();
    assert_eq!(same_ws_body["devices"].as_array().unwrap().len(), 1);

    // 4. Hard exchange session capacity bound (max_sessions = 1):
    // First session returns 201; concurrent second active session returns 429 with Retry-After.
    let exch1_resp = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_sec_01",
            "device_id": "dev_alice_managed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch1_resp.status(), StatusCode::CREATED);
    let exch1: Value = exch1_resp.json().await.unwrap();

    let exch2_cap = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_sec_01",
            "device_id": "dev_alice_managed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch2_cap.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(exch2_cap.headers().contains_key("retry-after"));
    assert_eq!(
        exch2_cap.json::<Value>().await.unwrap()["error"]["code"],
        "EXCHANGE_SESSION_CAPACITY_EXCEEDED"
    );

    // 5. GET /v1/keys/envelopes/{resource_id} ignores query-string exchange_session_id
    // (never skips nonce verification or consumes the session), and POST retrieve rejects wrong nonce.
    let get_with_ignored_sid = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_sec_01?workspace_id=ws_alpha&device_id=dev_alice_managed&exchange_session_id={}",
            exch1["exchange_session_id"].as_str().unwrap()
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .send()
        .await
        .unwrap();
    assert_eq!(get_with_ignored_sid.status(), StatusCode::OK);
    let get_body: Value = get_with_ignored_sid.json().await.unwrap();
    assert_ne!(
        get_body["capability_claim"]["claims"]["retrieval_nonce"], exch1["retrieval_nonce"],
        "GET must not leak or consume an ephemeral exchange session without nonce verification"
    );

    let wrong_nonce_post = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_sec_01",
            "device_id": "dev_alice_managed",
            "exchange_session_id": exch1["exchange_session_id"],
            "retrieval_nonce": "spoofed_wrong_nonce"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_nonce_post.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        wrong_nonce_post.json::<Value>().await.unwrap()["error"]["code"],
        "EXCHANGE_SESSION_NONCE_MISMATCH"
    );

    // Legitimate POST redemption with exact exchange_session_id + retrieval_nonce succeeds once.
    let valid_post = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header("x-real-ip", "10.0.0.10")
        .json(&json!({
            "workspace_id": "ws_alpha",
            "resource_id": "res_sec_01",
            "device_id": "dev_alice_managed",
            "exchange_session_id": exch1["exchange_session_id"],
            "retrieval_nonce": exch1["retrieval_nonce"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(valid_post.status(), StatusCode::OK);
    let valid_body: Value = valid_post.json().await.unwrap();
    assert_eq!(
        valid_body["capability_claim"]["claims"]["retrieval_nonce"],
        exch1["retrieval_nonce"]
    );
}

#[tokio::test]
async fn active_recipient_user_ids_authorization_matrix_excludes_unauthorized_and_revoked_users() {
    async fn post_retrieve(
        srv: &KeyDistTestServer,
        actor: &Actor,
        ws_id: &str,
        res_id: &str,
        device_id: &str,
        access_mode: Option<&str>,
    ) -> Value {
        let mut exch_req = json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": device_id,
        });
        if let Some(mode) = access_mode {
            exch_req["access_mode"] = json!(mode);
        }
        let exch_resp = srv
            .client
            .post(srv.url("/v1/keys/exchange/session"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&exch_req)
            .send()
            .await
            .unwrap();
        assert_eq!(exch_resp.status(), StatusCode::CREATED);
        let exch_body: Value = exch_resp.json().await.unwrap();

        let mut ret_req = json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": device_id,
            "exchange_session_id": exch_body["exchange_session_id"],
            "retrieval_nonce": exch_body["retrieval_nonce"],
        });
        if let Some(mode) = access_mode {
            ret_req["access_mode"] = json!(mode);
        }
        let ret_resp = srv
            .client
            .post(srv.url("/v1/keys/envelopes/retrieve"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&ret_req)
            .send()
            .await
            .unwrap();
        assert_eq!(ret_resp.status(), StatusCode::OK);
        ret_resp.json().await.unwrap()
    }

    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_recip@veil.test", "AdminRecipPass!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_recip@veil.test", "OwnerRecipPass!2026", false)
        .await;
    let ws_admin = srv
        .provision_actor("wsadmin_recip@veil.test", "WsAdminRecipPass!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_recip@veil.test", "EditorRecipPass!2026", false)
        .await;
    let viewer = srv
        .provision_actor("viewer_recip@veil.test", "ViewerRecipPass!2026", false)
        .await;
    let revoked_viewer = srv
        .provision_actor("revoked_recip@veil.test", "RevokedRecipPass!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let ws_admin_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let viewer_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let revoked_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    srv.enroll_device(&owner, "dev_owner_r1", &owner_kp).await;
    srv.enroll_device(&ws_admin, "dev_wsadmin_r1", &ws_admin_kp)
        .await;
    srv.enroll_device(&editor, "dev_editor_r1", &editor_kp)
        .await;
    srv.enroll_device(&viewer, "dev_viewer_r1", &viewer_kp)
        .await;
    srv.enroll_device(&revoked_viewer, "dev_revoked_r1", &revoked_kp)
        .await;

    let ws_id = "ws_recip_authz";
    let res_id = "res_recip_01";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &ws_admin.user_id, "admin")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;
    srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
        .await;
    srv.assign_role(&admin, ws_id, &revoked_viewer.user_id, "viewer")
        .await;

    // Owner creates resource with envelopes for all 5 users at key_version 1.
    let dek = SecretBuffer::with_policy([0x4Cu8; 32], MemoryLockPolicy::NoLock).unwrap();
    let envelopes: Vec<Value> = [
        (&owner.user_id, "dev_owner_r1", owner_kp.public_key()),
        (
            &ws_admin.user_id,
            "dev_wsadmin_r1",
            ws_admin_kp.public_key(),
        ),
        (&editor.user_id, "dev_editor_r1", editor_kp.public_key()),
        (&viewer.user_id, "dev_viewer_r1", viewer_kp.public_key()),
        (
            &revoked_viewer.user_id,
            "dev_revoked_r1",
            revoked_kp.public_key(),
        ),
    ]
    .into_iter()
    .map(|(uid, did, pk)| {
        let aad = format!("{ws_id}:{res_id}:{did}:v1");
        build_real_wrapped_envelope_json(uid, did, pk, &dek, 1, aad.as_bytes()).0
    })
    .collect();

    let create_resp = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_recip_v1",
            "key_version": 1,
            "device_id": "dev_owner_r1",
            "envelopes": envelopes
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // Owner revokes `revoked_viewer` on this resource while keeping their workspace role.
    let revoke_resp = srv
        .client
        .post(srv.url(&format!("/v1/workspaces/{ws_id}/resources/{res_id}/revoke")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "recipient_user_id": revoked_viewer.user_id,
            "device_id": "dev_owner_r1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    assert_eq!(
        revoke_resp.json::<Value>().await.unwrap()["revoked_envelopes"],
        1
    );

    // 1. Negative case: ViewOnly (`Viewer`) caller MUST NOT receive `active_recipient_user_ids`.
    let viewer_body = post_retrieve(&srv, &viewer, ws_id, res_id, "dev_viewer_r1", None).await;
    assert_eq!(
        viewer_body["capability_claim"]["claims"]["access_mode"],
        "view_only"
    );
    assert!(
        viewer_body.get("active_recipient_user_ids").is_none(),
        "Viewer (ViewOnly) must receive empty/omitted active_recipient_user_ids, got: {viewer_body}"
    );

    // 2. Negative case: Editable caller without PolicyAction::KeyRotate (`Editor`) MUST NOT receive it.
    let editor_body = post_retrieve(
        &srv,
        &editor,
        ws_id,
        res_id,
        "dev_editor_r1",
        Some("editable"),
    )
    .await;
    assert_eq!(
        editor_body["capability_claim"]["claims"]["access_mode"],
        "editable"
    );
    assert!(
        editor_body.get("active_recipient_user_ids").is_none(),
        "Editor (Editable without KeyRotate) must receive empty/omitted active_recipient_user_ids, got: {editor_body}"
    );

    // 3. Positive case: Authorized Owner & Admin with Editable + KeyRotate receive exact active
    //    recipient user IDs, strictly excluding the revoked user.
    let expected_active: BTreeSet<String> = [
        owner.user_id.clone(),
        ws_admin.user_id.clone(),
        editor.user_id.clone(),
        viewer.user_id.clone(),
    ]
    .into_iter()
    .collect();

    for (actor, dev_id) in [(&owner, "dev_owner_r1"), (&ws_admin, "dev_wsadmin_r1")] {
        let body = post_retrieve(&srv, actor, ws_id, res_id, dev_id, Some("editable")).await;
        let actual: BTreeSet<String> = body["active_recipient_user_ids"]
            .as_array()
            .expect("authorized Owner/Admin with Editable+KeyRotate must receive active_recipient_user_ids")
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(actual, expected_active);
        assert!(
            !actual.contains(&revoked_viewer.user_id),
            "revoked user must be excluded from active_recipient_user_ids"
        );
    }

    // 4. Negative case: Admin & Owner whose KeyRotate action is denied by an ABAC policy rule
    //    MUST still retrieve in Editable mode while receiving empty/omitted `active_recipient_user_ids`.
    let deny_rotate_rule = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 10,
            "condition": {
                "type": "action_in",
                "actions": ["key_rotate"]
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_rotate_rule.status(), StatusCode::CREATED);

    for (actor, dev_id) in [(&owner, "dev_owner_r1"), (&ws_admin, "dev_wsadmin_r1")] {
        let denied_body = post_retrieve(&srv, actor, ws_id, res_id, dev_id, Some("editable")).await;
        assert_eq!(
            denied_body["capability_claim"]["claims"]["access_mode"],
            "editable"
        );
        assert!(
            denied_body.get("active_recipient_user_ids").is_none(),
            "Owner/Admin with ABAC-denied KeyRotate must receive empty/omitted active_recipient_user_ids, got: {denied_body}"
        );
    }
}

#[tokio::test]
async fn untrusted_immediate_peer_cannot_spoof_client_ip_via_forwarded_headers() {
    // Configure `behind_tls_proxy = true` with a trusted proxy CIDR that EXCLUDES `127.0.0.1`.
    // The test client connects directly over loopback (`127.0.0.1`), so the server MUST ignore
    // forged `X-Forwarded-For` and `X-Real-IP` headers and observe `127.0.0.1`.
    let srv = KeyDistTestServer::spawn_with_trusted_proxies(
        true,
        vec!["10.0.0.0/8".parse::<IpCidr>().unwrap()],
    )
    .await;
    let alice = srv
        .provision_actor("alice_untrusted", "StrongPass!2026", false)
        .await;

    let both_resp = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&alice.access_token)
        .header("x-forwarded-for", "203.0.113.55, 198.51.100.77")
        .header("x-real-ip", "203.0.113.99")
        .send()
        .await
        .unwrap();
    assert_eq!(both_resp.status(), StatusCode::OK);
    let both_body: Value = both_resp.json().await.unwrap();
    assert_eq!(
        both_body["observed_client_ip"], "127.0.0.1",
        "untrusted peer 127.0.0.1 must not spoof client IP via XFF/X-Real-IP: {both_body}"
    );

    let solo_real_ip_resp = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&alice.access_token)
        .header("x-real-ip", "203.0.113.99")
        .send()
        .await
        .unwrap();
    assert_eq!(solo_real_ip_resp.status(), StatusCode::OK);
    let solo_body: Value = solo_real_ip_resp.json().await.unwrap();
    assert_eq!(
        solo_body["observed_client_ip"], "127.0.0.1",
        "untrusted peer 127.0.0.1 must not spoof client IP via solo X-Real-IP: {solo_body}"
    );
}

#[allow(clippy::too_many_arguments)]
fn build_real_workspace_wrapped_dek_json(
    workspace_id: &str,
    resource_id: &str,
    wkek: &SecretBuffer,
    dek: &SecretBuffer,
    wk_version: u32,
    key_version: u32,
    wrap_suite: CipherSuite,
    payload_suite: CipherSuite,
) -> Value {
    let wrapped = WorkspaceWrappedDek::wrap(
        dek,
        wkek,
        workspace_id,
        resource_id,
        wrap_suite,
        payload_suite,
        wk_version,
        key_version,
    )
    .unwrap();
    let (ct_body, tag) = wrapped.split_ciphertext_and_tag().unwrap();
    let aad = wrapped.canonical_aad();
    json!({
        "key_version": key_version,
        "wk_version": wk_version,
        "wrap_algorithm": wrap_suite.as_str(),
        "payload_cipher_suite": payload_suite.as_str(),
        "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
        "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode(ct_body),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(&aad),
    })
}

fn unwrap_response_workspace_wrapped_dek(
    wwd_json: &Value,
    wkek: &SecretBuffer,
    expected_workspace_id: &str,
    expected_resource_id: &str,
    expected_wk_version: u32,
    expected_key_version: u32,
) -> SecretBuffer {
    let wrap_suite = match wwd_json["wrap_algorithm"].as_str().unwrap() {
        "aes-256-gcm" => CipherSuite::Aes256Gcm,
        "chacha20-poly1305" => CipherSuite::ChaCha20Poly1305,
        other => panic!("unexpected wrap_algorithm {other}"),
    };
    let payload_suite = match wwd_json["payload_cipher_suite"].as_str().unwrap() {
        "aes-256-gcm" => CipherSuite::Aes256Gcm,
        "chacha20-poly1305" => CipherSuite::ChaCha20Poly1305,
        other => panic!("unexpected payload_cipher_suite {other}"),
    };
    let nonce: [u8; NONCE_LEN] = BASE64_STANDARD
        .decode(wwd_json["nonce_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ct_body = BASE64_STANDARD
        .decode(wwd_json["wrapped_dek_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let tag: [u8; TAG_LEN] = BASE64_STANDARD
        .decode(wwd_json["integrity_tag_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let rebuilt = WorkspaceWrappedDek::from_detached_parts(
        wwd_json["workspace_id"].as_str().unwrap(),
        wwd_json["resource_id"].as_str().unwrap(),
        wrap_suite,
        payload_suite,
        u32::try_from(wwd_json["wk_version"].as_u64().unwrap()).unwrap(),
        u32::try_from(wwd_json["key_version"].as_u64().unwrap()).unwrap(),
        nonce,
        &ct_body,
        tag,
    )
    .unwrap();
    rebuilt
        .unwrap_expected(
            wkek,
            expected_workspace_id,
            expected_resource_id,
            expected_wk_version,
            expected_key_version,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap()
}

#[tokio::test]
async fn workspace_wrapped_dek_team_pool_lifecycle_policy_before_vault_and_restricted_isolation() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("m5_admin", "StrongAdmin!2026", true)
        .await;
    let owner = srv
        .provision_actor("m5_owner", "StrongOwner!2026", false)
        .await;
    let teammate = srv
        .provision_actor("m5_teammate", "StrongMate!2026", false)
        .await;
    let viewer = srv
        .provision_actor("m5_viewer", "StrongView!2026", false)
        .await;

    let ws_id = "ws_m5_team_pool";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &teammate.user_id, "editor")
        .await;
    srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let mate_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let viewer_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    srv.enroll_device(&owner, "dev_m5_owner", &owner_kp).await;
    srv.enroll_device(&teammate, "dev_m5_mate", &mate_kp).await;
    srv.enroll_device(&viewer, "dev_m5_viewer", &viewer_kp)
        .await;

    // 1. Team-pool doc creation BEFORE workspace manifest exists fails closed (409 WORKSPACE_KEY_NOT_INITIALIZED).
    let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let doc_dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let wwd_json = build_real_workspace_wrapped_dek_json(
        ws_id,
        "res_team_doc_01",
        &wkek_v1,
        &doc_dek,
        1,
        1,
        CipherSuite::Aes256Gcm,
        CipherSuite::ChaCha20Poly1305,
    );
    let uninit = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc_01/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_01",
            "key_version": 1,
            "classification_tags": ["tier:team"],
            "device_id": "dev_m5_owner",
            "workspace_wrapped_dek": wwd_json,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(uninit.status(), StatusCode::CONFLICT);
    let uninit_body: Value = uninit.json().await.unwrap();
    assert_eq!(
        uninit_body["error"]["code"],
        "WORKSPACE_KEY_NOT_INITIALIZED"
    );

    // 2. Manifest rejects workspace_wrapped_dek (400 MANIFEST_REQUIRES_DEVICE_ENVELOPES).
    let bad_manifest_mode = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_v1",
            "key_version": 1,
            "device_id": "dev_m5_owner",
            "workspace_wrapped_dek": wwd_json,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_manifest_mode.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_manifest_mode.json::<Value>().await.unwrap()["error"]["code"],
        "MANIFEST_REQUIRES_DEVICE_ENVELOPES"
    );

    // 3. Initialize workspace manifest with per-device WKEK envelopes for owner, teammate, viewer.
    let manifest_envelopes: Vec<Value> = [
        (&owner.user_id, "dev_m5_owner", owner_kp.public_key()),
        (&teammate.user_id, "dev_m5_mate", mate_kp.public_key()),
        (&viewer.user_id, "dev_m5_viewer", viewer_kp.public_key()),
    ]
    .into_iter()
    .map(|(uid, did, pk)| {
        build_real_wrapped_envelope_json(uid, did, pk, &wkek_v1, 1, b"ws-manifest-v1").0
    })
    .collect();
    let create_manifest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_v1",
            "key_version": 1,
            "device_id": "dev_m5_owner",
            "envelopes": manifest_envelopes,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_manifest.status(), StatusCode::CREATED);
    let manifest_body: Value = create_manifest.json().await.unwrap();
    assert_eq!(manifest_body["workspace_wrapped"], false);
    assert_eq!(manifest_body["stored_envelopes"], 3);

    // 4. Manifest alias exclusivity: cannot also register `__workspace_manifest__` in the same workspace.
    let dup_alias = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_dup",
            "key_version": 1,
            "device_id": "dev_m5_owner",
            "envelopes": [build_real_wrapped_envelope_json(&owner.user_id, "dev_m5_owner", owner_kp.public_key(), &wkek_v1, 1, b"dup").0],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_alias.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_alias.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_MANIFEST_ALREADY_EXISTS"
    );

    // 5. Mutual exclusion: providing BOTH envelopes and workspace_wrapped_dek or NEITHER fails closed.
    let both_modes = srv
        .client
        .post(srv.url(&format!("/v1/workspaces/{ws_id}/resources/res_team_doc_01/envelopes")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_01",
            "key_version": 1,
            "device_id": "dev_m5_owner",
            "envelopes": [build_real_wrapped_envelope_json(&owner.user_id, "dev_m5_owner", owner_kp.public_key(), &doc_dek, 1, b"aad").0],
            "workspace_wrapped_dek": wwd_json,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(both_modes.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        both_modes.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_KEY_ENVELOPE_MODE"
    );

    // 6. Upload team-pool document with O(1) workspace_wrapped_dek (zero per-device fan-out!).
    let doc_plaintext = b"Milestone 5 zero-knowledge team-pool document payload!";
    let payload_key = PayloadKey::from_secret_buffer(doc_dek.try_clone().unwrap()).unwrap();
    let encrypted_blob = encrypt_bytes(
        CipherSuite::ChaCha20Poly1305,
        &payload_key,
        b"res_team_doc_01",
        doc_plaintext,
    )
    .unwrap();

    let create_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc_01/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_01",
            "key_version": 1,
            "classification_tags": ["tier:team"],
            "device_id": "dev_m5_owner",
            "workspace_wrapped_dek": wwd_json,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_doc.status(), StatusCode::CREATED);
    let create_doc_body: Value = create_doc.json().await.unwrap();
    assert_eq!(create_doc_body["workspace_wrapped"], true);
    assert_eq!(create_doc_body["stored_envelopes"], 0);
    assert_eq!(create_doc_body["wk_version"], 1);
    assert!(
        create_doc_body["workspace_wrapped_dek_id"]
            .as_str()
            .is_some()
    );

    // 7. Sharing per-device envelopes onto a team-pool version fails closed (409 TEAM_POOL_RESOURCE_SHARE_CONFLICT).
    let bad_share = srv
        .client
        .post(srv.url(&format!("/v1/workspaces/{ws_id}/resources/res_team_doc_01/share")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_m5_owner",
            "envelopes": [build_real_wrapped_envelope_json(&teammate.user_id, "dev_m5_mate", mate_kp.public_key(), &doc_dek, 1, b"aad").0],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_share.status(), StatusCode::CONFLICT);
    assert_eq!(
        bad_share.json::<Value>().await.unwrap()["error"]["code"],
        "TEAM_POOL_RESOURCE_SHARE_CONFLICT"
    );

    // 8. Teammate performs ephemeral exchange -> retrieve -> offline Ed25519 claim verify -> real unwrap -> blob decrypt!
    let exch: Value = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&teammate.access_token)
        .header(STEP_UP_HEADER, &teammate.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc_01",
            "device_id": "dev_m5_mate",
            "access_mode": "editable",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let retrieved_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&teammate.access_token)
        .header(STEP_UP_HEADER, &teammate.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc_01",
            "device_id": "dev_m5_mate",
            "exchange_session_id": exch["exchange_session_id"],
            "retrieval_nonce": exch["retrieval_nonce"],
            "access_mode": "editable",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(retrieved_resp.status(), StatusCode::OK);
    let retrieved: Value = retrieved_resp.json().await.unwrap();
    assert_eq!(retrieved["envelopes"].as_array().unwrap().len(), 0);
    assert_eq!(retrieved["current_wk_version"], 1);
    assert_eq!(retrieved["workspace_wrapped_dek"]["wk_version"], 1);

    // Offline Ed25519 verification of SignedCapabilityClaim (verifies CapabilityClaims schema unchanged!).
    let cap_pub: CapabilityPublicKeyResponse = srv
        .client
        .get(srv.url("/v1/keys/capability-public-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verifying_key = CapabilityVerifyingKey::from_b64(&cap_pub.public_key_b64).unwrap();
    let signed_claim: SignedCapabilityClaim =
        serde_json::from_value(retrieved["capability_claim"].clone()).unwrap();
    signed_claim.verify(&verifying_key).unwrap();
    assert_eq!(signed_claim.claims.access_mode, AccessMode::Editable);

    // Real client-side unwrap of WorkspaceWrappedDek and payload decryption.
    let unwrapped_dek = unwrap_response_workspace_wrapped_dek(
        &retrieved["workspace_wrapped_dek"],
        &wkek_v1,
        ws_id,
        "res_team_doc_01",
        1,
        1,
    );
    let recovered_pk = PayloadKey::from_secret_buffer(unwrapped_dek).unwrap();
    let decrypted = decrypt_bytes(&recovered_pk, b"res_team_doc_01", &encrypted_blob).unwrap();
    assert_eq!(decrypted.as_slice(), doc_plaintext);

    // 9. Restricted-resource isolation: Owner uploads a restricted per-device doc ONLY for Owner.
    // Teammate holds WKEK v1 and has Editor role in workspace, yet receives ZERO key material!
    let restricted_dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let (owner_only_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_m5_owner",
        owner_kp.public_key(),
        &restricted_dek,
        1,
        b"restricted-aad",
    );
    let create_restricted = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_exec_restricted/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_exec_01",
            "key_version": 1,
            "classification_tags": ["tier:restricted"],
            "device_id": "dev_m5_owner",
            "envelopes": [owner_only_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_restricted.status(), StatusCode::CREATED);

    let mate_restricted: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_exec_restricted?workspace_id={ws_id}&device_id=dev_m5_mate"
        )))
        .bearer_auth(&teammate.access_token)
        .header(STEP_UP_HEADER, &teammate.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mate_restricted["envelopes"].as_array().unwrap().len(), 0);
    assert!(
        mate_restricted.get("workspace_wrapped_dek").is_none(),
        "restricted resource must NEVER expose workspace_wrapped_dek"
    );

    // 10. Policy-before-vault on team-pool denials: explicit ABAC Deny and Viewer requesting Editable -> 403 + 0 vault reads!
    let deny_rule_resp = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "resource_id": "res_team_doc_01",
            "effect": "deny",
            "priority": 1,
            "condition": { "type": "resource_has_any_tag", "tags": ["tier:team"] },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_rule_resp.status(), StatusCode::CREATED);

    srv.key_vault.reset_list_envelopes_count();
    let viewer_edit_denied = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc_01?workspace_id={ws_id}&device_id=dev_m5_viewer&access_mode=editable"
        )))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_edit_denied.status(), StatusCode::FORBIDDEN);
    let teammate_abac_denied = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc_01?workspace_id={ws_id}&device_id=dev_m5_mate"
        )))
        .bearer_auth(&teammate.access_token)
        .header(STEP_UP_HEADER, &teammate.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(teammate_abac_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        teammate_abac_denied.json::<Value>().await.unwrap()["error"]["code"],
        "EXPLICIT_ABAC_DENY"
    );
    assert_eq!(
        srv.key_vault.list_envelopes_count(),
        0,
        "wrapped_key_envelopes must NOT be queried on policy denial"
    );
    assert_eq!(
        srv.key_vault.workspace_wrapped_dek_reads_count(),
        0,
        "workspace_wrapped_deks must NOT be queried on policy denial"
    );

    // Verify hash-chained audit log integrity and zero secret/ciphertext leakage!
    let audit_entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&audit_entries).unwrap();
    let audit_dump = serde_json::to_string(&audit_entries).unwrap();
    let ct_b64 = wwd_json["wrapped_dek_ciphertext_b64"].as_str().unwrap();
    let nonce_b64 = wwd_json["nonce_b64"].as_str().unwrap();
    let tag_b64 = wwd_json["integrity_tag_b64"].as_str().unwrap();
    assert!(!audit_dump.contains(ct_b64));
    assert!(!audit_dump.contains(nonce_b64));
    assert!(!audit_dump.contains(tag_b64));
}

#[tokio::test]
async fn workspace_wkek_rotation_revocation_stale_version_rejection_and_editor_lazy_rotation() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("rot_admin", "StrongAdmin!2026", true)
        .await;
    let owner = srv
        .provision_actor("rot_owner", "StrongOwner!2026", false)
        .await;
    let removed = srv
        .provision_actor("rot_removed", "StrongRemoved!2026", false)
        .await;
    let editor = srv
        .provision_actor("rot_editor", "StrongEditor!2026", false)
        .await;
    let viewer = srv
        .provision_actor("rot_viewer", "StrongViewer!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let removed_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let viewer_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    srv.enroll_device(&owner, "dev_rot_owner", &owner_kp).await;
    srv.enroll_device(&removed, "dev_rot_removed", &removed_kp)
        .await;
    srv.enroll_device(&editor, "dev_rot_editor", &editor_kp)
        .await;
    srv.enroll_device(&viewer, "dev_rot_viewer", &viewer_kp)
        .await;

    // Exercise BOTH canonical `res_workspace_manifest` and legacy `__workspace_manifest__`!
    for (ws_id, manifest_res_id) in [
        ("ws_m5_rot_canonical", WORKSPACE_MANIFEST_RESOURCE_ID),
        ("ws_m5_rot_legacy", LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID),
    ] {
        srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
            .await;
        srv.assign_role(&admin, ws_id, &removed.user_id, "editor")
            .await;
        srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
            .await;
        srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
            .await;

        let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let wkek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let dek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let dek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

        // Create manifest v1 for owner, removed, editor, viewer.
        let v1_envs: Vec<Value> = [
            (&owner.user_id, "dev_rot_owner", owner_kp.public_key()),
            (&removed.user_id, "dev_rot_removed", removed_kp.public_key()),
            (&editor.user_id, "dev_rot_editor", editor_kp.public_key()),
            (&viewer.user_id, "dev_rot_viewer", viewer_kp.public_key()),
        ]
        .into_iter()
        .map(|(uid, did, pk)| {
            build_real_wrapped_envelope_json(uid, did, pk, &wkek_v1, 1, b"wkek-v1").0
        })
        .collect();
        let create_m = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{manifest_res_id}/envelopes"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_m_v1",
                "key_version": 1,
                "device_id": "dev_rot_owner",
                "envelopes": v1_envs,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_m.status(), StatusCode::CREATED);

        // Create pre-rotation team-pool document wrapped under WKEK v1.
        let wwd_v1 = build_real_workspace_wrapped_dek_json(
            ws_id,
            "res_doc_pre_rot",
            &wkek_v1,
            &dek_v1,
            1,
            1,
            CipherSuite::Aes256Gcm,
            CipherSuite::Aes256Gcm,
        );
        let create_doc = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/res_doc_pre_rot/envelopes"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_doc_v1",
                "key_version": 1,
                "device_id": "dev_rot_owner",
                "workspace_wrapped_dek": wwd_v1,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_doc.status(), StatusCode::CREATED);

        // Owner revokes `removed` teammate's role & WKEK envelopes directly (no global admin needed!).
        let revoke_removed = srv
            .client
            .delete(srv.url(&format!("/v1/policies/{ws_id}/roles/{}", removed.user_id)))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(revoke_removed.status(), StatusCode::OK);
        let revoke_body: Value = revoke_removed.json().await.unwrap();
        assert_eq!(revoke_body["revoked"], true);
        assert_eq!(revoke_body["revoked_envelopes"], 1);

        // Removed user is immediately blocked on veil-server with 0 vault reads!
        srv.key_vault.reset_list_envelopes_count();
        let blocked = srv
            .client
            .get(srv.url(&format!(
                "/v1/keys/envelopes/res_doc_pre_rot?workspace_id={ws_id}&device_id=dev_rot_removed"
            )))
            .bearer_auth(&removed.access_token)
            .header(STEP_UP_HEADER, &removed.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        assert_eq!(srv.key_vault.list_envelopes_count(), 0);

        // Manifest rotation rejects including revoked member (409 RECIPIENT_NOT_IN_WORKSPACE).
        let bad_recipient_rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_res_id,
                "new_blob_id": "blob_m_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_rot_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner.user_id, "dev_rot_owner", owner_kp.public_key(), &wkek_v2, 2, b"wkek-v2").0,
                    build_real_wrapped_envelope_json(&removed.user_id, "dev_rot_removed", removed_kp.public_key(), &wkek_v2, 2, b"wkek-v2").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_recipient_rot.status(), StatusCode::CONFLICT);
        assert_eq!(
            bad_recipient_rot.json::<Value>().await.unwrap()["error"]["code"],
            "RECIPIENT_NOT_IN_WORKSPACE"
        );

        // Manifest rotation rejects version skip (1 -> 3 => 409 INVALID_WK_VERSION_STEP).
        let skip_rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_res_id,
                "new_blob_id": "blob_m_v3",
                "new_key_version": 3,
                "device_id": "dev_rot_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner.user_id, "dev_rot_owner", owner_kp.public_key(), &wkek_v2, 3, b"wkek-v3").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(skip_rot.status(), StatusCode::CONFLICT);
        assert_eq!(
            skip_rot.json::<Value>().await.unwrap()["error"]["code"],
            "INVALID_WK_VERSION_STEP"
        );

        // Editor is denied rotating the workspace manifest (403).
        let editor_manifest_rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_res_id,
                "new_blob_id": "blob_m_v2",
                "new_key_version": 2,
                "device_id": "dev_rot_editor",
                "envelopes": [
                    build_real_wrapped_envelope_json(&editor.user_id, "dev_rot_editor", editor_kp.public_key(), &wkek_v2, 2, b"wkek-v2").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(editor_manifest_rot.status(), StatusCode::FORBIDDEN);

        // Owner rotates manifest WKEK v1 -> v2 for remaining members (owner, editor, viewer).
        let v2_envs: Vec<Value> = [
            (&owner.user_id, "dev_rot_owner", owner_kp.public_key()),
            (&editor.user_id, "dev_rot_editor", editor_kp.public_key()),
            (&viewer.user_id, "dev_rot_viewer", viewer_kp.public_key()),
        ]
        .into_iter()
        .map(|(uid, did, pk)| {
            build_real_wrapped_envelope_json(uid, did, pk, &wkek_v2, 2, b"wkek-v2").0
        })
        .collect();
        let rot_manifest = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_res_id,
                "new_blob_id": "blob_m_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_rot_owner",
                "envelopes": v2_envs,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rot_manifest.status(), StatusCode::OK);
        let rot_m_body: Value = rot_manifest.json().await.unwrap();
        assert_eq!(rot_m_body["current_key_version"], 2);
        assert_eq!(rot_m_body["revoked_previous_envelopes"], 3);
        assert_eq!(rot_m_body["stored_new_envelopes"], 3);

        // Stale CAS manifest rotation (expected_current_key_version: 1) fails closed!
        let stale_cas = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_res_id,
                "new_blob_id": "blob_m_v3",
                "new_key_version": 3,
                "expected_current_key_version": 1,
                "device_id": "dev_rot_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner.user_id, "dev_rot_owner", owner_kp.public_key(), &wkek_v2, 3, b"wkek-v3").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_cas.status(), StatusCode::CONFLICT);
        assert_eq!(
            stale_cas.json::<Value>().await.unwrap()["error"]["code"],
            "STALE_WORKSPACE_KEY_VERSION"
        );

        // Stale wk_version = 1 on new document creation is rejected fail-closed!
        let stale_create = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/res_stale_doc/envelopes"
            )))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_stale_doc",
                "key_version": 1,
                "device_id": "dev_rot_editor",
                "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                    ws_id, "res_stale_doc", &wkek_v1, &dek_v1, 1, 1,
                    CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
                ),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_create.status(), StatusCode::CONFLICT);
        assert_eq!(
            stale_create.json::<Value>().await.unwrap()["error"]["code"],
            "STALE_WORKSPACE_KEY_VERSION"
        );

        // Remaining Editor retrieves pre-rotation doc (`wk_version = 1`, `current_wk_version = 2`),
        // resolves WKEK v1 via WrappedWorkspaceKeyLink chain, and unwraps DEK v1!
        let pre_rot_read: Value = srv
            .client
            .get(srv.url(&format!(
                "/v1/keys/envelopes/res_doc_pre_rot?workspace_id={ws_id}&device_id=dev_rot_editor&access_mode=editable"
            )))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pre_rot_read["current_wk_version"], 2);
        assert_eq!(pre_rot_read["workspace_wrapped_dek"]["wk_version"], 1);

        let chain_link =
            WrappedWorkspaceKeyLink::wrap(&wkek_v1, &wkek_v2, ws_id, 1, 2, CipherSuite::Aes256Gcm)
                .unwrap();
        let resolved_wk1 = resolve_workspace_key_version(
            &wkek_v2,
            2,
            1,
            ws_id,
            &[chain_link],
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        let unwrapped_v1 = unwrap_response_workspace_wrapped_dek(
            &pre_rot_read["workspace_wrapped_dek"],
            &resolved_wk1,
            ws_id,
            "res_doc_pre_rot",
            1,
            1,
        );
        assert_eq!(unwrapped_v1, dek_v1);

        // Viewer is still DENIED lazy team-pool rotation (403).
        let viewer_lazy_rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&viewer.access_token)
            .header(STEP_UP_HEADER, &viewer.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": "res_doc_pre_rot",
                "new_blob_id": "blob_doc_v2",
                "new_key_version": 2,
                "device_id": "dev_rot_viewer",
                "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                    ws_id, "res_doc_pre_rot", &wkek_v2, &dek_v2, 2, 2,
                    CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
                ),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(viewer_lazy_rot.status(), StatusCode::FORBIDDEN);

        // Editor performs LAZY DEK rotation on save to `wk_version = 2`!
        let editor_lazy_rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": "res_doc_pre_rot",
                "new_blob_id": "blob_doc_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_rot_editor",
                "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                    ws_id, "res_doc_pre_rot", &wkek_v2, &dek_v2, 2, 2,
                    CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
                ),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(editor_lazy_rot.status(), StatusCode::OK);
        let lazy_body: Value = editor_lazy_rot.json().await.unwrap();
        assert_eq!(lazy_body["current_key_version"], 2);
        assert_eq!(lazy_body["revoked_previous_workspace_wrapped_deks"], 1);
        assert_eq!(lazy_body["wk_version"], 2);

        // Emergency revoke_all revokes active workspace_wrapped_dek too!
        let emergency_revoke = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/res_doc_pre_rot/revoke"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "revoke_all": true,
                "device_id": "dev_rot_owner",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(emergency_revoke.status(), StatusCode::OK);
        assert_eq!(
            emergency_revoke.json::<Value>().await.unwrap()["revoked_envelopes"],
            1
        );
    }
}

#[tokio::test]
async fn workspace_owner_and_admin_role_management_enforces_privilege_and_last_owner_guards() {
    let srv = KeyDistTestServer::spawn(false).await;
    let global_admin = srv
        .provision_actor("rm_global_admin", "StrongGlobal!2026", true)
        .await;
    let ws_owner = srv
        .provision_actor("rm_ws_owner", "StrongOwner!2026", false)
        .await;
    let ws_admin = srv
        .provision_actor("rm_ws_admin", "StrongWsAdmin!2026", false)
        .await;
    let ws_editor = srv
        .provision_actor("rm_ws_editor", "StrongEditor!2026", false)
        .await;
    let newcomer = srv
        .provision_actor("rm_newcomer", "StrongNew!2026", false)
        .await;

    let ws_id = "ws_m5_role_mgmt";
    srv.assign_role(&global_admin, ws_id, &ws_owner.user_id, "owner")
        .await;

    // Workspace Owner (non-global-admin) lists roles and grants Admin + Editor roles with step-up TOTP.
    let list_ok = srv
        .client
        .get(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&ws_owner.access_token)
        .header(STEP_UP_HEADER, &ws_owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(list_ok.status(), StatusCode::OK);

    srv.assign_role(&ws_owner, ws_id, &ws_admin.user_id, "admin")
        .await;
    srv.assign_role(&ws_owner, ws_id, &ws_editor.user_id, "editor")
        .await;

    // Workspace Editor is rejected with 403 ADMIN_REQUIRED.
    let editor_denied = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&ws_editor.access_token)
        .header(STEP_UP_HEADER, &ws_editor.step_up_token)
        .json(&json!({ "user_id": newcomer.user_id, "role": "viewer" }))
        .send()
        .await
        .unwrap();
    assert_eq!(editor_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        editor_denied.json::<Value>().await.unwrap()["error"]["code"],
        "ADMIN_REQUIRED"
    );

    // Workspace Admin CAN onboard a viewer, but CANNOT grant Owner or revoke Owner!
    srv.assign_role(&ws_admin, ws_id, &newcomer.user_id, "viewer")
        .await;

    let admin_grant_owner = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .json(&json!({ "user_id": newcomer.user_id, "role": "owner" }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_grant_owner.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        admin_grant_owner.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    let admin_revoke_owner = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws_id}/roles/{}", ws_owner.user_id)))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_revoke_owner.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        admin_revoke_owner.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    // Last active Owner cannot revoke or demote themselves!
    let revoke_last_owner = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws_id}/roles/{}", ws_owner.user_id)))
        .bearer_auth(&ws_owner.access_token)
        .header(STEP_UP_HEADER, &ws_owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_last_owner.status(), StatusCode::CONFLICT);
    assert_eq!(
        revoke_last_owner.json::<Value>().await.unwrap()["error"]["code"],
        "LAST_WORKSPACE_OWNER"
    );

    let demote_last_owner = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&ws_owner.access_token)
        .header(STEP_UP_HEADER, &ws_owner.step_up_token)
        .json(&json!({ "user_id": ws_owner.user_id, "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(demote_last_owner.status(), StatusCode::CONFLICT);
    assert_eq!(
        demote_last_owner.json::<Value>().await.unwrap()["error"]["code"],
        "LAST_WORKSPACE_OWNER"
    );

    // Workspace Admin CAN revoke newcomer's viewer role cleanly.
    let admin_revoke_viewer = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws_id}/roles/{}", newcomer.user_id)))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_revoke_viewer.status(), StatusCode::OK);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn team_pool_rotation_policy_before_vault_stale_wk_409_and_manifest_membership_guards() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("sec_reg_admin", "StrongAdmin!2026", true)
        .await;
    let owner = srv
        .provision_actor("sec_reg_owner", "StrongOwner!2026", false)
        .await;
    let editor = srv
        .provision_actor("sec_reg_editor", "StrongEditor!2026", false)
        .await;
    let viewer = srv
        .provision_actor("sec_reg_viewer", "StrongViewer!2026", false)
        .await;
    let guest = srv
        .provision_actor("sec_reg_guest", "StrongGuest!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let viewer_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let guest_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    srv.enroll_device(&owner, "dev_sec_owner", &owner_kp).await;
    srv.enroll_device(&editor, "dev_sec_editor", &editor_kp)
        .await;
    srv.enroll_device(&viewer, "dev_sec_viewer", &viewer_kp)
        .await;
    srv.enroll_device(&guest, "dev_sec_guest", &guest_kp).await;

    let ws_id = "ws_m5_sec_regression";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;
    srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
        .await;
    // Assign `guest` ONLY a single-resource role (NO workspace-level role!).
    let assign_guest = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "user_id": guest.user_id,
            "role": "viewer",
            "resource_id": "res_restricted_doc",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign_guest.status(), StatusCode::CREATED);

    let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let wkek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let wkek_v3 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let dek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let dek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

    // 1. Viewer attempting to initialize `res_workspace_manifest` is denied with 403.
    let viewer_init_manifest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_hijack_m_v1",
            "key_version": 1,
            "device_id": "dev_sec_viewer",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &viewer.user_id, "dev_sec_viewer", viewer_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_init_manifest.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        viewer_init_manifest.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );

    // 2a. Manifest CREATE rejects a user holding ONLY a resource-scoped role (409 RECIPIENT_NOT_IN_WORKSPACE).
    let create_manifest_with_guest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_m_v1",
            "key_version": 1,
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
                build_real_wrapped_envelope_json(
                    &guest.user_id, "dev_sec_guest", guest_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_manifest_with_guest.status(), StatusCode::CONFLICT);
    assert_eq!(
        create_manifest_with_guest.json::<Value>().await.unwrap()["error"]["code"],
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // Owner creates manifest v1 cleanly for workspace-level members (owner + editor).
    let create_manifest_ok = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_m_v1",
            "key_version": 1,
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
                build_real_wrapped_envelope_json(
                    &editor.user_id, "dev_sec_editor", editor_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_manifest_ok.status(), StatusCode::CREATED);

    // 1b. Editor is denied manifest SHARE (403 ROLE_INSUFFICIENT) and manifest ROTATE (403 ROLE_INSUFFICIENT).
    let editor_share_manifest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "device_id": "dev_sec_editor",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &viewer.user_id, "dev_sec_viewer", viewer_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(editor_share_manifest.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        editor_share_manifest.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );

    let editor_rotate_manifest = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_m_v2_editor",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_sec_editor",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &editor.user_id, "dev_sec_editor", editor_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(editor_rotate_manifest.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        editor_rotate_manifest.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );

    // 2b. Manifest SHARE rejects the resource-only guest (409 RECIPIENT_NOT_IN_WORKSPACE).
    let share_manifest_with_guest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &guest.user_id, "dev_sec_guest", guest_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_manifest_with_guest.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_manifest_with_guest.json::<Value>().await.unwrap()["error"]["code"],
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // 2c. Manifest ROTATE rejects the resource-only guest (409 RECIPIENT_NOT_IN_WORKSPACE).
    let rotate_manifest_with_guest = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_m_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
                build_real_wrapped_envelope_json(
                    &guest.user_id, "dev_sec_guest", guest_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_manifest_with_guest.status(), StatusCode::CONFLICT);
    assert_eq!(
        rotate_manifest_with_guest.json::<Value>().await.unwrap()["error"]["code"],
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // Create team-pool doc at v1 (wk_version = 1) and restricted doc at v1 (per-device envelope).
    let create_team_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_v1",
            "key_version": 1,
            "device_id": "dev_sec_owner",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v1, 1, 1,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_team_doc.status(), StatusCode::CREATED);

    let create_restricted_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_restricted_doc/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_rest_v1",
            "key_version": 1,
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &dek_v1, 1, b"rest-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_restricted_doc.status(), StatusCode::CREATED);

    // Rotate manifest WKEK v1 -> v2 cleanly covering 100% of active workspace-level member devices.
    let rotate_manifest_ok = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_m_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
                build_real_wrapped_envelope_json(
                    &editor.user_id, "dev_sec_editor", editor_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
                build_real_wrapped_envelope_json(
                    &viewer.user_id, "dev_sec_viewer", viewer_kp.public_key(), &wkek_v2, 2, b"wkek-v2"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_manifest_ok.status(), StatusCode::OK);

    // 3. Viewer calling POST /v1/keys/rotate with workspace_wrapped_dek -> 403 ROLE_INSUFFICIENT
    // with STRICTLY ZERO workspace_wrapped_dek vault reads (Policy-Before-Vault)!
    srv.key_vault.reset_list_envelopes_count();
    let viewer_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc",
            "new_blob_id": "blob_team_v2",
            "new_key_version": 2,
            "device_id": "dev_sec_viewer",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v2, &dek_v2, 2, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_rot.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        viewer_rot.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );
    assert_eq!(
        srv.key_vault.workspace_wrapped_dek_reads_count(),
        0,
        "Viewer rotate denial MUST perform 0 workspace_wrapped_dek vault reads"
    );

    // 4. Editor rotating an existing team-pool doc with STALE wk_version=1 (while active is 2)
    // MUST return 409 STALE_WORKSPACE_KEY_VERSION (never 403)!
    let editor_stale_wk = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc",
            "new_blob_id": "blob_team_v2_stale",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_sec_editor",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v2, 1, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(editor_stale_wk.status(), StatusCode::CONFLICT);
    assert_eq!(
        editor_stale_wk.json::<Value>().await.unwrap()["error"]["code"],
        "STALE_WORKSPACE_KEY_VERSION"
    );

    // 5. Editor rotating a RESTRICTED doc with workspace_wrapped_dek (even with fresh wk_version=2)
    // MUST fail closed with 403 ROLE_INSUFFICIENT and leave restricted doc untouched at v1!
    let editor_restricted_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_restricted_doc",
            "new_blob_id": "blob_rest_hijack",
            "new_key_version": 2,
            "device_id": "dev_sec_editor",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_restricted_doc", &wkek_v2, &dek_v2, 2, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(editor_restricted_rot.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        editor_restricted_rot.json::<Value>().await.unwrap()["error"]["code"],
        "ROLE_INSUFFICIENT"
    );

    // Verify restricted doc is still at v1 with no workspace_wrapped_dek.
    let check_restricted = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_restricted_doc?workspace_id={ws_id}&device_id=dev_sec_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(check_restricted.status(), StatusCode::OK);
    let check_body: Value = check_restricted.json().await.unwrap();
    assert_eq!(check_body["current_key_version"], 1);
    assert!(check_body["workspace_wrapped_dek"].is_null());
    assert_eq!(check_body["envelopes"].as_array().unwrap().len(), 1);

    // 6. Emergency-revoked team-pool doc still rejects /share on the revoked v1 slot.
    let revoke_team_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc/revoke"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({ "revoke_all": true, "device_id": "dev_sec_owner" }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_team_doc.status(), StatusCode::OK);

    let share_after_revoke = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc/share"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_sec_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_sec_owner", owner_kp.public_key(), &wkek_v3, 1, b"bad-share"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_after_revoke.status(), StatusCode::CONFLICT);
    assert_eq!(
        share_after_revoke.json::<Value>().await.unwrap()["error"]["code"],
        "TEAM_POOL_RESOURCE_SHARE_CONFLICT"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m5_followup_manifest_lockdown_workspace_membership_and_cascade_revocation() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_m5_fix", "AdminM5FixPass!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_m5_fix", "OwnerM5FixPass!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_m5_fix", "EditorM5FixPass!2026", false)
        .await;
    let guest = srv
        .provision_actor("guest_m5_fix", "GuestM5FixPass!2026", false)
        .await;
    let dual_member = srv
        .provision_actor("dual_m5_fix", "DualM5FixPass!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let guest_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dual_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    srv.enroll_device(&owner, "dev_fix_owner", &owner_kp).await;
    srv.enroll_device(&editor, "dev_fix_editor", &editor_kp)
        .await;
    srv.enroll_device(&guest, "dev_fix_guest", &guest_kp).await;
    srv.enroll_device(&dual_member, "dev_fix_dual", &dual_kp)
        .await;

    let ws_id = "ws_m5_followup_lockdown";

    // Assign workspace roles: owner=owner, editor=editor, dual_member=editor.
    for (uid, role) in [
        (&owner.user_id, "owner"),
        (&editor.user_id, "editor"),
        (&dual_member.user_id, "editor"),
    ] {
        let resp = srv
            .client
            .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "user_id": uid, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Resource-scoped role assignment targeting manifest IDs (canonical & legacy) MUST be rejected via HTTP.
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let resp = srv
            .client
            .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "user_id": guest.user_id,
                "role": "owner",
                "resource_id": manifest_id,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "RESERVED_MANIFEST_RESOURCE_ID"
        );
    }

    // Defense-in-depth: seed legacy/direct-DB resource-scoped Owner roles on both manifest IDs
    // so we prove EVERY manifest endpoint ignores resource-scoped manifest roles and enforces
    // `PolicyScope::Workspace`.
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        srv.policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: WorkspaceId::new(ws_id).unwrap(),
                resource_id: Some(ResourceId::new(manifest_id).unwrap()),
                user_id: UserId::new(&guest.user_id).unwrap(),
                role: WorkspaceRole::Owner,
                granted_by: UserId::new(&admin.user_id).unwrap(),
                granted_at: srv.clock.now(),
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    // Give `guest` resource-scoped roles ONLY (no workspace-level role).
    for (res_id, role) in [
        ("res_team_doc", "editor"),
        ("res_guest_team_create", "editor"),
        ("res_restricted_guest_doc", "viewer"),
    ] {
        let resp = srv
            .client
            .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "user_id": guest.user_id,
                "role": role,
                "resource_id": res_id,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Give `dual_member` an extra resource-scoped editor role on `res_team_doc` to verify cascade revocation.
    let assign_dual_res = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "user_id": dual_member.user_id,
            "role": "editor",
            "resource_id": "res_team_doc",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign_dual_res.status(), StatusCode::CREATED);

    let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let dek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let dek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

    // [Item 1a] Workspace Editor MUST be denied 403 on manifest creation (both canonical & legacy).
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let editor_init = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{manifest_id}/envelopes"
            )))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_editor_hijack",
                "key_version": 1,
                "device_id": "dev_fix_editor",
                "envelopes": [
                    build_real_wrapped_envelope_json(
                        &editor.user_id, "dev_fix_editor", editor_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                    ).0
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(editor_init.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            editor_init.json::<Value>().await.unwrap()["error"]["code"],
            "ROLE_INSUFFICIENT"
        );
    }

    // [Item 1b] Resource-only Owner on `res_workspace_manifest` MUST also be denied 403 (workspace scope required).
    let guest_init = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_guest_hijack",
            "key_version": 1,
            "device_id": "dev_fix_guest",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_fix_owner", owner_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(guest_init.status(), StatusCode::FORBIDDEN);

    // [Item 1c] Manifest creation with key_version != 1 (e.g. 2 or i32::MAX) rejected fail-closed with 400.
    for bad_ver in [2u32, i32::MAX as u32] {
        let bad_init = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_bad_ver",
                "key_version": bad_ver,
                "device_id": "dev_fix_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(
                        &owner.user_id, "dev_fix_owner", owner_kp.public_key(), &wkek_v1, bad_ver, b"wkek-bad"
                    ).0
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_init.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_init.json::<Value>().await.unwrap()["error"]["code"],
            "INVALID_KEY_VERSION"
        );
    }

    // Owner initializes manifest cleanly at key_version = 1.
    let owner_init = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_m_v1",
            "key_version": 1,
            "device_id": "dev_fix_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_fix_owner", owner_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
                build_real_wrapped_envelope_json(
                    &dual_member.user_id, "dev_fix_dual", dual_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(owner_init.status(), StatusCode::CREATED);

    // Resource-only Owner on manifest IDs (canonical & legacy) MUST be denied 403 NO_ROLE_ASSIGNMENT
    // across ALL manifest endpoints (share, rotate, revoke, exchange session, envelope retrieve, and
    // cross-user device-key lookup), proving every handler evaluates `PolicyScope::Workspace`.
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let guest_share_manifest = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{manifest_id}/share"
            )))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .json(&json!({
                "device_id": "dev_fix_guest",
                "envelopes": [
                    build_real_wrapped_envelope_json(
                        &editor.user_id, "dev_fix_editor", editor_kp.public_key(), &wkek_v1, 1, b"wkek-v1"
                    ).0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(guest_share_manifest.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_share_manifest.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );

        let guest_rotate_manifest = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_id,
                "new_blob_id": "blob_m_v2_guest_hijack",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_fix_guest",
                "envelopes": [
                    build_real_wrapped_envelope_json(
                        &owner.user_id, "dev_fix_owner", owner_kp.public_key(), &wkek_v1, 2, b"wkek-v2"
                    ).0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(guest_rotate_manifest.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_rotate_manifest.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );

        let guest_revoke_manifest = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{manifest_id}/revoke"
            )))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .json(&json!({
                "device_id": "dev_fix_guest",
                "revoke_all": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(guest_revoke_manifest.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_revoke_manifest.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );

        let guest_exchange_manifest = srv
            .client
            .post(srv.url("/v1/keys/exchange/session"))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": manifest_id,
                "device_id": "dev_fix_guest",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(guest_exchange_manifest.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_exchange_manifest.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );

        let guest_get_manifest = srv
            .client
            .get(srv.url(&format!(
                "/v1/keys/envelopes/{manifest_id}?workspace_id={ws_id}&device_id=dev_fix_guest"
            )))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(guest_get_manifest.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_get_manifest.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );

        let guest_enum_device_keys = srv
            .client
            .get(srv.url(&format!(
                "/v1/users/{}/devices/public-keys?workspace_id={ws_id}&resource_id={manifest_id}&device_id=dev_fix_guest",
                owner.user_id
            )))
            .bearer_auth(&guest.access_token)
            .header(STEP_UP_HEADER, &guest.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(guest_enum_device_keys.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            guest_enum_device_keys.json::<Value>().await.unwrap()["error"]["code"],
            "NO_ROLE_ASSIGNMENT"
        );
    }

    // Owner creates 1 team-pool doc (`res_team_doc`) and 1 restricted doc (`res_restricted_guest_doc` for guest).
    let create_team = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_team_doc/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_v1",
            "key_version": 1,
            "device_id": "dev_fix_owner",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v1, 1, 1,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_team.status(), StatusCode::CREATED);

    let create_restricted = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_restricted_guest_doc/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_rest_v1",
            "key_version": 1,
            "device_id": "dev_fix_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(
                    &owner.user_id, "dev_fix_owner", owner_kp.public_key(), &dek_v1, 1, b"rest-v1"
                ).0,
                build_real_wrapped_envelope_json(
                    &guest.user_id, "dev_fix_guest", guest_kp.public_key(), &dek_v1, 1, b"rest-v1"
                ).0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_restricted.status(), StatusCode::CREATED);

    // [Item 3a] Resource-only guest CANNOT create, retrieve, or rotate a workspace_wrapped_dek resource.
    let guest_create_team = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_guest_team_create/envelopes"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_guest_team",
            "key_version": 1,
            "device_id": "dev_fix_guest",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_guest_team_create", &wkek_v1, &dek_v1, 1, 1,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(guest_create_team.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        guest_create_team.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_MEMBERSHIP_REQUIRED"
    );

    let guest_get_team = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc?workspace_id={ws_id}&device_id=dev_fix_guest"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_get_team.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        guest_get_team.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_MEMBERSHIP_REQUIRED"
    );

    let guest_rotate_team = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc",
            "new_blob_id": "blob_guest_corrupt",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_fix_guest",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v2, 1, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(guest_rotate_team.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        guest_rotate_team.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_MEMBERSHIP_REQUIRED"
    );

    // Resource-only guest CAN still fetch their restricted per-device doc, with current_wk_version == null!
    let guest_get_restricted = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_restricted_guest_doc?workspace_id={ws_id}&device_id=dev_fix_guest"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_get_restricted.status(), StatusCode::OK);
    let guest_rest_body: Value = guest_get_restricted.json().await.unwrap();
    assert!(guest_rest_body["workspace_wrapped_dek"].is_null());
    assert!(guest_rest_body["current_wk_version"].is_null());
    assert_eq!(guest_rest_body["envelopes"].as_array().unwrap().len(), 1);

    // [Item 3b] Revoking `dual_member`'s workspace-level role MUST cascade-revoke their resource-scoped role too!
    let dual_before = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc?workspace_id={ws_id}&device_id=dev_fix_dual"
        )))
        .bearer_auth(&dual_member.access_token)
        .header(STEP_UP_HEADER, &dual_member.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dual_before.status(), StatusCode::OK);

    let revoke_dual = srv
        .client
        .delete(srv.url(&format!(
            "/v1/policies/{ws_id}/roles/{}",
            dual_member.user_id
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_dual.status(), StatusCode::OK);

    // Immediately denied on both team-pool retrieval and team-pool rotate (no lingering resource role!).
    let dual_after_get = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc?workspace_id={ws_id}&device_id=dev_fix_dual"
        )))
        .bearer_auth(&dual_member.access_token)
        .header(STEP_UP_HEADER, &dual_member.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dual_after_get.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        dual_after_get.json::<Value>().await.unwrap()["error"]["code"],
        "NO_ROLE_ASSIGNMENT"
    );

    let dual_after_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&dual_member.access_token)
        .header(STEP_UP_HEADER, &dual_member.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc",
            "new_blob_id": "blob_dual_corrupt",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_fix_dual",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v2, 1, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dual_after_rot.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        dual_after_rot.json::<Value>().await.unwrap()["error"]["code"],
        "NO_ROLE_ASSIGNMENT"
    );

    // [Item 8] `expected_current_key_version: 0` MUST be rejected with 400 INVALID_KEY_VERSION.
    let zero_cas = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_team_doc",
            "new_blob_id": "blob_zero_cas",
            "new_key_version": 2,
            "expected_current_key_version": 0,
            "device_id": "dev_fix_owner",
            "workspace_wrapped_dek": build_real_workspace_wrapped_dek_json(
                ws_id, "res_team_doc", &wkek_v1, &dek_v2, 1, 2,
                CipherSuite::Aes256Gcm, CipherSuite::Aes256Gcm,
            ),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(zero_cas.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        zero_cas.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_KEY_VERSION"
    );

    // `workspace_only: true` cannot be combined with `resource_id`.
    let bad_ws_only = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "user_id": guest.user_id,
            "resource_id": "res_restricted_guest_doc",
            "workspace_only": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ws_only.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_ws_only.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_REVOKE_SCOPE"
    );

    // Grant `guest` a temporary workspace-level role, then revoke it with `workspace_only: true`.
    // Their team-pool access must be blocked again while their pre-existing restricted-doc role
    // and per-device DEK envelope (`res_restricted_guest_doc`) remain completely intact.
    let grant_guest_ws = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "user_id": guest.user_id,
            "role": "editor",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_guest_ws.status(), StatusCode::CREATED);

    let revoke_guest_ws_only = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "user_id": guest.user_id,
            "workspace_only": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_guest_ws_only.status(), StatusCode::OK);
    let revoke_guest_body: Value = revoke_guest_ws_only.json().await.unwrap();
    assert_eq!(revoke_guest_body["revoked"], true);

    let guest_team_after_ws_only = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc?workspace_id={ws_id}&device_id=dev_fix_guest"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_team_after_ws_only.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        guest_team_after_ws_only.json::<Value>().await.unwrap()["error"]["code"],
        "WORKSPACE_MEMBERSHIP_REQUIRED"
    );

    let guest_restricted_after_ws_only = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_restricted_guest_doc?workspace_id={ws_id}&device_id=dev_fix_guest"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_restricted_after_ws_only.status(), StatusCode::OK);
    let guest_restricted_body: Value = guest_restricted_after_ws_only.json().await.unwrap();
    assert_eq!(
        guest_restricted_body["envelopes"].as_array().unwrap().len(),
        1,
        "workspace_only rollback must preserve pre-existing restricted-document envelopes"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn post_quantum_hybrid_kem_enrollment_wrap_exchange_share_rotate_and_audit_zero_leak() {
    use veil_core::crypto::{
        HybridClientKeyPair, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN,
        unwrap_key_hybrid, wrap_key_hybrid_with_options,
    };

    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_pq@veil.test", "AdminPqPass!2026", true)
        .await;
    let alice = srv
        .provision_actor("alice_pq@veil.test", "AlicePqPass!2026", false)
        .await;
    let bob = srv
        .provision_actor("bob_pq@veil.test", "BobPqPass!2026", false)
        .await;

    let alice_pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let bob_pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let alice_classical_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();

    let alice_x25519_b64 = BASE64_STANDARD.encode(alice_pq_kp.public_key().x25519.as_bytes());
    let alice_mlkem_b64 = BASE64_STANDARD.encode(alice_pq_kp.public_key().ml_kem_768.as_bytes());
    let bob_x25519_b64 = BASE64_STANDARD.encode(bob_pq_kp.public_key().x25519.as_bytes());
    let bob_mlkem_b64 = BASE64_STANDARD.encode(bob_pq_kp.public_key().ml_kem_768.as_bytes());

    // 1. Reject invalid ML-KEM-768 public keys on enrollment (wrong length AND out-of-range mod-q=3329).
    let bad_len_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_pq_bad_len",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": alice_x25519_b64,
            "public_key_mlkem768_b64": BASE64_STANDARD.encode([0x11u8; ML_KEM_768_PUBLIC_KEY_LEN - 1]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_len_enroll.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_len_enroll.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_PUBLIC_KEY"
    );

    let bad_modq_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_pq_bad_modq",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": alice_x25519_b64,
            "public_key_mlkem768_b64": BASE64_STANDARD.encode([0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_modq_enroll.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_modq_enroll.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_PUBLIC_KEY"
    );

    // 2. Enroll hybrid PQ devices for Alice & Bob plus a classical device for Alice.
    let enroll_alice_pq = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_alice_pq",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": alice_x25519_b64,
            "public_key_mlkem768_b64": alice_mlkem_b64,
            "label": "Alice PQ Laptop",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_alice_pq.status(), StatusCode::OK);
    let enroll_alice_body: Value = enroll_alice_pq.json().await.unwrap();
    assert_eq!(enroll_alice_body["algorithm"], "x25519-mlkem768");
    assert_eq!(
        enroll_alice_body["public_key_mlkem768_b64"],
        alice_mlkem_b64
    );

    let enroll_bob_pq = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .json(&json!({
            "device_id": "dev_bob_pq",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": bob_x25519_b64,
            "public_key_mlkem768_b64": bob_mlkem_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_bob_pq.status(), StatusCode::OK);

    srv.enroll_device(&alice, "dev_alice_classic", &alice_classical_kp)
        .await;

    // 3. Verify GET /v1/devices and GET /v1/users/{id}/devices/public-keys return algorithm & ML-KEM key.
    let alice_devices: Value = srv
        .client
        .get(srv.url("/v1/devices"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pq_dev_entry = alice_devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == "dev_alice_pq")
        .unwrap();
    assert_eq!(pq_dev_entry["algorithm"], "x25519-mlkem768");
    assert_eq!(pq_dev_entry["public_key_mlkem768_b64"], alice_mlkem_b64);
    let classic_dev_entry = alice_devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == "dev_alice_classic")
        .unwrap();
    assert_eq!(classic_dev_entry["algorithm"], "x25519");
    assert!(classic_dev_entry.get("public_key_mlkem768_b64").is_none());

    let ws_id = "ws_pq_hybrid_e2e";
    let res_id = "res_pq_doc_01";
    srv.assign_role(&admin, ws_id, &alice.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &bob.user_id, "editor").await;

    let bob_pubkeys: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?workspace_id={ws_id}&device_id=dev_alice_pq",
            bob.user_id
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_pubkeys["devices"][0]["algorithm"], "x25519-mlkem768");
    assert_eq!(
        bob_pubkeys["devices"][0]["public_key_mlkem768_b64"],
        bob_mlkem_b64
    );

    // Helper to build a hybrid wrapped envelope JSON payload.
    let make_hybrid_input = |dek: &SecretBuffer,
                             recipient_user: &str,
                             recipient_device: &str,
                             kp: &HybridClientKeyPair,
                             alg: KeyWrapAlgorithm,
                             key_ver: u32|
     -> (Value, String) {
        let aad = format!("{ws_id}:{res_id}:{recipient_device}:v{key_ver}");
        let wrapped = wrap_key_hybrid_with_options(
            dek,
            kp.public_key(),
            WrapOptions {
                algorithm: alg,
                scope: EnvelopeScope::File,
                key_version: key_ver,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::BestEffort),
            },
        )
        .unwrap();
        let (ct_body, tag) = wrapped.wrapped_key_ciphertext.split_at(32);
        let kem_ct_b64 = BASE64_STANDARD.encode(wrapped.kem_ciphertext.as_ref().unwrap());
        let val = json!({
            "recipient_user_id": recipient_user,
            "recipient_device_id": recipient_device,
            "key_version": key_ver,
            "wrap_algorithm": alg.as_str(),
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
            "kem_ciphertext_b64": kem_ct_b64,
            "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct_body),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        });
        (val, kem_ct_b64)
    };

    // 4. Reject BOTH directions of device-vs-envelope algorithm mismatch (400 WRAP_ALGORITHM_DEVICE_MISMATCH).
    let dek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let (hybrid_for_classical_payload, _) = make_hybrid_input(
        &dek_v1,
        &alice.user_id,
        "dev_alice_classic",
        &alice_pq_kp,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        1,
    );
    let reject_hybrid_on_classic = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_pq_reject_1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq",
            "envelopes": [hybrid_for_classical_payload],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_hybrid_on_classic.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_hybrid_on_classic.json::<Value>().await.unwrap()["error"]["code"],
        "WRAP_ALGORITHM_DEVICE_MISMATCH"
    );

    // Classical wrap targeting hybrid device -> rejected fail-closed (no silent downgrade!).
    let (classical_downgrade, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_pq",
        &alice_pq_kp.public_key().x25519,
        &dek_v1,
        1,
        format!("{ws_id}:{res_id}:dev_alice_pq:v1").as_bytes(),
    );
    let reject_classic_on_hybrid = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_pq_reject_2",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq",
            "envelopes": [classical_downgrade],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_classic_on_hybrid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_classic_on_hybrid.json::<Value>().await.unwrap()["error"]["code"],
        "WRAP_ALGORITHM_DEVICE_MISMATCH"
    );

    // 5. Create resource with hybrid AES-256-GCM envelope, retrieve via ephemeral exchange, unwrap!
    let (alice_env_v1, alice_kem_ct_b64) = make_hybrid_input(
        &dek_v1,
        &alice.user_id,
        "dev_alice_pq",
        &alice_pq_kp,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        1,
    );
    let create_resp = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_pq_v1",
            "key_version": 1,
            "classification_tags": ["tier:pq"],
            "device_id": "dev_alice_pq",
            "envelopes": [alice_env_v1],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    let exchange_resp = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_alice_pq",
            "access_mode": "editable",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exchange_resp.status(), StatusCode::CREATED);
    let exchange_body: Value = exchange_resp.json().await.unwrap();
    let retrieved_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_alice_pq",
            "exchange_session_id": exchange_body["exchange_session_id"],
            "retrieval_nonce": exchange_body["retrieval_nonce"],
            "access_mode": "editable",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(retrieved_resp.status(), StatusCode::OK);
    let retrieved: Value = retrieved_resp.json().await.unwrap();
    let env_out = &retrieved["envelopes"][0];
    assert_eq!(
        env_out["wrap_algorithm"],
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm"
    );
    let kem_ct_decoded = BASE64_STANDARD
        .decode(env_out["kem_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(kem_ct_decoded.len(), ML_KEM_768_CIPHERTEXT_LEN);
    let mut combined_ct = BASE64_STANDARD
        .decode(env_out["wrapped_key_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    combined_ct.extend_from_slice(
        &BASE64_STANDARD
            .decode(env_out["integrity_tag_b64"].as_str().unwrap())
            .unwrap(),
    );
    let aad_out = BASE64_STANDARD
        .decode(env_out["aad_context_b64"].as_str().unwrap())
        .unwrap();
    let rebuilt = WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        scope: EnvelopeScope::File,
        key_version: 1,
        ephemeral_public_key: BASE64_STANDARD
            .decode(env_out["ephemeral_public_key_b64"].as_str().unwrap())
            .unwrap(),
        kem_ciphertext: Some(kem_ct_decoded),
        nonce: BASE64_STANDARD
            .decode(env_out["nonce_b64"].as_str().unwrap())
            .unwrap(),
        wrapped_key_ciphertext: combined_ct,
    };
    let unwrapped_alice = unwrap_key_hybrid(&rebuilt, &alice_pq_kp, &aad_out).unwrap();
    assert_eq!(unwrapped_alice, dek_v1);

    // 6. Share with Bob using hybrid ChaCha20-Poly1305 and rotate v1 -> v2 with hybrid envelopes.
    let (bob_env_v1, _) = make_hybrid_input(
        &dek_v1,
        &bob.user_id,
        "dev_bob_pq",
        &bob_pq_kp,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        1,
    );
    let share_resp = srv
        .client
        .post(srv.url(&format!("/v1/workspaces/{ws_id}/resources/{res_id}/share")))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_alice_pq",
            "envelopes": [bob_env_v1],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::CREATED);

    let dek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let (alice_env_v2, _) = make_hybrid_input(
        &dek_v2,
        &alice.user_id,
        "dev_alice_pq",
        &alice_pq_kp,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        2,
    );
    let rotate_resp = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "new_blob_id": "blob_pq_v2",
            "new_key_version": 2,
            "device_id": "dev_alice_pq",
            "envelopes": [alice_env_v2],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);
    let rotate_body: Value = rotate_resp.json().await.unwrap();
    assert_eq!(rotate_body["revoked_previous_envelopes"], 2);
    assert_eq!(rotate_body["stored_new_envelopes"], 1);

    // 7. Audit zero-leak check: audit records include public_key_mlkem768_sha256, NEVER raw key/ct.
    let audit_entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    let audit_dump = serde_json::to_string(&audit_entries).unwrap();
    assert!(audit_dump.contains("public_key_mlkem768_sha256"));
    assert!(!audit_dump.contains(&alice_mlkem_b64));
    assert!(!audit_dump.contains(&alice_kem_ct_b64));
}

#[tokio::test]
async fn require_pq_hybrid_kem_policy_enforces_fail_closed_for_devices_and_envelopes() {
    use veil_core::crypto::{HybridClientKeyPair, wrap_key_hybrid_with_options};

    let srv = KeyDistTestServer::spawn_with_pq_policy(false, true).await;
    let admin = srv
        .provision_actor("admin_pq_only@veil.test", "AdminPqOnly!2026", true)
        .await;
    let alice = srv
        .provision_actor("alice_pq_only@veil.test", "AlicePqOnly!2026", false)
        .await;

    let classical_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let hybrid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();

    // Classical enrollment (omitted algorithm OR explicit "x25519") fails closed with 400 PQ_HYBRID_KEM_REQUIRED.
    let omitted_alg_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_classic_denied_1",
            "public_key_b64": BASE64_STANDARD.encode(classical_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(omitted_alg_enroll.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        omitted_alg_enroll.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    let explicit_classic_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_classic_denied_2",
            "algorithm": "x25519",
            "public_key_b64": BASE64_STANDARD.encode(classical_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(explicit_classic_enroll.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        explicit_classic_enroll.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // Hybrid enrollment succeeds.
    let hybrid_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_alice_pq_strict",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(hybrid_kp.public_key().x25519.as_bytes()),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(hybrid_kp.public_key().ml_kem_768.as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hybrid_enroll.status(), StatusCode::OK);

    let ws_id = "ws_pq_strict_policy";
    srv.assign_role(&admin, ws_id, &alice.user_id, "owner")
        .await;

    // Classical envelope write fails closed with 400 PQ_HYBRID_KEM_REQUIRED.
    let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let (classical_env, _) = build_real_wrapped_envelope_json(
        &alice.user_id,
        "dev_alice_pq_strict",
        classical_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_alice_pq_strict:v1").as_bytes(),
    );
    let reject_classic_env = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_ws_manifest_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_strict",
            "envelopes": [classical_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_classic_env.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_classic_env.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // Hybrid WKEK manifest + symmetric WKEK->DEK team-pool document BOTH succeed under strict PQ policy!
    let aad = format!("{ws_id}:res_workspace_manifest:dev_alice_pq_strict:v1");
    let wrapped_wkek = wrap_key_hybrid_with_options(
        &dek,
        hybrid_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: aad.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::BestEffort),
        },
    )
    .unwrap();
    let (ct_body, tag) = wrapped_wkek.wrapped_key_ciphertext.split_at(32);
    let create_manifest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_ws_manifest_pq_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_strict",
            "envelopes": [{
                "recipient_user_id": alice.user_id,
                "recipient_device_id": "dev_alice_pq_strict",
                "key_version": 1,
                "wrap_algorithm": "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "ephemeral_public_key_b64": BASE64_STANDARD.encode(&wrapped_wkek.ephemeral_public_key),
                "kem_ciphertext_b64": BASE64_STANDARD.encode(wrapped_wkek.kem_ciphertext.as_ref().unwrap()),
                "nonce_b64": BASE64_STANDARD.encode(&wrapped_wkek.nonce),
                "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct_body),
                "integrity_tag_b64": BASE64_STANDARD.encode(tag),
                "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
            }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_manifest.status(), StatusCode::CREATED);

    // Symmetric workspace_wrapped_dek (AES-256-GCM, already quantum-safe) succeeds under strict PQ policy!
    let create_team_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_pq_team_doc/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_pq_team_doc_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_strict",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"pq-team-doc-aad"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_team_doc.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn require_pq_hybrid_kem_rejects_workspace_wrapped_dek_writes_until_wkek_rotated_to_pq_only()
{
    use veil_core::crypto::{CipherSuite, HybridClientKeyPair, wrap_key_hybrid_with_options};
    use veil_server::{DeviceKeyStatus, DevicePublicKeyAlgorithm, WrappedEnvelopeStatus};

    let srv = KeyDistTestServer::spawn_with_pq_policy(false, true).await;
    let admin = srv
        .provision_actor("admin_wkek_pq@veil.test", "AdminWkekPq!2026", true)
        .await;
    let alice = srv
        .provision_actor("alice_wkek_pq@veil.test", "AliceWkekPq!2026", false)
        .await;
    let bob = srv
        .provision_actor("bob_wkek_pq@veil.test", "BobWkekPq!2026", false)
        .await;

    let alice_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let bob_classical_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();

    // Enroll Alice's hybrid device via HTTP under strict PQ policy.
    let enroll_alice = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_alice_pq_wkek",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(alice_kp.public_key().x25519.as_bytes()),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(alice_kp.public_key().ml_kem_768.as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_alice.status(), StatusCode::OK);

    let ws_id = "ws_pq_wkek_enforcement";
    srv.assign_role(&admin, ws_id, &alice.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &bob.user_id, "editor").await;

    // Seed pre-migration state directly in the vault: Bob has a legacy classical device,
    // res_workspace_manifest v1 has Alice (hybrid) + Bob (classical), and an existing team-pool
    // doc exists at key_version=1 / wk_version=1.
    let now = srv.clock.now();
    let ws = WorkspaceId::new(ws_id).unwrap();
    let manifest_res = ResourceId::new("res_workspace_manifest").unwrap();
    let existing_doc_res = ResourceId::new("res_existing_team_doc").unwrap();
    let alice_uid = UserId::new(&alice.user_id).unwrap();
    let bob_uid = UserId::new(&bob.user_id).unwrap();
    let alice_device_id = DeviceId::new("dev_alice_pq_wkek").unwrap();
    let bob_device_id = DeviceId::new("dev_bob_legacy_classic").unwrap();

    srv.key_vault
        .register_device_key(DevicePublicKeyRecord {
            user_id: bob_uid.clone(),
            device_id: bob_device_id.clone(),
            algorithm: DevicePublicKeyAlgorithm::X25519,
            public_key_x25519: *bob_classical_kp.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            trust_posture: DeviceTrustPosture::Managed,
            hardware_isolation_posture: HardwareIsolationPosture::default(),
            label: Some("Bob Legacy".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let alice_aad_v1 = format!("{ws_id}:res_workspace_manifest:dev_alice_pq_wkek:v1");
    let alice_wrap_v1 = wrap_key_hybrid_with_options(
        &wkek_v1,
        alice_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: alice_aad_v1.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::BestEffort),
        },
    )
    .unwrap();
    let (alice_ct_v1, alice_tag_v1) = alice_wrap_v1.wrapped_key_ciphertext.split_at(32);

    let bob_aad_v1 = format!("{ws_id}:res_workspace_manifest:dev_bob_legacy_classic:v1");
    let bob_wrap_v1 = veil_core::crypto::wrap_key_with_options(
        &wkek_v1,
        bob_classical_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: bob_aad_v1.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::BestEffort),
        },
    )
    .unwrap();
    let (bob_ct_v1, bob_tag_v1) = bob_wrap_v1.wrapped_key_ciphertext.split_at(32);

    srv.key_vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_manifest_mixed_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice_uid.clone(),
                created_at: now,
                updated_at: now,
                wkek_epoch_status: WkekEpochStatus::Active,
                wkek_stale_reason: None,
                wkek_stale_since: None,
                current_blob_sha256: None,
                prev_blob_sha256: None,
                current_revision: 1,
                commitment_authority_seq: None,
                commitment_signer_user_id: None,
                commitment_signer_root_generation: None,
                commitment_signer_roster_seq: None,
                commitment_signer_device_id: None,
                commitment_signature_algorithm: None,
                commitment_signature: None,
                commitment_pq_signature: None,
            },
            vec![
                WrappedKeyEnvelopeRecord {
                    envelope_id: uuid::Uuid::new_v4(),
                    workspace_id: ws.clone(),
                    resource_id: manifest_res.clone(),
                    recipient_user_id: alice_uid.clone(),
                    recipient_device_id: alice_device_id.clone(),
                    key_version: 1,
                    wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: alice_wrap_v1.ephemeral_public_key.try_into().unwrap(),
                    kem_ciphertext: alice_wrap_v1.kem_ciphertext,
                    nonce: alice_wrap_v1.nonce.try_into().unwrap(),
                    wrapped_key_ciphertext: alice_ct_v1.to_vec(),
                    integrity_tag: alice_tag_v1.try_into().unwrap(),
                    aad_context: alice_aad_v1.into_bytes(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                },
                WrappedKeyEnvelopeRecord {
                    envelope_id: uuid::Uuid::new_v4(),
                    workspace_id: ws.clone(),
                    resource_id: manifest_res.clone(),
                    recipient_user_id: bob_uid.clone(),
                    recipient_device_id: bob_device_id.clone(),
                    key_version: 1,
                    wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: bob_wrap_v1.ephemeral_public_key.try_into().unwrap(),
                    kem_ciphertext: None,
                    nonce: bob_wrap_v1.nonce.try_into().unwrap(),
                    wrapped_key_ciphertext: bob_ct_v1.to_vec(),
                    integrity_tag: bob_tag_v1.try_into().unwrap(),
                    aad_context: bob_aad_v1.into_bytes(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                },
            ],
        )
        .await
        .unwrap();

    srv.key_vault
        .create_resource_with_workspace_wrapped_dek(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: existing_doc_res.clone(),
                current_blob_id: BlobId::new("blob_existing_team_doc_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice_uid.clone(),
                created_at: now,
                updated_at: now,
                wkek_epoch_status: WkekEpochStatus::Active,
                wkek_stale_reason: None,
                wkek_stale_since: None,
                current_blob_sha256: None,
                prev_blob_sha256: None,
                current_revision: 1,
                commitment_authority_seq: None,
                commitment_signer_user_id: None,
                commitment_signer_root_generation: None,
                commitment_signer_roster_seq: None,
                commitment_signer_device_id: None,
                commitment_signature_algorithm: None,
                commitment_signature: None,
                commitment_pq_signature: None,
            },
            WorkspaceWrappedDekRecord {
                wrapped_dek_id: uuid::Uuid::new_v4(),
                workspace_id: ws.clone(),
                resource_id: existing_doc_res.clone(),
                key_version: 1,
                wk_version: 1,
                wrap_algorithm: CipherSuite::Aes256Gcm,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                nonce: [0x11; 12],
                wrapped_dek_ciphertext: vec![0x22; 32],
                integrity_tag: [0x33; 16],
                aad_context: b"existing-doc-v1".to_vec(),
                status: WrappedEnvelopeStatus::Active,
                created_at: now,
                revoked_at: None,
            },
            false,
            true,
        )
        .await
        .unwrap();

    // 1. Creating a new team-pool workspace_wrapped_dek at wk_version=1 MUST fail closed with 400 PQ_HYBRID_KEM_REQUIRED.
    let reject_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_new_team_doc/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_new_team_doc_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x41u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x42u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x43u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"new-doc-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_create.status(), StatusCode::BAD_REQUEST);
    let reject_create_body: Value = reject_create.json().await.unwrap();
    assert_eq!(
        reject_create_body["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // 2. Rotating an existing team-pool workspace_wrapped_dek at wk_version=1 MUST also fail closed.
    let reject_rotate = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_existing_team_doc",
            "new_blob_id": "blob_existing_team_doc_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x51u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x52u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x53u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"existing-doc-v2"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_rotate.status(), StatusCode::BAD_REQUEST);
    let reject_rotate_body: Value = reject_rotate.json().await.unwrap();
    assert_eq!(
        reject_rotate_body["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // 2b. HNDL taint check (Item #1): Revoking Bob's classical device WITHOUT rotating WKEK v1
    //     leaves ONLY Alice's active hybrid envelope at wk_version=1, yet wk_version=1's 256-bit
    //     WKEK was already exposed to a classical envelope. Both create & rotate MUST STILL fail
    //     closed with 400 PQ_HYBRID_KEM_REQUIRED, and manifest retrieval MUST report
    //     `all_active_envelopes_pq_hybrid == false`!
    srv.key_vault
        .revoke_device_key(&bob_device_id, srv.clock.now())
        .await
        .unwrap();

    let tainted_manifest_resp = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_id}&device_id=dev_alice_pq_wkek"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(tainted_manifest_resp.status(), StatusCode::OK);
    let tainted_manifest_body: Value = tainted_manifest_resp.json().await.unwrap();
    assert_eq!(
        tainted_manifest_body["all_active_envelopes_pq_hybrid"], false,
        "revoking classical device without rotating WKEK leaves wk_version=1 HNDL-tainted"
    );

    let reject_tainted_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_tainted_team_doc/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_tainted_team_doc_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x54u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x55u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x56u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"tainted-doc-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_tainted_create.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_tainted_create.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    let reject_tainted_rotate = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_existing_team_doc",
            "new_blob_id": "blob_existing_team_doc_v2_tainted",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x57u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x58u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x59u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"existing-doc-v2-tainted"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_tainted_rotate.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_tainted_rotate.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // 2c. 0-active-envelopes check (Item #1): A workspace whose manifest v1 has ZERO active
    //     envelopes MUST ALSO fail closed with 400 PQ_HYBRID_KEM_REQUIRED on create & rotate!
    let ws_zero_id = "ws_pq_zero_active_wkek";
    let ws_zero = WorkspaceId::new(ws_zero_id).unwrap();
    srv.assign_role(&admin, ws_zero_id, &alice.user_id, "owner")
        .await;
    let zero_doc_res = ResourceId::new("res_zero_existing_doc").unwrap();
    srv.key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws_zero.clone(),
            resource_id: manifest_res.clone(),
            current_blob_id: BlobId::new("blob_zero_manifest_v1").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: alice_uid.clone(),
            created_at: now,
            updated_at: now,
            wkek_epoch_status: WkekEpochStatus::Active,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            current_blob_sha256: None,
            prev_blob_sha256: None,
            current_revision: 1,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_algorithm: None,
            commitment_signature: None,
            commitment_pq_signature: None,
        })
        .await
        .unwrap();
    srv.key_vault
        .create_resource_with_workspace_wrapped_dek(
            OpaqueResourceRecord {
                workspace_id: ws_zero.clone(),
                resource_id: zero_doc_res.clone(),
                current_blob_id: BlobId::new("blob_zero_doc_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice_uid.clone(),
                created_at: now,
                updated_at: now,
                wkek_epoch_status: WkekEpochStatus::Active,
                wkek_stale_reason: None,
                wkek_stale_since: None,
                current_blob_sha256: None,
                prev_blob_sha256: None,
                current_revision: 1,
                commitment_authority_seq: None,
                commitment_signer_user_id: None,
                commitment_signer_root_generation: None,
                commitment_signer_roster_seq: None,
                commitment_signer_device_id: None,
                commitment_signature_algorithm: None,
                commitment_signature: None,
                commitment_pq_signature: None,
            },
            WorkspaceWrappedDekRecord {
                wrapped_dek_id: uuid::Uuid::new_v4(),
                workspace_id: ws_zero.clone(),
                resource_id: zero_doc_res.clone(),
                key_version: 1,
                wk_version: 1,
                wrap_algorithm: CipherSuite::Aes256Gcm,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                nonce: [0x12; 12],
                wrapped_dek_ciphertext: vec![0x23; 32],
                integrity_tag: [0x34; 16],
                aad_context: b"zero-existing-doc-v1".to_vec(),
                status: WrappedEnvelopeStatus::Active,
                created_at: now,
                revoked_at: None,
            },
            false,
            true,
        )
        .await
        .unwrap();

    let reject_zero_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_zero_id}/resources/res_zero_new_doc/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_zero_new_doc_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x5au8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x5bu8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x5cu8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"zero-new-doc-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_zero_create.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_zero_create.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    let reject_zero_rotate = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_zero_id,
            "resource_id": "res_zero_existing_doc",
            "new_blob_id": "blob_zero_doc_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x5du8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x5eu8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x5fu8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"zero-doc-v2"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_zero_rotate.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        reject_zero_rotate.json::<Value>().await.unwrap()["error"]["code"],
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // 3. Provision a ReadOnly Viewer with a hybrid PQ device and rotate WKEK manifest v1 -> v2
    //    with hybrid-only envelopes (fresh WKEK version cleanly replacing tainted v1).
    let viewer = srv
        .provision_actor("viewer_wkek_pq@veil.test", "ViewerWkekPq!2026", false)
        .await;
    let viewer_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let enroll_viewer = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .json(&json!({
            "device_id": "dev_viewer_pq_wkek",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(viewer_kp.public_key().x25519.as_bytes()),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(viewer_kp.public_key().ml_kem_768.as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_viewer.status(), StatusCode::OK);
    srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
        .await;

    let wkek_v2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let alice_aad_v2 = format!("{ws_id}:res_workspace_manifest:dev_alice_pq_wkek:v2");
    let alice_wrap_v2 = wrap_key_hybrid_with_options(
        &wkek_v2,
        alice_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 2,
            aad: alice_aad_v2.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::BestEffort),
        },
    )
    .unwrap();
    let (alice_ct_v2, alice_tag_v2) = alice_wrap_v2.wrapped_key_ciphertext.split_at(32);

    let viewer_aad_v2 = format!("{ws_id}:res_workspace_manifest:dev_viewer_pq_wkek:v2");
    let viewer_wrap_v2 = wrap_key_hybrid_with_options(
        &wkek_v2,
        viewer_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 2,
            aad: viewer_aad_v2.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::BestEffort),
        },
    )
    .unwrap();
    let (viewer_ct_v2, viewer_tag_v2) = viewer_wrap_v2.wrapped_key_ciphertext.split_at(32);

    let rotate_manifest = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_manifest_pq_only_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_alice_pq_wkek",
            "envelopes": [
                {
                    "recipient_user_id": alice.user_id,
                    "recipient_device_id": "dev_alice_pq_wkek",
                    "key_version": 2,
                    "wrap_algorithm": "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "ephemeral_public_key_b64": BASE64_STANDARD.encode(&alice_wrap_v2.ephemeral_public_key),
                    "kem_ciphertext_b64": BASE64_STANDARD.encode(alice_wrap_v2.kem_ciphertext.as_ref().unwrap()),
                    "nonce_b64": BASE64_STANDARD.encode(&alice_wrap_v2.nonce),
                    "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(alice_ct_v2),
                    "integrity_tag_b64": BASE64_STANDARD.encode(alice_tag_v2),
                    "aad_context_b64": BASE64_STANDARD.encode(alice_aad_v2.as_bytes()),
                },
                {
                    "recipient_user_id": viewer.user_id,
                    "recipient_device_id": "dev_viewer_pq_wkek",
                    "key_version": 2,
                    "wrap_algorithm": "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "ephemeral_public_key_b64": BASE64_STANDARD.encode(&viewer_wrap_v2.ephemeral_public_key),
                    "kem_ciphertext_b64": BASE64_STANDARD.encode(viewer_wrap_v2.kem_ciphertext.as_ref().unwrap()),
                    "nonce_b64": BASE64_STANDARD.encode(&viewer_wrap_v2.nonce),
                    "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(viewer_ct_v2),
                    "integrity_tag_b64": BASE64_STANDARD.encode(viewer_tag_v2),
                    "aad_context_b64": BASE64_STANDARD.encode(viewer_aad_v2.as_bytes()),
                }
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_manifest.status(), StatusCode::OK);

    // 3b. ReadOnly Viewer manifest retrieval MUST also emit `all_active_envelopes_pq_hybrid: true`
    //     while omitting `active_recipient_user_ids` (Item #4).
    let viewer_manifest_resp = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_id}&device_id=dev_viewer_pq_wkek"
        )))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_manifest_resp.status(), StatusCode::OK);
    let viewer_manifest_body: Value = viewer_manifest_resp.json().await.unwrap();
    assert_eq!(viewer_manifest_body["all_active_envelopes_pq_hybrid"], true);
    assert!(
        viewer_manifest_body
            .get("active_recipient_user_ids")
            .is_none()
    );

    // 4. Both create and rotate workspace_wrapped_dek now succeed immediately at wk_version=2!
    let allow_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_new_team_doc/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_new_team_doc_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 2,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x61u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x62u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x63u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"new-doc-v1-pq"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allow_create.status(), StatusCode::CREATED);

    let allow_rotate = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_existing_team_doc",
            "new_blob_id": "blob_existing_team_doc_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_alice_pq_wkek",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 2,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x71u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x72u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x73u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"existing-doc-v2-pq"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allow_rotate.status(), StatusCode::OK);
}

#[tokio::test]
async fn read_authorized_key_retrieval_caps_capability_claim_at_view_only_and_blocks_edit_bypass() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_cap@veil.test", "AdminCap!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_cap@veil.test", "OwnerCap!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_cap@veil.test", "EditorCap!2026", false)
        .await;

    let ws_id = "ws_cap_narrow_160_1";
    let res_id = "res_doc_cap_160_1";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_cap", &owner_kp).await;
    srv.enroll_device(&editor, "dev_editor_cap", &editor_kp)
        .await;

    let cap_pub: CapabilityPublicKeyResponse = srv
        .client
        .get(srv.url("/v1/keys/capability-public-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verifying_key = CapabilityVerifyingKey::from_b64(&cap_pub.public_key_b64).unwrap();

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (owner_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_cap",
        owner_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{res_id}:dev_owner_cap:v1").as_bytes(),
    );
    let (editor_env, _) = build_real_wrapped_envelope_json(
        &editor.user_id,
        "dev_editor_cap",
        editor_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{res_id}:dev_editor_cap:v1").as_bytes(),
    );
    let create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_cap_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_cap",
            "envelopes": [owner_env, editor_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);

    // 1. RBAC-only workspace: omitted access_mode and view_only BOTH cap signed Ed25519 claim
    //    at `view_only`, audit `view_only`, and suppress `active_recipient_user_ids` even for Owner!
    for query_suffix in ["", "&access_mode=view_only"] {
        let resp = srv
            .client
            .get(srv.url(&format!(
                "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_owner_cap{query_suffix}"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        let claim: SignedCapabilityClaim =
            serde_json::from_value(body["capability_claim"].clone()).unwrap();
        claim.verify_at(&verifying_key, srv.clock.now()).unwrap();
        assert_eq!(claim.claims.access_mode, AccessMode::ViewOnly);
        assert!(
            body.get("active_recipient_user_ids").is_none(),
            "read-only retrieval must not expose active_recipient_user_ids even for Owner"
        );
    }

    // Also verify POST /v1/keys/envelopes/retrieve with omitted access_mode caps at ViewOnly.
    let ex_none: Value = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_editor_cap",
            "client_ephemeral_public_key_b64": BASE64_STANDARD.encode(editor_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let post_none = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_editor_cap",
            "exchange_session_id": ex_none["exchange_session_id"],
            "retrieval_nonce": ex_none["retrieval_nonce"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_none.status(), StatusCode::OK);
    let post_none_body: Value = post_none.json().await.unwrap();
    let post_none_claim: SignedCapabilityClaim =
        serde_json::from_value(post_none_body["capability_claim"].clone()).unwrap();
    post_none_claim
        .verify_at(&verifying_key, srv.clock.now())
        .unwrap();
    assert_eq!(post_none_claim.claims.access_mode, AccessMode::ViewOnly);

    // Explicit `access_mode = editable` when allowed succeeds with Editable claim + Owner recipients.
    let owner_edit = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_owner_cap&access_mode=editable"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(owner_edit.status(), StatusCode::OK);
    let owner_edit_body: Value = owner_edit.json().await.unwrap();
    let owner_edit_claim: SignedCapabilityClaim =
        serde_json::from_value(owner_edit_body["capability_claim"].clone()).unwrap();
    owner_edit_claim
        .verify_at(&verifying_key, srv.clock.now())
        .unwrap();
    assert_eq!(owner_edit_claim.claims.access_mode, AccessMode::Editable);
    assert_eq!(
        owner_edit_body["active_recipient_user_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 2. Install ABAC Deny(ActionIn([KeyUnwrapEdit])):
    //    - Read open (GET & POST omitted/view_only) succeeds with ViewOnly claim.
    //    - Explicit editable fails closed with 403 EXPLICIT_ABAC_DENY and 0 vault reads.
    //    - Mixing exchange(None) -> retrieve(editable) fails closed with 403 EXPLICIT_ABAC_DENY.
    let add_deny_edit = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "action_in", "actions": ["key_unwrap_edit"] },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_deny_edit.status(), StatusCode::CREATED);

    let ed_read = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_cap"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ed_read.status(), StatusCode::OK);
    let ed_read_body: Value = ed_read.json().await.unwrap();
    let ed_read_claim: SignedCapabilityClaim =
        serde_json::from_value(ed_read_body["capability_claim"].clone()).unwrap();
    ed_read_claim
        .verify_at(&verifying_key, srv.clock.now())
        .unwrap();
    assert_eq!(ed_read_claim.claims.access_mode, AccessMode::ViewOnly);

    srv.key_vault.reset_list_envelopes_count();
    let ed_edit_denied = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_cap&access_mode=editable"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ed_edit_denied.status(), StatusCode::FORBIDDEN);
    let ed_edit_body: Value = ed_edit_denied.json().await.unwrap();
    assert_eq!(ed_edit_body["error"]["code"], "EXPLICIT_ABAC_DENY");
    assert!(ed_edit_body.get("envelopes").is_none());
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Mixing exchange(access_mode: None) with retrieve(access_mode: "editable") MUST fail closed!
    let ex_mixed: Value = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_editor_cap",
            "client_ephemeral_public_key_b64": BASE64_STANDARD.encode(editor_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    srv.key_vault.reset_list_envelopes_count();
    let mixed_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": "dev_editor_cap",
            "exchange_session_id": ex_mixed["exchange_session_id"],
            "retrieval_nonce": ex_mixed["retrieval_nonce"],
            "access_mode": "editable",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mixed_resp.status(), StatusCode::FORBIDDEN);
    let mixed_body: Value = mixed_resp.json().await.unwrap();
    assert_eq!(mixed_body["error"]["code"], "EXPLICIT_ABAC_DENY");
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // 3. Replace rules with Allow(ActionIn([KeyUnwrapRead])) only:
    //    omitted access_mode succeeds with ViewOnly; editable fails with ABAC_POLICY_NOT_SATISFIED.
    let replace = srv
        .client
        .put(srv.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "rules": [{
                "effect": "allow",
                "priority": 10,
                "condition": { "type": "action_in", "actions": ["key_unwrap_read"] },
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replace.status(), StatusCode::OK);

    let read_only_ok = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_cap"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(read_only_ok.status(), StatusCode::OK);
    let read_only_body: Value = read_only_ok.json().await.unwrap();
    let read_only_claim: SignedCapabilityClaim =
        serde_json::from_value(read_only_body["capability_claim"].clone()).unwrap();
    read_only_claim
        .verify_at(&verifying_key, srv.clock.now())
        .unwrap();
    assert_eq!(read_only_claim.claims.access_mode, AccessMode::ViewOnly);

    srv.key_vault.reset_list_envelopes_count();
    let edit_not_satisfied = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_cap&access_mode=editable"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(edit_not_satisfied.status(), StatusCode::FORBIDDEN);
    let ens_body: Value = edit_not_satisfied.json().await.unwrap();
    assert_eq!(ens_body["error"]["code"], "ABAC_POLICY_NOT_SATISFIED");
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Verify audit entries for key_unwrap_read always recorded "access_mode": "view_only".
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let read_allows: Vec<_> = entries
        .iter()
        .filter(|e| e.action == "key_unwrap_read" && e.decision == "allow")
        .collect();
    assert_ne!(read_allows.len(), 0);
    for entry in read_allows {
        assert_eq!(entry.metadata_json["access_mode"], "view_only");
    }
}

#[tokio::test]
async fn editor_team_pool_rotation_enforces_key_rotate_abac_allowlist_and_conditions() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_rot160@veil.test", "AdminRot!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_rot160@veil.test", "OwnerRot!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_rot160@veil.test", "EditorRot!2026", false)
        .await;

    let ws_id = "ws_editor_rot_160_2";
    let doc_id = "res_team_rot_160_2";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let ed_unmanaged_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let ed_managed_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_rot160", &owner_kp)
        .await;
    srv.enroll_device(&editor, "dev_ed_unmanaged_rot160", &ed_unmanaged_kp)
        .await;
    srv.enroll_device(&editor, "dev_ed_managed_rot160", &ed_managed_kp)
        .await;

    // Elevate dev_ed_managed_rot160 to Managed trust posture.
    let elevate = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_ed_managed_rot160/posture"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({ "trust_posture": "managed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(elevate.status(), StatusCode::OK);

    // Seed workspace manifest at wk_version = 1 and team-pool document at key_version = 1.
    let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (owner_manifest_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_rot160",
        owner_kp.public_key(),
        &wkek,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_owner_rot160:v1").as_bytes(),
    );
    let create_manifest = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_rot160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_rot160",
            "envelopes": [owner_manifest_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_manifest.status(), StatusCode::CREATED);

    let create_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_rot160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_rot160",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-rot160-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_doc.status(), StatusCode::CREATED);

    let attempt_editor_rotate = |device_id: &str, new_ver: u32, expected_ver: u32| {
        srv.client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": doc_id,
                "new_blob_id": format!("blob_team_rot160_v{new_ver}"),
                "new_key_version": new_ver,
                "expected_current_key_version": expected_ver,
                "device_id": device_id,
                "workspace_wrapped_dek": {
                    "key_version": new_ver,
                    "wk_version": 1,
                    "wrap_algorithm": "aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "nonce_b64": BASE64_STANDARD.encode([u8::try_from(new_ver).unwrap(); 12]),
                    "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x44u8; 32]),
                    "integrity_tag_b64": BASE64_STANDARD.encode([0x55u8; 16]),
                    "aad_context_b64": BASE64_STANDARD.encode(format!("team-rot160-v{new_ver}").as_bytes()),
                },
            }))
            .send()
    };

    // Case 1: RBAC-only workspace (no ABAC rules): Editor team-pool rotation v1 -> v2 succeeds.
    let ok_v2 = attempt_editor_rotate("dev_ed_unmanaged_rot160", 2, 1)
        .await
        .unwrap();
    assert_eq!(ok_v2.status(), StatusCode::OK);

    // Case 2: Allow(ActionIn([KeyUnwrapRead, KeyUnwrapEdit])) ONLY (no KeyRotate allow rule):
    //         Editor MUST be denied ABAC_POLICY_NOT_SATISFIED with 0 workspace_wrapped_dek reads!
    let set_edit_only_allow = srv
        .client
        .put(srv.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "rules": [{
                "effect": "allow",
                "priority": 10,
                "condition": {
                    "type": "action_in",
                    "actions": ["key_unwrap_read", "key_unwrap_edit"]
                },
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_edit_only_allow.status(), StatusCode::OK);

    srv.key_vault.reset_list_envelopes_count();
    let denied_no_rot_allow = attempt_editor_rotate("dev_ed_managed_rot160", 3, 2)
        .await
        .unwrap();
    assert_eq!(denied_no_rot_allow.status(), StatusCode::FORBIDDEN);
    let body_no_rot: Value = denied_no_rot_allow.json().await.unwrap();
    assert_eq!(body_no_rot["error"]["code"], "ABAC_POLICY_NOT_SATISFIED");
    assert_eq!(srv.key_vault.workspace_wrapped_dek_reads_count(), 0);

    // Case 3: Add Allow(All([ActionIn([KeyRotate]), MinDevicePosture(Managed)])):
    //         - Editor on Unmanaged device denied ABAC_POLICY_NOT_SATISFIED (0 reads, stays v2).
    //         - Editor on Managed device succeeds (200 OK, advances to v3).
    let add_managed_rot = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "allow",
            "priority": 20,
            "condition": {
                "type": "all",
                "conditions": [
                    { "type": "action_in", "actions": ["key_rotate"] },
                    { "type": "min_device_posture", "min_posture": "managed" }
                ]
            },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_managed_rot.status(), StatusCode::CREATED);

    srv.key_vault.reset_list_envelopes_count();
    let denied_unmanaged = attempt_editor_rotate("dev_ed_unmanaged_rot160", 3, 2)
        .await
        .unwrap();
    assert_eq!(denied_unmanaged.status(), StatusCode::FORBIDDEN);
    let body_unmanaged: Value = denied_unmanaged.json().await.unwrap();
    assert_eq!(body_unmanaged["error"]["code"], "ABAC_POLICY_NOT_SATISFIED");
    assert_eq!(srv.key_vault.workspace_wrapped_dek_reads_count(), 0);

    let ok_managed_v3 = attempt_editor_rotate("dev_ed_managed_rot160", 3, 2)
        .await
        .unwrap();
    assert_eq!(ok_managed_v3.status(), StatusCode::OK);
    let body_v3: Value = ok_managed_v3.json().await.unwrap();
    assert_eq!(body_v3["current_key_version"], 3);

    // Case 4: Add Deny(ActionIn([KeyRotate])): Editor on Managed device denied EXPLICIT_ABAC_DENY.
    let add_deny_rot = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "action_in", "actions": ["key_rotate"] },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_deny_rot.status(), StatusCode::CREATED);

    let denied_explicit = attempt_editor_rotate("dev_ed_managed_rot160", 4, 3)
        .await
        .unwrap();
    assert_eq!(denied_explicit.status(), StatusCode::FORBIDDEN);
    let body_explicit: Value = denied_explicit.json().await.unwrap();
    assert_eq!(body_explicit["error"]["code"], "EXPLICIT_ABAC_DENY");

    // Verify denials were audited under `key_rotate`.
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    assert!(entries.iter().any(|e| {
        e.action == "key_rotate"
            && e.decision == "deny"
            && e.reason_code == "ABAC_POLICY_NOT_SATISFIED"
    }));
    assert!(entries.iter().any(|e| {
        e.action == "key_rotate" && e.decision == "deny" && e.reason_code == "EXPLICIT_ABAC_DENY"
    }));
}

#[tokio::test]
async fn trusted_proxy_without_forwarded_headers_yields_unknown_ip_and_fails_ip_abac_closed() {
    let srv = KeyDistTestServer::spawn(true).await;
    let admin = srv
        .provision_actor("admin_ip160@veil.test", "AdminIp!2026", true)
        .await;
    let editor = srv
        .provision_actor("editor_ip160@veil.test", "EditorIp!2026", false)
        .await;

    let ws_id = "ws_proxy_fail_closed_160_4";
    let res_id = "res_proxy_doc_160_4";
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;
    let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&editor, "dev_editor_ip160", &kp).await;

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (env_json, _) = build_real_wrapped_envelope_json(
        &editor.user_id,
        "dev_editor_ip160",
        kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{res_id}:dev_editor_ip160:v1").as_bytes(),
    );
    let create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_ip160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_editor_ip160",
            "envelopes": [env_json],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);

    // Case A: /v1/auth/me without forwarding headers omits observed_client_ip; with XFF reports it.
    let me_no_hdr: Value = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&editor.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        me_no_hdr.get("observed_client_ip").is_none(),
        "trusted proxy omitting forwarding headers MUST report unknown (None) client_ip, got {me_no_hdr}"
    );
    let me_with_xff: Value = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&editor.access_token)
        .header("x-forwarded-for", "10.20.30.40")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me_with_xff["observed_client_ip"], "10.20.30.40");

    // Case B: Allow(IpInCidrs) containing the proxy's own loopback IP 127.0.0.1/32!
    //         Request WITHOUT forwarding headers MUST fail closed (403 ABAC_POLICY_NOT_SATISFIED).
    let set_allow_cidr = srv
        .client
        .put(srv.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "rules": [{
                "effect": "allow",
                "priority": 10,
                "condition": {
                    "type": "ip_in_cidrs",
                    "cidrs": ["127.0.0.1/32", "10.0.0.0/8"]
                },
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_allow_cidr.status(), StatusCode::OK);

    srv.key_vault.reset_list_envelopes_count();
    let missing_hdr_deny = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_ip160"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_hdr_deny.status(), StatusCode::FORBIDDEN);
    let deny_body: Value = missing_hdr_deny.json().await.unwrap();
    assert_eq!(deny_body["error"]["code"], "ABAC_POLICY_NOT_SATISFIED");
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);

    // Same request WITH valid X-Forwarded-For succeeds.
    let with_xff_ok = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_ip160"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .header("x-forwarded-for", "10.42.0.7")
        .send()
        .await
        .unwrap();
    assert_eq!(with_xff_ok.status(), StatusCode::OK);

    // Case C: Deny(Not(IpInCidrs)) containing 127.0.0.1/32 fails closed with EXPLICIT_ABAC_DENY.
    let set_deny_not_cidr = srv
        .client
        .put(srv.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "rules": [{
                "effect": "deny",
                "priority": 100,
                "condition": {
                    "type": "not",
                    "condition": {
                        "type": "ip_in_cidrs",
                        "cidrs": ["127.0.0.1/32", "10.0.0.0/8"]
                    }
                },
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_deny_not_cidr.status(), StatusCode::OK);

    let missing_hdr_explicit = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_ip160"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_hdr_explicit.status(), StatusCode::FORBIDDEN);
    let exp_body: Value = missing_hdr_explicit.json().await.unwrap();
    assert_eq!(exp_body["error"]["code"], "EXPLICIT_ABAC_DENY");

    let with_real_ip_ok = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_editor_ip160"
        )))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .header("x-real-ip", "10.42.0.7")
        .send()
        .await
        .unwrap();
    assert_eq!(with_real_ip_ok.status(), StatusCode::OK);

    // Case E: Audit entries for missing-header denials record `"client_ip": null`.
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let denied_entries: Vec<_> = entries
        .iter()
        .filter(|e| e.decision == "deny" && e.action == "key_unwrap_read")
        .collect();
    assert_eq!(denied_entries.len(), 2);
    for entry in denied_entries {
        assert_eq!(entry.metadata_json["client_ip"], Value::Null);
    }

    // Case D: Direct-client mode (`behind_tls_proxy == false`) preserves peer IP `127.0.0.1`.
    let direct = KeyDistTestServer::spawn(false).await;
    let d_admin = direct
        .provision_actor("d_admin_ip160@veil.test", "AdminIp!2026", true)
        .await;
    let d_editor = direct
        .provision_actor("d_editor_ip160@veil.test", "EditorIp!2026", false)
        .await;
    direct
        .assign_role(&d_admin, ws_id, &d_editor.user_id, "editor")
        .await;
    let d_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    direct
        .enroll_device(&d_editor, "dev_direct_ip160", &d_kp)
        .await;
    let (d_env, _) = build_real_wrapped_envelope_json(
        &d_editor.user_id,
        "dev_direct_ip160",
        d_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{res_id}:dev_direct_ip160:v1").as_bytes(),
    );
    let d_create = direct
        .client
        .post(direct.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"
        )))
        .bearer_auth(&d_editor.access_token)
        .header(STEP_UP_HEADER, &d_editor.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_direct_ip160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_direct_ip160",
            "envelopes": [d_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(d_create.status(), StatusCode::CREATED);

    let d_rule = direct
        .client
        .put(direct.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&d_admin.access_token)
        .header(STEP_UP_HEADER, &d_admin.step_up_token)
        .json(&json!({
            "rules": [{
                "effect": "allow",
                "priority": 10,
                "condition": { "type": "ip_in_cidrs", "cidrs": ["127.0.0.1/32"] },
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(d_rule.status(), StatusCode::OK);

    let d_me: Value = direct
        .client
        .get(direct.url("/v1/auth/me"))
        .bearer_auth(&d_editor.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(d_me["observed_client_ip"], "127.0.0.1");

    let d_open = direct
        .client
        .get(direct.url(&format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id=dev_direct_ip160"
        )))
        .bearer_auth(&d_editor.access_token)
        .header(STEP_UP_HEADER, &d_editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(d_open.status(), StatusCode::OK);
}

#[tokio::test]
async fn concurrent_last_owner_demotion_revocation_and_grantor_race_preserve_invariants() {
    let srv = Arc::new(KeyDistTestServer::spawn(false).await);
    let admin = srv
        .provision_actor("admin_race160@veil.test", "AdminRace!2026", true)
        .await;
    let owner_a = Arc::new(
        srv.provision_actor("owner_a_race160@veil.test", "OwnerARace!2026", false)
            .await,
    );
    let owner_b = Arc::new(
        srv.provision_actor("owner_b_race160@veil.test", "OwnerBRace!2026", false)
            .await,
    );
    let ws_admin = Arc::new(
        srv.provision_actor("ws_admin_race160@veil.test", "WsAdminRace!2026", false)
            .await,
    );
    let newcomer = Arc::new(
        srv.provision_actor("newcomer_race160@veil.test", "NewcomerRace!2026", false)
            .await,
    );

    // 1. Concurrent last-owner demotion race across 10 rounds.
    for round in 0..10usize {
        let ws = format!("ws_demote_race_{round}");
        srv.assign_role(&admin, &ws, &owner_a.user_id, "owner")
            .await;
        srv.assign_role(&admin, &ws, &owner_b.user_id, "owner")
            .await;

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t1 = {
            let s = Arc::clone(&srv);
            let a = Arc::clone(&owner_a);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .post(s.url(&format!("/v1/policies/{ws}/roles")))
                    .bearer_auth(&a.access_token)
                    .header(STEP_UP_HEADER, &a.step_up_token)
                    .json(&json!({ "user_id": a.user_id, "role": "admin" }))
                    .send()
                    .await
                    .unwrap()
            })
        };
        let t2 = {
            let s = Arc::clone(&srv);
            let o = Arc::clone(&owner_b);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .post(s.url(&format!("/v1/policies/{ws}/roles")))
                    .bearer_auth(&o.access_token)
                    .header(STEP_UP_HEADER, &o.step_up_token)
                    .json(&json!({ "user_id": o.user_id, "role": "admin" }))
                    .send()
                    .await
                    .unwrap()
            })
        };

        let (r1, r2) = tokio::join!(t1, t2);
        let (r1, r2) = (r1.unwrap(), r2.unwrap());
        let statuses = [r1.status(), r2.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|&&st| st == StatusCode::CREATED)
                .count(),
            1,
            "round {round}: strictly 1 concurrent self-demotion must succeed, got {statuses:?}"
        );
        let loser = if r1.status() == StatusCode::CREATED {
            r2
        } else {
            r1
        };
        assert_eq!(loser.status(), StatusCode::CONFLICT);
        let loser_body: Value = loser.json().await.unwrap();
        assert_eq!(loser_body["error"]["code"], "LAST_WORKSPACE_OWNER");

        let roles = srv
            .policy_store
            .list_role_assignments(&WorkspaceId::new(&ws).unwrap(), false)
            .await
            .unwrap();
        let active_owners = roles
            .iter()
            .filter(|r| r.resource_id.is_none() && r.role == WorkspaceRole::Owner)
            .count();
        assert_eq!(
            active_owners, 1,
            "round {round}: exactly 1 active owner must remain"
        );
    }

    // 2. Concurrent last-owner self-revocation race across 10 rounds.
    for round in 0..10usize {
        let ws = format!("ws_revoke_race_{round}");
        srv.assign_role(&admin, &ws, &owner_a.user_id, "owner")
            .await;
        srv.assign_role(&admin, &ws, &owner_b.user_id, "owner")
            .await;

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t1 = {
            let s = Arc::clone(&srv);
            let a = Arc::clone(&owner_a);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .delete(s.url(&format!("/v1/policies/{ws}/roles/{}", a.user_id)))
                    .bearer_auth(&a.access_token)
                    .header(STEP_UP_HEADER, &a.step_up_token)
                    .send()
                    .await
                    .unwrap()
            })
        };
        let t2 = {
            let s = Arc::clone(&srv);
            let o = Arc::clone(&owner_b);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .delete(s.url(&format!("/v1/policies/{ws}/roles/{}", o.user_id)))
                    .bearer_auth(&o.access_token)
                    .header(STEP_UP_HEADER, &o.step_up_token)
                    .send()
                    .await
                    .unwrap()
            })
        };

        let (r1, r2) = tokio::join!(t1, t2);
        let (r1, r2) = (r1.unwrap(), r2.unwrap());
        let statuses = [r1.status(), r2.status()];
        assert_eq!(
            statuses.iter().filter(|&&st| st == StatusCode::OK).count(),
            1,
            "round {round}: strictly 1 concurrent self-revocation must succeed, got {statuses:?}"
        );
        let loser = if r1.status() == StatusCode::OK {
            r2
        } else {
            r1
        };
        assert_eq!(loser.status(), StatusCode::CONFLICT);
        let loser_body: Value = loser.json().await.unwrap();
        assert_eq!(loser_body["error"]["code"], "LAST_WORKSPACE_OWNER");

        let roles = srv
            .policy_store
            .list_role_assignments(&WorkspaceId::new(&ws).unwrap(), false)
            .await
            .unwrap();
        let active_owners = roles
            .iter()
            .filter(|r| r.resource_id.is_none() && r.role == WorkspaceRole::Owner)
            .count();
        assert_eq!(
            active_owners, 1,
            "round {round}: exactly 1 active owner must remain"
        );
    }

    // 3. Concurrent grantor revocation race: Owner revokes ws_admin while ws_admin assigns newcomer.
    for round in 0..10usize {
        let ws = format!("ws_grantor_race_{round}");
        srv.assign_role(&admin, &ws, &owner_a.user_id, "owner")
            .await;
        srv.assign_role(&admin, &ws, &ws_admin.user_id, "admin")
            .await;

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let revoke_task = {
            let s = Arc::clone(&srv);
            let o = Arc::clone(&owner_a);
            let w = Arc::clone(&ws_admin);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .delete(s.url(&format!("/v1/policies/{ws}/roles/{}", w.user_id)))
                    .bearer_auth(&o.access_token)
                    .header(STEP_UP_HEADER, &o.step_up_token)
                    .send()
                    .await
                    .unwrap()
            })
        };
        let assign_task = {
            let s = Arc::clone(&srv);
            let w = Arc::clone(&ws_admin);
            let n = Arc::clone(&newcomer);
            let b = Arc::clone(&barrier);
            let ws = ws.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.client
                    .post(s.url(&format!("/v1/policies/{ws}/roles")))
                    .bearer_auth(&w.access_token)
                    .header(STEP_UP_HEADER, &w.step_up_token)
                    .json(&json!({ "user_id": n.user_id, "role": "editor" }))
                    .send()
                    .await
                    .unwrap()
            })
        };

        let (rev_resp, assign_resp) = tokio::join!(revoke_task, assign_task);
        let (rev_resp, assign_resp) = (rev_resp.unwrap(), assign_resp.unwrap());
        assert_eq!(rev_resp.status(), StatusCode::OK);
        let assign_status = assign_resp.status();
        assert!(
            assign_status == StatusCode::CREATED || assign_status == StatusCode::FORBIDDEN,
            "round {round}: unexpected assign status {assign_status}"
        );
        let newcomer_roles = srv
            .policy_store
            .list_user_role_assignments(
                &WorkspaceId::new(&ws).unwrap(),
                &UserId::new(&newcomer.user_id).unwrap(),
            )
            .await
            .unwrap();
        if assign_status == StatusCode::FORBIDDEN {
            let err_body: Value = assign_resp.json().await.unwrap();
            assert_eq!(err_body["error"]["code"], "ADMIN_REQUIRED");
            assert_eq!(newcomer_roles.len(), 0);
        } else {
            assert_eq!(newcomer_roles.len(), 1);
        }
    }
}

#[tokio::test]
async fn role_revocation_requires_actual_mutation_key_revoke_authz_and_rejects_manifest_ids() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_rev160@veil.test", "AdminRev!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_rev160@veil.test", "OwnerRev!2026", false)
        .await;
    let ws_admin = srv
        .provision_actor("ws_admin_rev160@veil.test", "WsAdminRev!2026", false)
        .await;
    let member = srv
        .provision_actor("member_rev160@veil.test", "MemberRev!2026", false)
        .await;

    let ws_id = "ws_rev_guards_160_5";
    let doc_id = "res_secret_160_5";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &ws_admin.user_id, "admin")
        .await;
    srv.assign_role(&admin, ws_id, &member.user_id, "editor")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let member_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_rev160", &owner_kp)
        .await;
    srv.enroll_device(&member, "dev_member_rev160", &member_kp)
        .await;

    // Seed workspace manifest envelope for owner and doc envelope for member.
    let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (owner_manifest_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_rev160",
        owner_kp.public_key(),
        &wkek,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_owner_rev160:v1").as_bytes(),
    );
    let cm = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_rev160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_rev160",
            "envelopes": [owner_manifest_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cm.status(), StatusCode::CREATED);

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (member_doc_env, _) = build_real_wrapped_envelope_json(
        &member.user_id,
        "dev_member_rev160",
        member_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{doc_id}:dev_member_rev160:v1").as_bytes(),
    );
    let cd = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_doc_rev160_v1",
            "key_version": 1,
            "classification_tags": ["tier:restricted"],
            "device_id": "dev_owner_rev160",
            "envelopes": [member_doc_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cd.status(), StatusCode::CREATED);

    // 1. Reserved manifest resource IDs rejected fail-closed (400 RESERVED_MANIFEST_RESOURCE_ID)
    //    on BOTH POST /roles/revoke AND DELETE /roles/{owner}?resource_id=... for BOTH WorkspaceAdmin and GlobalAdmin!
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        for caller in [&ws_admin, &admin] {
            let post_rev = srv
                .client
                .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
                .bearer_auth(&caller.access_token)
                .header(STEP_UP_HEADER, &caller.step_up_token)
                .json(&json!({
                    "user_id": owner.user_id,
                    "resource_id": manifest_id,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(post_rev.status(), StatusCode::BAD_REQUEST);
            let post_body: Value = post_rev.json().await.unwrap();
            assert_eq!(post_body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");

            let del_rev = srv
                .client
                .delete(srv.url(&format!(
                    "/v1/policies/{ws_id}/roles/{}?resource_id={manifest_id}",
                    owner.user_id
                )))
                .bearer_auth(&caller.access_token)
                .header(STEP_UP_HEADER, &caller.step_up_token)
                .send()
                .await
                .unwrap();
            assert_eq!(del_rev.status(), StatusCode::BAD_REQUEST);
            let del_body: Value = del_rev.json().await.unwrap();
            assert_eq!(del_body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");
        }
    }

    // Owner's manifest WKEK envelope MUST remain 100% active!
    let owner_manifest_active = srv
        .key_vault
        .list_wrapped_envelopes(
            &WorkspaceId::new(ws_id).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            Some(&UserId::new(&owner.user_id).unwrap()),
            true,
        )
        .await
        .unwrap();
    assert_eq!(owner_manifest_active.len(), 1);

    // 2. No-op resource-role revocation (`revoked == false`) MUST revoke 0 envelopes!
    //    Member has a workspace-level role + an envelope on `doc_id`, but NO resource-scoped role on `doc_id`.
    let noop_rev = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .json(&json!({
            "user_id": member.user_id,
            "resource_id": doc_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(noop_rev.status(), StatusCode::OK);
    let noop_body: Value = noop_rev.json().await.unwrap();
    assert_eq!(noop_body["revoked"], false);
    assert_eq!(noop_body["revoked_envelopes"], 0);

    let member_doc_active = srv
        .key_vault
        .list_wrapped_envelopes(
            &WorkspaceId::new(ws_id).unwrap(),
            &ResourceId::new(doc_id).unwrap(),
            Some(&UserId::new(&member.user_id).unwrap()),
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        member_doc_active.len(),
        1,
        "no-op role revocation must leave recipient envelopes untouched"
    );

    // 3. KeyRevoke ABAC Deny blocks role & envelope revocation (403 EXPLICIT_ABAC_DENY),
    //    leaving BOTH member's role and envelopes intact, and audits `key_revoke` deny!
    let add_deny_revoke = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "action_in", "actions": ["key_revoke"] },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_deny_revoke.status(), StatusCode::CREATED);

    let blocked_rev = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws_id}/roles/{}", member.user_id)))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_rev.status(), StatusCode::FORBIDDEN);
    let blocked_body: Value = blocked_rev.json().await.unwrap();
    assert_eq!(blocked_body["error"]["code"], "EXPLICIT_ABAC_DENY");

    // Both role AND envelope remain untouched!
    assert_eq!(
        srv.policy_store
            .list_user_role_assignments(
                &WorkspaceId::new(ws_id).unwrap(),
                &UserId::new(&member.user_id).unwrap(),
            )
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        srv.key_vault
            .list_wrapped_envelopes(
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(doc_id).unwrap(),
                Some(&UserId::new(&member.user_id).unwrap()),
                true,
            )
            .await
            .unwrap()
            .len(),
        1
    );

    // 4. KeyRevoke ABAC Allow allowlist (WorkspaceManage allowed, KeyRevoke requires unmatching CIDR):
    //    fails closed with 403 ABAC_POLICY_NOT_SATISFIED and leaves role & envelope intact!
    let set_allowlist = srv
        .client
        .put(srv.url(&format!("/v1/policies/{ws_id}")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "rules": [
                {
                    "effect": "allow",
                    "priority": 10,
                    "condition": { "type": "action_in", "actions": ["workspace_manage"] },
                    "enabled": true,
                },
                {
                    "effect": "allow",
                    "priority": 10,
                    "condition": {
                        "type": "all",
                        "conditions": [
                            { "type": "action_in", "actions": ["key_revoke"] },
                            { "type": "ip_in_cidrs", "cidrs": ["198.51.100.0/24"] }
                        ]
                    },
                    "enabled": true,
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_allowlist.status(), StatusCode::OK);

    let blocked_allowlist = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({ "user_id": member.user_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_allowlist.status(), StatusCode::FORBIDDEN);
    let ba_body: Value = blocked_allowlist.json().await.unwrap();
    assert_eq!(ba_body["error"]["code"], "ABAC_POLICY_NOT_SATISFIED");
    assert_eq!(
        srv.policy_store
            .list_user_role_assignments(
                &WorkspaceId::new(ws_id).unwrap(),
                &UserId::new(&member.user_id).unwrap(),
            )
            .await
            .unwrap()
            .len(),
        1
    );

    // Audit chain recorded both `key_revoke` denials cleanly.
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    assert!(entries.iter().any(|e| {
        e.action == "key_revoke" && e.decision == "deny" && e.reason_code == "EXPLICIT_ABAC_DENY"
    }));
    assert!(entries.iter().any(|e| {
        e.action == "key_revoke"
            && e.decision == "deny"
            && e.reason_code == "ABAC_POLICY_NOT_SATISFIED"
    }));
}

#[tokio::test]
async fn document_and_team_pool_rotations_reject_version_jumps_and_preserve_state() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_step160@veil.test", "AdminStep!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_step160@veil.test", "OwnerStep!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_step160@veil.test", "EditorStep!2026", false)
        .await;

    let ws_id = "ws_step_check_160_6";
    let team_doc = "res_team_step_160_6";
    let restricted_doc = "res_restricted_step_160_6";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_step160", &owner_kp)
        .await;
    srv.enroll_device(&editor, "dev_editor_step160", &editor_kp)
        .await;

    let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (manifest_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_step160",
        owner_kp.public_key(),
        &wkek,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_owner_step160:v1").as_bytes(),
    );
    let cm = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_step160_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_step160",
            "envelopes": [manifest_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cm.status(), StatusCode::CREATED);

    // Seed team-pool doc v1 and restricted doc v1.
    let ct = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{team_doc}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_step_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_step160",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-step-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ct.status(), StatusCode::CREATED);

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (restr_env_v1, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_step160",
        owner_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{restricted_doc}:dev_owner_step160:v1").as_bytes(),
    );
    let cr = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{restricted_doc}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_restr_step_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_step160",
            "envelopes": [restr_env_v1],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cr.status(), StatusCode::CREATED);

    // 1. Editor attempts team-pool jumps 1 -> i32::MAX and 1 -> 3 -> 409 INVALID_KEY_VERSION_STEP.
    for jump_ver in [i32::MAX as u32, 3u32] {
        let resp = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "workspace_id": ws_id,
                "resource_id": team_doc,
                "new_blob_id": format!("blob_team_jump_{jump_ver}"),
                "new_key_version": jump_ver,
                "expected_current_key_version": 1,
                "device_id": "dev_editor_step160",
                "workspace_wrapped_dek": {
                    "key_version": jump_ver,
                    "wk_version": 1,
                    "wrap_algorithm": "aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "nonce_b64": BASE64_STANDARD.encode([0x41u8; 12]),
                    "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x42u8; 32]),
                    "integrity_tag_b64": BASE64_STANDARD.encode([0x43u8; 16]),
                    "aad_context_b64": BASE64_STANDARD.encode(b"team-step-jump"),
                },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "INVALID_KEY_VERSION_STEP");
    }

    // Legitimate 1 -> 2 team-pool rotation succeeds cleanly!
    let ok_team_v2 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": team_doc,
            "new_blob_id": "blob_team_step_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_editor_step160",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x51u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x52u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x53u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-step-v2"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_team_v2.status(), StatusCode::OK);

    // 2. Owner attempts restricted doc jump 1 -> 5 -> 409 INVALID_KEY_VERSION_STEP.
    let (restr_env_v5, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_step160",
        owner_kp.public_key(),
        &dek,
        5,
        format!("{ws_id}:{restricted_doc}:dev_owner_step160:v5").as_bytes(),
    );
    let jump_restr = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": restricted_doc,
            "new_blob_id": "blob_restr_jump_v5",
            "new_key_version": 5,
            "expected_current_key_version": 1,
            "device_id": "dev_owner_step160",
            "envelopes": [restr_env_v5],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(jump_restr.status(), StatusCode::CONFLICT);
    let jr_body: Value = jump_restr.json().await.unwrap();
    assert_eq!(jr_body["error"]["code"], "INVALID_KEY_VERSION_STEP");

    // Subsequent legitimate 1 -> 2 restricted doc rotation succeeds cleanly!
    let (restr_env_v2, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_step160",
        owner_kp.public_key(),
        &dek,
        2,
        format!("{ws_id}:{restricted_doc}:dev_owner_step160:v2").as_bytes(),
    );
    let ok_restr_v2 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": restricted_doc,
            "new_blob_id": "blob_restr_step_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_owner_step160",
            "envelopes": [restr_env_v2],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_restr_v2.status(), StatusCode::OK);
}

#[tokio::test]
async fn manifest_open_queries_only_active_epoch_without_historical_fanout_or_unnecessary_recipient_scan()
 {
    use veil_core::crypto::{HybridClientKeyPair, wrap_key_hybrid_with_options};

    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_epoch160@veil.test", "AdminEpoch!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_epoch160@veil.test", "OwnerEpoch!2026", false)
        .await;
    let viewer = srv
        .provision_actor("viewer_epoch160@veil.test", "ViewerEpoch!2026", false)
        .await;
    let outsider = srv
        .provision_actor("outsider_epoch160@veil.test", "OutsiderEpoch!2026", false)
        .await;

    let ws_id = "ws_active_epoch_160_6";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &viewer.user_id, "viewer")
        .await;

    let owner_pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let viewer_pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let outsider_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    let owner_classic_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let viewer_classic_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_classic_epoch", &owner_classic_kp)
        .await;
    srv.enroll_device(&viewer, "dev_viewer_classic_epoch", &viewer_classic_kp)
        .await;
    srv.enroll_device(&outsider, "dev_outsider_epoch", &outsider_kp)
        .await;

    // Epoch v1 (classical) -> v2 (classical) -> enroll PQ & revoke classical -> v3 (pure PQ-hybrid).
    let wkek1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (o_v1, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_classic_epoch",
        owner_classic_kp.public_key(),
        &wkek1,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_owner_classic_epoch:v1").as_bytes(),
    );
    let (v_v1, _) = build_real_wrapped_envelope_json(
        &viewer.user_id,
        "dev_viewer_classic_epoch",
        viewer_classic_kp.public_key(),
        &wkek1,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_viewer_classic_epoch:v1").as_bytes(),
    );
    let c1 = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_epoch_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_classic_epoch",
            "envelopes": [o_v1, v_v1],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(c1.status(), StatusCode::CREATED);

    let wkek2 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (o_v2, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_classic_epoch",
        owner_classic_kp.public_key(),
        &wkek2,
        2,
        format!("{ws_id}:res_workspace_manifest:dev_owner_classic_epoch:v2").as_bytes(),
    );
    let (v_v2, _) = build_real_wrapped_envelope_json(
        &viewer.user_id,
        "dev_viewer_classic_epoch",
        viewer_classic_kp.public_key(),
        &wkek2,
        2,
        format!("{ws_id}:res_workspace_manifest:dev_viewer_classic_epoch:v2").as_bytes(),
    );
    let r2 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_epoch_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_owner_classic_epoch",
            "envelopes": [o_v2, v_v2],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // Upgrade both members to PQ-hybrid devices and retire legacy classical devices before v3.
    for (actor, dev_id, kp) in [
        (&owner, "dev_owner_pq_epoch", &owner_pq_kp),
        (&viewer, "dev_viewer_pq_epoch", &viewer_pq_kp),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": dev_id,
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(kp.public_key().ml_kem_768.as_bytes()),
                "label": dev_id,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    for (actor, dev_id) in [
        (&owner, "dev_owner_classic_epoch"),
        (&viewer, "dev_viewer_classic_epoch"),
    ] {
        let rev = srv
            .client
            .post(srv.url(&format!("/v1/devices/{dev_id}/revoke")))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), StatusCode::OK);
    }

    // v3: pure PQ-hybrid wraps covering 100% of remaining active devices for owner & viewer.
    let wkek3 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let make_pq_env = |uid: &str, dev_id: &str, kp: &HybridClientKeyPair| {
        let aad = format!("{ws_id}:res_workspace_manifest:{dev_id}:v3");
        let w = wrap_key_hybrid_with_options(
            &wkek3,
            kp.public_key(),
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::Workspace,
                key_version: 3,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::NoLock),
            },
        )
        .unwrap();
        let (ct, tag) = w.wrapped_key_ciphertext.split_at(32);
        json!({
            "recipient_user_id": uid,
            "recipient_device_id": dev_id,
            "key_version": 3,
            "wrap_algorithm": "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(&w.ephemeral_public_key),
            "kem_ciphertext_b64": BASE64_STANDARD.encode(w.kem_ciphertext.as_ref().unwrap()),
            "nonce_b64": BASE64_STANDARD.encode(&w.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        })
    };
    let r3 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_id,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_epoch_v3",
            "new_key_version": 3,
            "expected_current_key_version": 2,
            "device_id": "dev_owner_pq_epoch",
            "envelopes": [
                make_pq_env(&owner.user_id, "dev_owner_pq_epoch", &owner_pq_kp),
                make_pq_env(&viewer.user_id, "dev_viewer_pq_epoch", &viewer_pq_kp),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);

    // 1. Viewer (non-rotating) opens manifest:
    //    - Zero unfiltered `list_wrapped_envelopes` calls!
    //    - Posture queried strictly for epoch v3 (ignoring v1 & v2 historical classical wraps)!
    //    - Zero recipient-ID queries!
    srv.key_vault.reset_list_envelopes_count();
    let v_open = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_id}&device_id=dev_viewer_pq_epoch"
        )))
        .bearer_auth(&viewer.access_token)
        .header(STEP_UP_HEADER, &viewer.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(v_open.status(), StatusCode::OK);
    let v_body: Value = v_open.json().await.unwrap();
    assert_eq!(v_body["current_key_version"], 3);
    assert_eq!(v_body["all_active_envelopes_pq_hybrid"], true);
    assert!(v_body.get("active_recipient_user_ids").is_none());
    assert_eq!(srv.key_vault.unfiltered_list_envelopes_count(), 0);
    assert_eq!(srv.key_vault.list_envelopes_count(), 1);
    assert_eq!(srv.key_vault.epoch_posture_queries_count(), 1);
    assert_eq!(srv.key_vault.queried_posture_versions(), vec![3]);
    assert_eq!(srv.key_vault.epoch_recipient_queries_count(), 0);

    // 2. Owner opens manifest with `access_mode=editable`:
    //    - Zero unfiltered `list_wrapped_envelopes` calls!
    //    - Posture queried once for v3; recipients queried once for v3!
    srv.key_vault.reset_list_envelopes_count();
    let o_open = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_id}&device_id=dev_owner_pq_epoch&access_mode=editable"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(o_open.status(), StatusCode::OK);
    let o_body: Value = o_open.json().await.unwrap();
    assert_eq!(o_body["all_active_envelopes_pq_hybrid"], true);
    let mut recips: Vec<String> = o_body["active_recipient_user_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    recips.sort();
    let mut expected_recips = vec![owner.user_id.clone(), viewer.user_id.clone()];
    expected_recips.sort();
    assert_eq!(recips, expected_recips);
    assert_eq!(srv.key_vault.unfiltered_list_envelopes_count(), 0);
    assert_eq!(srv.key_vault.list_envelopes_count(), 1);
    assert_eq!(srv.key_vault.epoch_posture_queries_count(), 1);
    assert_eq!(srv.key_vault.queried_posture_versions(), vec![3]);
    assert_eq!(srv.key_vault.epoch_recipient_queries_count(), 1);
    assert_eq!(srv.key_vault.queried_recipient_versions(), vec![3]);

    // 3. Policy-denied outsider opens manifest: ALL 4 spy counters MUST remain 0!
    srv.key_vault.reset_list_envelopes_count();
    let denied = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_id}&device_id=dev_outsider_epoch"
        )))
        .bearer_auth(&outsider.access_token)
        .header(STEP_UP_HEADER, &outsider.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(srv.key_vault.list_envelopes_count(), 0);
    assert_eq!(srv.key_vault.unfiltered_list_envelopes_count(), 0);
    assert_eq!(srv.key_vault.epoch_posture_queries_count(), 0);
    assert_eq!(srv.key_vault.epoch_recipient_queries_count(), 0);
}

#[tokio::test]
async fn create_resource_rejects_non_initial_key_version_for_per_device_and_team_pool_modes() {
    let srv = KeyDistTestServer::spawn(false).await;
    let admin = srv
        .provision_actor("admin_initver@veil.test", "AdminInitVer!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_initver@veil.test", "OwnerInitVer!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_initver@veil.test", "EditorInitVer!2026", false)
        .await;

    let ws_id = "ws_init_key_ver_160_6";
    srv.assign_role(&admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_id, &editor.user_id, "editor")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_initver", &owner_kp)
        .await;
    srv.enroll_device(&editor, "dev_editor_initver", &editor_kp)
        .await;

    // Seed workspace manifest at v1 so team-pool resource creation is otherwise valid.
    let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (manifest_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_initver",
        owner_kp.public_key(),
        &wkek,
        1,
        format!("{ws_id}:res_workspace_manifest:dev_owner_initver:v1").as_bytes(),
    );
    let cm = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_manifest_initver_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_initver",
            "envelopes": [manifest_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cm.status(), StatusCode::CREATED);

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    for bad_ver in [2u32, i32::MAX as u32] {
        // 1. Non-manifest per-device envelope mode MUST reject initial key_version != 1.
        let per_device_res = format!("res_bad_env_v{bad_ver}");
        let (bad_env, _) = build_real_wrapped_envelope_json(
            &editor.user_id,
            "dev_editor_initver",
            editor_kp.public_key(),
            &dek,
            bad_ver,
            format!("{ws_id}:{per_device_res}:dev_editor_initver:v{bad_ver}").as_bytes(),
        );
        let resp_env = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{per_device_res}/envelopes"
            )))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "current_blob_id": format!("blob_bad_env_v{bad_ver}"),
                "key_version": bad_ver,
                "classification_tags": [],
                "device_id": "dev_editor_initver",
                "envelopes": [bad_env],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_env.status(), StatusCode::BAD_REQUEST);
        let body_env: Value = resp_env.json().await.unwrap();
        assert_eq!(body_env["error"]["code"], "INVALID_KEY_VERSION");
        assert!(
            srv.key_vault
                .find_opaque_resource(
                    &WorkspaceId::new(ws_id).unwrap(),
                    &ResourceId::new(&per_device_res).unwrap(),
                )
                .await
                .unwrap()
                .is_none(),
            "rejected per-device resource creation must persist nothing"
        );

        // 2. Non-manifest team-pool (workspace_wrapped_dek) mode MUST reject initial key_version != 1.
        let team_res = format!("res_bad_team_v{bad_ver}");
        let resp_team = srv
            .client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_id}/resources/{team_res}/envelopes"
            )))
            .bearer_auth(&editor.access_token)
            .header(STEP_UP_HEADER, &editor.step_up_token)
            .json(&json!({
                "current_blob_id": format!("blob_bad_team_v{bad_ver}"),
                "key_version": bad_ver,
                "classification_tags": [],
                "device_id": "dev_editor_initver",
                "workspace_wrapped_dek": {
                    "key_version": bad_ver,
                    "wk_version": 1,
                    "wrap_algorithm": "aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
                    "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
                    "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                    "aad_context_b64": BASE64_STANDARD.encode(b"bad-init-ver-team"),
                },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_team.status(), StatusCode::BAD_REQUEST);
        let body_team: Value = resp_team.json().await.unwrap();
        assert_eq!(body_team["error"]["code"], "INVALID_KEY_VERSION");
        assert!(
            srv.key_vault
                .find_opaque_resource(
                    &WorkspaceId::new(ws_id).unwrap(),
                    &ResourceId::new(&team_res).unwrap(),
                )
                .await
                .unwrap()
                .is_none(),
            "rejected team-pool resource creation must persist nothing"
        );
    }
}

#[tokio::test]
async fn workspace_admin_cannot_assign_or_revoke_resource_role_on_workspace_owner() {
    let srv = KeyDistTestServer::spawn(false).await;
    let global_admin = srv
        .provision_actor("gadmin_wsowner@veil.test", "GAdminWsOwn!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_wsowner@veil.test", "OwnerWsOwn!2026", false)
        .await;
    // WorkspaceAdmin intentionally has ZERO enrolled devices.
    let ws_admin = srv
        .provision_actor("wsadmin_wsowner@veil.test", "WsAdminOwn!2026", false)
        .await;

    let ws_id = "ws_admin_vs_owner_160_5";
    let doc_id = "res_owner_secret_doc";
    srv.assign_role(&global_admin, ws_id, &owner.user_id, "owner")
        .await;
    srv.assign_role(&global_admin, ws_id, &ws_admin.user_id, "admin")
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_owner_secret", &owner_kp)
        .await;

    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let (owner_env, _) = build_real_wrapped_envelope_json(
        &owner.user_id,
        "dev_owner_secret",
        owner_kp.public_key(),
        &dek,
        1,
        format!("{ws_id}:{doc_id}:dev_owner_secret:v1").as_bytes(),
    );
    let create_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_owner_secret_v1",
            "key_version": 1,
            "classification_tags": [],
            "device_id": "dev_owner_secret",
            "envelopes": [owner_env],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_doc.status(), StatusCode::CREATED);

    // 1. WorkspaceAdmin attempts to assign resource-scoped Viewer role on doc_id to Workspace Owner -> 403.
    let assign_resp = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .json(&json!({
            "user_id": owner.user_id,
            "resource_id": doc_id,
            "role": "viewer",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        assign_resp.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    // 2. WorkspaceAdmin attempts DELETE /roles/{owner}?resource_id={doc_id} -> 403.
    let delete_resp = srv
        .client
        .delete(srv.url(&format!(
            "/v1/policies/{ws_id}/roles/{}?resource_id={doc_id}",
            owner.user_id
        )))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(delete_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        delete_resp.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    // 3. Even if the Owner legitimately holds a resource-scoped Editor role on doc_id,
    //    WorkspaceAdmin still receives 403 on DELETE and POST /roles/revoke, and Owner's role + envelope stay intact.
    let owner_self_res = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles")))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "user_id": owner.user_id,
            "resource_id": doc_id,
            "role": "editor",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(owner_self_res.status(), StatusCode::CREATED);

    let delete_after = srv
        .client
        .delete(srv.url(&format!(
            "/v1/policies/{ws_id}/roles/{}?resource_id={doc_id}",
            owner.user_id
        )))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(delete_after.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        delete_after.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    let post_revoke_after = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws_id}/roles/revoke")))
        .bearer_auth(&ws_admin.access_token)
        .header(STEP_UP_HEADER, &ws_admin.step_up_token)
        .json(&json!({
            "user_id": owner.user_id,
            "resource_id": doc_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_revoke_after.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        post_revoke_after.json::<Value>().await.unwrap()["error"]["code"],
        "INSUFFICIENT_ROLE_PRIVILEGE"
    );

    // Owner's workspace role, resource role, and active document envelope remain 100% untouched.
    let owner_roles = srv
        .policy_store
        .list_user_role_assignments(
            &WorkspaceId::new(ws_id).unwrap(),
            &UserId::new(&owner.user_id).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_roles.len(), 2);

    let owner_get_doc = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{doc_id}?workspace_id={ws_id}&device_id=dev_owner_secret"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(owner_get_doc.status(), StatusCode::OK);
    let doc_body: Value = owner_get_doc.json().await.unwrap();
    assert_eq!(doc_body["envelopes"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn stale_wkek_all_four_revocation_paths_gate_writes_preserve_reads_and_recover_on_rotate() {
    let srv = KeyDistTestServer::spawn_with_stale_wkek_policy(true, false).await;
    let admin = srv
        .provision_actor("admin_s183_paths@veil.test", "AdminS183!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_s183_paths@veil.test", "OwnerS183!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_s183_paths@veil.test", "EditorS183!2026", false)
        .await;
    let member_b = srv
        .provision_actor("memberb_s183_paths@veil.test", "MemberBS183!2026", false)
        .await;
    let member_c = srv
        .provision_actor("memberc_s183_paths@veil.test", "MemberCS183!2026", false)
        .await;
    let guest = srv
        .provision_actor("guest_s183_paths@veil.test", "GuestS183!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let editor_kp2 = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let carol_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let guest_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    srv.enroll_device(&owner, "dev_s183_owner", &owner_kp).await;
    srv.enroll_device(&editor, "dev_s183_editor_1", &editor_kp)
        .await;
    srv.enroll_device(&editor, "dev_s183_editor_2", &editor_kp2)
        .await;
    srv.enroll_device(&member_b, "dev_s183_member_b", &bob_kp)
        .await;
    srv.enroll_device(&member_c, "dev_s183_member_c", &carol_kp)
        .await;
    srv.enroll_device(&guest, "dev_s183_guest", &guest_kp).await;

    // 4 workspaces: ws_dev (canonical manifest), ws_acct (legacy manifest), ws_role, ws_env
    let ws_dev = "ws_s183_dev_revoke";
    let ws_acct = "ws_s183_acct_revoke";
    let ws_role = "ws_s183_role_revoke";
    let ws_env = "ws_s183_env_revoke";

    for ws in [ws_dev, ws_acct, ws_role, ws_env] {
        srv.assign_role(&admin, ws, &owner.user_id, "owner").await;
        srv.assign_role(&admin, ws, &editor.user_id, "editor").await;
        srv.assign_role(&admin, ws, &member_b.user_id, "viewer")
            .await;
        srv.assign_role(&admin, ws, &member_c.user_id, "viewer")
            .await;
    }

    // Grant guest ONLY a resource-scoped role in ws_dev & ws_role (NO workspace-level role).
    for ws in [ws_dev, ws_role] {
        let r = srv
            .client
            .post(srv.url(&format!("/v1/policies/{ws}/roles")))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "user_id": guest.user_id,
                "role": "viewer",
                "resource_id": "res_guest_restricted",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    let wkek_v1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let dek_v1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

    // Initialize manifests (ws_acct uses legacy `__workspace_manifest__` alias!).
    for (ws, manifest_res) in [
        (ws_dev, WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_acct, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_role, WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_env, WORKSPACE_MANIFEST_RESOURCE_ID),
    ] {
        let create_m = srv
            .client
            .post(srv.url(&format!("/v1/workspaces/{ws}/resources/{manifest_res}/envelopes")))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "current_blob_id": format!("blob_{ws}_m_v1"),
                "key_version": 1,
                "device_id": "dev_s183_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner.user_id, "dev_s183_owner", owner_kp.public_key(), &wkek_v1, 1, b"m-v1").0,
                    build_real_wrapped_envelope_json(&editor.user_id, "dev_s183_editor_1", editor_kp.public_key(), &wkek_v1, 1, b"m-v1").0,
                    build_real_wrapped_envelope_json(&member_b.user_id, "dev_s183_member_b", bob_kp.public_key(), &wkek_v1, 1, b"m-v1").0,
                    build_real_wrapped_envelope_json(&member_c.user_id, "dev_s183_member_c", carol_kp.public_key(), &wkek_v1, 1, b"m-v1").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_m.status(), StatusCode::CREATED);
    }

    // Create a team-pool doc and a restricted guest doc in ws_dev while active.
    let create_team = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_team_doc_1/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_doc_1_v1",
            "key_version": 1,
            "device_id": "dev_s183_owner",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-doc-1-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_team.status(), StatusCode::CREATED);

    let create_guest_doc = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_guest_restricted/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_guest_doc_v1",
            "key_version": 1,
            "device_id": "dev_s183_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(&owner.user_id, "dev_s183_owner", owner_kp.public_key(), &dek_v1, 1, b"guest-v1").0,
                build_real_wrapped_envelope_json(&guest.user_id, "dev_s183_guest", guest_kp.public_key(), &dek_v1, 1, b"guest-v1").0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_guest_doc.status(), StatusCode::CREATED);

    // Path 1: DEVICE_REVOKED via POST /v1/devices/{device_id}/revoke.
    let dev_rev_resp = srv
        .client
        .post(srv.url("/v1/devices/dev_s183_editor_1/revoke"))
        .bearer_auth(&editor.access_token)
        .header(STEP_UP_HEADER, &editor.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dev_rev_resp.status(), StatusCode::OK);
    let dev_rev_body: Value = dev_rev_resp.json().await.unwrap();
    assert_eq!(
        dev_rev_body["affected_stale_workspace_ids"],
        json!([ws_acct, ws_dev, ws_env, ws_role])
    );

    // Verify audit log recorded affected_stale_workspace_ids on device_revoke.
    let audit_entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert!(audit_entries.iter().any(|e| {
        e.action == "device_revoke"
            && e.metadata_json["affected_stale_workspace_ids"]
                == json!([ws_acct, ws_dev, ws_env, ws_role])
    }));

    // Verify ws_dev is stale with DEVICE_REVOKED and blocks:
    // (a) team-pool create -> 409 WKEK_EPOCH_STALE
    let blocked_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_team_doc_2/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_doc_2_v1",
            "key_version": 1,
            "device_id": "dev_s183_owner",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x12u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x23u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x34u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-doc-2-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_create.status(), StatusCode::CONFLICT);
    let blocked_create_body: Value = blocked_create.json().await.unwrap();
    assert_eq!(blocked_create_body["error"]["code"], "WKEK_EPOCH_STALE");
    assert!(
        blocked_create_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("veil workspace rotate-wkek")
    );

    // (b) team-pool rotate -> 409 WKEK_EPOCH_STALE
    let blocked_rotate = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_dev,
            "resource_id": "res_team_doc_1",
            "new_blob_id": "blob_team_doc_1_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_s183_owner",
            "workspace_wrapped_dek": {
                "key_version": 2,
                "wk_version": 1,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x13u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x24u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x35u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-doc-1-v2"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_rotate.status(), StatusCode::CONFLICT);
    assert_eq!(
        blocked_rotate.json::<Value>().await.unwrap()["error"]["code"],
        "WKEK_EPOCH_STALE"
    );

    // (c) manifest /share -> 409 WKEK_EPOCH_STALE
    let blocked_share = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_workspace_manifest/share"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_s183_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(&editor.user_id, "dev_s183_editor_2", editor_kp2.public_key(), &wkek_v1, 1, b"m-share").0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_share.status(), StatusCode::CONFLICT);
    assert_eq!(
        blocked_share.json::<Value>().await.unwrap()["error"]["code"],
        "WKEK_EPOCH_STALE"
    );

    // (d) Preserved reads while stale:
    //     - Owner manifest GET & POST /retrieve return wkek_epoch_status="stale", reason="DEVICE_REVOKED", stale_since
    let m_get = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_dev}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(m_get.status(), StatusCode::OK);
    let m_get_body: Value = m_get.json().await.unwrap();
    assert_eq!(m_get_body["wkek_epoch_status"], "stale");
    assert_eq!(m_get_body["wkek_stale_reason"], "DEVICE_REVOKED");
    assert!(m_get_body["wkek_stale_since"].is_string());

    //     - Member non-manifest team-pool GET & POST /retrieve return stale telemetry
    let team_get = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_team_doc_1?workspace_id={ws_dev}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(team_get.status(), StatusCode::OK);
    let team_get_body: Value = team_get.json().await.unwrap();
    assert_eq!(team_get_body["wkek_epoch_status"], "stale");
    assert_eq!(team_get_body["wkek_stale_reason"], "DEVICE_REVOKED");
    assert!(team_get_body["wkek_stale_since"].is_string());

    let exch_resp: Value = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_dev,
            "resource_id": "res_team_doc_1",
            "device_id": "dev_s183_owner",
            "client_ephemeral_public_key_b64": BASE64_STANDARD.encode(owner_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let team_retrieve = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws_dev,
            "resource_id": "res_team_doc_1",
            "device_id": "dev_s183_owner",
            "exchange_session_id": exch_resp["exchange_session_id"],
            "retrieval_nonce": exch_resp["retrieval_nonce"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(team_retrieve.status(), StatusCode::OK);
    let team_retrieve_body: Value = team_retrieve.json().await.unwrap();
    assert_eq!(team_retrieve_body["wkek_epoch_status"], "stale");
    assert_eq!(team_retrieve_body["wkek_stale_reason"], "DEVICE_REVOKED");

    //     - Resource-only guest GET & POST /retrieve: 200 OK with ZERO stale fields leaked!
    let guest_get = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_guest_restricted?workspace_id={ws_dev}&device_id=dev_s183_guest"
        )))
        .bearer_auth(&guest.access_token)
        .header(STEP_UP_HEADER, &guest.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_get.status(), StatusCode::OK);
    let guest_body: Value = guest_get.json().await.unwrap();
    assert!(guest_body.get("wkek_epoch_status").is_none());
    assert!(guest_body.get("wkek_stale_reason").is_none());
    assert!(guest_body.get("wkek_stale_since").is_none());
    assert!(guest_body.get("current_wk_version").is_none());

    // Recover all 4 workspaces to active via manifest rotation v1 -> v2 covering all remaining active devices.
    let wkek_v2 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    for (ws, manifest_res) in [
        (ws_dev, WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_acct, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_role, WORKSPACE_MANIFEST_RESOURCE_ID),
        (ws_env, WORKSPACE_MANIFEST_RESOURCE_ID),
    ] {
        let rot = srv
            .client
            .post(srv.url("/v1/keys/rotate"))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "workspace_id": ws,
                "resource_id": manifest_res,
                "new_blob_id": format!("blob_{ws}_m_v2"),
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_s183_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner.user_id, "dev_s183_owner", owner_kp.public_key(), &wkek_v2, 2, b"m-v2").0,
                    build_real_wrapped_envelope_json(&editor.user_id, "dev_s183_editor_2", editor_kp2.public_key(), &wkek_v2, 2, b"m-v2").0,
                    build_real_wrapped_envelope_json(&member_b.user_id, "dev_s183_member_b", bob_kp.public_key(), &wkek_v2, 2, b"m-v2").0,
                    build_real_wrapped_envelope_json(&member_c.user_id, "dev_s183_member_c", carol_kp.public_key(), &wkek_v2, 2, b"m-v2").0,
                ],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rot.status(), StatusCode::OK);
    }

    // Verify ws_dev recovered to active and team-pool create/rotate now succeed!
    let m_after_rot: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_dev}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_after_rot["wkek_epoch_status"], "active");
    assert!(m_after_rot.get("wkek_stale_reason").is_none());
    assert!(m_after_rot.get("wkek_stale_since").is_none());

    let unblocked_create = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_team_doc_2/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_team_doc_2_v1",
            "key_version": 1,
            "device_id": "dev_s183_owner",
            "workspace_wrapped_dek": {
                "key_version": 1,
                "wk_version": 2,
                "wrap_algorithm": "aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "nonce_b64": BASE64_STANDARD.encode([0x14u8; 12]),
                "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x25u8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x36u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"team-doc-2-v1"),
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unblocked_create.status(), StatusCode::CREATED);

    // Path 4: ENVELOPE_REVOKED via POST /v1/workspaces/{ws_env}/resources/res_workspace_manifest/revoke.
    // First, revoking with 0 matching envelopes (historical key_version=1 already revoked) keeps ws_env active.
    let zero_rev = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_env}/resources/res_workspace_manifest/revoke"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_s183_owner",
            "key_version": 1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(zero_rev.status(), StatusCode::OK);
    assert_eq!(
        zero_rev.json::<Value>().await.unwrap()["revoked_envelopes"],
        0
    );
    let ws_env_check1: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_env}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_env_check1["wkek_epoch_status"], "active");

    // Revoking an active envelope on a non-manifest doc does NOT stale ws_dev.
    let non_manifest_rev = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_dev}/resources/res_guest_restricted/revoke"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_s183_owner",
            "recipient_user_id": guest.user_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_manifest_rev.status(), StatusCode::OK);
    let ws_dev_check: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_dev}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_dev_check["wkek_epoch_status"], "active");

    // Revoking an active manifest envelope transitions ws_env -> stale with ENVELOPE_REVOKED!
    let env_rev = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_env}/resources/res_workspace_manifest/revoke"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "device_id": "dev_s183_owner",
            "recipient_user_id": member_c.user_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(env_rev.status(), StatusCode::OK);
    assert_eq!(
        env_rev.json::<Value>().await.unwrap()["revoked_envelopes"],
        1
    );
    let ws_env_stale: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_env}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_env_stale["wkek_epoch_status"], "stale");
    assert_eq!(ws_env_stale["wkek_stale_reason"], "ENVELOPE_REVOKED");

    // Path 3: MEMBER_ROLE_REVOKED via DELETE /v1/policies/{ws}/roles/{uid}.
    // First prove revoking resource-only guest role (even cascade DELETE with resource_id=None)
    // does NOT falsely stale ws_role!
    let guest_role_del = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws_role}/roles/{}", guest.user_id)))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(guest_role_del.status(), StatusCode::OK);
    let ws_role_still_active: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_role}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_role_still_active["wkek_epoch_status"], "active");

    // Now revoke workspace-level member_c role -> MEMBER_ROLE_REVOKED!
    let member_role_del = srv
        .client
        .delete(srv.url(&format!(
            "/v1/policies/{ws_role}/roles/{}",
            member_c.user_id
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(member_role_del.status(), StatusCode::OK);
    let ws_role_stale: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws_role}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_role_stale["wkek_epoch_status"], "stale");
    assert_eq!(ws_role_stale["wkek_stale_reason"], "MEMBER_ROLE_REVOKED");

    // Path 2: ACCOUNT_REVOKED via POST /v1/admin/accounts/{user_id}/revoke (includes legacy manifest ws_acct!).
    let acct_rev = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", member_b.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(acct_rev.status(), StatusCode::OK);
    let acct_rev_body: Value = acct_rev.json().await.unwrap();
    assert_eq!(
        acct_rev_body["affected_stale_workspace_ids"],
        json!([ws_acct, ws_dev, ws_env, ws_role])
    );

    let ws_acct_stale: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws_acct}&device_id=dev_s183_owner"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_acct_stale["wkek_epoch_status"], "stale");
    assert_eq!(ws_acct_stale["wkek_stale_reason"], "ACCOUNT_REVOKED");

    // Also prove: revoking a device whose manifest envelope was ALREADY previously revoked in
    // current_key_version still reports the workspace in affected_stale_workspace_ids!
    let dev_c_rev = srv
        .client
        .post(srv.url("/v1/devices/dev_s183_member_c/revoke"))
        .bearer_auth(&member_c.access_token)
        .header(STEP_UP_HEADER, &member_c.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dev_c_rev.status(), StatusCode::OK);
    let dev_c_body: Value = dev_c_rev.json().await.unwrap();
    assert_eq!(
        dev_c_body["affected_stale_workspace_ids"],
        json!([ws_acct, ws_dev, ws_env, ws_role]),
        "previously revoked manifest envelopes at current_key_version must still match on device revoke"
    );
}

#[tokio::test]
async fn stale_wkek_coalesce_preserves_earliest_reason_and_opt_out_flag_disables_gating() {
    // Part A: COALESCE preserves earliest reason & stale_since across cascading revocations.
    let srv = KeyDistTestServer::spawn_with_stale_wkek_policy(true, false).await;
    let admin = srv
        .provision_actor("admin_s183_coal@veil.test", "AdminCoal!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_s183_coal@veil.test", "OwnerCoal!2026", false)
        .await;
    let bob = srv
        .provision_actor("bob_s183_coal@veil.test", "BobCoal!2026", false)
        .await;
    let carol = srv
        .provision_actor("carol_s183_coal@veil.test", "CarolCoal!2026", false)
        .await;

    let owner_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let carol_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv.enroll_device(&owner, "dev_coal_owner", &owner_kp).await;
    srv.enroll_device(&bob, "dev_coal_bob", &bob_kp).await;
    srv.enroll_device(&carol, "dev_coal_carol", &carol_kp).await;

    let ws = "ws_s183_coalesce";
    srv.assign_role(&admin, ws, &owner.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

    let wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let create_m = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws}/resources/res_workspace_manifest/envelopes"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_coal_m_v1",
            "key_version": 1,
            "device_id": "dev_coal_owner",
            "envelopes": [
                build_real_wrapped_envelope_json(&owner.user_id, "dev_coal_owner", owner_kp.public_key(), &wkek, 1, b"c-v1").0,
                build_real_wrapped_envelope_json(&bob.user_id, "dev_coal_bob", bob_kp.public_key(), &wkek, 1, b"c-v1").0,
                build_real_wrapped_envelope_json(&carol.user_id, "dev_coal_carol", carol_kp.public_key(), &wkek, 1, b"c-v1").0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_m.status(), StatusCode::CREATED);

    // T1: DEVICE_REVOKED
    srv.clock.advance_secs(10);
    let t1 = srv.clock.now();
    assert_eq!(
        srv.client
            .post(srv.url("/v1/devices/dev_coal_bob/revoke"))
            .bearer_auth(&bob.access_token)
            .header(STEP_UP_HEADER, &bob.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // T2: MEMBER_ROLE_REVOKED
    srv.clock.advance_secs(20);
    assert_eq!(
        srv.client
            .delete(srv.url(&format!("/v1/policies/{ws}/roles/{}", carol.user_id)))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // T3: ENVELOPE_REVOKED
    srv.clock.advance_secs(30);
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/res_workspace_manifest/revoke"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "device_id": "dev_coal_owner",
                "recipient_user_id": owner.user_id,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let manifest_rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(ws).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(manifest_rec.wkek_epoch_status, WkekEpochStatus::Stale);
    assert_eq!(
        manifest_rec.wkek_stale_reason.as_deref(),
        Some("DEVICE_REVOKED")
    );
    assert_eq!(manifest_rec.wkek_stale_since, Some(t1));

    // Part B: Opt-out flag (`VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION=false`) still marks stale
    // in telemetry, but allows team-pool create/rotate and manifest /share to proceed.
    let srv_opt = KeyDistTestServer::spawn_with_stale_wkek_policy(false, false).await;
    let admin2 = srv_opt
        .provision_actor("admin_s183_opt@veil.test", "AdminOptPass!2026", true)
        .await;
    let owner2 = srv_opt
        .provision_actor("owner_s183_opt@veil.test", "OwnerOptPass!2026", false)
        .await;
    let bob2 = srv_opt
        .provision_actor("bob_s183_opt@veil.test", "BobOptPass!2026", false)
        .await;
    let carol2 = srv_opt
        .provision_actor("carol_s183_opt@veil.test", "CarolOptPass!2026", false)
        .await;

    let o2_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let b2_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let c2_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    srv_opt
        .enroll_device(&owner2, "dev_opt_owner", &o2_kp)
        .await;
    srv_opt.enroll_device(&bob2, "dev_opt_bob", &b2_kp).await;
    srv_opt
        .enroll_device(&carol2, "dev_opt_carol", &c2_kp)
        .await;

    let ws2 = "ws_s183_opt_out";
    srv_opt
        .assign_role(&admin2, ws2, &owner2.user_id, "owner")
        .await;
    srv_opt
        .assign_role(&admin2, ws2, &bob2.user_id, "editor")
        .await;
    srv_opt
        .assign_role(&admin2, ws2, &carol2.user_id, "viewer")
        .await;

    assert_eq!(
        srv_opt
            .client
            .post(srv_opt.url(&format!(
                "/v1/workspaces/{ws2}/resources/res_workspace_manifest/envelopes"
            )))
            .bearer_auth(&owner2.access_token)
            .header(STEP_UP_HEADER, &owner2.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_opt_m_v1",
                "key_version": 1,
                "device_id": "dev_opt_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&owner2.user_id, "dev_opt_owner", o2_kp.public_key(), &wkek, 1, b"opt-v1").0,
                    build_real_wrapped_envelope_json(&bob2.user_id, "dev_opt_bob", b2_kp.public_key(), &wkek, 1, b"opt-v1").0,
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv_opt
            .client
            .post(srv_opt.url("/v1/devices/dev_opt_bob/revoke"))
            .bearer_auth(&bob2.access_token)
            .header(STEP_UP_HEADER, &bob2.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Telemetry still reports stale!
    let opt_manifest: Value = srv_opt
        .client
        .get(srv_opt.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws2}&device_id=dev_opt_owner"
        )))
        .bearer_auth(&owner2.access_token)
        .header(STEP_UP_HEADER, &owner2.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(opt_manifest["wkek_epoch_status"], "stale");
    assert_eq!(opt_manifest["wkek_stale_reason"], "DEVICE_REVOKED");

    // Team-pool create, team-pool rotate, and manifest share all succeed when opt-out is false!
    assert_eq!(
        srv_opt
            .client
            .post(srv_opt.url(&format!(
                "/v1/workspaces/{ws2}/resources/res_opt_doc/envelopes"
            )))
            .bearer_auth(&owner2.access_token)
            .header(STEP_UP_HEADER, &owner2.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_opt_doc_v1",
                "key_version": 1,
                "device_id": "dev_opt_owner",
                "workspace_wrapped_dek": {
                    "key_version": 1,
                    "wk_version": 1,
                    "wrap_algorithm": "aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "nonce_b64": BASE64_STANDARD.encode([0x61u8; 12]),
                    "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x62u8; 32]),
                    "integrity_tag_b64": BASE64_STANDARD.encode([0x63u8; 16]),
                    "aad_context_b64": BASE64_STANDARD.encode(b"opt-doc-v1"),
                },
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv_opt
            .client
            .post(srv_opt.url("/v1/keys/rotate"))
            .bearer_auth(&owner2.access_token)
            .header(STEP_UP_HEADER, &owner2.step_up_token)
            .json(&json!({
                "workspace_id": ws2,
                "resource_id": "res_opt_doc",
                "new_blob_id": "blob_opt_doc_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": "dev_opt_owner",
                "workspace_wrapped_dek": {
                    "key_version": 2,
                    "wk_version": 1,
                    "wrap_algorithm": "aes-256-gcm",
                    "payload_cipher_suite": "aes-256-gcm",
                    "nonce_b64": BASE64_STANDARD.encode([0x64u8; 12]),
                    "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x65u8; 32]),
                    "integrity_tag_b64": BASE64_STANDARD.encode([0x66u8; 16]),
                    "aad_context_b64": BASE64_STANDARD.encode(b"opt-doc-v2"),
                },
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv_opt
            .client
            .post(srv_opt.url(&format!(
                "/v1/workspaces/{ws2}/resources/res_workspace_manifest/share"
            )))
            .bearer_auth(&owner2.access_token)
            .header(STEP_UP_HEADER, &owner2.step_up_token)
            .json(&json!({
                "device_id": "dev_opt_owner",
                "envelopes": [
                    build_real_wrapped_envelope_json(&carol2.user_id, "dev_opt_carol", c2_kp.public_key(), &wkek, 1, b"opt-share").0,
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
#[allow(clippy::similar_names)]
async fn atomic_manifest_rotation_enforces_roster_completeness_strict_pq_membership_and_uniqueness()
{
    use veil_core::crypto::{HybridClientKeyPair, wrap_key_hybrid_with_options};

    let srv = KeyDistTestServer::spawn_with_stale_wkek_policy(true, false).await;
    let admin = srv
        .provision_actor("admin_s183_rot@veil.test", "AdminRot!2026", true)
        .await;
    let owner = srv
        .provision_actor("owner_s183_rot@veil.test", "OwnerRot!2026", false)
        .await;
    let editor = srv
        .provision_actor("editor_s183_rot@veil.test", "EditorRot!2026", false)
        .await;
    let viewer = srv
        .provision_actor("viewer_s183_rot@veil.test", "ViewerRot!2026", false)
        .await;
    let guest = srv
        .provision_actor("guest_s183_rot@veil.test", "GuestRot!2026", false)
        .await;
    let suspended = srv
        .provision_actor("susp_s183_rot@veil.test", "SuspRot!2026", false)
        .await;

    let dev_o_pq = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_e_pq1 = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_e_pq2 = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_v_classic = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_v_pq = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_g_pq = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dev_s_pq = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

    for (actor, dev_id, kp) in [
        (&owner, "dev_rot_o_pq", &dev_o_pq),
        (&editor, "dev_rot_e_pq1", &dev_e_pq1),
        (&editor, "dev_rot_e_pq2", &dev_e_pq2),
        (&guest, "dev_rot_g_pq", &dev_g_pq),
        (&suspended, "dev_rot_s_pq", &dev_s_pq),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": dev_id,
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(kp.public_key().ml_kem_768.as_bytes()),
                "label": dev_id,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    srv.enroll_device(&viewer, "dev_rot_v_classic", &dev_v_classic)
        .await;

    let ws = "ws_s183_atomic_rot";
    srv.assign_role(&admin, ws, &owner.user_id, "owner").await;
    srv.assign_role(&admin, ws, &editor.user_id, "editor").await;
    srv.assign_role(&admin, ws, &viewer.user_id, "viewer").await;
    srv.assign_role(&admin, ws, &suspended.user_id, "viewer")
        .await;
    // Resource-only guest role (not workspace-level).
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws}/roles")))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "user_id": guest.user_id,
                "role": "viewer",
                "resource_id": "res_guest_only_rot",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    // Suspend `suspended` account.
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/admin/accounts/{}/suspend", suspended.user_id)))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let make_pq =
        |uid: &str, dev_id: &str, kp: &HybridClientKeyPair, ver: u32, key: &SecretBuffer| {
            let aad = format!("{ws}:res_workspace_manifest:{dev_id}:v{ver}");
            let w = wrap_key_hybrid_with_options(
                key,
                kp.public_key(),
                WrapOptions {
                    algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                    scope: EnvelopeScope::Workspace,
                    key_version: ver,
                    aad: aad.as_bytes(),
                    lock_policy: Some(MemoryLockPolicy::NoLock),
                },
            )
            .unwrap();
            let (ct, tag) = w.wrapped_key_ciphertext.split_at(32);
            json!({
                "recipient_user_id": uid,
                "recipient_device_id": dev_id,
                "key_version": ver,
                "wrap_algorithm": "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
                "payload_cipher_suite": "aes-256-gcm",
                "ephemeral_public_key_b64": BASE64_STANDARD.encode(&w.ephemeral_public_key),
                "kem_ciphertext_b64": BASE64_STANDARD.encode(w.kem_ciphertext.as_ref().unwrap()),
                "nonce_b64": BASE64_STANDARD.encode(&w.nonce),
                "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
                "integrity_tag_b64": BASE64_STANDARD.encode(tag),
                "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
            })
        };

    let wkek1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/res_workspace_manifest/envelopes"
            )))
            .bearer_auth(&owner.access_token)
            .header(STEP_UP_HEADER, &owner.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_rot_m_v1",
                "key_version": 1,
                "device_id": "dev_rot_o_pq",
                "envelopes": [
                    make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 1, &wkek1),
                    make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 1, &wkek1),
                    make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 1, &wkek1),
                    build_real_wrapped_envelope_json(&viewer.user_id, "dev_rot_v_classic", dev_v_classic.public_key(), &wkek1, 1, b"v1-c").0,
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let wkek2 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

    // 1. Including resource-only Guest -> 409 RECIPIENT_NOT_IN_WORKSPACE
    let guest_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2_guest",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 2, &wkek2),
                build_real_wrapped_envelope_json(&viewer.user_id, "dev_rot_v_classic", dev_v_classic.public_key(), &wkek2, 2, b"v2-c").0,
                make_pq(&guest.user_id, "dev_rot_g_pq", &dev_g_pq, 2, &wkek2),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(guest_rot.status(), StatusCode::CONFLICT);
    assert_eq!(
        guest_rot.json::<Value>().await.unwrap()["error"]["code"],
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // 2. Including Suspended member -> 409 RECIPIENT_NOT_IN_WORKSPACE
    let susp_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2_susp",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 2, &wkek2),
                build_real_wrapped_envelope_json(&viewer.user_id, "dev_rot_v_classic", dev_v_classic.public_key(), &wkek2, 2, b"v2-c").0,
                make_pq(&suspended.user_id, "dev_rot_s_pq", &dev_s_pq, 2, &wkek2),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(susp_rot.status(), StatusCode::CONFLICT);
    assert_eq!(
        susp_rot.json::<Value>().await.unwrap()["error"]["code"],
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // 3. Duplicate recipient_device_id -> 409 ENVELOPE_VERSION_CONFLICT
    let dup_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2_dup",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 2, &wkek2),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_rot.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_rot.json::<Value>().await.unwrap()["error"]["code"],
        "ENVELOPE_VERSION_CONFLICT"
    );

    // 4. Missing dev_rot_e_pq2 -> 409 ROTATION_ROSTER_INCOMPLETE
    let incomplete_rot = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2_inc",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                build_real_wrapped_envelope_json(&viewer.user_id, "dev_rot_v_classic", dev_v_classic.public_key(), &wkek2, 2, b"v2-c").0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete_rot.status(), StatusCode::CONFLICT);
    let incomplete_body: Value = incomplete_rot.json().await.unwrap();
    assert_eq!(
        incomplete_body["error"]["code"],
        "ROTATION_ROSTER_INCOMPLETE"
    );
    assert!(
        incomplete_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dev_rot_e_pq2")
    );

    // 5. require_pq=true (while server require_pq_hybrid_kem=false) with active classical device ->
    //    409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION listing viewer user_id & dev_rot_v_classic!
    let strict_pq_blocked = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2_pq_block",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "require_pq": true,
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 2, &wkek2),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(strict_pq_blocked.status(), StatusCode::CONFLICT);
    let pq_block_body: Value = strict_pq_blocked.json().await.unwrap();
    assert_eq!(
        pq_block_body["error"]["code"],
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    let pq_block_msg = pq_block_body["error"]["message"].as_str().unwrap();
    assert!(pq_block_msg.contains(&viewer.user_id));
    assert!(pq_block_msg.contains("dev_rot_v_classic"));

    // 6. Complete non-strict rotation covering all 4 active devices (excluding suspended member) -> 200 OK!
    let ok_v2 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_rot_o_pq",
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 2, &wkek2),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 2, &wkek2),
                build_real_wrapped_envelope_json(&viewer.user_id, "dev_rot_v_classic", dev_v_classic.public_key(), &wkek2, 2, b"v2-c").0,
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_v2.status(), StatusCode::OK);

    // 7. Revoke dev_rot_v_classic, enroll dev_rot_v_pq, rotate v2 -> v3 with require_pq=true -> 200 OK!
    assert_eq!(
        srv.client
            .post(srv.url("/v1/devices/dev_rot_v_classic/revoke"))
            .bearer_auth(&viewer.access_token)
            .header(STEP_UP_HEADER, &viewer.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv.client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&viewer.access_token)
            .header(STEP_UP_HEADER, &viewer.step_up_token)
            .json(&json!({
                "device_id": "dev_rot_v_pq",
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(dev_v_pq.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(dev_v_pq.public_key().ml_kem_768.as_bytes()),
                "label": "dev_rot_v_pq",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let wkek3 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let ok_v3 = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_rot_m_v3",
            "new_key_version": 3,
            "expected_current_key_version": 2,
            "device_id": "dev_rot_o_pq",
            "require_pq": true,
            "envelopes": [
                make_pq(&owner.user_id, "dev_rot_o_pq", &dev_o_pq, 3, &wkek3),
                make_pq(&editor.user_id, "dev_rot_e_pq1", &dev_e_pq1, 3, &wkek3),
                make_pq(&editor.user_id, "dev_rot_e_pq2", &dev_e_pq2, 3, &wkek3),
                make_pq(&viewer.user_id, "dev_rot_v_pq", &dev_v_pq, 3, &wkek3),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_v3.status(), StatusCode::OK);

    let v3_manifest: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws}&device_id=dev_rot_o_pq"
        )))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &owner.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v3_manifest["current_key_version"], 3);
    assert_eq!(v3_manifest["wkek_epoch_status"], "active");
    assert_eq!(v3_manifest["all_active_envelopes_pq_hybrid"], true);

    // 8. Also verify server-wide require_pq_hybrid_kem=true blocks classical roster even when req.require_pq is omitted!
    let srv_pq = KeyDistTestServer::spawn_with_stale_wkek_policy(true, true).await;
    let admin_pq = srv_pq
        .provision_actor("admin_s183_srvpq@veil.test", "AdminSrvPq!2026", true)
        .await;
    let owner_pq = srv_pq
        .provision_actor("owner_s183_srvpq@veil.test", "OwnerSrvPq!2026", false)
        .await;
    let legacy_member = srv_pq
        .provision_actor("legacy_s183_srvpq@veil.test", "LegacySrvPq!2026", false)
        .await;
    let ws_pq = "ws_s183_server_pq";
    srv_pq
        .assign_role(&admin_pq, ws_pq, &owner_pq.user_id, "owner")
        .await;
    srv_pq
        .assign_role(&admin_pq, ws_pq, &legacy_member.user_id, "viewer")
        .await;
    assert_eq!(
        srv_pq
            .client
            .post(srv_pq.url("/v1/devices/enroll"))
            .bearer_auth(&owner_pq.access_token)
            .header(STEP_UP_HEADER, &owner_pq.step_up_token)
            .json(&json!({
                "device_id": "dev_srvpq_owner",
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(dev_o_pq.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(dev_o_pq.public_key().ml_kem_768.as_bytes()),
                "label": "dev_srvpq_owner",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Pre-existing legacy classical device registered directly before server flag enabled.
    let now = srv_pq.clock.now();
    srv_pq
        .key_vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: DeviceId::new("dev_srvpq_legacy").unwrap(),
            user_id: UserId::new(&legacy_member.user_id).unwrap(),
            public_key_x25519: *dev_v_classic.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: veil_server::DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: veil_server::DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    assert_eq!(
        srv_pq
            .client
            .post(srv_pq.url(&format!(
                "/v1/workspaces/{ws_pq}/resources/res_workspace_manifest/envelopes"
            )))
            .bearer_auth(&owner_pq.access_token)
            .header(STEP_UP_HEADER, &owner_pq.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_srvpq_v1",
                "key_version": 1,
                "device_id": "dev_srvpq_owner",
                "envelopes": [
                    make_pq(&owner_pq.user_id, "dev_srvpq_owner", &dev_o_pq, 1, &wkek1),
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let srv_pq_rot = srv_pq
        .client
        .post(srv_pq.url("/v1/keys/rotate"))
        .bearer_auth(&owner_pq.access_token)
        .header(STEP_UP_HEADER, &owner_pq.step_up_token)
        .json(&json!({
            "workspace_id": ws_pq,
            "resource_id": "res_workspace_manifest",
            "new_blob_id": "blob_srvpq_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": "dev_srvpq_owner",
            "envelopes": [
                make_pq(&owner_pq.user_id, "dev_srvpq_owner", &dev_o_pq, 2, &wkek2),
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(srv_pq_rot.status(), StatusCode::CONFLICT);
    assert_eq!(
        srv_pq_rot.json::<Value>().await.unwrap()["error"]["code"],
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
}
