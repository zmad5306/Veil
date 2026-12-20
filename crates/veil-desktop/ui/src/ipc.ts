/**
 * Typed zero-knowledge IPC client for the Veil Tauri v2 Rust backend.
 *
 * Security Invariants:
 * - Zero ambient network calls (`fetch`, `XMLHttpRequest`, `WebSocket`) exist in WebView JS.
 * - All authentication, pinned Ed25519 capability verification, key unwrapping, and
 *   AEAD decryption happen strictly inside Rust `PurgeRegistry` / `SecretBuffer` state.
 * - No private keys, WKEKs, DEKs, bearer/refresh/step-up tokens, or raw document
 *   plaintext bytes are ever returned by any IPC command.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { EditorBufferDto } from "./editorIpc.ts";
import type { LokOpenDocumentResponseDto } from "./lokIpc.ts";
import type { WatermarkSpecDto } from "./watermarkIpc.ts";

export type SessionLifecycleStatus =
  | "unauthenticated"
  | "pending_totp"
  | "authenticated"
  | "locked";

export type CapabilityAccessMode = "view_only" | "editable";

export interface StaleRevokedSignerWarningDto {
  workspace_id: string;
  wk_version: number;
  signer_user_id: string;
  signer_device_id: string;
  signer_root_generation: number;
  signer_roster_seq: number;
  revoked_at?: number | null;
}

export interface IpcErrorDto {
  code: string;
  message: string;
  status?: number;
  retry_after_seconds?: number;
  child_file_count?: number;
  child_folder_count?: number;
  child_count?: number;
  restricted_file_count?: number;
  stale_revoked_signer_warning?: StaleRevokedSignerWarningDto;
}

export interface AppStatusDto {
  desktop_version: string;
  core_version: string;
  envelope_format_version: number;
  cipher_suites: string[];
  key_wrap_algorithms?: string[];
  server_url: string;
  nextcloud_url: string;
  storage_backend?: string;
  storage_configured?: boolean;
  sync_root_configured: boolean;
  platform: string;
  csp_enforced: boolean;
  keystore_memory_lock_policy?: string;
  open_document_sessions: number;
}

export interface SandboxCapabilitiesDto {
  network_isolation: boolean;
  filesystem_isolation: boolean;
  pid_isolation: boolean;
  memory_limit: boolean;
  cpu_quota: boolean;
  syscall_filtering: boolean;
  hardware_key_isolation: boolean;
  anonymous_memory_pipe: boolean;
}

export interface HardwareAttestationReportDto {
  posture:
    | "software_only"
    | "windows_vbs_enclave"
    | "apple_secure_enclave"
    | "linux_kernel_hardened";
  verified: boolean;
  platform: string;
  key_algorithm: string;
  details: string;
}

export interface DesktopSecurityPostureDto {
  platform: "linux" | "macos" | "windows" | "mock";
  enforcement_mode: "platform_adaptive" | "strict_fail_closed";
  os_sandbox_available: boolean;
  active_confinement_tier:
    | "linux_namespaces"
    | "macos_app_sandbox"
    | "windows_appcontainer"
    | "os_pipe_only"
    | "mock";
  active_executor_name: string;
  sandbox_capabilities: SandboxCapabilitiesDto;
  hardware_attestation: HardwareAttestationReportDto;
  sandbox_compliant: boolean;
  sandbox_denial_reason?: string;
  display_protection?: DisplayProtectionSnapshotDto;
  csp_enforced: boolean;
  details: string;
}

export interface DocumentEditLeaseDto {
  acquired: boolean;
  workspace_id: string;
  resource_id: string;
  holder_user_id: string;
  is_self: boolean;
  acquired_at: string;
  expires_at: string;
}

export interface WorkspaceEditLeaseEntryDto {
  resource_id: string;
  holder_user_id: string;
  is_self: boolean;
  acquired_at: string;
  expires_at: string;
}

export interface WorkspaceEditLeasesDto {
  workspace_id: string;
  leases: WorkspaceEditLeaseEntryDto[];
  truncated: boolean;
}

export interface AcquireDocumentEditLeaseRequest {
  workspace_id: string;
  resource_id: string;
  ttl_secs?: number;
  expected_session_id?: string;
}

export interface ReleaseDocumentEditLeaseRequest {
  workspace_id: string;
  resource_id: string;
  force?: boolean;
  expected_session_id?: string;
}

export interface ReleaseDocumentEditLeaseResponseDto {
  released: boolean;
  forced: boolean;
  workspace_id: string;
  resource_id: string;
  previous_holder_user_id?: string;
}

export interface ListWorkspaceEditLeasesRequest {
  workspace_id: string;
  limit?: number;
  expected_session_id?: string;
}

export interface OpenDocumentSessionDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  opaque_blob_id: string;
  key_version: number;
  cipher_suite: string;
  claim_id: string;
  server_key_id: string;
  access_mode: CapabilityAccessMode;
  watermark_required: boolean;
  watermark_label?: string;
  original_filename: string;
  virtual_path: string;
  mime_hint: string;
  document_version: number;
  plaintext_bytes: number;
  plaintext_sha256: string;
  created_at: string;
  modified_at: string;
  opened_at: string;
  claim_expires_at: string;
  key_wrapping_mode?: string;
  wk_version?: number;
  edit_lease?: DocumentEditLeaseDto;
}

export interface SessionStateDto {
  status: SessionLifecycleStatus;
  server_url: string;
  user_id?: string;
  username?: string;
  session_id?: string;
  role?: string;
  totp_enrolled: boolean;
  totp_verified: boolean;
  step_up_valid: boolean;
  vault_unlocked?: boolean;
  access_expires_at?: string;
  refresh_expires_at?: string;
  step_up_expires_at?: string;
  active_device_id?: string;
  crypto_posture?: "pq_hybrid_x25519_mlkem768" | "classical_x25519" | string;
  device_key_algorithm?: "x25519-mlkem768" | "x25519" | string;
  open_document_sessions: OpenDocumentSessionDto[];
}

export interface LoginRequest {
  email: string;
  password: string;
  totp_code?: string;
}

export interface VerifyTotpRequest {
  code: string;
}

export interface UnlockVaultRequest {
  passphrase: string;
  device_id?: string;
}

export interface LogoutResponseDto {
  session_revoked: boolean;
  local_session_cleared: boolean;
  purged_document_sessions: number;
  purged_secret_targets: number;
}

export interface LockSessionResponseDto {
  status: SessionLifecycleStatus;
  purged_document_sessions: number;
  purged_secret_targets: number;
}

export interface ListWorkspaceEntriesRequest {
  workspace_id: string;
  device_id?: string;
  passphrase?: string;
}

export interface WorkspaceEntryDto {
  virtual_path: string;
  resource_id?: string;
  opaque_blob_id: string;
  size_bytes: number;
  hydration: string;
  sync_status: string;
  conflict_blobs: string[];
}

export interface WorkspaceEntriesDto {
  workspace_id: string;
  display_name: string;
  manifest_revision: number;
  manifest_blob_id: string;
  access_mode: CapabilityAccessMode;
  entries: WorkspaceEntryDto[];
  folders?: string[];
  unindexed_blobs: string[];
  wk_version?: number;
  wkek_stale?: boolean;
  wkek_stale_reason?: string | null;
  wkek_stale_since?: string | null;
  caller_can_rotate_wkek?: boolean;
  authority_seq?: number | null;
  security_alert_code?: string | null;
}

export interface OpenDocumentSessionRequest {
  workspace_id: string;
  resource_id: string;
  device_id?: string;
  passphrase?: string;
  read_only?: boolean;
  skip_edit_lease?: boolean;
}

export interface CloseDocumentSessionRequest {
  document_session_id: string;
}

export interface CloseDocumentSessionResponseDto {
  document_session_id: string;
  closed: boolean;
  purged_targets: number;
  remaining_open_sessions: number;
}

export type OfficeDocumentFormat = "docx" | "xlsx" | "pptx";

export interface UploadWorkspaceFilesRequest {
  workspace_id: string;
  folder_path: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface UploadedDocumentDto {
  workspace_id: string;
  resource_id: string;
  virtual_path: string;
  filename: string;
  opaque_blob_id: string;
  mime_type: string;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  manifest_revision: number;
  key_wrapping_mode?: string;
  wk_version?: number;
}

export interface UploadFailureDto {
  filename: string;
  code: string;
  reason: string;
}

export interface UploadWorkspaceFilesResponseDto {
  workspace_id: string;
  folder_path: string;
  cancelled: boolean;
  uploaded: UploadedDocumentDto[];
  failed: UploadFailureDto[];
}

export interface CreateOfficeDocumentRequest {
  workspace_id: string;
  folder_path: string;
  title: string;
  format: OfficeDocumentFormat;
  device_id?: string;
  expected_session_id?: string;
}

export interface CreatedDocumentDto {
  workspace_id: string;
  resource_id: string;
  virtual_path: string;
  filename: string;
  opaque_blob_id: string;
  mime_type: string;
  ciphertext_bytes: number;
  manifest_revision: number;
  key_wrapping_mode?: string;
  wk_version?: number;
}

export type WorkspaceItemKind = "folder" | "file";

export interface CreateWorkspaceFolderRequest {
  workspace_id: string;
  parent_folder_path?: string;
  folder_name: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface CreateWorkspaceFolderResponseDto {
  workspace_id: string;
  folder_path: string;
  created_folders: string[];
  manifest_revision: number;
}

export interface RenameWorkspaceItemRequest {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  current_path: string;
  new_name: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface RenameWorkspaceItemResponseDto {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  old_path: string;
  new_path: string;
  updated_file_count: number;
  updated_folder_count: number;
  manifest_revision: number;
}

export interface MoveWorkspaceItemRequest {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  source_path: string;
  destination_folder_path: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface MoveWorkspaceItemResponseDto {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  source_path: string;
  destination_path: string;
  moved_file_count: number;
  moved_folder_count: number;
  manifest_revision: number;
}

export interface DeleteWorkspaceItemRequest {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  target_path: string;
  recursive?: boolean;
  device_id?: string;
  expected_session_id?: string;
}

export interface DeleteWorkspaceItemResponseDto {
  workspace_id: string;
  item_kind: WorkspaceItemKind;
  deleted_path: string;
  deleted_file_count: number;
  deleted_folder_count: number;
  deleted_blob_count: number;
  deleted_paths: string[];
  manifest_revision: number;
}

export type DocumentShareRole = "viewer" | "editor";

export interface DocumentAccessGrantDto {
  user_id: string;
  role: string;
  granted_by: string;
  granted_at: string;
}

export interface ListDocumentAccessRequest {
  workspace_id: string;
  resource_id: string;
}

export interface DocumentAccessListDto {
  workspace_id: string;
  resource_id: string;
  document_grants: DocumentAccessGrantDto[];
  workspace_members: DocumentAccessGrantDto[];
}

export interface ShareDocumentWithUserRequest {
  workspace_id: string;
  resource_id: string;
  recipient_user_id: string;
  role: DocumentShareRole;
  device_id?: string;
}

export interface ShareDocumentWithUserResponseDto {
  workspace_id: string;
  resource_id: string;
  recipient_user_id: string;
  role: DocumentShareRole;
  key_version: number;
  shared_envelopes: number;
  pq_protected_devices: number;
  classical_devices: number;
}

export interface RevokeDocumentAccessRequest {
  workspace_id: string;
  resource_id: string;
  recipient_user_id: string;
}

export interface RevokeDocumentAccessResponseDto {
  workspace_id: string;
  resource_id: string;
  recipient_user_id: string;
  revoked: boolean;
  revoked_envelopes: number;
  has_inherited_workspace_role: boolean;
  inherited_workspace_role?: string;
}

export interface RotateWorkspaceWkekRequest {
  workspace_id: string;
  require_pq?: boolean;
  confirm_revoked_signer?: boolean;
  device_id?: string | null;
  expected_session_id?: string | null;
}

export interface RotateWorkspaceWkekResponseDto {
  workspace_id: string;
  previous_wk_version: number;
  new_wk_version: number;
  wrapped_device_count: number;
  recipient_user_count: number;
  all_pq_hybrid: boolean;
  wkek_stale: boolean;
  superseded_manifest_conflict?: boolean;
}

export interface ListAccountDevicesRequest {
  expected_session_id?: string | null;
}

export type AccountDeviceStatus =
  | "pending_approval"
  | "active"
  | "revoked"
  | string;

export interface AccountDeviceSummaryDto {
  device_id: string;
  label: string | null;
  algorithm: string;
  is_post_quantum: boolean;
  status: AccountDeviceStatus;
  is_current_device: boolean;
  enrolled_at: string;
  revoked_at: string | null;
  roster_verified?: boolean;
}

export interface AccountDevicesDto {
  current_device_id: string | null;
  devices: AccountDeviceSummaryDto[];
}

export interface RevokeAccountDeviceRequest {
  device_id: string;
  root_passphrase?: string;
  expected_session_id?: string | null;
}

export interface RevokeAccountDeviceResponseDto {
  device_id: string;
  status: string;
  revoked_at: string;
  revoked_envelopes: number;
  affected_stale_workspace_ids: string[];
  revoked_current_device: boolean;
}

export interface ApprovePairedDeviceRequest {
  device_id: string;
  expected_sas_digest: string;
  root_passphrase: string;
  workspace_ids_to_grant?: string[];
  caller_device_id?: string | null;
  expected_session_id?: string | null;
}

export interface ApprovePairedDeviceResponseDto {
  device_id: string;
  status: string;
  root_generation: number;
  roster_seq: number;
  roster_hash_hex: string;
  activated_device_ids: string[];
  pairing_sas: string;
  granted_workspace_ids: string[];
}

export type DraftEditorKind = "Basic" | "RichOffice" | "MarkdownWiki";

export interface SaveDocumentDraftRequest {
  document_session_id: string;
  expected_session_id?: string;
  editor_kind?: DraftEditorKind;
  markdown_content?: string;
  force?: boolean;
}

export interface SaveDocumentDraftResponseDto {
  draft_id: string;
  workspace_id: string;
  resource_id: string;
  editor_kind: DraftEditorKind;
  updated_at: string;
  ciphertext_bytes: number;
  kem_algorithm: string;
  saved: boolean;
  skipped_unchanged: boolean;
}

export interface ListRecoverableDraftsRequest {
  workspace_id?: string;
  resource_id?: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface RecoverableDraftSummaryDto {
  draft_id: string;
  workspace_id: string;
  resource_id: string;
  updated_at: string;
  ciphertext_bytes: number;
  kem_algorithm: string;
  metadata_locked: boolean;
  original_filename?: string;
  virtual_path?: string;
  editor_kind?: DraftEditorKind;
  base_blob_id?: string;
  base_blob_version?: number;
  base_key_version?: number;
  saved_at?: string;
  plaintext_bytes?: number;
}

export interface ListRecoverableDraftsResponseDto {
  drafts: RecoverableDraftSummaryDto[];
  pruned_expired_count: number;
  vault_unlocked: boolean;
}

export interface RestoreDocumentDraftRequest {
  workspace_id: string;
  resource_id: string;
  document_session_id?: string;
  device_id?: string;
  expected_session_id?: string;
  target_editor?: DraftEditorKind;
}

export interface RestoreDocumentDraftResponseDto {
  document: OpenDocumentSessionDto;
  draft_id: string;
  editor_kind: DraftEditorKind;
  dirty: boolean;
  live_version_changed: boolean;
  draft_saved_at: string;
  base_blob_id: string | null;
  base_blob_version: number;
  base_key_version: number;
  live_blob_id: string;
  live_document_version: number;
  live_key_version: number;
  editor_buffer?: EditorBufferDto;
  lok_session?: LokOpenDocumentResponseDto;
}

export interface DiscardDocumentDraftRequest {
  workspace_id: string;
  resource_id: string;
  device_id?: string;
  expected_session_id?: string;
}

export interface DiscardDocumentDraftResponseDto {
  draft_id: string;
  workspace_id: string;
  resource_id: string;
  deleted: boolean;
}

export interface SaveDocumentAsCopyRequest {
  document_session_id: string;
  expected_session_id?: string;
  device_id?: string;
  markdown_content?: string;
  cipher_suite?: string;
}

export interface SaveDocumentAsCopyResponseDto {
  workspace_id: string;
  resource_id: string;
  virtual_path: string;
  filename: string;
  opaque_blob_id: string;
  mime_type: string;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  manifest_revision: number;
  key_wrapping_mode: string;
  wk_version?: number;
  original_document_session_id: string;
  original_draft_preserved: boolean;
}

export interface ReloadDocumentSessionRequest {
  document_session_id: string;
  expected_session_id?: string;
  device_id?: string;
}

export interface ReloadDocumentSessionResponseDto {
  document: OpenDocumentSessionDto;
  editor_kind: DraftEditorKind;
  dirty: boolean;
  draft_deleted: boolean;
  editor_buffer?: EditorBufferDto;
  lok_session?: LokOpenDocumentResponseDto;
  watermark_spec?: WatermarkSpecDto;
}

export type ForceOverwriteBranch = "key_rotation" | "in_place_if_match";

export interface ForceOverwriteDocumentSessionRequest {
  document_session_id: string;
  confirm_overwrite: boolean;
  expected_session_id?: string;
  device_id?: string;
  markdown_content?: string;
  cipher_suite?: string;
  additional_recipient_users?: string[];
}

export interface ForceOverwriteDocumentSessionResponseDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  previous_opaque_blob_id: string;
  opaque_blob_id: string;
  blob_version: string;
  previous_key_version: number;
  key_version: number;
  rotated: boolean;
  nonce_refreshed: boolean;
  cipher_suite: string;
  document_version: number;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  plaintext_sha256: string;
  modified_at: string;
  revoked_previous_envelopes: number;
  stored_new_envelopes: number;
  manifest_revision?: number;
  closed_after_save: boolean;
  purged_targets: number;
  key_wrapping_mode?: string;
  wk_version?: number;
  draft_deleted: boolean;
  overwrite_branch: ForceOverwriteBranch;
}

export interface SetWindowFullscreenRequest {
  fullscreen: boolean;
}

export interface SessionPurgeEventDto {
  reason: string;
  purged_document_sessions: number;
  purged_secret_targets: number;
}

export type DisplayCaptureMode =
  | "allow_capture"
  | "exclude_from_capture"
  | "monitor_only";

export type DisplayCaptureStatus =
  | {
      status: "protected";
      mode: DisplayCaptureMode;
      verified_readback: boolean;
    }
  | { status: "unprotected" }
  | { status: "unsupported_on_platform"; platform: string };

export type DisplayProtectionEnforcement =
  | "platform_adaptive"
  | "strict_fail_closed";

export interface WindowDisplayProtectionDto {
  window_label: string;
  status: DisplayCaptureStatus | null;
  compliant: boolean;
  last_trigger: string;
  apply_count: number;
  verified_apply_count: number;
  last_error?: string;
  updated_at: string;
}

export interface DisplayProtectionSnapshotDto {
  configured_mode: DisplayCaptureMode;
  enforcement: DisplayProtectionEnforcement;
  host_platform: string;
  sensitive_documents_allowed: boolean;
  denial_reason?: string;
  windows: WindowDisplayProtectionDto[];
}

export const EVENT_SESSION_LOCKED = "veil://session-locked";
export const EVENT_SESSION_PURGED = "veil://session-purged";
export const EVENT_WINDOW_CLOSE_REQUESTED = "veil://window-close-requested";
export const EVENT_DISPLAY_PROTECTION_STATUS =
  "veil://display-protection-status";

export function appStatus(): Promise<AppStatusDto> {
  return invoke<AppStatusDto>("app_status");
}

export function sessionState(): Promise<SessionStateDto> {
  return invoke<SessionStateDto>("session_state");
}

export function login(request: LoginRequest): Promise<SessionStateDto> {
  return invoke<SessionStateDto>("login", { request });
}

export function verifyTotp(request: VerifyTotpRequest): Promise<SessionStateDto> {
  return invoke<SessionStateDto>("verify_totp", { request });
}

export function unlockVault(request: UnlockVaultRequest): Promise<SessionStateDto> {
  return invoke<SessionStateDto>("unlock_vault", { request });
}

export function refreshSession(): Promise<SessionStateDto> {
  return invoke<SessionStateDto>("refresh_session");
}

export function logout(): Promise<LogoutResponseDto> {
  return invoke<LogoutResponseDto>("logout");
}

export function lockSession(): Promise<LockSessionResponseDto> {
  return invoke<LockSessionResponseDto>("lock_session");
}

export function listWorkspaceEntries(
  request: ListWorkspaceEntriesRequest,
): Promise<WorkspaceEntriesDto> {
  return invoke<WorkspaceEntriesDto>("list_workspace_entries", { request });
}

export function openDocumentSession(
  request: OpenDocumentSessionRequest,
): Promise<OpenDocumentSessionDto> {
  return invoke<OpenDocumentSessionDto>("open_document_session", { request });
}

export function closeDocumentSession(
  request: CloseDocumentSessionRequest,
): Promise<CloseDocumentSessionResponseDto> {
  return invoke<CloseDocumentSessionResponseDto>("close_document_session", {
    request,
  });
}

export function uploadWorkspaceFiles(
  request: UploadWorkspaceFilesRequest,
): Promise<UploadWorkspaceFilesResponseDto> {
  return invoke<UploadWorkspaceFilesResponseDto>("upload_workspace_files", {
    request,
  });
}

export function createOfficeDocument(
  request: CreateOfficeDocumentRequest,
): Promise<CreatedDocumentDto> {
  return invoke<CreatedDocumentDto>("create_office_document", { request });
}

export function createWorkspaceFolder(
  request: CreateWorkspaceFolderRequest,
): Promise<CreateWorkspaceFolderResponseDto> {
  return invoke<CreateWorkspaceFolderResponseDto>("create_workspace_folder", {
    request,
  });
}

export function renameWorkspaceItem(
  request: RenameWorkspaceItemRequest,
): Promise<RenameWorkspaceItemResponseDto> {
  return invoke<RenameWorkspaceItemResponseDto>("rename_workspace_item", {
    request,
  });
}

export function moveWorkspaceItem(
  request: MoveWorkspaceItemRequest,
): Promise<MoveWorkspaceItemResponseDto> {
  return invoke<MoveWorkspaceItemResponseDto>("move_workspace_item", {
    request,
  });
}

export function deleteWorkspaceItem(
  request: DeleteWorkspaceItemRequest,
): Promise<DeleteWorkspaceItemResponseDto> {
  return invoke<DeleteWorkspaceItemResponseDto>("delete_workspace_item", {
    request,
  });
}

export function listDocumentAccess(
  request: ListDocumentAccessRequest,
): Promise<DocumentAccessListDto> {
  return invoke<DocumentAccessListDto>("list_document_access", { request });
}

export function shareDocumentWithUser(
  request: ShareDocumentWithUserRequest,
): Promise<ShareDocumentWithUserResponseDto> {
  return invoke<ShareDocumentWithUserResponseDto>("share_document_with_user", {
    request,
  });
}

export function revokeDocumentAccess(
  request: RevokeDocumentAccessRequest,
): Promise<RevokeDocumentAccessResponseDto> {
  return invoke<RevokeDocumentAccessResponseDto>("revoke_document_access", {
    request,
  });
}

export function rotateWorkspaceWkek(
  request: RotateWorkspaceWkekRequest,
): Promise<RotateWorkspaceWkekResponseDto> {
  return invoke<RotateWorkspaceWkekResponseDto>("rotate_workspace_wkek", {
    request,
  });
}

export function listAccountDevices(
  request: ListAccountDevicesRequest = {},
): Promise<AccountDevicesDto> {
  return invoke<AccountDevicesDto>("list_account_devices", { request });
}

export function revokeAccountDevice(
  request: RevokeAccountDeviceRequest,
): Promise<RevokeAccountDeviceResponseDto> {
  return invoke<RevokeAccountDeviceResponseDto>("revoke_account_device", {
    request,
  });
}

export function approvePairedDevice(
  request: ApprovePairedDeviceRequest,
): Promise<ApprovePairedDeviceResponseDto> {
  return invoke<ApprovePairedDeviceResponseDto>("approve_paired_device", {
    request,
  });
}

export function saveDocumentDraft(
  request: SaveDocumentDraftRequest,
): Promise<SaveDocumentDraftResponseDto> {
  return invoke<SaveDocumentDraftResponseDto>("save_document_draft", {
    request,
  });
}

export function listRecoverableDrafts(
  request: ListRecoverableDraftsRequest = {},
): Promise<ListRecoverableDraftsResponseDto> {
  return invoke<ListRecoverableDraftsResponseDto>("list_recoverable_drafts", {
    request,
  });
}

export function restoreDocumentDraft(
  request: RestoreDocumentDraftRequest,
): Promise<RestoreDocumentDraftResponseDto> {
  return invoke<RestoreDocumentDraftResponseDto>("restore_document_draft", {
    request,
  });
}

export function discardDocumentDraft(
  request: DiscardDocumentDraftRequest,
): Promise<DiscardDocumentDraftResponseDto> {
  return invoke<DiscardDocumentDraftResponseDto>("discard_document_draft", {
    request,
  });
}

export function saveDocumentAsCopy(
  request: SaveDocumentAsCopyRequest,
): Promise<SaveDocumentAsCopyResponseDto> {
  return invoke<SaveDocumentAsCopyResponseDto>("save_document_as_copy", {
    request,
  });
}

export function reloadDocumentSession(
  request: ReloadDocumentSessionRequest,
): Promise<ReloadDocumentSessionResponseDto> {
  return invoke<ReloadDocumentSessionResponseDto>("reload_document_session", {
    request,
  });
}

export function forceOverwriteDocumentSession(
  request: ForceOverwriteDocumentSessionRequest,
): Promise<ForceOverwriteDocumentSessionResponseDto> {
  return invoke<ForceOverwriteDocumentSessionResponseDto>(
    "force_overwrite_document_session",
    {
      request,
    },
  );
}

export function acquireDocumentEditLease(
  request: AcquireDocumentEditLeaseRequest,
): Promise<DocumentEditLeaseDto> {
  return invoke<DocumentEditLeaseDto>("acquire_document_edit_lease", {
    request,
  });
}

export function releaseDocumentEditLease(
  request: ReleaseDocumentEditLeaseRequest,
): Promise<ReleaseDocumentEditLeaseResponseDto> {
  return invoke<ReleaseDocumentEditLeaseResponseDto>(
    "release_document_edit_lease",
    {
      request,
    },
  );
}

export function listWorkspaceEditLeases(
  request: ListWorkspaceEditLeasesRequest,
): Promise<WorkspaceEditLeasesDto> {
  return invoke<WorkspaceEditLeasesDto>("list_workspace_edit_leases", {
    request,
  });
}

export function setWindowFullscreen(
  request: SetWindowFullscreenRequest,
): Promise<void> {
  return invoke<void>("set_window_fullscreen", { request });
}

export function approveWindowClose(): Promise<void> {
  return invoke<void>("approve_window_close");
}

export function onSessionLocked(
  handler: (payload: SessionPurgeEventDto) => void,
): Promise<UnlistenFn> {
  return listen<SessionPurgeEventDto>(EVENT_SESSION_LOCKED, (event) => {
    handler(event.payload);
  });
}

export function onSessionPurged(
  handler: (payload: SessionPurgeEventDto) => void,
): Promise<UnlistenFn> {
  return listen<SessionPurgeEventDto>(EVENT_SESSION_PURGED, (event) => {
    handler(event.payload);
  });
}

export function onWindowCloseRequested(
  handler: () => void,
): Promise<UnlistenFn> {
  return listen(EVENT_WINDOW_CLOSE_REQUESTED, () => {
    handler();
  });
}

export function getDisplayProtectionStatus(): Promise<DisplayProtectionSnapshotDto> {
  return invoke<DisplayProtectionSnapshotDto>("get_display_protection_status");
}

export function verifyDisplayProtection(): Promise<DisplayProtectionSnapshotDto> {
  return invoke<DisplayProtectionSnapshotDto>("verify_display_protection");
}

export function getSecurityPosture(): Promise<DesktopSecurityPostureDto> {
  return invoke<DesktopSecurityPostureDto>("get_security_posture");
}

export function onDisplayProtectionStatus(
  handler: (payload: DisplayProtectionSnapshotDto) => void,
): Promise<UnlistenFn> {
  return listen<DisplayProtectionSnapshotDto>(
    EVENT_DISPLAY_PROTECTION_STATUS,
    (event) => {
      handler(event.payload);
    },
  );
}

const TOTP_STEP_UP_ERROR_CODES = new Set([
  "TOTP_STEP_UP_REQUIRED",
  "TOTP_STEP_UP_EXPIRED",
  "TOTP_STEP_UP_INVALID",
  "totp_required",
]);

const INVALID_TOTP_ERROR_CODES = new Set([
  "TOTP_INVALID_CODE",
  "TOTP_REPLAY_DETECTED",
  "TOTP_STEP_UP_INVALID",
]);

function parseNonNegativeCount(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return undefined;
  }
  const truncated = Math.trunc(value);
  return truncated === 0 ? 0 : truncated;
}

function tryParseJsonIpcError(raw: string): Partial<IpcErrorDto> | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return null;
    }
    const candidate = parsed as Partial<IpcErrorDto>;
    if (
      typeof candidate.code !== "string" &&
      typeof candidate.message !== "string"
    ) {
      return null;
    }
    return candidate;
  } catch {
    return null;
  }
}

function parseStaleRevokedSignerWarning(
  raw: unknown,
): StaleRevokedSignerWarningDto | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.workspace_id !== "string" ||
    obj.workspace_id.trim().length === 0 ||
    typeof obj.signer_user_id !== "string" ||
    obj.signer_user_id.trim().length === 0 ||
    typeof obj.signer_device_id !== "string" ||
    obj.signer_device_id.trim().length === 0
  ) {
    return undefined;
  }
  const wkVersion = parseNonNegativeCount(obj.wk_version);
  const signerRootGeneration = parseNonNegativeCount(
    obj.signer_root_generation,
  );
  const signerRosterSeq = parseNonNegativeCount(obj.signer_roster_seq);
  if (
    wkVersion === undefined ||
    signerRootGeneration === undefined ||
    signerRosterSeq === undefined
  ) {
    return undefined;
  }
  const revokedAt =
    typeof obj.revoked_at === "number" && Number.isFinite(obj.revoked_at)
      ? Math.trunc(obj.revoked_at)
      : obj.revoked_at === null || obj.revoked_at === undefined
        ? null
        : undefined;
  if (revokedAt === undefined) {
    return undefined;
  }
  return {
    workspace_id: obj.workspace_id,
    wk_version: wkVersion,
    signer_user_id: obj.signer_user_id,
    signer_device_id: obj.signer_device_id,
    signer_root_generation: signerRootGeneration,
    signer_roster_seq: signerRosterSeq,
    revoked_at: revokedAt,
  };
}

export function parseIpcError(err: unknown): IpcErrorDto | null {
  let candidate: Partial<IpcErrorDto>;
  if (typeof err === "string") {
    const parsedJson = tryParseJsonIpcError(err);
    if (!parsedJson) {
      return null;
    }
    candidate = parsedJson;
  } else if (typeof err === "object" && err !== null) {
    const obj = err as Partial<IpcErrorDto>;
    if (typeof obj.code !== "string" && typeof obj.message === "string") {
      const parsedJson = tryParseJsonIpcError(obj.message);
      candidate = parsedJson ?? obj;
    } else {
      candidate = obj;
    }
  } else {
    return null;
  }

  if (typeof candidate.code !== "string" && typeof candidate.message !== "string") {
    return null;
  }
  const childFileCount = parseNonNegativeCount(candidate.child_file_count);
  const childFolderCount = parseNonNegativeCount(candidate.child_folder_count);
  const childCount = parseNonNegativeCount(candidate.child_count);
  const restrictedFileCount = parseNonNegativeCount(
    candidate.restricted_file_count,
  );
  const rawDetails = (candidate as { details?: unknown }).details;
  const staleRevokedSignerWarning =
    parseStaleRevokedSignerWarning(candidate.stale_revoked_signer_warning) ??
    parseStaleRevokedSignerWarning(rawDetails) ??
    (typeof rawDetails === "object" &&
    rawDetails !== null &&
    !Array.isArray(rawDetails)
      ? parseStaleRevokedSignerWarning(
          (rawDetails as { stale_revoked_signer_warning?: unknown })
            .stale_revoked_signer_warning,
        )
      : undefined);
  return {
    code: typeof candidate.code === "string" ? candidate.code : "unknown_error",
    message:
      typeof candidate.message === "string"
        ? candidate.message
        : "An unexpected error occurred.",
    status: typeof candidate.status === "number" ? candidate.status : undefined,
    retry_after_seconds:
      typeof candidate.retry_after_seconds === "number"
        ? candidate.retry_after_seconds
        : undefined,
    child_file_count: childFileCount,
    child_folder_count: childFolderCount,
    child_count: childCount,
    restricted_file_count: restrictedFileCount,
    ...(staleRevokedSignerWarning
      ? { stale_revoked_signer_warning: staleRevokedSignerWarning }
      : {}),
  };
}

export function isFolderNotEmptyError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "folder_not_empty";
}

export function isTotpStepUpError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  return TOTP_STEP_UP_ERROR_CODES.has(parsed.code);
}

export function isVaultLockedError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "vault_locked";
}

export function isDraftAccessRevokedError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "draft_access_revoked";
}

export function isStorageConflictError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return (
    parsed?.code === "storage_conflict" ||
    parsed?.code === "COMMITMENT_CONFLICT"
  );
}

const ACCOUNT_INACTIVE_ERROR_CODES = new Set([
  "ACCOUNT_SUSPENDED",
  "ACCOUNT_REVOKED",
]);

const SESSION_ENDED_ERROR_CODES = new Set([
  "session_locked",
  "not_authenticated",
  "SESSION_EXPIRED",
  "SESSION_REVOKED",
  "SESSION_INVALID",
  "UNAUTHORIZED",
  "ACCOUNT_SUSPENDED",
  "ACCOUNT_REVOKED",
]);

export function isSessionEndedError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  if (
    INVALID_TOTP_ERROR_CODES.has(parsed.code) ||
    parsed.code === "INVALID_CREDENTIALS" ||
    isDpopError(err) ||
    isStory3SecurityError(err) ||
    isStory4SecurityError(err)
  ) {
    return false;
  }
  return parsed.status === 401 || SESSION_ENDED_ERROR_CODES.has(parsed.code);
}

const SESSION_REFRESH_AUTH_ERROR_CODES = new Set([
  "not_authenticated",
  "session_locked",
  "totp_required",
  "security_policy_violation",
  "SESSION_INVALID",
  "SESSION_EXPIRED",
  "SESSION_REVOKED",
  "UNAUTHORIZED",
  "ACCOUNT_SUSPENDED",
  "ACCOUNT_REVOKED",
]);

export function isSessionRefreshAuthError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  if (
    isDpopError(err) ||
    isStory3SecurityError(err) ||
    isStory4SecurityError(err)
  ) {
    return false;
  }
  return (
    parsed.status === 401 ||
    SESSION_REFRESH_AUTH_ERROR_CODES.has(parsed.code)
  );
}

export function isWrongPassphraseError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "crypto_error";
}

export function isInvalidTotpCodeError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed !== null && INVALID_TOTP_ERROR_CODES.has(parsed.code);
}

const FORBIDDEN_ERROR_CODES = new Set([
  "FORBIDDEN",
  "forbidden",
  "ADMIN_REQUIRED",
  "capability_denied",
  "ROLE_INSUFFICIENT",
  "NO_ROLE_ASSIGNMENT",
  "EXPLICIT_ABAC_DENY",
  "ABAC_POLICY_NOT_SATISFIED",
]);

export function isForbiddenError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  if (
    isTotpStepUpError(err) ||
    isDpopError(err) ||
    isStory3SecurityError(err) ||
    isStory4SecurityError(err) ||
    parsed.code === "TOTP_ENROLLMENT_REQUIRED" ||
    ACCOUNT_INACTIVE_ERROR_CODES.has(parsed.code)
  ) {
    return false;
  }
  return parsed.status === 403 || FORBIDDEN_ERROR_CODES.has(parsed.code);
}

export const WORKSPACE_KEYS_STALE_ERROR_MESSAGE =
  "Uploads and shared edits are paused in this workspace until a workspace admin refreshes encryption keys.";

export const ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE =
  "One or more team members have an outdated Veil app or changed device list. Update or remove legacy devices and try refreshing keys again.";

export const RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE =
  "One or more selected people are not active members of this workspace. Refresh the workspace member list and try again.";

export const DPOP_DEVICE_REVOKED_ERROR_MESSAGE =
  "This device is no longer authorized for your Veil account. Sign in on another active device to continue.";

export const DPOP_VERIFICATION_ERROR_MESSAGE =
  "This device's security verification could not be confirmed. Check your system clock or unlock Veil and try again.";

const DPOP_ERROR_CODES = new Set([
  "DPOP_PROOF_MISSING",
  "DPOP_PROOF_INVALID",
  "DPOP_CLOCK_SKEW_EXCEEDED",
  "DPOP_REPLAY_DETECTED",
  "DPOP_DEVICE_REVOKED",
  "DPOP_DEVICE_MISMATCH",
  "DPOP_SESSION_DEVICE_MISMATCH",
  "DPOP_NONCE_STORE_SATURATED",
]);

const DPOP_DEVICE_REVOKED_ERROR_CODES = new Set([
  "DPOP_DEVICE_REVOKED",
  "DPOP_SESSION_DEVICE_MISMATCH",
]);

export function isDpopError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  return (
    DPOP_ERROR_CODES.has(parsed.code) || parsed.code.startsWith("DPOP_")
  );
}

/**
 * Returns `true` strictly for terminal device-revocation / device-binding errors
 * (`DPOP_DEVICE_REVOKED` or `DPOP_SESSION_DEVICE_MISMATCH`) that require immediate
 * WebView session teardown — distinct from transient clock/replay/proof DPoP errors (H-4).
 */
export function isDpopDeviceRevokedError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  return DPOP_DEVICE_REVOKED_ERROR_CODES.has(parsed.code);
}

export function formatDpopError(err: unknown): string {
  if (isDpopDeviceRevokedError(err)) {
    return DPOP_DEVICE_REVOKED_ERROR_MESSAGE;
  }
  return DPOP_VERIFICATION_ERROR_MESSAGE;
}

export function isWorkspaceKeysStaleError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "WKEK_EPOCH_STALE";
}

export function isRotationRosterBlockedError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return (
    parsed?.code === "ROTATION_ROSTER_INCOMPLETE" ||
    parsed?.code === "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
  );
}

export function isRecipientNotInWorkspaceError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "RECIPIENT_NOT_IN_WORKSPACE";
}

export const WORKSPACE_AUTHORITY_INVALID_ERROR_MESSAGE =
  "Veil could not verify the signed membership history for this workspace. Editing and sharing are paused until workspace security is verified.";

export const WKEK_COMMITMENT_INVALID_ERROR_MESSAGE =
  "Veil could not verify this workspace's encryption key signature. Editing and sharing are paused to protect your files.";

export const IDENTITY_KEY_MISMATCH_ERROR_MESSAGE =
  "An account security identity did not match what Veil previously verified. Verify the account identity out of band before continuing.";

export const DEVICE_ROSTER_UNVERIFIED_ERROR_MESSAGE =
  "Veil could not verify the signed list of approved devices for this account. Ask the account owner to verify their devices and try again.";

export const DEVICE_ROSTER_ROLLBACK_ERROR_MESSAGE =
  "Veil detected an outdated device list from the server and blocked this action to protect your workspace.";

export const DEVICE_ROSTER_EQUIVOCATION_ERROR_MESSAGE =
  "Veil detected conflicting device list histories from the server and blocked this action to protect your workspace.";

export const SIGNED_AUTHORITY_REQUIRED_ERROR_MESSAGE =
  "This workspace requires signed membership approvals. Use the updated Veil workspace controls to change member roles.";

export const PQ_HYBRID_KEM_REQUIRED_ERROR_MESSAGE =
  "This workspace requires post-quantum protection for all devices. Update legacy Veil apps before sharing or refreshing keys.";

export const DEVICE_PAIRING_SAS_MISMATCH_ERROR_MESSAGE =
  "The pairing verification code did not match. Compare the code shown on the new device and try approving again.";

export const STALE_REVOKED_SIGNER_CONFIRMATION_ERROR_MESSAGE =
  "This workspace's previous key update was signed by a device that has since been removed. Review the details and confirm before continuing the key refresh.";

export const STORY3_SECURITY_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  WORKSPACE_AUTHORITY_INVALID: WORKSPACE_AUTHORITY_INVALID_ERROR_MESSAGE,
  WKEK_COMMITMENT_INVALID: WKEK_COMMITMENT_INVALID_ERROR_MESSAGE,
  IDENTITY_KEY_MISMATCH: IDENTITY_KEY_MISMATCH_ERROR_MESSAGE,
  DEVICE_ROSTER_UNVERIFIED: DEVICE_ROSTER_UNVERIFIED_ERROR_MESSAGE,
  DEVICE_ROSTER_ROLLBACK: DEVICE_ROSTER_ROLLBACK_ERROR_MESSAGE,
  DEVICE_ROSTER_EQUIVOCATION: DEVICE_ROSTER_EQUIVOCATION_ERROR_MESSAGE,
  SIGNED_AUTHORITY_REQUIRED: SIGNED_AUTHORITY_REQUIRED_ERROR_MESSAGE,
  PQ_HYBRID_KEM_REQUIRED: PQ_HYBRID_KEM_REQUIRED_ERROR_MESSAGE,
  DEVICE_PAIRING_SAS_MISMATCH: DEVICE_PAIRING_SAS_MISMATCH_ERROR_MESSAGE,
  WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED:
    STALE_REVOKED_SIGNER_CONFIRMATION_ERROR_MESSAGE,
};

export const BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE =
  "Veil detected an outdated or tampered version of this file from cloud storage and blocked opening it to protect your data. Refresh your workspace or contact your administrator before continuing.";

export const MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE =
  "Veil detected an outdated or tampered version of this workspace's file list from cloud storage and paused access to protect your workspace. Refresh the workspace or contact your administrator.";

export const COMMITMENT_CONFLICT_ERROR_MESSAGE =
  "This item was updated elsewhere while your changes were being saved. Refresh the workspace and try again.";

export const AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE =
  "Veil could not complete this action because security activity logging is temporarily unavailable on the server. Wait a moment and try again, or contact your administrator.";

export const STORY4_SECURITY_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  BLOB_ROLLBACK_DETECTED: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  MANIFEST_ROLLBACK_DETECTED: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
  COMMITMENT_CONFLICT: COMMITMENT_CONFLICT_ERROR_MESSAGE,
  AUDIT_ANCHORING_UNAVAILABLE: AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
};

const WORKSPACE_INTEGRITY_ERROR_CODES = new Set([
  "WORKSPACE_AUTHORITY_INVALID",
  "WKEK_COMMITMENT_INVALID",
  "SIGNED_AUTHORITY_REQUIRED",
  "PQ_HYBRID_KEM_REQUIRED",
  "BLOB_ROLLBACK_DETECTED",
  "MANIFEST_ROLLBACK_DETECTED",
]);

const IDENTITY_VERIFICATION_ERROR_CODES = new Set([
  "IDENTITY_KEY_MISMATCH",
  "DEVICE_ROSTER_UNVERIFIED",
  "DEVICE_ROSTER_ROLLBACK",
  "DEVICE_ROSTER_EQUIVOCATION",
]);

export function isStory3SecurityError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  return Object.prototype.hasOwnProperty.call(
    STORY3_SECURITY_ERROR_MESSAGES,
    parsed.code,
  );
}

export function isStory4SecurityError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return false;
  }
  return Object.prototype.hasOwnProperty.call(
    STORY4_SECURITY_ERROR_MESSAGES,
    parsed.code,
  );
}

export function isWorkspaceIntegrityError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed !== null && WORKSPACE_INTEGRITY_ERROR_CODES.has(parsed.code);
}

export function isIdentityVerificationError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed !== null && IDENTITY_VERIFICATION_ERROR_CODES.has(parsed.code);
}

export function isDevicePairingSasMismatchError(err: unknown): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "DEVICE_PAIRING_SAS_MISMATCH";
}

export function isStaleRevokedSignerConfirmationRequiredError(
  err: unknown,
): boolean {
  const parsed = parseIpcError(err);
  return parsed?.code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED";
}

export function extractStaleRevokedSignerWarning(
  err: unknown,
): StaleRevokedSignerWarningDto | null {
  const parsed = parseIpcError(err);
  if (
    !parsed ||
    parsed.code !== "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED"
  ) {
    return null;
  }
  return parsed.stale_revoked_signer_warning ?? null;
}

export function formatStory3SecurityError(err: unknown): string | null {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return null;
  }
  if (
    Object.prototype.hasOwnProperty.call(
      STORY3_SECURITY_ERROR_MESSAGES,
      parsed.code,
    )
  ) {
    return STORY3_SECURITY_ERROR_MESSAGES[parsed.code] ?? null;
  }
  return null;
}

export function formatStory4SecurityError(err: unknown): string | null {
  const parsed = parseIpcError(err);
  if (!parsed) {
    return null;
  }
  if (
    Object.prototype.hasOwnProperty.call(
      STORY4_SECURITY_ERROR_MESSAGES,
      parsed.code,
    )
  ) {
    return STORY4_SECURITY_ERROR_MESSAGES[parsed.code] ?? null;
  }
  return null;
}

export const UNEXPECTED_IPC_ERROR_MESSAGE =
  "An unexpected error occurred. Please try again.";

export function formatFriendlyAuthError(
  err: unknown,
  context: "login" | "totp" | "vault" | "refresh",
): string {
  const parsed = parseIpcError(err);
  if (!parsed) {
    if (err instanceof Error && typeof err.message === "string") {
      const trimmed = err.message.trim();
      if (trimmed.length > 0) {
        return trimmed.replace(/\bmanifest\b/gi, "workspace");
      }
    }
    return "Unable to complete request. Please try again.";
  }
  if (isDpopError(err)) {
    return formatDpopError(err);
  }
  const story3Msg = formatStory3SecurityError(err);
  if (story3Msg) {
    return story3Msg;
  }
  const story4Msg = formatStory4SecurityError(err);
  if (story4Msg) {
    return story4Msg;
  }
  if (parsed.code === "TOTP_RATE_LIMITED" || parsed.status === 429) {
    const wait = parsed.retry_after_seconds;
    return wait
      ? `Too many attempts. Please wait ${wait} seconds and try again.`
      : "Too many attempts. Please wait a moment and try again.";
  }
  if (context === "refresh") {
    if (parsed.code === "transport_error") {
      return "Unable to reach the Veil server. Check your connection and try again.";
    }
    if (isSessionRefreshAuthError(err)) {
      return "Your session could not be extended. Please sign in again.";
    }
    return "Unable to extend your session right now. Please try again.";
  }
  if (context === "vault") {
    if (parsed.code === "crypto_error") {
      return "Incorrect vault passphrase. Please try again.";
    }
    if (parsed.code === "invalid_input") {
      return "Enter your vault passphrase to continue.";
    }
    if (parsed.code === "memory_lock_failed") {
      return "Strict OS memory pinning was denied while unlocking your device key. Increase RLIMIT_MEMLOCK / working-set quota or enable best-effort mode.";
    }
    if (parsed.code === "config_error") {
      return "No enrolled device encryption key was found on this computer.";
    }
    if (parsed.code === "session_locked" || parsed.code === "not_authenticated") {
      return "Your session is locked. Please sign in again to unlock Veil.";
    }
  }
  if (context === "totp") {
    if (INVALID_TOTP_ERROR_CODES.has(parsed.code)) {
      return "Invalid code. Check your authenticator app and try again.";
    }
    if (parsed.code === "invalid_input") {
      return "Enter the 6-digit code from your authenticator app.";
    }
    if (parsed.code === "session_locked" || parsed.code === "not_authenticated") {
      return "Your session has ended. Please sign in again.";
    }
  }
  if (context === "login") {
    if (parsed.status === 401 || parsed.code === "INVALID_CREDENTIALS") {
      return "Incorrect email or password. Please try again.";
    }
    if (parsed.code === "session_locked") {
      return "Sign-in was interrupted because the session was locked or signed out. Please try again.";
    }
    if (parsed.code === "transport_error") {
      return "Unable to reach the Veil server. Check your connection settings and try again.";
    }
    if (parsed.code === "invalid_input") {
      return "Enter both your email and password to sign in.";
    }
  }
  return formatIpcError(err);
}

export function formatIpcError(err: unknown): string {
  const parsed = parseIpcError(err);
  if (parsed) {
    const rawCode =
      typeof err === "object" &&
      err !== null &&
      typeof (err as Partial<IpcErrorDto>).code === "string"
        ? ((err as Partial<IpcErrorDto>).code as string)
        : parsed.code;
    if (rawCode === "config_error") {
      return "Cloud storage settings need attention. Check your storage connection details and try again.";
    }
    if (rawCode === "storage_error" || rawCode === "transport_error") {
      return "Unable to reach your cloud storage right now. Check your connection and try again.";
    }
    if (rawCode === "WKEK_EPOCH_STALE") {
      return WORKSPACE_KEYS_STALE_ERROR_MESSAGE;
    }
    if (
      rawCode === "ROTATION_ROSTER_INCOMPLETE" ||
      rawCode === "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    ) {
      return ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE;
    }
    if (rawCode === "RECIPIENT_NOT_IN_WORKSPACE") {
      return RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE;
    }
    if (isDpopError(err)) {
      return formatDpopError(err);
    }
    const story3Msg = formatStory3SecurityError(err);
    if (story3Msg) {
      return story3Msg;
    }
    const story4Msg = formatStory4SecurityError(err);
    if (story4Msg) {
      return story4Msg;
    }
    if (rawCode === "BLOB_COMMITMENT_REQUIRED") {
      return "This workspace requires an updated Veil app to save changes. Update Veil and try again.";
    }
    if (rawCode === "BLOB_COMMITMENT_INVALID") {
      return "Veil could not verify the security details for this save. Refresh your workspace and try again.";
    }
    if (rawCode === "storage_conflict") {
      return "This item already exists or was changed elsewhere. Refresh the workspace and try again.";
    }
    if (rawCode === "draft_access_revoked") {
      return "This draft was removed because you no longer have edit access to this document.";
    }
    if (isForbiddenError(err)) {
      return "You don't have permission to perform this action in this workspace.";
    }
    if (rawCode === "not_found" || parsed.status === 404) {
      return "The requested item could no longer be found. Refresh the workspace and try again.";
    }
    if (rawCode === "security_policy_violation") {
      return "This action was blocked by your workspace security policy.";
    }
    if (rawCode === "vault_locked") {
      return "Your vault is locked. Unlock Veil to continue.";
    }
    if (rawCode === "session_locked" || rawCode === "not_authenticated") {
      return "Your session has ended. Please sign in again to continue.";
    }
    if (rawCode === "memory_lock_failed") {
      return "Strict OS memory pinning was denied while unlocking your device key. Increase RLIMIT_MEMLOCK / working-set quota or enable best-effort mode.";
    }
    if (rawCode === "crypto_error") {
      return "Incorrect vault passphrase. Please try again.";
    }
    if (TOTP_STEP_UP_ERROR_CODES.has(rawCode)) {
      return "Two-factor verification is required to complete this action.";
    }
    if (rawCode === "folder_not_empty") {
      const sumCounts =
        (parsed.child_file_count ?? 0) + (parsed.child_folder_count ?? 0);
      const total = Math.max(parsed.child_count ?? 0, sumCounts);
      const restricted = parsed.restricted_file_count ?? 0;
      const restrictedSuffix =
        restricted > 0
          ? ` Includes ${restricted} shared ${restricted === 1 ? "file" : "files"} with individual access permissions.`
          : "";
      if (total > 0) {
        return `This folder contains ${total} ${total === 1 ? "item" : "items"}. Confirm deletion to remove everything inside.${restrictedSuffix}`;
      }
      return `This folder is not empty. Confirm deletion to remove all items inside.${restrictedSuffix}`;
    }
    if (rawCode === "invalid_input" || rawCode === "validation_error") {
      if (/depth/i.test(parsed.message)) {
        return "That folder structure exceeds the maximum nested folder depth.";
      }
      if (/descendant|itself|destination/i.test(parsed.message)) {
        return "Choose a different destination folder.";
      }
      if (/not found/i.test(parsed.message)) {
        return "The requested item could no longer be found. Refresh the workspace and try again.";
      }
      if (/reserved|naming|segment|whitespace|traversal|character|dot|colon|slash|empty|name/i.test(parsed.message)) {
        return "That name isn't valid. Avoid leading or trailing dots, slashes, colons, or reserved system names.";
      }
      return "The requested name or action isn't valid. Check the details and try again.";
    }
    const sanitized = parsed.message
      .replace(/\bmanifest\b/gi, "workspace")
      .trim();
    if (sanitized.length === 0) {
      return UNEXPECTED_IPC_ERROR_MESSAGE;
    }
    const trimmedCode = rawCode.trim();
    const code =
      trimmedCode.length > 0 && trimmedCode !== "unknown_error"
        ? `[${trimmedCode}] `
        : "";
    return `${code}${sanitized}`;
  }
  if (err instanceof Error && typeof err.message === "string") {
    const trimmed = err.message.trim();
    return trimmed.length > 0
      ? trimmed.replace(/\bmanifest\b/gi, "workspace")
      : UNEXPECTED_IPC_ERROR_MESSAGE;
  }
  if (typeof err === "string") {
    const trimmed = err.trim();
    return trimmed.length > 0
      ? trimmed.replace(/\bmanifest\b/gi, "workspace")
      : UNEXPECTED_IPC_ERROR_MESSAGE;
  }
  return UNEXPECTED_IPC_ERROR_MESSAGE;
}
