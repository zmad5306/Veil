/**
 * Authenticated Workspace Hub Browser & Live Sync Coordinator (Stories #34, #148).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports here (stylesheet is imported centrally in `main.ts`) so
 *   this controller is directly testable under Node 22 `--experimental-strip-types`.
 * - ZERO inline `style="..."` attributes or `.style.*` mutations (`style-src 'self'`).
 * - ZERO `innerHTML` with dynamic/untrusted data (strictly `createElement` + `textContent`).
 * - ZERO WebView storage persistence (`localStorage`, `sessionStorage`, `IndexedDB`).
 * - Passphrase inputs are cleared immediately before IPC dispatch and on purge.
 * - All manifest decryption, capability verification, effective permission derivation,
 *   and sync-state watching happen in the trusted native backend.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { createFileTypeIcon, createNavIcon } from "./icons.ts";
import {
  createOfficeDocument,
  createWorkspaceFolder,
  deleteWorkspaceItem,
  discardDocumentDraft,
  formatIpcError,
  isFolderNotEmptyError,
  isRecipientNotInWorkspaceError,
  isRotationRosterBlockedError,
  isDpopDeviceRevokedError,
  isSessionEndedError,
  isWorkspaceKeysStaleError,
  listRecoverableDrafts,
  listWorkspaceEditLeases,
  moveWorkspaceItem,
  parseIpcError,
  RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
  renameWorkspaceItem,
  ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
  uploadWorkspaceFiles,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  type CapabilityAccessMode,
  type CreatedDocumentDto,
  type CreateWorkspaceFolderResponseDto,
  type DeleteWorkspaceItemResponseDto,
  type IpcErrorDto,
  type MoveWorkspaceItemResponseDto,
  type OfficeDocumentFormat,
  type RecoverableDraftSummaryDto,
  type RenameWorkspaceItemResponseDto,
  type SessionStateDto,
  type UploadWorkspaceFilesResponseDto,
  type WorkspaceEditLeaseEntryDto,
  type WorkspaceItemKind,
} from "./ipc.ts";
import { formatDraftSavedTime } from "./draftAutosave.ts";
import { formatEditLeaseHolderLabel } from "./editLeaseModal.ts";
import {
  isJitAuthCancelledError,
  type ContextualModalConfig,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth.ts";
import { wikiCreatePage } from "./markdownWiki.ts";
import {
  buildDetailsInspectorModel,
  buildFolderBreadcrumbs,
  classifyMoveDestination,
  collectFolderHierarchy,
  countFolderSubtreeItems,
  extractParentFolder,
  filterWorkspaceHubItems,
  formatWorkspaceShortLabel,
  getFolderChildrenAtPath,
  normalizeFolderPath,
  resolveConflictDisplayName,
  resolveSurvivingFolderPath,
  rewritePathAfterRenameOrMove,
  type FolderHierarchyNode,
  type HubListItem,
  type HubNavSection,
  type HubRecentEntry,
  type HubViewMode,
} from "./workspaceHubModel.ts";

export const EVENT_WORKSPACE_SYNC = "veil://workspace-sync";

export type EffectivePermission = "edit" | "view_only";

export type PermissionReason =
  | "capability_editable"
  | "capability_view_only"
  | "format_view_only";

export type SyncStatusKind =
  | "idle"
  | "synced"
  | "syncing"
  | "conflict"
  | "offline"
  | "error";

export interface ConflictDetailDto {
  local_version?: string;
  remote_version?: string;
  conflicting_blob_id?: string;
}

export interface WorkspaceSyncEventDto {
  workspace_id: string;
  blob_id?: string;
  state: SyncStatusKind;
  watching?: boolean;
  error_message?: string;
  version?: string;
  conflict?: ConflictDetailDto;
  sequence: number;
  timestamp_ms: number;
}

export interface WorkspaceSyncSnapshotDto {
  workspace_id?: string;
  watching: boolean;
  state: SyncStatusKind;
  error_message?: string;
  last_sequence: number;
  last_event_timestamp_ms?: number;
  blob_states: Record<string, SyncStatusKind>;
  active_conflicts: Record<string, ConflictDetailDto>;
}

export interface WorkspaceBrowserEntryDto {
  name: string;
  folder_path: string;
  virtual_path: string;
  resource_id?: string;
  opaque_blob_id: string;
  size_bytes: number;
  mime_hint: string;
  effective_permission: EffectivePermission;
  permission_reason: PermissionReason;
  hydration: string;
  sync_status: string;
  conflict_blobs: string[];
}

export interface WorkspaceFolderNodeDto {
  kind: "folder";
  name: string;
  path: string;
  file_count: number;
  conflict_count: number;
  children: WorkspaceTreeNodeDto[];
}

export interface WorkspaceFileNodeDto {
  kind: "file";
  name: string;
  virtual_path: string;
  resource_id?: string;
  opaque_blob_id: string;
  size_bytes: number;
  mime_hint: string;
  effective_permission: EffectivePermission;
  permission_reason: PermissionReason;
  hydration: string;
  sync_status: string;
  conflict_blobs: string[];
}

export type WorkspaceTreeNodeDto =
  | WorkspaceFolderNodeDto
  | WorkspaceFileNodeDto;

export interface WorkspaceTreeDto {
  workspace_id: string;
  display_name: string;
  manifest_revision: number;
  manifest_blob_id: string;
  access_mode: CapabilityAccessMode;
  total_files: number;
  total_folders: number;
  editable_file_count: number;
  view_only_file_count: number;
  conflict_file_count: number;
  nodes: WorkspaceTreeNodeDto[];
  entries: WorkspaceBrowserEntryDto[];
  unindexed_blobs: string[];
  sync_snapshot: WorkspaceSyncSnapshotDto;
  purged_previous_document_sessions: number;
  wiki_tree?: unknown;
  wk_version?: number;
  wkek_stale?: boolean;
  wkek_stale_reason?: string | null;
  wkek_stale_since?: string | null;
  caller_can_rotate_wkek?: boolean;
  authority_seq?: number | null;
  security_alert_code?: string | null;
}

export interface BrowseWorkspaceRequest {
  workspace_id: string;
  device_id?: string;
  passphrase?: string;
}

export interface SwitchWorkspaceRequest {
  target_workspace_id?: string;
}

export interface WorkspaceSwitchPurgeDto {
  previous_workspace_id?: string;
  target_workspace_id?: string;
  watcher_stopped: boolean;
  purged_document_sessions: number;
  purged_secret_targets: number;
}

export interface DiscoveredWorkspaceDto {
  workspace_id: string;
  source: string;
  manifest_blob_id?: string;
  mounted_at?: string;
}

export interface DiscoveredWorkspacesDto {
  workspaces: DiscoveredWorkspaceDto[];
}

export function discoverWorkspaces(): Promise<DiscoveredWorkspacesDto> {
  return invoke<DiscoveredWorkspacesDto>("discover_workspaces");
}

export function browseWorkspaceTree(
  request: BrowseWorkspaceRequest,
): Promise<WorkspaceTreeDto> {
  return invoke<WorkspaceTreeDto>("browse_workspace_tree", { request });
}

export function switchWorkspace(
  request: SwitchWorkspaceRequest,
): Promise<WorkspaceSwitchPurgeDto> {
  return invoke<WorkspaceSwitchPurgeDto>("switch_workspace", { request });
}

export function getWorkspaceSyncState(): Promise<WorkspaceSyncSnapshotDto> {
  return invoke<WorkspaceSyncSnapshotDto>("get_workspace_sync_state");
}

export function stopWorkspaceSyncWatch(): Promise<boolean> {
  return invoke<boolean>("stop_workspace_sync_watch");
}

export function onWorkspaceSync(
  handler: (payload: WorkspaceSyncEventDto) => void,
): Promise<UnlistenFn> {
  return listen<WorkspaceSyncEventDto>(EVENT_WORKSPACE_SYNC, (event) => {
    handler(event.payload);
  });
}

export interface WorkspaceBrowserHostCallbacks {
  getSession: () => SessionStateDto | null;
  isBusy: () => boolean;
  runAction: (fn: () => Promise<void>) => Promise<void>;
  setBanner: (notice: string | null, error: string | null) => void;
  showToast?: (message: string, tone?: ToastTone) => void;
  openContextualModal?: (config: ContextualModalConfig) => void;
  runWithJitAuth?: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  refreshSnapshot: () => Promise<void>;
  onWorkspacePurge?: (
    reason: string,
    preserveWorkspaceId?: string,
  ) => Promise<void>;
  onOpenDocument: (
    workspaceId: string,
    resourceId: string,
    deviceId: string | undefined,
    passphrase?: string,
    hint?: {
      effectivePermission: EffectivePermission;
      filename: string;
    },
  ) => Promise<boolean | void>;
  onFocusOpenDocument?: (documentSessionId: string) => void;
  onOpenDocumentToSide?: (
    workspaceId: string,
    resourceId: string,
    deviceId: string | undefined,
    hint?: {
      effectivePermission: EffectivePermission;
      filename: string;
      openDocumentSessionId?: string;
    },
  ) => Promise<boolean | void> | void;
  onCloseDocument: (documentSessionId: string) => Promise<void>;
  onRecoverDraft?: (
    draft: RecoverableDraftSummaryDto,
  ) => Promise<boolean | void>;
  onShareDocument?: (target: {
    workspaceId: string;
    resourceId: string;
    filename: string;
    deviceId?: string;
  }) => void | Promise<void>;
  onRenameItem?: (item: HubListItem, newName: string) => Promise<void>;
  onDeleteItem?: (item: HubListItem) => Promise<void>;
  onOpenMoveModal?: (
    item: HubListItem,
    tree: WorkspaceTreeDto,
  ) => void | Promise<void>;
  onItemsRenamedOrMoved?: (
    workspaceId: string,
    itemKind: WorkspaceItemKind,
    oldPath: string,
    newPath: string,
  ) => Promise<void> | void;
  onItemsDeleted?: (
    workspaceId: string,
    targetPath: string,
    itemKind: WorkspaceItemKind,
  ) => Promise<void> | void;
  onTreeUpdated?: (tree: WorkspaceTreeDto | null) => void;
  onSyncSnapshotChanged?: (snapshot: WorkspaceSyncSnapshotDto) => void;
  onWorkspaceKeysStaleError?: (workspaceId: string, canRotate: boolean) => void;
  isDisplayProtectionBlocked?: () => boolean;
  requestRender: () => void;
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function detectShortcutHint(): string {
  const nav =
    typeof navigator !== "undefined" ? navigator.platform ?? "" : "";
  return /mac|iphone|ipad/i.test(nav) ? "⌘K" : "Ctrl+K";
}

export function buildWikiPageVirtualPath(
  folderPath: string,
  rawTitle: string,
): string {
  const cleaned = rawTitle
    .trim()
    .replace(/\\/g, "/")
    .replace(/\.\.+/g, "")
    .split("/")
    .map((seg) => seg.trim())
    .filter((seg) => seg.length > 0 && seg !== ".")
    .join("/");
  const baseName = cleaned.length > 0 ? cleaned : "Untitled Page";
  const withExt = /\.(md|markdown)$/i.test(baseName)
    ? baseName
    : `${baseName}.md`;
  if (withExt.includes("/")) {
    return `/${withExt}`;
  }
  const normalizedFolder = normalizeFolderPath(folderPath);
  return normalizedFolder === "/"
    ? `/${withExt}`
    : `${normalizedFolder}/${withExt}`;
}

const FORBIDDEN_CONTROL_OR_BIDI_RE =
  /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;

const WINDOWS_RESERVED_DEVICE_RE =
  /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

function isForbiddenClientControlOrBidi(value: string): boolean {
  return FORBIDDEN_CONTROL_OR_BIDI_RE.test(value);
}

function validateClientItemSegment(
  segment: string,
  kindLabel: "Folder" | "Item",
): string | null {
  if (!segment || !segment.trim()) {
    return `${kindLabel} name cannot be empty.`;
  }
  if (isForbiddenClientControlOrBidi(segment)) {
    return `${kindLabel} name cannot contain control or hidden directional characters.`;
  }
  if (segment.includes("/") || segment.includes("\\") || segment.includes(":")) {
    return `${kindLabel} name cannot contain slashes or colons.`;
  }
  const trimmed = segment.trim();
  if (trimmed === "." || trimmed === "..") {
    return `${kindLabel} name cannot be ‘.’ or ‘..’.`;
  }
  if (trimmed.startsWith(".") || trimmed.endsWith(".")) {
    return `${kindLabel} name cannot start or end with a period.`;
  }
  const baseStem = trimmed.split(/[.:]/)[0]?.trimEnd() ?? "";
  if (WINDOWS_RESERVED_DEVICE_RE.test(baseStem)) {
    return `${kindLabel} name uses a reserved system name.`;
  }
  return null;
}

function hasFolderNodeInHierarchy(
  root: FolderHierarchyNode | null,
  targetPath: string,
): boolean {
  if (!root) {
    return false;
  }
  if (root.path === targetPath) {
    return true;
  }
  for (const child of root.children) {
    if (hasFolderNodeInHierarchy(child, targetPath)) {
      return true;
    }
  }
  return false;
}

function normalizeNewFolderPathInput(raw: string): {
  path: string;
  invalidInteriorSlash: boolean;
  error?: string;
} {
  if (isForbiddenClientControlOrBidi(raw)) {
    return {
      path: "",
      invalidInteriorSlash: false,
      error: "Folder name cannot contain control or hidden directional characters.",
    };
  }
  if (raw.includes("\\") || raw.includes(":")) {
    return {
      path: "",
      invalidInteriorSlash: false,
      error: "Folder paths cannot contain backslashes or colons.",
    };
  }
  const outer = raw.replace(/^[\s/]+|[\s/]+$/g, "");
  if (!outer) {
    return { path: "", invalidInteriorSlash: false };
  }
  const segments = outer.split("/").map((segment) => segment.trim());
  if (segments.some((segment) => segment.length === 0)) {
    return {
      path: "",
      invalidInteriorSlash: true,
      error: "Folder paths cannot contain empty segments.",
    };
  }
  for (const segment of segments) {
    const segErr = validateClientItemSegment(segment, "Folder");
    if (segErr) {
      return { path: "", invalidInteriorSlash: false, error: segErr };
    }
  }
  return { path: segments.join("/"), invalidInteriorSlash: false };
}

function sectionDisplayTitle(section: HubNavSection): string {
  switch (section) {
    case "my_files":
      return "My Files";
    case "recent":
      return "Recent";
    case "wiki":
      return "Wiki";
    case "shared":
      return "Shared with me";
  }
}

export class WorkspaceBrowserController {
  private readonly host: WorkspaceBrowserHostCallbacks;
  private tree: WorkspaceTreeDto | null = null;
  private discovered: DiscoveredWorkspaceDto[] = [];
  private syncSnapshot: WorkspaceSyncSnapshotDto = {
    watching: false,
    state: "idle",
    last_sequence: 0,
    blob_states: {},
    active_conflicts: {},
  };
  private workspaceIdInput = "";
  private manualWorkspaceIdInput = "";
  private deviceIdInput = "";
  private searchQuery = "";
  private navSection: HubNavSection = "my_files";
  private viewMode: HubViewMode = "list";
  private currentFolderPath = "/";
  private conflictsOnly = false;
  private detailsOpen = false;
  private selectedItemKey: string | null = null;
  private newMenuOpen = false;
  private openContextMenuKey: string | null = null;
  private recentEntries: HubRecentEntry[] = [];
  private activeSearchInput: HTMLInputElement | null = null;
  private breadcrumbsHostEl: HTMLElement | null = null;
  private conflictHostEl: HTMLElement | null = null;
  private draftRecoveryHostEl: HTMLElement | null = null;
  private filesPaneEl: HTMLElement | null = null;
  private detailsDrawerHostEl: HTMLElement | null = null;
  private newMenuHostEl: HTMLElement | null = null;
  private listViewBtnEl: HTMLButtonElement | null = null;
  private gridViewBtnEl: HTMLButtonElement | null = null;
  private infoToggleBtnEl: HTMLButtonElement | null = null;
  private recoverableDrafts: RecoverableDraftSummaryDto[] = [];
  private draftNoticeDismissedWorkspaceId: string | null = null;
  private draftRefreshGeneration = 0;
  private draftActionBusyResourceId: string | null = null;
  private draftUnlockBusy = false;
  private editLeasesByResource = new Map<string, WorkspaceEditLeaseEntryDto>();
  private editLeaseRefreshGeneration = 0;

  constructor(host: WorkspaceBrowserHostCallbacks) {
    this.host = host;
  }

  public async attachSyncEventListener(): Promise<UnlistenFn> {
    return onWorkspaceSync((evt) => {
      this.handleLiveSyncEvent(evt);
    });
  }

  public getActiveWorkspaceId(): string | null {
    return this.tree?.workspace_id ?? this.syncSnapshot.workspace_id ?? null;
  }

  public getActiveTree(): WorkspaceTreeDto | null {
    return this.tree;
  }

  public getRecoverableDrafts(): readonly RecoverableDraftSummaryDto[] {
    return this.recoverableDrafts;
  }

  public async refreshRecoverableDrafts(): Promise<void> {
    const wsId = this.tree?.workspace_id;
    const sess = this.host.getSession();
    if (
      !wsId ||
      !sess ||
      sess.status !== "authenticated" ||
      this.host.isDisplayProtectionBlocked?.()
    ) {
      this.draftRefreshGeneration += 1;
      this.recoverableDrafts = [];
      this.updateDraftRecoveryBannerDom();
      return;
    }
    await this.fetchRecoverableDraftsForWorkspace(wsId, sess.session_id);
  }

  public resetRecoverableDrafts(): void {
    this.draftRefreshGeneration += 1;
    this.recoverableDrafts = [];
    this.draftNoticeDismissedWorkspaceId = null;
    this.draftUnlockBusy = false;
    this.draftActionBusyResourceId = null;
    this.updateDraftRecoveryBannerDom();
  }

  public getWorkspaceEditLeases(): ReadonlyMap<string, WorkspaceEditLeaseEntryDto> {
    return this.editLeasesByResource;
  }

  public getEditLeaseForResource(
    resourceId: string,
  ): WorkspaceEditLeaseEntryDto | undefined {
    return this.editLeasesByResource.get(resourceId);
  }

  public async refreshEditLeases(): Promise<void> {
    const wsId = this.tree?.workspace_id;
    const sess = this.host.getSession();
    if (
      !wsId ||
      !sess ||
      sess.status !== "authenticated" ||
      this.host.isDisplayProtectionBlocked?.()
    ) {
      this.editLeaseRefreshGeneration += 1;
      this.editLeasesByResource.clear();
      this.updateFilesPaneDom();
      this.updateDetailsDrawerDom();
      return;
    }
    await this.fetchWorkspaceEditLeasesForWorkspace(wsId, sess.session_id);
  }

  public resetEditLeases(): void {
    this.editLeaseRefreshGeneration += 1;
    this.editLeasesByResource.clear();
    this.updateFilesPaneDom();
    this.updateDetailsDrawerDom();
  }

  public getDiscoveredWorkspaces(): DiscoveredWorkspaceDto[] {
    return this.discovered;
  }

  public getSelectedWorkspaceInput(): string {
    return this.workspaceIdInput;
  }

  public getSyncSnapshot(): WorkspaceSyncSnapshotDto {
    return this.syncSnapshot;
  }

  public getActiveDeviceId(): string | undefined {
    const trimmed = this.deviceIdInput.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }

  public getNavSection(): HubNavSection {
    return this.navSection;
  }

  public setNavSection(section: HubNavSection): void {
    this.navSection = section;
    this.conflictsOnly = false;
    this.newMenuOpen = false;
    this.openContextMenuKey = null;
    if (section !== "my_files") {
      this.currentFolderPath = "/";
    }
    this.host.requestRender();
  }

  public getViewMode(): HubViewMode {
    return this.viewMode;
  }

  public setViewMode(mode: HubViewMode): void {
    if (this.viewMode === mode) {
      return;
    }
    this.viewMode = mode;
    this.openContextMenuKey = null;
    this.updateViewToggleDom();
    this.updateFilesPaneDom();
  }

  public getCurrentFolderPath(): string {
    return this.currentFolderPath;
  }

  public navigateToFolder(folderPath: string): void {
    const prevSection = this.navSection;
    this.navSection = "my_files";
    this.currentFolderPath = normalizeFolderPath(folderPath);
    this.searchQuery = "";
    if (this.activeSearchInput) {
      this.activeSearchInput.value = "";
    }
    this.conflictsOnly = false;
    this.openContextMenuKey = null;
    this.updateBreadcrumbsDom();
    this.updateConflictBannerDom();
    this.updateFilesPaneDom();
    this.updateDetailsDrawerDom();
    if (this.navSection !== prevSection) {
      this.host.requestRender();
    }
  }

  public getConflictsOnly(): boolean {
    return this.conflictsOnly;
  }

  public setConflictsOnly(enabled: boolean): void {
    const prevSection = this.navSection;
    this.conflictsOnly = enabled;
    if (enabled) {
      this.navSection = "my_files";
    }
    this.openContextMenuKey = null;
    this.updateBreadcrumbsDom();
    this.updateConflictBannerDom();
    this.updateFilesPaneDom();
    if (this.navSection !== prevSection) {
      this.host.requestRender();
    }
  }

  public isDetailsOpen(): boolean {
    return this.detailsOpen;
  }

  public setDetailsOpen(open: boolean): void {
    this.detailsOpen = open;
    this.updateInfoToggleDom();
    this.updateDetailsDrawerDom();
  }

  public toggleDetailsDrawer(): void {
    this.setDetailsOpen(!this.detailsOpen);
  }

  public closeTransientMenus(): boolean {
    let closed = false;
    if (this.newMenuOpen) {
      this.newMenuOpen = false;
      this.updateNewMenuDom();
      closed = true;
    }
    if (this.openContextMenuKey !== null) {
      this.openContextMenuKey = null;
      this.updateFilesPaneDom();
      closed = true;
    }
    return closed;
  }

  private notifyToast(message: string, tone: ToastTone = "info"): void {
    if (this.host.showToast) {
      this.host.showToast(message, tone);
    } else {
      this.host.setBanner(message, null);
    }
  }

  public focusSearchInput(): boolean {
    if (
      !this.activeSearchInput ||
      this.activeSearchInput.disabled ||
      this.activeSearchInput.isConnected === false
    ) {
      return false;
    }
    this.activeSearchInput.focus();
    if (typeof this.activeSearchInput.select === "function") {
      this.activeSearchInput.select();
    }
    return true;
  }

  public recordRecentOpen(entry: HubRecentEntry): void {
    const filtered = this.recentEntries.filter(
      (item) =>
        !(
          item.workspaceId === entry.workspaceId &&
          item.resourceId === entry.resourceId
        ),
    );
    filtered.unshift(entry);
    this.recentEntries = filtered.slice(0, 40);
  }

  public async selectWorkspaceFromSwitcher(workspaceId: string): Promise<void> {
    if (!workspaceId) {
      await this.handleSwitchAndPurge(undefined);
      return;
    }
    if (this.tree && this.tree.workspace_id !== workspaceId) {
      await this.handleSwitchAndPurge(workspaceId);
    }
    this.workspaceIdInput = workspaceId;
    this.manualWorkspaceIdInput = "";
    const sess = this.host.getSession();
    if (sess?.status === "authenticated") {
      await this.handleBrowseWorkspace(workspaceId, this.getActiveDeviceId());
      return;
    }
    this.host.requestRender();
  }

  public async openWorkspaceById(
    workspaceId: string,
    deviceId?: string,
  ): Promise<boolean> {
    this.workspaceIdInput = workspaceId;
    this.manualWorkspaceIdInput = "";
    return this.handleBrowseWorkspace(
      workspaceId,
      deviceId ?? this.getActiveDeviceId(),
    );
  }

  public async closeActiveWorkspace(): Promise<void> {
    await this.handleSwitchAndPurge(undefined);
  }

  public async reloadActiveWorkspaceTree(passphrase?: string): Promise<void> {
    const wsId = this.getActiveWorkspaceId();
    if (!wsId) {
      return;
    }
    await this.handleBrowseWorkspace(wsId, this.getActiveDeviceId(), passphrase);
  }

  public async refreshWorkspaceTreeAfterKeyRefresh(
    workspaceId: string,
  ): Promise<void> {
    if (this.host.isDisplayProtectionBlocked?.()) {
      return;
    }
    const session = this.host.getSession();
    if (!session || session.status !== "authenticated") {
      return;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return;
    }
    await this.handleBrowseWorkspace(
      workspaceId,
      this.getActiveDeviceId(),
      undefined,
      {
        preserveFolderPath: true,
        suppressOpenToast: true,
      },
    );
  }

  /**
   * Immediately scrubs all in-memory workspace browser state and live DOM
   * containers on workspace switch, session lock, logout, or purge events.
   */
  public purgeUiState(clearWorkspaceSelection = false): void {
    this.draftRefreshGeneration += 1;
    this.editLeaseRefreshGeneration += 1;
    this.editLeasesByResource.clear();
    this.recoverableDrafts = [];
    this.draftNoticeDismissedWorkspaceId = null;
    this.draftActionBusyResourceId = null;
    this.draftUnlockBusy = false;
    this.tree = null;
    this.host.onTreeUpdated?.(null);
    this.searchQuery = "";
    this.currentFolderPath = "/";
    this.conflictsOnly = false;
    this.selectedItemKey = null;
    this.newMenuOpen = false;
    this.openContextMenuKey = null;
    this.recentEntries = [];
    this.syncSnapshot = {
      watching: false,
      state: "idle",
      last_sequence: 0,
      blob_states: {},
      active_conflicts: {},
    };
    if (this.activeSearchInput) {
      this.activeSearchInput.value = "";
      this.activeSearchInput = null;
    }
    if (clearWorkspaceSelection) {
      this.discovered = [];
      this.workspaceIdInput = "";
      this.manualWorkspaceIdInput = "";
      this.deviceIdInput = "";
      this.detailsOpen = false;
      this.navSection = "my_files";
    }
    this.updateBreadcrumbsDom();
    this.updateNewMenuDom();
    this.updateInfoToggleDom();
    this.filesPaneEl?.replaceChildren();
    this.detailsDrawerHostEl?.replaceChildren();
    this.updateConflictBannerDom();
    this.updateDraftRecoveryBannerDom();
    this.host.onSyncSnapshotChanged?.(this.syncSnapshot);
  }

  public async refreshDiscoveredWorkspaces(): Promise<void> {
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      this.discovered = [];
      return;
    }
    const expectedSessionId = sess.session_id;
    try {
      const res = await discoverWorkspaces();
      const current = this.host.getSession();
      if (
        !current ||
        current.status !== "authenticated" ||
        current.session_id !== expectedSessionId
      ) {
        this.discovered = [];
        return;
      }
      this.discovered = res.workspaces;
      if (!this.manualWorkspaceIdInput.trim()) {
        if (this.discovered.length > 0) {
          const trimmedSelection = this.workspaceIdInput.trim();
          const stillDiscovered =
            trimmedSelection.length > 0 &&
            this.discovered.some((ws) => ws.workspace_id === trimmedSelection);
          if (!stillDiscovered) {
            const first = this.discovered[0];
            if (first) {
              this.workspaceIdInput = first.workspace_id;
            }
          }
        } else {
          this.workspaceIdInput = "";
        }
      }
    } catch {
      this.discovered = [];
      if (!this.manualWorkspaceIdInput.trim()) {
        this.workspaceIdInput = "";
      }
    }
  }

  public renderCard(): HTMLElement {
    return this.renderHubWorkspace();
  }

  public renderHubWorkspace(): HTMLElement {
    const sess = this.host.getSession();
    const isAuthenticated = sess?.status === "authenticated";
    const container = el("section", "hub-workspace");
    container.id = "veil-workspace-browser";

    if (!isAuthenticated) {
      this.activeSearchInput = null;
      this.breadcrumbsHostEl = null;
      this.conflictHostEl = null;
      this.draftRecoveryHostEl = null;
      this.filesPaneEl = null;
      this.detailsDrawerHostEl = null;
      this.newMenuHostEl = null;
      this.listViewBtnEl = null;
      this.gridViewBtnEl = null;
      this.infoToggleBtnEl = null;
      const message =
        sess?.status === "pending_totp"
          ? "Complete two-factor verification to view and open your workspaces."
          : "Sign in to browse your encrypted workspaces.";
      container.appendChild(el("div", "wb-locked-callout", message));
      return container;
    }

    // Top Command Bar (Breadcrumbs | Search | + New, Upload, List/Grid, Info)
    container.appendChild(this.renderCommandBar());

    // Conflict details strip (surgically updated on live sync events when conflicts exist)
    const conflictHost = el("div", "wb-conflict-host");
    this.conflictHostEl = conflictHost;
    this.populateConflictHost(conflictHost);
    container.appendChild(conflictHost);

    // Subtle local draft recovery notice for closed documents in this workspace
    const draftRecoveryHost = el("div", "wb-draft-recovery-host");
    this.draftRecoveryHostEl = draftRecoveryHost;
    this.populateDraftRecoveryHost(draftRecoveryHost, sess);
    container.appendChild(draftRecoveryHost);

    if (!this.tree) {
      this.filesPaneEl = null;
      this.detailsDrawerHostEl = null;
      container.appendChild(this.renderOpenWorkspaceCard(sess));
      return container;
    }

    // Main split body: File Table / Grid + Collapsible Right-Hand Details Inspector Drawer
    const split = el("div", "hub-content-split");

    const filesPane = el("div", "hub-files-pane");
    this.filesPaneEl = filesPane;
    this.populateFilesPane(filesPane, this.tree, sess);
    split.appendChild(filesPane);

    const drawerHost = el("div", "hub-details-host");
    this.detailsDrawerHostEl = drawerHost;
    this.populateDetailsDrawerHost(drawerHost, this.tree, sess);
    split.appendChild(drawerHost);

    container.appendChild(split);
    return container;
  }

  private renderCommandBar(): HTMLElement {
    const bar = el("header", "hub-command-bar");

    // Left: interactive breadcrumbs or section title
    const breadcrumbHost = el("div", "hub-breadcrumbs-host");
    this.breadcrumbsHostEl = breadcrumbHost;
    this.populateBreadcrumbsHost(breadcrumbHost);
    bar.appendChild(breadcrumbHost);

    // Center: search input with icon + ⌘K / Ctrl+K shortcut badge
    const searchWrap = el("div", "hub-search-wrap");
    searchWrap.appendChild(createNavIcon("search", "hub-search-icon"));
    const search = el("input", "hub-search-input");
    search.type = "search";
    search.name = "workspace_search";
    search.placeholder = "Search files and wiki...";
    search.setAttribute("aria-label", "Search files and wiki");
    search.autocomplete = "off";
    search.value = this.searchQuery;
    search.disabled = !this.tree;
    this.activeSearchInput = search;
    search.addEventListener("input", () => {
      this.searchQuery = search.value;
      this.openContextMenuKey = null;
      this.updateFilesPaneDom();
    });
    searchWrap.appendChild(search);
    searchWrap.appendChild(el("kbd", "hub-search-kbd", detectShortcutHint()));
    bar.appendChild(searchWrap);

    // Right: + New dropdown, Upload, List/Grid view toggle, Info toggle
    const actions = el("div", "hub-command-actions");

    const newWrap = el("div", "hub-new-menu-wrap");
    this.newMenuHostEl = newWrap;
    this.populateNewMenuWrap(newWrap);
    actions.appendChild(newWrap);

    const uploadBtn = el("button", "btn btn-secondary hub-upload-btn");
    uploadBtn.type = "button";
    uploadBtn.disabled = this.host.isBusy();
    uploadBtn.setAttribute("data-hub-upload", "true");
    uploadBtn.appendChild(createNavIcon("upload", "hub-btn-icon"));
    uploadBtn.appendChild(el("span", undefined, "Upload"));
    uploadBtn.addEventListener("click", () => {
      this.newMenuOpen = false;
      this.openContextMenuKey = null;
      this.updateNewMenuDom();
      void this.handleUploadFiles();
    });
    actions.appendChild(uploadBtn);

    if (this.tree) {
      const activeWsId = this.tree.workspace_id;
      const reloadBtn = el("button", "btn btn-ghost btn-sm", "Reload");
      reloadBtn.type = "button";
      reloadBtn.disabled = this.host.isBusy();
      reloadBtn.setAttribute("data-hub-reload", "true");
      reloadBtn.addEventListener("click", () => {
        void this.handleBrowseWorkspace(activeWsId, this.getActiveDeviceId());
      });
      actions.appendChild(reloadBtn);

      const closeWsBtn = el(
        "button",
        "btn btn-ghost btn-sm",
        "Close Workspace",
      );
      closeWsBtn.type = "button";
      closeWsBtn.disabled = this.host.isBusy();
      closeWsBtn.setAttribute("data-hub-close-workspace", "true");
      closeWsBtn.addEventListener("click", () => {
        void this.handleSwitchAndPurge(undefined);
      });
      actions.appendChild(closeWsBtn);
    }

    const viewToggle = el("div", "hub-view-toggle");
    viewToggle.setAttribute("role", "group");
    viewToggle.setAttribute("aria-label", "File view mode");

    const listBtn = el("button", "hub-icon-btn");
    listBtn.type = "button";
    listBtn.setAttribute("aria-label", "List view");
    listBtn.title = "List view";
    listBtn.appendChild(createNavIcon("list", "hub-btn-icon"));
    listBtn.addEventListener("click", () => {
      this.setViewMode("list");
    });
    this.listViewBtnEl = listBtn;
    viewToggle.appendChild(listBtn);

    const gridBtn = el("button", "hub-icon-btn");
    gridBtn.type = "button";
    gridBtn.setAttribute("aria-label", "Grid view");
    gridBtn.title = "Grid view";
    gridBtn.appendChild(createNavIcon("grid", "hub-btn-icon"));
    gridBtn.addEventListener("click", () => {
      this.setViewMode("grid");
    });
    this.gridViewBtnEl = gridBtn;
    viewToggle.appendChild(gridBtn);

    this.updateViewToggleDom();
    actions.appendChild(viewToggle);

    const infoBtn = el("button", "hub-icon-btn hub-info-toggle");
    infoBtn.type = "button";
    infoBtn.setAttribute("aria-label", "Toggle details panel");
    infoBtn.title = "Details";
    infoBtn.appendChild(createNavIcon("info", "hub-btn-icon"));
    infoBtn.addEventListener("click", () => {
      this.toggleDetailsDrawer();
    });
    this.infoToggleBtnEl = infoBtn;
    this.updateInfoToggleDom();
    actions.appendChild(infoBtn);

    bar.appendChild(actions);
    return bar;
  }

  private populateBreadcrumbsHost(host: HTMLElement): void {
    host.replaceChildren();
    const nav = el("nav", "hub-breadcrumbs");
    nav.setAttribute("aria-label", "Breadcrumb");

    if (!this.tree) {
      nav.appendChild(
        el("span", "hub-breadcrumb-current", sectionDisplayTitle(this.navSection)),
      );
      host.appendChild(nav);
      return;
    }

    if (this.navSection !== "my_files") {
      nav.appendChild(
        el("span", "hub-breadcrumb-current", sectionDisplayTitle(this.navSection)),
      );
      host.appendChild(nav);
      return;
    }

    const resolved = getFolderChildrenAtPath(this.tree, this.currentFolderPath);
    if (resolved.resolvedPath !== this.currentFolderPath) {
      this.currentFolderPath = resolved.resolvedPath;
    }
    const segments = buildFolderBreadcrumbs(
      this.tree.display_name,
      this.currentFolderPath,
    );

    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      if (!seg) {
        continue;
      }
      if (i > 0) {
        nav.appendChild(
          createNavIcon("chevron_right", "hub-breadcrumb-sep"),
        );
      }
      if (seg.isCurrent) {
        nav.appendChild(el("span", "hub-breadcrumb-current", seg.label));
      } else {
        const btn = el("button", "hub-breadcrumb-link", seg.label);
        btn.type = "button";
        btn.addEventListener("click", () => {
          this.navigateToFolder(seg.path);
        });
        nav.appendChild(btn);
      }
    }

    if (this.conflictsOnly) {
      const chip = el("button", "hub-filter-pill", "Conflicts ×");
      chip.type = "button";
      chip.title = "Clear conflict filter";
      chip.addEventListener("click", () => {
        this.setConflictsOnly(false);
      });
      nav.appendChild(chip);
    }

    host.appendChild(nav);
  }

  private populateNewMenuWrap(wrap: HTMLElement): void {
    wrap.replaceChildren();

    const btn = el("button", "btn btn-primary hub-new-btn");
    btn.type = "button";
    btn.disabled = this.host.isBusy();
    btn.setAttribute("aria-haspopup", "menu");
    btn.setAttribute("aria-expanded", String(this.newMenuOpen));
    btn.appendChild(createNavIcon("plus", "hub-btn-icon"));
    btn.appendChild(el("span", undefined, "New"));
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      this.newMenuOpen = !this.newMenuOpen;
      this.openContextMenuKey = null;
      this.updateNewMenuDom();
      this.updateFilesPaneDom();
    });
    wrap.appendChild(btn);

    if (!this.newMenuOpen) {
      return;
    }

    const menu = el("div", "hub-dropdown-menu");
    menu.setAttribute("role", "menu");

    const items: Array<{
      id: "folder" | "docx" | "xlsx" | "pptx" | "wiki";
      label: string;
      icon: "folder" | "docx" | "xlsx" | "pptx" | "md";
    }> = [
      { id: "folder", label: "Folder", icon: "folder" },
      { id: "docx", label: "Document (.docx)", icon: "docx" },
      { id: "xlsx", label: "Spreadsheet (.xlsx)", icon: "xlsx" },
      { id: "pptx", label: "Presentation (.pptx)", icon: "pptx" },
      { id: "wiki", label: "Wiki Page (.md)", icon: "md" },
    ];

    for (const item of items) {
      const menuBtn = el("button", "hub-menu-item");
      menuBtn.type = "button";
      menuBtn.disabled = this.host.isBusy();
      menuBtn.setAttribute("role", "menuitem");
      menuBtn.setAttribute("data-new-item", item.id);
      menuBtn.appendChild(createFileTypeIcon(item.icon, "veil-file-icon-sm"));
      menuBtn.appendChild(el("span", undefined, item.label));
      menuBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.newMenuOpen = false;
        this.updateNewMenuDom();
        this.handleNewItemChoice(item.id);
      });
      menu.appendChild(menuBtn);
    }

    wrap.appendChild(menu);
  }

  private handleNewItemChoice(
    choice: "folder" | "docx" | "xlsx" | "pptx" | "wiki",
  ): void {
    if (this.host.isBusy()) {
      return;
    }
    if (choice === "wiki") {
      if (!this.tree) {
        this.notifyToast(
          "Open a workspace first to create a new Wiki page.",
          "warning",
        );
        return;
      }
      if (this.tree.access_mode !== "editable") {
        this.notifyToast(
          "This workspace is view only. New Wiki pages require edit access.",
          "warning",
        );
        return;
      }
      this.openNewWikiPageModal(this.tree);
      return;
    }

    if (choice === "folder") {
      if (!this.tree) {
        this.notifyToast(
          "Open a workspace first to create a new folder.",
          "warning",
        );
        return;
      }
      if (this.tree.access_mode !== "editable") {
        this.notifyToast(
          "This workspace is view only. New folders require edit access.",
          "warning",
        );
        return;
      }
      this.openNewFolderModal(this.tree);
      return;
    }

    const format: OfficeDocumentFormat = choice;
    const singularLabel =
      format === "docx"
        ? "document"
        : format === "xlsx"
          ? "spreadsheet"
          : "presentation";
    const pluralLabel =
      format === "docx"
        ? "documents"
        : format === "xlsx"
          ? "spreadsheets"
          : "presentations";
    if (!this.tree) {
      this.notifyToast(
        `Open a workspace first to create a new ${singularLabel}.`,
        "warning",
      );
      return;
    }
    if (this.tree.access_mode !== "editable") {
      this.notifyToast(
        `This workspace is view only. New ${pluralLabel} require edit access.`,
        "warning",
      );
      return;
    }
    this.openNewOfficeDocumentModal(this.tree, format);
  }

  private openNewWikiPageModal(tree: WorkspaceTreeDto): void {
    const folderLabel =
      this.currentFolderPath === "/" ? tree.display_name : this.currentFolderPath;
    if (this.host.openContextualModal) {
      this.host.openContextualModal({
        kind: "new_wiki_page",
        folderLabel,
        onConfirm: async (rawTitle) => {
          await this.createWikiPageInCurrentFolder(rawTitle);
        },
      });
      return;
    }
    this.notifyToast("Open a workspace to create a new Wiki page.", "info");
  }

  private openNewOfficeDocumentModal(
    tree: WorkspaceTreeDto,
    format: OfficeDocumentFormat,
  ): void {
    const expectedWorkspaceId = tree.workspace_id;
    const expectedFolderPath = normalizeFolderPath(this.currentFolderPath);
    const folderLabel =
      expectedFolderPath === "/" ? tree.display_name : expectedFolderPath;
    if (this.host.openContextualModal) {
      this.host.openContextualModal({
        kind: "new_office_document",
        format,
        folderLabel,
        onConfirm: async (rawTitle) => {
          if (
            this.host.isBusy() ||
            !this.tree ||
            this.tree.workspace_id !== expectedWorkspaceId ||
            this.tree.access_mode !== "editable"
          ) {
            return;
          }
          const trimmed = rawTitle.trim();
          if (!trimmed) {
            this.notifyToast("Enter a name for the new document.", "warning");
            return;
          }
          await this.handleCreateOfficeDocument(
            expectedWorkspaceId,
            expectedFolderPath,
            trimmed,
            format,
          );
        },
      });
      return;
    }
    this.notifyToast("Open a workspace to create a new document.", "info");
  }

  private openNewFolderModal(tree: WorkspaceTreeDto): void {
    const expectedWorkspaceId = tree.workspace_id;
    const expectedFolderPath = normalizeFolderPath(this.currentFolderPath);
    const folderLabel =
      expectedFolderPath === "/" ? tree.display_name : expectedFolderPath;
    if (this.host.openContextualModal) {
      this.host.openContextualModal({
        kind: "new_folder",
        folderLabel,
        onConfirm: async (rawFolderName) => {
          if (
            this.host.isBusy() ||
            !this.tree ||
            this.tree.workspace_id !== expectedWorkspaceId ||
            this.tree.access_mode !== "editable"
          ) {
            return;
          }
          const normalized = normalizeNewFolderPathInput(rawFolderName);
          if (!normalized.path) {
            this.notifyToast(
              normalized.invalidInteriorSlash
                ? "Folder paths cannot contain empty segments."
                : "Enter a folder name.",
              "warning",
            );
            return;
          }
          await this.handleCreateFolder(
            expectedWorkspaceId,
            expectedFolderPath,
            normalized.path,
          );
        },
      });
      return;
    }
    this.notifyToast("Open a workspace to create a new folder.", "info");
  }

  public async handleUploadFiles(): Promise<void> {
    if (this.host.isBusy()) {
      return;
    }
    if (!this.tree) {
      this.notifyToast("Open a workspace first to upload files.", "warning");
      return;
    }
    if (this.tree.access_mode !== "editable") {
      this.notifyToast(
        "This workspace is view only. Uploading files requires edit access.",
        "warning",
      );
      return;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }

    const workspaceId = this.tree.workspace_id;
    const folderPath = normalizeFolderPath(this.currentFolderPath);
    const deviceId = this.getActiveDeviceId();
    let result: UploadWorkspaceFilesResponseDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchUpload = () =>
        uploadWorkspaceFiles({
          workspace_id: workspaceId,
          folder_path: folderPath,
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        result = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: "upload files",
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchUpload,
            )
          : await dispatchUpload();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });

    const uploadResult = result as UploadWorkspaceFilesResponseDto | null;
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return;
      }
    }
    if (!uploadResult || uploadResult.cancelled) {
      return;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return;
    }

    const uploaded = uploadResult.uploaded ?? [];
    const failed = uploadResult.failed ?? [];
    if (uploaded.length === 0 && failed.length === 0) {
      return;
    }

    const formatFailureReason = (item: {
      code: string;
      reason: string;
    }): string => {
      const code = item.code.trim();
      const candidate = code
        ? { code, message: item.reason }
        : item.reason;
      if (isWorkspaceKeysStaleError(candidate)) {
        return WORKSPACE_KEYS_STALE_ERROR_MESSAGE;
      }
      if (isRotationRosterBlockedError(candidate)) {
        return ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE;
      }
      if (isRecipientNotInWorkspaceError(candidate)) {
        return RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE;
      }
      if (code) {
        const formatted = formatIpcError(candidate);
        if (!formatted.startsWith(`[${code}] `)) {
          return formatted;
        }
      }
      return item.reason;
    };

    const hasStaleKeyFailure = failed.some((item) =>
      isWorkspaceKeysStaleError({ code: item.code, message: item.reason }),
    );
    const staleBannerFallbackActive =
      hasStaleKeyFailure &&
      !this.host.showToast &&
      !this.host.onWorkspaceKeysStaleError;
    if (hasStaleKeyFailure) {
      const canRotate = this.tree.caller_can_rotate_wkek === true;
      if (this.host.onWorkspaceKeysStaleError) {
        this.host.onWorkspaceKeysStaleError(workspaceId, canRotate);
      } else {
        this.host.setBanner(null, WORKSPACE_KEYS_STALE_ERROR_MESSAGE);
      }
      this.host.requestRender();
    }

    const formatFailureSummary = (): string => {
      const shown = failed
        .slice(0, 2)
        .map((item) => `‘${item.filename}’: ${formatFailureReason(item)}`)
        .join("; ");
      return failed.length > 2 ? `${shown}; …` : shown;
    };

    if (uploaded.length > 0 && failed.length === 0) {
      this.notifyToast(
        `Uploaded and encrypted ${uploaded.length} ${uploaded.length === 1 ? "file" : "files"}.`,
        "success",
      );
      await this.handleBrowseWorkspace(workspaceId, deviceId, undefined, {
        preserveFolderPath: true,
        suppressOpenToast: true,
      });
      return;
    }

    if (uploaded.length > 0 && failed.length > 0) {
      if (!staleBannerFallbackActive) {
        this.notifyToast(
          `Uploaded and encrypted ${uploaded.length} ${uploaded.length === 1 ? "file" : "files"}; ${failed.length} failed (${formatFailureSummary()}).`,
          "warning",
        );
      }
      await this.handleBrowseWorkspace(workspaceId, deviceId, undefined, {
        preserveFolderPath: true,
        suppressOpenToast: true,
      });
      return;
    }

    if (staleBannerFallbackActive) {
      return;
    }

    const firstFailure = failed[0];
    if (failed.length === 1 && firstFailure) {
      this.notifyToast(
        `Could not upload ‘${firstFailure.filename}’: ${formatFailureReason(firstFailure)}`,
        "error",
      );
    } else {
      this.notifyToast(
        `Could not upload ${failed.length} files (${formatFailureSummary()}).`,
        "error",
      );
    }
  }

  public async createOfficeDocumentInCurrentFolder(
    format: OfficeDocumentFormat,
    rawTitle: string,
  ): Promise<void> {
    if (this.host.isBusy()) {
      return;
    }
    if (!this.tree) {
      return;
    }
    if (this.tree.access_mode !== "editable") {
      this.notifyToast(
        "This workspace is view only. Creating documents requires edit access.",
        "warning",
      );
      return;
    }
    const trimmed = rawTitle.trim();
    if (!trimmed) {
      this.notifyToast("Enter a name for the new document.", "warning");
      return;
    }
    await this.handleCreateOfficeDocument(
      this.tree.workspace_id,
      normalizeFolderPath(this.currentFolderPath),
      trimmed,
      format,
    );
  }

  private async handleCreateOfficeDocument(
    workspaceId: string,
    folderPath: string,
    title: string,
    format: OfficeDocumentFormat,
  ): Promise<void> {
    if (this.host.isBusy()) {
      return;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    const deviceId = this.getActiveDeviceId();
    let created: CreatedDocumentDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchCreate = () =>
        createOfficeDocument({
          workspace_id: workspaceId,
          folder_path: folderPath,
          title,
          format,
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        created = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `create ‘${title}’`,
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchCreate,
            )
          : await dispatchCreate();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });

    const createdDoc = created as CreatedDocumentDto | null;
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return;
      }
    }
    if (!createdDoc) {
      return;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return;
    }

    this.notifyToast(`Created ‘${createdDoc.filename}’.`, "success");
    const reloaded = await this.handleBrowseWorkspace(
      workspaceId,
      deviceId,
      undefined,
      {
        preserveFolderPath: true,
        suppressOpenToast: true,
      },
    );
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    const postReloadSession = this.host.getSession();
    if (
      !postReloadSession ||
      postReloadSession.status !== "authenticated" ||
      postReloadSession.session_id !== initialSessionId
    ) {
      this.purgeUiState(true);
      this.host.requestRender();
      return;
    }
    if (!reloaded || this.tree?.workspace_id !== workspaceId) {
      return;
    }
    const effectivePermission: EffectivePermission =
      this.tree.access_mode === "editable" ? "edit" : "view_only";
    await this.host.onOpenDocument(
      createdDoc.workspace_id,
      createdDoc.resource_id,
      deviceId,
      undefined,
      {
        effectivePermission,
        filename: createdDoc.filename,
      },
    );
  }

  public async createWikiPageInCurrentFolder(rawTitle: string): Promise<void> {
    if (!this.tree) {
      return;
    }
    const trimmed = rawTitle.trim();
    if (!trimmed) {
      this.notifyToast("Enter a title for the new Wiki page.", "warning");
      return;
    }
    const virtualPath = buildWikiPageVirtualPath(
      this.currentFolderPath,
      trimmed,
    );
    const heading = trimmed.replace(/\.(md|markdown)$/i, "");
    const initialContent = `# ${heading}\n\n`;
    await this.handleCreateWikiPage(
      this.tree.workspace_id,
      virtualPath,
      initialContent,
      "Wiki page created",
      true,
    );
  }

  public async createFolderInCurrentFolder(folderName: string): Promise<void> {
    if (this.host.isBusy()) {
      return;
    }
    if (!this.tree) {
      return;
    }
    if (this.tree.access_mode !== "editable") {
      this.notifyToast(
        "This workspace is view only. Creating folders requires edit access.",
        "warning",
      );
      return;
    }
    const normalized = normalizeNewFolderPathInput(folderName);
    if (!normalized.path) {
      this.notifyToast(
        normalized.error ??
          (normalized.invalidInteriorSlash
            ? "Folder paths cannot contain empty segments."
            : "Enter a folder name."),
        "warning",
      );
      return;
    }
    await this.handleCreateFolder(
      this.tree.workspace_id,
      normalizeFolderPath(this.currentFolderPath),
      normalized.path,
    );
  }

  private async handleCreateFolder(
    workspaceId: string,
    parentFolderPath: string,
    folderName: string,
  ): Promise<boolean> {
    if (this.host.isBusy()) {
      return false;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    const deviceId = this.getActiveDeviceId();
    const normalizedParent = normalizeFolderPath(parentFolderPath);
    let created: CreateWorkspaceFolderResponseDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchCreate = () =>
        createWorkspaceFolder({
          workspace_id: workspaceId,
          parent_folder_path: normalizedParent,
          folder_name: folderName,
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        created = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `create folder ‘${folderName}’`,
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchCreate,
            )
          : await dispatchCreate();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });

    const createdFolder = created as CreateWorkspaceFolderResponseDto | null;
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!createdFolder) {
      return false;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }

    const createdCount = createdFolder.created_folders?.length ?? 1;
    const leafName =
      createdFolder.folder_path.split("/").filter(Boolean).pop() ?? folderName;
    this.notifyToast(
      createdCount > 1
        ? `Created ${createdCount} nested folders.`
        : `Created folder ‘${leafName}’.`,
      "success",
    );
    await this.handleBrowseWorkspace(workspaceId, deviceId, undefined, {
      preserveFolderPath: true,
      suppressOpenToast: true,
    });
    return true;
  }

  private syncRecentEntriesAfterRenameOrMove(
    workspaceId: string,
    itemKind: WorkspaceItemKind,
    oldPath: string,
    newPath: string,
  ): void {
    this.recentEntries = this.recentEntries.map((entry) => {
      if (entry.workspaceId !== workspaceId) {
        return entry;
      }
      const rewritten = rewritePathAfterRenameOrMove(
        entry.virtualPath,
        oldPath,
        newPath,
        itemKind,
      );
      if (!rewritten) {
        return entry;
      }
      const leaf = rewritten.split("/").filter(Boolean).pop() ?? entry.name;
      return {
        ...entry,
        virtualPath: rewritten,
        name: leaf,
      };
    });
  }

  private pruneRecentEntriesAfterDelete(
    workspaceId: string,
    itemKind: WorkspaceItemKind,
    targetPath: string,
  ): void {
    const normalizedTarget = normalizeFolderPath(targetPath);
    this.recentEntries = this.recentEntries.filter((entry) => {
      if (entry.workspaceId !== workspaceId) {
        return true;
      }
      const entryPath = normalizeFolderPath(entry.virtualPath);
      if (entryPath === normalizedTarget) {
        return false;
      }
      if (
        itemKind === "folder" &&
        entryPath.startsWith(`${normalizedTarget}/`)
      ) {
        return false;
      }
      return true;
    });
  }

  public async handleRenameItem(
    item: HubListItem,
    rawNewName: string,
  ): Promise<boolean> {
    if (this.host.isBusy()) {
      return false;
    }
    if (!this.tree) {
      return false;
    }
    if (
      this.tree.access_mode !== "editable" ||
      item.permissionReason === "capability_view_only"
    ) {
      this.notifyToast(
        "This workspace is view only. Renaming items requires edit access.",
        "warning",
      );
      return false;
    }
    const newName = rawNewName.trim();
    if (!newName) {
      this.notifyToast("Enter a new name.", "warning");
      return false;
    }
    const renameValidationError = validateClientItemSegment(
      rawNewName,
      item.kind === "folder" ? "Folder" : "Item",
    );
    if (renameValidationError) {
      this.notifyToast(renameValidationError, "warning");
      return false;
    }
    if (newName === item.name) {
      return false;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }

    const workspaceId = this.tree.workspace_id;
    const deviceId = this.getActiveDeviceId();
    const itemKind: WorkspaceItemKind = item.kind;
    const currentPath = normalizeFolderPath(item.virtualPath);
    let renamed: RenameWorkspaceItemResponseDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchRename = () =>
        renameWorkspaceItem({
          workspace_id: workspaceId,
          item_kind: itemKind,
          current_path: currentPath,
          new_name: newName,
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        renamed = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `rename ‘${item.name}’`,
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchRename,
            )
          : await dispatchRename();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });

    const renamedResult = renamed as RenameWorkspaceItemResponseDto | null;
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!renamedResult) {
      return false;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }

    const nextFolderPath =
      rewritePathAfterRenameOrMove(
        this.currentFolderPath,
        renamedResult.old_path,
        renamedResult.new_path,
        renamedResult.item_kind,
      ) ?? this.currentFolderPath;
    this.syncRecentEntriesAfterRenameOrMove(
      workspaceId,
      renamedResult.item_kind,
      renamedResult.old_path,
      renamedResult.new_path,
    );
    await this.host.onItemsRenamedOrMoved?.(
      workspaceId,
      renamedResult.item_kind,
      renamedResult.old_path,
      renamedResult.new_path,
    );

    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postHookSession = this.host.getSession();
      if (
        !postHookSession ||
        postHookSession.status !== "authenticated" ||
        postHookSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }

    const newLeaf =
      renamedResult.new_path.split("/").filter(Boolean).pop() ?? newName;
    this.notifyToast(`Renamed ‘${item.name}’ to ‘${newLeaf}’.`, "success");
    await this.handleBrowseWorkspace(workspaceId, deviceId, undefined, {
      preserveFolderPath: true,
      nextFolderPath,
      suppressOpenToast: true,
    });
    return true;
  }

  public async handleMoveCompleted(
    result: MoveWorkspaceItemResponseDto,
  ): Promise<void> {
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    const entrySession = this.host.getSession();
    if (!entrySession || entrySession.status !== "authenticated") {
      this.purgeUiState(true);
      this.host.requestRender();
      return;
    }
    const initialSessionId = entrySession.session_id;
    if (!this.tree || this.tree.workspace_id !== result.workspace_id) {
      return;
    }
    const nextFolderPath =
      rewritePathAfterRenameOrMove(
        this.currentFolderPath,
        result.source_path,
        result.destination_path,
        result.item_kind,
      ) ?? this.currentFolderPath;
    this.syncRecentEntriesAfterRenameOrMove(
      result.workspace_id,
      result.item_kind,
      result.source_path,
      result.destination_path,
    );
    await this.host.onItemsRenamedOrMoved?.(
      result.workspace_id,
      result.item_kind,
      result.source_path,
      result.destination_path,
    );
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    const postHookSession = this.host.getSession();
    if (
      !postHookSession ||
      postHookSession.status !== "authenticated" ||
      postHookSession.session_id !== initialSessionId
    ) {
      this.purgeUiState(true);
      this.host.requestRender();
      return;
    }
    if (!this.tree || this.tree.workspace_id !== result.workspace_id) {
      return;
    }
    await this.handleBrowseWorkspace(
      result.workspace_id,
      this.getActiveDeviceId(),
      undefined,
      {
        preserveFolderPath: true,
        nextFolderPath,
        suppressOpenToast: true,
      },
    );
  }

  public async handleMoveItem(
    item: HubListItem,
    destinationFolderPath: string,
  ): Promise<boolean> {
    if (this.host.isBusy()) {
      return false;
    }
    if (!this.tree) {
      return false;
    }
    if (
      this.tree.access_mode !== "editable" ||
      item.permissionReason === "capability_view_only"
    ) {
      this.notifyToast(
        "This workspace is view only. Moving items requires edit access.",
        "warning",
      );
      return false;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }

    const workspaceId = this.tree.workspace_id;
    const workspaceName = this.tree.display_name;
    const deviceId = this.getActiveDeviceId();
    const itemKind: WorkspaceItemKind = item.kind;
    const sourcePath = normalizeFolderPath(item.virtualPath);
    const normalizedDest = normalizeFolderPath(destinationFolderPath);
    const hierarchy = collectFolderHierarchy(this.tree);
    if (!hasFolderNodeInHierarchy(hierarchy, normalizedDest)) {
      this.notifyToast("Choose an existing destination folder.", "warning");
      return false;
    }
    const destinationCheck = classifyMoveDestination(
      { kind: itemKind, virtualPath: sourcePath },
      normalizedDest,
    );
    if (!destinationCheck.allowed) {
      this.notifyToast("Choose a different destination folder.", "warning");
      return false;
    }
    let moved: MoveWorkspaceItemResponseDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchMove = () =>
        moveWorkspaceItem({
          workspace_id: workspaceId,
          item_kind: itemKind,
          source_path: sourcePath,
          destination_folder_path: normalizedDest,
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        moved = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `move ‘${item.name}’`,
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchMove,
            )
          : await dispatchMove();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });

    const movedResult = moved as MoveWorkspaceItemResponseDto | null;
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!movedResult) {
      return false;
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }
    const targetLabel =
      normalizedDest === "/" ? workspaceName || "Workspace" : normalizedDest;
    this.notifyToast(`Moved ‘${item.name}’ to ${targetLabel}.`, "success");
    await this.handleMoveCompleted(movedResult);
    return true;
  }

  public async handleDeleteItem(
    item: HubListItem,
    options?: { recursive?: boolean },
  ): Promise<boolean> {
    if (this.host.isBusy()) {
      return false;
    }
    if (!this.tree) {
      return false;
    }
    if (
      this.tree.access_mode !== "editable" ||
      item.permissionReason === "capability_view_only"
    ) {
      this.notifyToast(
        "This workspace is view only. Deleting items requires edit access.",
        "warning",
      );
      return false;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }

    const workspaceId = this.tree.workspace_id;
    const deviceId = this.getActiveDeviceId();
    const itemKind: WorkspaceItemKind = item.kind;
    const targetPath = normalizeFolderPath(item.virtualPath);
    const recursive = Boolean(options?.recursive);
    let deleted: DeleteWorkspaceItemResponseDto | null = null;
    let folderNotEmptyErr: IpcErrorDto | null = null;
    let initialSessionId: string | undefined;

    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      initialSessionId = sess.session_id;
      const pinnedSessionId = initialSessionId;
      const dispatchDelete = () =>
        deleteWorkspaceItem({
          workspace_id: workspaceId,
          item_kind: itemKind,
          target_path: targetPath,
          ...(recursive ? { recursive: true } : {}),
          device_id: deviceId,
          expected_session_id: pinnedSessionId,
        });
      try {
        deleted = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `delete ‘${item.name}’`,
                requiresVault: true,
                requiresStepUp: true,
                deviceId,
              },
              dispatchDelete,
            )
          : await dispatchDelete();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        if (!recursive && itemKind === "folder" && isFolderNotEmptyError(err)) {
          folderNotEmptyErr = parseIpcError(err);
          return;
        }
        throw err;
      }
    });

    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postSession = this.host.getSession();
      if (
        !postSession ||
        postSession.status !== "authenticated" ||
        postSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }

    const notEmpty = folderNotEmptyErr as IpcErrorDto | null;
    if (notEmpty) {
      const childFileCount = notEmpty.child_file_count ?? 0;
      const childFolderCount = notEmpty.child_folder_count ?? 0;
      const restrictedFileCount = notEmpty.restricted_file_count ?? 0;
      const total = Math.max(
        notEmpty.child_count ?? 0,
        childFileCount + childFolderCount,
      );
      const restrictedSuffix =
        restrictedFileCount > 0
          ? ` Includes ${restrictedFileCount} shared ${restrictedFileCount === 1 ? "file" : "files"} with individual access permissions that will also be permanently deleted.`
          : "";
      if (this.host.openContextualModal) {
        this.host.openContextualModal({
          kind: "delete_confirm",
          itemName: item.name,
          itemKind: "folder",
          childFileCount,
          childFolderCount,
          restrictedFileCount,
          warningText:
            childFileCount === 0 && childFolderCount === 0
              ? total > 0
                ? `This folder contains ${total} ${total === 1 ? "item" : "items"}. Deleting it will permanently remove everything inside.${restrictedSuffix}`
                : `This folder is not empty. Deleting it will permanently remove the folder and everything inside.${restrictedSuffix}`
              : undefined,
          confirmLabel: "Delete Folder & Contents",
          onConfirm: async () => {
            if (
              this.host.isBusy() ||
              !this.tree ||
              this.tree.workspace_id !== workspaceId ||
              this.tree.access_mode !== "editable"
            ) {
              return;
            }
            await this.handleDeleteItem(item, { recursive: true });
          },
        });
      } else {
        this.notifyToast(
          `This folder is not empty. Confirm recursive deletion to remove everything inside.${restrictedSuffix}`,
          "warning",
        );
      }
      return false;
    }

    const deletedResult = deleted as DeleteWorkspaceItemResponseDto | null;
    if (!deletedResult) {
      return false;
    }

    this.pruneRecentEntriesAfterDelete(
      workspaceId,
      deletedResult.item_kind,
      deletedResult.deleted_path,
    );
    await this.host.onItemsDeleted?.(
      workspaceId,
      deletedResult.deleted_path,
      deletedResult.item_kind,
    );

    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }
    if (initialSessionId !== undefined) {
      const postHookSession = this.host.getSession();
      if (
        !postHookSession ||
        postHookSession.status !== "authenticated" ||
        postHookSession.session_id !== initialSessionId
      ) {
        this.purgeUiState(true);
        this.host.requestRender();
        return false;
      }
    }
    if (!this.tree || this.tree.workspace_id !== workspaceId) {
      return false;
    }

    const normalizedCurrent = normalizeFolderPath(this.currentFolderPath);
    const deletedNorm = normalizeFolderPath(deletedResult.deleted_path);
    const nextFolderPath =
      normalizedCurrent === deletedNorm ||
      (deletedResult.item_kind === "folder" &&
        normalizedCurrent.startsWith(`${deletedNorm}/`))
        ? extractParentFolder(deletedNorm)
        : normalizedCurrent;

    if (deletedResult.item_kind === "folder") {
      const childRemoved =
        deletedResult.deleted_file_count +
        Math.max(0, deletedResult.deleted_folder_count - 1);
      this.notifyToast(
        childRemoved > 0
          ? `Deleted ‘${item.name}’ and ${childRemoved} ${childRemoved === 1 ? "item" : "items"}.`
          : `Deleted folder ‘${item.name}’.`,
        "success",
      );
    } else {
      this.notifyToast(`Deleted ‘${item.name}’.`, "success");
    }

    await this.handleBrowseWorkspace(workspaceId, deviceId, undefined, {
      preserveFolderPath: true,
      nextFolderPath,
      suppressOpenToast: true,
    });
    return true;
  }

  private async handleCreateWikiPage(
    workspaceId: string,
    virtualPath: string,
    initialContent: string,
    successToast = "Wiki page created",
    openAfterCreate = true,
  ): Promise<void> {
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    let created: Awaited<ReturnType<typeof wikiCreatePage>> | null = null;
    await this.host.runAction(async () => {
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const sess = this.host.getSession();
      if (!sess || sess.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      const dispatchCreate = () =>
        wikiCreatePage({
          workspace_id: workspaceId,
          virtual_path: virtualPath,
          initial_content: initialContent,
          device_id: this.getActiveDeviceId(),
          expected_session_id: sess.session_id,
        });
      try {
        created = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: `create ‘${virtualPath.split("/").filter(Boolean).pop() ?? virtualPath}’`,
                requiresVault: true,
              },
              dispatchCreate,
            )
          : await dispatchCreate();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        throw err;
      }
    });
    if (!created) {
      return;
    }
    const createdPage = created as Awaited<ReturnType<typeof wikiCreatePage>>;
    const filename =
      createdPage.virtual_path.split("/").filter(Boolean).pop() ?? "Page.md";
    this.notifyToast(successToast, "success");
    const reloaded = await this.handleBrowseWorkspace(
      workspaceId,
      this.getActiveDeviceId(),
    );
    if (!reloaded || !openAfterCreate) {
      return;
    }
    await this.host.onOpenDocument(
      workspaceId,
      createdPage.resource_id,
      this.getActiveDeviceId(),
      undefined,
      {
        effectivePermission: "edit",
        filename,
      },
    );
  }

  private renderOpenWorkspaceCard(sess: SessionStateDto): HTMLElement {
    const card = el("div", "hub-unlock-card");
    card.appendChild(createNavIcon("my_files", "hub-unlock-icon"));
    card.appendChild(el("h2", "hub-unlock-title", "Open a workspace"));
    card.appendChild(
      el(
        "p",
        "hub-unlock-subtitle",
        "Choose a workspace to browse and edit your encrypted files.",
      ),
    );

    const form = el("form", "form-stack hub-unlock-form");
    const hasDiscovered = this.discovered.length > 0;
    const firstDiscovered = this.discovered[0];
    const trimmedSelection = this.workspaceIdInput.trim();
    const matchesDiscovered = this.discovered.some(
      (ws) => ws.workspace_id === trimmedSelection,
    );
    const selectedDropdownId = matchesDiscovered
      ? trimmedSelection
      : (firstDiscovered?.workspace_id ?? "");
    const effectiveManualValue = this.manualWorkspaceIdInput;
    if (
      hasDiscovered &&
      !effectiveManualValue.trim() &&
      !matchesDiscovered &&
      selectedDropdownId
    ) {
      this.workspaceIdInput = selectedDropdownId;
    }

    let select: HTMLSelectElement | null = null;
    if (hasDiscovered) {
      const selectField = el("label", "field");
      selectField.appendChild(el("span", "field-label", "Workspace"));
      const selectEl = el("select", "field-input");
      selectEl.name = "discovered_workspace";
      for (const ws of this.discovered) {
        const opt = el(
          "option",
          undefined,
          formatWorkspaceShortLabel(ws.workspace_id),
        );
        opt.value = ws.workspace_id;
        if (ws.workspace_id === selectedDropdownId) {
          opt.selected = true;
        }
        selectEl.appendChild(opt);
      }
      selectEl.value = selectedDropdownId;
      select = selectEl;
      selectField.appendChild(selectEl);
      form.appendChild(selectField);
    }

    const wsWrap = el("label", "field");
    wsWrap.appendChild(
      el(
        "span",
        "field-label",
        hasDiscovered
          ? "Enter a different workspace ID (optional)"
          : "Workspace ID",
      ),
    );
    const wsInput = el("input", "field-input mono");
    wsInput.type = "text";
    wsInput.name = "workspace_id";
    wsInput.placeholder = "ws_...";
    wsInput.autocomplete = "off";
    wsInput.value = hasDiscovered ? effectiveManualValue : this.workspaceIdInput;
    wsInput.addEventListener("input", () => {
      this.manualWorkspaceIdInput = wsInput.value;
      if (select) {
        this.workspaceIdInput = wsInput.value.trim() || select.value;
      } else {
        this.workspaceIdInput = wsInput.value;
      }
    });
    wsWrap.appendChild(wsInput);

    if (select) {
      const activeSelect = select;
      activeSelect.addEventListener("change", () => {
        this.workspaceIdInput = activeSelect.value;
        this.manualWorkspaceIdInput = "";
        wsInput.value = "";
      });
    } else {
      form.appendChild(wsWrap);
    }

    // Optional manual workspace ID and device override tucked away in Advanced options
    const advanced = el("details", "hub-advanced-disclosure");
    if (hasDiscovered && effectiveManualValue.trim().length > 0) {
      advanced.open = true;
    }
    advanced.appendChild(el("summary", undefined, "Advanced options"));
    const advancedBody = el("div", "form-stack");
    if (hasDiscovered) {
      advancedBody.appendChild(wsWrap);
    }
    const devWrap = el("label", "field");
    devWrap.appendChild(el("span", "field-label", "Device override (optional)"));
    const devInput = el("input", "field-input mono");
    devInput.type = "text";
    devInput.name = "device_id";
    devInput.placeholder = sess.active_device_id
      ? "Using enrolled device"
      : "Default device";
    devInput.autocomplete = "off";
    devInput.value = this.deviceIdInput;
    devInput.addEventListener("input", () => {
      this.deviceIdInput = devInput.value;
    });
    devWrap.appendChild(devInput);
    advancedBody.appendChild(devWrap);
    advanced.appendChild(advancedBody);
    form.appendChild(advanced);

    const btnRow = el("div", "hub-unlock-actions");
    const openBtn = el("button", "btn btn-primary", "Open Workspace");
    openBtn.type = "submit";
    openBtn.disabled = this.host.isBusy();
    btnRow.appendChild(openBtn);

    const refreshBtn = el("button", "btn btn-secondary", "Refresh");
    refreshBtn.type = "button";
    refreshBtn.disabled = this.host.isBusy();
    refreshBtn.addEventListener("click", () => {
      void this.host.runAction(async () => {
        await this.refreshDiscoveredWorkspaces();
        this.notifyToast(
          `Found ${this.discovered.length} available workspace${this.discovered.length === 1 ? "" : "s"}.`,
          "info",
        );
      });
    });
    btnRow.appendChild(refreshBtn);
    form.appendChild(btnRow);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const manualId = wsInput.value.trim();
      const selectedId = select ? select.value.trim() : "";
      const workspaceId = manualId || selectedId;
      const deviceId = devInput.value.trim();
      this.manualWorkspaceIdInput = manualId;
      this.workspaceIdInput = workspaceId;
      this.deviceIdInput = deviceId;
      void this.handleBrowseWorkspace(workspaceId, deviceId || undefined);
    });

    card.appendChild(form);
    return card;
  }

  private populateConflictHost(host: HTMLElement): void {
    host.replaceChildren();
    const conflictEntries = Object.entries(
      this.syncSnapshot.active_conflicts ?? {},
    );
    if (conflictEntries.length === 0) {
      return;
    }
    const banner = el("div", "wb-conflict-banner");
    const header = el("div", "wb-conflict-header");
    header.appendChild(
      el(
        "p",
        "wb-conflict-title",
        `Sync conflict in ${conflictEntries.length} file${conflictEntries.length === 1 ? "" : "s"}`,
      ),
    );
    const viewBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      this.conflictsOnly ? "Show all files" : "View conflicts",
    );
    viewBtn.type = "button";
    viewBtn.addEventListener("click", () => {
      this.setConflictsOnly(!this.conflictsOnly);
      this.updateConflictBannerDom();
    });
    header.appendChild(viewBtn);
    banner.appendChild(header);

    const list = el("ul", "wb-conflict-list");
    for (const [blobId, detail] of conflictEntries) {
      const displayName = resolveConflictDisplayName(blobId, this.tree);
      const parts = [displayName];
      if (detail.local_version) {
        parts.push(`local ${detail.local_version}`);
      }
      if (detail.remote_version) {
        parts.push(`remote ${detail.remote_version}`);
      }
      list.appendChild(el("li", undefined, parts.join(" · ")));
    }
    banner.appendChild(list);
    host.appendChild(banner);
  }

  private getCurrentHubItems(
    tree: WorkspaceTreeDto,
    sess: SessionStateDto,
  ): HubListItem[] {
    return filterWorkspaceHubItems(tree, {
      navSection: this.navSection,
      currentFolderPath: this.currentFolderPath,
      searchQuery: this.searchQuery,
      conflictsOnly: this.conflictsOnly,
      openDocs: sess.open_document_sessions,
      recentEntries: this.recentEntries,
      syncSnapshot: this.syncSnapshot,
    });
  }

  private populateFilesPane(
    pane: HTMLElement,
    tree: WorkspaceTreeDto,
    sess: SessionStateDto,
  ): void {
    pane.replaceChildren();
    const items = this.getCurrentHubItems(tree, sess);

    if (items.length === 0) {
      pane.appendChild(this.renderEmptyState(tree));
      return;
    }

    if (this.viewMode === "grid") {
      pane.appendChild(this.renderGridView(items, tree));
    } else {
      pane.appendChild(this.renderListView(items, tree));
    }
  }

  private renderEmptyState(tree: WorkspaceTreeDto): HTMLElement {
    const empty = el("div", "hub-empty-state");
    const hasSearch = this.searchQuery.trim().length > 0;
    let title = "No files yet";
    let body = "Documents synced into this workspace will appear here.";

    if (hasSearch) {
      title = "No matching files";
      body = `No files or Wiki pages match "${this.searchQuery.trim()}".`;
    } else if (this.conflictsOnly) {
      title = "No sync conflicts";
      body = "All files in this workspace are up to date.";
    } else if (this.navSection === "recent") {
      title = "No recent files";
      body = "Files you open in this session will appear here.";
    } else if (this.navSection === "wiki") {
      title = "No Wiki pages yet";
      body = "Create an encrypted Markdown Wiki page to get started.";
    } else if (this.navSection === "shared") {
      title = "Nothing shared with you here";
      body = "Read-only shared files in this workspace will appear here.";
    } else if (
      this.navSection === "my_files" &&
      normalizeFolderPath(this.currentFolderPath) !== "/"
    ) {
      title = "Empty folder";
      body =
        tree.access_mode === "editable"
          ? "This folder is empty. Upload files or use + New to add folders and documents here."
          : "This folder is empty.";
    }

    empty.appendChild(el("p", "hub-empty-title", title));
    empty.appendChild(el("p", "hub-empty-body", body));

    if (
      !hasSearch &&
      this.navSection === "wiki" &&
      tree.access_mode === "editable"
    ) {
      const btn = el("button", "btn btn-primary btn-sm", "New Wiki Page");
      btn.type = "button";
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.openNewWikiPageModal(tree);
      });
      empty.appendChild(btn);
    }

    return empty;
  }

  private renderListView(
    items: HubListItem[],
    tree: WorkspaceTreeDto,
  ): HTMLElement {
    const table = el("table", "hub-file-table");
    const thead = el("thead");
    const headRow = el("tr");
    headRow.appendChild(el("th", "hub-col-name", "Name"));
    headRow.appendChild(el("th", "hub-col-modified", "Modified"));
    headRow.appendChild(el("th", "hub-col-size", "Size"));
    headRow.appendChild(el("th", "hub-col-access", "Access"));
    headRow.appendChild(el("th", "hub-col-actions", ""));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item) {
        continue;
      }
      const isSelected = this.selectedItemKey === item.key;
      const isMenuOpen = this.openContextMenuKey === item.key;
      const isNearBottom = items.length >= 4 && i >= items.length - 2;
      const rowClasses = ["hub-file-row"];
      if (isSelected) {
        rowClasses.push("is-selected");
      }
      if (isMenuOpen) {
        rowClasses.push("hub-row-menu-open");
      }

      const tr = el("tr", rowClasses.join(" "));
      tr.setAttribute("data-item-key", item.key);
      tr.setAttribute("data-item-kind", item.kind);

      tr.addEventListener("click", () => {
        this.selectedItemKey = item.key;
        const hadContextMenu = this.openContextMenuKey !== null;
        if (hadContextMenu) {
          this.openContextMenuKey = null;
          this.updateFilesPaneDom();
        } else {
          this.syncSelectedItemClasses();
        }
        this.updateDetailsDrawerDom();
      });

      tr.addEventListener("dblclick", () => {
        this.triggerPrimaryItemAction(item, tree);
      });

      tr.addEventListener("contextmenu", (event) => {
        event.preventDefault();
        this.selectedItemKey = item.key;
        this.openContextMenuKey = item.key;
        this.newMenuOpen = false;
        this.updateNewMenuDom();
        this.updateFilesPaneDom();
        this.updateDetailsDrawerDom();
      });

      // Name cell
      const nameTd = el("td", "hub-cell-name");
      const nameWrap = el("div", "hub-name-wrap");
      nameWrap.appendChild(createFileTypeIcon(item.iconKind, "veil-file-icon-md"));
      const nameTextWrap = el("div", "hub-name-text");
      const nameBtn = el("button", "hub-item-name-btn", item.name);
      nameBtn.type = "button";
      nameBtn.title = item.virtualPath;
      nameBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.selectedItemKey = item.key;
        const hadContextMenu = this.openContextMenuKey !== null;
        if (hadContextMenu) {
          this.openContextMenuKey = null;
          this.updateFilesPaneDom();
        } else {
          this.syncSelectedItemClasses();
        }
        this.updateDetailsDrawerDom();
        this.triggerPrimaryItemAction(item, tree);
      });
      nameBtn.addEventListener("dblclick", (event) => {
        event.stopPropagation();
      });
      nameTextWrap.appendChild(nameBtn);
      if (this.searchQuery.trim().length > 0 || this.navSection !== "my_files") {
        nameTextWrap.appendChild(
          el("span", "hub-item-subpath", item.folderPath),
        );
      }
      nameWrap.appendChild(nameTextWrap);
      if (item.isOpen) {
        nameWrap.appendChild(el("span", "hub-open-pill", "Open"));
      }
      if (item.hasConflict) {
        nameWrap.appendChild(el("span", "hub-conflict-pill", "Conflict"));
      }
      const activeLease =
        item.kind === "file" && item.resourceId
          ? this.editLeasesByResource.get(item.resourceId)
          : undefined;
      if (activeLease && !activeLease.is_self && item.resourceId) {
        const holder = this.formatHubEditLeaseHolder(activeLease);
        const leasePill = el(
          "span",
          "hub-lease-pill",
          `Being edited by ${holder}`,
        );
        leasePill.setAttribute("data-hub-edit-lease-pill", item.resourceId);
        leasePill.setAttribute("data-lease-holder", activeLease.holder_user_id);
        leasePill.title = `Being edited by ${holder}`;
        nameWrap.appendChild(leasePill);
      }
      nameTd.appendChild(nameWrap);
      tr.appendChild(nameTd);

      // Modified cell
      tr.appendChild(el("td", "hub-cell-modified", item.modifiedText));

      // Size cell
      tr.appendChild(el("td", "hub-cell-size", item.sizeText));

      // Access cell
      const accessTd = el("td", "hub-cell-access");
      const accessPill = el(
        "span",
        item.effectivePermission === "edit"
          ? "hub-access-pill hub-access-editable"
          : "hub-access-pill hub-access-view-only",
        item.accessLabel,
      );
      accessPill.title = item.accessTooltip;
      accessTd.appendChild(accessPill);
      tr.appendChild(accessTd);

      // Hover quick actions + CSP-safe row-anchored context menu
      const actionsTd = el("td", "hub-cell-actions");
      const actionsWrap = el("div", "hub-row-actions");

      const focusOnReopen = Boolean(this.host.onFocusOpenDocument);
      const primaryBtn = el(
        "button",
        item.isOpen && !focusOnReopen
          ? "btn btn-danger btn-sm"
          : "btn btn-secondary btn-sm",
        item.kind === "folder"
          ? "Open"
          : item.isOpen
            ? focusOnReopen
              ? "Switch to Tab"
              : "Close"
            : "Open",
      );
      primaryBtn.type = "button";
      primaryBtn.disabled = this.host.isBusy();
      primaryBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.triggerPrimaryItemAction(item, tree);
      });
      actionsWrap.appendChild(primaryBtn);

      const moreBtn = el("button", "hub-icon-btn hub-more-btn");
      moreBtn.type = "button";
      moreBtn.setAttribute("aria-label", `More actions for ${item.name}`);
      moreBtn.setAttribute("aria-haspopup", "menu");
      moreBtn.setAttribute("aria-expanded", String(isMenuOpen));
      moreBtn.appendChild(createNavIcon("more", "hub-btn-icon"));
      moreBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.selectedItemKey = item.key;
        this.openContextMenuKey = isMenuOpen ? null : item.key;
        this.newMenuOpen = false;
        this.updateNewMenuDom();
        this.updateFilesPaneDom();
        this.updateDetailsDrawerDom();
      });
      actionsWrap.appendChild(moreBtn);

      if (isMenuOpen) {
        actionsWrap.appendChild(
          this.renderRowContextMenu(item, tree, isNearBottom),
        );
      }

      actionsTd.appendChild(actionsWrap);
      tr.appendChild(actionsTd);

      tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    return table;
  }

  private renderGridView(
    items: HubListItem[],
    tree: WorkspaceTreeDto,
  ): HTMLElement {
    const grid = el("div", "hub-file-grid");
    for (const item of items) {
      const isSelected = this.selectedItemKey === item.key;
      const isMenuOpen = this.openContextMenuKey === item.key;
      const cardClasses = ["hub-grid-card"];
      if (isSelected) {
        cardClasses.push("is-selected");
      }
      if (isMenuOpen) {
        cardClasses.push("hub-row-menu-open");
      }

      const card = el("div", cardClasses.join(" "));
      card.setAttribute("data-item-key", item.key);
      card.setAttribute("data-item-kind", item.kind);

      card.addEventListener("click", () => {
        this.selectedItemKey = item.key;
        const hadContextMenu = this.openContextMenuKey !== null;
        if (hadContextMenu) {
          this.openContextMenuKey = null;
          this.updateFilesPaneDom();
        } else {
          this.syncSelectedItemClasses();
        }
        this.updateDetailsDrawerDom();
      });

      card.addEventListener("dblclick", () => {
        this.triggerPrimaryItemAction(item, tree);
      });

      card.addEventListener("contextmenu", (event) => {
        event.preventDefault();
        this.selectedItemKey = item.key;
        this.openContextMenuKey = item.key;
        this.newMenuOpen = false;
        this.updateNewMenuDom();
        this.updateFilesPaneDom();
        this.updateDetailsDrawerDom();
      });

      const topRow = el("div", "hub-grid-card-top");
      topRow.appendChild(createFileTypeIcon(item.iconKind, "veil-file-icon-lg"));

      const menuAnchor = el("div", "hub-row-actions hub-grid-actions");
      const moreBtn = el("button", "hub-icon-btn hub-more-btn");
      moreBtn.type = "button";
      moreBtn.setAttribute("aria-label", `More actions for ${item.name}`);
      moreBtn.setAttribute("aria-haspopup", "menu");
      moreBtn.setAttribute("aria-expanded", String(isMenuOpen));
      moreBtn.appendChild(createNavIcon("more", "hub-btn-icon"));
      moreBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.selectedItemKey = item.key;
        this.openContextMenuKey = isMenuOpen ? null : item.key;
        this.newMenuOpen = false;
        this.updateNewMenuDom();
        this.updateFilesPaneDom();
        this.updateDetailsDrawerDom();
      });
      menuAnchor.appendChild(moreBtn);
      if (isMenuOpen) {
        menuAnchor.appendChild(this.renderRowContextMenu(item, tree, false));
      }
      topRow.appendChild(menuAnchor);
      card.appendChild(topRow);

      const titleEl = el("button", "hub-grid-card-name", item.name);
      titleEl.type = "button";
      titleEl.title = item.virtualPath;
      titleEl.addEventListener("click", (event) => {
        event.stopPropagation();
        this.selectedItemKey = item.key;
        const hadContextMenu = this.openContextMenuKey !== null;
        if (hadContextMenu) {
          this.openContextMenuKey = null;
          this.updateFilesPaneDom();
        } else {
          this.syncSelectedItemClasses();
        }
        this.updateDetailsDrawerDom();
        this.triggerPrimaryItemAction(item, tree);
      });
      titleEl.addEventListener("dblclick", (event) => {
        event.stopPropagation();
      });
      card.appendChild(titleEl);

      const metaRow = el("div", "hub-grid-card-meta");
      metaRow.appendChild(el("span", undefined, item.sizeText));
      const accessPill = el(
        "span",
        item.effectivePermission === "edit"
          ? "hub-access-pill hub-access-editable"
          : "hub-access-pill hub-access-view-only",
        item.accessLabel,
      );
      accessPill.title = item.accessTooltip;
      metaRow.appendChild(accessPill);
      card.appendChild(metaRow);

      const gridLease =
        item.kind === "file" && item.resourceId
          ? this.editLeasesByResource.get(item.resourceId)
          : undefined;
      if (gridLease && !gridLease.is_self && item.resourceId) {
        const holder = this.formatHubEditLeaseHolder(gridLease);
        const leaseRow = el("div", "hub-grid-card-lease");
        const leasePill = el(
          "span",
          "hub-lease-pill",
          `Being edited by ${holder}`,
        );
        leasePill.setAttribute("data-hub-edit-lease-pill", item.resourceId);
        leasePill.setAttribute("data-lease-holder", gridLease.holder_user_id);
        leasePill.title = `Being edited by ${holder}`;
        leaseRow.appendChild(leasePill);
        card.appendChild(leaseRow);
      }

      grid.appendChild(card);
    }
    return grid;
  }

  private renderRowContextMenu(
    item: HubListItem,
    tree: WorkspaceTreeDto,
    openUpward: boolean,
  ): HTMLElement {
    const menu = el(
      "div",
      openUpward ? "hub-context-menu hub-row-menu-up" : "hub-context-menu",
    );
    menu.setAttribute("role", "menu");

    const addItem = (
      id: string,
      label: string,
      onClick: () => void,
      disabled = false,
      danger = false,
    ) => {
      const btn = el(
        "button",
        danger ? "hub-menu-item hub-menu-item-danger" : "hub-menu-item",
        label,
      );
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.setAttribute("data-context-action", id);
      btn.disabled = disabled || this.host.isBusy();
      btn.addEventListener("click", (event) => {
        if (btn.disabled) {
          return;
        }
        event.stopPropagation();
        this.openContextMenuKey = null;
        this.updateFilesPaneDom();
        onClick();
      });
      menu.appendChild(btn);
    };

    const focusOnReopen = Boolean(this.host.onFocusOpenDocument);
    const primaryLabel =
      item.kind === "folder"
        ? "Open folder"
        : item.isOpen
          ? focusOnReopen
            ? "Switch to Tab"
            : "Close"
          : "Open";
    addItem("open", primaryLabel, () => {
      this.triggerPrimaryItemAction(item, tree);
    });

    if (item.kind === "file" && this.host.onOpenDocumentToSide && item.resourceId) {
      const resourceId = item.resourceId;
      addItem("open-to-side", "Open to the side", () => {
        if (this.host.isDisplayProtectionBlocked?.()) {
          this.purgeUiState(false);
          this.host.requestRender();
          return;
        }
        void this.host.onOpenDocumentToSide?.(
          tree.workspace_id,
          resourceId,
          this.deviceIdInput.trim() || undefined,
          {
            effectivePermission: item.effectivePermission,
            filename: item.name,
            openDocumentSessionId: item.openDoc?.document_session_id,
          },
        );
      });
    }

    if (item.kind === "file" && item.isOpen && item.openDoc && focusOnReopen) {
      const openDocId = item.openDoc.document_session_id;
      addItem(
        "close-tab",
        "Close Tab",
        () => {
          void this.host.onCloseDocument(openDocId);
        },
        false,
        true,
      );
    }

    addItem("details", "Details", () => {
      this.selectedItemKey = item.key;
      this.setDetailsOpen(true);
    });

    if (item.kind === "file" && item.resourceId && this.host.onShareDocument) {
      const resourceId = item.resourceId;
      addItem("share", "Share…", () => {
        if (this.host.isDisplayProtectionBlocked?.()) {
          this.purgeUiState(false);
          this.host.requestRender();
          return;
        }
        void this.host.onShareDocument?.({
          workspaceId: tree.workspace_id,
          resourceId,
          filename: item.name,
          deviceId: this.deviceIdInput.trim() || undefined,
        });
      });
    }

    const isReadOnly =
      tree.access_mode !== "editable" ||
      item.permissionReason === "capability_view_only";
    addItem(
      "rename",
      "Rename",
      () => {
        if (this.host.openContextualModal) {
          const expectedWorkspaceId = tree.workspace_id;
          this.host.openContextualModal({
            kind: "rename",
            itemName: item.name,
            onConfirm: async (newName) => {
              if (
                this.host.isBusy() ||
                !this.tree ||
                this.tree.workspace_id !== expectedWorkspaceId ||
                this.tree.access_mode !== "editable"
              ) {
                return;
              }
              if (this.host.onRenameItem) {
                await this.host.onRenameItem(item, newName);
              } else {
                await this.handleRenameItem(item, newName);
              }
            },
          });
        }
      },
      isReadOnly,
    );

    addItem(
      "move",
      "Move",
      () => {
        if (this.host.isDisplayProtectionBlocked?.()) {
          this.purgeUiState(false);
          this.host.requestRender();
          return;
        }
        if (this.host.onOpenMoveModal) {
          void this.host.onOpenMoveModal(item, tree);
        }
      },
      isReadOnly,
    );

    addItem(
      "delete",
      "Delete",
      () => {
        if (this.host.openContextualModal) {
          const expectedWorkspaceId = tree.workspace_id;
          const counts =
            item.kind === "folder"
              ? countFolderSubtreeItems(tree, item.virtualPath)
              : { fileCount: 0, folderCount: 0, totalCount: 0 };
          const isNonEmptyFolder =
            item.kind === "folder" && counts.totalCount > 0;
          this.host.openContextualModal({
            kind: "delete_confirm",
            itemName: item.name,
            itemKind: item.kind === "folder" ? "folder" : "file",
            ...(isNonEmptyFolder
              ? {
                  childFileCount: counts.fileCount,
                  childFolderCount: counts.folderCount,
                  confirmLabel: "Delete Folder & Contents",
                }
              : {}),
            onConfirm: async () => {
              if (
                this.host.isBusy() ||
                !this.tree ||
                this.tree.workspace_id !== expectedWorkspaceId ||
                this.tree.access_mode !== "editable"
              ) {
                return;
              }
              if (this.host.onDeleteItem) {
                await this.host.onDeleteItem(item);
              } else {
                await this.handleDeleteItem(item, {
                  recursive: isNonEmptyFolder,
                });
              }
            },
          });
        }
      },
      isReadOnly,
      true,
    );

    return menu;
  }

  private triggerPrimaryItemAction(
    item: HubListItem,
    tree: WorkspaceTreeDto,
  ): void {
    if (item.kind === "folder") {
      this.navigateToFolder(item.virtualPath);
      return;
    }
    if (item.isOpen && item.openDoc) {
      if (this.host.onFocusOpenDocument) {
        this.host.onFocusOpenDocument(item.openDoc.document_session_id);
      } else {
        void this.host.onCloseDocument(item.openDoc.document_session_id);
      }
      return;
    }
    if (!item.resourceId) {
      this.notifyToast(
        `Cannot open ‘${item.name}’ because it has no indexed document identifier.`,
        "warning",
      );
      return;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    const resourceId = item.resourceId;
    const deviceId = this.deviceIdInput.trim();
    void this.openItemAndRecordRecent(item, tree, resourceId, deviceId);
  }

  private async openItemAndRecordRecent(
    item: HubListItem,
    tree: WorkspaceTreeDto,
    resourceId: string,
    deviceId: string,
    passphrase?: string,
  ): Promise<void> {
    try {
      const opened = await this.host.onOpenDocument(
        tree.workspace_id,
        resourceId,
        deviceId || undefined,
        passphrase,
        {
          effectivePermission: item.effectivePermission,
          filename: item.name,
        },
      );
      if (opened === false) {
        return;
      }
      if (
        this.host.isDisplayProtectionBlocked?.() ||
        this.tree?.workspace_id !== tree.workspace_id
      ) {
        return;
      }
      this.recordRecentOpen({
        workspaceId: tree.workspace_id,
        resourceId,
        virtualPath: item.virtualPath,
        name: item.name,
        openedAtMs: Date.now(),
      });
      if (this.navSection === "recent") {
        this.updateFilesPaneDom();
      }
    } catch {
      // Do not populate Recent if opening the document rejects or fails.
    }
  }

  private populateDetailsDrawerHost(
    host: HTMLElement,
    tree: WorkspaceTreeDto,
    sess: SessionStateDto,
  ): void {
    host.replaceChildren();
    if (!this.detailsOpen) {
      host.className = "hub-details-host hub-details-collapsed";
      return;
    }
    host.className = "hub-details-host";

    const drawer = el("aside", "hub-details-drawer");
    drawer.setAttribute("aria-label", "Item details");

    const head = el("div", "hub-details-head");
    head.appendChild(el("h3", "hub-details-title", "Details"));
    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close details panel");
    closeBtn.appendChild(createNavIcon("close", "hub-btn-icon"));
    closeBtn.addEventListener("click", () => {
      this.setDetailsOpen(false);
    });
    head.appendChild(closeBtn);
    drawer.appendChild(head);

    const items = this.getCurrentHubItems(tree, sess);
    const selected =
      items.find((item) => item.key === this.selectedItemKey) ?? null;

    if (!selected) {
      const hero = el("div", "hub-details-hero");
      hero.appendChild(createFileTypeIcon("folder", "veil-file-icon-xl"));
      hero.appendChild(el("p", "hub-details-filename", tree.display_name));
      const e2ePill = el("span", "hub-e2e-pill");
      e2ePill.appendChild(createNavIcon("shield", "hub-e2e-icon"));
      e2ePill.appendChild(el("span", undefined, "End-to-end encrypted"));
      hero.appendChild(e2ePill);
      drawer.appendChild(hero);
      drawer.appendChild(
        el(
          "p",
          "hub-details-hint",
          "Select a file or folder to view its details.",
        ),
      );
      host.appendChild(drawer);
      return;
    }

    const openDoc = selected.resourceId
      ? sess.open_document_sessions.find(
          (doc) =>
            doc.workspace_id === tree.workspace_id &&
            doc.resource_id === selected.resourceId,
        )
      : undefined;
    const model = buildDetailsInspectorModel(selected, tree, openDoc, sess);

    const activeLease =
      !model.isFolder && selected.resourceId
        ? this.editLeasesByResource.get(selected.resourceId)
        : undefined;

    const hero = el("div", "hub-details-hero");
    hero.appendChild(createFileTypeIcon(model.iconKind, "veil-file-icon-xl"));
    hero.appendChild(el("p", "hub-details-filename", model.name));
    const e2ePill = el("span", "hub-e2e-pill");
    e2ePill.appendChild(createNavIcon("shield", "hub-e2e-icon"));
    e2ePill.appendChild(el("span", undefined, "End-to-end encrypted"));
    hero.appendChild(e2ePill);
    if (activeLease && !activeLease.is_self) {
      const holder = this.formatHubEditLeaseHolder(activeLease);
      const leasePill = el(
        "span",
        "hub-lease-pill",
        `Being edited by ${holder}`,
      );
      leasePill.setAttribute("data-details-edit-lease-pill", "true");
      leasePill.setAttribute("data-lease-holder", activeLease.holder_user_id);
      leasePill.title = `Being edited by ${holder}`;
      hero.appendChild(leasePill);
    }
    drawer.appendChild(hero);

    const metaList = el("dl", "hub-details-meta");
    const rows: Array<[string, string, boolean?]> = [
      ["Size", model.sizeText],
      ["Last edited", model.lastEditedText],
      ["Version", model.versionText],
      ["Workspace", model.ownerWorkspaceText],
      ["Access", model.accessLabel],
      ["Location", model.virtualPath],
      ["Sync", model.syncLabel],
    ];
    if (activeLease) {
      rows.push([
        "Editing",
        activeLease.is_self
          ? "You (this device)"
          : `Being edited by ${this.formatHubEditLeaseHolder(activeLease)}`,
        true,
      ]);
    }
    for (const [k, v, isLeaseRow] of rows) {
      const row = el("div", "hub-details-row");
      if (isLeaseRow) {
        row.setAttribute("data-details-edit-lease", "true");
      }
      row.appendChild(el("dt", "hub-details-key", k));
      row.appendChild(el("dd", "hub-details-val", v));
      metaList.appendChild(row);
    }
    drawer.appendChild(metaList);

    const footerAction = el("div", "hub-details-actions");
    const actionBtn = el(
      "button",
      model.isOpen ? "btn btn-danger" : "btn btn-primary",
      model.isFolder ? "Open Folder" : model.isOpen ? "Close File" : "Open File",
    );
    actionBtn.type = "button";
    actionBtn.disabled = this.host.isBusy();
    actionBtn.addEventListener("click", () => {
      this.triggerPrimaryItemAction(selected, tree);
    });
    footerAction.appendChild(actionBtn);

    if (!model.isFolder && selected.resourceId && this.host.onShareDocument) {
      const resourceId = selected.resourceId;
      const shareBtn = el("button", "btn btn-secondary");
      shareBtn.type = "button";
      shareBtn.disabled = this.host.isBusy();
      shareBtn.setAttribute("data-details-action", "share");
      shareBtn.appendChild(createNavIcon("share", "veil-icon-sm"));
      shareBtn.appendChild(el("span", undefined, "Share…"));
      shareBtn.addEventListener("click", () => {
        if (this.host.isDisplayProtectionBlocked?.()) {
          this.purgeUiState(false);
          this.host.requestRender();
          return;
        }
        void this.host.onShareDocument?.({
          workspaceId: tree.workspace_id,
          resourceId,
          filename: selected.name,
          deviceId: this.deviceIdInput.trim() || undefined,
        });
      });
      footerAction.appendChild(shareBtn);
    }

    drawer.appendChild(footerAction);

    host.appendChild(drawer);
  }

  private updateBreadcrumbsDom(): void {
    if (this.breadcrumbsHostEl) {
      this.populateBreadcrumbsHost(this.breadcrumbsHostEl);
    }
  }

  private updateNewMenuDom(): void {
    if (this.newMenuHostEl) {
      this.populateNewMenuWrap(this.newMenuHostEl);
    }
  }

  private updateViewToggleDom(): void {
    if (this.listViewBtnEl) {
      this.listViewBtnEl.className =
        this.viewMode === "list"
          ? "hub-icon-btn hub-icon-btn-active"
          : "hub-icon-btn";
      this.listViewBtnEl.setAttribute(
        "aria-pressed",
        String(this.viewMode === "list"),
      );
    }
    if (this.gridViewBtnEl) {
      this.gridViewBtnEl.className =
        this.viewMode === "grid"
          ? "hub-icon-btn hub-icon-btn-active"
          : "hub-icon-btn";
      this.gridViewBtnEl.setAttribute(
        "aria-pressed",
        String(this.viewMode === "grid"),
      );
    }
  }

  private updateInfoToggleDom(): void {
    if (this.infoToggleBtnEl) {
      this.infoToggleBtnEl.className = this.detailsOpen
        ? "hub-icon-btn hub-info-toggle hub-icon-btn-active"
        : "hub-icon-btn hub-info-toggle";
      this.infoToggleBtnEl.setAttribute("aria-pressed", String(this.detailsOpen));
    }
  }

  private updateConflictBannerDom(): void {
    if (this.conflictHostEl) {
      this.populateConflictHost(this.conflictHostEl);
    }
  }

  private updateDraftRecoveryBannerDom(): void {
    if (!this.draftRecoveryHostEl) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      this.draftRecoveryHostEl.replaceChildren();
      return;
    }
    this.populateDraftRecoveryHost(this.draftRecoveryHostEl, sess);
  }

  private populateDraftRecoveryHost(
    host: HTMLElement,
    sess: SessionStateDto,
  ): void {
    host.replaceChildren();
    const activeWsId = this.tree?.workspace_id;
    if (
      !activeWsId ||
      this.host.isDisplayProtectionBlocked?.() ||
      this.draftNoticeDismissedWorkspaceId === activeWsId
    ) {
      return;
    }
    const openResourceIds = new Set(
      sess.open_document_sessions
        .filter((doc) => doc.workspace_id === activeWsId)
        .map((doc) => doc.resource_id),
    );
    const closedDrafts = this.recoverableDrafts.filter(
      (draft) =>
        draft.workspace_id === activeWsId &&
        !openResourceIds.has(draft.resource_id),
    );
    if (closedDrafts.length === 0) {
      return;
    }

    const isDraftBannerBusy = (): boolean =>
      this.host.isBusy() ||
      this.draftUnlockBusy ||
      this.draftActionBusyResourceId !== null;
    const busyAny = isDraftBannerBusy();

    const banner = el("div", "wb-draft-recovery-banner");
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-label", "Recoverable local drafts");
    banner.setAttribute("data-wb-draft-recovery-banner", "true");
    banner.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        if (isDraftBannerBusy()) {
          return;
        }
        this.draftNoticeDismissedWorkspaceId = activeWsId;
        this.updateDraftRecoveryBannerDom();
      }
    });

    const header = el("div", "wb-draft-recovery-header");
    const titleWrap = el("div", "wb-draft-recovery-title-wrap");
    titleWrap.appendChild(createNavIcon("info", "hub-alert-icon"));
    const count = closedDrafts.length;
    titleWrap.appendChild(
      el(
        "p",
        "wb-draft-recovery-title",
        `You have ${count} unsaved local ${count === 1 ? "draft" : "drafts"} available to recover`,
      ),
    );
    header.appendChild(titleWrap);

    const dismissBtn = el("button", "btn btn-ghost btn-sm", "Dismiss");
    dismissBtn.type = "button";
    dismissBtn.disabled = busyAny;
    dismissBtn.setAttribute("aria-label", "Dismiss draft recovery notice");
    dismissBtn.setAttribute("data-wb-draft-dismiss", "true");
    dismissBtn.addEventListener("click", () => {
      if (isDraftBannerBusy()) {
        return;
      }
      this.draftNoticeDismissedWorkspaceId = activeWsId;
      this.updateDraftRecoveryBannerDom();
    });
    header.appendChild(dismissBtn);
    banner.appendChild(header);

    const isDraftMetadataLocked = (
      draft: RecoverableDraftSummaryDto,
    ): boolean => Boolean(draft.metadata_locked || !sess.vault_unlocked);

    const anyLocked = closedDrafts.some((draft) => isDraftMetadataLocked(draft));
    if (anyLocked) {
      const lockedRow = el("div", "wb-draft-locked-row");
      lockedRow.setAttribute("data-wb-draft-metadata-locked", "true");
      lockedRow.appendChild(
        el("p", "wb-draft-locked-note", "Unlock Veil to view draft names"),
      );
      const unlockBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        this.draftUnlockBusy ? "Unlocking…" : "Unlock Veil",
      );
      unlockBtn.type = "button";
      unlockBtn.disabled = busyAny;
      unlockBtn.setAttribute("data-wb-draft-unlock", "true");
      unlockBtn.addEventListener("click", () => {
        void this.handleUnlockToViewDrafts(activeWsId);
      });
      lockedRow.appendChild(unlockBtn);
      banner.appendChild(lockedRow);
    }

    const list = el("ul", "wb-draft-recovery-list");
    for (const draft of closedDrafts) {
      const item = el("li", "wb-draft-recovery-item");
      item.setAttribute("data-wb-draft-resource-id", draft.resource_id);

      const meta = el("div", "wb-draft-recovery-meta");
      let displayName = "Saved local draft";
      if (!isDraftMetadataLocked(draft)) {
        const treeEntry = this.tree?.entries.find(
          (entry) => entry.resource_id === draft.resource_id,
        );
        displayName =
          draft.original_filename ||
          treeEntry?.name ||
          draft.virtual_path?.split("/").filter(Boolean).pop() ||
          "Untitled document";
      }
      meta.appendChild(el("span", "wb-draft-recovery-name", displayName));
      const savedTime = formatDraftSavedTime(draft.saved_at ?? draft.updated_at);
      meta.appendChild(
        el("span", "wb-draft-recovery-time", `Saved locally ${savedTime}`),
      );
      item.appendChild(meta);

      const actions = el("div", "wb-draft-recovery-actions");
      const recoverBtn = el(
        "button",
        "btn btn-primary btn-sm",
        this.draftActionBusyResourceId === draft.resource_id
          ? "Opening…"
          : "Open & Recover",
      );
      recoverBtn.type = "button";
      recoverBtn.disabled = busyAny;
      recoverBtn.setAttribute("data-wb-draft-recover", draft.resource_id);
      recoverBtn.addEventListener("click", () => {
        void this.handleRecoverHubDraft(draft);
      });
      actions.appendChild(recoverBtn);

      const discardBtn = el("button", "btn btn-ghost btn-sm", "Discard");
      discardBtn.type = "button";
      discardBtn.disabled = busyAny;
      discardBtn.setAttribute("data-wb-draft-discard", draft.resource_id);
      discardBtn.addEventListener("click", () => {
        void this.handleDiscardHubDraft(draft);
      });
      actions.appendChild(discardBtn);

      item.appendChild(actions);
      list.appendChild(item);
    }
    banner.appendChild(list);
    host.appendChild(banner);
  }

  private async fetchRecoverableDraftsForWorkspace(
    workspaceId: string,
    expectedSessionId: string | undefined,
  ): Promise<void> {
    const gen = ++this.draftRefreshGeneration;
    if (
      !this.tree ||
      this.tree.workspace_id !== workspaceId ||
      this.host.isDisplayProtectionBlocked?.()
    ) {
      return;
    }
    try {
      const response = await listRecoverableDrafts({
        workspace_id: workspaceId,
        device_id: this.getActiveDeviceId(),
        expected_session_id: expectedSessionId,
      });
      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        (expectedSessionId !== undefined &&
          currentSession.session_id !== expectedSessionId);
      if (
        gen !== this.draftRefreshGeneration ||
        this.tree?.workspace_id !== workspaceId
      ) {
        return;
      }
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }
      this.recoverableDrafts = response.drafts ?? [];
      this.updateDraftRecoveryBannerDom();
    } catch (err) {
      if (gen !== this.draftRefreshGeneration) {
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.recoverableDrafts = [];
        this.updateDraftRecoveryBannerDom();
        void this.host.refreshSnapshot().catch(() => undefined);
        return;
      }
      // Quietly degrade if local drafts cannot be listed (preserves Hub browse flow).
      this.recoverableDrafts = [];
      this.updateDraftRecoveryBannerDom();
    }
  }

  private formatHubEditLeaseHolder(entry: WorkspaceEditLeaseEntryDto): string {
    const sess = this.host.getSession();
    return formatEditLeaseHolderLabel(entry, {
      currentUserId: sess?.user_id,
      currentUsername: sess?.username,
    });
  }

  private async fetchWorkspaceEditLeasesForWorkspace(
    workspaceId: string,
    expectedSessionId: string | undefined,
  ): Promise<void> {
    const gen = ++this.editLeaseRefreshGeneration;
    if (
      !this.tree ||
      this.tree.workspace_id !== workspaceId ||
      this.host.isDisplayProtectionBlocked?.()
    ) {
      return;
    }
    try {
      const response = await listWorkspaceEditLeases({
        workspace_id: workspaceId,
        ...(expectedSessionId !== undefined
          ? { expected_session_id: expectedSessionId }
          : {}),
      });
      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        (expectedSessionId !== undefined &&
          currentSession.session_id !== expectedSessionId);
      if (
        gen !== this.editLeaseRefreshGeneration ||
        this.tree?.workspace_id !== workspaceId
      ) {
        return;
      }
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }
      const nextMap = new Map<string, WorkspaceEditLeaseEntryDto>();
      for (const entry of response.leases ?? []) {
        if (
          entry &&
          typeof entry.resource_id === "string" &&
          entry.resource_id.length > 0
        ) {
          nextMap.set(entry.resource_id, entry);
        }
      }
      this.editLeasesByResource = nextMap;
      this.updateFilesPaneDom();
      this.updateDetailsDrawerDom();
    } catch (err) {
      if (gen !== this.editLeaseRefreshGeneration) {
        return;
      }
      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        (expectedSessionId !== undefined &&
          currentSession.session_id !== expectedSessionId);
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.purgeUiState(true);
        void this.host.refreshSnapshot().catch(() => undefined);
        return;
      }
      if (this.tree?.workspace_id !== workspaceId) {
        return;
      }
      // Quietly degrade if workspace edit leases cannot be listed (never disrupts Hub browsing).
      this.editLeasesByResource.clear();
      this.updateFilesPaneDom();
      this.updateDetailsDrawerDom();
    }
  }

  private async handleUnlockToViewDrafts(workspaceId: string): Promise<void> {
    if (
      this.host.isBusy() ||
      this.draftUnlockBusy ||
      this.draftActionBusyResourceId !== null ||
      this.host.isDisplayProtectionBlocked?.() ||
      this.tree?.workspace_id !== workspaceId
    ) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    const expectedSessionId = sess.session_id;
    const gen = ++this.draftRefreshGeneration;
    const deviceId = this.getActiveDeviceId();
    this.draftUnlockBusy = true;
    this.updateDraftRecoveryBannerDom();
    try {
      const dispatchList = () =>
        listRecoverableDrafts({
          workspace_id: workspaceId,
          device_id: deviceId,
          expected_session_id: expectedSessionId,
        });
      const response = this.host.runWithJitAuth
        ? await this.host.runWithJitAuth(
            {
              actionContext: "view saved draft names",
              requiresVault: true,
              deviceId,
            },
            dispatchList,
          )
        : await dispatchList();
      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        (expectedSessionId !== undefined &&
          currentSession.session_id !== expectedSessionId);
      if (
        gen !== this.draftRefreshGeneration ||
        this.tree?.workspace_id !== workspaceId
      ) {
        return;
      }
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }
      this.recoverableDrafts = response.drafts ?? [];
      if (response.vault_unlocked === false) {
        await this.host.refreshSnapshot().catch(() => undefined);
      }
    } catch (err) {
      if (isJitAuthCancelledError(err)) {
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.purgeUiState(true);
        void this.host.refreshSnapshot().catch(() => undefined);
        return;
      }
      this.notifyToast(formatIpcError(err), "error");
    } finally {
      if (this.draftUnlockBusy) {
        this.draftUnlockBusy = false;
        this.updateDraftRecoveryBannerDom();
      }
    }
  }

  private async handleRecoverHubDraft(
    draft: RecoverableDraftSummaryDto,
  ): Promise<void> {
    if (
      this.host.isBusy() ||
      this.draftUnlockBusy ||
      this.draftActionBusyResourceId !== null ||
      this.host.isDisplayProtectionBlocked?.() ||
      this.tree?.workspace_id !== draft.workspace_id
    ) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    const expectedSessionId = sess.session_id;
    const gen = this.draftRefreshGeneration;
    this.draftActionBusyResourceId = draft.resource_id;
    this.updateDraftRecoveryBannerDom();
    try {
      let recovered = false;
      if (this.host.onRecoverDraft) {
        const result = await this.host.onRecoverDraft(draft);
        recovered = result !== false;
      } else {
        const result = await this.host.onOpenDocument(
          draft.workspace_id,
          draft.resource_id,
          this.getActiveDeviceId(),
          undefined,
          {
            effectivePermission: "edit",
            filename: draft.original_filename ?? "Document",
          },
        );
        recovered = result !== false;
      }
      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        (expectedSessionId !== undefined &&
          currentSession.session_id !== expectedSessionId);
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }
      if (
        gen === this.draftRefreshGeneration &&
        this.tree?.workspace_id === draft.workspace_id &&
        recovered
      ) {
        this.recoverableDrafts = this.recoverableDrafts.filter(
          (item) => item.resource_id !== draft.resource_id,
        );
      }
    } finally {
      if (this.draftActionBusyResourceId === draft.resource_id) {
        this.draftActionBusyResourceId = null;
      }
      this.updateDraftRecoveryBannerDom();
    }
  }

  private async handleDiscardHubDraft(
    draft: RecoverableDraftSummaryDto,
  ): Promise<void> {
    if (
      this.host.isBusy() ||
      this.draftUnlockBusy ||
      this.draftActionBusyResourceId !== null ||
      this.host.isDisplayProtectionBlocked?.() ||
      this.tree?.workspace_id !== draft.workspace_id
    ) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    const expectedSessionId = sess.session_id;
    const gen = this.draftRefreshGeneration;
    this.draftActionBusyResourceId = draft.resource_id;
    this.updateDraftRecoveryBannerDom();
    try {
      await this.host.runAction(async () => {
        try {
          await discardDocumentDraft({
            workspace_id: draft.workspace_id,
            resource_id: draft.resource_id,
            device_id: this.getActiveDeviceId(),
            expected_session_id: expectedSessionId,
          });
        } catch (err) {
          if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
            this.purgeUiState(true);
            await this.host.refreshSnapshot().catch(() => undefined);
            return;
          }
          throw err;
        }
        const currentSession = this.host.getSession();
        const sessionInvalid =
          !currentSession ||
          currentSession.status !== "authenticated" ||
          (expectedSessionId !== undefined &&
            currentSession.session_id !== expectedSessionId);
        if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
          this.purgeUiState(sessionInvalid);
          return;
        }
        if (
          gen === this.draftRefreshGeneration &&
          this.tree?.workspace_id === draft.workspace_id
        ) {
          this.recoverableDrafts = this.recoverableDrafts.filter(
            (item) => item.resource_id !== draft.resource_id,
          );
          this.notifyToast("Local draft discarded.", "info");
        }
      });
    } finally {
      if (this.draftActionBusyResourceId === draft.resource_id) {
        this.draftActionBusyResourceId = null;
      }
      this.updateDraftRecoveryBannerDom();
    }
  }

  private syncSelectedItemClasses(): void {
    if (!this.filesPaneEl) {
      return;
    }
    const visit = (node: HTMLElement): void => {
      const itemKey =
        typeof node.getAttribute === "function"
          ? node.getAttribute("data-item-key")
          : null;
      if (itemKey !== null) {
        const shouldSelect = this.selectedItemKey === itemKey;
        const classes = (node.className || "")
          .split(/\s+/)
          .filter((cls) => cls.length > 0 && cls !== "is-selected");
        if (shouldSelect) {
          classes.push("is-selected");
        }
        node.className = classes.join(" ");
        return;
      }
      const children = node.children;
      if (!children) {
        return;
      }
      for (let i = 0; i < children.length; i += 1) {
        const child = children[i];
        if (child) {
          visit(child as HTMLElement);
        }
      }
    };
    visit(this.filesPaneEl);
  }

  private updateFilesPaneDom(): void {
    if (!this.filesPaneEl || !this.tree) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    this.populateFilesPane(this.filesPaneEl, this.tree, sess);
  }

  private updateDetailsDrawerDom(): void {
    if (!this.detailsDrawerHostEl || !this.tree) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    this.populateDetailsDrawerHost(this.detailsDrawerHostEl, this.tree, sess);
  }

  private async handleSwitchAndPurge(
    targetWorkspaceId: string | undefined,
  ): Promise<void> {
    await this.host.runAction(async () => {
      this.purgeUiState(false);
      await this.host.onWorkspacePurge?.("workspace_switch");
      const res = await switchWorkspace({
        target_workspace_id: targetWorkspaceId,
      });
      this.purgeUiState(false);
      this.manualWorkspaceIdInput = "";
      this.workspaceIdInput =
        targetWorkspaceId ?? this.discovered[0]?.workspace_id ?? "";
      await this.host.refreshSnapshot();
      const closedNote =
        res.purged_document_sessions > 0
          ? ` Closed ${res.purged_document_sessions} open document${res.purged_document_sessions === 1 ? "" : "s"}.`
          : "";
      this.notifyToast(`Workspace closed.${closedNote}`, "info");
    });
  }

  private async handleBrowseWorkspace(
    workspaceId: string,
    deviceId: string | undefined,
    passphrase?: string,
    options?: {
      preserveFolderPath?: boolean;
      nextFolderPath?: string;
      suppressOpenToast?: boolean;
    },
  ): Promise<boolean> {
    const preSession = this.host.getSession();
    if (!preSession || preSession.status !== "authenticated") {
      return false;
    }
    if (!workspaceId.trim()) {
      this.notifyToast("Select or enter a workspace to open.", "warning");
      return false;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return false;
    }

    let loaded = false;
    await this.host.runAction(async () => {
      const initialSession = this.host.getSession();
      if (!initialSession || initialSession.status !== "authenticated") {
        this.purgeUiState(true);
        return;
      }
      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      const expectedSessionId = initialSession.session_id;
      const previousWs = this.tree?.workspace_id;
      const priorFolderPath = this.currentFolderPath;
      const hadForeignOpenDocs =
        initialSession.open_document_sessions.some(
          (doc) => doc.workspace_id !== workspaceId,
        ) ?? false;
      const switchingWorkspace =
        (Boolean(previousWs) && previousWs !== workspaceId) ||
        hadForeignOpenDocs;
      if (previousWs && previousWs !== workspaceId) {
        this.purgeUiState(false);
      }
      if (switchingWorkspace) {
        await this.host.onWorkspacePurge?.("workspace_switch", workspaceId);
      }

      let tree: WorkspaceTreeDto;
      try {
        const dispatchBrowse = () =>
          browseWorkspaceTree({
            workspace_id: workspaceId,
            device_id: deviceId,
            ...(passphrase !== undefined ? { passphrase } : {}),
          });
        tree = this.host.runWithJitAuth
          ? await this.host.runWithJitAuth(
              {
                actionContext: "open this workspace",
                requiresVault: passphrase === undefined,
                deviceId,
              },
              dispatchBrowse,
            )
          : await dispatchBrowse();
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        if (switchingWorkspace) {
          await this.host.refreshSnapshot().catch(() => undefined);
        }
        this.syncSnapshot = await getWorkspaceSyncState()
          .then((snap) => ({
            ...snap,
            blob_states: snap.blob_states ?? {},
            active_conflicts: snap.active_conflicts ?? {},
          }))
          .catch(() => ({
            ...this.syncSnapshot,
            watching: false,
            state: "idle" as const,
            blob_states: this.syncSnapshot.blob_states ?? {},
            active_conflicts: this.syncSnapshot.active_conflicts ?? {},
          }));
        this.updateConflictBannerDom();
        this.host.onSyncSnapshotChanged?.(this.syncSnapshot);
        throw err;
      }

      const currentSession = this.host.getSession();
      const sessionInvalid =
        !currentSession ||
        currentSession.status !== "authenticated" ||
        currentSession.session_id !== expectedSessionId;
      if (sessionInvalid || this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(sessionInvalid);
        return;
      }

      this.tree = tree;
      this.workspaceIdInput = tree.workspace_id;
      this.manualWorkspaceIdInput = "";
      if (previousWs !== tree.workspace_id) {
        this.draftNoticeDismissedWorkspaceId = null;
        this.editLeaseRefreshGeneration += 1;
        this.editLeasesByResource.clear();
      }
      const desiredFolderPath =
        options?.nextFolderPath !== undefined
          ? options.nextFolderPath
          : options?.preserveFolderPath && previousWs === workspaceId
            ? priorFolderPath
            : "/";
      this.currentFolderPath = resolveSurvivingFolderPath(
        tree,
        desiredFolderPath,
      );
      this.selectedItemKey = null;
      this.openContextMenuKey = null;
      this.host.onTreeUpdated?.(tree);
      this.syncSnapshot = {
        ...tree.sync_snapshot,
        blob_states: tree.sync_snapshot.blob_states ?? {},
        active_conflicts: tree.sync_snapshot.active_conflicts ?? {},
      };
      this.host.onSyncSnapshotChanged?.(this.syncSnapshot);

      if (tree.purged_previous_document_sessions > 0 || switchingWorkspace) {
        await this.host.refreshSnapshot();
      }

      if (this.host.isDisplayProtectionBlocked?.()) {
        this.purgeUiState(false);
        return;
      }
      if (this.tree !== tree) {
        return;
      }

      await Promise.all([
        this.fetchRecoverableDraftsForWorkspace(
          tree.workspace_id,
          expectedSessionId,
        ),
        this.fetchWorkspaceEditLeasesForWorkspace(
          tree.workspace_id,
          expectedSessionId,
        ),
      ]);
      if (this.host.isDisplayProtectionBlocked?.() || this.tree !== tree) {
        return;
      }

      if (!options?.suppressOpenToast) {
        const closedNote =
          tree.purged_previous_document_sessions > 0
            ? ` Closed ${tree.purged_previous_document_sessions} document${tree.purged_previous_document_sessions === 1 ? "" : "s"} from the previous workspace.`
            : "";
        this.notifyToast(`Opened ‘${tree.display_name}’.${closedNote}`, "info");
      }
      loaded = true;
    });
    return loaded;
  }

  private handleLiveSyncEvent(event: WorkspaceSyncEventDto): void {
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      this.purgeUiState(true);
      this.host.requestRender();
      return;
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }

    const activeWs = this.tree?.workspace_id;
    if (!activeWs || activeWs !== event.workspace_id) {
      return;
    }

    const nextBlobStates: Record<string, SyncStatusKind> = {
      ...(this.syncSnapshot.blob_states ?? {}),
    };
    const nextConflicts: Record<string, ConflictDetailDto> = {
      ...(this.syncSnapshot.active_conflicts ?? {}),
    };

    if (event.blob_id) {
      nextBlobStates[event.blob_id] = event.state;
      if (event.state === "conflict") {
        nextConflicts[event.blob_id] = event.conflict ?? {
          remote_version: event.version,
        };
      } else if (event.state === "synced") {
        delete nextConflicts[event.blob_id];
      }
    }

    const hasConflicts = Object.keys(nextConflicts).length > 0;
    let aggregateState: SyncStatusKind = event.state;
    if (
      (event.state === "synced" || event.state === "syncing") &&
      hasConflicts
    ) {
      aggregateState = "conflict";
    }

    this.syncSnapshot = {
      workspace_id: event.workspace_id,
      watching: event.watching ?? true,
      state: aggregateState,
      error_message:
        event.state === "error" ? event.error_message : undefined,
      last_sequence: Math.max(this.syncSnapshot.last_sequence, event.sequence),
      last_event_timestamp_ms: event.timestamp_ms,
      blob_states: nextBlobStates,
      active_conflicts: nextConflicts,
    };

    // Surgically update only dynamic sub-containers so active search focus
    // and in-progress passphrase inputs are never interrupted.
    this.updateConflictBannerDom();
    this.updateFilesPaneDom();
    this.updateDetailsDrawerDom();
    this.host.onSyncSnapshotChanged?.(this.syncSnapshot);
  }
}
