/**
 * Authenticated Workspace Browser UI & Live Sync Coordinator (Story #34).
 *
 * Security & CSP Invariants:
 * - ZERO inline `style="..."` attributes (`style-src 'self'`).
 * - ZERO `innerHTML` with dynamic/untrusted data (strictly `createElement` + `textContent`).
 * - ZERO WebView storage persistence (`localStorage`, `sessionStorage`, `IndexedDB`).
 * - Passphrase inputs are cleared immediately before IPC dispatch and on purge.
 * - All manifest decryption, Ed25519 capability verification, effective permission
 *   derivation, and StorageBackend::watch_sync_state subscriptions happen in Rust.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { CapabilityAccessMode, OpenDocumentSessionDto, SessionStateDto } from "./ipc";
import "./workspaceBrowser.css";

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

export type WorkspaceTreeNodeDto = WorkspaceFolderNodeDto | WorkspaceFileNodeDto;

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
}

export interface BrowseWorkspaceRequest {
  workspace_id: string;
  device_id?: string;
  passphrase: string;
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

type PermissionFilter = "all" | "edit" | "view_only" | "conflicts";

export interface WorkspaceBrowserHostCallbacks {
  getSession: () => SessionStateDto | null;
  isBusy: () => boolean;
  runAction: (fn: () => Promise<void>) => Promise<void>;
  setBanner: (notice: string | null, error: string | null) => void;
  refreshSnapshot: () => Promise<void>;
  onWorkspacePurge?: (
    reason: string,
    preserveWorkspaceId?: string,
  ) => Promise<void>;
  onOpenDocument: (
    workspaceId: string,
    resourceId: string,
    deviceId: string | undefined,
    passphrase: string,
    hint?: {
      effectivePermission: EffectivePermission;
      filename: string;
    },
  ) => Promise<void>;
  onCloseDocument: (documentSessionId: string) => Promise<void>;
  onTreeUpdated?: (tree: WorkspaceTreeDto | null) => void;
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

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatPermissionBadge(
  permission: EffectivePermission,
  reason: PermissionReason,
): { label: string; className: string } {
  if (permission === "edit") {
    return { label: "Edit", className: "wb-perm-badge wb-perm-edit" };
  }
  const suffix =
    reason === "capability_view_only"
      ? "View-Only (Policy)"
      : "View-Only (Format)";
  return { label: suffix, className: "wb-perm-badge wb-perm-view-only" };
}

function formatSyncLabel(status: SyncStatusKind): string {
  switch (status) {
    case "synced":
      return "Synced";
    case "syncing":
      return "Syncing";
    case "conflict":
      return "Conflict";
    case "offline":
      return "Offline";
    case "error":
      return "Sync Error";
    case "idle":
      return "Idle";
  }
}

function formatTimestampUtc(timestampMs: number | undefined): string {
  if (timestampMs === undefined || timestampMs <= 0) {
    return "";
  }
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return date.toISOString();
}

function collectFolderPaths(nodes: WorkspaceTreeNodeDto[], out: Set<string>): void {
  for (const node of nodes) {
    if (node.kind === "folder") {
      out.add(node.path);
      collectFolderPaths(node.children, out);
    }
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
  private deviceIdInput = "";
  private searchQuery = "";
  private permissionFilter: PermissionFilter = "all";
  private expandedFolders: Set<string> = new Set();
  private activePassphraseInput: HTMLInputElement | null = null;
  private activeSearchInput: HTMLInputElement | null = null;
  private syncStripEl: HTMLElement | null = null;
  private conflictHostEl: HTMLElement | null = null;
  private summaryBarEl: HTMLElement | null = null;
  private filterToolbarEl: HTMLElement | null = null;
  private treeHostEl: HTMLElement | null = null;
  private filterButtons: Map<PermissionFilter, HTMLButtonElement> = new Map();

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

  public getActiveDeviceId(): string | undefined {
    const trimmed = this.deviceIdInput.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }

  public async reloadActiveWorkspaceTree(passphrase: string): Promise<void> {
    const wsId = this.getActiveWorkspaceId();
    if (!wsId) {
      return;
    }
    await this.handleBrowseWorkspace(wsId, this.getActiveDeviceId(), passphrase);
  }

  /**
   * Immediately scrubs all in-memory workspace browser state and live DOM
   * containers on workspace switch, session lock, logout, or purge events.
   */
  public purgeUiState(clearWorkspaceSelection = false): void {
    this.tree = null;
    this.host.onTreeUpdated?.(null);
    this.searchQuery = "";
    this.permissionFilter = "all";
    this.expandedFolders.clear();
    this.syncSnapshot = {
      watching: false,
      state: "idle",
      last_sequence: 0,
      blob_states: {},
      active_conflicts: {},
    };
    if (this.activePassphraseInput) {
      this.activePassphraseInput.value = "";
    }
    if (this.activeSearchInput) {
      this.activeSearchInput.value = "";
    }
    if (clearWorkspaceSelection) {
      this.discovered = [];
      this.workspaceIdInput = "";
      this.deviceIdInput = "";
    }
    // Immediately clear live DOM sub-containers so decrypted display names,
    // filenames, conflicts, and sync badges disappear even while an async
    // switch, lock, or logout IPC call is still in flight.
    this.summaryBarEl?.replaceChildren();
    this.filterToolbarEl?.replaceChildren();
    this.treeHostEl?.replaceChildren();
    this.updateConflictBannerDom();
    this.updateSyncStripDom();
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
      if (!this.workspaceIdInput && this.discovered.length > 0) {
        const first = this.discovered[0];
        if (first) {
          this.workspaceIdInput = first.workspace_id;
        }
      }
    } catch {
      // Discovery is best-effort; manual workspace ID entry always remains available.
      this.discovered = [];
    }
  }

  public renderCard(): HTMLElement {
    const sess = this.host.getSession();
    const isAuthenticated = sess?.status === "authenticated";
    const card = el("section", "card wb-card");
    card.id = "veil-workspace-browser";

    // Header row with live sync status indicator
    const header = el("div", "wb-header");
    header.appendChild(
      el("h2", "wb-header-title", "Authenticated Workspace Browser & Live Sync"),
    );
    const syncStrip = el("div", "wb-sync-strip");
    this.syncStripEl = syncStrip;
    this.populateSyncStrip(syncStrip);
    header.appendChild(syncStrip);
    card.appendChild(header);

    if (!isAuthenticated) {
      this.activePassphraseInput = null;
      this.activeSearchInput = null;
      this.conflictHostEl = null;
      this.summaryBarEl = null;
      this.filterToolbarEl = null;
      this.treeHostEl = null;
      this.filterButtons.clear();
      const message =
        sess?.status === "pending_totp"
          ? "Complete mandatory TOTP MFA verification to unlock workspace discovery, encrypted manifest decryption, and live sync status."
          : "Sign in and complete TOTP verification to browse zero-knowledge workspaces.";
      card.appendChild(el("div", "wb-locked-callout", message));
      return card;
    }

    // Discovered workspaces quick-select strip
    if (this.discovered.length > 0) {
      const chips = el("div", "wb-discovered-chips");
      chips.appendChild(el("span", "wb-discovered-label", "Discovered workspaces:"));
      for (const ws of this.discovered) {
        const isCurrent = this.tree?.workspace_id === ws.workspace_id;
        const chip = el(
          "button",
          isCurrent ? "wb-chip wb-chip-active mono" : "wb-chip mono",
          ws.workspace_id,
        );
        chip.type = "button";
        chip.disabled = this.host.isBusy();
        chip.title = `Source: ${ws.source}`;
        chip.addEventListener("click", () => {
          void this.handleSelectDiscoveredWorkspace(ws.workspace_id);
        });
        chips.appendChild(chip);
      }
      card.appendChild(chips);
    }

    // Workspace selector / passphrase form
    card.appendChild(this.renderSwitcherForm(sess));

    // Opaque conflict banner host (surgically updated on live sync events)
    const conflictHost = el("div", "wb-conflict-host");
    this.conflictHostEl = conflictHost;
    this.populateConflictHost(conflictHost);
    card.appendChild(conflictHost);

    // Decrypted virtual folder & file tree
    if (this.tree) {
      const summaryBar = this.renderWorkspaceSummaryBar(this.tree);
      this.summaryBarEl = summaryBar;
      card.appendChild(summaryBar);
      const filterToolbar = this.renderFilterToolbar();
      this.filterToolbarEl = filterToolbar;
      card.appendChild(filterToolbar);
      const treeContainer = el("div", "wb-tree-container");
      this.treeHostEl = treeContainer;
      this.populateTreeContainer(treeContainer, this.tree, sess);
      card.appendChild(treeContainer);
    } else {
      this.activeSearchInput = null;
      this.summaryBarEl = null;
      this.filterToolbarEl = null;
      this.treeHostEl = null;
      this.filterButtons.clear();
      card.appendChild(
        el(
          "p",
          "empty-state",
          "Select a discovered workspace or enter an opaque Workspace ID and keystore passphrase to decrypt the manifest in Rust and start live sync monitoring.",
        ),
      );
    }

    return card;
  }

  private populateSyncStrip(strip: HTMLElement): void {
    strip.replaceChildren();
    const badge = el(
      "span",
      `wb-sync-badge wb-sync-${this.syncSnapshot.state}`,
    );
    badge.appendChild(el("span", "wb-sync-dot"));
    badge.appendChild(
      el("span", undefined, formatSyncLabel(this.syncSnapshot.state)),
    );
    strip.appendChild(badge);

    if (this.syncSnapshot.watching && this.syncSnapshot.workspace_id) {
      const ts = formatTimestampUtc(this.syncSnapshot.last_event_timestamp_ms);
      const metaText = ts
        ? `Watching · seq #${this.syncSnapshot.last_sequence} · ${ts}`
        : `Watching · seq #${this.syncSnapshot.last_sequence}`;
      strip.appendChild(el("span", "wb-sync-meta mono", metaText));
    }
    if (this.syncSnapshot.error_message) {
      strip.appendChild(
        el("span", "wb-sync-meta", this.syncSnapshot.error_message),
      );
    }
  }

  private populateConflictHost(host: HTMLElement): void {
    host.replaceChildren();
    const conflictEntries = Object.entries(
      this.syncSnapshot.active_conflicts ?? {},
    );
    if (conflictEntries.length > 0) {
      host.appendChild(this.renderConflictBanner(conflictEntries));
    }
  }

  private updateSyncStripDom(): void {
    if (this.syncStripEl) {
      this.populateSyncStrip(this.syncStripEl);
    }
  }

  private updateConflictBannerDom(): void {
    if (this.conflictHostEl) {
      this.populateConflictHost(this.conflictHostEl);
    }
  }

  private updateFilterButtonStatesDom(): void {
    for (const [key, btn] of this.filterButtons) {
      btn.className =
        this.permissionFilter === key
          ? "wb-filter-btn wb-filter-btn-active"
          : "wb-filter-btn";
    }
  }

  private updateTreeDom(): void {
    if (!this.treeHostEl || !this.tree) {
      return;
    }
    const sess = this.host.getSession();
    if (!sess || sess.status !== "authenticated") {
      return;
    }
    this.populateTreeContainer(this.treeHostEl, this.tree, sess);
  }

  private renderSwitcherForm(sess: SessionStateDto): HTMLElement {
    const form = el("form", "wb-switcher-bar");

    const wsWrap = el("label", "field");
    wsWrap.appendChild(el("span", "field-label", "Opaque Workspace ID"));
    const wsInput = el("input", "field-input mono");
    wsInput.type = "text";
    wsInput.name = "workspace_id";
    wsInput.placeholder = "ws_<uuid>";
    wsInput.autocomplete = "off";
    wsInput.value = this.workspaceIdInput;
    wsInput.addEventListener("input", () => {
      this.workspaceIdInput = wsInput.value;
    });
    wsWrap.appendChild(wsInput);
    form.appendChild(wsWrap);

    const devWrap = el("label", "field");
    devWrap.appendChild(el("span", "field-label", "Device ID (optional)"));
    const devInput = el("input", "field-input mono");
    devInput.type = "text";
    devInput.name = "device_id";
    devInput.placeholder = sess.active_device_id ?? "dev_laptop_01";
    devInput.autocomplete = "off";
    devInput.value = this.deviceIdInput;
    devInput.addEventListener("input", () => {
      this.deviceIdInput = devInput.value;
    });
    devWrap.appendChild(devInput);
    form.appendChild(devWrap);

    const passWrap = el("label", "field");
    passWrap.appendChild(el("span", "field-label", "Device Keystore Passphrase"));
    const passInput = el("input", "field-input");
    passInput.type = "password";
    passInput.name = "passphrase";
    passInput.placeholder = "Used strictly in Rust; never cached";
    passInput.autocomplete = "off";
    this.activePassphraseInput = passInput;
    passWrap.appendChild(passInput);
    form.appendChild(passWrap);

    const loadBtn = el("button", "btn btn-primary", "Open Workspace Tree");
    loadBtn.type = "submit";
    loadBtn.disabled = this.host.isBusy();
    form.appendChild(loadBtn);

    const refreshBtn = el("button", "btn btn-secondary", "Refresh Workspaces");
    refreshBtn.type = "button";
    refreshBtn.disabled = this.host.isBusy();
    refreshBtn.addEventListener("click", () => {
      void this.host.runAction(async () => {
        await this.refreshDiscoveredWorkspaces();
        this.host.setBanner(
          `Discovered ${this.discovered.length} local opaque workspace(s).`,
          null,
        );
      });
    });
    form.appendChild(refreshBtn);

    if (this.tree || this.syncSnapshot.watching) {
      const switchBtn = el("button", "btn btn-danger", "Switch / Purge Workspace");
      switchBtn.type = "button";
      switchBtn.disabled = this.host.isBusy();
      switchBtn.addEventListener("click", () => {
        void this.handleSwitchAndPurge(undefined);
      });
      form.appendChild(switchBtn);
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const workspaceId = wsInput.value.trim();
      const deviceId = devInput.value.trim();
      const passphrase = passInput.value;
      // Immediately clear secret DOM input before IPC dispatch.
      passInput.value = "";
      this.workspaceIdInput = workspaceId;
      this.deviceIdInput = deviceId;
      void this.handleBrowseWorkspace(
        workspaceId,
        deviceId || undefined,
        passphrase,
      );
    });

    return form;
  }

  private renderConflictBanner(
    conflicts: Array<[string, ConflictDetailDto]>,
  ): HTMLElement {
    const banner = el("div", "wb-conflict-banner");
    banner.appendChild(
      el(
        "p",
        "wb-conflict-title",
        `Storage Conflict Detected (${conflicts.length} opaque blob${conflicts.length === 1 ? "" : "s"})`,
      ),
    );
    const list = el("ul", "wb-conflict-list");
    for (const [blobId, detail] of conflicts) {
      const parts = [`blob: ${blobId}`];
      if (detail.local_version) {
        parts.push(`local: ${detail.local_version}`);
      }
      if (detail.remote_version) {
        parts.push(`remote: ${detail.remote_version}`);
      }
      if (detail.conflicting_blob_id) {
        parts.push(`sibling: ${detail.conflicting_blob_id}`);
      }
      list.appendChild(el("li", "mono", parts.join(" · ")));
    }
    banner.appendChild(list);
    return banner;
  }

  private renderWorkspaceSummaryBar(tree: WorkspaceTreeDto): HTMLElement {
    const bar = el("div", "wb-summary-bar");
    const identity = el("div", "wb-summary-identity");
    identity.appendChild(el("span", "wb-ws-title", tree.display_name));
    identity.appendChild(
      el(
        "span",
        tree.access_mode === "editable"
          ? "wb-perm-badge wb-perm-edit"
          : "wb-perm-badge wb-perm-view-only",
        tree.access_mode === "editable"
          ? "Workspace Capability: Editable"
          : "Workspace Capability: View-Only",
      ),
    );
    bar.appendChild(identity);

    const statsText =
      `rev ${tree.manifest_revision} · ${tree.total_folders} folder(s) · ` +
      `${tree.total_files} file(s) (${tree.editable_file_count} edit, ${tree.view_only_file_count} view-only)`;
    bar.appendChild(el("span", "wb-ws-stats", statsText));
    return bar;
  }

  private renderFilterToolbar(): HTMLElement {
    const bar = el("div", "wb-filter-toolbar");

    const search = el("input", "field-input wb-search-input");
    search.type = "search";
    search.name = "workspace_filter";
    search.placeholder = "Filter folders, filenames, paths, or MIME types...";
    search.autocomplete = "off";
    search.value = this.searchQuery;
    this.activeSearchInput = search;
    search.addEventListener("input", () => {
      this.searchQuery = search.value;
      this.updateTreeDom();
    });
    bar.appendChild(search);

    const filters = el("div", "wb-filter-group");
    this.filterButtons.clear();
    const filterButtons: Array<[PermissionFilter, string]> = [
      ["all", "All"],
      ["edit", "Edit"],
      ["view_only", "View-Only"],
      ["conflicts", "Conflicts"],
    ];
    for (const [key, label] of filterButtons) {
      const btn = el(
        "button",
        this.permissionFilter === key
          ? "wb-filter-btn wb-filter-btn-active"
          : "wb-filter-btn",
        label,
      );
      btn.type = "button";
      btn.addEventListener("click", () => {
        this.permissionFilter = key;
        this.updateFilterButtonStatesDom();
        this.updateTreeDom();
      });
      this.filterButtons.set(key, btn);
      filters.appendChild(btn);
    }

    const expandAllBtn = el("button", "wb-filter-btn", "Expand All");
    expandAllBtn.type = "button";
    expandAllBtn.addEventListener("click", () => {
      if (this.tree) {
        collectFolderPaths(this.tree.nodes, this.expandedFolders);
        this.updateTreeDom();
      }
    });
    filters.appendChild(expandAllBtn);

    const collapseAllBtn = el("button", "wb-filter-btn", "Collapse All");
    collapseAllBtn.type = "button";
    collapseAllBtn.addEventListener("click", () => {
      this.expandedFolders.clear();
      this.updateTreeDom();
    });
    filters.appendChild(collapseAllBtn);

    bar.appendChild(filters);
    return bar;
  }

  private populateTreeContainer(
    container: HTMLElement,
    tree: WorkspaceTreeDto,
    sess: SessionStateDto,
  ): void {
    container.replaceChildren();
    const openByResource = new Map<string, OpenDocumentSessionDto>();
    for (const doc of sess.open_document_sessions) {
      if (doc.workspace_id === tree.workspace_id) {
        openByResource.set(doc.resource_id, doc);
      }
    }

    const query = this.searchQuery.trim().toLowerCase();
    const isFiltering = query.length > 0 || this.permissionFilter !== "all";
    const filtered = this.filterTreeNodes(tree.nodes, query);

    if (filtered.nodes.length === 0) {
      container.appendChild(
        el(
          "p",
          "empty-state",
          tree.total_files === 0
            ? "No encrypted documents indexed in this workspace manifest."
            : "No decrypted entries match the current search or permission filter.",
        ),
      );
      return;
    }

    const list = el("ul", "wb-tree-list");
    for (const node of filtered.nodes) {
      list.appendChild(
        this.renderTreeNode(node, tree.workspace_id, openByResource, isFiltering),
      );
    }
    container.appendChild(list);
  }

  private filterTreeNodes(
    nodes: WorkspaceTreeNodeDto[],
    query: string,
  ): {
    nodes: WorkspaceTreeNodeDto[];
    fileCount: number;
    conflictCount: number;
  } {
    const result: WorkspaceTreeNodeDto[] = [];
    let fileCount = 0;
    let conflictCount = 0;

    for (const node of nodes) {
      if (node.kind === "folder") {
        const sub = this.filterTreeNodes(node.children, query);
        if (sub.nodes.length > 0) {
          fileCount += sub.fileCount;
          conflictCount += sub.conflictCount;
          result.push({
            ...node,
            file_count: sub.fileCount,
            conflict_count: sub.conflictCount,
            children: sub.nodes,
          });
        }
      } else if (this.matchesFileFilter(node, query)) {
        fileCount += 1;
        if (this.isFileInConflict(node)) {
          conflictCount += 1;
        }
        result.push(node);
      }
    }
    return { nodes: result, fileCount, conflictCount };
  }

  private isFileInConflict(file: WorkspaceFileNodeDto): boolean {
    const liveStatus = this.effectiveBlobSyncStatus(file);
    const activeConflicts = this.syncSnapshot.active_conflicts ?? {};
    const conflictBlobs = file.conflict_blobs ?? [];
    if (liveStatus === "conflict") {
      return true;
    }
    if (liveStatus === "synced") {
      return Boolean(activeConflicts[file.opaque_blob_id]);
    }
    return (
      conflictBlobs.length > 0 ||
      Boolean(activeConflicts[file.opaque_blob_id])
    );
  }

  private matchesFileFilter(file: WorkspaceFileNodeDto, query: string): boolean {
    const liveStatus = this.effectiveBlobSyncStatus(file);
    const hasConflict = this.isFileInConflict(file);

    if (
      this.permissionFilter === "edit" &&
      file.effective_permission !== "edit"
    ) {
      return false;
    }
    if (
      this.permissionFilter === "view_only" &&
      file.effective_permission !== "view_only"
    ) {
      return false;
    }
    if (this.permissionFilter === "conflicts" && !hasConflict) {
      return false;
    }

    if (query.length === 0) {
      return true;
    }
    const haystack = [
      file.name,
      file.virtual_path,
      file.mime_hint,
      file.effective_permission,
      liveStatus,
      file.resource_id ?? "",
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  }

  private effectiveBlobSyncStatus(file: WorkspaceFileNodeDto): string {
    const live = (this.syncSnapshot.blob_states ?? {})[file.opaque_blob_id];
    if (live) {
      return live;
    }
    if (this.syncSnapshot.state === "offline") {
      return "offline";
    }
    return file.sync_status;
  }

  private renderTreeNode(
    node: WorkspaceTreeNodeDto,
    workspaceId: string,
    openByResource: Map<string, OpenDocumentSessionDto>,
    forceExpand: boolean,
  ): HTMLLIElement {
    const li = el("li");

    if (node.kind === "folder") {
      const expanded = forceExpand || this.expandedFolders.has(node.path);
      const row = el("div", "wb-tree-folder-row");
      const toggle = el("button", "wb-folder-toggle");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", String(expanded));
      toggle.appendChild(
        el("span", "wb-folder-caret", expanded ? "v" : ">"),
      );
      toggle.appendChild(el("span", undefined, node.name));
      toggle.addEventListener("click", () => {
        if (this.expandedFolders.has(node.path)) {
          this.expandedFolders.delete(node.path);
        } else {
          this.expandedFolders.add(node.path);
        }
        this.updateTreeDom();
      });
      row.appendChild(toggle);
      row.appendChild(
        el(
          "span",
          "wb-folder-count",
          `${node.file_count} file${node.file_count === 1 ? "" : "s"}`,
        ),
      );
      if (node.conflict_count > 0) {
        row.appendChild(
          el(
            "span",
            "wb-mini-badge wb-mini-conflict",
            `${node.conflict_count} conflict`,
          ),
        );
      }
      li.appendChild(row);

      if (expanded) {
        const childList = el("ul", "wb-tree-children");
        for (const child of node.children) {
          childList.appendChild(
            this.renderTreeNode(child, workspaceId, openByResource, forceExpand),
          );
        }
        li.appendChild(childList);
      }
      return li;
    }

    const row = el("div", "wb-tree-file-row");
    const main = el("div", "wb-file-main");

    const titleRow = el("div", "wb-file-title-row");
    titleRow.appendChild(el("span", "wb-file-name", node.name));

    const perm = formatPermissionBadge(
      node.effective_permission,
      node.permission_reason,
    );
    titleRow.appendChild(el("span", perm.className, perm.label));

    const liveSync = this.effectiveBlobSyncStatus(node);
    const syncClass = `wb-mini-badge wb-mini-${liveSync}`;
    titleRow.appendChild(el("span", syncClass, liveSync));

    const openDoc = node.resource_id
      ? openByResource.get(node.resource_id)
      : undefined;
    if (openDoc) {
      titleRow.appendChild(el("span", "wb-mini-badge wb-mini-open", "Open in RAM"));
    }

    main.appendChild(titleRow);

    const metaParts = [
      node.virtual_path,
      node.mime_hint,
      formatBytes(node.size_bytes),
      node.hydration,
    ];
    const conflictBlobs = node.conflict_blobs ?? [];
    if (conflictBlobs.length > 0) {
      metaParts.push(`conflicts: ${conflictBlobs.join(", ")}`);
    }
    main.appendChild(el("span", "wb-file-meta mono", metaParts.join(" · ")));
    row.appendChild(main);

    const actions = el("div", "wb-file-actions");
    if (openDoc) {
      const closeBtn = el("button", "btn btn-danger btn-sm", "Close & Purge");
      closeBtn.type = "button";
      closeBtn.disabled = this.host.isBusy();
      closeBtn.addEventListener("click", () => {
        void this.host.onCloseDocument(openDoc.document_session_id);
      });
      actions.appendChild(closeBtn);
    } else if (node.resource_id) {
      const openBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        node.effective_permission === "edit" ? "Open (Edit)" : "Open (View-Only)",
      );
      openBtn.type = "button";
      openBtn.disabled = this.host.isBusy();
      const resourceId = node.resource_id;
      openBtn.addEventListener("click", () => {
        const pass = this.activePassphraseInput?.value ?? "";
        if (this.activePassphraseInput) {
          this.activePassphraseInput.value = "";
        }
        if (!pass) {
          this.host.setBanner(
            null,
            "Enter your device keystore passphrase in the workspace bar before opening a document session.",
          );
          this.host.requestRender();
          return;
        }
        const deviceId = this.deviceIdInput.trim();
        void this.host.onOpenDocument(
          workspaceId,
          resourceId,
          deviceId || undefined,
          pass,
          {
            effectivePermission: node.effective_permission,
            filename: node.name,
          },
        );
      });
      actions.appendChild(openBtn);
    }
    row.appendChild(actions);
    li.appendChild(row);
    return li;
  }

  private async handleSelectDiscoveredWorkspace(
    workspaceId: string,
  ): Promise<void> {
    if (this.tree && this.tree.workspace_id !== workspaceId) {
      await this.handleSwitchAndPurge(workspaceId);
      return;
    }
    this.workspaceIdInput = workspaceId;
    this.host.requestRender();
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
      this.workspaceIdInput = targetWorkspaceId ?? "";
      await this.host.refreshSnapshot();
      this.host.setBanner(
        `Workspace context purged (watcher stopped=${String(res.watcher_stopped)}, ` +
          `purged ${res.purged_document_sessions} document session(s)).`,
        null,
      );
    });
  }

  private async handleBrowseWorkspace(
    workspaceId: string,
    deviceId: string | undefined,
    passphrase: string,
  ): Promise<void> {
    await this.host.runAction(async () => {
      const initialSession = this.host.getSession();
      const expectedSessionId = initialSession?.session_id;
      const previousWs = this.tree?.workspace_id;
      const hadForeignOpenDocs =
        initialSession?.open_document_sessions.some(
          (doc) => doc.workspace_id !== workspaceId,
        ) ?? false;
      const switchingWorkspace =
        (Boolean(previousWs) && previousWs !== workspaceId) ||
        hadForeignOpenDocs;
      if (previousWs && previousWs !== workspaceId) {
        // Immediately drop old UI metadata before requesting the new workspace.
        this.purgeUiState(false);
      }
      if (switchingWorkspace) {
        // Immediately purge any foreign view-only canvas, embedded editor buffer,
        // and dynamic watermark overlays before awaiting `browse_workspace_tree`.
        await this.host.onWorkspacePurge?.("workspace_switch", workspaceId);
      }

      let tree: WorkspaceTreeDto;
      try {
        tree = await browseWorkspaceTree({
          workspace_id: workspaceId,
          device_id: deviceId,
          passphrase,
        });
      } catch (err) {
        if (switchingWorkspace) {
          // Rust may have already purged prior open document sessions before failing.
          await this.host.refreshSnapshot().catch(() => undefined);
        }
        // Synchronize sync strip with Rust because `browse_workspace_tree` stops any
        // active watcher on entry (including failed same-workspace reloads).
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
        this.updateSyncStripDom();
        this.updateConflictBannerDom();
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
      this.host.onTreeUpdated?.(tree);
      this.syncSnapshot = {
        ...tree.sync_snapshot,
        blob_states: tree.sync_snapshot.blob_states ?? {},
        active_conflicts: tree.sync_snapshot.active_conflicts ?? {},
      };
      this.expandedFolders.clear();
      collectFolderPaths(tree.nodes, this.expandedFolders);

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

      const purgeNote =
        tree.purged_previous_document_sessions > 0
          ? ` Purged ${tree.purged_previous_document_sessions} prior workspace document session(s).`
          : "";
      this.host.setBanner(
        `Decrypted "${tree.display_name}" (${tree.total_files} file(s), ${tree.total_folders} folder(s)) and subscribed to live sync.${purgeNote}`,
        null,
      );
    });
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

    // Surgically update only the dynamic sync/conflict/tree sub-containers so
    // active search focus and in-progress passphrase inputs are never wiped.
    this.updateSyncStripDom();
    this.updateConflictBannerDom();
    this.updateTreeDom();
  }
}
