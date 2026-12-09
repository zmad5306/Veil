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
import type {
  CapabilityAccessMode,
  SessionStateDto,
} from "./ipc.ts";
import { wikiCreatePage } from "./markdownWiki.ts";
import {
  buildDetailsInspectorModel,
  buildFolderBreadcrumbs,
  filterWorkspaceHubItems,
  formatWorkspaceShortLabel,
  getFolderChildrenAtPath,
  normalizeFolderPath,
  resolveConflictDisplayName,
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
  ) => Promise<boolean | void>;
  onCloseDocument: (documentSessionId: string) => Promise<void>;
  onTreeUpdated?: (tree: WorkspaceTreeDto | null) => void;
  onSyncSnapshotChanged?: (snapshot: WorkspaceSyncSnapshotDto) => void;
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
    .replace(/\.\.+/g, "")
    .replace(/\/+/g, "/")
    .replace(/^\/+|\/+$/g, "");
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
  private wikiCreateFormOpen = false;
  private recentEntries: HubRecentEntry[] = [];
  private activePassphraseInput: HTMLInputElement | null = null;
  private activeWikiPassphraseInput: HTMLInputElement | null = null;
  private activeSearchInput: HTMLInputElement | null = null;
  private breadcrumbsHostEl: HTMLElement | null = null;
  private conflictHostEl: HTMLElement | null = null;
  private filesPaneEl: HTMLElement | null = null;
  private detailsDrawerHostEl: HTMLElement | null = null;
  private newMenuHostEl: HTMLElement | null = null;
  private listViewBtnEl: HTMLButtonElement | null = null;
  private gridViewBtnEl: HTMLButtonElement | null = null;
  private infoToggleBtnEl: HTMLButtonElement | null = null;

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

  public closeTransientMenus(options?: { includeComposer?: boolean }): boolean {
    const includeComposer = options?.includeComposer ?? false;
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
    if (includeComposer && this.wikiCreateFormOpen) {
      this.wikiCreateFormOpen = false;
      if (this.activeWikiPassphraseInput) {
        this.activeWikiPassphraseInput.value = "";
        this.activeWikiPassphraseInput = null;
      }
      this.host.requestRender();
      closed = true;
    }
    return closed;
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
      return;
    }
    this.workspaceIdInput = workspaceId;
    this.host.requestRender();
  }

  public async closeActiveWorkspace(): Promise<void> {
    await this.handleSwitchAndPurge(undefined);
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
    this.currentFolderPath = "/";
    this.conflictsOnly = false;
    this.selectedItemKey = null;
    this.newMenuOpen = false;
    this.openContextMenuKey = null;
    this.wikiCreateFormOpen = false;
    this.recentEntries = [];
    this.syncSnapshot = {
      watching: false,
      state: "idle",
      last_sequence: 0,
      blob_states: {},
      active_conflicts: {},
    };
    if (this.activePassphraseInput) {
      this.activePassphraseInput.value = "";
      this.activePassphraseInput = null;
    }
    if (this.activeWikiPassphraseInput) {
      this.activeWikiPassphraseInput.value = "";
      this.activeWikiPassphraseInput = null;
    }
    if (this.activeSearchInput) {
      this.activeSearchInput.value = "";
      this.activeSearchInput = null;
    }
    if (clearWorkspaceSelection) {
      this.discovered = [];
      this.workspaceIdInput = "";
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
      if (!this.workspaceIdInput && this.discovered.length > 0) {
        const first = this.discovered[0];
        if (first) {
          this.workspaceIdInput = first.workspace_id;
        }
      }
    } catch {
      this.discovered = [];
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
      this.activePassphraseInput = null;
      this.activeWikiPassphraseInput = null;
      this.activeSearchInput = null;
      this.breadcrumbsHostEl = null;
      this.conflictHostEl = null;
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

    // Inline "+ New Wiki Page (.md)" composer when opened
    if (this.wikiCreateFormOpen && this.tree) {
      container.appendChild(this.renderWikiCreateForm(this.tree));
    } else {
      this.activeWikiPassphraseInput = null;
    }

    // Conflict details strip (surgically updated on live sync events when conflicts exist)
    const conflictHost = el("div", "wb-conflict-host");
    this.conflictHostEl = conflictHost;
    this.populateConflictHost(conflictHost);
    container.appendChild(conflictHost);

    if (!this.tree) {
      this.filesPaneEl = null;
      this.detailsDrawerHostEl = null;
      container.appendChild(this.renderUnlockWorkspaceCard(sess));
      return container;
    }

    // Slim Wave 1 transitional passphrase strip for opening/creating files
    container.appendChild(this.renderPassphraseStrip(this.tree));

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
    uploadBtn.appendChild(createNavIcon("upload", "hub-btn-icon"));
    uploadBtn.appendChild(el("span", undefined, "Upload"));
    uploadBtn.addEventListener("click", () => {
      this.newMenuOpen = false;
      this.updateNewMenuDom();
      this.host.setBanner(
        "Direct file upload from the desktop app is coming soon. Add files to your connected Veil sync folder to encrypt and sync them automatically.",
        null,
      );
      this.host.requestRender();
    });
    actions.appendChild(uploadBtn);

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
    if (choice === "wiki") {
      if (!this.tree) {
        this.host.setBanner(
          null,
          "Open a workspace first to create a new Wiki page.",
        );
        this.host.requestRender();
        return;
      }
      if (this.tree.access_mode !== "editable") {
        this.host.setBanner(
          null,
          "This workspace is view only. New Wiki pages require edit access.",
        );
        this.host.requestRender();
        return;
      }
      this.wikiCreateFormOpen = true;
      this.host.requestRender();
      return;
    }

    if (choice === "folder") {
      this.host.setBanner(
        "Folders are created automatically when you add a Wiki page or file inside a path (for example, Q4/Notes.md). Standalone empty folders are not yet supported.",
        null,
      );
      this.host.requestRender();
      return;
    }

    const kindLabel =
      choice === "docx"
        ? "Word document (.docx)"
        : choice === "xlsx"
          ? "Spreadsheet (.xlsx)"
          : "Presentation (.pptx)";
    this.host.setBanner(
      `Creating blank ${kindLabel} files directly in Veil is coming soon. Sync an existing file into your workspace to edit it here.`,
      null,
    );
    this.host.requestRender();
  }

  private renderWikiCreateForm(tree: WorkspaceTreeDto): HTMLElement {
    const form = el("form", "hub-inline-composer");
    form.setAttribute("aria-label", "Create Wiki Page");

    const header = el("div", "hub-inline-composer-head");
    const titleWrap = el("div", "hub-inline-composer-title");
    titleWrap.appendChild(createFileTypeIcon("md", "veil-file-icon-sm"));
    titleWrap.appendChild(
      el(
        "strong",
        undefined,
        `New Wiki Page in ${this.currentFolderPath === "/" ? tree.display_name : this.currentFolderPath}`,
      ),
    );
    header.appendChild(titleWrap);
    form.appendChild(header);

    const row = el("div", "form-inline");

    const titleField = el("label", "field");
    titleField.appendChild(el("span", "field-label", "Page title"));
    const titleInput = el("input", "field-input");
    titleInput.type = "text";
    titleInput.name = "wiki_page_title";
    titleInput.placeholder = "e.g. Q4 Board Notes";
    titleInput.autocomplete = "off";
    titleField.appendChild(titleInput);
    row.appendChild(titleField);

    const passField = el("label", "field");
    passField.appendChild(el("span", "field-label", "Passphrase"));
    const passInput = el("input", "field-input");
    passInput.type = "password";
    passInput.name = "wiki_page_passphrase";
    passInput.placeholder = "Enter encryption passphrase";
    passInput.autocomplete = "off";
    this.activeWikiPassphraseInput = passInput;
    passField.appendChild(passInput);
    row.appendChild(passField);

    const createBtn = el("button", "btn btn-primary", "Create Page");
    createBtn.type = "submit";
    createBtn.disabled = this.host.isBusy();
    row.appendChild(createBtn);

    const cancelBtn = el("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => {
      passInput.value = "";
      this.activeWikiPassphraseInput = null;
      this.wikiCreateFormOpen = false;
      this.host.requestRender();
    });
    row.appendChild(cancelBtn);

    form.appendChild(row);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const rawTitle = titleInput.value.trim();
      const passphrase =
        passInput.value || this.activePassphraseInput?.value || "";
      passInput.value = "";
      if (this.activePassphraseInput) {
        this.activePassphraseInput.value = "";
      }
      if (!rawTitle) {
        this.host.setBanner(null, "Enter a title for the new Wiki page.");
        this.host.requestRender();
        return;
      }
      if (!passphrase) {
        this.host.setBanner(
          null,
          "Enter your encryption passphrase to create the Wiki page.",
        );
        this.host.requestRender();
        return;
      }
      const virtualPath = buildWikiPageVirtualPath(
        this.currentFolderPath,
        rawTitle,
      );
      const heading = rawTitle.replace(/\.(md|markdown)$/i, "");
      const initialContent = `# ${heading}\n\n`;
      void this.handleCreateWikiPage(
        tree.workspace_id,
        virtualPath,
        initialContent,
        passphrase,
      );
    });

    return form;
  }

  private async handleCreateWikiPage(
    workspaceId: string,
    virtualPath: string,
    initialContent: string,
    passphrase: string,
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
      created = await wikiCreatePage({
        workspace_id: workspaceId,
        virtual_path: virtualPath,
        initial_content: initialContent,
        passphrase,
        device_id: this.getActiveDeviceId(),
        expected_session_id: sess.session_id,
      });
    });
    if (!created) {
      return;
    }
    const createdPage = created as Awaited<ReturnType<typeof wikiCreatePage>>;
    this.wikiCreateFormOpen = false;
    if (this.activeWikiPassphraseInput) {
      this.activeWikiPassphraseInput.value = "";
      this.activeWikiPassphraseInput = null;
    }
    const filename =
      createdPage.virtual_path.split("/").filter(Boolean).pop() ?? "Page.md";
    this.host.setBanner(`Created Wiki page "${filename}".`, null);
    const reloaded = await this.handleBrowseWorkspace(
      workspaceId,
      this.getActiveDeviceId(),
      passphrase,
    );
    if (!reloaded) {
      return;
    }
    await this.host.onOpenDocument(
      workspaceId,
      createdPage.resource_id,
      this.getActiveDeviceId(),
      passphrase,
      {
        effectivePermission: "edit",
        filename,
      },
    );
  }

  private renderUnlockWorkspaceCard(sess: SessionStateDto): HTMLElement {
    const card = el("div", "hub-unlock-card");
    card.appendChild(createNavIcon("lock", "hub-unlock-icon"));
    card.appendChild(el("h2", "hub-unlock-title", "Open an encrypted workspace"));
    card.appendChild(
      el(
        "p",
        "hub-unlock-subtitle",
        "Select a workspace and enter your encryption passphrase to view your files.",
      ),
    );

    const form = el("form", "form-stack hub-unlock-form");

    if (this.discovered.length > 0) {
      const selectField = el("label", "field");
      selectField.appendChild(el("span", "field-label", "Workspace"));
      const select = el("select", "field-input");
      select.name = "discovered_workspace";
      for (const ws of this.discovered) {
        const opt = el(
          "option",
          undefined,
          formatWorkspaceShortLabel(ws.workspace_id),
        );
        opt.value = ws.workspace_id;
        if (ws.workspace_id === this.workspaceIdInput) {
          opt.selected = true;
        }
        select.appendChild(opt);
      }
      select.addEventListener("change", () => {
        this.workspaceIdInput = select.value;
        wsInput.value = select.value;
      });
      selectField.appendChild(select);
      form.appendChild(selectField);
    }

    const wsWrap = el("label", "field");
    wsWrap.appendChild(
      el(
        "span",
        "field-label",
        this.discovered.length > 0 ? "Or enter workspace ID" : "Workspace",
      ),
    );
    const wsInput = el("input", "field-input mono");
    wsInput.type = "text";
    wsInput.name = "workspace_id";
    wsInput.placeholder = "ws_...";
    wsInput.autocomplete = "off";
    wsInput.value = this.workspaceIdInput;
    wsInput.addEventListener("input", () => {
      this.workspaceIdInput = wsInput.value;
    });
    wsWrap.appendChild(wsInput);
    form.appendChild(wsWrap);

    const passWrap = el("label", "field");
    passWrap.appendChild(el("span", "field-label", "Encryption passphrase"));
    const passInput = el("input", "field-input");
    passInput.type = "password";
    passInput.name = "passphrase";
    passInput.placeholder = "Enter your passphrase";
    passInput.autocomplete = "off";
    this.activePassphraseInput = passInput;
    passWrap.appendChild(passInput);
    form.appendChild(passWrap);

    // Optional device override kept tucked away so raw device IDs never clutter main workspace
    const advanced = el("details", "hub-advanced-disclosure");
    advanced.appendChild(el("summary", undefined, "Advanced options"));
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
    advanced.appendChild(devWrap);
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
        this.host.setBanner(
          `Found ${this.discovered.length} available workspace${this.discovered.length === 1 ? "" : "s"}.`,
          null,
        );
      });
    });
    btnRow.appendChild(refreshBtn);
    form.appendChild(btnRow);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const workspaceId = wsInput.value.trim();
      const deviceId = devInput.value.trim();
      const passphrase = passInput.value;
      passInput.value = "";
      this.workspaceIdInput = workspaceId;
      this.deviceIdInput = deviceId;
      void this.handleBrowseWorkspace(
        workspaceId,
        deviceId || undefined,
        passphrase,
      );
    });

    card.appendChild(form);
    return card;
  }

  private renderPassphraseStrip(tree: WorkspaceTreeDto): HTMLElement {
    const strip = el("form", "hub-passphrase-strip");

    const label = el("label", "hub-passphrase-label");
    label.appendChild(createNavIcon("lock", "hub-strip-icon"));
    const passInput = el("input", "field-input hub-passphrase-input");
    passInput.type = "password";
    passInput.name = "passphrase";
    passInput.placeholder = "Passphrase to open files or reload workspace";
    passInput.setAttribute("aria-label", "Encryption passphrase");
    passInput.autocomplete = "off";
    this.activePassphraseInput = passInput;
    label.appendChild(passInput);
    strip.appendChild(label);

    const reloadBtn = el("button", "btn btn-secondary btn-sm", "Reload");
    reloadBtn.type = "submit";
    reloadBtn.disabled = this.host.isBusy();
    strip.appendChild(reloadBtn);

    const closeWsBtn = el("button", "btn btn-ghost btn-sm", "Close Workspace");
    closeWsBtn.type = "button";
    closeWsBtn.disabled = this.host.isBusy();
    closeWsBtn.addEventListener("click", () => {
      void this.handleSwitchAndPurge(undefined);
    });
    strip.appendChild(closeWsBtn);

    strip.addEventListener("submit", (event) => {
      event.preventDefault();
      const passphrase = passInput.value;
      passInput.value = "";
      if (!passphrase) {
        this.host.setBanner(
          null,
          "Enter your encryption passphrase to reload the workspace.",
        );
        this.host.requestRender();
        return;
      }
      void this.handleBrowseWorkspace(
        tree.workspace_id,
        this.getActiveDeviceId(),
        passphrase,
      );
    });

    return strip;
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
        this.wikiCreateFormOpen = true;
        this.host.requestRender();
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
        if (item.kind === "folder") {
          this.navigateToFolder(item.virtualPath);
        } else {
          const hadContextMenu = this.openContextMenuKey !== null;
          if (hadContextMenu) {
            this.openContextMenuKey = null;
            this.updateFilesPaneDom();
          } else {
            this.syncSelectedItemClasses();
          }
          this.updateDetailsDrawerDom();
        }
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

      const primaryBtn = el(
        "button",
        item.isOpen ? "btn btn-danger btn-sm" : "btn btn-secondary btn-sm",
        item.kind === "folder" ? "Open" : item.isOpen ? "Close" : "Open",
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

      const titleEl = el("div", "hub-grid-card-name", item.name);
      titleEl.title = item.virtualPath;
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

    const primaryLabel =
      item.kind === "folder"
        ? "Open folder"
        : item.isOpen
          ? "Close"
          : "Open";
    addItem("open", primaryLabel, () => {
      this.triggerPrimaryItemAction(item, tree);
    });

    addItem("details", "Details", () => {
      this.selectedItemKey = item.key;
      this.setDetailsOpen(true);
    });

    const isReadOnly = item.effectivePermission !== "edit";
    addItem(
      "rename",
      "Rename",
      () => {
        this.host.setBanner(
          `Renaming "${item.name}" directly in the desktop app is coming soon.`,
          null,
        );
        this.host.requestRender();
      },
      isReadOnly,
    );

    addItem(
      "move",
      "Move",
      () => {
        this.host.setBanner(
          `Moving "${item.name}" directly in the desktop app is coming soon.`,
          null,
        );
        this.host.requestRender();
      },
      isReadOnly,
    );

    addItem(
      "delete",
      "Delete",
      () => {
        this.host.setBanner(
          `Deleting "${item.name}" directly in the desktop app is coming soon.`,
          null,
        );
        this.host.requestRender();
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
      void this.host.onCloseDocument(item.openDoc.document_session_id);
      return;
    }
    if (!item.resourceId) {
      this.host.setBanner(
        null,
        `Cannot open "${item.name}" because it has no indexed document identifier.`,
      );
      this.host.requestRender();
      return;
    }
    const pass = this.activePassphraseInput?.value ?? "";
    if (this.activePassphraseInput) {
      this.activePassphraseInput.value = "";
    }
    if (this.host.isDisplayProtectionBlocked?.()) {
      this.purgeUiState(false);
      this.host.requestRender();
      return;
    }
    if (!pass) {
      this.host.setBanner(
        null,
        "Enter your encryption passphrase above before opening a file.",
      );
      this.host.requestRender();
      return;
    }
    const resourceId = item.resourceId;
    const deviceId = this.deviceIdInput.trim();
    void this.openItemAndRecordRecent(item, tree, resourceId, deviceId, pass);
  }

  private async openItemAndRecordRecent(
    item: HubListItem,
    tree: WorkspaceTreeDto,
    resourceId: string,
    deviceId: string,
    passphrase: string,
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

    const hero = el("div", "hub-details-hero");
    hero.appendChild(createFileTypeIcon(model.iconKind, "veil-file-icon-xl"));
    hero.appendChild(el("p", "hub-details-filename", model.name));
    const e2ePill = el("span", "hub-e2e-pill");
    e2ePill.appendChild(createNavIcon("shield", "hub-e2e-icon"));
    e2ePill.appendChild(el("span", undefined, "End-to-end encrypted"));
    hero.appendChild(e2ePill);
    drawer.appendChild(hero);

    const metaList = el("dl", "hub-details-meta");
    const rows: Array<[string, string]> = [
      ["Size", model.sizeText],
      ["Last edited", model.lastEditedText],
      ["Version", model.versionText],
      ["Workspace", model.ownerWorkspaceText],
      ["Access", model.accessLabel],
      ["Location", model.virtualPath],
      ["Sync", model.syncLabel],
    ];
    for (const [k, v] of rows) {
      const row = el("div", "hub-details-row");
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
      this.workspaceIdInput = targetWorkspaceId ?? "";
      await this.host.refreshSnapshot();
      const closedNote =
        res.purged_document_sessions > 0
          ? ` Closed ${res.purged_document_sessions} open document${res.purged_document_sessions === 1 ? "" : "s"}.`
          : "";
      this.host.setBanner(
        `Workspace closed and cleared from memory.${closedNote}`,
        null,
      );
    });
  }

  private async handleBrowseWorkspace(
    workspaceId: string,
    deviceId: string | undefined,
    passphrase: string,
  ): Promise<boolean> {
    const preSession = this.host.getSession();
    if (!preSession || preSession.status !== "authenticated") {
      return false;
    }
    if (!workspaceId.trim() || !passphrase) {
      this.host.setBanner(
        null,
        "Workspace and encryption passphrase are required.",
      );
      this.host.requestRender();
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
        tree = await browseWorkspaceTree({
          workspace_id: workspaceId,
          device_id: deviceId,
          passphrase,
        });
      } catch (err) {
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
      this.currentFolderPath = "/";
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

      const closedNote =
        tree.purged_previous_document_sessions > 0
          ? ` Closed ${tree.purged_previous_document_sessions} document${tree.purged_previous_document_sessions === 1 ? "" : "s"} from the previous workspace.`
          : "";
      this.host.setBanner(
        `Opened "${tree.display_name}".${closedNote}`,
        null,
      );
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
