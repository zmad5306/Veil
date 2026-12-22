/**
 * Single-Window Tabbed Multi-Document Workspace Manager (Story #150, Epic #147).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports (stylesheet `tabWorkspace.css` is imported centrally in `main.ts`)
 *   so this module runs directly under Node 22 `--experimental-strip-types --test`.
 * - ZERO `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `.style.*`, `setAttribute("style", ...)`,
 *   `createElement("style")`, `localStorage`, `sessionStorage`, `window.prompt`, `Date.now()`,
 *   `fetch`, `createObjectURL`, `blob:`, or password inputs.
 * - Split View divider dragging snaps exclusively across static CSS grid classes
 *   `.split-ratio-30` .. `.split-ratio-70` (zero inline styles).
 * - Focus Mode toggles `.veil-focus-mode` while keeping watermarks and OS capture
 *   protection active at all times, and exits immediately on lock/logout/idle/capture-loss.
 */

import {
  createFileTypeIcon,
  createNavIcon,
  createVeilLogoMark,
  type FileIconKind,
} from "./icons.ts";
import type { CapabilityAccessMode } from "./ipc.ts";
import type { ToastTone } from "./jitAuth.ts";
import { attachDialogFocusTrap } from "./draftAutosave.ts";
import {
  formatEditAnywayHeaderNotice,
  formatReadOnlyHeaderNotice,
} from "./editLeaseModal.ts";

export const FILES_TAB_ID = "files" as const;

export type DocumentTabKind = "lok" | "wiki" | "viewer" | "editor";

export const SPLIT_RATIO_STEPS = [30, 35, 40, 45, 50, 55, 60, 65, 70] as const;
export type SplitRatioPercent = (typeof SPLIT_RATIO_STEPS)[number];
export type SplitRatioClass = `split-ratio-${SplitRatioPercent}`;

export const DOC_ZOOM_OPTIONS = [0.5, 0.75, 1.0, 1.25, 1.5, 2.0] as const;

export interface TabEditLeasePresence {
  holderLabel: string;
  mode: "edit_anyway" | "read_only";
}

export interface DocumentTabDescriptor {
  tabId: string;
  documentSessionId: string;
  workspaceId: string;
  resourceId: string;
  filename: string;
  virtualPath: string;
  mimeHint: string;
  iconKind: FileIconKind;
  kind: DocumentTabKind;
  accessMode: CapabilityAccessMode;
  dirty: boolean;
  hasLocalDraft?: boolean;
  openedReadOnly?: boolean;
  editLeasePresence?: TabEditLeasePresence | null;
  zoom: number;
  statusSummary: string;
  watermarkVerified: boolean;
  tamperLocked: boolean;
}

export type DirtyClosePromptState =
  | {
      kind: "single_tab";
      tabId: string;
      filename: string;
      hasLocalDraft?: boolean;
      busy: boolean;
      error: string | null;
    }
  | {
      kind: "window_close";
      dirtyTabIds: string[];
      filenames: string[];
      draftCount?: number;
      busy: boolean;
      error: string | null;
    };

export interface TabShortcutContext {
  key: string;
  code?: string;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  workspaceUnlocked: boolean;
  modalOpen: boolean;
  activeTabId: string;
  focusMode: boolean;
  lokCanvasHasFocus: boolean;
  targetTagName?: string | null;
  targetIsContentEditable?: boolean;
}

export type TabShortcutAction =
  | "close_active_tab"
  | "next_tab"
  | "prev_tab"
  | "jump_files_tab"
  | "toggle_focus_mode"
  | "exit_focus_mode";

export interface DocTabPaneRefs {
  paneEl: HTMLElement;
  headerEl: HTMLElement;
  presenceBannerHostEl: HTMLElement;
  recoveryBannerHostEl: HTMLElement;
  iconWrapEl?: HTMLElement;
  titleEl: HTMLElement;
  dirtyBadgeEl: HTMLElement;
  searchInputEl: HTMLInputElement;
  shieldBtn: HTMLButtonElement;
  shareBtn: HTMLButtonElement;
  zoomSelectEl: HTMLSelectElement;
  splitBtn: HTMLButtonElement;
  focusBtn: HTMLButtonElement;
  bodyEl: HTMLElement;
  statusBarEl: HTMLElement;
  statusTextEl: HTMLElement;
  zoomRangeEl: HTMLInputElement;
  zoomReadoutEl: HTMLElement;
}

export interface TabWorkspaceCallbacks {
  onStateChanged: () => void;
  onTabActivated?: (tabId: string) => void;
  onVisiblePanesChanged?: (visibleTabIds: string[]) => void;
  onSaveTab?: (tabId: string) => Promise<boolean>;
  onCloseTabConfirmed: (tabId: string) => Promise<void> | void;
  onFocusModeChanged?: (focusMode: boolean) => void;
  onOpenSecuritySettings?: () => void;
  onShareTab?: (tab: DocumentTabDescriptor) => void;
  onInDocSearch?: (tabId: string, query: string, focusMatch: boolean) => void;
  onZoomChange?: (tabId: string, zoom: number) => void;
  onToast?: (message: string, tone?: ToastTone) => void;
  onWindowCloseApproved?: () => void;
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

export function deriveTabIconKind(
  filename: string,
  mimeHint = "",
): FileIconKind {
  const lower = filename.trim().toLowerCase();
  const mime = mimeHint.trim().toLowerCase();
  if (lower.endsWith(".docx") || lower.endsWith(".doc") || lower.endsWith(".odt")) {
    return "docx";
  }
  if (lower.endsWith(".xlsx") || lower.endsWith(".xls") || lower.endsWith(".ods") || lower.endsWith(".csv")) {
    return "xlsx";
  }
  if (lower.endsWith(".pptx") || lower.endsWith(".ppt") || lower.endsWith(".odp")) {
    return "pptx";
  }
  if (lower.endsWith(".pdf") || mime.includes("pdf")) {
    return "pdf";
  }
  if (lower.endsWith(".md") || lower.endsWith(".markdown") || mime.includes("markdown")) {
    return "md";
  }
  if (
    lower.endsWith(".png") ||
    lower.endsWith(".jpg") ||
    lower.endsWith(".jpeg") ||
    lower.endsWith(".webp") ||
    lower.endsWith(".gif") ||
    lower.endsWith(".bmp") ||
    mime.startsWith("image/")
  ) {
    return "image";
  }
  return "generic";
}

export function snapSplitRatioPercent(rawPercent: number): SplitRatioPercent {
  if (!Number.isFinite(rawPercent)) {
    return 50;
  }
  const clamped = Math.min(70, Math.max(30, rawPercent));
  let best: SplitRatioPercent = 50;
  let bestDist = Number.POSITIVE_INFINITY;
  for (const step of SPLIT_RATIO_STEPS) {
    const dist = Math.abs(step - clamped);
    if (dist < bestDist) {
      bestDist = dist;
      best = step;
    }
  }
  return best;
}

export function computeSplitRatioFromPointer(
  clientX: number,
  containerLeft: number,
  containerWidth: number,
): SplitRatioPercent {
  if (!Number.isFinite(containerWidth) || containerWidth <= 0) {
    return 50;
  }
  const raw = ((clientX - containerLeft) / containerWidth) * 100;
  return snapSplitRatioPercent(raw);
}

export function splitRatioClassFor(percent: SplitRatioPercent): SplitRatioClass {
  return `split-ratio-${percent}`;
}

export function isReservedTabWorkspaceShortcutKey(evt: {
  key?: string | null;
  code?: string | null;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  altKey?: boolean;
}): boolean {
  const key = (evt.key ?? "").toLowerCase();
  const code = evt.code ?? "";
  const ctrl = Boolean(evt.ctrlKey);
  const meta = Boolean(evt.metaKey);
  const shift = Boolean(evt.shiftKey);
  const alt = Boolean(evt.altKey);
  const primaryMod = ctrl || meta;

  if (!ctrl && !meta && !alt && !shift && (key === "f11" || code === "F11")) {
    return true;
  }
  if (primaryMod && shift && !alt && (key === "f" || code === "KeyF")) {
    return true;
  }
  if (primaryMod && !alt && !shift && (key === "w" || code === "KeyW")) {
    return true;
  }
  if (primaryMod && !alt && (key === "tab" || code === "Tab")) {
    return true;
  }
  if (primaryMod && !alt && !shift && (key === "1" || code === "Digit1")) {
    return true;
  }
  return false;
}

export function classifyTabWorkspaceShortcut(
  ctx: TabShortcutContext,
): TabShortcutAction | null {
  if (!ctx.workspaceUnlocked || ctx.modalOpen) {
    return null;
  }

  const key = (ctx.key ?? "").toLowerCase();
  const code = ctx.code ?? "";
  const primaryMod = ctx.ctrlKey || ctx.metaKey;

  // F11 or Ctrl/Cmd+Shift+F -> Full-Screen Focus Mode toggle
  const isF11 =
    !ctx.ctrlKey &&
    !ctx.metaKey &&
    !ctx.altKey &&
    !ctx.shiftKey &&
    (key === "f11" || code === "F11");
  const isModShiftF =
    primaryMod &&
    ctx.shiftKey &&
    !ctx.altKey &&
    (key === "f" || code === "KeyF");
  if (isF11 || isModShiftF) {
    if (ctx.activeTabId !== FILES_TAB_ID || ctx.focusMode) {
      return "toggle_focus_mode";
    }
    return null;
  }

  // Ctrl/Cmd+W -> Close active document tab (safe no-op on pinned Files tab)
  if (
    primaryMod &&
    !ctx.altKey &&
    !ctx.shiftKey &&
    (key === "w" || code === "KeyW")
  ) {
    return ctx.activeTabId !== FILES_TAB_ID ? "close_active_tab" : null;
  }

  // Ctrl/Cmd+Tab and Ctrl/Cmd+Shift+Tab -> cycle tabs
  if (primaryMod && !ctx.altKey && (key === "tab" || code === "Tab")) {
    return ctx.shiftKey ? "prev_tab" : "next_tab";
  }

  // Ctrl/Cmd+1 -> jump to pinned Files tab
  if (
    primaryMod &&
    !ctx.altKey &&
    !ctx.shiftKey &&
    (key === "1" || code === "Digit1")
  ) {
    return "jump_files_tab";
  }

  return null;
}

function closestZoomOption(zoom: number): string {
  const pct = Math.round(zoom * 100);
  let nearest: number = DOC_ZOOM_OPTIONS[2] * 100;
  let best = Number.POSITIVE_INFINITY;
  for (const opt of DOC_ZOOM_OPTIONS) {
    const candidate = Math.round(opt * 100);
    const diff = Math.abs(candidate - pct);
    if (diff < best) {
      best = diff;
      nearest = candidate;
    }
  }
  return String(nearest);
}

export class TabWorkspaceManager {
  private readonly callbacks: TabWorkspaceCallbacks;
  private tabs: DocumentTabDescriptor[] = [];
  private activeTabId: string = FILES_TAB_ID;
  private focusedPaneTabId: string = FILES_TAB_ID;
  private focusMode = false;
  private splitSecondaryTabId: string | null = null;
  private splitRatioPercent: SplitRatioPercent = 50;
  private overflowMenuOpen = false;
  private tabContextMenuTabId: string | null = null;
  private dirtyClosePrompt: DirtyClosePromptState | null = null;

  private readonly tabPanes = new Map<string, HTMLElement>();
  private readonly tabPaneRefs = new Map<string, DocTabPaneRefs>();

  // Persistent stage slots so switching tabs moves DOM nodes without destroying canvases/inputs.
  private stageRootEl: HTMLElement | null = null;
  private splitContainerEl: HTMLElement | null = null;
  private primarySlotEl: HTMLElement | null = null;
  private dividerEl: HTMLElement | null = null;
  private secondarySlotEl: HTMLElement | null = null;
  private hiddenPoolEl: HTMLElement | null = null;
  private isDraggingSplit = false;
  private activeSplitDragCleanup: (() => void) | null = null;
  private dirtyPromptPreviouslyFocused: HTMLElement | null = null;
  private dirtyPromptGeneration = 0;

  constructor(callbacks: TabWorkspaceCallbacks) {
    this.callbacks = callbacks;
  }

  private captureDirtyPromptFocus(): void {
    const wasClosed = this.dirtyClosePrompt === null;
    this.dirtyPromptGeneration += 1;
    if (!wasClosed) {
      return;
    }
    if (
      typeof document !== "undefined" &&
      document.activeElement &&
      typeof (document.activeElement as HTMLElement).focus === "function"
    ) {
      this.dirtyPromptPreviouslyFocused = document.activeElement as HTMLElement;
    } else {
      this.dirtyPromptPreviouslyFocused = null;
    }
  }

  private restoreDirtyPromptFocus(): void {
    this.dirtyPromptGeneration += 1;
    const prev = this.dirtyPromptPreviouslyFocused;
    this.dirtyPromptPreviouslyFocused = null;
    if (
      prev &&
      typeof prev.focus === "function" &&
      prev.isConnected !== false
    ) {
      prev.focus();
    }
  }

  getTabs(): readonly DocumentTabDescriptor[] {
    return this.tabs;
  }

  getTab(tabId: string): DocumentTabDescriptor | null {
    return this.tabs.find((t) => t.tabId === tabId) ?? null;
  }

  findTabByResource(
    workspaceId: string,
    resourceId: string,
  ): DocumentTabDescriptor | null {
    return (
      this.tabs.find(
        (t) => t.workspaceId === workspaceId && t.resourceId === resourceId,
      ) ?? null
    );
  }

  getActiveTabId(): string {
    return this.activeTabId;
  }

  getFocusedPaneTabId(): string {
    if (
      this.focusedPaneTabId !== FILES_TAB_ID &&
      (this.focusedPaneTabId === this.activeTabId ||
        this.focusedPaneTabId === this.splitSecondaryTabId)
    ) {
      return this.focusedPaneTabId;
    }
    return this.activeTabId;
  }

  isFilesTabActive(): boolean {
    return this.activeTabId === FILES_TAB_ID;
  }

  isFocusMode(): boolean {
    return this.focusMode;
  }

  isSplitViewActive(): boolean {
    return (
      this.activeTabId !== FILES_TAB_ID &&
      this.splitSecondaryTabId !== null &&
      this.splitSecondaryTabId !== this.activeTabId &&
      this.getTab(this.splitSecondaryTabId) !== null
    );
  }

  getSplitSecondaryTabId(): string | null {
    return this.isSplitViewActive() ? this.splitSecondaryTabId : null;
  }

  getSplitRatioPercent(): SplitRatioPercent {
    return this.splitRatioPercent;
  }

  getVisibleDocumentTabIds(): string[] {
    if (this.activeTabId === FILES_TAB_ID) {
      return [];
    }
    if (this.isSplitViewActive() && this.splitSecondaryTabId) {
      return [this.activeTabId, this.splitSecondaryTabId];
    }
    return [this.activeTabId];
  }

  hasDirtyTabs(): boolean {
    return this.tabs.some((t) => t.dirty);
  }

  getDirtyTabs(): DocumentTabDescriptor[] {
    return this.tabs.filter((t) => t.dirty);
  }

  hasPendingDirtyClosePrompt(): boolean {
    return this.dirtyClosePrompt !== null;
  }

  getDirtyClosePrompt(): DirtyClosePromptState | null {
    return this.dirtyClosePrompt;
  }

  hasOpenTransientMenu(): boolean {
    return this.overflowMenuOpen || this.tabContextMenuTabId !== null;
  }

  closeTransientMenus(): boolean {
    if (!this.overflowMenuOpen && this.tabContextMenuTabId === null) {
      return false;
    }
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;
    this.callbacks.onStateChanged();
    return true;
  }

  getPaneRefs(tabId: string): DocTabPaneRefs | null {
    return this.tabPaneRefs.get(tabId) ?? null;
  }

  /**
   * Mounts or clears a CSP-safe recovery/conflict banner inside `.doc-tab-pane`
   * strictly outside any `#44` editor watermark host.
   */
  setTabRecoveryBanner(tabId: string, bannerEl: HTMLElement | null): void {
    const refs = this.tabPaneRefs.get(tabId);
    if (!refs) {
      return;
    }
    if (bannerEl) {
      refs.recoveryBannerHostEl.replaceChildren(bannerEl);
    } else {
      refs.recoveryBannerHostEl.replaceChildren();
    }
  }

  clearAllRecoveryBanners(): void {
    for (const refs of this.tabPaneRefs.values()) {
      refs.recoveryBannerHostEl.replaceChildren();
    }
  }

  /**
   * Re-keys an existing open tab onto a new `document_session_id` (e.g., when
   * an in-place `restore_document_draft` transitions a diverged live session).
   */
  rekeyTab(oldTabId: string, newDocumentSessionId: string): boolean {
    if (!oldTabId || !newDocumentSessionId || oldTabId === newDocumentSessionId) {
      return false;
    }
    const tab = this.getTab(oldTabId);
    if (!tab || this.getTab(newDocumentSessionId)) {
      return false;
    }
    tab.tabId = newDocumentSessionId;
    tab.documentSessionId = newDocumentSessionId;

    const paneEl = this.tabPanes.get(oldTabId);
    if (paneEl) {
      this.tabPanes.delete(oldTabId);
      paneEl.setAttribute("data-tab-pane-id", newDocumentSessionId);
      this.tabPanes.set(newDocumentSessionId, paneEl);
    }
    const refs = this.tabPaneRefs.get(oldTabId);
    if (refs) {
      this.tabPaneRefs.delete(oldTabId);
      refs.headerEl.setAttribute("data-doc-tab-header", newDocumentSessionId);
      refs.dirtyBadgeEl.setAttribute("data-tab-dirty-badge", newDocumentSessionId);
      refs.presenceBannerHostEl.setAttribute(
        "data-doc-tab-presence-host",
        newDocumentSessionId,
      );
      refs.recoveryBannerHostEl.setAttribute(
        "data-doc-tab-recovery-host",
        newDocumentSessionId,
      );
      refs.bodyEl.setAttribute("data-doc-tab-body", newDocumentSessionId);
      refs.statusBarEl.setAttribute("data-doc-tab-status", newDocumentSessionId);
      this.tabPaneRefs.set(newDocumentSessionId, refs);
    }
    if (this.activeTabId === oldTabId) {
      this.activeTabId = newDocumentSessionId;
    }
    if (this.focusedPaneTabId === oldTabId) {
      this.focusedPaneTabId = newDocumentSessionId;
    }
    if (this.splitSecondaryTabId === oldTabId) {
      this.splitSecondaryTabId = newDocumentSessionId;
    }
    if (this.tabContextMenuTabId === oldTabId) {
      this.tabContextMenuTabId = newDocumentSessionId;
    }
    if (
      this.dirtyClosePrompt?.kind === "single_tab" &&
      this.dirtyClosePrompt.tabId === oldTabId
    ) {
      this.dirtyClosePrompt.tabId = newDocumentSessionId;
    } else if (this.dirtyClosePrompt?.kind === "window_close") {
      this.dirtyClosePrompt.dirtyTabIds = this.dirtyClosePrompt.dirtyTabIds.map(
        (id) => (id === oldTabId ? newDocumentSessionId : id),
      );
    }
    this.syncAllPaneHeaders();
    this.callbacks.onStateChanged();
    return true;
  }

  /**
   * Builds a persistent `.doc-tab-pane` with compact Office-style document header,
   * CSP-safe recovery banner host (strictly outside watermark hosts),
   * elevated canvas body host, and minimal bottom status bar.
   */
  createDocumentTabPane(
    desc: DocumentTabDescriptor,
    bodyContentEl: HTMLElement,
  ): DocTabPaneRefs {
    const paneEl = el("div", "doc-tab-pane");
    paneEl.setAttribute("data-tab-pane-id", desc.tabId);
    paneEl.setAttribute("data-tab-kind", desc.kind);
    paneEl.setAttribute("data-tab-access-mode", desc.accessMode);

    const resolveCurrentTabId = (): string =>
      paneEl.getAttribute("data-tab-pane-id") ?? desc.tabId;

    paneEl.addEventListener("pointerdown", () => {
      const currentTabId = resolveCurrentTabId();
      if (this.focusedPaneTabId !== currentTabId) {
        this.focusedPaneTabId = currentTabId;
        this.syncPaneFocusClasses();
      }
    });

    // 1. Compact Office-style Document Header
    const headerEl = el("header", "doc-tab-header");
    headerEl.setAttribute("data-doc-tab-header", desc.tabId);

    const leftGroup = el("div", "doc-tab-header-left");
    const iconWrapEl = el("span", "doc-tab-icon-wrap");
    iconWrapEl.setAttribute("data-icon-kind", desc.iconKind);
    iconWrapEl.appendChild(createFileTypeIcon(desc.iconKind, "veil-file-icon-sm"));
    leftGroup.appendChild(iconWrapEl);

    const titleEl = el("span", "doc-tab-title", desc.filename);
    titleEl.title = desc.virtualPath || desc.filename;
    leftGroup.appendChild(titleEl);

    const dirtyBadgeEl = el("span", "doc-tab-badge");
    dirtyBadgeEl.setAttribute("data-tab-dirty-badge", desc.tabId);
    leftGroup.appendChild(dirtyBadgeEl);
    headerEl.appendChild(leftGroup);

    const centerGroup = el("div", "doc-tab-header-center");
    const searchWrap = el("div", "doc-tab-search-wrap");
    searchWrap.appendChild(createNavIcon("search", "doc-tab-search-icon"));
    const searchInputEl = el("input", "doc-tab-search-input");
    searchInputEl.type = "search";
    searchInputEl.placeholder = "Find in document…";
    searchInputEl.setAttribute("aria-label", `Find in ${desc.filename}`);
    searchInputEl.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        this.callbacks.onInDocSearch?.(
          resolveCurrentTabId(),
          searchInputEl.value,
          true,
        );
      }
    });
    searchInputEl.addEventListener("input", () => {
      this.callbacks.onInDocSearch?.(
        resolveCurrentTabId(),
        searchInputEl.value,
        false,
      );
    });
    searchWrap.appendChild(searchInputEl);
    centerGroup.appendChild(searchWrap);
    headerEl.appendChild(centerGroup);

    const rightGroup = el("div", "doc-tab-header-right");

    const shieldBtn = el("button", "doc-tab-icon-btn doc-tab-shield-btn");
    shieldBtn.type = "button";
    shieldBtn.setAttribute("data-tab-action", "security");
    shieldBtn.title = "End-to-end encrypted — Open Security & Settings";
    shieldBtn.setAttribute("aria-label", "Security & Settings");
    shieldBtn.appendChild(el("span", "doc-tab-shield-dot"));
    shieldBtn.appendChild(createNavIcon("shield", "veil-icon-sm"));
    shieldBtn.addEventListener("click", () => {
      this.callbacks.onOpenSecuritySettings?.();
    });
    rightGroup.appendChild(shieldBtn);

    const shareBtn = el("button", "doc-tab-action-btn doc-tab-share-btn");
    shareBtn.type = "button";
    shareBtn.setAttribute("data-tab-action", "share");
    shareBtn.title = `Share ${desc.filename}`;
    shareBtn.appendChild(createNavIcon("share", "veil-icon-sm"));
    shareBtn.appendChild(el("span", undefined, "Share"));
    shareBtn.addEventListener("click", () => {
      const latest = this.getTab(resolveCurrentTabId()) ?? desc;
      this.callbacks.onShareTab?.(latest);
    });
    rightGroup.appendChild(shareBtn);

    const zoomSelectEl = el("select", "doc-tab-zoom-select");
    zoomSelectEl.setAttribute("aria-label", "Document zoom");
    for (const opt of DOC_ZOOM_OPTIONS) {
      const pct = Math.round(opt * 100);
      const option = el("option", undefined, `${pct}%`);
      option.value = String(pct);
      zoomSelectEl.appendChild(option);
    }
    zoomSelectEl.value = closestZoomOption(desc.zoom);
    zoomSelectEl.addEventListener("change", () => {
      const parsed = Number.parseInt(zoomSelectEl.value, 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        this.callbacks.onZoomChange?.(resolveCurrentTabId(), parsed / 100);
      }
    });
    rightGroup.appendChild(zoomSelectEl);

    const splitBtn = el("button", "doc-tab-icon-btn doc-tab-split-btn");
    splitBtn.type = "button";
    splitBtn.setAttribute("data-tab-action", "split");
    splitBtn.setAttribute("aria-pressed", "false");
    splitBtn.setAttribute("aria-label", "Toggle Split View");
    splitBtn.title = "Split View";
    splitBtn.appendChild(createNavIcon("split_view", "veil-icon-sm"));
    splitBtn.addEventListener("click", () => {
      this.toggleSplitView();
    });
    rightGroup.appendChild(splitBtn);

    const focusBtn = el("button", "doc-tab-action-btn doc-tab-focus-btn");
    focusBtn.type = "button";
    focusBtn.setAttribute("data-tab-action", "focus");
    focusBtn.setAttribute("aria-pressed", "false");
    focusBtn.title = "Full-Screen Focus (F11 / Ctrl+Shift+F)";
    focusBtn.addEventListener("click", () => {
      this.toggleFocusMode();
    });
    rightGroup.appendChild(focusBtn);

    headerEl.appendChild(rightGroup);
    paneEl.appendChild(headerEl);

    // 1a. Per-Document Concurrent Editing Presence Host (strictly outside #44 watermark hosts)
    const presenceBannerHostEl = el("div", "doc-tab-presence-host");
    presenceBannerHostEl.setAttribute("data-doc-tab-presence-host", desc.tabId);
    paneEl.appendChild(presenceBannerHostEl);

    // 1b. Per-Document Local Draft Recovery Banner Host (strictly outside #44 watermark hosts)
    const recoveryBannerHostEl = el("div", "doc-tab-recovery-host");
    recoveryBannerHostEl.setAttribute("data-doc-tab-recovery-host", desc.tabId);
    paneEl.appendChild(recoveryBannerHostEl);

    // 2. Elevated Document Canvas Host
    const bodyEl = el("div", "doc-tab-body");
    bodyEl.setAttribute("data-doc-tab-body", desc.tabId);
    bodyEl.appendChild(bodyContentEl);
    paneEl.appendChild(bodyEl);

    // 3. Minimal Bottom Status Bar
    const statusBarEl = el("footer", "doc-tab-status-bar");
    statusBarEl.setAttribute("data-doc-tab-status", desc.tabId);

    const statusLeft = el("div", "doc-tab-status-left");
    const statusTextEl = el("span", "doc-tab-status-summary", desc.statusSummary);
    statusLeft.appendChild(statusTextEl);
    statusLeft.appendChild(
      el("span", "doc-tab-status-encrypted", "End-to-end encrypted"),
    );
    statusBarEl.appendChild(statusLeft);

    const statusRight = el("div", "doc-tab-status-right");
    const zoomRangeEl = el("input", "doc-tab-zoom-range");
    zoomRangeEl.type = "range";
    zoomRangeEl.min = "50";
    zoomRangeEl.max = "200";
    zoomRangeEl.step = "25";
    zoomRangeEl.value = closestZoomOption(desc.zoom);
    zoomRangeEl.setAttribute("aria-label", "Zoom level");
    zoomRangeEl.addEventListener("input", () => {
      const parsed = Number.parseInt(zoomRangeEl.value, 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        this.callbacks.onZoomChange?.(resolveCurrentTabId(), parsed / 100);
      }
    });
    const zoomReadoutEl = el(
      "span",
      "doc-tab-zoom-readout mono",
      `${Math.round(desc.zoom * 100)}%`,
    );
    statusRight.appendChild(zoomRangeEl);
    statusRight.appendChild(zoomReadoutEl);
    statusBarEl.appendChild(statusRight);
    paneEl.appendChild(statusBarEl);

    const refs: DocTabPaneRefs = {
      paneEl,
      headerEl,
      presenceBannerHostEl,
      recoveryBannerHostEl,
      iconWrapEl,
      titleEl,
      dirtyBadgeEl,
      searchInputEl,
      shieldBtn,
      shareBtn,
      zoomSelectEl,
      splitBtn,
      focusBtn,
      bodyEl,
      statusBarEl,
      statusTextEl,
      zoomRangeEl,
      zoomReadoutEl,
    };

    this.tabPaneRefs.set(desc.tabId, refs);
    this.syncHeaderChromeForTab(desc, refs);
    return refs;
  }

  private syncHeaderChromeForTab(
    tab: DocumentTabDescriptor,
    refs: DocTabPaneRefs,
  ): void {
    refs.titleEl.textContent = tab.filename;
    refs.titleEl.title = tab.virtualPath || tab.filename;
    refs.searchInputEl.setAttribute("aria-label", `Find in ${tab.filename}`);
    refs.shareBtn.title = `Share ${tab.filename}`;
    if (
      refs.iconWrapEl &&
      refs.iconWrapEl.getAttribute("data-icon-kind") !== tab.iconKind
    ) {
      refs.iconWrapEl.setAttribute("data-icon-kind", tab.iconKind);
      refs.iconWrapEl.replaceChildren(
        createFileTypeIcon(tab.iconKind, "veil-file-icon-sm"),
      );
    }

    const clearReadOnlyAttr = (): void => {
      if (typeof refs.paneEl.removeAttribute === "function") {
        refs.paneEl.removeAttribute("data-tab-read-only");
      }
    };
    if (tab.accessMode === "view_only" || tab.kind === "viewer") {
      if (tab.openedReadOnly || tab.kind !== "viewer") {
        refs.dirtyBadgeEl.textContent = "Read-Only";
        refs.dirtyBadgeEl.className = "doc-tab-badge doc-badge-read-only";
        refs.dirtyBadgeEl.setAttribute("data-tab-dirty-state", "read_only");
        refs.paneEl.setAttribute("data-tab-read-only", "true");
      } else {
        refs.dirtyBadgeEl.textContent = "View only";
        refs.dirtyBadgeEl.className = "doc-tab-badge doc-badge-view-only";
        refs.dirtyBadgeEl.setAttribute("data-tab-dirty-state", "view_only");
        clearReadOnlyAttr();
      }
    } else if (tab.dirty) {
      refs.dirtyBadgeEl.textContent = "Unsaved changes";
      refs.dirtyBadgeEl.className = "doc-tab-badge doc-badge-dirty";
      refs.dirtyBadgeEl.setAttribute("data-tab-dirty-state", "dirty");
      clearReadOnlyAttr();
    } else {
      refs.dirtyBadgeEl.textContent = "Saved";
      refs.dirtyBadgeEl.className = "doc-tab-badge doc-badge-clean";
      refs.dirtyBadgeEl.setAttribute("data-tab-dirty-state", "clean");
      clearReadOnlyAttr();
    }

    const presence = tab.editLeasePresence;
    if (presence && presence.holderLabel.trim().length > 0) {
      const modeClass =
        presence.mode === "edit_anyway"
          ? "doc-tab-presence-banner doc-tab-presence-edit-anyway"
          : "doc-tab-presence-banner doc-tab-presence-read-only";
      const message =
        presence.mode === "edit_anyway"
          ? formatEditAnywayHeaderNotice(presence.holderLabel)
          : formatReadOnlyHeaderNotice(presence.holderLabel);
      const strip = el("div", modeClass, message);
      strip.setAttribute("role", "status");
      strip.setAttribute("data-doc-tab-presence-mode", presence.mode);
      refs.presenceBannerHostEl.replaceChildren(strip);
    } else {
      refs.presenceBannerHostEl.replaceChildren();
    }

    const pct = Math.round(tab.zoom * 100);
    refs.zoomSelectEl.value = closestZoomOption(tab.zoom);
    refs.zoomRangeEl.value = closestZoomOption(tab.zoom);
    refs.zoomReadoutEl.textContent = `${pct}%`;
    refs.statusTextEl.textContent = tab.statusSummary;

    const splitActive = this.isSplitViewActive();
    refs.splitBtn.setAttribute("aria-pressed", String(splitActive));
    refs.splitBtn.classList.toggle("is-active", splitActive);

    refs.focusBtn.setAttribute("aria-pressed", String(this.focusMode));
    refs.focusBtn.classList.toggle("is-active", this.focusMode);
    refs.focusBtn.replaceChildren();
    refs.focusBtn.appendChild(
      createNavIcon(
        this.focusMode ? "focus_exit" : "focus_enter",
        "veil-icon-sm",
      ),
    );
    if (this.focusMode) {
      refs.focusBtn.appendChild(el("span", undefined, "Exit Focus"));
      refs.focusBtn.title = "Exit Focus Mode (F11 / Ctrl+Shift+F)";
    } else {
      refs.focusBtn.title = "Full-Screen Focus (F11 / Ctrl+Shift+F)";
    }

    refs.shieldBtn.classList.toggle("is-degraded", tab.tamperLocked);
  }

  private syncAllPaneHeaders(): void {
    for (const tab of this.tabs) {
      const refs = this.tabPaneRefs.get(tab.tabId);
      if (refs) {
        this.syncHeaderChromeForTab(tab, refs);
      }
    }
    this.syncPaneFocusClasses();
  }

  private syncPaneFocusClasses(): void {
    const focusedId = this.getFocusedPaneTabId();
    const splitActive = this.isSplitViewActive();
    for (const [tabId, paneEl] of this.tabPanes.entries()) {
      paneEl.classList.toggle(
        "doc-tab-pane-focused",
        splitActive && tabId === focusedId,
      );
    }
  }

  openOrFocusTab(
    desc: DocumentTabDescriptor,
    paneEl: HTMLElement,
    options?: { openToSide?: boolean },
  ): { created: boolean; tabId: string } {
    const existing =
      this.tabs.find(
        (t) =>
          t.documentSessionId === desc.documentSessionId ||
          (t.workspaceId === desc.workspaceId &&
            t.resourceId === desc.resourceId),
      ) ?? null;

    if (existing) {
      this.overflowMenuOpen = false;
      this.tabContextMenuTabId = null;
      if (
        options?.openToSide &&
        this.activeTabId !== FILES_TAB_ID &&
        this.activeTabId !== existing.tabId
      ) {
        this.splitSecondaryTabId = existing.tabId;
        this.focusedPaneTabId = existing.tabId;
        this.syncAllPaneHeaders();
        this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
        this.callbacks.onStateChanged();
        return { created: false, tabId: existing.tabId };
      }
      this.activateTab(existing.tabId);
      return { created: false, tabId: existing.tabId };
    }

    this.tabs.push({ ...desc });
    this.tabPanes.set(desc.tabId, paneEl);
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;

    if (
      options?.openToSide &&
      this.activeTabId !== FILES_TAB_ID &&
      this.activeTabId !== desc.tabId
    ) {
      this.splitSecondaryTabId = desc.tabId;
      this.focusedPaneTabId = desc.tabId;
    } else {
      if (this.splitSecondaryTabId === desc.tabId) {
        this.splitSecondaryTabId = null;
      }
      this.activeTabId = desc.tabId;
      this.focusedPaneTabId = desc.tabId;
    }

    this.syncAllPaneHeaders();
    this.callbacks.onTabActivated?.(this.activeTabId);
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return { created: true, tabId: desc.tabId };
  }

  updateTabMeta(
    tabId: string,
    patch: Partial<
      Pick<
        DocumentTabDescriptor,
        | "dirty"
        | "hasLocalDraft"
        | "openedReadOnly"
        | "editLeasePresence"
        | "zoom"
        | "statusSummary"
        | "watermarkVerified"
        | "tamperLocked"
        | "filename"
        | "virtualPath"
        | "iconKind"
        | "mimeHint"
      >
    >,
  ): boolean {
    const tab = this.getTab(tabId);
    if (!tab) {
      return false;
    }
    let changed = false;
    let tabBarChanged = false;
    if (patch.dirty !== undefined && tab.dirty !== patch.dirty) {
      tab.dirty = patch.dirty;
      changed = true;
      tabBarChanged = true;
    }
    if (
      patch.hasLocalDraft !== undefined &&
      Boolean(tab.hasLocalDraft) !== patch.hasLocalDraft
    ) {
      tab.hasLocalDraft = patch.hasLocalDraft;
      changed = true;
    }
    if (patch.zoom !== undefined && tab.zoom !== patch.zoom) {
      tab.zoom = patch.zoom;
      changed = true;
    }
    if (
      patch.statusSummary !== undefined &&
      tab.statusSummary !== patch.statusSummary
    ) {
      tab.statusSummary = patch.statusSummary;
      changed = true;
    }
    if (
      patch.watermarkVerified !== undefined &&
      tab.watermarkVerified !== patch.watermarkVerified
    ) {
      tab.watermarkVerified = patch.watermarkVerified;
      changed = true;
    }
    if (
      patch.tamperLocked !== undefined &&
      tab.tamperLocked !== patch.tamperLocked
    ) {
      tab.tamperLocked = patch.tamperLocked;
      changed = true;
    }
    if (patch.filename !== undefined && tab.filename !== patch.filename) {
      tab.filename = patch.filename;
      changed = true;
      tabBarChanged = true;
    }
    if (
      patch.virtualPath !== undefined &&
      tab.virtualPath !== patch.virtualPath
    ) {
      tab.virtualPath = patch.virtualPath;
      changed = true;
      tabBarChanged = true;
    }
    if (patch.iconKind !== undefined && tab.iconKind !== patch.iconKind) {
      tab.iconKind = patch.iconKind;
      changed = true;
      tabBarChanged = true;
    }
    if (patch.mimeHint !== undefined && tab.mimeHint !== patch.mimeHint) {
      tab.mimeHint = patch.mimeHint;
      changed = true;
    }
    if (
      patch.openedReadOnly !== undefined &&
      Boolean(tab.openedReadOnly) !== patch.openedReadOnly
    ) {
      tab.openedReadOnly = patch.openedReadOnly;
      changed = true;
    }
    if (patch.editLeasePresence !== undefined) {
      const prev = tab.editLeasePresence ?? null;
      const next = patch.editLeasePresence ?? null;
      const samePresence =
        prev === next ||
        (prev !== null &&
          next !== null &&
          prev.holderLabel === next.holderLabel &&
          prev.mode === next.mode);
      if (!samePresence) {
        tab.editLeasePresence = next;
        changed = true;
      }
    }

    if (!changed) {
      return false;
    }
    const refs = this.tabPaneRefs.get(tabId);
    if (refs) {
      this.syncHeaderChromeForTab(tab, refs);
    }
    if (tabBarChanged) {
      this.callbacks.onStateChanged();
    }
    return true;
  }

  activateTab(tabId: string): boolean {
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;

    if (tabId === FILES_TAB_ID) {
      this.activeSplitDragCleanup?.();
      const wasFocus = this.focusMode;
      this.activeTabId = FILES_TAB_ID;
      this.focusedPaneTabId = FILES_TAB_ID;
      if (wasFocus) {
        this.focusMode = false;
        this.callbacks.onFocusModeChanged?.(false);
      }
      this.syncAllPaneHeaders();
      this.callbacks.onTabActivated?.(FILES_TAB_ID);
      this.callbacks.onVisiblePanesChanged?.([]);
      this.callbacks.onStateChanged();
      return true;
    }

    const target = this.getTab(tabId);
    if (!target) {
      return false;
    }

    if (this.splitSecondaryTabId === tabId) {
      // If clicking the tab currently in the secondary split pane, focus it cleanly
      // without duplicating the same document in both panes.
      if (
        this.activeTabId !== FILES_TAB_ID &&
        this.activeTabId !== tabId &&
        this.getTab(this.activeTabId)
      ) {
        const previousPrimary = this.activeTabId;
        this.activeTabId = tabId;
        this.splitSecondaryTabId = previousPrimary;
      } else {
        this.activeTabId = tabId;
        this.splitSecondaryTabId = null;
      }
    } else {
      this.activeTabId = tabId;
    }
    this.focusedPaneTabId = tabId;

    this.syncAllPaneHeaders();
    this.callbacks.onTabActivated?.(tabId);
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return true;
  }

  cycleTab(direction: 1 | -1): string {
    const order: string[] = [FILES_TAB_ID, ...this.tabs.map((t) => t.tabId)];
    const currentIndex = Math.max(0, order.indexOf(this.activeTabId));
    const nextIndex = (currentIndex + direction + order.length) % order.length;
    const nextId = order[nextIndex] ?? FILES_TAB_ID;
    this.activateTab(nextId);
    return nextId;
  }

  setFocusMode(enabled: boolean): boolean {
    if (enabled && this.activeTabId === FILES_TAB_ID) {
      return false;
    }
    if (this.focusMode === enabled) {
      return this.focusMode;
    }
    this.focusMode = enabled;
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;
    this.syncAllPaneHeaders();
    this.callbacks.onFocusModeChanged?.(this.focusMode);
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return this.focusMode;
  }

  toggleFocusMode(): boolean {
    return this.setFocusMode(!this.focusMode);
  }

  toggleSplitView(explicitSecondaryId?: string): boolean {
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;

    if (explicitSecondaryId) {
      return this.openTabToSide(explicitSecondaryId);
    }

    if (this.isSplitViewActive()) {
      this.activeSplitDragCleanup?.();
      this.splitSecondaryTabId = null;
      this.focusedPaneTabId = this.activeTabId;
      this.syncAllPaneHeaders();
      this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
      this.callbacks.onStateChanged();
      return false;
    }

    if (this.activeTabId === FILES_TAB_ID || this.tabs.length < 2) {
      this.callbacks.onToast?.(
        "Open a second document to use Split View.",
        "info",
      );
      return false;
    }

    const sibling = this.tabs.find((t) => t.tabId !== this.activeTabId);
    if (!sibling) {
      return false;
    }
    this.splitSecondaryTabId = sibling.tabId;
    this.syncAllPaneHeaders();
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return true;
  }

  openTabToSide(tabId: string): boolean {
    const target = this.getTab(tabId);
    if (!target) {
      return false;
    }
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;

    if (this.activeTabId === FILES_TAB_ID) {
      const sibling = this.tabs.find((t) => t.tabId !== tabId);
      if (sibling) {
        this.activeTabId = sibling.tabId;
        this.splitSecondaryTabId = tabId;
        this.focusedPaneTabId = tabId;
      } else {
        this.activeTabId = tabId;
        this.splitSecondaryTabId = null;
        this.focusedPaneTabId = tabId;
        this.callbacks.onToast?.(
          "Open a second document to view side-by-side.",
          "info",
        );
      }
      this.syncAllPaneHeaders();
      this.callbacks.onTabActivated?.(this.activeTabId);
      this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
      this.callbacks.onStateChanged();
      return this.isSplitViewActive();
    }

    if (this.activeTabId === tabId) {
      const sibling = this.tabs.find((t) => t.tabId !== tabId);
      if (!sibling) {
        this.callbacks.onToast?.(
          "Open a second document to view side-by-side.",
          "info",
        );
        return false;
      }
      this.splitSecondaryTabId = sibling.tabId;
    } else {
      this.splitSecondaryTabId = tabId;
      this.focusedPaneTabId = tabId;
    }

    this.syncAllPaneHeaders();
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return this.isSplitViewActive();
  }

  setSplitRatioPercent(next: number): SplitRatioPercent {
    const snapped = snapSplitRatioPercent(next);
    if (snapped === this.splitRatioPercent) {
      return snapped;
    }
    this.splitRatioPercent = snapped;
    this.applySplitRatioClass();
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
    return snapped;
  }

  private applySplitRatioClass(): void {
    if (!this.splitContainerEl) {
      return;
    }
    for (const step of SPLIT_RATIO_STEPS) {
      this.splitContainerEl.classList.remove(splitRatioClassFor(step));
    }
    this.splitContainerEl.classList.add(
      splitRatioClassFor(this.splitRatioPercent),
    );
    this.dividerEl?.setAttribute(
      "aria-valuenow",
      String(this.splitRatioPercent),
    );
  }

  async requestCloseTab(
    tabId: string,
  ): Promise<"closed" | "prompted" | "ignored"> {
    if (tabId === FILES_TAB_ID) {
      return "ignored";
    }
    const tab = this.getTab(tabId);
    if (!tab) {
      return "ignored";
    }
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;

    if (tab.dirty) {
      this.captureDirtyPromptFocus();
      this.dirtyClosePrompt = {
        kind: "single_tab",
        tabId: tab.tabId,
        filename: tab.filename,
        hasLocalDraft: Boolean(tab.hasLocalDraft),
        busy: false,
        error: null,
      };
      this.callbacks.onStateChanged();
      return "prompted";
    }

    this.finalizeTabRemoval(tabId);
    await this.callbacks.onCloseTabConfirmed(tabId);
    return "closed";
  }

  async resolveDirtyClosePrompt(
    choice: "save" | "discard" | "cancel",
  ): Promise<boolean> {
    const prompt = this.dirtyClosePrompt;
    if (!prompt || prompt.busy) {
      return false;
    }

    if (choice === "cancel") {
      this.dirtyClosePrompt = null;
      this.callbacks.onStateChanged();
      this.restoreDirtyPromptFocus();
      return false;
    }

    if (choice === "discard") {
      this.dirtyClosePrompt = null;
      this.dirtyPromptPreviouslyFocused = null;
      this.dirtyPromptGeneration += 1;
      if (prompt.kind === "single_tab") {
        this.finalizeTabRemoval(prompt.tabId);
        await this.callbacks.onCloseTabConfirmed(prompt.tabId);
        return true;
      }
      this.callbacks.onStateChanged();
      this.callbacks.onWindowCloseApproved?.();
      return true;
    }

    // choice === "save"
    prompt.busy = true;
    prompt.error = null;
    this.callbacks.onStateChanged();

    if (prompt.kind === "single_tab") {
      let ok = false;
      if (this.callbacks.onSaveTab) {
        try {
          ok = await this.callbacks.onSaveTab(prompt.tabId);
        } catch {
          ok = false;
        }
      }
      if (this.dirtyClosePrompt !== prompt) {
        return false;
      }
      if (!ok) {
        prompt.busy = false;
        prompt.error =
          "Could not save changes. Your tab remains open so no edits were lost.";
        this.callbacks.onStateChanged();
        return false;
      }
      this.dirtyClosePrompt = null;
      this.dirtyPromptPreviouslyFocused = null;
      this.dirtyPromptGeneration += 1;
      this.finalizeTabRemoval(prompt.tabId);
      await this.callbacks.onCloseTabConfirmed(prompt.tabId);
      return true;
    }

    // window_close Save All
    for (const dirtyId of prompt.dirtyTabIds) {
      const tab = this.getTab(dirtyId);
      if (!tab || !tab.dirty) {
        continue;
      }
      let ok = false;
      if (this.callbacks.onSaveTab) {
        try {
          ok = await this.callbacks.onSaveTab(dirtyId);
        } catch {
          ok = false;
        }
      }
      if (this.dirtyClosePrompt !== prompt) {
        return false;
      }
      if (!ok) {
        prompt.busy = false;
        prompt.error = `Could not save ‘${tab.filename}’. Close cancelled so no edits were lost.`;
        this.callbacks.onStateChanged();
        return false;
      }
    }
    this.dirtyClosePrompt = null;
    this.dirtyPromptPreviouslyFocused = null;
    this.dirtyPromptGeneration += 1;
    this.callbacks.onStateChanged();
    this.callbacks.onWindowCloseApproved?.();
    return true;
  }

  requestWindowClose(): boolean {
    const dirtyTabs = this.getDirtyTabs();
    if (dirtyTabs.length === 0) {
      return true;
    }
    this.captureDirtyPromptFocus();
    const draftCount = dirtyTabs.filter((t) => Boolean(t.hasLocalDraft)).length;
    this.dirtyClosePrompt = {
      kind: "window_close",
      dirtyTabIds: dirtyTabs.map((t) => t.tabId),
      filenames: dirtyTabs.map((t) => t.filename),
      draftCount,
      busy: false,
      error: null,
    };
    this.callbacks.onStateChanged();
    return false;
  }

  removeTabImmediately(tabId: string): void {
    if (tabId === FILES_TAB_ID) {
      return;
    }
    if (
      this.dirtyClosePrompt?.kind === "single_tab" &&
      this.dirtyClosePrompt.tabId === tabId
    ) {
      this.dirtyClosePrompt = null;
      this.dirtyPromptPreviouslyFocused = null;
      this.dirtyPromptGeneration += 1;
    }
    this.finalizeTabRemoval(tabId);
  }

  private finalizeTabRemoval(tabId: string): void {
    const index = this.tabs.findIndex((t) => t.tabId === tabId);
    if (index === -1) {
      return;
    }

    const wasSplit = this.isSplitViewActive();
    const survivingSplitSibling =
      wasSplit && this.activeTabId === tabId
        ? this.splitSecondaryTabId
        : wasSplit && this.splitSecondaryTabId === tabId
          ? this.activeTabId
          : null;

    this.tabs.splice(index, 1);
    const refs = this.tabPaneRefs.get(tabId);
    if (refs && typeof refs.presenceBannerHostEl.replaceChildren === "function") {
      refs.presenceBannerHostEl.replaceChildren();
    }
    if (refs && typeof refs.recoveryBannerHostEl.replaceChildren === "function") {
      refs.recoveryBannerHostEl.replaceChildren();
    }
    const paneEl = this.tabPanes.get(tabId);
    if (paneEl && typeof paneEl.remove === "function") {
      paneEl.remove();
    }
    this.tabPanes.delete(tabId);
    this.tabPaneRefs.delete(tabId);

    if (this.tabContextMenuTabId === tabId) {
      this.tabContextMenuTabId = null;
    }

    if (survivingSplitSibling && this.getTab(survivingSplitSibling)) {
      this.activeTabId = survivingSplitSibling;
      this.splitSecondaryTabId = null;
      this.focusedPaneTabId = survivingSplitSibling;
    } else {
      if (this.splitSecondaryTabId === tabId) {
        this.splitSecondaryTabId = null;
      }
      if (this.activeTabId === tabId) {
        const nextTab =
          this.tabs[index] ?? this.tabs[index - 1] ?? null;
        this.activeTabId = nextTab ? nextTab.tabId : FILES_TAB_ID;
        this.focusedPaneTabId = this.activeTabId;
      }
    }

    if (this.activeTabId === FILES_TAB_ID && this.focusMode) {
      this.focusMode = false;
      this.callbacks.onFocusModeChanged?.(false);
    }
    if (!this.isSplitViewActive()) {
      this.activeSplitDragCleanup?.();
    }

    this.syncAllPaneHeaders();
    this.callbacks.onTabActivated?.(this.activeTabId);
    this.callbacks.onVisiblePanesChanged?.(this.getVisibleDocumentTabIds());
    this.callbacks.onStateChanged();
  }

  /**
   * Synchronously exits Focus Mode, collapses Split View, dismisses dirty prompts,
   * removes all document tabs, and returns active tab to `Files` for lock/logout/purge.
   */
  purgeAllForGlobalTeardown(): void {
    this.activeSplitDragCleanup?.();
    const wasFocus = this.focusMode;
    this.focusMode = false;
    this.splitSecondaryTabId = null;
    this.dirtyClosePrompt = null;
    this.dirtyPromptPreviouslyFocused = null;
    this.dirtyPromptGeneration += 1;
    this.overflowMenuOpen = false;
    this.tabContextMenuTabId = null;
    this.activeTabId = FILES_TAB_ID;
    this.focusedPaneTabId = FILES_TAB_ID;
    this.tabs = [];
    for (const refs of this.tabPaneRefs.values()) {
      if (typeof refs.presenceBannerHostEl.replaceChildren === "function") {
        refs.presenceBannerHostEl.replaceChildren();
      }
      if (typeof refs.recoveryBannerHostEl.replaceChildren === "function") {
        refs.recoveryBannerHostEl.replaceChildren();
      }
    }
    for (const paneEl of this.tabPanes.values()) {
      if (typeof paneEl.replaceChildren === "function") {
        paneEl.replaceChildren();
      }
      if (typeof paneEl.remove === "function") {
        paneEl.remove();
      }
    }
    this.tabPanes.clear();
    this.tabPaneRefs.clear();
    if (wasFocus) {
      this.callbacks.onFocusModeChanged?.(false);
    }
    this.callbacks.onVisiblePanesChanged?.([]);
  }

  /**
   * Renders the single-window top tab bar (`#veil-tab-bar`) with the pinned
   * non-closable `Files` tab, scrollable document tabs, context menu, and overflow menu.
   */
  renderTabBar(): HTMLElement {
    const bar = el("div", "veil-tab-bar");
    bar.id = "veil-tab-bar";
    bar.setAttribute("role", "tablist");
    bar.setAttribute("aria-label", "Open workspace tabs");

    // 1. Pinned non-closable Files tab
    const filesActive = this.activeTabId === FILES_TAB_ID;
    const filesBtn = el(
      "button",
      filesActive
        ? "veil-tab veil-tab-pinned is-active"
        : "veil-tab veil-tab-pinned",
    );
    filesBtn.type = "button";
    filesBtn.setAttribute("role", "tab");
    filesBtn.setAttribute("data-tab-id", FILES_TAB_ID);
    filesBtn.setAttribute("data-tab-pinned", "true");
    filesBtn.setAttribute("aria-selected", String(filesActive));
    filesBtn.title = "Files (Ctrl/Cmd+1)";
    filesBtn.appendChild(createVeilLogoMark("veil-logo-xs"));
    filesBtn.appendChild(el("span", "veil-tab-label", "Files"));
    filesBtn.addEventListener("click", () => {
      this.activateTab(FILES_TAB_ID);
    });
    filesBtn.addEventListener("auxclick", (event) => {
      if (event.button === 1) {
        event.preventDefault();
      }
    });
    bar.appendChild(filesBtn);

    // 2. Scrollable document tab strip
    const scrollStrip = el("div", "tab-bar-scroll");
    const splitSecondary = this.getSplitSecondaryTabId();

    for (const tab of this.tabs) {
      const isPrimary = this.activeTabId === tab.tabId;
      const isSecondary = splitSecondary === tab.tabId;
      const tabWrap = el(
        "div",
        [
          "veil-tab-item",
          isPrimary ? "is-active" : "",
          isSecondary ? "is-split-secondary" : "",
          this.tabContextMenuTabId === tab.tabId ? "is-menu-open" : "",
        ]
          .filter(Boolean)
          .join(" "),
      );

      const tabBtn = el(
        "button",
        isPrimary ? "veil-tab is-active" : "veil-tab",
      );
      tabBtn.type = "button";
      tabBtn.setAttribute("role", "tab");
      tabBtn.setAttribute("data-tab-id", tab.tabId);
      tabBtn.setAttribute("data-tab-dirty", String(tab.dirty));
      tabBtn.setAttribute("aria-selected", String(isPrimary));
      tabBtn.title = tab.virtualPath || tab.filename;

      tabBtn.appendChild(createFileTypeIcon(tab.iconKind, "veil-file-icon-sm"));
      tabBtn.appendChild(el("span", "veil-tab-label", tab.filename));

      if (tab.dirty) {
        const dot = el("span", "tab-dirty-dot", "•");
        dot.setAttribute("aria-label", "Unsaved changes");
        dot.title = "Unsaved changes";
        tabBtn.appendChild(dot);
      }

      tabBtn.addEventListener("click", () => {
        this.activateTab(tab.tabId);
      });
      tabBtn.addEventListener("auxclick", (event) => {
        if (event.button === 1) {
          event.preventDefault();
          void this.requestCloseTab(tab.tabId);
        }
      });
      tabBtn.addEventListener("contextmenu", (event) => {
        event.preventDefault();
        this.overflowMenuOpen = false;
        this.tabContextMenuTabId =
          this.tabContextMenuTabId === tab.tabId ? null : tab.tabId;
        this.callbacks.onStateChanged();
      });

      const closeBtn = el("button", "tab-close-btn", "×");
      closeBtn.type = "button";
      closeBtn.setAttribute("data-tab-close", tab.tabId);
      closeBtn.setAttribute("aria-label", `Close ${tab.filename}`);
      closeBtn.title = `Close ${tab.filename}`;
      closeBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        void this.requestCloseTab(tab.tabId);
      });

      tabWrap.appendChild(tabBtn);
      tabWrap.appendChild(closeBtn);

      if (this.tabContextMenuTabId === tab.tabId) {
        tabWrap.appendChild(this.renderTabContextMenu(tab));
      }

      scrollStrip.appendChild(tabWrap);
    }

    bar.appendChild(scrollStrip);

    // 3. Overflow tab menu when at least 1 document tab is open
    if (this.tabs.length > 0) {
      const overflowWrap = el("div", "tab-overflow-wrap");
      const overflowBtn = el("button", "tab-overflow-btn");
      overflowBtn.type = "button";
      overflowBtn.setAttribute("data-tab-overflow-trigger", "true");
      overflowBtn.setAttribute("aria-haspopup", "menu");
      overflowBtn.setAttribute("aria-expanded", String(this.overflowMenuOpen));
      overflowBtn.setAttribute("aria-label", "All open tabs");
      overflowBtn.title = `All open tabs (${this.tabs.length})`;
      overflowBtn.appendChild(createNavIcon("chevron_down", "veil-icon-sm"));
      overflowBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.tabContextMenuTabId = null;
        this.overflowMenuOpen = !this.overflowMenuOpen;
        this.callbacks.onStateChanged();
      });
      overflowWrap.appendChild(overflowBtn);

      if (this.overflowMenuOpen) {
        overflowWrap.appendChild(this.renderOverflowMenu());
      }
      bar.appendChild(overflowWrap);
    }

    return bar;
  }

  private renderTabContextMenu(tab: DocumentTabDescriptor): HTMLElement {
    const menu = el("div", "tab-context-menu");
    menu.setAttribute("role", "menu");
    menu.setAttribute("data-tab-context-menu", tab.tabId);

    const sideBtn = el("button", "tab-menu-item", "Open to the side");
    sideBtn.type = "button";
    sideBtn.setAttribute("role", "menuitem");
    sideBtn.setAttribute("data-tab-menu-action", "open-to-side");
    sideBtn.disabled = this.tabs.length < 2;
    sideBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      this.openTabToSide(tab.tabId);
    });
    menu.appendChild(sideBtn);

    const closeBtn = el("button", "tab-menu-item", "Close");
    closeBtn.type = "button";
    closeBtn.setAttribute("role", "menuitem");
    closeBtn.setAttribute("data-tab-menu-action", "close");
    closeBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      void this.requestCloseTab(tab.tabId);
    });
    menu.appendChild(closeBtn);

    if (this.tabs.length > 1) {
      const closeOthersBtn = el(
        "button",
        "tab-menu-item tab-menu-item-danger",
        "Close other tabs",
      );
      closeOthersBtn.type = "button";
      closeOthersBtn.setAttribute("role", "menuitem");
      closeOthersBtn.setAttribute("data-tab-menu-action", "close-others");
      closeOthersBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.tabContextMenuTabId = null;
        void this.closeOtherTabs(tab.tabId);
      });
      menu.appendChild(closeOthersBtn);
    }

    return menu;
  }

  private async closeOtherTabs(keepTabId: string): Promise<void> {
    const others = this.tabs
      .filter((t) => t.tabId !== keepTabId)
      .map((t) => t.tabId);
    for (const id of others) {
      const res = await this.requestCloseTab(id);
      if (res === "prompted") {
        // Stop at the first dirty tab so user resolves it cleanly.
        break;
      }
    }
  }

  private renderOverflowMenu(): HTMLElement {
    const menu = el("div", "tab-overflow-menu");
    menu.setAttribute("role", "menu");
    menu.setAttribute("data-tab-overflow-menu", "true");

    for (const tab of this.tabs) {
      const row = el("div", "tab-overflow-row");
      const btn = el(
        "button",
        this.activeTabId === tab.tabId
          ? "tab-menu-item is-active"
          : "tab-menu-item",
      );
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.setAttribute("data-overflow-tab-id", tab.tabId);
      btn.appendChild(createFileTypeIcon(tab.iconKind, "veil-file-icon-sm"));
      btn.appendChild(el("span", "tab-overflow-label", tab.filename));
      if (tab.dirty) {
        btn.appendChild(el("span", "tab-dirty-dot", "•"));
      }
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        this.activateTab(tab.tabId);
      });
      row.appendChild(btn);

      const closeBtn = el("button", "tab-close-btn", "×");
      closeBtn.type = "button";
      closeBtn.setAttribute("aria-label", `Close ${tab.filename}`);
      closeBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        void this.requestCloseTab(tab.tabId);
      });
      row.appendChild(closeBtn);
      menu.appendChild(row);
    }

    return menu;
  }

  /**
   * Synchronizes the persistent document stage DOM (`.doc-split-primary`,
   * `.doc-split-divider`, `.doc-split-secondary`, `.doc-tab-hidden-pool`)
   * without destroying inactive tab panes, canvases, or unsaved editor state.
   */
  syncDocumentStageDom(stageContainer: HTMLElement): void {
    if (this.stageRootEl !== stageContainer) {
      this.stageRootEl = stageContainer;
      this.splitContainerEl = el(
        "div",
        `doc-split-container ${splitRatioClassFor(this.splitRatioPercent)}`,
      );
      this.primarySlotEl = el("div", "doc-split-primary");
      this.dividerEl = el("div", "doc-split-divider");
      this.dividerEl.setAttribute("role", "separator");
      this.dividerEl.setAttribute("aria-orientation", "vertical");
      this.dividerEl.setAttribute("aria-label", "Resize split panes");
      this.dividerEl.setAttribute("aria-valuemin", "30");
      this.dividerEl.setAttribute("aria-valuemax", "70");
      this.dividerEl.setAttribute("aria-valuenow", String(this.splitRatioPercent));
      this.dividerEl.setAttribute("tabindex", "0");
      this.dividerEl.setAttribute("data-split-divider", "true");
      this.wireSplitDividerInteractions(this.dividerEl);

      this.secondarySlotEl = el("div", "doc-split-secondary");
      this.hiddenPoolEl = el("div", "doc-tab-hidden-pool doc-tab-pane-hidden");

      this.splitContainerEl.appendChild(this.primarySlotEl);
      this.splitContainerEl.appendChild(this.dividerEl);
      this.splitContainerEl.appendChild(this.secondarySlotEl);

      stageContainer.replaceChildren(this.splitContainerEl, this.hiddenPoolEl);
    }

    if (
      !this.splitContainerEl ||
      !this.primarySlotEl ||
      !this.dividerEl ||
      !this.secondarySlotEl ||
      !this.hiddenPoolEl
    ) {
      return;
    }

    const splitActive = this.isSplitViewActive();
    if (!splitActive) {
      this.activeSplitDragCleanup?.();
    }
    const primaryId =
      this.activeTabId !== FILES_TAB_ID ? this.activeTabId : null;
    const secondaryId = splitActive ? this.splitSecondaryTabId : null;

    this.splitContainerEl.classList.toggle("doc-split-active", splitActive);
    this.dividerEl.classList.toggle("doc-tab-pane-hidden", !splitActive);
    this.secondarySlotEl.classList.toggle("doc-tab-pane-hidden", !splitActive);
    this.applySplitRatioClass();

    const movePaneTo = (paneEl: HTMLElement, target: HTMLElement): void => {
      if (paneEl.parentNode !== target) {
        target.appendChild(paneEl);
      }
    };

    for (const [tabId, paneEl] of this.tabPanes.entries()) {
      if (tabId === primaryId) {
        movePaneTo(paneEl, this.primarySlotEl);
      } else if (tabId === secondaryId) {
        movePaneTo(paneEl, this.secondarySlotEl);
      } else {
        movePaneTo(paneEl, this.hiddenPoolEl);
      }
    }

    this.syncPaneFocusClasses();
  }

  private wireSplitDividerInteractions(divider: HTMLElement): void {
    const stepBy = (delta: number): void => {
      const idx = SPLIT_RATIO_STEPS.indexOf(this.splitRatioPercent);
      const nextIdx = Math.min(
        SPLIT_RATIO_STEPS.length - 1,
        Math.max(0, (idx === -1 ? 4 : idx) + delta),
      );
      const nextStep = SPLIT_RATIO_STEPS[nextIdx] ?? 50;
      this.setSplitRatioPercent(nextStep);
    };

    divider.addEventListener("keydown", (event) => {
      if (event.key === "ArrowLeft") {
        event.preventDefault();
        stepBy(-1);
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        stepBy(1);
      } else if (event.key === "Home") {
        event.preventDefault();
        this.setSplitRatioPercent(50);
      }
    });

    const onPointerMove = (event: PointerEvent): void => {
      if (!this.isDraggingSplit || !this.splitContainerEl) {
        return;
      }
      const rect = this.splitContainerEl.getBoundingClientRect();
      const next = computeSplitRatioFromPointer(
        event.clientX,
        rect.left,
        rect.width,
      );
      this.setSplitRatioPercent(next);
    };

    const cleanupActiveDrag = (pointerId?: number): void => {
      this.isDraggingSplit = false;
      divider.classList.remove("is-dragging");
      if (pointerId !== undefined) {
        try {
          divider.releasePointerCapture?.(pointerId);
        } catch {
          // Ignore if pointer was not captured.
        }
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("pointermove", onPointerMove);
        window.removeEventListener("pointerup", stopDragging);
        window.removeEventListener("pointercancel", stopDragging);
      }
      if (this.activeSplitDragCleanup === abortDrag) {
        this.activeSplitDragCleanup = null;
      }
    };

    const abortDrag = (): void => {
      cleanupActiveDrag();
    };

    const stopDragging = (event: PointerEvent): void => {
      if (!this.isDraggingSplit) {
        return;
      }
      cleanupActiveDrag(event.pointerId);
    };

    divider.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || !this.isSplitViewActive()) {
        return;
      }
      event.preventDefault();
      this.activeSplitDragCleanup?.();
      this.isDraggingSplit = true;
      divider.classList.add("is-dragging");
      this.activeSplitDragCleanup = abortDrag;
      try {
        divider.setPointerCapture?.(event.pointerId);
      } catch {
        // Synthetic test events may lack pointer capture support.
      }
      if (typeof window !== "undefined") {
        window.addEventListener("pointermove", onPointerMove);
        window.addEventListener("pointerup", stopDragging);
        window.addEventListener("pointercancel", stopDragging);
      }
    });
  }

  /**
   * Renders the dirty-tab or dirty-window-close confirmation modal (`Save` / `Discard` / `Cancel`).
   */
  renderDirtyCloseModal(): HTMLElement | null {
    const prompt = this.dirtyClosePrompt;
    if (!prompt) {
      return null;
    }

    const generation = this.dirtyPromptGeneration;
    const backdrop = el("div", "hub-modal-backdrop dirty-close-backdrop");
    backdrop.setAttribute("data-dirty-close-modal", prompt.kind);
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && !prompt.busy) {
        void this.resolveDirtyClosePrompt("cancel");
      }
    });

    const dialog = el("div", "hub-modal dirty-close-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "veil-dirty-close-title");
    attachDialogFocusTrap(dialog, {
      isBusy: () => Boolean(this.dirtyClosePrompt?.busy),
      onEscape: () => {
        void this.resolveDirtyClosePrompt("cancel");
      },
    });

    const head = el("div", "hub-modal-head");
    const title = el("h2", "hub-modal-title", "Unsaved changes");
    title.id = "veil-dirty-close-title";
    head.appendChild(title);
    dialog.appendChild(head);

    const body = el("div", "hub-modal-body dirty-close-body");
    if (prompt.kind === "single_tab") {
      body.appendChild(
        el("p", "dirty-close-lead", `Save changes to ‘${prompt.filename}’?`),
      );
      body.appendChild(
        el(
          "p",
          "dirty-close-sub",
          prompt.hasLocalDraft
            ? "A local draft is saved on this device. Closing without saving keeps your local draft so you can recover it when you reopen this document."
            : "Your unsaved changes will be discarded if you close without saving.",
        ),
      );
    } else {
      body.appendChild(
        el(
          "p",
          "dirty-close-lead",
          `You have unsaved changes in ${prompt.filenames.length} document${prompt.filenames.length === 1 ? "" : "s"}.`,
        ),
      );
      if ((prompt.draftCount ?? 0) > 0) {
        const count = prompt.draftCount ?? 0;
        body.appendChild(
          el(
            "p",
            "dirty-close-sub",
            count === 1
              ? "A local draft is saved on this device for 1 of these documents and can be recovered when you reopen it."
              : `Local drafts are saved on this device for ${count} of these documents and can be recovered when you reopen them.`,
          ),
        );
      }
      const list = el("ul", "dirty-close-file-list");
      for (const name of prompt.filenames) {
        list.appendChild(el("li", undefined, name));
      }
      body.appendChild(list);
    }

    if (prompt.error) {
      body.appendChild(el("div", "auth-inline-error", prompt.error));
    }

    const actions = el("div", "dirty-close-actions");
    const cancelBtn = el("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = prompt.busy;
    cancelBtn.setAttribute("data-dirty-action", "cancel");
    cancelBtn.addEventListener("click", () => {
      void this.resolveDirtyClosePrompt("cancel");
    });

    const discardLabel =
      prompt.kind === "single_tab"
        ? prompt.hasLocalDraft
          ? "Close Without Saving"
          : "Discard"
        : (prompt.draftCount ?? 0) > 0
          ? "Close Without Saving"
          : "Discard & Close";
    const discardBtn = el("button", "btn btn-danger", discardLabel);
    discardBtn.type = "button";
    discardBtn.disabled = prompt.busy;
    discardBtn.setAttribute("data-dirty-action", "discard");
    discardBtn.addEventListener("click", () => {
      void this.resolveDirtyClosePrompt("discard");
    });

    const saveBtn = el(
      "button",
      "btn btn-primary",
      prompt.busy
        ? "Saving…"
        : prompt.kind === "single_tab"
          ? "Save"
          : "Save All",
    );
    saveBtn.type = "button";
    saveBtn.disabled = prompt.busy;
    saveBtn.setAttribute("data-dirty-action", "save");
    saveBtn.addEventListener("click", () => {
      void this.resolveDirtyClosePrompt("save");
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(discardBtn);
    actions.appendChild(saveBtn);
    body.appendChild(actions);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    queueMicrotask(() => {
      if (
        this.dirtyPromptGeneration === generation &&
        this.dirtyClosePrompt !== null &&
        !saveBtn.disabled &&
        typeof saveBtn.focus === "function"
      ) {
        saveBtn.focus();
      }
    });

    return backdrop;
  }
}
