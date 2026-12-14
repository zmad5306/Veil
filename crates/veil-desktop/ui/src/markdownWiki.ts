/**
 * Nextcloud Collectives-compatible Markdown Wiki Controller (#98).
 *
 * Security & CSP Invariants:
 * - ZERO `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `DOMParser`.
 * - ZERO inline `style="..."`, `.style.*`, or `<style>` tags (`style-src 'self'`).
 * - ZERO `.css` imports in this module (imported exclusively in `main.ts` so Node 22 tests load natively).
 * - ZERO `window.prompt()` — all passphrase / new-page / unsaved-edit prompts render inline via DOM.
 * - Passphrases are cleared synchronously from `<input type="password">` BEFORE awaiting IPC.
 * - Two-layer watermark host (`.wiki-surface-frame` -> single `.wiki-surface-content`) keeps
 *   `#44`'s `.veil-watermark-layer` as `.wiki-surface-frame.lastElementChild` across all live edits.
 * - ViewOnly mode decodes UTF-8 bytes from `fetch_view_only_payload`, immediately calls
 *   `zeroizeBuffer(rawBytes)` in `finally`, locks view to Read-only, and attaches `attachViewerDlpGuards`.
 * - `purgeLocalOnly` synchronously scrubs `<textarea>.value`, `<input>.value`, DOM containers,
 *   and all in-memory Markdown/AST/tree state fail-closed.
 */

import { invoke } from "@tauri-apps/api/core";
import {
  formatIpcError,
  isWorkspaceKeysStaleError,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
} from "./ipc.ts";
import {
  editorApplyEdit,
  editorOpenSession,
  type EditorApplyEditRequest,
  type EditorBufferDto,
  type EditorOpenSessionRequest,
} from "./editorIpc.ts";
import {
  editorIoCloseDocument,
  editorIoOpenDocument,
  editorIoSaveDocument,
  EditorSaveControlsController,
  type EditorIoCloseRequest,
  type EditorIoCloseResponseDto,
  type EditorIoOpenRequest,
  type EditorIoOpenResponseDto,
  type EditorSaveControlsCallbacks,
  type EditorSaveDocumentRequest,
  type EditorSaveDocumentResponseDto,
} from "./editorSaveControls.ts";
import { isJitAuthCancelledError, type JitAuthActionOptions } from "./jitAuth.ts";
import {
  createBudgetExceededMarkdownDocument,
  exceedsByteLineLimit,
  extractMarkdownToc,
  MAX_MARKDOWN_INPUT_CHARS,
  MAX_MARKDOWN_LINES,
  parseMarkdownDocument,
  renderMarkdownAstToDom,
  toggleTaskCheckboxAtLine,
  type ParsedMarkdownDocument,
} from "./markdownParser.ts";
import {
  buildBreadcrumbs,
  buildCollectivesWikiTree,
  computeNewPagePlan,
  computeNewSubpagePlan,
  getSubpagesForPage,
  resolveWikiLink,
  type WikiPageMetadata,
  type WikiPageNode,
  type WikiTreeIndex,
} from "./markdownWikiTree.ts";
import {
  attachViewerDlpGuards,
  zeroizeBuffer,
  type DlpLeaseHandle,
  type PrintAndDlpCoordinator,
  type ViewerDlpGuardHandle,
} from "./viewerDlp.ts";
import {
  closeViewOnlyDocument,
  fetchViewOnlyPayload,
  openViewOnlyDescriptor,
  type CloseViewOnlyDocumentResponseDto,
  type ViewOnlyDocumentDescriptorDto,
  type ViewOnlyDocumentRequest,
} from "./viewerIpc.ts";
import type { WatermarkSpecDto } from "./watermarkIpc.ts";
import type { WorkspaceTreeDto } from "./workspaceBrowser.ts";
import type { DraftAutosaveStatusSnapshot } from "./draftAutosave.ts";

export type WikiViewMode = "read" | "split" | "edit";

export interface CreateWikiPageRequest {
  workspace_id: string;
  virtual_path: string;
  initial_content: string;
  passphrase?: string;
  device_id?: string;
  expected_session_id?: string;
  cipher_suite?: string;
  restricted?: boolean;
  additional_recipient_users?: string[];
}

export interface CreateWikiSubpageRequest {
  workspace_id: string;
  parent_virtual_path: string;
  subpage_title: string;
  initial_content: string;
  passphrase?: string;
  device_id?: string;
  expected_session_id?: string;
  cipher_suite?: string;
  restricted?: boolean;
  additional_recipient_users?: string[];
}

export interface CreateWikiPageResponseDto {
  workspace_id: string;
  resource_id: string;
  virtual_path: string;
  opaque_blob_id: string;
  manifest_revision: number;
  promoted_from?: string;
  promoted_to?: string;
  promoted_resource_id?: string;
  closed_stale_sessions: number;
  key_wrapping_mode?: string;
  wk_version?: number;
}

export interface ParseActiveWikiDocumentRequest {
  document_session_id: string;
  expected_session_id?: string;
}

export function wikiCreatePage(
  request: CreateWikiPageRequest,
): Promise<CreateWikiPageResponseDto> {
  return invoke<CreateWikiPageResponseDto>("wiki_create_page", { request });
}

export function wikiCreateSubpage(
  request: CreateWikiSubpageRequest,
): Promise<CreateWikiPageResponseDto> {
  return invoke<CreateWikiPageResponseDto>("wiki_create_subpage", { request });
}

export interface MarkdownWikiIpcDeps {
  editorIoOpenDocument: (
    req: EditorIoOpenRequest,
  ) => Promise<EditorIoOpenResponseDto>;
  editorOpenSession: (
    req: EditorOpenSessionRequest,
  ) => Promise<EditorBufferDto>;
  editorApplyEdit: (req: EditorApplyEditRequest) => Promise<EditorBufferDto>;
  editorIoSaveDocument: (
    req: EditorSaveDocumentRequest,
  ) => Promise<EditorSaveDocumentResponseDto>;
  editorIoCloseDocument: (
    req: EditorIoCloseRequest,
  ) => Promise<EditorIoCloseResponseDto>;
  openViewOnlyDescriptor: (
    req: ViewOnlyDocumentRequest,
  ) => Promise<ViewOnlyDocumentDescriptorDto>;
  fetchViewOnlyPayload: (req: ViewOnlyDocumentRequest) => Promise<Uint8Array>;
  closeViewOnlyDocument: (
    req: ViewOnlyDocumentRequest,
  ) => Promise<CloseViewOnlyDocumentResponseDto>;
  wikiCreatePage: (
    req: CreateWikiPageRequest,
  ) => Promise<CreateWikiPageResponseDto>;
  wikiCreateSubpage: (
    req: CreateWikiSubpageRequest,
  ) => Promise<CreateWikiPageResponseDto>;
}

const DEFAULT_WIKI_IPC: MarkdownWikiIpcDeps = {
  editorIoOpenDocument,
  editorOpenSession,
  editorApplyEdit,
  editorIoSaveDocument,
  editorIoCloseDocument,
  openViewOnlyDescriptor,
  fetchViewOnlyPayload,
  closeViewOnlyDocument,
  wikiCreatePage,
  wikiCreateSubpage,
};

export interface MarkdownWikiCallbacks {
  onStatusNotice?: (message: string) => void;
  onError?: (message: string) => void;
  onDocumentClosed?: (documentSessionId: string) => void;
  onViewportOpen?: (documentSessionId: string) => void;
  onViewportPurged?: () => void;
  onDocumentSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onNavigateToPage?: (
    workspaceId: string,
    resourceId: string,
    virtualPath: string,
    passphrase?: string,
  ) => Promise<void>;
  onPageCreated?: (
    response: CreateWikiPageResponseDto,
    passphrase?: string,
  ) => Promise<void>;
  runWithJitAuth?: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  getDeviceId?: () => string | undefined;
  printDlpCoordinator?: PrintAndDlpCoordinator | null;
  isActivePane?: () => boolean;
  onDirtyChanged?: (documentSessionId: string, dirty: boolean) => void;
  onContentEdited?: (documentSessionId: string) => void;
  onViewStateChanged?: () => void;
  onRequestCloseTab?: (documentSessionId: string) => void | Promise<void>;
  canRefreshWorkspaceKeys?: () => boolean;
  onRefreshWorkspaceKeys?: () => void;
  onWorkspaceKeysStaleError?: (workspaceId: string) => void;
  onConflictStateChanged?: (
    documentSessionId: string,
    inConflict: boolean,
  ) => void;
  onConflictSaveAsCopy?: (documentSessionId: string) => void | Promise<void>;
  onConflictReloadLatest?: (documentSessionId: string) => void | Promise<void>;
  onConflictRequestOverwrite?: (documentSessionId: string) => void;
  onSessionEnded?: (err: unknown) => void;
  ipc?: Partial<MarkdownWikiIpcDeps>;
}

type InlinePromptState =
  | {
      kind: "unsaved_confirm";
      targetLabel: string;
      onProceed: () => void;
    }
  | {
      kind: "create_page";
      mode: "page" | "subpage";
      folderPath: string;
      parentVirtualPath: string;
      suggestedTitle: string;
      requiresPromotion: boolean;
      promoteFrom?: string;
      promoteTo?: string;
    };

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

export class MarkdownWikiController {
  private readonly callbacks: MarkdownWikiCallbacks;
  private readonly ipc: MarkdownWikiIpcDeps;

  private readonly cardEl: HTMLElement;
  private readonly headerTitleEl: HTMLElement;
  private readonly modePillEl: HTMLElement;
  private readonly watermarkBadgeEl: HTMLElement;
  private readonly sidebarToggleBtn: HTMLButtonElement;
  private readonly closeBtn: HTMLButtonElement;
  private readonly saveControlsHostEl: HTMLElement;
  private readonly promptHostEl: HTMLElement;
  private readonly staleKeyBannerEl: HTMLElement;
  private readonly dlpAlertEl: HTMLElement;

  // Two-layer watermark host: `.wiki-surface-frame` has single content child `.wiki-surface-content`
  private readonly surfaceFrameEl: HTMLElement;
  private readonly surfaceContentEl: HTMLElement;
  private readonly breadcrumbsEl: HTMLElement;
  private readonly modeSwitcherEl: HTMLElement;
  private readonly bodyGridEl: HTMLElement;
  private readonly sidebarEl: HTMLElement;
  private readonly sidebarHeaderEl: HTMLElement;
  private readonly sidebarActionsEl: HTMLElement;
  private readonly sidebarTreeEl: HTMLElement;
  private readonly frontmatterEl: HTMLElement;
  private readonly toolbarEl: HTMLElement;
  private readonly linkPickerHostEl: HTMLElement;
  private readonly panesEl: HTMLElement;
  private readonly editorPaneEl: HTMLElement;
  private readonly editorTextareaEl: HTMLTextAreaElement;
  private readonly previewPaneEl: HTMLElement;
  private readonly previewArticleEl: HTMLElement;
  private readonly subpagesEl: HTMLElement;
  private readonly tocListEl: HTMLElement;

  private mode: "editable" | "view_only" | null = null;
  private viewMode: WikiViewMode = "split";
  private sidebarCollapsed = false;
  private linkPickerOpen = false;
  private linkPickerFilter = "";

  private activeDocSessionId: string | null = null;
  private loadingDocSessionId: string | null = null;
  private loadingMode: "editable" | "view_only" | null = null;
  private expectedSessionId: string | undefined;
  private activeBuffer: EditorBufferDto | null = null;
  private activeViewOnlyDescriptor: ViewOnlyDocumentDescriptorDto | null = null;
  private activeWorkspaceId: string | null = null;
  private activeVirtualPath: string | null = null;
  private activeWatermarkSpec: WatermarkSpecDto | null = null;
  private watermarkFailClosedReason: string | null = null;

  private rawWorkspaceTree: WorkspaceTreeDto | null = null;
  private wikiTreeIndex: WikiTreeIndex | null = null;
  private readonly pageMetadataCache = new Map<string, WikiPageMetadata>();
  private readonly expandedFolders = new Set<string>();

  private draftText = "";
  private parsedDoc: ParsedMarkdownDocument | null = null;
  private isDirty = false;
  private pendingEditFlush = false;
  private inFlightEditFlushPromise: Promise<void> | null = null;
  private editDebounceTimer: ReturnType<typeof setTimeout> | null = null;
  private loadSequence = 0;
  private editSequence = 0;
  private pendingPrompt: InlinePromptState | null = null;

  private readonly saveControls = new EditorSaveControlsController();
  private dlpGuard: ViewerDlpGuardHandle | null = null;
  private dlpLease: DlpLeaseHandle | null = null;
  private editablePrintDetach: (() => void) | null = null;

  constructor(callbacks: MarkdownWikiCallbacks = {}) {
    this.callbacks = callbacks;
    this.ipc = { ...DEFAULT_WIKI_IPC, ...callbacks.ipc };

    this.cardEl = el("section", "card wiki-card wiki-card-hidden");
    this.cardEl.setAttribute("data-veil-component", "collectives-markdown-wiki");

    // 1. Outer header (strictly OUTSIDE `.wiki-surface-frame` so Close remains clickable if tamper-locked)
    const header = el("div", "wiki-card-header");
    const titleGroup = el("div", "wiki-header-title-group");
    this.headerTitleEl = el("h2", "wiki-header-title", "Wiki");
    this.modePillEl = el("span", "pill wiki-mode-pill", "Wiki");
    this.watermarkBadgeEl = el(
      "span",
      "pill wiki-watermark-pill",
      "Verifying watermark",
    );
    titleGroup.appendChild(this.headerTitleEl);
    titleGroup.appendChild(this.modePillEl);
    titleGroup.appendChild(this.watermarkBadgeEl);
    header.appendChild(titleGroup);

    const headerActions = el("div", "wiki-header-actions");
    this.sidebarToggleBtn = el("button", "btn btn-secondary btn-sm", "Sidebar");
    this.sidebarToggleBtn.type = "button";
    this.sidebarToggleBtn.addEventListener("click", () => {
      this.sidebarCollapsed = !this.sidebarCollapsed;
      this.syncLayoutClasses();
    });
    headerActions.appendChild(this.sidebarToggleBtn);

    this.closeBtn = el("button", "btn btn-danger btn-sm", "Close");
    this.closeBtn.type = "button";
    this.closeBtn.addEventListener("click", () => {
      const activeDocId =
        this.activeBuffer?.document_session_id ??
        this.activeViewOnlyDescriptor?.document_session_id ??
        null;
      if (this.callbacks.onRequestCloseTab && activeDocId) {
        void this.callbacks.onRequestCloseTab(activeDocId);
        return;
      }
      void this.closeActiveDocument({ notifyRust: true, reason: "user_close" });
    });
    headerActions.appendChild(this.closeBtn);
    header.appendChild(headerActions);
    this.cardEl.appendChild(header);

    // 2. Save Controls Host (Editable mode only, outside `.wiki-surface-frame`)
    this.saveControlsHostEl = el("div", "wiki-save-controls-host");
    this.cardEl.appendChild(this.saveControlsHostEl);

    // 3. Inline Action Prompt Bar (CSP-compliant, zero window.prompt())
    this.promptHostEl = el("div", "wiki-prompt-host wiki-hidden");
    this.cardEl.appendChild(this.promptHostEl);

    // 3b. Inline Stale Workspace Keys Banner (M-9)
    this.staleKeyBannerEl = el(
      "div",
      "banner banner-warning wiki-stale-key-banner wiki-hidden",
    );
    this.staleKeyBannerEl.setAttribute("role", "alert");
    this.staleKeyBannerEl.setAttribute("data-wiki-stale-key-banner", "true");
    this.cardEl.appendChild(this.staleKeyBannerEl);

    // 4. DLP Alert Strip (ViewOnly mode)
    this.dlpAlertEl = el("div", "banner banner-error wiki-hidden");
    this.dlpAlertEl.setAttribute("role", "status");
    this.cardEl.appendChild(this.dlpAlertEl);

    // 5. Watermarked Surface Frame (`.wiki-surface-frame` -> single child `.wiki-surface-content`)
    this.surfaceFrameEl = el("div", "wiki-surface-frame");
    this.surfaceFrameEl.setAttribute("data-veil-watermark-host", "markdown-wiki");

    this.surfaceContentEl = el("div", "wiki-surface-content");

    // Topbar: Breadcrumbs + Read / Split / Edit switcher
    const topbar = el("div", "wiki-topbar");
    this.breadcrumbsEl = el("nav", "wiki-breadcrumbs");
    this.breadcrumbsEl.setAttribute("aria-label", "Wiki breadcrumbs");
    this.modeSwitcherEl = el("div", "wiki-mode-switcher");
    topbar.appendChild(this.breadcrumbsEl);
    topbar.appendChild(this.modeSwitcherEl);
    this.surfaceContentEl.appendChild(topbar);

    // 3-column Body Grid
    this.bodyGridEl = el("div", "wiki-body-grid");

    // Left: Collapsible Collectives Wiki Sidebar
    this.sidebarEl = el("aside", "wiki-sidebar");
    this.sidebarEl.setAttribute("aria-label", "Wiki pages");
    this.sidebarHeaderEl = el("div", "wiki-sidebar-header");
    this.sidebarActionsEl = el("div", "wiki-sidebar-actions");
    this.sidebarTreeEl = el("div", "wiki-sidebar-tree");
    this.sidebarEl.appendChild(this.sidebarHeaderEl);
    this.sidebarEl.appendChild(this.sidebarActionsEl);
    this.sidebarEl.appendChild(this.sidebarTreeEl);
    this.bodyGridEl.appendChild(this.sidebarEl);

    // Center: Main Page Area (Frontmatter + Toolbar + Editor/Preview + Subpages)
    const mainArea = el("div", "wiki-main");
    this.frontmatterEl = el("div", "wiki-frontmatter-strip wiki-hidden");
    this.toolbarEl = el("div", "wiki-toolbar wiki-hidden");
    this.toolbarEl.setAttribute("role", "toolbar");
    this.toolbarEl.setAttribute("aria-label", "Markdown formatting toolbar");
    this.linkPickerHostEl = el("div", "wiki-link-picker wiki-hidden");

    this.panesEl = el("div", "wiki-panes wiki-mode-split");
    this.editorPaneEl = el("div", "wiki-editor-pane");
    this.editorTextareaEl = el("textarea", "wiki-editor-textarea");
    this.editorTextareaEl.spellcheck = false;
    this.editorTextareaEl.setAttribute("aria-label", "Markdown wiki editor");
    this.editorTextareaEl.addEventListener("input", () => {
      this.handleEditorInput(this.editorTextareaEl.value);
    });
    this.editorPaneEl.appendChild(this.editorTextareaEl);

    this.previewPaneEl = el("div", "wiki-preview-pane");
    this.previewArticleEl = el("article", "wiki-preview");
    this.subpagesEl = el("section", "wiki-subpages-section wiki-hidden");
    this.previewPaneEl.appendChild(this.previewArticleEl);
    this.previewPaneEl.appendChild(this.subpagesEl);

    this.panesEl.appendChild(this.editorPaneEl);
    this.panesEl.appendChild(this.previewPaneEl);

    mainArea.appendChild(this.frontmatterEl);
    mainArea.appendChild(this.toolbarEl);
    mainArea.appendChild(this.linkPickerHostEl);
    mainArea.appendChild(this.panesEl);
    this.bodyGridEl.appendChild(mainArea);

    // Right: Live TOC Sidebar
    const tocAside = el("aside", "wiki-toc");
    tocAside.setAttribute("aria-label", "Table of contents");
    tocAside.appendChild(el("div", "wiki-toc-heading", "On this page"));
    this.tocListEl = el("ul", "wiki-toc-list");
    tocAside.appendChild(this.tocListEl);
    this.bodyGridEl.appendChild(tocAside);

    this.surfaceContentEl.appendChild(this.bodyGridEl);
    this.surfaceFrameEl.appendChild(this.surfaceContentEl);
    this.cardEl.appendChild(this.surfaceFrameEl);

    this.renderFormattingToolbar();
  }

  public getElement(): HTMLElement {
    return this.cardEl;
  }

  public getWatermarkHostElement(): HTMLElement {
    return this.surfaceFrameEl;
  }

  public getActiveDocumentSessionId(): string | null {
    return this.activeDocSessionId;
  }

  public getDisplayedDocumentSessionId(): string | null {
    return this.activeDocSessionId ?? this.loadingDocSessionId;
  }

  public getViewMode(): WikiViewMode {
    return this.viewMode;
  }

  public getMode(): "editable" | "view_only" | null {
    return this.mode ?? this.loadingMode;
  }

  public isDocumentDirty(): boolean {
    return this.isDirty;
  }

  public isBusy(): boolean {
    return this.saveControls.isBusy() || this.loadingDocSessionId !== null;
  }

  public setDraftStatus(snapshot: DraftAutosaveStatusSnapshot | null): void {
    this.saveControls.setDraftStatus(snapshot);
    if (this.mode === "editable" && this.activeBuffer) {
      this.renderSaveControls();
    }
  }

  public applyRecoveredBuffer(
    buffer: EditorBufferDto,
    options?: { watermarkSpec?: WatermarkSpecDto; expectedSessionId?: string },
  ): boolean {
    if (this.watermarkFailClosedReason !== null) {
      return false;
    }
    this.clearDebounceTimer();
    this.editSequence += 1;
    this.inFlightEditFlushPromise = null;
    const nextBuffer: EditorBufferDto = {
      ...buffer,
      dirty: true,
    };
    this.mode = "editable";
    this.activeDocSessionId = nextBuffer.document_session_id;
    this.activeBuffer = nextBuffer;
    this.activeVirtualPath = nextBuffer.virtual_path;
    if (options?.expectedSessionId !== undefined) {
      this.expectedSessionId = options.expectedSessionId;
    }
    if (options?.watermarkSpec) {
      this.activeWatermarkSpec = options.watermarkSpec;
      this.watermarkBadgeEl.textContent = "Watermark verified";
      this.watermarkBadgeEl.className = "pill pill-ok wiki-watermark-pill";
    }
    const nextText =
      nextBuffer.content.format === "markdown" ||
      nextBuffer.content.format === "txt"
        ? nextBuffer.content.text
        : "";
    this.draftText = nextText;
    this.isDirty = true;
    this.pendingEditFlush = false;
    this.editorTextareaEl.disabled = false;
    this.editorTextareaEl.value = nextText;
    this.saveControls.syncDocument(nextBuffer.document_session_id);
    this.parseAndCacheCurrentPage();
    this.renderAllPanes();
    this.callbacks.onViewportOpen?.(nextBuffer.document_session_id);
    this.callbacks.onDirtyChanged?.(nextBuffer.document_session_id, true);
    return true;
  }

  public hasConflict(): boolean {
    return this.saveControls.hasConflict();
  }

  public setConflictState(message?: string): void {
    this.saveControls.setConflictState(message, () => {
      if (this.mode === "editable" && this.activeBuffer) {
        this.renderSaveControls();
      }
    });
  }

  public setConflictActionBusy(busy: boolean): void {
    this.saveControls.setConflictActionBusy(busy, () => {
      if (this.mode === "editable" && this.activeBuffer) {
        this.renderSaveControls();
      }
    });
  }

  public setConflictError(
    message: string | null,
    requiresKeyRefresh = false,
  ): void {
    this.saveControls.setConflictError(message, requiresKeyRefresh, () => {
      if (this.mode === "editable" && this.activeBuffer) {
        this.renderSaveControls();
      }
    });
  }

  public clearConflict(notice?: string | null): void {
    this.saveControls.clearConflict(notice, () => {
      if (this.mode === "editable" && this.activeBuffer) {
        this.renderSaveControls();
      }
    });
  }

  public applyReloadedBuffer(
    buffer: EditorBufferDto,
    options?: { watermarkSpec?: WatermarkSpecDto; expectedSessionId?: string },
  ): boolean {
    if (this.watermarkFailClosedReason !== null) {
      return false;
    }
    this.clearDebounceTimer();
    this.editSequence += 1;
    this.inFlightEditFlushPromise = null;
    const nextBuffer: EditorBufferDto = {
      ...buffer,
      dirty: false,
    };
    this.mode = "editable";
    this.activeDocSessionId = nextBuffer.document_session_id;
    this.activeBuffer = nextBuffer;
    this.activeVirtualPath = nextBuffer.virtual_path;
    if (options?.expectedSessionId !== undefined) {
      this.expectedSessionId = options.expectedSessionId;
    }
    if (options?.watermarkSpec) {
      this.activeWatermarkSpec = options.watermarkSpec;
      this.watermarkBadgeEl.textContent = "Watermark verified";
      this.watermarkBadgeEl.className = "pill pill-ok wiki-watermark-pill";
    }
    const nextText =
      nextBuffer.content.format === "markdown" ||
      nextBuffer.content.format === "txt"
        ? nextBuffer.content.text
        : "";
    this.draftText = nextText;
    this.isDirty = false;
    this.pendingEditFlush = false;
    this.editorTextareaEl.disabled = false;
    this.editorTextareaEl.value = nextText;
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.classList.add("wiki-hidden");
    this.saveControls.syncDocument(nextBuffer.document_session_id);
    this.saveControls.clearConflict("Reloaded latest saved version.");
    this.saveControls.clearStaleKeyError();
    this.saveControls.setDraftStatus(null);
    this.parseAndCacheCurrentPage();
    this.renderAllPanes();
    this.callbacks.onViewportOpen?.(nextBuffer.document_session_id);
    this.callbacks.onDirtyChanged?.(nextBuffer.document_session_id, false);
    return true;
  }

  public applyOverwriteSuccess(res: EditorSaveDocumentResponseDto): void {
    this.clearDebounceTimer();
    this.editSequence += 1;
    this.inFlightEditFlushPromise = null;
    this.isDirty = false;
    this.pendingEditFlush = false;
    if (
      this.activeBuffer &&
      this.activeBuffer.document_session_id === res.document_session_id
    ) {
      this.activeBuffer = {
        ...this.activeBuffer,
        dirty: false,
        plaintext_bytes: res.plaintext_bytes,
        plaintext_sha256: res.plaintext_sha256,
        modified_at: res.modified_at,
      };
    }
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.classList.add("wiki-hidden");
    this.saveControls.applyOverwriteSuccess(res);
    this.callbacks.onDirtyChanged?.(res.document_session_id, false);
    if (this.mode === "editable" && this.activeBuffer) {
      this.renderSaveControls();
    }
  }

  public getDraftText(): string {
    return this.draftText;
  }

  public getActiveBufferFormat(): EditorBufferDto["content"]["format"] | null {
    return this.activeBuffer?.content.format ?? null;
  }

  public getFailClosedReason(): string | null {
    return this.watermarkFailClosedReason;
  }

  public setWorkspaceTree(tree: WorkspaceTreeDto | null): void {
    this.rawWorkspaceTree = tree;
    if (!tree) {
      this.wikiTreeIndex = null;
      this.pageMetadataCache.clear();
      this.expandedFolders.clear();
      this.sidebarTreeEl.replaceChildren();
      this.breadcrumbsEl.replaceChildren();
      this.subpagesEl.replaceChildren();
      return;
    }
    this.rebuildWikiTreeIndex();
    if (this.activeDocSessionId) {
      this.headerTitleEl.textContent = this.resolveCurrentPageTitle();
      this.renderSidebar();
      this.renderBreadcrumbs();
      this.renderSubpages();
    }
  }

  public syncActiveVirtualPath(
    newVirtualPath: string,
    newFilename?: string,
  ): void {
    if (!this.activeVirtualPath) {
      return;
    }
    const resolvedFilename =
      newFilename ??
      newVirtualPath.split("/").filter(Boolean).pop() ??
      this.activeBuffer?.original_filename ??
      this.activeViewOnlyDescriptor?.display_name ??
      "Untitled";
    const currentFilename =
      this.activeBuffer?.original_filename ??
      this.activeViewOnlyDescriptor?.display_name;
    if (
      this.activeVirtualPath === newVirtualPath &&
      (!newFilename || currentFilename === resolvedFilename)
    ) {
      return;
    }

    const prevPath = this.activeVirtualPath;
    if (prevPath !== newVirtualPath) {
      const cachedMeta = this.pageMetadataCache.get(prevPath);
      if (cachedMeta) {
        this.pageMetadataCache.delete(prevPath);
        this.pageMetadataCache.set(newVirtualPath, cachedMeta);
      }
      if (this.pendingPrompt) {
        this.pendingPrompt = null;
        this.renderPromptBar();
      }
    }

    this.activeVirtualPath = newVirtualPath;
    if (this.activeBuffer) {
      this.activeBuffer = {
        ...this.activeBuffer,
        virtual_path: newVirtualPath,
        original_filename: resolvedFilename,
      };
    }
    if (this.activeViewOnlyDescriptor) {
      this.activeViewOnlyDescriptor = {
        ...this.activeViewOnlyDescriptor,
        virtual_path: newVirtualPath,
        display_name: resolvedFilename,
      };
    }

    this.expandAncestorsForPath(newVirtualPath);
    if (this.rawWorkspaceTree) {
      this.rebuildWikiTreeIndex();
    }
    if (this.activeDocSessionId) {
      this.headerTitleEl.textContent = this.resolveCurrentPageTitle();
      this.renderSaveControls();
      this.renderBreadcrumbs();
      this.renderSidebar();
      this.renderSubpages();
    }
  }

  public syncWatermarkSpec(docId: string, spec: WatermarkSpecDto): void {
    if (this.getDisplayedDocumentSessionId() !== docId) {
      return;
    }
    this.activeWatermarkSpec = spec;
    this.watermarkFailClosedReason = null;
    this.watermarkBadgeEl.textContent = "Watermark verified";
    this.watermarkBadgeEl.className = "pill pill-ok wiki-watermark-pill";
  }

  public syncWatermarkError(docId: string, errorMessage: string): void {
    if (this.getDisplayedDocumentSessionId() !== docId) {
      return;
    }
    this.activeWatermarkSpec = null;
    this.watermarkFailClosedReason = errorMessage;
    this.watermarkBadgeEl.textContent = "Watermark blocked";
    this.watermarkBadgeEl.className = "pill pill-danger wiki-watermark-pill";
    this.purgeLocalOnly("watermark_verification_failed", false, true);
  }

  public lockFailClosed(docId: string, reason: string): void {
    if (this.getDisplayedDocumentSessionId() !== docId) {
      return;
    }
    this.watermarkFailClosedReason = reason;
    this.watermarkBadgeEl.textContent = "Security locked";
    this.watermarkBadgeEl.className = "pill pill-danger wiki-watermark-pill";
    this.purgeLocalOnly("watermark_fail_closed", false, true);
  }

  public openEditableBuffer(
    opened: Pick<
      EditorIoOpenResponseDto,
      "document" | "buffer" | "watermark_spec"
    >,
    workspaceTree: WorkspaceTreeDto | null,
    expectedSessionId?: string,
  ): void {
    this.detachGuards();
    this.clearDebounceTimer();
    this.loadSequence += 1;
    this.editSequence += 1;
    this.inFlightEditFlushPromise = null;

    this.mode = "editable";
    this.loadingMode = null;
    this.viewMode = "split";
    this.activeDocSessionId = opened.document.document_session_id;
    this.loadingDocSessionId = null;
    this.expectedSessionId = expectedSessionId;
    this.activeBuffer = opened.buffer;
    this.activeViewOnlyDescriptor = null;
    this.activeWorkspaceId = opened.document.workspace_id;
    this.activeVirtualPath = opened.document.virtual_path;
    this.watermarkFailClosedReason = null;
    if (opened.watermark_spec) {
      this.activeWatermarkSpec = opened.watermark_spec;
    }

    const initialText =
      opened.buffer.content.format === "markdown" ||
      opened.buffer.content.format === "txt"
        ? opened.buffer.content.text
        : "";
    this.draftText = initialText;
    this.isDirty = opened.buffer.dirty;
    this.pendingEditFlush = false;
    this.pendingPrompt = null;
    this.linkPickerOpen = false;
    this.dlpAlertEl.classList.add("wiki-hidden");
    this.dlpAlertEl.textContent = "";

    this.editorTextareaEl.disabled = false;
    this.editorTextareaEl.value = initialText;

    if (workspaceTree) {
      this.rawWorkspaceTree = workspaceTree;
    }
    this.parseAndCacheCurrentPage();
    this.rebuildWikiTreeIndex();
    this.expandAncestorsForPath(this.activeVirtualPath);

    this.modePillEl.textContent = "Edit Mode";
    this.modePillEl.className = "pill pill-ok wiki-mode-pill";
    this.closeBtn.textContent = "Close";
    if (this.activeWatermarkSpec) {
      this.watermarkBadgeEl.textContent = "Watermark verified";
      this.watermarkBadgeEl.className = "pill pill-ok wiki-watermark-pill";
    }

    this.attachEditablePrintGuard();
    this.cardEl.classList.remove("wiki-card-hidden");
    this.renderAllPanes();
    this.callbacks.onViewportOpen?.(this.activeDocSessionId);
  }

  public async openViewOnlyDocument(
    documentSessionId: string,
    expectedSessionId: string | undefined,
    workspaceTree: WorkspaceTreeDto | null,
  ): Promise<ViewOnlyDocumentDescriptorDto | null> {
    // Synchronously scrub any previously open page's DOM/textarea/draft and clear
    // `activeDocSessionId` BEFORE detaching old guards and awaiting IPC!
    this.purgeLocalOnly("switching_document", false);
    const seq = ++this.loadSequence;
    this.loadingDocSessionId = documentSessionId;
    this.loadingMode = "view_only";
    this.expectedSessionId = expectedSessionId;

    let rawBytes: Uint8Array | null = null;
    try {
      const descriptor = await this.ipc.openViewOnlyDescriptor({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });
      if (seq !== this.loadSequence) {
        return null;
      }

      rawBytes = await this.ipc.fetchViewOnlyPayload({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });
      if (seq !== this.loadSequence) {
        return null;
      }

      const exceedsBudget =
        rawBytes.byteLength > MAX_MARKDOWN_INPUT_CHARS ||
        exceedsByteLineLimit(rawBytes, MAX_MARKDOWN_LINES);
      const decoded = exceedsBudget
        ? ""
        : new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
      zeroizeBuffer(rawBytes);
      rawBytes = null;

      this.mode = "view_only";
      this.loadingMode = null;
      this.viewMode = "read";
      this.activeDocSessionId = documentSessionId;
      this.loadingDocSessionId = null;
      this.activeBuffer = null;
      this.activeViewOnlyDescriptor = descriptor;
      this.activeWorkspaceId = descriptor.workspace_id;
      this.activeVirtualPath = descriptor.virtual_path;
      this.draftText = decoded;
      this.isDirty = false;
      this.pendingEditFlush = false;
      this.pendingPrompt = null;
      this.linkPickerOpen = false;

      // Never populate textarea in ViewOnly mode!
      this.editorTextareaEl.value = "";
      this.editorTextareaEl.disabled = true;
      this.saveControlsHostEl.replaceChildren();

      if (workspaceTree) {
        this.rawWorkspaceTree = workspaceTree;
      }
      if (exceedsBudget) {
        this.parsedDoc = createBudgetExceededMarkdownDocument();
      } else {
        this.parseAndCacheCurrentPage();
      }
      this.rebuildWikiTreeIndex();
      this.expandAncestorsForPath(this.activeVirtualPath);

      this.modePillEl.textContent = "View-Only · Protected";
      this.modePillEl.className = "pill pill-warn wiki-mode-pill";
      this.closeBtn.textContent = "Close";
      this.dlpAlertEl.classList.add("wiki-hidden");
      this.dlpAlertEl.textContent = "";

      if (this.callbacks.printDlpCoordinator) {
        this.dlpLease = this.callbacks.printDlpCoordinator.acquireViewOnlyDlpGuard({
          viewerRoot: this.surfaceContentEl,
          devtoolsDisabled: descriptor.dlp_policy.devtools_disabled,
          isActivePane: this.callbacks.isActivePane,
          onBlockedAction: (action) => {
            this.dlpAlertEl.textContent = `Action blocked: ${action.replace(/_/g, " ")}.`;
            this.dlpAlertEl.classList.remove("wiki-hidden");
          },
          onBeforePrint: () => {
            void this.closeActiveDocument({
              notifyRust: true,
              reason: "print_blocked",
            });
            this.callbacks.onError?.(
              "Printing is disabled for protected documents. The page was closed and cleared from memory.",
            );
          },
        });
      } else if (typeof document !== "undefined" && typeof window !== "undefined") {
        this.dlpGuard = attachViewerDlpGuards(
          document,
          window,
          this.surfaceContentEl,
          {
            devtoolsDisabled: descriptor.dlp_policy.devtools_disabled,
            onBlockedAction: (action) => {
              this.dlpAlertEl.textContent = `Action blocked: ${action.replace(/_/g, " ")}.`;
              this.dlpAlertEl.classList.remove("wiki-hidden");
            },
            onBeforePrint: () => {
              // Synchronously scrubs DOM/RAM AND closes/zeroizes the Rust ViewOnly buffer fail-closed.
              void this.closeActiveDocument({
                notifyRust: true,
                reason: "print_blocked",
              });
              this.callbacks.onError?.(
                "Printing is disabled for protected documents. The page was closed and cleared from memory.",
              );
            },
          },
        );
      }

      this.cardEl.classList.remove("wiki-card-hidden");
      this.renderAllPanes();
      this.callbacks.onViewportOpen?.(documentSessionId);
      return descriptor;
    } catch (err) {
      if (seq === this.loadSequence) {
        this.loadingDocSessionId = null;
        this.loadingMode = null;
        this.purgeLocalOnly("open_failed", false);
        this.callbacks.onError?.(formatIpcError(err));
      }
      return null;
    } finally {
      if (rawBytes) {
        zeroizeBuffer(rawBytes);
        rawBytes = null;
      }
    }
  }

  public setViewMode(nextMode: WikiViewMode): void {
    if (this.mode === "view_only" && nextMode !== "read") {
      return;
    }
    this.viewMode = nextMode;
    this.syncLayoutClasses();
    this.renderModeSwitcher();
  }

  public async flushPendingEdit(): Promise<void> {
    this.clearDebounceTimer();
    const targetDocId = this.activeDocSessionId;
    const startLoadSeq = this.loadSequence;
    if (this.mode !== "editable" || !targetDocId) {
      return;
    }

    while (true) {
      this.clearDebounceTimer();
      if (
        this.mode !== "editable" ||
        this.activeDocSessionId !== targetDocId ||
        this.loadSequence !== startLoadSeq
      ) {
        return;
      }

      if (this.inFlightEditFlushPromise) {
        const prior = this.inFlightEditFlushPromise;
        try {
          await prior;
        } catch (err) {
          if (
            this.mode !== "editable" ||
            this.activeDocSessionId !== targetDocId ||
            this.loadSequence !== startLoadSeq ||
            !this.pendingEditFlush
          ) {
            return;
          }
          throw err;
        }
        continue;
      }

      if (!this.pendingEditFlush) {
        return;
      }

      const textSnapshot = this.draftText;
      const seq = ++this.editSequence;
      this.pendingEditFlush = false;
      const flushPromise = (async () => {
        try {
          const updated = await this.ipc.editorApplyEdit({
            document_session_id: targetDocId,
            operation: { op: "replace_text", text: textSnapshot },
          });
          if (
            seq === this.editSequence &&
            this.activeDocSessionId === targetDocId &&
            this.loadSequence === startLoadSeq &&
            !this.pendingEditFlush
          ) {
            this.activeBuffer = updated;
            this.isDirty = updated.dirty;
            this.renderSaveControls();
          }
        } catch (err) {
          if (
            seq === this.editSequence &&
            this.activeDocSessionId === targetDocId &&
            this.loadSequence === startLoadSeq
          ) {
            this.pendingEditFlush = true;
          }
          throw err;
        }
      })();
      this.inFlightEditFlushPromise = flushPromise;
      try {
        await flushPromise;
      } finally {
        if (this.inFlightEditFlushPromise === flushPromise) {
          this.inFlightEditFlushPromise = null;
        }
      }
    }
  }

  public async closeActiveDocument(options: {
    notifyRust: boolean;
    reason: string;
  }): Promise<void> {
    const docId = this.activeDocSessionId ?? this.loadingDocSessionId;
    const prevMode = this.mode ?? this.loadingMode;
    const expectedSid = this.expectedSessionId;

    this.purgeLocalOnly(options.reason, false);

    if (!options.notifyRust || !docId) {
      return;
    }

    try {
      if (prevMode === "editable") {
        await this.ipc.editorIoCloseDocument({
          document_session_id: docId,
          close_document_session: true,
        });
      } else if (prevMode === "view_only") {
        await this.ipc.closeViewOnlyDocument({
          document_session_id: docId,
          expected_session_id: expectedSid,
        });
      }
      this.callbacks.onDocumentClosed?.(docId);
    } catch (err) {
      this.callbacks.onError?.(formatIpcError(err));
    }
  }

  /**
   * Synchronously and idempotently scrubs ALL decrypted Markdown strings, DOM nodes,
   * `<textarea>` and `<input>` values, cached decrypted frontmatter metadata, pending
   * prompts, timers, and in-flight loads.
   */
  public purgeLocalOnly(
    _reason: string,
    clearWorkspaceTree = false,
    preserveFailClosedReason = false,
  ): void {
    this.loadSequence += 1;
    this.editSequence += 1;
    this.clearDebounceTimer();
    this.detachGuards();

    // Synchronously scrub textarea and any rendered input values BEFORE removing nodes.
    this.editorTextareaEl.value = "";
    this.editorTextareaEl.disabled = true;
    this.scrubInputsIn(this.promptHostEl);
    this.scrubInputsIn(this.linkPickerHostEl);
    this.scrubInputsIn(this.saveControlsHostEl);

    this.draftText = "";
    this.parsedDoc = null;
    this.activeBuffer = null;
    this.activeViewOnlyDescriptor = null;
    this.activeDocSessionId = null;
    this.loadingDocSessionId = null;
    this.loadingMode = null;
    this.activeVirtualPath = null;
    this.activeWatermarkSpec = null;
    if (!preserveFailClosedReason) {
      this.watermarkFailClosedReason = null;
    }
    this.mode = null;
    this.isDirty = false;
    this.pendingEditFlush = false;
    this.inFlightEditFlushPromise = null;
    this.pendingPrompt = null;
    this.linkPickerOpen = false;
    this.linkPickerFilter = "";

    // Always scrub decrypted frontmatter titles/tags/headings from JS RAM on every purge!
    this.pageMetadataCache.clear();
    this.saveControls.wipe();

    if (clearWorkspaceTree) {
      this.rawWorkspaceTree = null;
      this.wikiTreeIndex = null;
      this.activeWorkspaceId = null;
      this.expandedFolders.clear();
    }

    // Remove all rendered plaintext DOM nodes synchronously.
    this.headerTitleEl.textContent = "Wiki";
    this.saveControlsHostEl.replaceChildren();
    this.promptHostEl.replaceChildren();
    this.promptHostEl.classList.add("wiki-hidden");
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.classList.add("wiki-hidden");
    this.dlpAlertEl.textContent = "";
    this.dlpAlertEl.classList.add("wiki-hidden");
    this.breadcrumbsEl.replaceChildren();
    this.modeSwitcherEl.replaceChildren();
    this.sidebarHeaderEl.replaceChildren();
    this.sidebarActionsEl.replaceChildren();
    this.sidebarTreeEl.replaceChildren();
    this.frontmatterEl.replaceChildren();
    this.frontmatterEl.classList.add("wiki-hidden");
    this.linkPickerHostEl.replaceChildren();
    this.linkPickerHostEl.classList.add("wiki-hidden");
    this.previewArticleEl.replaceChildren();
    this.subpagesEl.replaceChildren();
    this.subpagesEl.classList.add("wiki-hidden");
    this.tocListEl.replaceChildren();

    this.cardEl.classList.add("wiki-card-hidden");
    this.callbacks.onViewportPurged?.();
  }

  public clearStaleKeyError(): void {
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.classList.add("wiki-hidden");
    this.saveControls.clearStaleKeyError(() => {
      this.renderSaveControls();
    });
  }

  private showInlineStaleKeyBanner(): void {
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.appendChild(
      el("span", "wiki-stale-key-text", WORKSPACE_KEYS_STALE_ERROR_MESSAGE),
    );
    if (
      this.callbacks.canRefreshWorkspaceKeys?.() === true &&
      typeof this.callbacks.onRefreshWorkspaceKeys === "function"
    ) {
      const refreshBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        "Refresh Workspace Keys",
      );
      refreshBtn.type = "button";
      refreshBtn.setAttribute("data-wiki-action", "refresh-workspace-keys");
      refreshBtn.addEventListener("click", () => {
        this.callbacks.onRefreshWorkspaceKeys?.();
      });
      this.staleKeyBannerEl.appendChild(refreshBtn);
    }
    this.staleKeyBannerEl.classList.remove("wiki-hidden");
  }

  // -------------------------------------------------------------------------
  // Internal Rendering & Interaction Helpers
  // -------------------------------------------------------------------------

  private scrubInputsIn(container: HTMLElement): void {
    const walk = (node: HTMLElement): void => {
      if (node.tagName === "INPUT" || node.tagName === "TEXTAREA") {
        (node as HTMLInputElement).value = "";
        (node as HTMLInputElement).disabled = true;
      }
      for (const child of Array.from(node.children)) {
        walk(child as HTMLElement);
      }
    };
    walk(container);
  }

  private clearDebounceTimer(): void {
    if (this.editDebounceTimer !== null) {
      clearTimeout(this.editDebounceTimer);
      this.editDebounceTimer = null;
    }
  }

  private detachGuards(): void {
    if (this.dlpGuard) {
      this.dlpGuard.detach();
      this.dlpGuard = null;
    }
    if (this.dlpLease) {
      this.dlpLease.release();
      this.dlpLease = null;
    }
    if (this.editablePrintDetach) {
      this.editablePrintDetach();
      this.editablePrintDetach = null;
    }
  }

  private attachEditablePrintGuard(): void {
    if (typeof window === "undefined") {
      return;
    }
    const onBeforePrint = (): void => {
      // Synchronously scrubs DOM/textarea/RAM AND closes/zeroizes the Rust editor buffer fail-closed.
      void this.closeActiveDocument({
        notifyRust: true,
        reason: "print_blocked",
      });
      this.callbacks.onError?.(
        "Printing is disabled for protected documents. The page was closed and cleared from memory.",
      );
    };
    const onKeyDown = (evt: KeyboardEvent): void => {
      const mod = evt.ctrlKey || evt.metaKey;
      if (!mod) {
        return;
      }
      const key = evt.key.toLowerCase();
      if (key === "p") {
        evt.preventDefault();
        evt.stopPropagation();
        onBeforePrint();
      } else if (key === "s") {
        const isActive = this.callbacks.isActivePane
          ? this.callbacks.isActivePane()
          : true;
        const insideCard =
          evt.target instanceof Node && this.cardEl.contains(evt.target);
        if (!isActive && !insideCard) {
          return;
        }
        evt.preventDefault();
        evt.stopPropagation();
        void this.flushPendingEdit();
        this.callbacks.onStatusNotice?.(
          "Use the Save button above to save your changes securely.",
        );
      }
    };

    if (this.callbacks.printDlpCoordinator) {
      const lease = this.callbacks.printDlpCoordinator.acquirePrintGuard({
        onBeforePrint,
      });
      window.addEventListener("keydown", onKeyDown, true);
      this.editablePrintDetach = () => {
        window.removeEventListener("keydown", onKeyDown, true);
        lease.release();
      };
      return;
    }

    const originalPrint = window.print;
    try {
      Object.defineProperty(window, "print", {
        configurable: true,
        writable: true,
        value: () => {
          onBeforePrint();
        },
      });
    } catch {
      // Non-configurable window.print in some environments; beforeprint listener still enforces.
    }

    window.addEventListener("beforeprint", onBeforePrint, true);
    window.addEventListener("keydown", onKeyDown, true);

    this.editablePrintDetach = () => {
      window.removeEventListener("beforeprint", onBeforePrint, true);
      window.removeEventListener("keydown", onKeyDown, true);
      try {
        Object.defineProperty(window, "print", {
          configurable: true,
          writable: true,
          value: originalPrint,
        });
      } catch {
        // Ignore if non-configurable.
      }
    };
  }

  private parseAndCacheCurrentPage(): void {
    this.parsedDoc = parseMarkdownDocument(this.draftText);
    if (this.activeVirtualPath) {
      const fm = this.parsedDoc.frontmatter;
      this.pageMetadataCache.set(this.activeVirtualPath, {
        title: fm?.title,
        emoji: fm?.emoji,
        tags: fm?.tags,
        firstHeading: this.parsedDoc.firstHeadingText,
      });
    }
  }

  private rebuildWikiTreeIndex(): void {
    if (!this.rawWorkspaceTree) {
      this.wikiTreeIndex = null;
      return;
    }
    this.wikiTreeIndex = buildCollectivesWikiTree(
      this.rawWorkspaceTree,
      this.pageMetadataCache,
    );
  }

  private expandAncestorsForPath(virtualPath: string | null): void {
    if (!virtualPath) {
      return;
    }
    const parts = virtualPath.replace(/^\/+/, "").split("/").slice(0, -1);
    let acc = "";
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      this.expandedFolders.add(acc);
    }
  }

  private syncLayoutClasses(): void {
    this.panesEl.className = `wiki-panes wiki-mode-${this.viewMode}`;
    if (this.sidebarCollapsed) {
      this.bodyGridEl.classList.add("wiki-sidebar-collapsed");
    } else {
      this.bodyGridEl.classList.remove("wiki-sidebar-collapsed");
    }
    const showToolbar =
      this.mode === "editable" &&
      (this.viewMode === "split" || this.viewMode === "edit");
    if (showToolbar) {
      this.toolbarEl.classList.remove("wiki-hidden");
    } else {
      this.toolbarEl.classList.add("wiki-hidden");
      this.linkPickerOpen = false;
      this.linkPickerHostEl.classList.add("wiki-hidden");
    }
  }

  private renderAllPanes(): void {
    const pageTitle = this.resolveCurrentPageTitle();
    this.headerTitleEl.textContent = pageTitle;
    this.syncLayoutClasses();
    this.renderSaveControls();
    this.renderPromptBar();
    this.renderBreadcrumbs();
    this.renderModeSwitcher();
    this.renderSidebar();
    this.renderFrontmatterStrip();
    this.renderPreviewAndToc();
    this.renderSubpages();
  }

  private resolveCurrentPageTitle(): string {
    const fmTitle = this.parsedDoc?.frontmatter?.title;
    if (fmTitle) {
      return fmTitle;
    }
    if (this.parsedDoc?.firstHeadingText) {
      return this.parsedDoc.firstHeadingText;
    }
    if (this.activeVirtualPath && this.wikiTreeIndex) {
      const node = this.wikiTreeIndex.byVirtualPath.get(this.activeVirtualPath);
      if (node) {
        return node.title;
      }
    }
    return (
      this.activeBuffer?.original_filename ??
      this.activeViewOnlyDescriptor?.display_name ??
      "Untitled"
    );
  }

  public getStatusSummary(): string {
    const trimmed = this.draftText.trim();
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    const modeLabel =
      this.mode === "view_only"
        ? "View only"
        : this.viewMode === "read"
          ? "Preview"
          : this.viewMode === "edit"
            ? "Markdown"
            : "Split";
    return `${words} words · ${modeLabel}`;
  }

  public findInDocument(query: string, focusMatch = false): number {
    const q = query.trim().toLowerCase();
    if (!q) {
      return 0;
    }
    const text = this.draftText.toLowerCase();
    let count = 0;
    let pos = 0;
    while (true) {
      const idx = text.indexOf(q, pos);
      if (idx === -1) {
        break;
      }
      count += 1;
      pos = idx + q.length;
    }
    if (focusMatch && count > 0 && this.mode === "editable") {
      const firstIdx = text.indexOf(q);
      if (
        typeof this.editorTextareaEl.focus === "function" &&
        typeof this.editorTextareaEl.setSelectionRange === "function"
      ) {
        this.editorTextareaEl.focus();
        this.editorTextareaEl.setSelectionRange(firstIdx, firstIdx + q.length);
      }
    }
    return count;
  }

  private buildSaveControlsCallbacks(
    showCloseButton?: boolean,
  ): EditorSaveControlsCallbacks {
    let saveEditSeq: number | null = null;
    return {
      expectedSessionId: this.expectedSessionId,
      documentLabel: this.resolveCurrentPageTitle(),
      ...(showCloseButton !== undefined ? { showCloseButton } : {}),
      onRender: () => {
        this.renderSaveControls();
      },
      runWithJitAuth: this.callbacks.runWithJitAuth,
      onSaved: (res) => {
        const hasPendingConcurrentEdit =
          this.pendingEditFlush ||
          this.inFlightEditFlushPromise !== null ||
          (saveEditSeq !== null && this.editSequence !== saveEditSeq);
        saveEditSeq = null;
        if (!hasPendingConcurrentEdit) {
          this.isDirty = false;
          this.pendingEditFlush = false;
        }
        if (this.activeBuffer) {
          this.activeBuffer = {
            ...this.activeBuffer,
            dirty: hasPendingConcurrentEdit,
            plaintext_bytes: res.plaintext_bytes,
            plaintext_sha256: res.plaintext_sha256,
            modified_at: res.modified_at,
          };
        }
        if (!hasPendingConcurrentEdit) {
          this.callbacks.onDirtyChanged?.(res.document_session_id, false);
        }
        this.callbacks.onDocumentSaved?.(res);
        this.renderSaveControls();
      },
      onBeforeClose: () => {
        this.purgeLocalOnly("editor_save_bar_close", false);
      },
      onClosed: (closedDocId) => {
        this.callbacks.onDocumentClosed?.(closedDocId);
      },
      onRequestCloseTab: this.callbacks.onRequestCloseTab,
      canRefreshWorkspaceKeys: this.callbacks.canRefreshWorkspaceKeys,
      onRefreshWorkspaceKeys: this.callbacks.onRefreshWorkspaceKeys,
      onConflictStateChanged: this.callbacks.onConflictStateChanged,
      onConflictSaveAsCopy: this.callbacks.onConflictSaveAsCopy,
      onConflictReloadLatest: this.callbacks.onConflictReloadLatest,
      onConflictRequestOverwrite: this.callbacks.onConflictRequestOverwrite,
      onSessionEnded: this.callbacks.onSessionEnded,
      ipc: {
        editorIoSaveDocument: async (req) => {
          saveEditSeq = null;
          await this.flushPendingEdit();
          saveEditSeq = this.editSequence;
          try {
            return await this.ipc.editorIoSaveDocument(req);
          } catch (err) {
            saveEditSeq = null;
            throw err;
          }
        },
        editorIoCloseDocument: (req) => this.ipc.editorIoCloseDocument(req),
      },
    };
  }

  public async saveDocumentAsync(rotateKey = false): Promise<boolean> {
    if (
      this.mode !== "editable" ||
      !this.activeBuffer ||
      this.watermarkFailClosedReason !== null ||
      !this.activeWatermarkSpec ||
      this.saveControls.isBusy()
    ) {
      return false;
    }
    const docId = this.activeBuffer.document_session_id;
    const response = await this.saveControls.executeSave(
      docId,
      undefined,
      rotateKey,
      this.buildSaveControlsCallbacks(),
    );
    return response !== null;
  }

  public triggerSave(rotateKey = false): boolean {
    if (
      this.mode !== "editable" ||
      !this.activeBuffer ||
      this.watermarkFailClosedReason !== null ||
      !this.activeWatermarkSpec ||
      this.saveControls.isBusy()
    ) {
      return false;
    }
    void this.saveDocumentAsync(rotateKey);
    return true;
  }

  private renderSaveControls(): void {
    this.saveControlsHostEl.replaceChildren();
    if (this.mode !== "editable" || !this.activeBuffer) {
      return;
    }
    const bufferSnapshot: EditorBufferDto = {
      ...this.activeBuffer,
      dirty: this.isDirty,
    };
    const bar = this.saveControls.renderBar(
      bufferSnapshot,
      false,
      this.buildSaveControlsCallbacks(false),
    );
    this.saveControlsHostEl.appendChild(bar);
  }

  private renderModeSwitcher(): void {
    this.modeSwitcherEl.replaceChildren();
    const modes: { id: WikiViewMode; label: string }[] =
      this.mode === "editable"
        ? [
            { id: "read", label: "Read" },
            { id: "split", label: "Split" },
            { id: "edit", label: "Edit" },
          ]
        : [{ id: "read", label: "Read-Only" }];

    for (const m of modes) {
      const btn = el(
        "button",
        this.viewMode === m.id
          ? "wiki-mode-btn wiki-mode-btn-active"
          : "wiki-mode-btn",
        m.label,
      );
      btn.type = "button";
      btn.setAttribute("data-wiki-mode", m.id);
      btn.disabled = this.mode === "view_only" && m.id !== "read";
      btn.addEventListener("click", () => {
        this.setViewMode(m.id);
      });
      this.modeSwitcherEl.appendChild(btn);
    }
  }

  private renderBreadcrumbs(): void {
    this.breadcrumbsEl.replaceChildren();
    if (!this.wikiTreeIndex || !this.activeVirtualPath) {
      return;
    }
    const crumbs = buildBreadcrumbs(this.wikiTreeIndex, this.activeVirtualPath);
    for (let i = 0; i < crumbs.length; i += 1) {
      const crumb = crumbs[i];
      if (!crumb) {
        continue;
      }
      if (i > 0) {
        this.breadcrumbsEl.appendChild(
          el("span", "wiki-breadcrumb-sep", "/"),
        );
      }
      const text = crumb.emoji ? `${crumb.emoji} ${crumb.label}` : crumb.label;
      if (crumb.isCurrent || !crumb.virtualPath || !crumb.resourceId) {
        this.breadcrumbsEl.appendChild(
          el(
            "span",
            crumb.isCurrent
              ? "wiki-breadcrumb-item wiki-breadcrumb-current"
              : "wiki-breadcrumb-item",
            text,
          ),
        );
      } else {
        const targetPath = crumb.virtualPath;
        const targetResId = crumb.resourceId;
        const btn = el("button", "wiki-breadcrumb-btn", text);
        btn.type = "button";
        btn.addEventListener("click", () => {
          this.requestNavigateToPage(targetResId, targetPath, crumb.label);
        });
        this.breadcrumbsEl.appendChild(btn);
      }
    }
  }

  private renderSidebar(): void {
    this.sidebarHeaderEl.replaceChildren();
    this.sidebarActionsEl.replaceChildren();
    this.sidebarTreeEl.replaceChildren();

    if (!this.wikiTreeIndex) {
      this.sidebarHeaderEl.appendChild(
        el("span", "wiki-sidebar-title", "Wiki Pages"),
      );
      return;
    }

    const index = this.wikiTreeIndex;
    const titleEl = el("span", "wiki-sidebar-title", index.workspaceName);
    this.sidebarHeaderEl.appendChild(titleEl);

    if (this.mode === "editable" && index.accessMode === "editable") {
      const newPageBtn = el(
        "button",
        "btn btn-secondary btn-sm wiki-new-page-btn",
        "+ New Page",
      );
      newPageBtn.type = "button";
      newPageBtn.addEventListener("click", () => {
        const currentFolder = this.getCurrentFolderPath();
        this.openCreatePagePrompt("page", currentFolder, "");
      });
      this.sidebarActionsEl.appendChild(newPageBtn);

      if (this.activeVirtualPath) {
        const newSubBtn = el(
          "button",
          "btn btn-secondary btn-sm wiki-new-subpage-btn",
          "+ New Subpage",
        );
        newSubBtn.type = "button";
        newSubBtn.addEventListener("click", () => {
          if (this.activeVirtualPath) {
            this.openCreatePagePrompt(
              "subpage",
              this.getCurrentFolderPath(),
              "",
            );
          }
        });
        this.sidebarActionsEl.appendChild(newSubBtn);
      }
    }

    const listRoot = el("ul", "wiki-tree-root");
    if (index.rootLandingPage) {
      listRoot.appendChild(this.renderTreeNode(index.rootLandingPage, true));
    }
    for (const rootNode of index.roots) {
      listRoot.appendChild(this.renderTreeNode(rootNode, false));
    }
    this.sidebarTreeEl.appendChild(listRoot);
  }

  private renderTreeNode(node: WikiPageNode, isRootHome: boolean): HTMLElement {
    const li = el("li", "wiki-tree-item");
    const row = el(
      "div",
      node.virtualPath && node.virtualPath === this.activeVirtualPath
        ? "wiki-tree-row wiki-tree-item-active"
        : "wiki-tree-row",
    );

    const hasChildren = !isRootHome && node.children.length > 0;
    const expanded = this.expandedFolders.has(node.folderPath);

    if (hasChildren) {
      const toggle = el("button", "wiki-tree-chevron", expanded ? "v" : ">");
      toggle.type = "button";
      toggle.setAttribute(
        "aria-label",
        expanded ? `Collapse ${node.title}` : `Expand ${node.title}`,
      );
      toggle.addEventListener("click", () => {
        if (this.expandedFolders.has(node.folderPath)) {
          this.expandedFolders.delete(node.folderPath);
        } else {
          this.expandedFolders.add(node.folderPath);
        }
        this.renderSidebar();
      });
      row.appendChild(toggle);
    } else {
      row.appendChild(el("span", "wiki-tree-chevron-spacer", ""));
    }

    const labelText = node.emoji ? `${node.emoji} ${node.title}` : node.title;
    if (node.virtualPath && node.resourceId) {
      const targetPath = node.virtualPath;
      const targetResId = node.resourceId;
      const btn = el("button", "wiki-tree-label-btn", labelText);
      btn.type = "button";
      btn.setAttribute("data-wiki-page-path", targetPath);
      btn.addEventListener("click", () => {
        if (targetPath !== this.activeVirtualPath) {
          this.requestNavigateToPage(targetResId, targetPath, node.title);
        }
      });
      row.appendChild(btn);
    } else {
      const folderSpan = el(
        "span",
        "wiki-tree-folder-label",
        labelText,
      );
      row.appendChild(folderSpan);
    }

    li.appendChild(row);

    if (hasChildren && expanded) {
      const childUl = el("ul", "wiki-tree-children");
      for (const child of node.children) {
        childUl.appendChild(this.renderTreeNode(child, false));
      }
      li.appendChild(childUl);
    }

    return li;
  }

  private renderFrontmatterStrip(): void {
    this.frontmatterEl.replaceChildren();
    const fm = this.parsedDoc?.frontmatter;
    if (!fm) {
      this.frontmatterEl.classList.add("wiki-hidden");
      return;
    }
    this.frontmatterEl.classList.remove("wiki-hidden");

    const titleRow = el("div", "wiki-fm-title-row");
    if (fm.emoji) {
      titleRow.appendChild(el("span", "wiki-fm-emoji", fm.emoji));
    }
    if (fm.title) {
      titleRow.appendChild(el("span", "wiki-fm-title", fm.title));
    }
    if (titleRow.childNodes.length > 0) {
      this.frontmatterEl.appendChild(titleRow);
    }

    if (fm.tags.length > 0) {
      const tagsWrap = el("div", "wiki-fm-tags");
      for (const tag of fm.tags) {
        tagsWrap.appendChild(el("span", "pill wiki-fm-tag", `#${tag}`));
      }
      this.frontmatterEl.appendChild(tagsWrap);
    }
  }

  private renderPreviewAndToc(): void {
    this.previewArticleEl.replaceChildren();
    this.tocListEl.replaceChildren();
    if (!this.parsedDoc) {
      return;
    }

    const dom = renderMarkdownAstToDom(this.parsedDoc, {
      readOnly: this.mode !== "editable",
      onToggleTask: (sourceLine) => {
        this.handleToggleTaskCheckbox(sourceLine);
      },
      onAnchorClick: (headingId) => {
        this.scrollToHeading(headingId);
      },
      onInternalLinkClick: (target, fragment) => {
        this.handleWikiLinkClick("internal_md", target, target, fragment);
      },
      onWikiLinkClick: (targetPath, label, fragment) => {
        this.handleWikiLinkClick("wikilink", targetPath, label, fragment);
      },
    });
    this.previewArticleEl.appendChild(dom);

    const tocEntries = extractMarkdownToc(this.parsedDoc, 4);
    if (tocEntries.length === 0) {
      this.tocListEl.appendChild(
        el("li", "wiki-toc-empty", "No headings yet"),
      );
      return;
    }
    for (const entry of tocEntries) {
      const li = el("li", `wiki-toc-item wiki-toc-depth-${entry.depth}`);
      const btn = el("button", "wiki-toc-btn", entry.text);
      btn.type = "button";
      btn.setAttribute("data-wiki-toc-target", entry.id);
      btn.addEventListener("click", () => {
        this.scrollToHeading(entry.id);
      });
      li.appendChild(btn);
      this.tocListEl.appendChild(li);
    }
  }

  private renderSubpages(): void {
    this.subpagesEl.replaceChildren();
    if (!this.wikiTreeIndex || !this.activeVirtualPath) {
      this.subpagesEl.classList.add("wiki-hidden");
      return;
    }
    const subpages = getSubpagesForPage(
      this.wikiTreeIndex,
      this.activeVirtualPath,
    );
    if (subpages.length === 0) {
      this.subpagesEl.classList.add("wiki-hidden");
      return;
    }

    this.subpagesEl.classList.remove("wiki-hidden");
    this.subpagesEl.appendChild(el("h3", "wiki-subpages-heading", "Subpages"));
    const grid = el("div", "wiki-subpages-grid");
    for (const sub of subpages) {
      const card = el("button", "wiki-subpage-card");
      card.type = "button";
      const label = sub.emoji ? `${sub.emoji} ${sub.title}` : sub.title;
      card.appendChild(el("span", "wiki-subpage-card-title", label));
      const metaText =
        sub.children.length > 0
          ? `${sub.children.length} subpage${sub.children.length === 1 ? "" : "s"}`
          : (sub.virtualPath ?? `/${sub.folderPath}`);
      card.appendChild(el("span", "wiki-subpage-card-meta", metaText));
      if (sub.virtualPath && sub.resourceId) {
        const targetPath = sub.virtualPath;
        const targetResId = sub.resourceId;
        card.addEventListener("click", () => {
          this.requestNavigateToPage(targetResId, targetPath, sub.title);
        });
      } else {
        card.disabled = true;
      }
      grid.appendChild(card);
    }
    this.subpagesEl.appendChild(grid);
  }

  private renderFormattingToolbar(): void {
    this.toolbarEl.replaceChildren();
    const actions: { label: string; title: string; run: () => void }[] = [
      { label: "H1", title: "Heading 1", run: () => this.prefixLine("# ") },
      { label: "H2", title: "Heading 2", run: () => this.prefixLine("## ") },
      { label: "H3", title: "Heading 3", run: () => this.prefixLine("### ") },
      {
        label: "B",
        title: "Bold",
        run: () => this.wrapSelection("**", "**", "bold text"),
      },
      {
        label: "I",
        title: "Italic",
        run: () => this.wrapSelection("*", "*", "italic text"),
      },
      {
        label: "S",
        title: "Strikethrough",
        run: () => this.wrapSelection("~~", "~~", "strikethrough"),
      },
      {
        label: "Code",
        title: "Inline Code",
        run: () => this.wrapSelection("`", "`", "code"),
      },
      {
        label: "Code Block",
        title: "Code Block",
        run: () => this.insertSnippet("\n```text\ncode\n```\n"),
      },
      {
        label: "UL",
        title: "Bulleted List",
        run: () => this.prefixLine("- "),
      },
      {
        label: "OL",
        title: "Numbered List",
        run: () => this.prefixLine("1. "),
      },
      {
        label: "Checklist",
        title: "Task Checklist",
        run: () => this.prefixLine("- [ ] "),
      },
      {
        label: "Quote",
        title: "Blockquote",
        run: () => this.prefixLine("> "),
      },
      {
        label: "Callout",
        title: "Callout",
        run: () => this.insertSnippet("\n> [!NOTE]\n> Key note here.\n"),
      },
      {
        label: "Table",
        title: "Table",
        run: () =>
          this.insertSnippet(
            "\n| Column A | Column B |\n| :--- | :--- |\n| Value 1 | Value 2 |\n",
          ),
      },
      {
        label: "Link",
        title: "Insert Wiki Link",
        run: () => {
          this.linkPickerOpen = !this.linkPickerOpen;
          this.renderLinkPicker();
        },
      },
      {
        label: "HR",
        title: "Horizontal Rule",
        run: () => this.insertSnippet("\n---\n"),
      },
    ];

    for (const action of actions) {
      const btn = el("button", "wiki-toolbar-btn", action.label);
      btn.type = "button";
      btn.title = action.title;
      btn.setAttribute("data-wiki-toolbar", action.label.toLowerCase());
      btn.addEventListener("click", () => {
        if (this.mode !== "editable") {
          return;
        }
        action.run();
      });
      this.toolbarEl.appendChild(btn);
    }
  }

  private renderLinkPicker(): void {
    this.linkPickerHostEl.replaceChildren();
    if (!this.linkPickerOpen || this.mode !== "editable") {
      this.linkPickerHostEl.classList.add("wiki-hidden");
      return;
    }
    this.linkPickerHostEl.classList.remove("wiki-hidden");

    const filterInput = el("input", "field-input wiki-link-picker-input");
    filterInput.type = "text";
    filterInput.placeholder = "Filter workspace wiki pages…";
    filterInput.value = this.linkPickerFilter;
    filterInput.addEventListener("input", () => {
      this.linkPickerFilter = filterInput.value;
      this.renderLinkPickerList(listEl);
    });
    this.linkPickerHostEl.appendChild(filterInput);

    const listEl = el("div", "wiki-link-picker-list");
    this.renderLinkPickerList(listEl);
    this.linkPickerHostEl.appendChild(listEl);
  }

  private renderLinkPickerList(listEl: HTMLElement): void {
    listEl.replaceChildren();
    const pages = this.wikiTreeIndex?.allPages ?? [];
    const q = this.linkPickerFilter.trim().toLowerCase();
    const filtered = pages.filter(
      (p) =>
        !q ||
        p.title.toLowerCase().includes(q) ||
        (p.virtualPath?.toLowerCase().includes(q) ?? false),
    );
    if (filtered.length === 0) {
      listEl.appendChild(
        el("span", "wiki-link-picker-empty", "No matching workspace pages"),
      );
      return;
    }
    for (const page of filtered.slice(0, 20)) {
      const target = (page.virtualPath ?? page.title).replace(/^\/+/, "");
      const btn = el(
        "button",
        "wiki-link-picker-item",
        `${page.title} (${page.virtualPath ?? ""})`,
      );
      btn.type = "button";
      btn.addEventListener("click", () => {
        this.insertSnippet(`[[${target}|${page.title}]]`);
        this.linkPickerOpen = false;
        this.linkPickerFilter = "";
        this.renderLinkPicker();
      });
      listEl.appendChild(btn);
    }
  }

  private handleEditorInput(nextText: string): void {
    if (this.mode !== "editable" || !this.activeDocSessionId) {
      return;
    }
    this.draftText = nextText;
    this.editSequence += 1;
    const wasDirty = this.isDirty;
    this.isDirty = true;
    this.pendingEditFlush = true;
    if (!wasDirty) {
      this.callbacks.onDirtyChanged?.(this.activeDocSessionId, true);
    }
    this.callbacks.onContentEdited?.(this.activeDocSessionId);
    this.callbacks.onViewStateChanged?.();

    // Synchronous live preview & TOC update (0ms latency, zero watermark flicker)
    this.parseAndCacheCurrentPage();
    this.renderFrontmatterStrip();
    this.renderPreviewAndToc();
    this.renderSaveControls();

    this.clearDebounceTimer();
    this.editDebounceTimer = setTimeout(() => {
      void this.flushPendingEdit().catch((err) => {
        this.callbacks.onError?.(formatIpcError(err));
      });
    }, 180);
  }

  private handleToggleTaskCheckbox(sourceLine: number): void {
    if (this.mode !== "editable" || !this.activeDocSessionId) {
      return;
    }
    const updated = toggleTaskCheckboxAtLine(this.draftText, sourceLine);
    if (updated === null) {
      return;
    }
    this.draftText = updated;
    this.editSequence += 1;
    this.editorTextareaEl.value = updated;
    const wasDirty = this.isDirty;
    this.isDirty = true;
    this.pendingEditFlush = true;
    if (!wasDirty) {
      this.callbacks.onDirtyChanged?.(this.activeDocSessionId, true);
    }
    this.callbacks.onContentEdited?.(this.activeDocSessionId);
    this.callbacks.onViewStateChanged?.();
    this.parseAndCacheCurrentPage();
    this.renderPreviewAndToc();
    this.renderSaveControls();
    void this.flushPendingEdit().catch((err) => {
      this.callbacks.onError?.(formatIpcError(err));
    });
  }

  private wrapSelection(before: string, after: string, fallback: string): void {
    const start = this.editorTextareaEl.selectionStart ?? this.draftText.length;
    const end = this.editorTextareaEl.selectionEnd ?? this.draftText.length;
    const selected = this.draftText.slice(start, end) || fallback;
    const next = `${this.draftText.slice(0, start)}${before}${selected}${after}${this.draftText.slice(end)}`;
    this.editorTextareaEl.value = next;
    this.handleEditorInput(next);
  }

  private prefixLine(prefix: string): void {
    const start = this.editorTextareaEl.selectionStart ?? this.draftText.length;
    const lineStart = this.draftText.lastIndexOf("\n", Math.max(0, start - 1)) + 1;
    const next = `${this.draftText.slice(0, lineStart)}${prefix}${this.draftText.slice(lineStart)}`;
    this.editorTextareaEl.value = next;
    this.handleEditorInput(next);
  }

  private insertSnippet(snippet: string): void {
    const start = this.editorTextareaEl.selectionStart ?? this.draftText.length;
    const end = this.editorTextareaEl.selectionEnd ?? this.draftText.length;
    const next = `${this.draftText.slice(0, start)}${snippet}${this.draftText.slice(end)}`;
    this.editorTextareaEl.value = next;
    this.handleEditorInput(next);
  }

  private findDescendantById(
    root: HTMLElement,
    targetId: string,
  ): HTMLElement | null {
    const queue: HTMLElement[] = [root];
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.id === targetId) {
        return current;
      }
      const children = current.children;
      if (children) {
        for (let i = 0; i < children.length; i += 1) {
          const child = children[i] as HTMLElement | undefined;
          if (child) {
            queue.push(child);
          }
        }
      }
    }
    return null;
  }

  private scrollToHeading(headingId: string): void {
    const targetId = `wiki-heading-${headingId}`;
    const target = this.findDescendantById(this.previewArticleEl, targetId);
    if (target && typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  private getCurrentFolderPath(): string {
    if (!this.activeVirtualPath) {
      return "";
    }
    const parts = this.activeVirtualPath
      .replace(/^\/+/, "")
      .split("/")
      .slice(0, -1);
    return parts.join("/");
  }

  private handleWikiLinkClick(
    kind: "internal_md" | "wikilink",
    target: string,
    _label: string,
    fragment?: string,
  ): void {
    if (!this.wikiTreeIndex || !this.activeVirtualPath) {
      return;
    }
    const res = resolveWikiLink(this.wikiTreeIndex, this.activeVirtualPath, {
      kind,
      target,
      fragment,
    });
    if (res.resolved) {
      if (res.page.virtualPath === this.activeVirtualPath) {
        if (res.fragment) {
          this.scrollToHeading(res.fragment);
        }
        return;
      }
      if (res.page.virtualPath && res.page.resourceId) {
        this.requestNavigateToPage(
          res.page.resourceId,
          res.page.virtualPath,
          res.page.title,
        );
      }
      return;
    }

    if (res.rejected) {
      this.callbacks.onError?.(
        res.reason ?? "This link target is not allowed.",
      );
      return;
    }

    if (
      this.mode === "editable" &&
      this.wikiTreeIndex.accessMode === "editable"
    ) {
      const folderPath = res.suggestedVirtualPath
        .replace(/^\/+/, "")
        .split("/")
        .slice(0, -1)
        .join("/");
      this.openCreatePagePrompt("page", folderPath, res.displayName);
    } else {
      this.callbacks.onStatusNotice?.(
        `Page "${res.displayName}" does not exist in this read-only workspace.`,
      );
    }
  }

  private requestNavigateToPage(
    resourceId: string,
    virtualPath: string,
    displayTitle: string,
  ): void {
    if (!this.activeWorkspaceId) {
      return;
    }
    const workspaceId = this.activeWorkspaceId;
    const proceed = (): void => {
      this.pendingPrompt = null;
      this.renderPromptBar();
      void this.callbacks
        .onNavigateToPage?.(workspaceId, resourceId, virtualPath)
        .catch((err) => {
          if (!isJitAuthCancelledError(err)) {
            this.callbacks.onError?.(formatIpcError(err));
          }
        });
    };

    if (this.mode === "editable" && this.isDirty) {
      this.pendingPrompt = {
        kind: "unsaved_confirm",
        targetLabel: displayTitle,
        onProceed: proceed,
      };
      this.renderPromptBar();
      return;
    }
    proceed();
  }

  private openCreatePagePrompt(
    mode: "page" | "subpage",
    folderPath: string,
    suggestedTitle: string,
  ): void {
    if (this.mode !== "editable" || !this.wikiTreeIndex) {
      return;
    }
    const parentVirtualPath =
      mode === "subpage"
        ? (this.activeVirtualPath ?? "/")
        : folderPath
          ? `/${folderPath}`
          : "/";
    const previewPlan =
      mode === "subpage" && this.activeVirtualPath
        ? computeNewSubpagePlan(
            this.wikiTreeIndex,
            this.activeVirtualPath,
            suggestedTitle || "New Subpage",
          )
        : computeNewPagePlan(folderPath, suggestedTitle || "New Page");

    const openForm = (): void => {
      this.pendingPrompt = {
        kind: "create_page",
        mode,
        folderPath,
        parentVirtualPath,
        suggestedTitle,
        requiresPromotion: previewPlan.requiresPromotion,
        promoteFrom: previewPlan.promoteSourceVirtualPath,
        promoteTo: previewPlan.promoteTargetVirtualPath,
      };
      this.renderPromptBar();
    };

    if (this.isDirty) {
      const targetLabel = previewPlan.requiresPromotion
        ? `promote "${previewPlan.promoteSourceVirtualPath ?? parentVirtualPath}" and create subpage`
        : mode === "subpage"
          ? `create subpage under "${parentVirtualPath}"`
          : suggestedTitle
            ? `create page "${suggestedTitle}"`
            : `create new page in ${folderPath ? `/${folderPath}` : "/"}`;
      this.pendingPrompt = {
        kind: "unsaved_confirm",
        targetLabel,
        onProceed: openForm,
      };
      this.renderPromptBar();
      return;
    }

    openForm();
  }

  private renderPromptBar(): void {
    this.scrubInputsIn(this.promptHostEl);
    this.promptHostEl.replaceChildren();
    if (!this.pendingPrompt) {
      this.promptHostEl.classList.add("wiki-hidden");
      return;
    }
    this.promptHostEl.classList.remove("wiki-hidden");

    const prompt = this.pendingPrompt;
    if (prompt.kind === "unsaved_confirm") {
      const wrap = el("div", "wiki-prompt-box");
      wrap.appendChild(
        el(
          "p",
          "wiki-prompt-message",
          `You have unsaved changes. Discard them and navigate to "${prompt.targetLabel}"?`,
        ),
      );
      const actions = el("div", "wiki-prompt-actions");
      const discardBtn = el(
        "button",
        "btn btn-danger btn-sm",
        "Discard & Continue",
      );
      discardBtn.type = "button";
      discardBtn.addEventListener("click", () => {
        const next = prompt.onProceed;
        this.pendingPrompt = null;
        next();
      });
      const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => {
        this.pendingPrompt = null;
        this.renderPromptBar();
      });
      actions.appendChild(discardBtn);
      actions.appendChild(cancelBtn);
      wrap.appendChild(actions);
      this.promptHostEl.appendChild(wrap);
      return;
    }

    // `create_page` / `create_subpage` (zero passphrase input — uses session vault via JIT Auth)
    const form = el("form", "wiki-prompt-box");
    const headingText =
      prompt.mode === "subpage"
        ? `New subpage under ${prompt.parentVirtualPath}`
        : `New page in ${prompt.folderPath ? `/${prompt.folderPath}` : "/"}`;
    form.appendChild(el("p", "wiki-prompt-message", headingText));

    if (prompt.requiresPromotion && prompt.promoteFrom && prompt.promoteTo) {
      form.appendChild(
        el(
          "p",
          "wiki-prompt-note",
          `"${prompt.promoteFrom}" will be moved to "${prompt.promoteTo}" so it can hold subpages while keeping existing sharing permissions.`,
        ),
      );
    }

    const fields = el("div", "wiki-prompt-fields");
    const titleInput = el("input", "field-input wiki-prompt-input");
    titleInput.type = "text";
    titleInput.name = "wiki_new_page_title";
    titleInput.placeholder = "Page title (e.g. Incident Runbook)";
    titleInput.value = prompt.suggestedTitle;
    fields.appendChild(titleInput);
    form.appendChild(fields);

    const actions = el("div", "wiki-prompt-actions");
    const createBtn = el(
      "button",
      "btn btn-primary btn-sm",
      prompt.mode === "subpage" ? "Create Subpage" : "Create Page",
    );
    createBtn.type = "submit";
    const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => {
      titleInput.value = "";
      this.pendingPrompt = null;
      this.renderPromptBar();
    });
    actions.appendChild(createBtn);
    actions.appendChild(cancelBtn);
    form.appendChild(actions);

    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      const rawTitle = titleInput.value.trim();
      titleInput.value = "";
      if (!rawTitle) {
        this.callbacks.onError?.("Enter a page title.");
        return;
      }
      if (!this.activeWorkspaceId || !this.wikiTreeIndex) {
        return;
      }
      const wsId = this.activeWorkspaceId;
      const treeIndex = this.wikiTreeIndex;
      const seq = this.loadSequence;
      const expectedSid = this.expectedSessionId;
      const deviceId = this.callbacks.getDeviceId?.();
      this.pendingPrompt = null;
      this.renderPromptBar();

      void (async () => {
        try {
          if (!treeIndex) {
            return;
          }
          const dispatchCreate = async (): Promise<CreateWikiPageResponseDto> => {
            if (prompt.mode === "subpage") {
              const plan = computeNewSubpagePlan(
                treeIndex,
                prompt.parentVirtualPath,
                rawTitle,
              );
              return this.ipc.wikiCreateSubpage({
                workspace_id: wsId,
                parent_virtual_path: prompt.parentVirtualPath,
                subpage_title: plan.subpageTitle,
                initial_content: plan.initialMarkdown,
                device_id: deviceId,
                expected_session_id: expectedSid,
              });
            }
            const plan = computeNewPagePlan(prompt.folderPath, rawTitle);
            return this.ipc.wikiCreatePage({
              workspace_id: wsId,
              virtual_path: plan.targetVirtualPath,
              initial_content: plan.initialMarkdown,
              device_id: deviceId,
              expected_session_id: expectedSid,
            });
          };
          const resp = this.callbacks.runWithJitAuth
            ? await this.callbacks.runWithJitAuth(
                {
                  actionContext: `create ‘${rawTitle}’`,
                  requiresVault: true,
                },
                dispatchCreate,
              )
            : await dispatchCreate();
          if (seq !== this.loadSequence) {
            return;
          }
          this.clearStaleKeyError();
          await this.callbacks.onPageCreated?.(resp);
        } catch (err) {
          if (seq !== this.loadSequence) {
            return;
          }
          if (!isJitAuthCancelledError(err)) {
            if (isWorkspaceKeysStaleError(err)) {
              this.showInlineStaleKeyBanner();
              this.callbacks.onWorkspaceKeysStaleError?.(wsId);
            } else {
              this.callbacks.onError?.(formatIpcError(err));
            }
          }
        }
      })();
    });

    this.promptHostEl.appendChild(form);
  }
}
