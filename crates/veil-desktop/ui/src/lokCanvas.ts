/**
 * WYSIWYG Tiled `<canvas>` Office Editor Controller for `.docx`, `.xlsx`, and `.pptx`
 * powered by Veil's sandboxed `LibreOfficeKit` worker (`veil-lok-worker`, Story #97).
 *
 * Security & CSP Invariants:
 * - Pure DOM (`document.createElement` + `textContent` ONLY; ZERO `innerHTML`,
 *   ZERO `outerHTML`, ZERO `insertAdjacentHTML`, ZERO `element.style.*`,
 *   ZERO `setAttribute("style", ...)`, ZERO `createElement("style")`, ZERO `window.prompt()`).
 * - Zero `blob:`, zero `data:`, zero `<iframe>`, zero `localStorage`, zero `sessionStorage`,
 *   zero `Date.now()` for expiry decisions, zero `.css` imports (imported only in `main.ts`).
 * - Paints tiles and slide previews strictly via `CanvasRenderingContext2D.putImageData`
 *   using viewport-sized HiDPI canvases.
 * - Enforces mandatory `#44` watermark fail-closed gating BEFORE and AFTER every async
 *   tile/preview fetch; any late-arriving tile after close/purge/tamper is zeroed via
 *   `Uint8ClampedArray.fill(0)` and discarded.
 * - Blocks host OS clipboard exfiltration (`copy`/`cut`/`paste`/`contextmenu`/`dragstart`)
 *   and routes Cut/Copy/Paste strictly to internal `.uno:Cut`/`.uno:Copy`/`.uno:Paste`.
 * - Two-layer `#44` watermark host (`.lok-stage-frame` -> `.lok-stage-content`) prevents
 *   false tamper alarms while pinning `.veil-watermark-layer` over the entire Office stage.
 */

import {
  formatIpcError,
  isDpopDeviceRevokedError,
  isSessionEndedError,
  isStorageConflictError,
  isWorkspaceKeysStaleError,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  type OpenDocumentSessionDto,
} from "./ipc.ts";
import {
  RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE,
  renderStorageConflictBar,
  STORAGE_CONFLICT_BANNER_MESSAGE,
} from "./conflictResolution.ts";
import { validateWatermarkSpecForOpen } from "./desktopSecurityGuards.ts";
import {
  clearCanvas2d,
  classifyBlockedShortcut,
  type PrintAndDlpCoordinator,
} from "./viewerDlp.ts";
import type {
  EditorIoCloseResponseDto,
  EditorSaveDocumentResponseDto,
} from "./editorSaveControls.ts";
import type { WatermarkSpecDto } from "./watermarkIpc.ts";
import {
  clampZoom,
  computeEffectiveCanvasMetrics,
  computeFitWidthZoom,
  computeVisibleTileGrid,
  computeWriterPageIndicator,
  cssPxToTwips,
  LOK_KEY_BACKSPACE,
  LOK_KEY_DELETE,
  LOK_KEY_RETURN,
  LOK_KEY_TAB,
  mapDomKeyboardEventToLokKey,
  mapDomModifiersToLok,
  mapDomMouseButtonsToLok,
  twipRectToViewportDeviceRect,
  twipsToCssPx,
  zoomBucketKey,
  type EffectiveCanvasMetrics,
  type TileDescriptor,
} from "./lokCoords.ts";
import { isReservedTabWorkspaceShortcutKey } from "./tabWorkspace.ts";
import {
  defaultLokIpcDeps,
  EVENT_LOK_CELL_ADDRESS,
  EVENT_LOK_CELL_FORMULA,
  EVENT_LOK_CURSOR,
  EVENT_LOK_DOCUMENT_SIZE_CHANGED,
  EVENT_LOK_PARTS_CHANGED,
  EVENT_LOK_SELECTION,
  EVENT_LOK_STATE_CHANGED,
  isBlockedUnoCommandClient,
  type LokCellAddressEvent,
  type LokCellFormulaEvent,
  type LokCursorEvent,
  type LokDocumentFormat,
  type LokDocumentMetadataDto,
  type LokDocumentSizeChangedEvent,
  type LokInitialEventDto,
  type LokIpcDeps,
  type LokOpenDocumentResponseDto,
  type LokPartsChangedEvent,
  type LokRuntimeStatusDto,
  type LokSelectionEvent,
  type LokStateChangedEvent,
  type LokUnlistenFn,
  type PartInfo,
  type TwipRect,
} from "./lokIpc.ts";
import {
  createLokImageData,
  LokRibbonController,
} from "./lokRibbon.ts";
import {
  DEFAULT_PREVIEW_CACHE_MAX_BYTES,
  DEFAULT_PREVIEW_CACHE_MAX_ENTRIES,
  DEFAULT_TILE_CACHE_MAX_BYTES,
  DEFAULT_TILE_CACHE_MAX_ENTRIES,
  LokTileCache,
  type TileCachePurgeSummary,
} from "./lokTileCache.ts";

import { isJitAuthCancelledError, type JitAuthActionOptions } from "./jitAuth.ts";
import {
  formatDraftAutosaveStatusLabel,
  type DraftAutosaveStatusSnapshot,
} from "./draftAutosave.ts";

export interface LokEditorControllerOptions {
  ipc?: Partial<LokIpcDeps>;
  onStatusNotice?: (message: string) => void;
  onError?: (message: string) => void;
  onWorkspaceKeysStaleError?: (workspaceId: string) => void;
  canRefreshWorkspaceKeys?: () => boolean;
  onRefreshWorkspaceKeys?: (workspaceId: string) => void;
  onConflictStateChanged?: (
    documentSessionId: string,
    inConflict: boolean,
  ) => void;
  onConflictSaveAsCopy?: (documentSessionId: string) => void | Promise<void>;
  onConflictReloadLatest?: (documentSessionId: string) => void | Promise<void>;
  onConflictRequestOverwrite?: (documentSessionId: string) => void;
  onSessionEnded?: (err: unknown) => void;
  onDocumentClosed?: (documentSessionId: string) => void;
  onDocumentSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onViewportOpen?: (documentSessionId: string) => void;
  onViewportPurged?: (reason: string) => void;
  onRequestFallbackEditor?: (
    doc: OpenDocumentSessionDto | null,
    context?: { workspaceId: string; resourceId: string; filename: string },
  ) => void;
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
  tileCacheMaxEntries?: number;
  tileCacheMaxBytes?: number;
  previewCacheMaxEntries?: number;
  previewCacheMaxBytes?: number;
}

export interface LokPurgeTelemetry {
  tilePurge: TileCachePurgeSummary;
  previewPurge: TileCachePurgeSummary;
  reason: string;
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

function setHidden(node: HTMLElement, hidden: boolean): void {
  if (hidden) {
    node.classList.add("lok-hidden");
  } else {
    node.classList.remove("lok-hidden");
  }
}

export class LokEditorController {
  private readonly ipc: LokIpcDeps;
  private readonly opts: LokEditorControllerOptions;
  private readonly tileCache: LokTileCache;
  private readonly previewCache: LokTileCache;
  private readonly ribbon: LokRibbonController;

  // Persistent outer DOM card (survives main.ts re-renders)
  private readonly cardEl: HTMLElement;
  private readonly titleEl: HTMLElement;
  private readonly formatBadgeEl: HTMLElement;
  private readonly sandboxBadgeEl: HTMLElement;
  private readonly watermarkBadgeEl: HTMLElement;
  private readonly dirtyBadgeEl: HTMLElement;
  private readonly closeBtn: HTMLButtonElement;

  // Save controls bar (OUTSIDE watermark host so close/save stay accessible)
  private readonly saveControlsEl: HTMLElement;
  private readonly saveBtn: HTMLButtonElement;
  private readonly saveRotateBtn: HTMLButtonElement;
  private readonly saveStatusEl: HTMLElement;
  private readonly draftStatusPillEl: HTMLElement;
  private readonly conflictBannerEl: HTMLElement;
  private readonly staleKeyBannerEl: HTMLElement;

  // Fallback notice & DLP alert banners
  private readonly fallbackBannerEl: HTMLElement;
  private readonly fallbackTextEl: HTMLElement;
  private readonly fallbackActionBtn: HTMLButtonElement;
  private readonly dlpAlertEl: HTMLElement;

  // Two-layer #44 watermark host
  private readonly stageFrameEl: HTMLElement;
  private readonly stageContentEl: HTMLElement;
  private readonly canvasViewportEl: HTMLElement;
  private readonly tileCanvasEl: HTMLCanvasElement;
  private readonly overlayCanvasEl: HTMLCanvasElement;
  private readonly vScrollEl: HTMLInputElement;
  private readonly hScrollEl: HTMLInputElement;

  // Active document & security state
  private activeDocument: OpenDocumentSessionDto | null = null;
  private activeMetadata: LokDocumentMetadataDto | null = null;
  private activeFormat: LokDocumentFormat | null = null;
  private activeSessionId: string | undefined = undefined;
  private loadingDocumentSessionId: string | null = null;
  private activeWatermarkSpec: WatermarkSpecDto | null = null;
  private watermarkError: string | null = null;
  private watermarkTamperLocked = false;
  private displayProtectionBlocked = false;
  private readOnly = false;
  private isDirty = false;
  private saveBusy = false;
  private openingBusy = false;
  private sessionMountFailed = false;
  private conflictActive = false;
  private conflictMessage: string | null = null;
  private conflictReloadConfirmOpen = false;
  private conflictActionBusy = false;
  private conflictError: string | null = null;
  private conflictErrorRequiresKeyRefresh = false;
  private loadSequence = 0;
  private renderGeneration = 0;
  private previewGeneration = 0;
  private partRequestSeq = 0;

  // Fallback context when LibreOffice is unavailable
  private fallbackContext: {
    doc: OpenDocumentSessionDto | null;
    workspaceId?: string;
    resourceId?: string;
    filename?: string;
  } | null = null;

  // Viewport & rendering state
  private zoom = 1.0;
  private scrollXCss = 0;
  private scrollYCss = 0;
  private cursorRectTwips: TwipRect | null = null;
  private selectionRectsTwips: TwipRect[] = [];
  private caretVisible = true;
  private caretTimerId: ReturnType<typeof setInterval> | null = null;
  private inFlightTileKeys = new Set<string>();
  private inFlightPreviewParts = new Set<string>();
  private lastPaintedViewportKey: string | null = null;
  private isComposing = false;
  private isPointerDragging = false;
  private lastMouseMoveTs = 0;

  // Attached listeners / DLP hooks
  private unlistenFns: LokUnlistenFn[] = [];
  private readonly handledDlpKeyEvents = new WeakSet<Event>();
  private windowDlpKeyCleanup: (() => void) | null = null;
  private printCleanup: (() => void) | null = null;
  private unloadCleanup: (() => void) | null = null;
  private viewportResizeCleanup: (() => void) | null = null;
  private viewportResizeRafId: number | null = null;

  constructor(options: LokEditorControllerOptions = {}) {
    this.opts = options;
    this.ipc = { ...defaultLokIpcDeps, ...(options.ipc ?? {}) };
    this.tileCache = new LokTileCache({
      maxEntries: options.tileCacheMaxEntries ?? DEFAULT_TILE_CACHE_MAX_ENTRIES,
      maxBytes: options.tileCacheMaxBytes ?? DEFAULT_TILE_CACHE_MAX_BYTES,
    });
    this.previewCache = new LokTileCache({
      maxEntries:
        options.previewCacheMaxEntries ?? DEFAULT_PREVIEW_CACHE_MAX_ENTRIES,
      maxBytes:
        options.previewCacheMaxBytes ?? DEFAULT_PREVIEW_CACHE_MAX_BYTES,
    });

    this.ribbon = new LokRibbonController({
      onDispatchUno: (command, argumentsJson) => {
        void this.dispatchUnoCommand(command, argumentsJson);
      },
      onZoomStep: (delta) => {
        void this.setZoom(this.zoom + delta);
      },
      onZoomFitWidth: () => {
        void this.fitWidth();
      },
      onSelectPart: (part) => {
        void this.selectPart(part);
      },
      onCommitCellFormula: (cellAddress, formula) => {
        void this.commitCellFormula(cellAddress, formula);
      },
      onPolicyNotice: (message) => {
        this.showDlpAlert(message);
      },
    });

    // --- Persistent Root Card ---
    this.cardEl = el("section", "card lok-card lok-card-hidden");
    this.cardEl.setAttribute("data-veil-component", "lok-wysiwyg-editor");

    // --- Card Header (OUTSIDE watermark host) ---
    const header = el("div", "lok-card-header");
    const headerLeft = el("div", "lok-card-header-left");
    this.titleEl = el("h2", "lok-card-title", "Office Editor");
    this.formatBadgeEl = el("span", "pill lok-format-pill", "OFFICE");
    this.sandboxBadgeEl = el(
      "span",
      "pill lok-sandbox-pill",
      "Sandboxed",
    );
    this.watermarkBadgeEl = el(
      "span",
      "pill lok-watermark-pill",
      "Verifying Watermark",
    );
    this.dirtyBadgeEl = el("span", "pill lok-dirty-pill", "Saved");
    headerLeft.appendChild(this.titleEl);
    headerLeft.appendChild(this.formatBadgeEl);
    headerLeft.appendChild(this.sandboxBadgeEl);
    headerLeft.appendChild(this.watermarkBadgeEl);
    headerLeft.appendChild(this.dirtyBadgeEl);

    this.closeBtn = el(
      "button",
      "btn btn-danger btn-sm",
      "Close",
    );
    this.closeBtn.type = "button";
    this.closeBtn.setAttribute("data-lok-close-btn", "true");
    this.closeBtn.addEventListener("click", () => {
      const activeDocId =
        this.activeDocument?.document_session_id ??
        this.loadingDocumentSessionId;
      if (this.opts.onRequestCloseTab && activeDocId) {
        void this.opts.onRequestCloseTab(activeDocId);
        return;
      }
      void this.closeActiveDocument({
        notifyRust: true,
        reason: "user_close_button",
      });
    });

    header.appendChild(headerLeft);
    header.appendChild(this.closeBtn);
    this.cardEl.appendChild(header);

    // --- Save & Key Rotation Controls (OUTSIDE watermark host) ---
    this.saveControlsEl = el("div", "lok-save-controls-host");
    const saveRow = el("div", "lok-save-row");

    this.saveBtn = el("button", "btn btn-primary btn-sm", "Save");
    this.saveBtn.type = "button";
    this.saveBtn.setAttribute("data-lok-save-btn", "true");
    this.saveBtn.addEventListener("click", () => {
      void this.handleSave(false);
    });

    this.saveRotateBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      "Save & Rotate Key",
    );
    this.saveRotateBtn.type = "button";
    this.saveRotateBtn.setAttribute("data-lok-save-rotate-btn", "true");
    this.saveRotateBtn.addEventListener("click", () => {
      void this.handleSave(true);
    });

    this.saveStatusEl = el("span", "lok-save-status", "");
    this.draftStatusPillEl = el(
      "span",
      "draft-status-pill draft-status-pill-hidden",
      "",
    );
    this.draftStatusPillEl.setAttribute("role", "status");
    this.draftStatusPillEl.setAttribute("data-draft-autosave-status", "idle");
    saveRow.appendChild(this.saveBtn);
    saveRow.appendChild(this.saveRotateBtn);
    saveRow.appendChild(this.saveStatusEl);
    saveRow.appendChild(this.draftStatusPillEl);
    this.conflictBannerEl = el("div", "lok-conflict-banner lok-hidden");
    this.staleKeyBannerEl = el(
      "div",
      "banner banner-warning lok-stale-key-banner lok-hidden",
    );
    this.staleKeyBannerEl.setAttribute("role", "alert");
    this.staleKeyBannerEl.setAttribute("data-lok-stale-key-banner", "true");
    this.saveControlsEl.appendChild(saveRow);
    this.saveControlsEl.appendChild(this.conflictBannerEl);
    this.saveControlsEl.appendChild(this.staleKeyBannerEl);
    this.cardEl.appendChild(this.saveControlsEl);

    // --- Graceful LibreOffice-Not-Installed Fallback Banner ---
    this.fallbackBannerEl = el("div", "lok-fallback-banner lok-hidden");
    this.fallbackBannerEl.setAttribute("data-lok-fallback-banner", "true");
    this.fallbackTextEl = el("p", "lok-fallback-text", "");
    this.fallbackActionBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      "Open in Basic Editor",
    );
    this.fallbackActionBtn.type = "button";
    this.fallbackActionBtn.addEventListener("click", () => {
      const ctx = this.fallbackContext;
      this.opts.onRequestFallbackEditor?.(
        ctx?.doc ?? null,
        ctx?.workspaceId && ctx?.resourceId && ctx?.filename
          ? {
              workspaceId: ctx.workspaceId,
              resourceId: ctx.resourceId,
              filename: ctx.filename,
            }
          : undefined,
      );
    });
    this.fallbackBannerEl.appendChild(this.fallbackTextEl);
    this.fallbackBannerEl.appendChild(this.fallbackActionBtn);
    this.cardEl.appendChild(this.fallbackBannerEl);

    // --- Ribbon & Inline Prompt & DLP Alert ---
    this.cardEl.appendChild(this.ribbon.ribbonEl);
    this.cardEl.appendChild(this.ribbon.promptHostEl);

    this.dlpAlertEl = el("div", "lok-dlp-alert lok-hidden", "");
    this.dlpAlertEl.setAttribute("role", "status");
    this.dlpAlertEl.setAttribute("data-lok-dlp-alert", "true");
    this.cardEl.appendChild(this.dlpAlertEl);

    // --- Two-Layer #44 Watermark Host (`.lok-stage-frame` -> `.lok-stage-content`) ---
    this.stageFrameEl = el("div", "lok-stage-frame");
    this.stageFrameEl.setAttribute("data-veil-watermark-host", "lok-editor");

    this.stageContentEl = el("div", "lok-stage-content");
    this.stageContentEl.appendChild(this.ribbon.formulaBarEl);

    const workspaceBody = el("div", "lok-workspace-body");
    workspaceBody.appendChild(this.ribbon.slideRailEl);

    const viewportWrap = el("div", "lok-viewport-wrap");
    this.canvasViewportEl = el("div", "lok-canvas-viewport");
    this.canvasViewportEl.tabIndex = 0;
    this.canvasViewportEl.setAttribute("role", "application");
    this.canvasViewportEl.setAttribute(
      "aria-label",
      "Office Document Canvas",
    );

    this.tileCanvasEl = el("canvas", "lok-tile-canvas");
    this.tileCanvasEl.width = 960;
    this.tileCanvasEl.height = 640;

    this.overlayCanvasEl = el("canvas", "lok-overlay-canvas");
    this.overlayCanvasEl.width = 960;
    this.overlayCanvasEl.height = 640;

    this.canvasViewportEl.appendChild(this.tileCanvasEl);
    this.canvasViewportEl.appendChild(this.overlayCanvasEl);

    this.vScrollEl = el("input", "lok-vscroll");
    this.vScrollEl.type = "range";
    this.vScrollEl.min = "0";
    this.vScrollEl.max = "0";
    this.vScrollEl.value = "0";
    this.vScrollEl.setAttribute("aria-label", "Vertical Document Scroll");
    this.vScrollEl.addEventListener("input", () => {
      const nextY = Number.parseFloat(this.vScrollEl.value);
      if (Number.isFinite(nextY)) {
        this.scrollYCss = Math.max(0, nextY);
        this.updateWriterPageReadout();
        this.paintOverlay();
        void this.renderVisibleTiles();
      }
    });

    this.hScrollEl = el("input", "lok-hscroll");
    this.hScrollEl.type = "range";
    this.hScrollEl.min = "0";
    this.hScrollEl.max = "0";
    this.hScrollEl.value = "0";
    this.hScrollEl.setAttribute("aria-label", "Horizontal Document Scroll");
    this.hScrollEl.addEventListener("input", () => {
      const nextX = Number.parseFloat(this.hScrollEl.value);
      if (Number.isFinite(nextX)) {
        this.scrollXCss = Math.max(0, nextX);
        this.paintOverlay();
        void this.renderVisibleTiles();
      }
    });

    viewportWrap.appendChild(this.canvasViewportEl);
    viewportWrap.appendChild(this.vScrollEl);
    viewportWrap.appendChild(this.hScrollEl);
    workspaceBody.appendChild(viewportWrap);
    this.stageContentEl.appendChild(workspaceBody);
    this.stageContentEl.appendChild(this.ribbon.sheetTabsEl);
    this.stageFrameEl.appendChild(this.stageContentEl);
    this.cardEl.appendChild(this.stageFrameEl);

    this.bindInputAndClipboardHandlers();
    this.ribbon.setDisabled(true);
  }

  getElement(): HTMLElement {
    return this.cardEl;
  }

  getWatermarkHostElement(): HTMLElement {
    return this.stageFrameEl;
  }

  getRibbonController(): LokRibbonController {
    return this.ribbon;
  }

  getTileCache(): LokTileCache {
    return this.tileCache;
  }

  getPreviewCache(): LokTileCache {
    return this.previewCache;
  }

  getTileCanvas(): HTMLCanvasElement {
    return this.tileCanvasEl;
  }

  getOverlayCanvas(): HTMLCanvasElement {
    return this.overlayCanvasEl;
  }

  getActiveDocumentSessionId(): string | null {
    return this.activeDocument?.document_session_id ?? null;
  }

  getDisplayedDocumentSessionId(): string | null {
    return (
      this.activeDocument?.document_session_id ?? this.loadingDocumentSessionId
    );
  }

  getActiveDocument(): OpenDocumentSessionDto | null {
    return this.activeDocument;
  }

  hasCanvasFocus(): boolean {
    return (
      typeof document !== "undefined" &&
      document.activeElement === this.canvasViewportEl
    );
  }

  isDocumentDirty(): boolean {
    return this.isDirty;
  }

  isBusy(): boolean {
    return (
      this.saveBusy ||
      this.conflictActionBusy ||
      this.openingBusy ||
      this.loadingDocumentSessionId !== null
    );
  }

  setDraftStatus(snapshot: DraftAutosaveStatusSnapshot | null): void {
    if (!snapshot || snapshot.status === "idle") {
      this.draftStatusPillEl.textContent = "";
      this.draftStatusPillEl.className =
        "draft-status-pill draft-status-pill-hidden";
      this.draftStatusPillEl.setAttribute("data-draft-autosave-status", "idle");
      return;
    }
    const label = formatDraftAutosaveStatusLabel(snapshot.status);
    if (!label) {
      this.draftStatusPillEl.textContent = "";
      this.draftStatusPillEl.className =
        "draft-status-pill draft-status-pill-hidden";
      this.draftStatusPillEl.setAttribute("data-draft-autosave-status", "idle");
      return;
    }
    this.draftStatusPillEl.textContent = label;
    this.draftStatusPillEl.className = `draft-status-pill draft-status-${snapshot.status}`;
    this.draftStatusPillEl.setAttribute(
      "data-draft-autosave-status",
      snapshot.status,
    );
  }

  getZoom(): number {
    return this.zoom;
  }

  getStatusSummary(): string {
    if (!this.activeMetadata) {
      return "Ready";
    }
    const pct = `${Math.round(this.zoom * 100)}%`;
    if (this.activeMetadata.doc_type === "text") {
      const { currentPage, totalPages } = computeWriterPageIndicator(
        this.scrollYCss,
        this.activeMetadata.height_twips,
        this.zoom,
      );
      return `Page ${currentPage} of ${totalPages} · ${pct}`;
    }
    if (this.activeMetadata.doc_type === "spreadsheet") {
      const activePart = this.activeMetadata.parts[this.activeMetadata.active_part];
      const sheetName =
        activePart?.name || `Sheet ${this.activeMetadata.active_part + 1}`;
      return `${sheetName} · ${this.activeMetadata.parts.length} sheet${this.activeMetadata.parts.length === 1 ? "" : "s"} · ${pct}`;
    }
    const totalSlides = Math.max(this.activeMetadata.parts.length, 1);
    return `Slide ${this.activeMetadata.active_part + 1} of ${totalSlides} · ${pct}`;
  }

  focusCanvas(): void {
    if (!this.activeDocument || !this.isWatermarkGatePassing()) {
      return;
    }
    try {
      this.canvasViewportEl.focus?.({ preventScroll: true });
    } catch {
      this.canvasViewportEl.focus?.();
    }
  }

  getActiveFormat(): LokDocumentFormat | null {
    return this.activeFormat;
  }

  isTamperLocked(): boolean {
    return this.watermarkTamperLocked;
  }

  isSessionMountFailed(): boolean {
    return this.sessionMountFailed;
  }

  /**
   * Displays the graceful non-blocking LibreOffice setup notice banner when LibreOffice
   * is not installed on the host, offering an explicit pure-Rust fallback action.
   */
  showRuntimeUnavailableNotice(
    status: LokRuntimeStatusDto,
    context?: {
      doc?: OpenDocumentSessionDto | null;
      workspaceId?: string;
      resourceId?: string;
      filename?: string;
    },
  ): void {
    this.fallbackContext = {
      doc: context?.doc ?? null,
      workspaceId: context?.workspaceId,
      resourceId: context?.resourceId,
      filename: context?.filename,
    };
    this.cardEl.classList.remove("lok-card-hidden");
    this.titleEl.textContent = context?.filename
      ? `Office Editor Unavailable — ${context.filename}`
      : "Office Editor Unavailable";
    this.formatBadgeEl.textContent = "BASIC EDITOR";
    this.sandboxBadgeEl.textContent = "Sandboxed";
    this.watermarkBadgeEl.textContent = "Notice";
    this.fallbackTextEl.textContent =
      status.detail ||
      "LibreOffice is not installed on this device. Install LibreOffice to enable full rich-layout Office editing, or continue editing now in Veil's built-in basic editor.";
    setHidden(this.fallbackBannerEl, false);
    setHidden(this.saveControlsEl, true);
    setHidden(this.ribbon.ribbonEl, true);
    setHidden(this.stageFrameEl, true);
  }

  /**
   * Synchronizes a server-verified `#44` watermark spec for the active LOK document.
   */
  syncWatermarkSpec(documentSessionId: string, spec: WatermarkSpecDto): void {
    if (
      this.activeDocument?.document_session_id !== documentSessionId &&
      this.loadingDocumentSessionId !== documentSessionId
    ) {
      return;
    }
    const wasPassing = this.isWatermarkGatePassing();
    this.activeWatermarkSpec = spec;
    this.watermarkError = null;
    this.watermarkBadgeEl.textContent = spec.server_verified
      ? "Watermark Verified"
      : "Watermark Active";
    if (!wasPassing && this.isWatermarkGatePassing()) {
      void this.renderVisibleTiles();
      if (this.activeMetadata?.doc_type === "presentation") {
        void this.renderAllSlidePreviews();
      }
    }
  }

  /**
   * Records a watermark verification failure and immediately scrubs all rendered tiles
   * and canvases fail-closed.
   */
  syncWatermarkError(documentSessionId: string, errorMessage: string): void {
    if (
      this.activeDocument?.document_session_id !== documentSessionId &&
      this.loadingDocumentSessionId !== documentSessionId
    ) {
      return;
    }
    this.activeWatermarkSpec = null;
    this.watermarkError = errorMessage;
    this.watermarkBadgeEl.textContent = "Watermark Blocked";
    this.scrubVisualBuffersAndStopTimers("watermark_error");
  }

  /**
   * Immediately locks the active LOK viewport fail-closed on `#44` tamper or claim expiry,
   * zeroing every cached tile & preview `Uint8ClampedArray`, clearing all canvases,
   * scrubbing inputs, and disabling controls.
   */
  lockViewportFailClosed(
    documentSessionId: string,
    reason: string,
  ): LokPurgeTelemetry | null {
    if (
      this.activeDocument?.document_session_id !== documentSessionId &&
      this.loadingDocumentSessionId !== documentSessionId
    ) {
      return null;
    }
    this.watermarkTamperLocked = true;
    this.watermarkError = reason || "Watermark integrity violation.";
    this.watermarkBadgeEl.textContent = "Security Locked";
    this.ribbon.scrubAllInputs();
    this.setSaveControlsDisabled(true);
    this.showDlpAlert(
      `Document locked for security (${this.watermarkError}). All unsaved content has been cleared from memory.`,
    );
    return this.scrubVisualBuffersAndStopTimers("watermark_tamper_locked");
  }

  setDisplayProtectionBlocked(blocked: boolean): void {
    this.displayProtectionBlocked = blocked;
    if (blocked) {
      this.purgeLocalOnly("display_protection_failed");
    }
  }

  private isCandidateWatermarkGatePassing(
    doc: OpenDocumentSessionDto | null,
    spec: WatermarkSpecDto | null,
    tamperLocked: boolean,
    watermarkError: string | null,
  ): boolean {
    if (!doc) {
      return false;
    }
    if (
      this.displayProtectionBlocked ||
      tamperLocked ||
      watermarkError !== null
    ) {
      return false;
    }
    if (!spec) {
      return !doc.watermark_required;
    }
    return validateWatermarkSpecForOpen(doc, spec).ok;
  }

  /**
   * Returns `true` ONLY when mandatory `#44` watermark, display protection, and session
   * invariants all pass — checked strictly BEFORE AND AFTER every async tile/preview fetch!
   */
  isWatermarkGatePassing(): boolean {
    return this.isCandidateWatermarkGatePassing(
      this.activeDocument,
      this.activeWatermarkSpec,
      this.watermarkTamperLocked,
      this.watermarkError,
    );
  }

  /**
   * Best-effort cleanup of an orphaned Rust `veil-lok-worker` session when
   * `openOpenedDocument(...)` fails or aborts after `lok_open_document` succeeded.
   * Never masks the original failure and never tears down a different active document.
   */
  private async closeOrphanedRustWorkerBestEffort(
    docId: string,
    closeDocumentSession: boolean,
  ): Promise<void> {
    if (this.activeDocument?.document_session_id === docId) {
      return;
    }
    try {
      await this.ipc.lokCloseDocument({
        document_session_id: docId,
        close_document_session: closeDocumentSession,
      });
    } catch {
      // Best-effort cleanup so a close IPC failure never masks the original open error.
    }
  }

  /**
   * Opens a verified `LokOpenDocumentResponseDto` inside the WYSIWYG tiled `<canvas>` surface.
   */
  async openOpenedDocument(
    opened: LokOpenDocumentResponseDto,
    expectedSessionId?: string,
    options?: {
      closeDocumentSessionOnFailure?: boolean;
      initialDirty?: boolean;
      preserveConflictOnNonWatermarkFailure?: boolean;
    },
  ): Promise<boolean> {
    const doc = opened.document;
    const docId = doc.document_session_id;
    const closeDocSessionOnFailure = Boolean(
      options?.closeDocumentSessionOnFailure,
    );
    const preserveConflictOnNonWatermarkFailure = Boolean(
      options?.preserveConflictOnNonWatermarkFailure,
    );
    const prevConflictActive = this.conflictActive;
    const prevConflictActionBusy = this.conflictActionBusy;
    const prevConflictError = this.conflictError;
    const prevConflictErrorRequiresKeyRefresh =
      this.conflictErrorRequiresKeyRefresh;

    // Enforce display-protection and mandatory `#44` watermark readiness BEFORE mutating
    // `activeDocument`, unhiding the card, writing `original_filename`, or rendering sheet/slide
    // titles into the DOM so zero sensitive metadata leaks on fail-closed rejection.
    if (
      !this.isCandidateWatermarkGatePassing(
        doc,
        opened.watermark_spec,
        false,
        null,
      )
    ) {
      this.purgeLocalOnly("watermark_gate_failed");
      await this.closeOrphanedRustWorkerBestEffort(
        docId,
        closeDocSessionOnFailure,
      );
      return false;
    }

    const seq = ++this.loadSequence;
    this.openingBusy = true;
    let openSucceeded = false;
    try {
      this.renderGeneration += 1;
      this.previewGeneration += 1;
      this.partRequestSeq += 1;
      this.loadingDocumentSessionId = docId;

      // Clean any previous active visual state before mounting the new document.
      this.scrubVisualBuffersAndStopTimers("switch_document");
      this.detachEventListeners();
      this.detachPrintAndUnloadGuards();

      this.activeDocument = doc;
      this.activeMetadata = opened.metadata;
      this.activeFormat = opened.format;
      this.activeSessionId = expectedSessionId;
      this.activeWatermarkSpec = opened.watermark_spec;
      this.watermarkError = null;
      this.watermarkTamperLocked = false;
      this.readOnly = doc.access_mode !== "editable";
      this.isDirty = this.readOnly ? false : Boolean(options?.initialDirty);
      this.saveBusy = false;
      this.sessionMountFailed = false;
      this.conflictActive = false;
      this.conflictMessage = null;
      this.conflictReloadConfirmOpen = false;
      this.conflictActionBusy = false;
      this.conflictError = null;
      this.conflictErrorRequiresKeyRefresh = false;
      this.zoom = 1.0;
      this.scrollXCss = 0;
      this.scrollYCss = 0;
      this.cursorRectTwips = null;
      this.selectionRectsTwips = [];
      this.isComposing = false;
      this.isPointerDragging = false;
      this.loadingDocumentSessionId = null;

      // Update persistent card UI
      this.cardEl.classList.remove("lok-card-hidden");
      if (this.readOnly) {
        this.canvasViewportEl.classList.add("lok-canvas-readonly");
      } else {
        this.canvasViewportEl.classList.remove("lok-canvas-readonly");
      }
      setHidden(this.fallbackBannerEl, true);
      setHidden(this.saveControlsEl, this.readOnly);
      setHidden(this.ribbon.ribbonEl, false);
      setHidden(this.stageFrameEl, false);
      this.conflictBannerEl.replaceChildren();
      setHidden(this.conflictBannerEl, true);
      this.staleKeyBannerEl.replaceChildren();
      setHidden(this.staleKeyBannerEl, true);
      setHidden(this.dlpAlertEl, true);

      this.titleEl.textContent = doc.original_filename || doc.virtual_path;
      this.formatBadgeEl.textContent = opened.format.toUpperCase();
      this.sandboxBadgeEl.textContent = "Sandboxed";
      this.watermarkBadgeEl.textContent = opened.watermark_spec.server_verified
        ? "Watermark Verified"
        : "Verifying Watermark";
      this.updateDirtyBadge();
      if (this.isDirty) {
        this.opts.onDirtyChanged?.(docId, true);
      }
      this.saveStatusEl.textContent = "";
      this.setDraftStatus(null);
      this.setSaveControlsDisabled(true);

      this.ribbon.configureDocument(
        opened.metadata.doc_type,
        opened.metadata.parts,
        opened.metadata.active_part,
      );
      this.ribbon.setReadOnly(this.readOnly);
      this.ribbon.setDisabled(false);
      this.ribbon.setZoom(this.zoom);

      this.syncViewportCanvasDimensions();
      this.updateScrollRanges();
      this.updateWriterPageReadout();

      // Notify main.ts to mount `#44` tamper-resistant watermark overlay immediately.
      this.opts.onViewportOpen?.(docId);

      // Check BEFORE attaching print/unload guards or IPC listeners so a synchronous
      // fail-closed purge inside `onViewportOpen` never leaves `window.print` hijacked
      // or leaks global window listeners.
      if (seq !== this.loadSequence) {
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }
      if (!this.isWatermarkGatePassing()) {
        this.purgeLocalOnly("watermark_gate_failed");
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }

      this.attachPrintAndUnloadGuards();
      try {
        await this.attachLokEventListeners(seq);
      } catch (err) {
        if (seq === this.loadSequence) {
          if (
            preserveConflictOnNonWatermarkFailure &&
            prevConflictActive &&
            this.isWatermarkGatePassing()
          ) {
            this.renderGeneration += 1;
            this.previewGeneration += 1;
            this.partRequestSeq += 1;
            this.detachEventListeners();
            this.detachPrintAndUnloadGuards();
            this.scrubVisualBuffersAndStopTimers(
              "reload_listener_attach_failed",
            );
            this.ribbon.scrubAllInputs();
            this.ribbon.setDisabled(true);
            setHidden(this.stageFrameEl, true);
            this.isDirty = false;
            this.updateDirtyBadge();
            this.setDraftStatus(null);
            this.opts.onDirtyChanged?.(docId, false);
            this.sessionMountFailed = true;
            this.conflictActive = true;
            this.conflictMessage = RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE;
            this.conflictReloadConfirmOpen = false;
            this.conflictActionBusy = prevConflictActionBusy;
            this.conflictError = prevConflictError;
            this.conflictErrorRequiresKeyRefresh =
              prevConflictErrorRequiresKeyRefresh;
            this.setSaveControlsDisabled(true);
            this.renderConflictBanner();
          } else {
            this.purgeLocalOnly("listener_attach_failed");
            this.opts.onError?.(formatIpcError(err));
          }
        }
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }

      if (seq !== this.loadSequence) {
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }
      if (!this.isWatermarkGatePassing()) {
        this.purgeLocalOnly("watermark_gate_failed");
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }

      // Replay initial LOK callback events captured during `lok_open_document` so
      // initial cursor, Calc A1 formula/address, and ribbon toggle states render immediately.
      this.replayInitialEvents(opened.initial_events, seq, docId);

      if (!this.readOnly) {
        this.startCaretBlinkTimer();
      }
      await this.renderVisibleTiles();
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        if (this.activeDocument?.document_session_id === docId) {
          this.purgeLocalOnly("open_post_render_failed");
        }
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }
      if (opened.metadata.doc_type === "presentation") {
        await this.renderAllSlidePreviews();
      }
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        if (this.activeDocument?.document_session_id === docId) {
          this.purgeLocalOnly("open_post_preview_failed");
        }
        await this.closeOrphanedRustWorkerBestEffort(
          docId,
          closeDocSessionOnFailure,
        );
        return false;
      }
      this.focusCanvas();
      openSucceeded = true;
      return true;
    } finally {
      if (seq === this.loadSequence) {
        this.openingBusy = false;
        if (
          openSucceeded &&
          !this.readOnly &&
          !this.watermarkTamperLocked &&
          !this.sessionMountFailed &&
          !this.isBusy()
        ) {
          this.setSaveControlsDisabled(false);
        }
        if (!openSucceeded && this.conflictActive) {
          this.renderConflictBanner();
        }
      }
    }
  }

  /**
   * Synchronously scrubs every tile & preview `Uint8ClampedArray` via `.fill(0)`,
   * clears & `0x0`-resizes all `<canvas>` elements, zeroes inputs, detaches all
   * `veil://lok-*` listeners & print/unload guards, and hides the card.
   */
  purgeLocalOnly(reason: string): LokPurgeTelemetry {
    this.loadSequence += 1;
    this.renderGeneration += 1;
    this.previewGeneration += 1;
    this.partRequestSeq += 1;
    this.detachEventListeners();
    this.detachPrintAndUnloadGuards();

    const telemetry = this.scrubVisualBuffersAndStopTimers(reason);
    this.ribbon.scrubAllInputs();

    this.titleEl.textContent = "Office Editor";
    this.formatBadgeEl.textContent = "OFFICE";
    this.watermarkBadgeEl.textContent = "Verifying Watermark";
    this.dirtyBadgeEl.textContent = "Saved";
    this.dirtyBadgeEl.classList.remove("lok-dirty-pill-unsaved");
    this.dirtyBadgeEl.classList.remove("lok-dirty-pill-readonly");
    if (typeof this.dirtyBadgeEl.removeAttribute === "function") {
      this.dirtyBadgeEl.removeAttribute("data-lok-readonly");
    }
    this.canvasViewportEl.classList.remove("lok-canvas-readonly");
    this.saveStatusEl.textContent = "";
    this.setDraftStatus(null);
    this.conflictBannerEl.replaceChildren();
    setHidden(this.conflictBannerEl, true);
    this.staleKeyBannerEl.replaceChildren();
    setHidden(this.staleKeyBannerEl, true);
    setHidden(this.dlpAlertEl, true);
    setHidden(this.fallbackBannerEl, true);

    this.activeDocument = null;
    this.activeMetadata = null;
    this.activeFormat = null;
    this.activeSessionId = undefined;
    this.loadingDocumentSessionId = null;
    this.activeWatermarkSpec = null;
    this.watermarkError = null;
    this.watermarkTamperLocked = false;
    this.readOnly = false;
    this.isDirty = false;
    this.saveBusy = false;
    this.openingBusy = false;
    this.sessionMountFailed = false;
    this.conflictActive = false;
    this.conflictMessage = null;
    this.conflictReloadConfirmOpen = false;
    this.conflictActionBusy = false;
    this.conflictError = null;
    this.conflictErrorRequiresKeyRefresh = false;
    this.cursorRectTwips = null;
    this.selectionRectsTwips = [];
    this.isComposing = false;
    this.isPointerDragging = false;
    this.fallbackContext = null;

    this.cardEl.classList.add("lok-card-hidden");
    this.opts.onViewportPurged?.(reason);
    return telemetry;
  }

  public isReadOnly(): boolean {
    return this.readOnly;
  }

  /**
   * Closes the active (or mid-flight loading) LOK document, synchronously zeroing all
   * JS buffers and optionally invoking Rust `lok_close_document` to kill the worker.
   */
  async closeActiveDocument(options?: {
    notifyRust?: boolean;
    reason?: string;
  }): Promise<EditorIoCloseResponseDto | null> {
    const docId =
      this.activeDocument?.document_session_id ?? this.loadingDocumentSessionId;
    const reason = options?.reason ?? "close_document";
    this.purgeLocalOnly(reason);
    const closeSeq = this.loadSequence;

    if (!docId || options?.notifyRust === false) {
      return null;
    }

    try {
      const resp = await this.ipc.lokCloseDocument({
        document_session_id: docId,
        close_document_session: true,
      });
      this.opts.onDocumentClosed?.(docId);
      return resp;
    } catch (err) {
      if (closeSeq === this.loadSequence) {
        this.opts.onError?.(formatIpcError(err));
      }
      this.opts.onDocumentClosed?.(docId);
      return null;
    }
  }

  async setZoom(nextZoom: number): Promise<void> {
    const clamped = clampZoom(nextZoom);
    if (Math.abs(clamped - this.zoom) < 0.001) {
      return;
    }
    const seq = this.loadSequence;
    const docId = this.activeDocument?.document_session_id;
    this.renderGeneration += 1;
    this.inFlightTileKeys.clear();
    const gen = this.renderGeneration;
    this.zoom = clamped;
    this.ribbon.setZoom(clamped);
    this.opts.onViewStateChanged?.();
    this.tileCache.purgeAll();
    this.updateScrollRanges();
    this.updateWriterPageReadout();
    this.paintOverlay();

    if (docId && this.isWatermarkGatePassing()) {
      const dpr = this.getEffectiveDpr();
      const px = Math.max(1, Math.round(256 * dpr));
      const tw = cssPxToTwips(256, clamped);
      try {
        await this.ipc.lokSetClientZoom({
          document_session_id: docId,
          expected_session_id: this.activeSessionId,
          tile_pixel_width: px,
          tile_pixel_height: px,
          tile_twip_width: tw,
          tile_twip_height: tw,
        });
      } catch {
        // Non-fatal zoom hint failure; tile rendering carries explicit twips/px ratios.
      }
      if (
        seq !== this.loadSequence ||
        gen !== this.renderGeneration ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      await this.renderVisibleTiles();
    }
  }

  async fitWidth(): Promise<void> {
    if (!this.activeMetadata) {
      return;
    }
    const vpWidth = this.getViewportCssSize().width;
    const fit = computeFitWidthZoom(this.activeMetadata.width_twips, vpWidth);
    await this.setZoom(fit);
  }

  async selectPart(partIndex: number): Promise<void> {
    const docId = this.activeDocument?.document_session_id;
    if (!docId || !this.isWatermarkGatePassing()) {
      return;
    }
    const seq = this.loadSequence;
    const partSeq = ++this.partRequestSeq;
    try {
      const metadata = await this.ipc.lokSetPart({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        part: partIndex,
      });
      if (
        seq !== this.loadSequence ||
        partSeq !== this.partRequestSeq ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      this.renderGeneration += 1;
      this.previewGeneration += 1;
      this.inFlightTileKeys.clear();
      this.inFlightPreviewParts.clear();
      this.activeMetadata = metadata;
      this.scrollXCss = 0;
      this.scrollYCss = 0;
      this.cursorRectTwips = null;
      this.selectionRectsTwips = [];
      this.tileCache.purgeAll();
      this.ribbon.syncParts(metadata.parts, metadata.active_part);
      this.updateScrollRanges();
      this.paintOverlay();
      await this.renderVisibleTiles();
      if (
        seq === this.loadSequence &&
        partSeq === this.partRequestSeq &&
        this.activeDocument?.document_session_id === docId &&
        this.isWatermarkGatePassing() &&
        metadata.doc_type === "presentation"
      ) {
        await this.renderAllSlidePreviews();
      }
    } catch (err) {
      if (
        seq === this.loadSequence &&
        partSeq === this.partRequestSeq &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.opts.onError?.(formatIpcError(err));
      }
    }
  }

  async dispatchUnoCommand(
    command: string,
    argumentsJson?: string,
  ): Promise<void> {
    if (this.readOnly) {
      return;
    }
    if (isBlockedUnoCommandClient(command)) {
      this.showDlpAlert(
        "This action is disabled by your organization's security policy.",
      );
      return;
    }
    const docId = this.activeDocument?.document_session_id;
    if (!docId || !this.isWatermarkGatePassing()) {
      return;
    }
    const seq = this.loadSequence;
    try {
      await this.ipc.lokPostUnoCommand({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        command,
        arguments_json: argumentsJson,
      });
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      if (command !== ".uno:Copy" && command !== ".uno:SelectAll") {
        this.markDirty();
        // Some UNO commands (e.g. `.uno:StyleApply`, `.uno:CenterPara`) mutate
        // document pixels without emitting `LOK_CALLBACK_INVALIDATE_TILES`.
        // Invalidate the active part's tile cache so visible tiles refresh cleanly
        // in place without clearing the canvas.
        this.renderGeneration += 1;
        this.inFlightTileKeys.clear();
        this.tileCache.invalidatePart(this.activeMetadata?.active_part ?? 0);
      }
      // Refresh visible tiles after state-mutating UNO command and return focus
      // to the document canvas so keyboard typing resumes immediately.
      await this.renderVisibleTiles();
      this.focusCanvas();
    } catch (err) {
      if (
        seq === this.loadSequence &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.opts.onError?.(formatIpcError(err));
      }
    }
  }

  async commitCellFormula(
    cellAddress: string | undefined,
    formula: string,
  ): Promise<void> {
    if (this.readOnly) {
      return;
    }
    const docId = this.activeDocument?.document_session_id;
    if (!docId || !this.isWatermarkGatePassing()) {
      return;
    }
    const seq = this.loadSequence;
    try {
      await this.ipc.lokSetCellFormula({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        cell_address: cellAddress,
        formula,
      });
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      this.markDirty();
      this.renderGeneration += 1;
      this.inFlightTileKeys.clear();
      this.tileCache.invalidatePart(this.activeMetadata?.active_part ?? 0);
      await this.renderVisibleTiles();
    } catch (err) {
      if (
        seq === this.loadSequence &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.opts.onError?.(formatIpcError(err));
      }
    }
  }

  /**
   * Computes visible HiDPI tiles, paints cached hits synchronously via `putImageData`,
   * and fetches missing tiles from `lok_render_tile` gated strictly by `#44` watermark state.
   */
  async renderVisibleTiles(): Promise<number> {
    if (!this.isWatermarkGatePassing() || !this.activeMetadata || !this.activeDocument) {
      return 0;
    }
    const seq = this.loadSequence;
    const gen = this.renderGeneration;
    const docId = this.activeDocument.document_session_id;
    this.syncViewportCanvasDimensions();
    const { width: vpW, height: vpH } = this.getViewportCssSize();
    const dpr = this.getEffectiveDpr();
    const tiles = computeVisibleTileGrid({
      part: this.activeMetadata.active_part,
      docWidthTwips: this.activeMetadata.width_twips,
      docHeightTwips: this.activeMetadata.height_twips,
      scrollXCss: this.scrollXCss,
      scrollYCss: this.scrollYCss,
      viewportWidthCss: vpW,
      viewportHeightCss: vpH,
      zoom: this.zoom,
      dpr,
    });

    const viewportKey = `${docId}:${this.activeMetadata.active_part}:${zoomBucketKey(this.zoom, dpr)}:${Math.round(this.scrollXCss)}:${Math.round(this.scrollYCss)}:${this.activeMetadata.width_twips}x${this.activeMetadata.height_twips}:${this.tileCanvasEl.width}x${this.tileCanvasEl.height}`;
    const viewportLayoutChanged = this.lastPaintedViewportKey !== viewportKey;
    this.lastPaintedViewportKey = viewportKey;

    const ctx = this.tileCanvasEl.getContext("2d");
    if (ctx && viewportLayoutChanged) {
      ctx.clearRect(0, 0, this.tileCanvasEl.width, this.tileCanvasEl.height);
    }

    const pendingFetches: Promise<void>[] = [];
    let paintedCount = 0;

    for (const desc of tiles) {
      const cached = this.tileCache.get(desc.key);
      if (cached) {
        if (ctx && this.isWatermarkGatePassing()) {
          const img = createLokImageData(
            ctx,
            cached.rgba,
            cached.width,
            cached.height,
          );
          ctx.putImageData(img, desc.destDeviceX, desc.destDeviceY);
          paintedCount += 1;
        }
      } else {
        const inFlightKey = `${seq}:${gen}:${desc.key}`;
        if (!this.inFlightTileKeys.has(inFlightKey)) {
          pendingFetches.push(this.fetchAndPaintTile(desc));
        }
      }
    }

    if (pendingFetches.length > 0) {
      await Promise.all(pendingFetches);
      paintedCount += pendingFetches.length;
    }
    if (
      seq !== this.loadSequence ||
      this.activeDocument?.document_session_id !== docId ||
      !this.isWatermarkGatePassing()
    ) {
      return 0;
    }
    this.paintOverlay();
    return paintedCount;
  }

  private async fetchAndPaintTile(desc: TileDescriptor): Promise<void> {
    if (!this.isWatermarkGatePassing() || !this.activeDocument) {
      return;
    }
    const seq = this.loadSequence;
    const gen = this.renderGeneration;
    const docId = this.activeDocument.document_session_id;
    const inFlightKey = `${seq}:${gen}:${desc.key}`;
    if (this.inFlightTileKeys.has(inFlightKey)) {
      return;
    }
    this.inFlightTileKeys.add(inFlightKey);

    try {
      const rendered = await this.ipc.lokRenderTile({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        part: desc.part,
        canvas_width_px: desc.canvasWidthPx,
        canvas_height_px: desc.canvasHeightPx,
        tile_pos_x_twips: desc.tilePosXTwips,
        tile_pos_y_twips: desc.tilePosYTwips,
        tile_width_twips: desc.tileWidthTwips,
        tile_height_twips: desc.tileHeightTwips,
      });

      const currentDpr = this.getEffectiveDpr();
      const currentZoomBucket = zoomBucketKey(this.zoom, currentDpr);

      // CRITICAL FAIL-CLOSED CHECK AFTER AWAIT:
      // If document closed, switched, zoomed, switched part, or watermark failed mid-flight,
      // ZERO the pixel buffer immediately and discard without caching or painting!
      if (
        seq !== this.loadSequence ||
        gen !== this.renderGeneration ||
        desc.zoomBucket !== currentZoomBucket ||
        !this.isWatermarkGatePassing() ||
        this.activeDocument?.document_session_id !== docId ||
        this.activeMetadata?.active_part !== desc.part
      ) {
        rendered.rgba.fill(0);
        return;
      }

      this.tileCache.set({
        key: desc.key,
        part: desc.part,
        zoomBucket: desc.zoomBucket,
        rectTwips: desc.rectTwips,
        width: rendered.width,
        height: rendered.height,
        rgba: rendered.rgba,
        byteLength: rendered.rgba.byteLength,
      });

      const ctx = this.tileCanvasEl.getContext("2d");
      if (ctx && this.isWatermarkGatePassing()) {
        const img = createLokImageData(
          ctx,
          rendered.rgba,
          rendered.width,
          rendered.height,
        );
        const currentDestX = Math.round(
          (twipsToCssPx(desc.tilePosXTwips, this.zoom) - this.scrollXCss) *
            currentDpr,
        );
        const currentDestY = Math.round(
          (twipsToCssPx(desc.tilePosYTwips, this.zoom) - this.scrollYCss) *
            currentDpr,
        );
        ctx.putImageData(img, currentDestX, currentDestY);
      }
    } catch (err) {
      if (seq === this.loadSequence && this.activeDocument?.document_session_id === docId) {
        this.opts.onError?.(formatIpcError(err));
      }
    } finally {
      this.inFlightTileKeys.delete(inFlightKey);
    }
  }

  async renderAllSlidePreviews(): Promise<void> {
    if (
      !this.isWatermarkGatePassing() ||
      !this.activeDocument ||
      !this.activeMetadata ||
      this.activeMetadata.doc_type !== "presentation"
    ) {
      return;
    }
    const tasks: Promise<void>[] = [];
    for (const part of this.activeMetadata.parts) {
      tasks.push(this.fetchAndPaintPartPreview(part.index));
    }
    await Promise.all(tasks);
  }

  private async fetchAndPaintPartPreview(partIndex: number): Promise<void> {
    if (!this.isWatermarkGatePassing() || !this.activeDocument) {
      return;
    }
    const key = `preview:${partIndex}`;
    const cached = this.previewCache.get(key);
    if (cached) {
      this.ribbon.paintSlideThumbnail(
        partIndex,
        cached.width,
        cached.height,
        cached.rgba,
      );
      return;
    }
    const seq = this.loadSequence;
    const gen = this.renderGeneration;
    const prevGen = this.previewGeneration;
    const inFlightKey = `${seq}:${gen}:${prevGen}:${partIndex}`;
    if (this.inFlightPreviewParts.has(inFlightKey)) {
      return;
    }
    const docId = this.activeDocument.document_session_id;
    this.inFlightPreviewParts.add(inFlightKey);

    try {
      const rendered = await this.ipc.lokRenderPartPreview({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        part: partIndex,
        max_width_px: 160,
        max_height_px: 120,
      });
      if (
        seq !== this.loadSequence ||
        gen !== this.renderGeneration ||
        prevGen !== this.previewGeneration ||
        !this.isWatermarkGatePassing() ||
        this.activeDocument?.document_session_id !== docId
      ) {
        rendered.rgba.fill(0);
        return;
      }
      this.previewCache.set({
        key,
        part: partIndex,
        zoomBucket: 100,
        rectTwips: { x: 0, y: 0, width: 1, height: 1 },
        width: rendered.width,
        height: rendered.height,
        rgba: rendered.rgba,
        byteLength: rendered.rgba.byteLength,
      });
      this.ribbon.paintSlideThumbnail(
        partIndex,
        rendered.width,
        rendered.height,
        rendered.rgba,
      );
    } catch {
      // Non-fatal preview error; active canvas remains unaffected.
    } finally {
      this.inFlightPreviewParts.delete(inFlightKey);
    }
  }

  paintOverlay(): void {
    const ctx = this.overlayCanvasEl.getContext("2d");
    if (!ctx) {
      return;
    }
    ctx.clearRect(0, 0, this.overlayCanvasEl.width, this.overlayCanvasEl.height);
    if (this.readOnly || !this.isWatermarkGatePassing()) {
      return;
    }
    const dpr = this.getEffectiveDpr();

    // Selection highlight rectangles
    if (this.selectionRectsTwips.length > 0) {
      ctx.fillStyle = "rgba(56, 189, 248, 0.28)";
      for (const rect of this.selectionRectsTwips) {
        const dev = twipRectToViewportDeviceRect(
          rect,
          this.scrollXCss,
          this.scrollYCss,
          this.zoom,
          dpr,
        );
        ctx.fillRect(dev.x, dev.y, dev.width, dev.height);
      }
    }

    // Blinking text/cell cursor caret
    if (this.cursorRectTwips && this.caretVisible) {
      const dev = twipRectToViewportDeviceRect(
        this.cursorRectTwips,
        this.scrollXCss,
        this.scrollYCss,
        this.zoom,
        dpr,
      );
      ctx.fillStyle = "#38bdf8";
      const caretW = Math.max(2, Math.min(dev.width, Math.round(2 * dpr)));
      ctx.fillRect(dev.x, dev.y, caretW, Math.max(12, dev.height));
    }
  }

  public triggerSave(rotateKey = false): boolean {
    if (
      this.readOnly ||
      this.isBusy() ||
      this.sessionMountFailed ||
      !this.activeDocument ||
      !this.isWatermarkGatePassing()
    ) {
      return false;
    }
    void this.handleSave(rotateKey);
    return true;
  }

  public async saveDocumentAsync(rotateKey = false): Promise<boolean> {
    if (
      this.readOnly ||
      this.isBusy() ||
      this.sessionMountFailed ||
      !this.activeDocument ||
      !this.isWatermarkGatePassing()
    ) {
      return false;
    }
    return this.handleSave(rotateKey);
  }

  public clearStaleKeyError(): void {
    this.staleKeyBannerEl.replaceChildren();
    setHidden(this.staleKeyBannerEl, true);
    if (this.conflictErrorRequiresKeyRefresh) {
      this.conflictError = null;
      this.conflictErrorRequiresKeyRefresh = false;
      this.renderConflictBanner();
    }
    if (this.saveStatusEl.textContent === "Save failed") {
      this.saveStatusEl.textContent = "";
    }
  }

  public hasConflict(): boolean {
    return this.conflictActive;
  }

  public setConflictState(
    message: string = STORAGE_CONFLICT_BANNER_MESSAGE,
  ): void {
    this.conflictActive = true;
    this.conflictMessage = message;
    this.conflictReloadConfirmOpen = false;
    this.conflictError = null;
    this.conflictErrorRequiresKeyRefresh = false;
    this.renderConflictBanner();
  }

  public setConflictActionBusy(busy: boolean): void {
    this.conflictActionBusy = busy;
    if (!this.watermarkTamperLocked) {
      this.setSaveControlsDisabled(this.isBusy() || this.sessionMountFailed);
    }
    this.renderConflictBanner();
  }

  public setConflictError(
    message: string | null,
    requiresKeyRefresh = false,
  ): void {
    this.conflictError = message;
    this.conflictErrorRequiresKeyRefresh = Boolean(
      message && requiresKeyRefresh,
    );
    this.renderConflictBanner();
  }

  public clearConflict(statusText?: string | null): void {
    this.conflictActive = false;
    this.conflictMessage = null;
    this.conflictReloadConfirmOpen = false;
    this.conflictActionBusy = false;
    this.conflictError = null;
    this.conflictErrorRequiresKeyRefresh = false;
    this.conflictBannerEl.replaceChildren();
    setHidden(this.conflictBannerEl, true);
    if (!this.watermarkTamperLocked) {
      this.setSaveControlsDisabled(this.isBusy() || this.sessionMountFailed);
    }
    if (statusText !== undefined) {
      this.saveStatusEl.textContent = statusText ?? "";
    }
  }

  public async applyReloadedDocument(
    opened: LokOpenDocumentResponseDto,
    expectedSessionId?: string,
  ): Promise<boolean> {
    const ok = await this.openOpenedDocument(opened, expectedSessionId, {
      closeDocumentSessionOnFailure: false,
      initialDirty: false,
      preserveConflictOnNonWatermarkFailure: true,
    });
    if (ok) {
      this.saveStatusEl.textContent = "Reloaded latest version";
      this.opts.onDirtyChanged?.(opened.document.document_session_id, false);
    }
    return ok;
  }

  public applyOverwriteSuccess(res: EditorSaveDocumentResponseDto): void {
    this.isDirty = false;
    this.updateDirtyBadge();
    this.setDraftStatus(null);
    this.staleKeyBannerEl.replaceChildren();
    setHidden(this.staleKeyBannerEl, true);
    this.clearConflict(
      res.rotated
        ? `Overwrote & rotated key (v${res.document_version})`
        : `Overwrote (v${res.document_version})`,
    );
    this.opts.onDirtyChanged?.(res.document_session_id, false);
  }

  private renderConflictBanner(): void {
    this.conflictBannerEl.replaceChildren();
    if (!this.conflictActive || !this.activeDocument) {
      setHidden(this.conflictBannerEl, true);
      return;
    }
    const docId = this.activeDocument.document_session_id;
    const workspaceId = this.activeDocument.workspace_id;
    const disabled =
      this.saveBusy ||
      this.conflictActionBusy ||
      this.openingBusy ||
      this.watermarkTamperLocked;
    const bar = renderStorageConflictBar({
      busy: disabled,
      reloadConfirmOpen: this.conflictReloadConfirmOpen,
      reloadOnly: this.sessionMountFailed,
      message:
        this.conflictMessage ??
        (this.sessionMountFailed
          ? RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE
          : STORAGE_CONFLICT_BANNER_MESSAGE),
      actionError: this.conflictError,
      actionErrorRequiresKeyRefresh: this.conflictErrorRequiresKeyRefresh,
      canRefreshWorkspaceKeys: this.opts.canRefreshWorkspaceKeys?.() === true,
      onSaveAsCopy: () => {
        if (this.isBusy() || this.sessionMountFailed) {
          return;
        }
        if (this.conflictReloadConfirmOpen) {
          this.conflictReloadConfirmOpen = false;
          this.renderConflictBanner();
        }
        void this.opts.onConflictSaveAsCopy?.(docId);
      },
      onToggleReloadConfirm: (open) => {
        if (this.isBusy()) {
          return;
        }
        this.conflictReloadConfirmOpen = open;
        if (open) {
          this.conflictError = null;
          this.conflictErrorRequiresKeyRefresh = false;
        }
        this.renderConflictBanner();
      },
      onConfirmReloadLatest: () => {
        if (this.isBusy()) {
          return;
        }
        if (this.conflictReloadConfirmOpen) {
          this.conflictReloadConfirmOpen = false;
          this.renderConflictBanner();
        }
        void this.opts.onConflictReloadLatest?.(docId);
      },
      onRequestOverwrite: () => {
        if (this.isBusy() || this.sessionMountFailed) {
          return;
        }
        if (this.conflictReloadConfirmOpen) {
          this.conflictReloadConfirmOpen = false;
          this.renderConflictBanner();
        }
        this.opts.onConflictRequestOverwrite?.(docId);
      },
      onRefreshWorkspaceKeys: this.opts.onRefreshWorkspaceKeys
        ? () => {
            if (this.isBusy()) {
              return;
            }
            this.opts.onRefreshWorkspaceKeys?.(workspaceId);
          }
        : undefined,
    });
    this.conflictBannerEl.appendChild(bar);
    setHidden(this.conflictBannerEl, false);
  }

  private showInlineStaleKeyBanner(workspaceId: string): void {
    this.staleKeyBannerEl.replaceChildren();
    this.staleKeyBannerEl.appendChild(
      el("span", "lok-stale-key-text", WORKSPACE_KEYS_STALE_ERROR_MESSAGE),
    );
    if (
      this.opts.canRefreshWorkspaceKeys?.() === true &&
      typeof this.opts.onRefreshWorkspaceKeys === "function"
    ) {
      const refreshBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        "Refresh Workspace Keys",
      );
      refreshBtn.type = "button";
      refreshBtn.setAttribute("data-lok-action", "refresh-workspace-keys");
      refreshBtn.addEventListener("click", () => {
        this.opts.onRefreshWorkspaceKeys?.(workspaceId);
      });
      this.staleKeyBannerEl.appendChild(refreshBtn);
    }
    setHidden(this.staleKeyBannerEl, false);
  }

  private async handleSave(rotateKey: boolean): Promise<boolean> {
    if (
      this.readOnly ||
      this.isBusy() ||
      this.sessionMountFailed ||
      !this.activeDocument ||
      !this.isWatermarkGatePassing()
    ) {
      return false;
    }

    const seq = this.loadSequence;
    const docId = this.activeDocument.document_session_id;
    const filename = this.activeDocument.original_filename;
    const wasInConflict = this.conflictActive;
    const previousConflictMessage = this.conflictMessage;
    const previousConflictError = this.conflictError;
    const previousConflictErrorRequiresKeyRefresh =
      this.conflictErrorRequiresKeyRefresh;
    this.saveBusy = true;
    this.setSaveControlsDisabled(true);
    this.conflictActive = false;
    this.conflictMessage = null;
    this.conflictReloadConfirmOpen = false;
    this.conflictError = null;
    this.conflictErrorRequiresKeyRefresh = false;
    this.conflictBannerEl.replaceChildren();
    setHidden(this.conflictBannerEl, true);
    this.staleKeyBannerEl.replaceChildren();
    setHidden(this.staleKeyBannerEl, true);
    this.saveStatusEl.textContent = rotateKey
      ? "Rotating key and saving…"
      : "Encrypting and saving…";

    const actionContext = rotateKey
      ? `save and rotate the encryption key for ‘${filename}’`
      : `save ‘${filename}’`;

    try {
      const dispatchSave = () =>
        this.ipc.lokSaveDocument({
          document_session_id: docId,
          device_id: this.opts.getDeviceId?.(),
          expected_session_id: this.activeSessionId,
          rotate_key: rotateKey,
          close_after_save: false,
        });
      const resp = this.opts.runWithJitAuth
        ? await this.opts.runWithJitAuth(
            {
              actionContext,
              requiresVault: true,
              requiresStepUp: rotateKey,
            },
            dispatchSave,
          )
        : await dispatchSave();
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId
      ) {
        return false;
      }
      this.isDirty = false;
      this.updateDirtyBadge();
      this.setDraftStatus(null);
      if (wasInConflict) {
        this.opts.onConflictStateChanged?.(docId, false);
      }
      this.opts.onDirtyChanged?.(docId, false);
      this.saveStatusEl.textContent = resp.rotated
        ? `Saved & key rotated (v${resp.document_version})`
        : `Saved (v${resp.document_version})`;
      this.opts.onDocumentSaved?.(resp);
      return true;
    } catch (err) {
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId
      ) {
        return false;
      }
      if (isJitAuthCancelledError(err)) {
        this.saveStatusEl.textContent = "";
        if (wasInConflict) {
          this.conflictActive = true;
          this.conflictMessage =
            previousConflictMessage ?? STORAGE_CONFLICT_BANNER_MESSAGE;
          this.conflictReloadConfirmOpen = false;
          this.conflictError = previousConflictError;
          this.conflictErrorRequiresKeyRefresh =
            previousConflictErrorRequiresKeyRefresh;
        }
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.saveStatusEl.textContent = "Save failed";
        this.opts.onSessionEnded?.(err);
        return false;
      }
      const msg = formatIpcError(err);
      this.saveStatusEl.textContent = "Save failed";
      if (isWorkspaceKeysStaleError(err)) {
        if (wasInConflict) {
          this.opts.onConflictStateChanged?.(docId, false);
        }
        this.showInlineStaleKeyBanner(this.activeDocument.workspace_id);
        this.opts.onWorkspaceKeysStaleError?.(this.activeDocument.workspace_id);
      } else if (isStorageConflictError(err)) {
        this.conflictActive = true;
        this.conflictMessage = STORAGE_CONFLICT_BANNER_MESSAGE;
        this.conflictReloadConfirmOpen = false;
        this.conflictError = null;
        this.conflictErrorRequiresKeyRefresh = false;
        this.renderConflictBanner();
        this.opts.onConflictStateChanged?.(docId, true);
      } else {
        if (wasInConflict) {
          this.opts.onConflictStateChanged?.(docId, false);
        }
        this.opts.onError?.(msg);
      }
      return false;
    } finally {
      if (
        seq === this.loadSequence &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.saveBusy = false;
        if (
          !this.readOnly &&
          !this.watermarkTamperLocked &&
          !this.sessionMountFailed &&
          !this.isBusy()
        ) {
          this.setSaveControlsDisabled(false);
        }
        if (this.conflictActive) {
          this.renderConflictBanner();
        }
      }
    }
  }

  private bindInputAndClipboardHandlers(): void {
    // Keyboard + IME input on canvas viewport
    this.canvasViewportEl.addEventListener("compositionstart", () => {
      if (this.readOnly) {
        return;
      }
      this.isComposing = true;
    });

    this.canvasViewportEl.addEventListener(
      "compositionend",
      (evt: Event) => {
        if (this.readOnly) {
          this.isComposing = false;
          return;
        }
        this.isComposing = false;
        const compEvt = evt as CompositionEvent;
        const text = compEvt.data ?? "";
        if (!text || !this.isWatermarkGatePassing()) {
          return;
        }
        void this.postCommittedText(text);
      },
    );

    // Capture-phase DLP & clipboard guard on the entire LOK card (covers titleEl,
    // ribbon controls, fontSizeSelect, sheet rename <input>, Calc formulaInput /
    // cellAddressInput, Sheet Tabs, Slide Rail, and Canvas Viewport).
    this.cardEl.addEventListener(
      "keydown",
      (evt: KeyboardEvent) => {
        if (!this.activeDocument && !this.loadingDocumentSessionId) {
          return;
        }
        this.handleDlpOrClipboardShortcut(evt);
      },
      true,
    );

    this.canvasViewportEl.addEventListener("keydown", (evt: KeyboardEvent) => {
      if (this.handledDlpKeyEvents.has(evt)) {
        return;
      }
      if (!this.isWatermarkGatePassing() || !this.activeDocument) {
        evt.preventDefault();
        return;
      }

      if (this.handleDlpOrClipboardShortcut(evt, true)) {
        return;
      }

      if (this.readOnly) {
        const blocked = classifyBlockedShortcut(evt, this.cardEl, true);
        if (blocked !== null) {
          evt.preventDefault();
          evt.stopImmediatePropagation?.();
          this.handledDlpKeyEvents.add(evt);
          this.showDlpAlert("This shortcut is disabled for protected documents.");
          return;
        }
        if (isReservedTabWorkspaceShortcutKey(evt)) {
          evt.preventDefault?.();
          return;
        }
        const key = evt.key ?? "";
        if (key === "Tab" || key === "Escape") {
          return;
        }
        const maxX = this.getMaxScrollXCss();
        const maxY = this.getMaxScrollYCss();
        const { height: viewportH } = this.getViewportCssSize();
        const pageStep = Math.max(120, Math.round(viewportH * 0.85));
        let nextX = this.scrollXCss;
        let nextY = this.scrollYCss;
        let handledScroll = true;
        if (key === "ArrowDown") {
          nextY = Math.min(maxY, this.scrollYCss + 48);
        } else if (key === "ArrowUp") {
          nextY = Math.max(0, this.scrollYCss - 48);
        } else if (key === "ArrowRight") {
          nextX = Math.min(maxX, this.scrollXCss + 48);
        } else if (key === "ArrowLeft") {
          nextX = Math.max(0, this.scrollXCss - 48);
        } else if (key === "PageDown") {
          nextY = Math.min(maxY, this.scrollYCss + pageStep);
        } else if (key === "PageUp") {
          nextY = Math.max(0, this.scrollYCss - pageStep);
        } else if (key === " ") {
          nextY = evt.shiftKey
            ? Math.max(0, this.scrollYCss - pageStep)
            : Math.min(maxY, this.scrollYCss + pageStep);
        } else if (key === "Home") {
          nextY = 0;
        } else if (key === "End") {
          nextY = maxY;
        } else {
          handledScroll = false;
        }
        if (handledScroll) {
          evt.preventDefault();
          if (nextX !== this.scrollXCss || nextY !== this.scrollYCss) {
            this.scrollXCss = nextX;
            this.scrollYCss = nextY;
            this.hScrollEl.value = String(Math.round(this.scrollXCss));
            this.vScrollEl.value = String(Math.round(this.scrollYCss));
            this.updateWriterPageReadout();
            this.paintOverlay();
            void this.renderVisibleTiles();
          }
        }
        return;
      }

      const mod = Boolean(evt.ctrlKey || evt.metaKey);
      const lower = (evt.key ?? "").toLowerCase();
      const code = evt.code ?? "";
      const matchesKey = (logical: string, physical: string): boolean =>
        lower === logical || code === physical;

      // Standard Office formatting/history shortcuts routed to allowlisted UNO commands
      if (mod && !evt.altKey && matchesKey("z", "KeyZ")) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        void this.dispatchUnoCommand(evt.shiftKey ? ".uno:Redo" : ".uno:Undo");
        return;
      }
      if (mod && !evt.altKey && !evt.shiftKey && matchesKey("y", "KeyY")) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        void this.dispatchUnoCommand(".uno:Redo");
        return;
      }
      if (mod && !evt.altKey && !evt.shiftKey && matchesKey("b", "KeyB")) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        void this.dispatchUnoCommand(".uno:Bold");
        return;
      }
      if (mod && !evt.altKey && !evt.shiftKey && matchesKey("i", "KeyI")) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        void this.dispatchUnoCommand(".uno:Italic");
        return;
      }
      if (mod && !evt.altKey && !evt.shiftKey && matchesKey("a", "KeyA")) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        void this.dispatchUnoCommand(".uno:SelectAll");
        return;
      }

      // Fail-closed catch-all: NEVER forward any DLP-blocked shortcut to lokPostKey.
      const blocked = classifyBlockedShortcut(evt, this.cardEl, true);
      if (blocked !== null) {
        evt.preventDefault();
        evt.stopImmediatePropagation?.();
        this.handledDlpKeyEvents.add(evt);
        this.showDlpAlert("This shortcut is disabled for protected documents.");
        return;
      }

      if (isReservedTabWorkspaceShortcutKey(evt)) {
        evt.preventDefault?.();
        return;
      }

      if (this.isComposing || evt.isComposing) {
        return;
      }

      const mapped = mapDomKeyboardEventToLokKey(evt);
      if (!mapped) {
        return;
      }
      evt.preventDefault();
      void this.postKeyEvent("key_input", mapped.charCode, mapped.keyCode);
    });

    this.canvasViewportEl.addEventListener("keyup", (evt: KeyboardEvent) => {
      if (
        this.readOnly ||
        this.isComposing ||
        evt.isComposing ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      // Never forward key_up for blocked DLP shortcuts (F12, Ctrl+S, Ctrl+P, Ctrl+C/X, etc.),
      // reserved workspace tab/focus shortcuts, or paste shortcuts intercepted on keydown.
      if (
        classifyBlockedShortcut(evt, this.cardEl, true) !== null ||
        isReservedTabWorkspaceShortcutKey(evt)
      ) {
        evt.preventDefault?.();
        return;
      }
      const mod = Boolean(evt.ctrlKey || evt.metaKey);
      const lower = (evt.key ?? "").toLowerCase();
      const code = evt.code ?? "";
      if (
        (mod && !evt.altKey && (lower === "v" || code === "KeyV")) ||
        (evt.shiftKey &&
          !evt.ctrlKey &&
          !evt.metaKey &&
          !evt.altKey &&
          (lower === "insert" || code === "Insert"))
      ) {
        evt.preventDefault?.();
        return;
      }
      const mapped = mapDomKeyboardEventToLokKey(evt);
      if (!mapped) {
        return;
      }
      void this.postKeyEvent("key_up", mapped.charCode, mapped.keyCode);
    });

    // Host OS clipboard exfiltration, selection, drag & contextmenu blocking across the
    // entire `.lok-card` (titleEl, ribbon, fontSizeSelect, sheet rename <input>, formulaInput,
    // sheet tabs, slide rail, and canvas).
    const blockClipboardEvent = (
      kind: "copy" | "cut" | "paste",
      evt: Event,
    ): void => {
      const clipEvt = evt as ClipboardEvent;
      try {
        clipEvt.clipboardData?.clearData?.();
        clipEvt.clipboardData?.setData?.("text/plain", "");
      } catch {
        // Ignore readonly clipboardData in synthetic events.
      }
      evt.preventDefault();
      evt.stopImmediatePropagation();
      if (this.readOnly) {
        this.showDlpAlert(
          kind === "copy"
            ? "System clipboard access is disabled for protected documents."
            : "This document is open in read-only mode.",
        );
        return;
      }
      const insideStage = this.isNodeInsideStageFrame(evt.target);
      if (insideStage) {
        const uno =
          kind === "copy"
            ? ".uno:Copy"
            : kind === "cut"
              ? ".uno:Cut"
              : ".uno:Paste";
        const actionLabel =
          kind === "copy" ? "Copy" : kind === "cut" ? "Cut" : "Paste";
        this.showDlpAlert(
          `${actionLabel} is limited to this document; system clipboard access is disabled.`,
        );
        void this.dispatchUnoCommand(uno);
      } else {
        this.showDlpAlert(
          "System clipboard access is disabled for protected documents.",
        );
      }
    };

    this.cardEl.addEventListener(
      "copy",
      (evt) => blockClipboardEvent("copy", evt),
      true,
    );
    this.cardEl.addEventListener(
      "cut",
      (evt) => blockClipboardEvent("cut", evt),
      true,
    );
    this.cardEl.addEventListener(
      "paste",
      (evt) => blockClipboardEvent("paste", evt),
      true,
    );
    for (const blockedEvt of ["contextmenu", "dragstart", "dragover", "drop"]) {
      this.cardEl.addEventListener(
        blockedEvt,
        (evt) => {
          evt.preventDefault();
          evt.stopImmediatePropagation();
        },
        true,
      );
    }
    this.cardEl.addEventListener(
      "selectstart",
      (evt) => {
        evt.preventDefault();
        evt.stopImmediatePropagation();
      },
      true,
    );

    // Pointer / Mouse twips translation
    this.canvasViewportEl.addEventListener("mousedown", (evt: MouseEvent) => {
      if (!this.isWatermarkGatePassing() || !this.activeDocument) {
        return;
      }
      evt.preventDefault?.();
      this.focusCanvas();
      if (this.readOnly) {
        return;
      }
      this.isPointerDragging = true;
      const { xTwips, yTwips } = this.pointerEventToTwips(evt);
      const count = evt.detail >= 2 ? 2 : 1;
      void this.postMouseEvent(
        "mouse_button_down",
        xTwips,
        yTwips,
        count,
        mapDomMouseButtonsToLok(evt.button, evt.buttons),
        mapDomModifiersToLok(evt),
      );
    });

    this.canvasViewportEl.addEventListener("mouseup", (evt: MouseEvent) => {
      this.isPointerDragging = false;
      if (
        this.readOnly ||
        !this.isWatermarkGatePassing() ||
        !this.activeDocument
      ) {
        return;
      }
      const { xTwips, yTwips } = this.pointerEventToTwips(evt);
      void this.postMouseEvent(
        "mouse_button_up",
        xTwips,
        yTwips,
        1,
        mapDomMouseButtonsToLok(evt.button, evt.buttons),
        mapDomModifiersToLok(evt),
      );
    });

    this.canvasViewportEl.addEventListener("mousemove", (evt: MouseEvent) => {
      if (
        this.readOnly ||
        !this.isPointerDragging ||
        !this.isWatermarkGatePassing() ||
        !this.activeDocument
      ) {
        return;
      }
      const now =
        typeof performance !== "undefined" ? performance.now() : 0;
      if (now - this.lastMouseMoveTs < 16) {
        return;
      }
      this.lastMouseMoveTs = now;
      const { xTwips, yTwips } = this.pointerEventToTwips(evt);
      void this.postMouseEvent(
        "mouse_move",
        xTwips,
        yTwips,
        1,
        mapDomMouseButtonsToLok(evt.button, evt.buttons),
        mapDomModifiersToLok(evt),
      );
    });

    this.canvasViewportEl.addEventListener("wheel", (evt: WheelEvent) => {
      if (!this.activeMetadata || !this.isWatermarkGatePassing()) {
        return;
      }
      evt.preventDefault();
      if (evt.ctrlKey || evt.metaKey) {
        const delta = evt.deltaY < 0 ? 0.15 : -0.15;
        void this.setZoom(this.zoom + delta);
        return;
      }
      const maxX = this.getMaxScrollXCss();
      const maxY = this.getMaxScrollYCss();
      if (evt.shiftKey) {
        this.scrollXCss = Math.min(
          maxX,
          Math.max(0, this.scrollXCss + evt.deltaY),
        );
      } else {
        this.scrollXCss = Math.min(
          maxX,
          Math.max(0, this.scrollXCss + evt.deltaX),
        );
        this.scrollYCss = Math.min(
          maxY,
          Math.max(0, this.scrollYCss + evt.deltaY),
        );
      }
      this.vScrollEl.value = String(Math.round(this.scrollYCss));
      this.hScrollEl.value = String(Math.round(this.scrollXCss));
      this.updateWriterPageReadout();
      this.paintOverlay();
      void this.renderVisibleTiles();
    });
  }

  private pointerEventToTwips(evt: MouseEvent): {
    xTwips: number;
    yTwips: number;
  } {
    const rect = this.tileCanvasEl.getBoundingClientRect?.() ?? {
      left: 0,
      top: 0,
      width: 0,
      height: 0,
    };
    const effectiveDpr = this.getEffectiveDpr();
    const scaleX =
      rect.width && rect.width > 0 && this.tileCanvasEl.width > 0
        ? this.tileCanvasEl.width / rect.width
        : effectiveDpr;
    const scaleY =
      rect.height && rect.height > 0 && this.tileCanvasEl.height > 0
        ? this.tileCanvasEl.height / rect.height
        : effectiveDpr;
    const localCssX = ((evt.clientX - rect.left) * scaleX) / effectiveDpr;
    const localCssY = ((evt.clientY - rect.top) * scaleY) / effectiveDpr;
    const cssX = Math.max(0, localCssX + this.scrollXCss);
    const cssY = Math.max(0, localCssY + this.scrollYCss);
    return {
      xTwips: cssPxToTwips(cssX, this.zoom),
      yTwips: cssPxToTwips(cssY, this.zoom),
    };
  }

  private async postCommittedText(text: string): Promise<void> {
    const seq = this.loadSequence;
    const docId = this.activeDocument?.document_session_id;
    if (this.readOnly || !docId || !this.isWatermarkGatePassing()) {
      return;
    }
    for (const ch of Array.from(text)) {
      const cp = ch.codePointAt(0);
      if (cp !== undefined && cp >= 0x20) {
        if (
          this.readOnly ||
          seq !== this.loadSequence ||
          this.activeDocument?.document_session_id !== docId ||
          !this.isWatermarkGatePassing()
        ) {
          break;
        }
        await this.postKeyEvent("key_input", cp, 0, seq, docId);
        if (
          this.readOnly ||
          seq !== this.loadSequence ||
          this.activeDocument?.document_session_id !== docId ||
          !this.isWatermarkGatePassing()
        ) {
          break;
        }
        await this.postKeyEvent("key_up", cp, 0, seq, docId);
      }
    }
  }

  private async postKeyEvent(
    eventType: "key_input" | "key_up",
    charCode: number,
    keyCode: number,
    expectedSeq?: number,
    expectedDocId?: string,
  ): Promise<void> {
    const seq = expectedSeq ?? this.loadSequence;
    const docId = expectedDocId ?? this.activeDocument?.document_session_id;
    if (
      this.readOnly ||
      !docId ||
      seq !== this.loadSequence ||
      this.activeDocument?.document_session_id !== docId ||
      !this.isWatermarkGatePassing()
    ) {
      return;
    }
    try {
      await this.ipc.lokPostKey({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        event_type: eventType,
        char_code: charCode,
        key_code: keyCode,
      });
      if (
        seq !== this.loadSequence ||
        this.activeDocument?.document_session_id !== docId ||
        !this.isWatermarkGatePassing()
      ) {
        return;
      }
      const baseKeyCode = keyCode & 0x0fff;
      const isEditingSpecialKey =
        baseKeyCode === LOK_KEY_RETURN ||
        baseKeyCode === LOK_KEY_TAB ||
        baseKeyCode === LOK_KEY_BACKSPACE ||
        baseKeyCode === LOK_KEY_DELETE;
      if (eventType === "key_input" && (charCode !== 0 || isEditingSpecialKey)) {
        this.markDirty();
      }
    } catch (err) {
      if (
        seq === this.loadSequence &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.opts.onError?.(formatIpcError(err));
      }
    }
  }

  private async postMouseEvent(
    eventType: "mouse_button_down" | "mouse_button_up" | "mouse_move",
    xTwips: number,
    yTwips: number,
    count: number,
    buttons: number,
    modifier: number,
  ): Promise<void> {
    const seq = this.loadSequence;
    const docId = this.activeDocument?.document_session_id;
    if (this.readOnly || !docId || !this.isWatermarkGatePassing()) {
      return;
    }
    try {
      await this.ipc.lokPostMouse({
        document_session_id: docId,
        expected_session_id: this.activeSessionId,
        event_type: eventType,
        x_twips: xTwips,
        y_twips: yTwips,
        count,
        buttons,
        modifier,
      });
    } catch (err) {
      if (
        seq === this.loadSequence &&
        this.activeDocument?.document_session_id === docId
      ) {
        this.opts.onError?.(formatIpcError(err));
      }
    }
  }

  private replayInitialEvents(
    events: LokInitialEventDto[] | undefined,
    expectedSeq: number,
    expectedDocId: string,
  ): void {
    if (!Array.isArray(events) || events.length === 0) {
      return;
    }
    const matchesActive = (docId: unknown): boolean =>
      expectedSeq === this.loadSequence &&
      docId === expectedDocId &&
      this.activeDocument?.document_session_id === expectedDocId &&
      this.isWatermarkGatePassing();

    for (const item of events) {
      if (!item || typeof item.event !== "string" || !item.payload) {
        continue;
      }
      const payload = item.payload;
      if (!matchesActive(payload.document_session_id)) {
        continue;
      }
      switch (item.event) {
        case EVENT_LOK_CURSOR: {
          if (this.readOnly) {
            this.cursorRectTwips = null;
            break;
          }
          const evt = payload as unknown as LokCursorEvent;
          this.cursorRectTwips = evt.rect_twips ?? null;
          this.caretVisible = true;
          break;
        }
        case EVENT_LOK_SELECTION: {
          if (this.readOnly) {
            this.selectionRectsTwips = [];
            break;
          }
          const evt = payload as unknown as LokSelectionEvent;
          this.selectionRectsTwips = Array.isArray(evt.rects_twips)
            ? evt.rects_twips
            : [];
          break;
        }
        case EVENT_LOK_STATE_CHANGED: {
          const evt = payload as unknown as LokStateChangedEvent;
          if (typeof evt.command === "string") {
            this.ribbon.applyStateChanged(evt.command, evt.value ?? "");
          }
          break;
        }
        case EVENT_LOK_CELL_FORMULA: {
          const evt = payload as unknown as LokCellFormulaEvent;
          if (evt.cell_address) {
            this.ribbon.syncCellAddress(evt.cell_address);
          }
          this.ribbon.syncCellFormula(evt.formula ?? "");
          break;
        }
        case EVENT_LOK_CELL_ADDRESS: {
          const evt = payload as unknown as LokCellAddressEvent;
          this.ribbon.syncCellAddress(evt.cell_address ?? "");
          break;
        }
        case EVENT_LOK_DOCUMENT_SIZE_CHANGED: {
          const evt = payload as unknown as LokDocumentSizeChangedEvent;
          if (
            this.activeMetadata &&
            Number.isFinite(evt.width_twips) &&
            Number.isFinite(evt.height_twips)
          ) {
            this.activeMetadata = {
              ...this.activeMetadata,
              width_twips: evt.width_twips,
              height_twips: evt.height_twips,
            };
            this.updateScrollRanges();
            this.updateWriterPageReadout();
          }
          break;
        }
        case EVENT_LOK_PARTS_CHANGED: {
          const evt = payload as unknown as LokPartsChangedEvent;
          if (this.activeMetadata) {
            const nextParts: PartInfo[] = Array.isArray(evt.parts)
              ? evt.parts
              : this.activeMetadata.parts;
            this.activeMetadata = {
              ...this.activeMetadata,
              parts: nextParts,
              active_part: evt.active_part,
              width_twips: evt.width_twips ?? this.activeMetadata.width_twips,
              height_twips: evt.height_twips ?? this.activeMetadata.height_twips,
            };
            this.ribbon.syncParts(nextParts, evt.active_part);
            this.updateScrollRanges();
          }
          break;
        }
        default:
          // `veil://lok-invalidate-tiles` is satisfied by the unconditional
          // `renderVisibleTiles()` call immediately following initial replay.
          break;
      }
    }
    this.paintOverlay();
  }

  private async attachLokEventListeners(expectedSeq: number): Promise<void> {
    const matchesActive = (docId: string): boolean =>
      expectedSeq === this.loadSequence &&
      this.activeDocument?.document_session_id === docId &&
      this.isWatermarkGatePassing();

    const settled = await Promise.allSettled([
      this.ipc.listenInvalidateTiles((evt) => {
        if (!matchesActive(evt.document_session_id)) return;
        const part = evt.part ?? null;
        this.renderGeneration += 1;
        this.inFlightTileKeys.clear();
        this.tileCache.invalidateRect(part, evt.rect_twips ?? null);
        if (this.activeMetadata?.doc_type === "presentation") {
          const activePart = this.activeMetadata.active_part;
          if (part === null || part === activePart) {
            this.previewGeneration += 1;
            this.inFlightPreviewParts.clear();
            this.previewCache.invalidatePart(activePart);
            void this.fetchAndPaintPartPreview(activePart);
          }
        }
        void this.renderVisibleTiles();
      }),
      this.ipc.listenCursor((evt) => {
        if (!matchesActive(evt.document_session_id) || this.readOnly) return;
        this.cursorRectTwips = evt.rect_twips ?? null;
        this.caretVisible = true;
        this.paintOverlay();
      }),
      this.ipc.listenSelection((evt) => {
        if (!matchesActive(evt.document_session_id) || this.readOnly) return;
        this.selectionRectsTwips = Array.isArray(evt.rects_twips)
          ? evt.rects_twips
          : [];
        this.paintOverlay();
      }),
      this.ipc.listenStateChanged((evt) => {
        if (!matchesActive(evt.document_session_id)) return;
        this.ribbon.applyStateChanged(evt.command, evt.value);
      }),
      this.ipc.listenCellFormula((evt) => {
        if (!matchesActive(evt.document_session_id)) return;
        if (evt.cell_address) {
          this.ribbon.syncCellAddress(evt.cell_address);
        }
        this.ribbon.syncCellFormula(evt.formula ?? "");
      }),
      this.ipc.listenCellAddress((evt) => {
        if (!matchesActive(evt.document_session_id)) return;
        this.ribbon.syncCellAddress(evt.cell_address ?? "");
      }),
      this.ipc.listenDocumentSizeChanged((evt) => {
        if (!matchesActive(evt.document_session_id) || !this.activeMetadata) {
          return;
        }
        this.activeMetadata = {
          ...this.activeMetadata,
          width_twips: evt.width_twips,
          height_twips: evt.height_twips,
        };
        this.updateScrollRanges();
        this.updateWriterPageReadout();
        void this.renderVisibleTiles();
      }),
      this.ipc.listenPartsChanged((evt) => {
        if (!matchesActive(evt.document_session_id) || !this.activeMetadata) {
          return;
        }
        const nextParts: PartInfo[] = Array.isArray(evt.parts)
          ? evt.parts
          : this.activeMetadata.parts;
        this.renderGeneration += 1;
        this.previewGeneration += 1;
        this.partRequestSeq += 1;
        this.inFlightTileKeys.clear();
        this.inFlightPreviewParts.clear();
        this.activeMetadata = {
          ...this.activeMetadata,
          parts: nextParts,
          active_part: evt.active_part,
          width_twips: evt.width_twips ?? this.activeMetadata.width_twips,
          height_twips: evt.height_twips ?? this.activeMetadata.height_twips,
        };
        this.tileCache.purgeAll();
        this.previewCache.purgeAll();
        this.ribbon.syncParts(nextParts, evt.active_part);
        this.updateScrollRanges();
        void this.renderVisibleTiles();
        if (this.activeMetadata.doc_type === "presentation") {
          void this.renderAllSlidePreviews();
        }
      }),
    ]);

    const listeners: LokUnlistenFn[] = [];
    let firstRejection: unknown = null;
    for (const res of settled) {
      if (res.status === "fulfilled") {
        listeners.push(res.value);
      } else if (firstRejection === null) {
        firstRejection = res.reason;
      }
    }

    if (firstRejection !== null || expectedSeq !== this.loadSequence) {
      for (const unlisten of listeners) {
        try {
          unlisten();
        } catch {
          // Ignore already-unregistered listeners.
        }
      }
      if (firstRejection !== null) {
        throw firstRejection;
      }
      return;
    }
    this.unlistenFns = listeners;
  }

  private detachEventListeners(): void {
    const fns = this.unlistenFns;
    this.unlistenFns = [];
    for (const unlisten of fns) {
      try {
        unlisten();
      } catch {
        // Ignore already-unregistered listeners.
      }
    }
  }

  private isNodeInside(root: HTMLElement, target: unknown): boolean {
    if (!target || typeof target !== "object") {
      return false;
    }
    if (target === root) {
      return true;
    }
    if (typeof root.contains === "function") {
      return root.contains(target as Node);
    }
    let cur = (target as { parentNode?: unknown }).parentNode;
    while (cur && typeof cur === "object") {
      if (cur === root) {
        return true;
      }
      cur = (cur as { parentNode?: unknown }).parentNode;
    }
    return false;
  }

  private isNodeInsideStageFrame(target: unknown): boolean {
    return this.isNodeInside(this.stageFrameEl, target);
  }

  private isNodeInsideCard(target: unknown): boolean {
    return this.isNodeInside(this.cardEl, target);
  }

  private handleDlpOrClipboardShortcut(
    evt: KeyboardEvent,
    assumeInsideStageFrame = false,
  ): boolean {
    if (this.handledDlpKeyEvents.has(evt)) {
      return true;
    }

    const key = (evt.key ?? "").toLowerCase();
    const code = evt.code ?? "";
    const primaryMod = Boolean(evt.ctrlKey || evt.metaKey);
    const matchesKey = (logical: string, physical: string): boolean =>
      key === logical || code === physical;

    const blockAndMark = (): void => {
      evt.preventDefault?.();
      evt.stopImmediatePropagation?.();
      this.handledDlpKeyEvents.add(evt);
    };

    const insideStageFrame =
      assumeInsideStageFrame || this.isNodeInsideStageFrame(evt.target);
    const insideCard = insideStageFrame || this.isNodeInsideCard(evt.target);
    const blocked = classifyBlockedShortcut(evt, this.cardEl, true);

    if (blocked === "print") {
      blockAndMark();
      this.showDlpAlert("Printing is disabled for protected documents.");
      void this.closeActiveDocument({
        notifyRust: true,
        reason: "print_blocked",
      });
      return true;
    }

    if (blocked === "save") {
      blockAndMark();
      if (this.readOnly) {
        this.showDlpAlert("This document is open in read-only mode.");
      } else if (this.activeDocument && this.isWatermarkGatePassing()) {
        void this.handleSave(false);
      } else {
        this.showDlpAlert(
          "Use the Save or Save & Rotate Key buttons above to save your changes.",
        );
      }
      return true;
    }

    if (
      blocked === "devtools" ||
      blocked === "view_source" ||
      blocked === "context_menu"
    ) {
      blockAndMark();
      this.showDlpAlert("This shortcut is disabled for protected documents.");
      return true;
    }

    const isCopyShortcut =
      blocked === "clipboard_copy" ||
      (insideCard &&
        ((primaryMod && !evt.altKey && matchesKey("c", "KeyC")) ||
          (evt.ctrlKey &&
            !evt.metaKey &&
            !evt.altKey &&
            !evt.shiftKey &&
            (key === "insert" || code === "Insert"))));
    if (isCopyShortcut) {
      blockAndMark();
      if (this.readOnly) {
        this.showDlpAlert(
          "System clipboard access is disabled for protected documents.",
        );
      } else if (insideStageFrame) {
        this.showDlpAlert(
          "Copy is limited to this document; system clipboard access is disabled.",
        );
        void this.dispatchUnoCommand(".uno:Copy");
      } else {
        this.showDlpAlert(
          "System clipboard access is disabled for protected documents.",
        );
      }
      return true;
    }

    const isCutShortcut =
      blocked === "clipboard_cut" ||
      (insideCard &&
        ((primaryMod && !evt.altKey && matchesKey("x", "KeyX")) ||
          (evt.shiftKey &&
            !evt.ctrlKey &&
            !evt.metaKey &&
            !evt.altKey &&
            (key === "delete" || code === "Delete"))));
    if (isCutShortcut) {
      blockAndMark();
      if (this.readOnly) {
        this.showDlpAlert("This document is open in read-only mode.");
      } else if (insideStageFrame) {
        this.showDlpAlert(
          "Cut is limited to this document; system clipboard access is disabled.",
        );
        void this.dispatchUnoCommand(".uno:Cut");
      } else {
        this.showDlpAlert(
          "System clipboard access is disabled for protected documents.",
        );
      }
      return true;
    }

    const isPasteShortcut =
      insideCard &&
      ((primaryMod && !evt.altKey && matchesKey("v", "KeyV")) ||
        (evt.shiftKey &&
          !evt.ctrlKey &&
          !evt.metaKey &&
          !evt.altKey &&
          (key === "insert" || code === "Insert")));
    if (isPasteShortcut) {
      blockAndMark();
      if (this.readOnly) {
        this.showDlpAlert("This document is open in read-only mode.");
      } else if (insideStageFrame) {
        this.showDlpAlert(
          "Paste is limited to this document; system clipboard access is disabled.",
        );
        void this.dispatchUnoCommand(".uno:Paste");
      } else {
        this.showDlpAlert(
          "System clipboard access is disabled for protected documents.",
        );
      }
      return true;
    }

    return false;
  }

  private attachPrintAndUnloadGuards(): void {
    this.detachPrintAndUnloadGuards();
    if (typeof window === "undefined") {
      return;
    }

    const triggerPrintBlocked = (): void => {
      this.showDlpAlert("Printing is disabled for protected documents.");
      void this.closeActiveDocument({
        notifyRust: true,
        reason: "print_blocked",
      });
    };

    const isExternalEditableInput = (target: EventTarget | null): boolean => {
      if (
        !target ||
        typeof target !== "object" ||
        this.isNodeInsideCard(target)
      ) {
        return false;
      }
      const node = target as { tagName?: unknown; isContentEditable?: unknown };
      const tag =
        typeof node.tagName === "string" ? node.tagName.toUpperCase() : "";
      return (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        node.isContentEditable === true
      );
    };

    const onWindowKeyDown = (evt: KeyboardEvent): void => {
      if (!this.activeDocument && !this.loadingDocumentSessionId) {
        return;
      }
      const key = (evt.key ?? "").toLowerCase();
      const isPrintShortcut =
        Boolean(evt.ctrlKey || evt.metaKey) &&
        !evt.altKey &&
        (key === "p" || evt.code === "KeyP");
      if (!isPrintShortcut && isExternalEditableInput(evt.target)) {
        return;
      }
      const isActive = this.opts.isActivePane ? this.opts.isActivePane() : true;
      if (!this.isNodeInsideCard(evt.target) && !isActive) {
        return;
      }
      this.handleDlpOrClipboardShortcut(evt);
    };

    const onUnload = (): void => {
      this.purgeLocalOnly("window_unload");
    };

    const scheduleViewportResizeSync = (): void => {
      if (!this.activeDocument || !this.activeMetadata) {
        return;
      }
      if (
        this.canvasViewportEl.clientWidth <= 0 ||
        this.canvasViewportEl.clientHeight <= 0
      ) {
        return;
      }
      const runSync = (): void => {
        this.viewportResizeRafId = null;
        if (
          !this.activeDocument ||
          !this.activeMetadata ||
          !this.isWatermarkGatePassing()
        ) {
          return;
        }
        if (
          this.canvasViewportEl.clientWidth <= 0 ||
          this.canvasViewportEl.clientHeight <= 0
        ) {
          return;
        }
        const { backingWidth, backingHeight } = this.getEffectiveCanvasMetrics();
        if (
          this.tileCanvasEl.width === backingWidth &&
          this.tileCanvasEl.height === backingHeight
        ) {
          return;
        }
        this.updateScrollRanges();
        void this.renderVisibleTiles();
      };

      if (typeof requestAnimationFrame === "function") {
        if (this.viewportResizeRafId !== null) {
          return;
        }
        this.viewportResizeRafId = requestAnimationFrame(runSync);
      } else {
        runSync();
      }
    };

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver === "function") {
      resizeObserver = new ResizeObserver(() => {
        scheduleViewportResizeSync();
      });
      try {
        resizeObserver.observe(this.canvasViewportEl);
      } catch {
        resizeObserver = null;
      }
    }

    window.addEventListener("keydown", onWindowKeyDown, true);
    window.addEventListener("pagehide", onUnload);
    window.addEventListener("unload", onUnload);

    this.windowDlpKeyCleanup = () => {
      window.removeEventListener("keydown", onWindowKeyDown, true);
    };
    this.unloadCleanup = () => {
      window.removeEventListener("pagehide", onUnload);
      window.removeEventListener("unload", onUnload);
    };
    this.viewportResizeCleanup = () => {
      if (resizeObserver) {
        try {
          resizeObserver.disconnect();
        } catch {
          // Ignore ResizeObserver teardown errors.
        }
        resizeObserver = null;
      }
      if (
        this.viewportResizeRafId !== null &&
        typeof cancelAnimationFrame === "function"
      ) {
        cancelAnimationFrame(this.viewportResizeRafId);
      }
      this.viewportResizeRafId = null;
    };

    if (this.opts.printDlpCoordinator) {
      const lease = this.opts.printDlpCoordinator.acquirePrintGuard({
        onBeforePrint: triggerPrintBlocked,
      });
      this.printCleanup = () => {
        lease.release();
      };
      return;
    }

    const onBeforePrint = (evt: Event): void => {
      evt.preventDefault?.();
      evt.stopImmediatePropagation?.();
      triggerPrintBlocked();
    };

    // Override `window.print` while a LOK document is open (restored on detach)
    // so programmatic `window.print()` NEVER invokes native printing.
    const hadOwnPrint = Object.prototype.hasOwnProperty.call(window, "print");
    const originalPrintDescriptor = hadOwnPrint
      ? Object.getOwnPropertyDescriptor(window, "print")
      : undefined;
    const originalPrint = window.print;
    const blockedPrint = (): void => {
      triggerPrintBlocked();
    };
    let printOverrideMode: "none" | "assign" | "define" = "none";
    try {
      window.print = blockedPrint;
      if (window.print === blockedPrint) {
        printOverrideMode = "assign";
      }
    } catch {
      // Direct assignment may throw on frozen/non-writable prototypes.
    }
    if (printOverrideMode === "none") {
      try {
        Object.defineProperty(window, "print", {
          configurable: true,
          writable: true,
          value: blockedPrint,
        });
        if (window.print === blockedPrint) {
          printOverrideMode = "define";
        }
      } catch {
        // Non-configurable window.print; beforeprint + keydown + @media print still guard.
      }
    }

    window.addEventListener("beforeprint", onBeforePrint, true);

    this.printCleanup = () => {
      window.removeEventListener("beforeprint", onBeforePrint, true);
      try {
        if (printOverrideMode === "assign") {
          if (hadOwnPrint) {
            window.print = originalPrint;
          } else {
            delete (window as { print?: unknown }).print;
          }
        } else if (printOverrideMode === "define") {
          if (originalPrintDescriptor) {
            Object.defineProperty(window, "print", originalPrintDescriptor);
          } else {
            delete (window as { print?: unknown }).print;
          }
        }
      } catch {
        // Ignore non-configurable restore failures.
      }
    };
  }

  private detachPrintAndUnloadGuards(): void {
    if (this.windowDlpKeyCleanup) {
      this.windowDlpKeyCleanup();
      this.windowDlpKeyCleanup = null;
    }
    if (this.printCleanup) {
      this.printCleanup();
      this.printCleanup = null;
    }
    if (this.unloadCleanup) {
      this.unloadCleanup();
      this.unloadCleanup = null;
    }
    if (this.viewportResizeCleanup) {
      this.viewportResizeCleanup();
      this.viewportResizeCleanup = null;
    }
  }

  private scrubVisualBuffersAndStopTimers(reason: string): LokPurgeTelemetry {
    this.stopCaretBlinkTimer();
    this.inFlightTileKeys.clear();
    this.inFlightPreviewParts.clear();
    this.lastPaintedViewportKey = null;
    const tilePurge = this.tileCache.purgeAll();
    const previewPurge = this.previewCache.purgeAll();
    clearCanvas2d(this.tileCanvasEl);
    clearCanvas2d(this.overlayCanvasEl);
    this.ribbon.clearAllSlideThumbnails();
    return { tilePurge, previewPurge, reason };
  }

  private startCaretBlinkTimer(): void {
    this.stopCaretBlinkTimer();
    this.caretVisible = true;
    this.caretTimerId = setInterval(() => {
      if (!this.isWatermarkGatePassing()) {
        this.stopCaretBlinkTimer();
        return;
      }
      this.caretVisible = !this.caretVisible;
      this.paintOverlay();
    }, 530);
  }

  private stopCaretBlinkTimer(): void {
    if (this.caretTimerId !== null) {
      clearInterval(this.caretTimerId);
      this.caretTimerId = null;
    }
  }

  private getDevicePixelRatio(): number {
    if (typeof window !== "undefined" && Number.isFinite(window.devicePixelRatio)) {
      return window.devicePixelRatio;
    }
    return 1;
  }

  private getViewportCssSize(): { width: number; height: number } {
    const w =
      this.canvasViewportEl.clientWidth > 0
        ? this.canvasViewportEl.clientWidth
        : 960;
    const h =
      this.canvasViewportEl.clientHeight > 0
        ? this.canvasViewportEl.clientHeight
        : 640;
    return { width: w, height: h };
  }

  private getEffectiveCanvasMetrics(): EffectiveCanvasMetrics {
    const { width, height } = this.getViewportCssSize();
    return computeEffectiveCanvasMetrics(
      width,
      height,
      this.getDevicePixelRatio(),
    );
  }

  private getEffectiveDpr(): number {
    return this.getEffectiveCanvasMetrics().effectiveDpr;
  }

  private syncViewportCanvasDimensions(): void {
    const { backingWidth: targetW, backingHeight: targetH } =
      this.getEffectiveCanvasMetrics();
    if (this.tileCanvasEl.width !== targetW || this.tileCanvasEl.height !== targetH) {
      this.tileCanvasEl.width = targetW;
      this.tileCanvasEl.height = targetH;
    }
    if (
      this.overlayCanvasEl.width !== targetW ||
      this.overlayCanvasEl.height !== targetH
    ) {
      this.overlayCanvasEl.width = targetW;
      this.overlayCanvasEl.height = targetH;
    }
  }

  private getMaxScrollXCss(): number {
    if (!this.activeMetadata) return 0;
    const docW = twipsToCssPx(this.activeMetadata.width_twips, this.zoom);
    return Math.max(0, Math.ceil(docW - this.getViewportCssSize().width));
  }

  private getMaxScrollYCss(): number {
    if (!this.activeMetadata) return 0;
    const docH = twipsToCssPx(this.activeMetadata.height_twips, this.zoom);
    return Math.max(0, Math.ceil(docH - this.getViewportCssSize().height));
  }

  private updateScrollRanges(): void {
    const maxX = this.getMaxScrollXCss();
    const maxY = this.getMaxScrollYCss();
    this.scrollXCss = Math.min(maxX, Math.max(0, this.scrollXCss));
    this.scrollYCss = Math.min(maxY, Math.max(0, this.scrollYCss));
    this.hScrollEl.max = String(maxX);
    this.hScrollEl.value = String(Math.round(this.scrollXCss));
    this.vScrollEl.max = String(maxY);
    this.vScrollEl.value = String(Math.round(this.scrollYCss));
  }

  private updateWriterPageReadout(): void {
    if (!this.activeMetadata || this.activeMetadata.doc_type !== "text") {
      return;
    }
    const { currentPage, totalPages } = computeWriterPageIndicator(
      this.scrollYCss,
      this.activeMetadata.height_twips,
      this.zoom,
    );
    this.ribbon.setWriterPageIndicator(currentPage, totalPages);
  }

  private markDirty(): void {
    if (this.readOnly) {
      return;
    }
    if (!this.isDirty) {
      this.isDirty = true;
      this.updateDirtyBadge();
      if (this.activeDocument) {
        this.opts.onDirtyChanged?.(this.activeDocument.document_session_id, true);
      }
    }
    if (this.activeDocument) {
      this.opts.onContentEdited?.(this.activeDocument.document_session_id);
    }
  }

  private updateDirtyBadge(): void {
    if (this.readOnly) {
      this.dirtyBadgeEl.textContent = "Read-Only";
      this.dirtyBadgeEl.classList.remove("lok-dirty-pill-unsaved");
      this.dirtyBadgeEl.classList.add("lok-dirty-pill-readonly");
      this.dirtyBadgeEl.setAttribute("data-lok-readonly", "true");
      return;
    }
    this.dirtyBadgeEl.classList.remove("lok-dirty-pill-readonly");
    if (typeof this.dirtyBadgeEl.removeAttribute === "function") {
      this.dirtyBadgeEl.removeAttribute("data-lok-readonly");
    }
    this.dirtyBadgeEl.textContent = this.isDirty ? "Unsaved Changes" : "Saved";
    if (this.isDirty) {
      this.dirtyBadgeEl.classList.add("lok-dirty-pill-unsaved");
    } else {
      this.dirtyBadgeEl.classList.remove("lok-dirty-pill-unsaved");
    }
  }

  private setSaveControlsDisabled(disabled: boolean): void {
    const effectiveDisabled = disabled || this.readOnly;
    this.saveBtn.disabled = effectiveDisabled;
    this.saveRotateBtn.disabled = effectiveDisabled;
  }

  private showDlpAlert(message: string): void {
    this.dlpAlertEl.textContent = message;
    setHidden(this.dlpAlertEl, false);
  }
}
