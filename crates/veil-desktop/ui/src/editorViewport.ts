import { formatIpcError, type OpenDocumentSessionDto } from "./ipc.ts";
import type { DraftAutosaveStatusSnapshot } from "./draftAutosave.ts";
import {
  editorApplyEdit,
  editorCloseSession,
  editorHealth,
  editorOpenSession,
  type DocxDocument,
  type EditorBufferDto,
  type EditorCloseSessionRequest,
  type EditorCloseSessionResponseDto,
  type EditorEditOperation,
  type EditorHealthDto,
  type EditorOpenSessionRequest,
  type EditorApplyEditRequest,
  type PptxDocument,
  type XlsxDocument,
} from "./editorIpc.ts";
import {
  getDocumentWatermarkSpec,
  type GetDocumentWatermarkSpecRequest,
  type WatermarkSpecDto,
} from "./watermarkIpc.ts";
import {
  attachFailClosedGuard,
  attachWatermarkOverlay,
  type WatermarkController,
} from "./watermarkOverlay.ts";
import {
  defaultEditorSaveControls,
  editorIoCloseDocument,
  editorIoOpenDocument,
  EditorSaveControlsController,
  type EditorIoCloseRequest,
  type EditorIoCloseResponseDto,
  type EditorIoOpenRequest,
  type EditorIoOpenResponseDto,
  type EditorSaveControlsCallbacks,
  type EditorSaveControlsIpcDeps,
  type EditorSaveDocumentResponseDto,
} from "./editorSaveControls.ts";

import type { JitAuthActionOptions } from "./jitAuth.ts";
import type { PrintAndDlpCoordinator, DlpLeaseHandle } from "./viewerDlp.ts";

export interface EditorViewportControllerOptions {
  saveControls?: EditorSaveControlsController;
  printDlpCoordinator?: PrintAndDlpCoordinator | null;
  onPrintBlocked?: (documentSessionId: string | null) => void;
}

export interface EditorViewportSaveOptions {
  expectedSessionId?: string;
  onDocumentSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onDocumentClosed?: (
    documentSessionId: string,
    response?: EditorIoCloseResponseDto,
  ) => void;
  onDirtyChanged?: (documentSessionId: string, dirty: boolean) => void;
  onRequestCloseTab?: (documentSessionId: string) => void | Promise<void>;
  canRefreshWorkspaceKeys?: () => boolean;
  onRefreshWorkspaceKeys?: () => void;
  onConflictStateChanged?: (
    documentSessionId: string,
    inConflict: boolean,
  ) => void;
  onConflictSaveAsCopy?: (documentSessionId: string) => void | Promise<void>;
  onConflictReloadLatest?: (documentSessionId: string) => void | Promise<void>;
  onConflictRequestOverwrite?: (documentSessionId: string) => void;
  onSessionEnded?: (err: unknown) => void;
  runWithJitAuth?: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  saveIpc?: Partial<EditorSaveControlsIpcDeps>;
}

export interface EditorViewportIpcDeps {
  editorOpenSession: (request: EditorOpenSessionRequest) => Promise<EditorBufferDto>;
  editorIoOpenDocument: (
    request: EditorIoOpenRequest,
  ) => Promise<EditorIoOpenResponseDto>;
  editorIoCloseDocument: (
    request: EditorIoCloseRequest,
  ) => Promise<EditorIoCloseResponseDto>;
  editorHealth: () => Promise<EditorHealthDto>;
  editorApplyEdit: (request: EditorApplyEditRequest) => Promise<EditorBufferDto>;
  editorCloseSession: (
    request: EditorCloseSessionRequest,
  ) => Promise<EditorCloseSessionResponseDto>;
  getDocumentWatermarkSpec: (
    request: GetDocumentWatermarkSpecRequest,
  ) => Promise<WatermarkSpecDto>;
}

const DEFAULT_EDITOR_IPC: EditorViewportIpcDeps = {
  editorOpenSession,
  editorIoOpenDocument,
  editorIoCloseDocument,
  editorHealth,
  editorApplyEdit,
  editorCloseSession,
  getDocumentWatermarkSpec,
};

export interface OpenInEmbeddedEditorOptions {
  readOnly?: boolean;
  watermarkRequired?: boolean;
  isTamperLocked?: boolean;
  tamperReason?: string;
  onWatermarkSpecLoaded?: (spec: WatermarkSpecDto) => void;
  onWatermarkError?: (documentSessionId: string, errorMessage: string) => void;
  onWatermarkFailClosed?: (documentSessionId: string, reason: string) => void;
  onDirtyChanged?: (documentSessionId: string, dirty: boolean) => void;
  onContentEdited?: (documentSessionId: string) => void;
  ipc?: Partial<EditorViewportIpcDeps>;
}

interface EditorUiState {
  activeBuffer: EditorBufferDto | null;
  readOnly: boolean;
  pendingOpenDocumentId: string | null;
  watermarkBlockedDocId: string | null;
  hasOpenRustEditorSession: boolean;
  watermarkRequired: boolean;
  watermarkSpec: WatermarkSpecDto | null;
  watermarkError: string | null;
  watermarkTamperLocked: boolean;
  watermarkTamperReason: string | null;
  onWatermarkFailClosed: ((documentSessionId: string, reason: string) => void) | null;
  onDirtyChanged: ((documentSessionId: string, dirty: boolean) => void) | null;
  onContentEdited: ((documentSessionId: string) => void) | null;
  ipc: EditorViewportIpcDeps;
  health: EditorHealthDto | null;
  activeSheetIndex: number;
  activeSlideIndex: number;
  busy: boolean;
  notice: string | null;
  error: string | null;
}

const FAIL_CLOSED_BANNER_CLASS = "veil-watermark-fail-closed-banner";

function createEl<K extends keyof HTMLElementTagNameMap>(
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

function validateWatermarkSpecForEditor(
  spec: WatermarkSpecDto,
  expectedDocumentSessionId: string,
  requiredByDocument = false,
): string | null {
  const watermarkRequired = requiredByDocument || spec.watermark_required;
  if (spec.document_session_id !== expectedDocumentSessionId) {
    return "Watermark verification did not match this document. Display has been blocked.";
  }
  if (watermarkRequired && !spec.server_verified) {
    return "Required watermark could not be verified with the server. Display has been blocked.";
  }
  if (watermarkRequired && !Number.isFinite(spec.server_time_utc_ms)) {
    return "Required watermark timestamp is invalid. Display has been blocked.";
  }
  const claimExpiresMs = Date.parse(spec.claim_expires_at);
  if (watermarkRequired && !Number.isFinite(claimExpiresMs)) {
    return "Document access verification is invalid. Display has been blocked.";
  }
  if (
    Number.isFinite(spec.server_time_utc_ms) &&
    Number.isFinite(claimExpiresMs) &&
    spec.server_time_utc_ms >= claimExpiresMs
  ) {
    return "Document access has expired. Close and reopen the document to continue.";
  }
  return null;
}

function columnLetters(index: number): string {
  let n = index;
  let out = "";
  while (true) {
    out = String.fromCharCode(65 + (n % 26)) + out;
    if (n < 26) {
      break;
    }
    n = Math.floor(n / 26) - 1;
  }
  return out;
}

function formatHealthLabel(health: EditorHealthDto["health"]): string {
  switch (health) {
    case "healthy":
      return "Ready";
    case "recovering":
      return "Recovering";
    case "degraded":
      return "Degraded";
    case "starting":
      return "Starting";
    case "failed":
      return "Unavailable";
    case "stopped":
      return "Idle";
  }
}

/**
 * Per-tab instantiable embedded editor viewport controller (Story #150).
 * Owns its own isolated `EditorSaveControlsController`, live DOM control tracker,
 * watermark controller, and purge generation so multiple open document tabs never
 * clobber each other's unsaved edits, save status, or watermark overlays.
 */
export class EditorViewportController {
  private readonly saveControls: EditorSaveControlsController;
  private readonly printDlpCoordinator: PrintAndDlpCoordinator | null;
  private readonly onPrintBlocked: ((documentSessionId: string | null) => void) | null;
  private printDlpLease: DlpLeaseHandle | null = null;
  private readonly state: EditorUiState = {
    activeBuffer: null,
    readOnly: false,
    pendingOpenDocumentId: null,
    watermarkBlockedDocId: null,
    hasOpenRustEditorSession: false,
    watermarkRequired: true,
    watermarkSpec: null,
    watermarkError: null,
    watermarkTamperLocked: false,
    watermarkTamperReason: null,
    onWatermarkFailClosed: null,
    onDirtyChanged: null,
    onContentEdited: null,
    ipc: DEFAULT_EDITOR_IPC,
    health: null,
    activeSheetIndex: 0,
    activeSlideIndex: 0,
    busy: false,
    notice: null,
    error: null,
  };

  private liveInputElements: Array<HTMLInputElement | HTMLTextAreaElement> = [];
  private activeSurfaceEl: HTMLElement | null = null;
  private saveControlsHostEl: HTMLElement | null = null;
  private lastSaveBarContext: {
    parentBusy: boolean;
    onRender: () => void;
    saveOptions?: EditorViewportSaveOptions;
  } | null = null;
  private activeWatermarkController: WatermarkController | null = null;
  private purgeGeneration = 0;
  private openRequestSequence = 0;
  private lastSearchQuery = "";

  constructor(
    optionsOrSaveControls?:
      | EditorSaveControlsController
      | EditorViewportControllerOptions,
  ) {
    if (optionsOrSaveControls instanceof EditorSaveControlsController) {
      this.saveControls = optionsOrSaveControls;
      this.printDlpCoordinator = null;
      this.onPrintBlocked = null;
    } else {
      this.saveControls =
        optionsOrSaveControls?.saveControls ??
        new EditorSaveControlsController();
      this.printDlpCoordinator =
        optionsOrSaveControls?.printDlpCoordinator ?? null;
      this.onPrintBlocked = optionsOrSaveControls?.onPrintBlocked ?? null;
    }
  }

  /**
   * Synchronizes `virtual_path` and `original_filename` on the active editor buffer
   * after the document (or an ancestor folder) is renamed or moved so inner headers
   * and save controls never display stale paths.
   */
  public syncActiveVirtualPath(
    virtualPath: string,
    originalFilename?: string,
  ): boolean {
    if (!this.state.activeBuffer) {
      return false;
    }
    const nextFilename =
      originalFilename ??
      virtualPath.split("/").filter(Boolean).pop() ??
      this.state.activeBuffer.original_filename;
    this.state.activeBuffer = {
      ...this.state.activeBuffer,
      virtual_path: virtualPath,
      original_filename: nextFilename,
    };
    return true;
  }

  private acquirePrintGuardLease(onRender?: () => void): void {
    this.releasePrintGuardLease();
    if (!this.printDlpCoordinator) {
      return;
    }
    this.printDlpLease = this.printDlpCoordinator.acquirePrintGuard({
      onBeforePrint: () => {
        const activeDocId =
          this.state.activeBuffer?.document_session_id ??
          this.state.pendingOpenDocumentId ??
          this.state.watermarkBlockedDocId;
        this.wipeForPurge("print_blocked");
        this.onPrintBlocked?.(activeDocId);
        onRender?.();
      },
    });
  }

  private releasePrintGuardLease(): void {
    this.printDlpLease?.release();
    this.printDlpLease = null;
  }

  hasActivePrintLease(): boolean {
    return this.printDlpLease !== null;
  }

  isReadOnly(): boolean {
    return this.state.readOnly;
  }

  getSaveControls(): EditorSaveControlsController {
    return this.saveControls;
  }

  setOnDirtyChanged(
    cb: ((documentSessionId: string, dirty: boolean) => void) | null,
  ): void {
    this.state.onDirtyChanged = cb;
  }

  setOnContentEdited(cb: ((documentSessionId: string) => void) | null): void {
    this.state.onContentEdited = cb;
  }

  setDraftStatus(
    snapshot: DraftAutosaveStatusSnapshot | null,
    onRender?: () => void,
  ): void {
    this.saveControls.setDraftStatus(snapshot);
    if (
      this.saveControlsHostEl &&
      this.lastSaveBarContext &&
      this.state.activeBuffer
    ) {
      this.renderSaveControlsIntoHost();
      return;
    }
    onRender?.();
  }

  clearStaleKeyError(): void {
    this.saveControls.clearStaleKeyError(() => {
      if (
        this.saveControlsHostEl &&
        this.lastSaveBarContext &&
        this.state.activeBuffer
      ) {
        this.renderSaveControlsIntoHost();
      }
    });
  }

  private clearSaveControlsHost(): void {
    this.saveControlsHostEl?.replaceChildren();
    this.saveControlsHostEl = null;
    this.lastSaveBarContext = null;
  }

  private renderSaveControlsIntoHost(): void {
    const host = this.saveControlsHostEl;
    const ctx = this.lastSaveBarContext;
    const buffer = this.state.activeBuffer;
    if (this.state.readOnly || !host || !ctx || !buffer) {
      return;
    }
    const disabled =
      ctx.parentBusy || this.state.busy || this.saveControls.isBusy();
    const { onRender, saveOptions } = ctx;
    host.replaceChildren(
      this.saveControls.renderBar(buffer, disabled, {
        ...this.buildSaveControlsCallbacks(buffer, onRender, saveOptions, false),
        canRefreshWorkspaceKeys: saveOptions?.canRefreshWorkspaceKeys,
        onRefreshWorkspaceKeys: saveOptions?.onRefreshWorkspaceKeys,
      }),
    );
  }

  private buildSaveControlsCallbacks(
    buffer: EditorBufferDto,
    onRender: () => void,
    saveOptions?: EditorViewportSaveOptions,
    showCloseButton?: boolean,
  ): EditorSaveControlsCallbacks {
    return {
      expectedSessionId: saveOptions?.expectedSessionId,
      documentLabel: buffer.original_filename,
      ...(showCloseButton !== undefined ? { showCloseButton } : {}),
      onRender,
      runWithJitAuth: saveOptions?.runWithJitAuth,
      ipc: saveOptions?.saveIpc,
      onSaved: (res) => {
        if (
          this.state.activeBuffer &&
          this.state.activeBuffer.document_session_id ===
            res.document_session_id
        ) {
          this.state.activeBuffer = {
            ...this.state.activeBuffer,
            dirty: false,
            modified_at: res.modified_at,
            plaintext_bytes: res.plaintext_bytes,
            plaintext_sha256: res.plaintext_sha256,
          };
        }
        this.state.onDirtyChanged?.(res.document_session_id, false);
        saveOptions?.onDirtyChanged?.(res.document_session_id, false);
        saveOptions?.onDocumentSaved?.(res);
      },
      onBeforeClose: () => {
        this.wipeForPurge("editor_io_close");
      },
      onClosed: (docId, res) => {
        if (
          this.state.activeBuffer?.document_session_id === docId ||
          this.state.watermarkBlockedDocId === docId
        ) {
          this.wipeForPurge("editor_io_close");
        }
        saveOptions?.onDocumentClosed?.(docId, res);
      },
      onRequestCloseTab: saveOptions?.onRequestCloseTab,
      canRefreshWorkspaceKeys: saveOptions?.canRefreshWorkspaceKeys,
      onRefreshWorkspaceKeys: saveOptions?.onRefreshWorkspaceKeys,
      onConflictStateChanged: saveOptions?.onConflictStateChanged,
      onConflictSaveAsCopy: saveOptions?.onConflictSaveAsCopy,
      onConflictReloadLatest: saveOptions?.onConflictReloadLatest,
      onConflictRequestOverwrite: saveOptions?.onConflictRequestOverwrite,
      onSessionEnded: saveOptions?.onSessionEnded,
    };
  }

  private rerenderSaveControlsIfMounted(onRender?: () => void): void {
    if (
      this.saveControlsHostEl &&
      this.lastSaveBarContext &&
      this.state.activeBuffer
    ) {
      this.renderSaveControlsIntoHost();
      return;
    }
    onRender?.();
  }

  hasConflict(): boolean {
    return this.saveControls.hasConflict();
  }

  setConflictState(message?: string, onRender?: () => void): void {
    this.saveControls.setConflictState(message, () => {
      this.rerenderSaveControlsIfMounted(onRender);
    });
  }

  setConflictActionBusy(busy: boolean, onRender?: () => void): void {
    this.saveControls.setConflictActionBusy(busy, () => {
      this.rerenderSaveControlsIfMounted(onRender);
      this.syncBodyControlsDisabled();
    });
  }

  private syncBodyControlsDisabled(): void {
    const bodyDisabled =
      Boolean(this.lastSaveBarContext?.parentBusy) ||
      this.state.busy ||
      this.saveControls.isBusy() ||
      this.state.watermarkTamperLocked ||
      this.state.watermarkBlockedDocId !== null ||
      this.state.watermarkError !== null;
    for (const input of this.liveInputElements) {
      input.disabled = bodyDisabled;
    }
    const disableInteractiveDescendants = (root: HTMLElement | null): void => {
      if (!root) {
        return;
      }
      const children = Array.from(root.children ?? []) as HTMLElement[];
      for (const child of children) {
        if (child === this.saveControlsHostEl) {
          continue;
        }
        const tag = (child.tagName ?? "").toUpperCase();
        if (
          tag === "BUTTON" ||
          tag === "INPUT" ||
          tag === "TEXTAREA" ||
          tag === "SELECT"
        ) {
          (
            child as
              | HTMLButtonElement
              | HTMLInputElement
              | HTMLTextAreaElement
              | HTMLSelectElement
          ).disabled = bodyDisabled;
        }
        disableInteractiveDescendants(child);
      }
    };
    disableInteractiveDescendants(this.activeSurfaceEl);
  }

  setConflictError(
    message: string | null,
    requiresKeyRefresh = false,
    onRender?: () => void,
  ): void {
    this.saveControls.setConflictError(message, requiresKeyRefresh, () => {
      this.rerenderSaveControlsIfMounted(onRender);
    });
  }

  clearConflict(notice?: string | null, onRender?: () => void): void {
    this.saveControls.clearConflict(notice, () => {
      this.rerenderSaveControlsIfMounted(onRender);
      this.syncBodyControlsDisabled();
    });
  }

  isBusy(): boolean {
    return this.state.busy || this.saveControls.isBusy();
  }

  isDirty(): boolean {
    return Boolean(this.state.activeBuffer?.dirty);
  }

  getActiveBuffer(): EditorBufferDto | null {
    return this.state.activeBuffer;
  }

  private applyExternalBuffer(
    buffer: EditorBufferDto,
    onRender: () => void,
    options: {
      dirty: boolean;
      notice: string | null;
      clearConflictAndDraft: boolean;
      watermarkSpec?: WatermarkSpecDto;
    },
  ): boolean {
    if (this.state.watermarkTamperLocked) {
      return false;
    }
    const nextBuffer: EditorBufferDto = {
      ...buffer,
      dirty: options.dirty,
    };
    if (options.watermarkSpec) {
      const effectiveWatermarkRequired =
        this.state.watermarkRequired ||
        options.watermarkSpec.watermark_required;
      const violation = validateWatermarkSpecForEditor(
        options.watermarkSpec,
        nextBuffer.document_session_id,
        effectiveWatermarkRequired,
      );
      if (violation) {
        this.state.watermarkRequired = effectiveWatermarkRequired;
        this.state.watermarkBlockedDocId = nextBuffer.document_session_id;
        this.lockViewportFailClosed(nextBuffer.document_session_id, violation);
        onRender();
        return false;
      }
      if (
        this.state.watermarkSpec &&
        this.state.watermarkSpec.document_session_id !==
          nextBuffer.document_session_id
      ) {
        this.destroyWatermark(false);
        if (this.state.watermarkTamperLocked) {
          onRender();
          return false;
        }
      }
      this.state.watermarkRequired = options.watermarkSpec.watermark_required;
      this.state.watermarkSpec = options.watermarkSpec;
      this.state.watermarkError = null;
      this.state.watermarkBlockedDocId = null;
    } else {
      const specMismatched =
        this.state.watermarkSpec !== null &&
        this.state.watermarkSpec.document_session_id !==
          nextBuffer.document_session_id;
      const blockedDocMismatched =
        this.state.watermarkBlockedDocId !== null &&
        this.state.watermarkBlockedDocId !== nextBuffer.document_session_id;
      if (specMismatched || blockedDocMismatched) {
        this.destroyWatermark(false);
        if (this.state.watermarkTamperLocked) {
          onRender();
          return false;
        }
        this.state.watermarkSpec = null;
        this.state.watermarkError = null;
        this.state.watermarkBlockedDocId = null;
      }
      if (this.state.watermarkRequired && !this.state.watermarkSpec) {
        this.state.watermarkBlockedDocId = nextBuffer.document_session_id;
        this.lockViewportFailClosed(
          nextBuffer.document_session_id,
          "Required watermark could not be verified with the server. Display has been blocked.",
        );
        onRender();
        return false;
      }
    }
    this.state.activeBuffer = nextBuffer;
    this.state.health = nextBuffer.runtime;
    this.state.hasOpenRustEditorSession = true;
    this.state.error = null;
    this.state.notice = options.notice;
    if (nextBuffer.content.format === "xlsx") {
      this.state.activeSheetIndex = Math.min(
        this.state.activeSheetIndex,
        Math.max(nextBuffer.content.sheets.length - 1, 0),
      );
    } else {
      this.state.activeSheetIndex = 0;
    }
    if (nextBuffer.content.format === "pptx") {
      this.state.activeSlideIndex = Math.min(
        this.state.activeSlideIndex,
        Math.max(nextBuffer.content.slides.length - 1, 0),
      );
    } else {
      this.state.activeSlideIndex = 0;
    }
    this.saveControls.syncDocument(nextBuffer.document_session_id);
    if (options.clearConflictAndDraft) {
      this.saveControls.clearConflict(options.notice);
      this.saveControls.clearStaleKeyError();
      this.saveControls.setDraftStatus(null);
    }
    this.state.onDirtyChanged?.(nextBuffer.document_session_id, options.dirty);
    onRender();
    return true;
  }

  applyRecoveredBuffer(
    buffer: EditorBufferDto,
    onRender: () => void,
    options?: { watermarkSpec?: WatermarkSpecDto },
  ): boolean {
    return this.applyExternalBuffer(buffer, onRender, {
      dirty: true,
      notice:
        "Local draft restored. Review your changes and click Save when ready.",
      clearConflictAndDraft: false,
      watermarkSpec: options?.watermarkSpec,
    });
  }

  applyReloadedBuffer(
    buffer: EditorBufferDto,
    onRender: () => void,
    options?: { watermarkSpec?: WatermarkSpecDto },
  ): boolean {
    return this.applyExternalBuffer(buffer, onRender, {
      dirty: false,
      notice: "Reloaded latest saved version.",
      clearConflictAndDraft: true,
      watermarkSpec: options?.watermarkSpec,
    });
  }

  applyOverwriteSuccess(
    res: EditorSaveDocumentResponseDto,
    onRender: () => void,
  ): void {
    if (
      this.state.activeBuffer &&
      this.state.activeBuffer.document_session_id === res.document_session_id
    ) {
      this.state.activeBuffer = {
        ...this.state.activeBuffer,
        dirty: false,
        modified_at: res.modified_at,
        plaintext_bytes: res.plaintext_bytes,
        plaintext_sha256: res.plaintext_sha256,
      };
    }
    this.state.error = null;
    this.state.notice = null;
    this.saveControls.applyOverwriteSuccess(res);
    this.state.onDirtyChanged?.(res.document_session_id, false);
    onRender();
  }

  async openRecoveredBuffer(
    opened: {
      document: OpenDocumentSessionDto;
      buffer: EditorBufferDto;
      watermark_spec?: WatermarkSpecDto;
    },
    onRender: () => void,
    options?: OpenInEmbeddedEditorOptions,
  ): Promise<boolean> {
    this.purgeGeneration += 1;
    this.openRequestSequence += 1;
    const generation = this.purgeGeneration;
    const openSeq = this.openRequestSequence;
    const ipc: EditorViewportIpcDeps = {
      ...DEFAULT_EDITOR_IPC,
      ...options?.ipc,
    };
    const docId = opened.document.document_session_id;

    this.saveControls.wipe();
    this.clearSaveControlsHost();
    this.destroyWatermark(true);
    this.wipeTrackedDomControls();
    this.state.activeBuffer = null;
    this.state.ipc = ipc;
    this.state.pendingOpenDocumentId = docId;
    this.state.hasOpenRustEditorSession = true;
    this.state.watermarkRequired =
      options?.watermarkRequired ?? opened.document.watermark_required;
    this.state.onWatermarkFailClosed = options?.onWatermarkFailClosed ?? null;
    if (options?.onDirtyChanged) {
      this.state.onDirtyChanged = options.onDirtyChanged;
    }
    if (options?.onContentEdited) {
      this.state.onContentEdited = options.onContentEdited;
    }
    this.state.error = null;
    this.state.notice = null;
    this.state.busy = true;

    try {
      let spec: WatermarkSpecDto;
      if (opened.watermark_spec != null) {
        spec = opened.watermark_spec;
      } else {
        spec = await ipc.getDocumentWatermarkSpec({
          document_session_id: docId,
          force_refresh: false,
        });
      }
      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== docId
      ) {
        return false;
      }
      const requiredByDocument =
        opened.document.watermark_required || this.state.watermarkRequired;
      const specViolation = validateWatermarkSpecForEditor(
        spec,
        docId,
        requiredByDocument,
      );
      if (specViolation) {
        this.state.watermarkSpec = spec;
        this.state.watermarkRequired =
          requiredByDocument || spec.watermark_required;
        this.state.watermarkTamperLocked = true;
        this.state.watermarkTamperReason = specViolation;
        this.state.watermarkBlockedDocId = docId;
        this.state.error = specViolation;
        options?.onWatermarkFailClosed?.(docId, specViolation);
        return false;
      }
      this.state.watermarkSpec = spec;
      this.state.watermarkRequired =
        requiredByDocument || spec.watermark_required;
      this.state.watermarkError = null;
      this.state.watermarkBlockedDocId = null;
      this.state.readOnly = opened.document.access_mode !== "editable";
      this.state.activeBuffer = {
        ...opened.buffer,
        dirty: !this.state.readOnly,
      };
      this.acquirePrintGuardLease(onRender);
      this.saveControls.syncDocument(docId);
      this.state.health = opened.buffer.runtime;
      this.state.activeSheetIndex = 0;
      this.state.activeSlideIndex = 0;
      this.state.notice = this.state.readOnly
        ? `Opened "${opened.buffer.original_filename}" in read-only mode.`
        : "Local draft restored. Review your changes and click Save when ready.";
      this.state.onDirtyChanged?.(docId, !this.state.readOnly);
      options?.onWatermarkSpecLoaded?.(spec);
      return true;
    } catch (wmErr) {
      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== docId
      ) {
        return false;
      }
      const message = formatIpcError(wmErr);
      this.state.watermarkSpec = null;
      this.state.watermarkError = message;
      this.state.watermarkBlockedDocId = docId;
      this.state.error = `Watermark verification failed: ${message}`;
      options?.onWatermarkError?.(docId, message);
      return false;
    } finally {
      if (
        generation === this.purgeGeneration &&
        openSeq === this.openRequestSequence
      ) {
        this.state.pendingOpenDocumentId = null;
        this.state.busy = false;
        onRender();
      }
    }
  }

  getStatusSummary(): string {
    const buf = this.state.activeBuffer;
    if (!buf) {
      return "Ready";
    }
    switch (buf.content.format) {
      case "txt":
      case "markdown": {
        const trimmed = buf.content.text.trim();
        const words = trimmed ? trimmed.split(/\s+/).length : 0;
        return `${words} words · Rev ${buf.revision}`;
      }
      case "docx":
        return `${buf.content.paragraphs.length} paragraphs · Rev ${buf.revision}`;
      case "xlsx": {
        const sheet = buf.content.sheets[this.state.activeSheetIndex];
        return `${sheet?.name ?? "Sheet 1"} · ${buf.content.sheets.length} sheet${buf.content.sheets.length === 1 ? "" : "s"}`;
      }
      case "pptx":
        return `Slide ${Math.min(this.state.activeSlideIndex + 1, Math.max(buf.content.slides.length, 1))} / ${Math.max(buf.content.slides.length, 1)}`;
    }
  }

  findInDocument(query: string, focusMatch = false): number {
    this.lastSearchQuery = query.trim();
    if (!this.lastSearchQuery) {
      return 0;
    }
    const needle = this.lastSearchQuery.toLowerCase();
    let matches = 0;
    let firstMatch: HTMLInputElement | HTMLTextAreaElement | null = null;
    for (const control of this.liveInputElements) {
      const hay = control.value.toLowerCase();
      if (hay.includes(needle)) {
        matches += 1;
        if (!firstMatch) {
          firstMatch = control;
        }
      }
    }
    if (focusMatch && firstMatch && typeof firstMatch.focus === "function") {
      firstMatch.focus();
    }
    return matches;
  }

  refreshWatermark(): void {
    this.activeWatermarkController?.refresh();
  }

  private trackLiveControl<T extends HTMLInputElement | HTMLTextAreaElement>(
    control: T,
  ): T {
    this.liveInputElements.push(control);
    return control;
  }

  private scrubLiveControlsOnly(): void {
    for (const control of this.liveInputElements) {
      control.value = "";
      control.disabled = true;
    }
    this.liveInputElements = [];
  }

  private scrubEditorSurfacePreservingFailClosedBanner(): void {
    this.scrubLiveControlsOnly();
    if (!this.activeSurfaceEl) {
      return;
    }
    for (const child of Array.from(this.activeSurfaceEl.children)) {
      if (!child.classList.contains(FAIL_CLOSED_BANNER_CLASS)) {
        this.activeSurfaceEl.removeChild(child);
      }
    }
  }

  private wipeTrackedDomControls(): void {
    this.scrubLiveControlsOnly();
    if (this.activeSurfaceEl) {
      this.activeSurfaceEl.replaceChildren();
      this.activeSurfaceEl = null;
    }
  }

  private handleRuntimeWatermarkFailClosed(
    documentSessionId: string,
    reason: string,
  ): void {
    const matchesDocument =
      this.state.activeBuffer?.document_session_id === documentSessionId ||
      this.state.pendingOpenDocumentId === documentSessionId ||
      this.state.watermarkBlockedDocId === documentSessionId;
    if (!matchesDocument) {
      return;
    }
    this.purgeGeneration += 1;
    this.openRequestSequence += 1;
    const wasAlreadyLocked = this.state.watermarkTamperLocked;
    this.state.pendingOpenDocumentId = null;
    this.state.busy = false;
    this.state.watermarkTamperLocked = true;
    this.state.watermarkTamperReason = reason;
    this.state.watermarkBlockedDocId = documentSessionId;
    this.state.activeBuffer = null;
    this.state.error = reason;
    if (
      this.activeWatermarkController &&
      !this.activeWatermarkController.isFailClosed()
    ) {
      this.destroyWatermark(false);
    }
    this.releasePrintGuardLease();
    this.saveControls.wipe();
    this.clearSaveControlsHost();
    this.scrubEditorSurfacePreservingFailClosedBanner();
    this.state.onDirtyChanged?.(documentSessionId, false);
    if (!wasAlreadyLocked) {
      this.state.onWatermarkFailClosed?.(documentSessionId, reason);
    }
  }

  destroyWatermark(clearMetadata = false): void {
    if (this.activeWatermarkController) {
      const controller = this.activeWatermarkController;
      this.activeWatermarkController = null;
      if (
        !clearMetadata &&
        this.state.watermarkSpec !== null &&
        controller.isFailClosed()
      ) {
        this.state.watermarkTamperLocked = true;
        const reason = controller.getFailClosedReason();
        if (reason) {
          this.state.watermarkTamperReason = reason;
        }
        const docId =
          this.state.activeBuffer?.document_session_id ??
          this.state.watermarkBlockedDocId;
        if (docId) {
          this.state.watermarkBlockedDocId = docId;
        }
        this.state.activeBuffer = null;
      }
      controller.destroy();
    }
    if (clearMetadata) {
      this.state.watermarkBlockedDocId = null;
      this.state.watermarkRequired = true;
      this.state.watermarkSpec = null;
      this.state.watermarkError = null;
      this.state.watermarkTamperLocked = false;
      this.state.watermarkTamperReason = null;
      this.state.onWatermarkFailClosed = null;
    }
  }

  wipeForPurge(reason?: string): void {
    const prevDocId =
      this.state.activeBuffer?.document_session_id ??
      this.state.pendingOpenDocumentId ??
      this.state.watermarkBlockedDocId;
    this.purgeGeneration += 1;
    this.openRequestSequence += 1;
    this.releasePrintGuardLease();
    this.saveControls.wipe();
    this.clearSaveControlsHost();
    this.destroyWatermark(true);
    this.wipeTrackedDomControls();
    this.state.activeBuffer = null;
    this.state.readOnly = false;
    this.state.pendingOpenDocumentId = null;
    this.state.hasOpenRustEditorSession = false;
    this.state.ipc = DEFAULT_EDITOR_IPC;
    this.state.activeSheetIndex = 0;
    this.state.activeSlideIndex = 0;
    this.state.busy = false;
    this.state.error = null;
    this.state.notice = reason
      ? "Document closed and cleared from memory."
      : null;
    if (this.state.health) {
      this.state.health = {
        ...this.state.health,
        health: "stopped",
        bound_endpoint: undefined,
        pid: undefined,
        active_editor_sessions: 0,
        last_teardown_reason: reason,
      };
    }
    if (prevDocId) {
      this.state.onDirtyChanged?.(prevDocId, false);
    }
  }

  getActiveDocumentId(): string | null {
    return this.state.activeBuffer?.document_session_id ?? null;
  }

  getPendingDocumentId(): string | null {
    return this.state.pendingOpenDocumentId;
  }

  getBlockedDocumentId(): string | null {
    return this.state.watermarkBlockedDocId;
  }

  getActiveSurfaceElement(): HTMLElement | null {
    return this.activeSurfaceEl;
  }

  getActiveWatermarkController(): WatermarkController | null {
    return this.activeWatermarkController;
  }

  syncWatermarkSpec(documentSessionId: string, spec: WatermarkSpecDto): void {
    const activeDocId =
      this.state.activeBuffer?.document_session_id ??
      this.state.watermarkBlockedDocId;
    if (activeDocId !== documentSessionId || this.state.watermarkTamperLocked) {
      return;
    }
    if (spec.document_session_id !== documentSessionId) {
      this.lockViewportFailClosed(
        documentSessionId,
        "Watermark verification did not match this document. Display has been blocked.",
      );
      return;
    }
    const violation = validateWatermarkSpecForEditor(
      spec,
      documentSessionId,
      this.state.watermarkRequired,
    );
    if (violation) {
      this.state.watermarkSpec = spec;
      this.state.watermarkRequired =
        this.state.watermarkRequired || spec.watermark_required;
      this.lockViewportFailClosed(documentSessionId, violation);
      return;
    }
    if (this.state.activeBuffer === null) {
      this.destroyWatermark(true);
      this.state.error = null;
      return;
    }
    this.state.watermarkSpec = spec;
    this.state.watermarkRequired =
      this.state.watermarkRequired || spec.watermark_required;
    this.state.watermarkError = null;
    if (
      this.activeWatermarkController &&
      !this.activeWatermarkController.isFailClosed()
    ) {
      this.activeWatermarkController.updateSpec(spec);
    }
  }

  syncWatermarkError(documentSessionId: string, errorMessage: string): void {
    const matchesDocument =
      this.state.activeBuffer?.document_session_id === documentSessionId ||
      this.state.pendingOpenDocumentId === documentSessionId ||
      this.state.watermarkBlockedDocId === documentSessionId;
    if (!matchesDocument) {
      return;
    }
    this.purgeGeneration += 1;
    this.openRequestSequence += 1;
    this.state.pendingOpenDocumentId = null;
    this.state.busy = false;
    this.state.watermarkSpec = null;
    this.state.watermarkError = errorMessage;
    this.state.watermarkBlockedDocId = documentSessionId;
    this.state.activeBuffer = null;
    this.state.error = errorMessage;
    this.destroyWatermark(false);
    this.saveControls.wipe();
    this.clearSaveControlsHost();
    this.scrubEditorSurfacePreservingFailClosedBanner();
  }

  lockViewportFailClosed(documentSessionId: string, reason: string): void {
    this.handleRuntimeWatermarkFailClosed(documentSessionId, reason);
  }

  mountWatermark(): WatermarkController | null {
    this.destroyWatermark(false);
    if (!this.activeSurfaceEl) {
      return null;
    }
    const docId =
      this.state.activeBuffer?.document_session_id ??
      this.state.watermarkBlockedDocId;
    if (!docId) {
      return null;
    }

    const surface = this.activeSurfaceEl;
    const spec = this.state.watermarkSpec;
    const matchingSpec =
      spec !== null && spec.document_session_id === docId ? spec : null;

    if (this.state.watermarkTamperLocked) {
      const reason =
        this.state.watermarkTamperReason ??
        "Document display was locked for security. Close and reopen the document to continue.";
      this.scrubEditorSurfacePreservingFailClosedBanner();
      this.activeWatermarkController = matchingSpec
        ? attachWatermarkOverlay(surface, matchingSpec, {
            initialFailClosedReason: reason,
          })
        : attachFailClosedGuard(surface, reason);
      return this.activeWatermarkController;
    }

    if (this.state.watermarkError !== null) {
      this.scrubEditorSurfacePreservingFailClosedBanner();
      this.activeWatermarkController = attachFailClosedGuard(
        surface,
        this.state.watermarkError,
        "Document Blocked — Watermark Verification Failed",
      );
      return this.activeWatermarkController;
    }

    if (spec) {
      const specViolation = validateWatermarkSpecForEditor(
        spec,
        docId,
        this.state.watermarkRequired,
      );
      if (specViolation) {
        this.purgeGeneration += 1;
        this.state.pendingOpenDocumentId = null;
        this.state.busy = false;
        this.state.watermarkTamperLocked = true;
        this.state.watermarkTamperReason = specViolation;
        this.state.watermarkBlockedDocId = docId;
        this.state.activeBuffer = null;
        this.state.error = specViolation;
        this.scrubEditorSurfacePreservingFailClosedBanner();
        this.activeWatermarkController = matchingSpec
          ? attachWatermarkOverlay(surface, matchingSpec, {
              initialFailClosedReason: specViolation,
            })
          : attachFailClosedGuard(
              surface,
              specViolation,
              "Document Blocked — Watermark Mismatch",
            );
        return this.activeWatermarkController;
      }

      const controller = attachWatermarkOverlay(surface, spec, {
        onFailClosed: (reason) =>
          this.handleRuntimeWatermarkFailClosed(docId, reason),
      });
      this.activeWatermarkController = controller;
      if (controller.isFailClosed()) {
        const reason =
          controller.getFailClosedReason() ??
          "Unable to initialize the security watermark. Editing has been blocked.";
        this.handleRuntimeWatermarkFailClosed(docId, reason);
      }
      return controller;
    }

    if (this.state.watermarkRequired) {
      this.scrubEditorSurfacePreservingFailClosedBanner();
      this.activeWatermarkController = attachFailClosedGuard(
        surface,
        "This document requires a verified watermark before it can be displayed.",
        "Verifying Document Watermark…",
      );
      return this.activeWatermarkController;
    }

    return null;
  }

  async refreshHealth(onRender: () => void): Promise<void> {
    if (this.state.busy || this.saveControls.isBusy()) {
      return;
    }
    const generation = this.purgeGeneration;
    this.state.busy = true;
    onRender();
    try {
      const health = await this.state.ipc.editorHealth();
      if (generation !== this.purgeGeneration) {
        return;
      }
      this.state.health = health;
      this.state.error = null;
    } catch (err) {
      if (generation !== this.purgeGeneration) {
        return;
      }
      this.state.error = formatIpcError(err);
    } finally {
      if (generation === this.purgeGeneration) {
        this.state.busy = false;
        onRender();
      }
    }
  }

  async openInEmbeddedEditor(
    documentSessionId: string,
    expectedSessionId: string | undefined,
    onRender: () => void,
    options?: OpenInEmbeddedEditorOptions,
  ): Promise<void> {
    this.purgeGeneration += 1;
    this.openRequestSequence += 1;
    const generation = this.purgeGeneration;
    const openSeq = this.openRequestSequence;
    const ipc: EditorViewportIpcDeps = {
      ...DEFAULT_EDITOR_IPC,
      ...options?.ipc,
    };

    this.saveControls.wipe();
    this.clearSaveControlsHost();
    this.destroyWatermark(true);
    this.wipeTrackedDomControls();
    this.state.activeBuffer = null;
    this.state.hasOpenRustEditorSession = false;
    this.state.ipc = ipc;
    this.state.watermarkRequired = options?.watermarkRequired ?? true;
    this.state.onWatermarkFailClosed = options?.onWatermarkFailClosed ?? null;
    if (options?.onDirtyChanged) {
      this.state.onDirtyChanged = options.onDirtyChanged;
    }
    if (options?.onContentEdited) {
      this.state.onContentEdited = options.onContentEdited;
    }
    this.state.error = null;
    this.state.notice = null;

    if (options?.isTamperLocked) {
      const reason =
        options.tamperReason ??
        "Document display was locked for security. Close and reopen the document to continue.";
      this.state.watermarkTamperLocked = true;
      this.state.watermarkTamperReason = reason;
      this.state.watermarkBlockedDocId = documentSessionId;
      this.state.error = reason;
      this.state.pendingOpenDocumentId = null;
      this.state.busy = false;
      onRender();
      return;
    }

    this.state.pendingOpenDocumentId = documentSessionId;
    this.state.busy = true;
    onRender();
    try {
      let spec: WatermarkSpecDto;
      try {
        spec = await ipc.getDocumentWatermarkSpec({
          document_session_id: documentSessionId,
          force_refresh: false,
        });
      } catch (wmErr) {
        if (
          generation !== this.purgeGeneration ||
          openSeq !== this.openRequestSequence ||
          this.state.pendingOpenDocumentId !== documentSessionId
        ) {
          return;
        }
        const message = formatIpcError(wmErr);
        this.state.watermarkSpec = null;
        this.state.watermarkError = message;
        this.state.watermarkBlockedDocId = documentSessionId;
        this.state.error = `Watermark verification failed: ${message}`;
        options?.onWatermarkError?.(documentSessionId, message);
        return;
      }

      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== documentSessionId
      ) {
        return;
      }

      if (spec.document_session_id !== documentSessionId) {
        const mismatchReason =
          "Watermark verification did not match this document. Display has been blocked.";
        this.state.watermarkSpec = null;
        this.state.watermarkError = mismatchReason;
        this.state.watermarkBlockedDocId = documentSessionId;
        this.state.error = mismatchReason;
        options?.onWatermarkError?.(documentSessionId, mismatchReason);
        return;
      }

      const requiredByDocument = this.state.watermarkRequired;
      const specViolation = validateWatermarkSpecForEditor(
        spec,
        documentSessionId,
        requiredByDocument,
      );
      if (specViolation) {
        this.state.watermarkSpec = spec;
        this.state.watermarkRequired =
          requiredByDocument || spec.watermark_required;
        this.state.watermarkTamperLocked = true;
        this.state.watermarkTamperReason = specViolation;
        this.state.watermarkBlockedDocId = documentSessionId;
        this.state.error = specViolation;
        options?.onWatermarkFailClosed?.(documentSessionId, specViolation);
        return;
      }

      const buffer = await ipc.editorOpenSession({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
        ...(options?.readOnly ? { read_only: true } : {}),
      });
      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== documentSessionId
      ) {
        return;
      }
      if (buffer.document_session_id !== documentSessionId) {
        const mismatchReason =
          "Document session mismatch. Display has been blocked.";
        this.state.watermarkSpec = null;
        this.state.watermarkError = mismatchReason;
        this.state.watermarkBlockedDocId = documentSessionId;
        this.state.error = mismatchReason;
        options?.onWatermarkError?.(documentSessionId, mismatchReason);
        return;
      }

      this.state.watermarkSpec = spec;
      this.state.watermarkRequired =
        requiredByDocument || spec.watermark_required;
      this.state.watermarkError = null;
      this.state.watermarkBlockedDocId = null;
      this.state.hasOpenRustEditorSession = true;
      this.state.readOnly = Boolean(options?.readOnly);
      this.state.activeBuffer = buffer;
      this.acquirePrintGuardLease(onRender);
      this.saveControls.syncDocument(buffer.document_session_id);
      this.state.health = buffer.runtime;
      this.state.activeSheetIndex = 0;
      this.state.activeSlideIndex = 0;
      this.state.notice = this.state.readOnly
        ? `Opened "${buffer.original_filename}" in read-only mode.`
        : `Opened "${buffer.original_filename}" in the document editor.`;
      this.state.onDirtyChanged?.(
        buffer.document_session_id,
        this.state.readOnly ? false : buffer.dirty,
      );
      options?.onWatermarkSpecLoaded?.(spec);
    } catch (err) {
      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== documentSessionId
      ) {
        return;
      }
      this.state.error = formatIpcError(err);
    } finally {
      if (
        generation === this.purgeGeneration &&
        openSeq === this.openRequestSequence &&
        this.state.pendingOpenDocumentId === documentSessionId
      ) {
        this.state.pendingOpenDocumentId = null;
        this.state.busy = false;
        onRender();
      }
    }
  }

  async openEditableDocumentViaMemoryPipe(
    request: EditorIoOpenRequest,
    onRender: () => void,
    options?: OpenInEmbeddedEditorOptions,
  ): Promise<EditorIoOpenResponseDto | null> {
    if (
      !request.workspace_id.trim() ||
      !request.resource_id.trim() ||
      (request.passphrase !== undefined && request.passphrase.length === 0)
    ) {
      this.state.error =
        "Workspace ID and document ID are required to open a document.";
      onRender();
      return null;
    }

    const startPurgeGen = this.purgeGeneration;
    const openSeq = ++this.openRequestSequence;
    const ipc: EditorViewportIpcDeps = {
      ...DEFAULT_EDITOR_IPC,
      ...options?.ipc,
    };

    this.state.busy = true;
    this.state.error = null;
    onRender();

    let opened: EditorIoOpenResponseDto;
    try {
      opened = await ipc.editorIoOpenDocument({
        ...request,
        close_previous_editor_sessions:
          request.close_previous_editor_sessions ?? true,
      });
    } catch (err) {
      if (
        startPurgeGen !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence
      ) {
        return null;
      }
      if (this.state.activeBuffer === null) {
        this.state.pendingOpenDocumentId = null;
      }
      this.state.error = formatIpcError(err);
      this.state.busy = false;
      onRender();
      throw err;
    }

    if (
      startPurgeGen !== this.purgeGeneration ||
      openSeq !== this.openRequestSequence
    ) {
      return null;
    }

    this.purgeGeneration += 1;
    const generation = this.purgeGeneration;
    const docId = opened.document.document_session_id;

    this.saveControls.wipe();
    this.destroyWatermark(true);
    this.wipeTrackedDomControls();
    this.state.activeBuffer = null;
    this.state.ipc = ipc;
    this.state.pendingOpenDocumentId = docId;
    this.state.hasOpenRustEditorSession = true;
    this.state.watermarkRequired = opened.document.watermark_required;
    this.state.onWatermarkFailClosed = options?.onWatermarkFailClosed ?? null;
    if (options?.onDirtyChanged) {
      this.state.onDirtyChanged = options.onDirtyChanged;
    }
    if (options?.onContentEdited) {
      this.state.onContentEdited = options.onContentEdited;
    }
    this.state.error = null;
    this.state.notice = null;
    this.state.busy = true;

    try {
      if (opened.buffer.document_session_id !== docId) {
        const mismatchReason =
          "Document session mismatch. Display has been blocked.";
        this.state.watermarkSpec = null;
        this.state.watermarkError = mismatchReason;
        this.state.watermarkBlockedDocId = docId;
        this.state.error = mismatchReason;
        options?.onWatermarkError?.(docId, mismatchReason);
        return opened;
      }

      let spec: WatermarkSpecDto;
      if (opened.watermark_spec != null) {
        spec = opened.watermark_spec;
      } else {
        try {
          spec = await ipc.getDocumentWatermarkSpec({
            document_session_id: docId,
            force_refresh: false,
          });
        } catch (wmErr) {
          if (
            generation !== this.purgeGeneration ||
            openSeq !== this.openRequestSequence ||
            this.state.pendingOpenDocumentId !== docId
          ) {
            return null;
          }
          const message = formatIpcError(wmErr);
          this.state.watermarkSpec = null;
          this.state.watermarkError = message;
          this.state.watermarkBlockedDocId = docId;
          this.state.error = `Watermark verification failed: ${message}`;
          options?.onWatermarkError?.(docId, message);
          return opened;
        }
      }

      if (
        generation !== this.purgeGeneration ||
        openSeq !== this.openRequestSequence ||
        this.state.pendingOpenDocumentId !== docId
      ) {
        return null;
      }

      if (spec.document_session_id !== docId) {
        const mismatchReason =
          "Watermark verification did not match this document. Display has been blocked.";
        this.state.watermarkSpec = null;
        this.state.watermarkError = mismatchReason;
        this.state.watermarkBlockedDocId = docId;
        this.state.error = mismatchReason;
        options?.onWatermarkError?.(docId, mismatchReason);
        return opened;
      }

      const requiredByDocument =
        opened.document.watermark_required || this.state.watermarkRequired;
      const specViolation = validateWatermarkSpecForEditor(
        spec,
        docId,
        requiredByDocument,
      );
      if (specViolation) {
        this.state.watermarkSpec = spec;
        this.state.watermarkRequired =
          requiredByDocument || spec.watermark_required;
        this.state.watermarkTamperLocked = true;
        this.state.watermarkTamperReason = specViolation;
        this.state.watermarkBlockedDocId = docId;
        this.state.error = specViolation;
        options?.onWatermarkFailClosed?.(docId, specViolation);
        return opened;
      }

      this.state.watermarkSpec = spec;
      this.state.watermarkRequired =
        requiredByDocument || spec.watermark_required;
      this.state.watermarkError = null;
      this.state.watermarkBlockedDocId = null;
      this.state.readOnly = Boolean(
        request.read_only ||
          options?.readOnly ||
          opened.document.access_mode !== "editable",
      );
      this.state.activeBuffer = opened.buffer;
      this.acquirePrintGuardLease(onRender);
      this.saveControls.syncDocument(opened.buffer.document_session_id);
      this.state.health = opened.buffer.runtime;
      this.state.activeSheetIndex = 0;
      this.state.activeSlideIndex = 0;
      this.state.notice = this.state.readOnly
        ? `Opened "${opened.buffer.original_filename}" in read-only mode.`
        : `Opened "${opened.buffer.original_filename}" in the document editor.`;
      this.state.onDirtyChanged?.(
        opened.buffer.document_session_id,
        this.state.readOnly ? false : opened.buffer.dirty,
      );
      options?.onWatermarkSpecLoaded?.(spec);
      return opened;
    } finally {
      if (
        generation === this.purgeGeneration &&
        openSeq === this.openRequestSequence
      ) {
        this.state.pendingOpenDocumentId = null;
        this.state.busy = false;
        onRender();
      }
    }
  }

  private async dispatchEdit(
    documentSessionId: string,
    operation: EditorEditOperation,
    onRender: () => void,
  ): Promise<void> {
    if (
      this.state.readOnly ||
      this.state.busy ||
      this.saveControls.isBusy() ||
      this.state.watermarkTamperLocked ||
      this.state.watermarkBlockedDocId !== null ||
      this.state.watermarkError !== null ||
      this.state.activeBuffer?.document_session_id !== documentSessionId ||
      (this.state.watermarkSpec !== null &&
        this.state.watermarkSpec.document_session_id !== documentSessionId) ||
      this.activeWatermarkController?.isFailClosed()
    ) {
      return;
    }
    const generation = this.purgeGeneration;
    this.state.busy = true;
    this.state.error = null;
    onRender();
    try {
      const updated = await this.state.ipc.editorApplyEdit({
        document_session_id: documentSessionId,
        operation,
      });
      if (
        generation !== this.purgeGeneration ||
        this.state.watermarkTamperLocked ||
        this.state.watermarkBlockedDocId !== null ||
        this.state.watermarkError !== null ||
        this.state.activeBuffer?.document_session_id !== documentSessionId ||
        updated.document_session_id !== documentSessionId ||
        (this.state.watermarkSpec !== null &&
          this.state.watermarkSpec.document_session_id !== documentSessionId) ||
        this.activeWatermarkController?.isFailClosed()
      ) {
        return;
      }
      this.state.activeBuffer = updated;
      this.state.health = updated.runtime;
      this.state.notice = `Changes applied (revision ${updated.revision}).`;
      this.state.onDirtyChanged?.(updated.document_session_id, updated.dirty);
      this.state.onContentEdited?.(updated.document_session_id);
    } catch (err) {
      if (
        generation !== this.purgeGeneration ||
        this.state.watermarkTamperLocked ||
        this.state.watermarkBlockedDocId !== null ||
        this.state.watermarkError !== null ||
        this.state.activeBuffer?.document_session_id !== documentSessionId
      ) {
        return;
      }
      this.state.error = formatIpcError(err);
    } finally {
      if (generation === this.purgeGeneration) {
        this.state.busy = false;
        onRender();
      }
    }
  }

  private async handleCloseEditorSession(
    documentSessionId: string,
    onRender: () => void,
    saveOptions?: EditorViewportSaveOptions,
  ): Promise<void> {
    const ipc = this.state.ipc;
    const closeIo =
      saveOptions?.saveIpc?.editorIoCloseDocument ?? ipc.editorIoCloseDocument;
    this.wipeForPurge("editor_close");
    let activeGeneration = this.purgeGeneration;

    this.state.busy = true;
    onRender();
    try {
      const res = await closeIo({
        document_session_id: documentSessionId,
        close_document_session: true,
      });
      if (activeGeneration !== this.purgeGeneration) {
        return;
      }
      this.state.notice = "Document closed and cleared from memory.";
      saveOptions?.onDocumentClosed?.(documentSessionId, res);
      try {
        const health = await ipc.editorHealth();
        if (activeGeneration === this.purgeGeneration) {
          this.state.health = health;
        }
      } catch {
        // Best-effort health refresh after deterministic Rust buffer close.
      }
    } catch (err) {
      if (activeGeneration !== this.purgeGeneration) {
        return;
      }
      this.wipeForPurge("editor_close_error");
      activeGeneration = this.purgeGeneration;
      this.state.error = formatIpcError(err);
      saveOptions?.onDocumentClosed?.(documentSessionId, undefined);
    } finally {
      if (activeGeneration === this.purgeGeneration) {
        this.state.busy = false;
        onRender();
      }
    }
  }

  private renderTxtSurface(
    buffer: EditorBufferDto,
    text: string,
    disabled: boolean,
    readOnly: boolean,
    onRender: () => void,
  ): HTMLElement {
    const container = createEl("div");
    const textarea = this.trackLiveControl(
      createEl("textarea", "editor-txt-area"),
    );
    textarea.value = text;
    textarea.spellcheck = false;
    textarea.disabled = disabled;
    textarea.readOnly = readOnly;
    textarea.setAttribute(
      "aria-label",
      readOnly ? "Plain text document (read-only)" : "Plain text document editor",
    );
    container.appendChild(textarea);

    if (!readOnly) {
      const footer = createEl("div", "editor-surface-footer");
      const applyBtn = createEl("button", "btn btn-primary btn-sm", "Apply Changes");
      applyBtn.type = "button";
      applyBtn.disabled = disabled;
      applyBtn.addEventListener("click", () => {
        void this.dispatchEdit(
          buffer.document_session_id,
          { op: "replace_text", text: textarea.value },
          onRender,
        );
      });
      footer.appendChild(applyBtn);
      container.appendChild(footer);
    }
    return container;
  }

  private renderDocxSurface(
    buffer: EditorBufferDto,
    doc: DocxDocument,
    disabled: boolean,
    readOnly: boolean,
    onRender: () => void,
  ): HTMLElement {
    const container = createEl("div", "editor-docx-list");
    const MAX_EDITOR_DOCX_DOM_PARAGRAPHS = 1000;
    const visibleParagraphCount = Math.min(
      doc.paragraphs.length,
      MAX_EDITOR_DOCX_DOM_PARAGRAPHS,
    );
    if (doc.paragraphs.length > visibleParagraphCount) {
      container.appendChild(
        createEl(
          "p",
          "doc-sub",
          `Showing first ${visibleParagraphCount} of ${doc.paragraphs.length} paragraphs for browser performance.`,
        ),
      );
    }

    doc.paragraphs.slice(0, visibleParagraphCount).forEach((paragraph, index) => {
      const row = createEl("div", "editor-docx-row");
      const head = createEl("div", "editor-docx-row-head");
      head.appendChild(createEl("span", "mono", `Paragraph ${index + 1}`));

      const input = this.trackLiveControl(
        createEl("textarea", "editor-docx-input"),
      );
      input.value = paragraph;
      input.disabled = disabled;
      input.readOnly = readOnly;
      input.setAttribute("aria-label", `Paragraph ${index + 1}`);

      if (!readOnly) {
        const actions = createEl("div", "editor-row-actions");
        const saveBtn = createEl("button", "btn btn-primary btn-sm", "Apply");
        saveBtn.type = "button";
        saveBtn.disabled = disabled;
        saveBtn.addEventListener("click", () => {
          void this.dispatchEdit(
            buffer.document_session_id,
            { op: "update_docx_paragraph", index, text: input.value },
            onRender,
          );
        });
        actions.appendChild(saveBtn);

        const delBtn = createEl("button", "btn btn-danger btn-sm", "Delete");
        delBtn.type = "button";
        delBtn.disabled = disabled;
        delBtn.addEventListener("click", () => {
          void this.dispatchEdit(
            buffer.document_session_id,
            { op: "delete_docx_paragraph", index },
            onRender,
          );
        });
        actions.appendChild(delBtn);

        head.appendChild(actions);
      }
      row.appendChild(head);
      row.appendChild(input);
      container.appendChild(row);
    });

    if (!readOnly) {
      const footer = createEl("div", "editor-surface-footer");
      const addBtn = createEl(
        "button",
        "btn btn-secondary btn-sm",
        "+ Add Paragraph",
      );
      addBtn.type = "button";
      addBtn.disabled = disabled;
      addBtn.addEventListener("click", () => {
        void this.dispatchEdit(
          buffer.document_session_id,
          { op: "append_docx_paragraph", text: "" },
          onRender,
        );
      });
      footer.appendChild(addBtn);
      container.appendChild(footer);
    }
    return container;
  }

  private renderXlsxSurface(
    buffer: EditorBufferDto,
    wb: XlsxDocument,
    disabled: boolean,
    readOnly: boolean,
    onRender: () => void,
  ): HTMLElement {
    const container = createEl("div");
    const safeSheetIdx =
      this.state.activeSheetIndex < wb.sheets.length
        ? this.state.activeSheetIndex
        : 0;
    this.state.activeSheetIndex = safeSheetIdx;

    const tabs = createEl("div", "editor-xlsx-tabs");
    wb.sheets.forEach((sheet, idx) => {
      const cls =
        idx === safeSheetIdx
          ? "editor-tab-btn editor-tab-btn-active"
          : "editor-tab-btn";
      const tabBtn = createEl("button", cls, sheet.name);
      tabBtn.type = "button";
      tabBtn.disabled = disabled;
      tabBtn.addEventListener("click", () => {
        this.state.activeSheetIndex = idx;
        onRender();
      });
      tabs.appendChild(tabBtn);
    });

    if (!readOnly) {
      const addForm = createEl("form", "editor-xlsx-add-form");
      const nameInput = this.trackLiveControl(
        createEl("input", "editor-xlsx-sheet-input"),
      );
      nameInput.type = "text";
      nameInput.placeholder = "New sheet name";
      nameInput.disabled = disabled;
      const addSheetBtn = createEl(
        "button",
        "btn btn-secondary btn-sm",
        "+ Add Sheet",
      );
      addSheetBtn.type = "submit";
      addSheetBtn.disabled = disabled;
      addForm.appendChild(nameInput);
      addForm.appendChild(addSheetBtn);
      addForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const sheetName = nameInput.value.trim();
        nameInput.value = "";
        if (!sheetName) {
          return;
        }
        void this.dispatchEdit(
          buffer.document_session_id,
          { op: "add_xlsx_sheet", name: sheetName },
          onRender,
        );
      });
      tabs.appendChild(addForm);
    }
    container.appendChild(tabs);

    const activeSheet = wb.sheets[safeSheetIdx];
    if (!activeSheet) {
      container.appendChild(
        createEl("p", "empty-state", "This workbook has no sheets."),
      );
      return container;
    }

    const rawRowCount = Math.max(activeSheet.rows.length + 1, 3);
    const rawColCount = Math.max(
      activeSheet.rows.reduce((max, row) => Math.max(max, row.length), 0) + 1,
      4,
    );
    const MAX_EDITOR_XLSX_DOM_COLS = 64;
    const MAX_EDITOR_XLSX_DOM_ROWS = 500;
    const MAX_EDITOR_XLSX_DOM_CELLS = 10000;
    const colCount = Math.min(rawColCount, MAX_EDITOR_XLSX_DOM_COLS);
    const rowCount = Math.min(
      rawRowCount,
      MAX_EDITOR_XLSX_DOM_ROWS,
      Math.max(1, Math.floor(MAX_EDITOR_XLSX_DOM_CELLS / Math.max(1, colCount))),
    );
    if (rowCount < rawRowCount || colCount < rawColCount) {
      container.appendChild(
        createEl(
          "p",
          "doc-sub",
          `Showing first ${rowCount} of ${rawRowCount} rows and ${colCount} of ${rawColCount} columns for browser performance.`,
        ),
      );
    }

    const scroll = createEl("div", "editor-xlsx-scroll");
    const table = createEl("table", "editor-xlsx-table");
    const thead = createEl("thead");
    const headerRow = createEl("tr");
    headerRow.appendChild(createEl("th", undefined, "#"));
    for (let c = 0; c < colCount; c += 1) {
      headerRow.appendChild(createEl("th", "mono", columnLetters(c)));
    }
    thead.appendChild(headerRow);
    table.appendChild(thead);

    const tbody = createEl("tbody");
    for (let r = 0; r < rowCount; r += 1) {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "mono", String(r + 1)));
      const existingRow = activeSheet.rows[r];
      for (let c = 0; c < colCount; c += 1) {
        const td = createEl("td");
        const cellInput = this.trackLiveControl(
          createEl("input", "editor-xlsx-cell"),
        );
        cellInput.type = "text";
        cellInput.value = existingRow?.[c] ?? "";
        cellInput.disabled = disabled;
        cellInput.readOnly = readOnly;
        cellInput.setAttribute(
          "aria-label",
          `${activeSheet.name} ${columnLetters(c)}${r + 1}`,
        );
        cellInput.addEventListener("change", () => {
          if (readOnly) {
            return;
          }
          void this.dispatchEdit(
            buffer.document_session_id,
            {
              op: "set_xlsx_cell",
              sheet_index: safeSheetIdx,
              row: r,
              col: c,
              value: cellInput.value,
            },
            onRender,
          );
        });
        td.appendChild(cellInput);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    scroll.appendChild(table);
    container.appendChild(scroll);
    return container;
  }

  private renderPptxSurface(
    buffer: EditorBufferDto,
    deck: PptxDocument,
    disabled: boolean,
    readOnly: boolean,
    onRender: () => void,
  ): HTMLElement {
    const layout = createEl("div", "editor-pptx-layout");
    const safeSlideIdx =
      this.state.activeSlideIndex < deck.slides.length
        ? this.state.activeSlideIndex
        : 0;
    this.state.activeSlideIndex = safeSlideIdx;

    const sidebar = createEl("div", "editor-pptx-sidebar");
    deck.slides.forEach((slide, idx) => {
      const cls =
        idx === safeSlideIdx
          ? "editor-pptx-slide-btn editor-pptx-slide-btn-active"
          : "editor-pptx-slide-btn";
      const label = slide.title.trim()
        ? `${idx + 1}. ${slide.title}`
        : `Slide ${idx + 1}`;
      const btn = createEl("button", cls, label);
      btn.type = "button";
      btn.disabled = disabled;
      btn.addEventListener("click", () => {
        this.state.activeSlideIndex = idx;
        onRender();
      });
      sidebar.appendChild(btn);
    });

    if (!readOnly) {
      const addSlideBtn = createEl(
        "button",
        "btn btn-secondary btn-sm",
        "+ Add Slide",
      );
      addSlideBtn.type = "button";
      addSlideBtn.disabled = disabled;
      addSlideBtn.addEventListener("click", () => {
        this.state.activeSlideIndex = deck.slides.length;
        void this.dispatchEdit(
          buffer.document_session_id,
          {
            op: "add_pptx_slide",
            title: `Slide ${deck.slides.length + 1}`,
            body: "",
          },
          onRender,
        );
      });
      sidebar.appendChild(addSlideBtn);
    }
    layout.appendChild(sidebar);

    const stage = createEl("div", "editor-pptx-stage");
    const activeSlide = deck.slides[safeSlideIdx];
    if (!activeSlide) {
      stage.appendChild(
        createEl(
          "p",
          "empty-state",
          readOnly
            ? "This presentation has no slides."
            : "This presentation has no slides. Click + Add Slide.",
        ),
      );
    } else {
      const titleInput = this.trackLiveControl(
        createEl("input", "editor-pptx-input"),
      );
      titleInput.type = "text";
      titleInput.value = activeSlide.title;
      titleInput.placeholder = "Slide title";
      titleInput.disabled = disabled;
      titleInput.readOnly = readOnly;
      titleInput.setAttribute("aria-label", "Slide title");
      stage.appendChild(titleInput);

      const bodyInput = this.trackLiveControl(
        createEl("textarea", "editor-pptx-body"),
      );
      bodyInput.value = activeSlide.body;
      bodyInput.placeholder = "Slide content";
      bodyInput.disabled = disabled;
      bodyInput.readOnly = readOnly;
      bodyInput.setAttribute("aria-label", "Slide body");
      stage.appendChild(bodyInput);

      if (!readOnly) {
        const actions = createEl("div", "editor-surface-footer");
        const delBtn = createEl(
          "button",
          "btn btn-danger btn-sm",
          "Delete Slide",
        );
        delBtn.type = "button";
        delBtn.disabled = disabled;
        delBtn.addEventListener("click", () => {
          void this.dispatchEdit(
            buffer.document_session_id,
            { op: "delete_pptx_slide", slide_index: safeSlideIdx },
            onRender,
          );
        });
        actions.appendChild(delBtn);

        const applyBtn = createEl(
          "button",
          "btn btn-primary btn-sm",
          "Apply Slide Changes",
        );
        applyBtn.type = "button";
        applyBtn.disabled = disabled;
        applyBtn.addEventListener("click", () => {
          void this.dispatchEdit(
            buffer.document_session_id,
            {
              op: "set_pptx_slide",
              slide_index: safeSlideIdx,
              title: titleInput.value,
              body: bodyInput.value,
            },
            onRender,
          );
        });
        actions.appendChild(applyBtn);
        stage.appendChild(actions);
      }
    }

    layout.appendChild(stage);
    return layout;
  }

  renderCard(
    parentBusy: boolean,
    onRender: () => void,
    saveOptions?: EditorViewportSaveOptions,
  ): HTMLElement {
    this.destroyWatermark(false);
    this.wipeTrackedDomControls();
    this.clearSaveControlsHost();

    const disabled = parentBusy || this.state.busy || this.saveControls.isBusy();
    const card = createEl("section", "card editor-card");

    const headerRow = createEl("div", "editor-header-row");
    headerRow.appendChild(createEl("h2", "card-title", "Document Editor"));
    card.appendChild(headerRow);

    const health = this.state.activeBuffer?.runtime ?? this.state.health;
    const healthStatus = health?.health ?? "stopped";

    const statusBar = createEl("div", "editor-status-bar");
    statusBar.appendChild(
      createEl(
        "span",
        `editor-pill editor-health-${healthStatus}`,
        `Editor: ${formatHealthLabel(healthStatus)}`,
      ),
    );

    statusBar.appendChild(
      createEl(
        "span",
        "editor-pill editor-transport-badge",
        "Offline · Sandboxed",
      ),
    );

    const buffer = this.state.activeBuffer;
    const activeOrBlockedDocId =
      buffer?.document_session_id ?? this.state.watermarkBlockedDocId;
    if (buffer) {
      statusBar.appendChild(
        createEl(
          "span",
          "editor-pill editor-format-badge",
          `.${buffer.format.toUpperCase()}`,
        ),
      );
      if (this.state.readOnly) {
        const readOnlyPill = createEl(
          "span",
          "editor-pill editor-readonly-badge",
          "Read-Only",
        );
        readOnlyPill.setAttribute("data-editor-readonly", "true");
        statusBar.appendChild(readOnlyPill);
      } else {
        statusBar.appendChild(
          createEl(
            "span",
            buffer.dirty
              ? "editor-pill editor-dirty-badge"
              : "editor-pill editor-clean-badge",
            buffer.dirty
              ? `Rev ${buffer.revision} · Unsaved changes`
              : `Rev ${buffer.revision} · Saved`,
          ),
        );
      }
    }

    const specForActiveDoc =
      activeOrBlockedDocId !== null &&
      this.state.watermarkSpec !== null &&
      this.state.watermarkSpec.document_session_id === activeOrBlockedDocId
        ? this.state.watermarkSpec
        : null;
    const specMismatch =
      activeOrBlockedDocId !== null &&
      this.state.watermarkSpec !== null &&
      this.state.watermarkSpec.document_session_id !== activeOrBlockedDocId;

    if (this.state.watermarkTamperLocked) {
      statusBar.appendChild(
        createEl("span", "editor-pill editor-health-failed", "Security Locked"),
      );
    } else if (this.state.watermarkError !== null || specMismatch) {
      statusBar.appendChild(
        createEl("span", "editor-pill editor-health-failed", "Watermark Blocked"),
      );
    } else if (specForActiveDoc?.server_verified) {
      statusBar.appendChild(
        createEl(
          "span",
          "editor-pill editor-clean-badge",
          "Watermark Verified",
        ),
      );
    } else if (specForActiveDoc) {
      statusBar.appendChild(
        createEl(
          "span",
          "editor-pill editor-transport-badge",
          "Watermark Active",
        ),
      );
    }

    const toolbarActions = createEl("div", "editor-toolbar-actions");
    const healthBtn = createEl(
      "button",
      "btn btn-secondary btn-sm",
      "Refresh Status",
    );
    healthBtn.type = "button";
    healthBtn.disabled = disabled;
    healthBtn.addEventListener("click", () => {
      void this.refreshHealth(onRender);
    });
    toolbarActions.appendChild(healthBtn);

    if (activeOrBlockedDocId) {
      const closeBtn = createEl(
        "button",
        "btn btn-danger btn-sm",
        "Close Document",
      );
      closeBtn.type = "button";
      closeBtn.disabled = disabled;
      closeBtn.setAttribute("data-editor-action", "close");
      closeBtn.addEventListener("click", () => {
        if (saveOptions?.onRequestCloseTab) {
          void saveOptions.onRequestCloseTab(activeOrBlockedDocId);
          return;
        }
        void this.handleCloseEditorSession(
          activeOrBlockedDocId,
          onRender,
          saveOptions,
        );
      });
      toolbarActions.appendChild(closeBtn);
    }

    statusBar.appendChild(toolbarActions);
    card.appendChild(statusBar);

    if (this.state.notice) {
      card.appendChild(
        createEl("div", "editor-banner editor-banner-notice", this.state.notice),
      );
    }
    if (this.state.error) {
      card.appendChild(
        createEl("div", "editor-banner editor-banner-error", this.state.error),
      );
    }

    if (!activeOrBlockedDocId) {
      card.appendChild(
        createEl(
          "p",
          "empty-state",
          "Open an editable document from your workspace to start editing. View-only files open in the protected viewer.",
        ),
      );
      return card;
    }

    const isFailClosed =
      this.state.watermarkTamperLocked ||
      this.state.watermarkError !== null ||
      (this.state.watermarkSpec !== null &&
        validateWatermarkSpecForEditor(
          this.state.watermarkSpec,
          activeOrBlockedDocId,
          this.state.watermarkRequired,
        ) !== null) ||
      (this.state.watermarkSpec === null && this.state.watermarkRequired);

    const readOnly = this.state.readOnly;
    if (buffer && !isFailClosed) {
      card.appendChild(
        createEl(
          "p",
          "editor-meta-strip mono",
          `${buffer.virtual_path} · ${buffer.plaintext_bytes} B · Zero local disk writes`,
        ),
      );
      if (!readOnly) {
        const saveControlsHost = createEl("div", "editor-save-controls-host");
        this.saveControlsHostEl = saveControlsHost;
        this.lastSaveBarContext = {
          parentBusy,
          onRender,
          saveOptions,
        };
        this.renderSaveControlsIntoHost();
        card.appendChild(saveControlsHost);
      }
    }

    const surface = createEl("div", "editor-viewport-surface");
    surface.setAttribute("data-editor-viewport-surface", "true");
    if (readOnly) {
      surface.setAttribute("data-editor-readonly-surface", "true");
      const blockClipboardOrContext = (event: Event): void => {
        const clipboardEvt = event as ClipboardEvent;
        if (clipboardEvt.clipboardData && typeof clipboardEvt.clipboardData.setData === "function") {
          try {
            clipboardEvt.clipboardData.setData("text/plain", "");
          } catch {
            // Ignore read-only clipboardData errors in synthetic test environments.
          }
        }
        event.preventDefault();
        if (typeof event.stopImmediatePropagation === "function") {
          event.stopImmediatePropagation();
        }
      };
      surface.addEventListener("copy", blockClipboardOrContext, true);
      surface.addEventListener("cut", blockClipboardOrContext, true);
      surface.addEventListener("paste", blockClipboardOrContext, true);
      surface.addEventListener("dragstart", blockClipboardOrContext, true);
      surface.addEventListener("dragover", blockClipboardOrContext, true);
      surface.addEventListener("drop", blockClipboardOrContext, true);
      surface.addEventListener("contextmenu", blockClipboardOrContext, true);
    }
    this.activeSurfaceEl = surface;

    if (buffer && !isFailClosed) {
      switch (buffer.content.format) {
        case "txt":
        case "markdown":
          surface.appendChild(
            this.renderTxtSurface(
              buffer,
              buffer.content.text,
              disabled,
              readOnly,
              onRender,
            ),
          );
          break;
        case "docx":
          surface.appendChild(
            this.renderDocxSurface(
              buffer,
              buffer.content,
              disabled,
              readOnly,
              onRender,
            ),
          );
          break;
        case "xlsx":
          surface.appendChild(
            this.renderXlsxSurface(
              buffer,
              buffer.content,
              disabled,
              readOnly,
              onRender,
            ),
          );
          break;
        case "pptx":
          surface.appendChild(
            this.renderPptxSurface(
              buffer,
              buffer.content,
              disabled,
              readOnly,
              onRender,
            ),
          );
          break;
      }
    }

    card.appendChild(surface);
    return card;
  }

  /**
   * Executes an awaitable save for dirty-tab close prompts and `Cmd/Ctrl+S`.
   * Returns `true` strictly when Rust commits the encrypted save.
   */
  async saveDocumentAsync(
    onRender: () => void,
    saveOptions?: EditorViewportSaveOptions,
    rotateKey = false,
  ): Promise<boolean> {
    const buffer = this.state.activeBuffer;
    if (this.state.readOnly || !buffer || this.state.busy || this.saveControls.isBusy()) {
      return false;
    }
    if (
      this.state.watermarkTamperLocked ||
      this.state.watermarkError !== null ||
      (this.state.watermarkSpec === null && this.state.watermarkRequired)
    ) {
      return false;
    }
    const res = await this.saveControls.executeSave(
      buffer.document_session_id,
      undefined,
      rotateKey,
      this.buildSaveControlsCallbacks(buffer, onRender, saveOptions),
    );
    return res !== null;
  }

  triggerActiveSave(
    onRender: () => void,
    saveOptions?: EditorViewportSaveOptions,
    rotateKey = false,
  ): boolean {
    const buffer = this.state.activeBuffer;
    if (this.state.readOnly || !buffer || this.state.busy || this.saveControls.isBusy()) {
      return false;
    }
    if (
      this.state.watermarkTamperLocked ||
      this.state.watermarkError !== null ||
      (this.state.watermarkSpec === null && this.state.watermarkRequired)
    ) {
      return false;
    }
    void this.saveDocumentAsync(onRender, saveOptions, rotateKey);
    return true;
  }
}

const defaultEditorViewport = new EditorViewportController(
  defaultEditorSaveControls,
);

export function destroyEditorViewportWatermark(clearMetadata = false): void {
  defaultEditorViewport.destroyWatermark(clearMetadata);
}

export function wipeEditorViewportForPurge(reason?: string): void {
  defaultEditorViewport.wipeForPurge(reason);
}

export function getActiveEditorDocumentId(): string | null {
  return defaultEditorViewport.getActiveDocumentId();
}

export function getPendingEditorDocumentId(): string | null {
  return defaultEditorViewport.getPendingDocumentId();
}

export function getBlockedEditorDocumentId(): string | null {
  return defaultEditorViewport.getBlockedDocumentId();
}

export function getActiveEditorSurfaceElement(): HTMLElement | null {
  return defaultEditorViewport.getActiveSurfaceElement();
}

export function getActiveEditorWatermarkController(): WatermarkController | null {
  return defaultEditorViewport.getActiveWatermarkController();
}

export function syncEditorWatermarkSpec(
  documentSessionId: string,
  spec: WatermarkSpecDto,
): void {
  defaultEditorViewport.syncWatermarkSpec(documentSessionId, spec);
}

export function syncEditorWatermarkError(
  documentSessionId: string,
  errorMessage: string,
): void {
  defaultEditorViewport.syncWatermarkError(documentSessionId, errorMessage);
}

export function lockEditorViewportFailClosed(
  documentSessionId: string,
  reason: string,
): void {
  defaultEditorViewport.lockViewportFailClosed(documentSessionId, reason);
}

export function mountEditorViewportWatermark(): WatermarkController | null {
  return defaultEditorViewport.mountWatermark();
}

export function refreshEditorHealth(onRender: () => void): Promise<void> {
  return defaultEditorViewport.refreshHealth(onRender);
}

export function openInEmbeddedEditor(
  documentSessionId: string,
  expectedSessionId: string | undefined,
  onRender: () => void,
  options?: OpenInEmbeddedEditorOptions,
): Promise<void> {
  return defaultEditorViewport.openInEmbeddedEditor(
    documentSessionId,
    expectedSessionId,
    onRender,
    options,
  );
}

export function openEditableDocumentViaMemoryPipe(
  request: EditorIoOpenRequest,
  onRender: () => void,
  options?: OpenInEmbeddedEditorOptions,
): Promise<EditorIoOpenResponseDto | null> {
  return defaultEditorViewport.openEditableDocumentViaMemoryPipe(
    request,
    onRender,
    options,
  );
}

export function renderEditorViewportCard(
  parentBusy: boolean,
  onRender: () => void,
  saveOptions?: EditorViewportSaveOptions,
): HTMLElement {
  return defaultEditorViewport.renderCard(parentBusy, onRender, saveOptions);
}

export function triggerActiveEditorSave(
  onRender: () => void,
  saveOptions?: EditorViewportSaveOptions,
  rotateKey = false,
): boolean {
  return defaultEditorViewport.triggerActiveSave(
    onRender,
    saveOptions,
    rotateKey,
  );
}
