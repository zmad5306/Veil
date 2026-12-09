import { formatIpcError } from "./ipc.ts";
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
  editorIoCloseDocument,
  editorIoOpenDocument,
  executeEditorSave,
  isEditorSaveBusy,
  renderEditorSaveControlsBar,
  syncSaveControlsDocument,
  wipeEditorSaveControlsState,
  type EditorIoCloseRequest,
  type EditorIoCloseResponseDto,
  type EditorIoOpenRequest,
  type EditorIoOpenResponseDto,
  type EditorSaveControlsIpcDeps,
  type EditorSaveDocumentResponseDto,
} from "./editorSaveControls.ts";

import type { JitAuthActionOptions } from "./jitAuth.ts";

export interface EditorViewportSaveOptions {
  expectedSessionId?: string;
  onDocumentSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onDocumentClosed?: (
    documentSessionId: string,
    response?: EditorIoCloseResponseDto,
  ) => void;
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
  watermarkRequired?: boolean;
  isTamperLocked?: boolean;
  tamperReason?: string;
  onWatermarkSpecLoaded?: (spec: WatermarkSpecDto) => void;
  onWatermarkError?: (documentSessionId: string, errorMessage: string) => void;
  onWatermarkFailClosed?: (documentSessionId: string, reason: string) => void;
  ipc?: Partial<EditorViewportIpcDeps>;
}

interface EditorUiState {
  activeBuffer: EditorBufferDto | null;
  pendingOpenDocumentId: string | null;
  watermarkBlockedDocId: string | null;
  hasOpenRustEditorSession: boolean;
  watermarkRequired: boolean;
  watermarkSpec: WatermarkSpecDto | null;
  watermarkError: string | null;
  watermarkTamperLocked: boolean;
  watermarkTamperReason: string | null;
  onWatermarkFailClosed: ((documentSessionId: string, reason: string) => void) | null;
  ipc: EditorViewportIpcDeps;
  health: EditorHealthDto | null;
  activeSheetIndex: number;
  activeSlideIndex: number;
  busy: boolean;
  notice: string | null;
  error: string | null;
}

const editorState: EditorUiState = {
  activeBuffer: null,
  pendingOpenDocumentId: null,
  watermarkBlockedDocId: null,
  hasOpenRustEditorSession: false,
  watermarkRequired: true,
  watermarkSpec: null,
  watermarkError: null,
  watermarkTamperLocked: false,
  watermarkTamperReason: null,
  onWatermarkFailClosed: null,
  ipc: DEFAULT_EDITOR_IPC,
  health: null,
  activeSheetIndex: 0,
  activeSlideIndex: 0,
  busy: false,
  notice: null,
  error: null,
};

const FAIL_CLOSED_BANNER_CLASS = "veil-watermark-fail-closed-banner";

// Track live input/textarea elements inside the editor viewport so every close,
// lock, tamper violation, or session purge immediately overwrites DOM text values before unmount.
let liveInputElements: Array<HTMLInputElement | HTMLTextAreaElement> = [];
let activeSurfaceEl: HTMLElement | null = null;
let activeWatermarkController: WatermarkController | null = null;
// Monotonic generation bumped on every purge/wipe so late-resolving IPC promises
// can never re-hydrate decrypted plaintext or attach stale watermarks after lock, logout, or close.
let purgeGeneration = 0;
// Monotonic sequence for in-flight open requests so superseded opens never clobber prior buffers.
let openRequestSequence = 0;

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

function trackLiveControl<T extends HTMLInputElement | HTMLTextAreaElement>(
  control: T,
): T {
  liveInputElements.push(control);
  return control;
}

function scrubLiveControlsOnly(): void {
  for (const control of liveInputElements) {
    control.value = "";
    control.disabled = true;
  }
  liveInputElements = [];
}

function scrubEditorSurfacePreservingFailClosedBanner(): void {
  scrubLiveControlsOnly();
  if (!activeSurfaceEl) {
    return;
  }
  for (const child of Array.from(activeSurfaceEl.children)) {
    if (!child.classList.contains(FAIL_CLOSED_BANNER_CLASS)) {
      activeSurfaceEl.removeChild(child);
    }
  }
}

function wipeTrackedDomControls(): void {
  scrubLiveControlsOnly();
  if (activeSurfaceEl) {
    activeSurfaceEl.replaceChildren();
    activeSurfaceEl = null;
  }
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

function handleRuntimeEditorWatermarkFailClosed(
  documentSessionId: string,
  reason: string,
): void {
  const matchesDocument =
    editorState.activeBuffer?.document_session_id === documentSessionId ||
    editorState.pendingOpenDocumentId === documentSessionId ||
    editorState.watermarkBlockedDocId === documentSessionId;
  if (!matchesDocument) {
    return;
  }
  purgeGeneration += 1;
  openRequestSequence += 1;
  const wasAlreadyLocked = editorState.watermarkTamperLocked;
  editorState.pendingOpenDocumentId = null;
  editorState.busy = false;
  editorState.watermarkTamperLocked = true;
  editorState.watermarkTamperReason = reason;
  editorState.watermarkBlockedDocId = documentSessionId;
  editorState.activeBuffer = null;
  editorState.error = reason;
  if (activeWatermarkController && !activeWatermarkController.isFailClosed()) {
    destroyEditorViewportWatermark(false);
  }
  // Immediately overwrite all live input/textarea controls and strip plaintext DOM nodes
  // while leaving any active fail-closed banner mounted over `.editor-viewport-surface`.
  wipeEditorSaveControlsState();
  scrubEditorSurfacePreservingFailClosedBanner();
  if (!wasAlreadyLocked) {
    editorState.onWatermarkFailClosed?.(documentSessionId, reason);
  }
}

/**
 * Deterministically destroys any active `#44` `WatermarkController` mounted on the
 * editable viewport surface, clearing intervals, `MutationObserver`, `ResizeObserver`,
 * and zeroing the watermark canvas backing store.
 */
export function destroyEditorViewportWatermark(clearMetadata = false): void {
  if (activeWatermarkController) {
    const controller = activeWatermarkController;
    activeWatermarkController = null;
    if (
      !clearMetadata &&
      editorState.watermarkSpec !== null &&
      controller.isFailClosed()
    ) {
      editorState.watermarkTamperLocked = true;
      const reason = controller.getFailClosedReason();
      if (reason) {
        editorState.watermarkTamperReason = reason;
      }
      const docId =
        editorState.activeBuffer?.document_session_id ??
        editorState.watermarkBlockedDocId;
      if (docId) {
        editorState.watermarkBlockedDocId = docId;
      }
      editorState.activeBuffer = null;
    }
    controller.destroy();
  }
  if (clearMetadata) {
    editorState.watermarkBlockedDocId = null;
    editorState.watermarkRequired = true;
    editorState.watermarkSpec = null;
    editorState.watermarkError = null;
    editorState.watermarkTamperLocked = false;
    editorState.watermarkTamperReason = null;
    editorState.onWatermarkFailClosed = null;
  }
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
 * Immediately destroys any active watermark overlay and wipes all rendered editor DOM
 * inputs, tables, textareas, and JS buffer state on close, session lock
 * (`veil://session-locked`), login switch, or purge (`veil://session-purged`).
 */
export function wipeEditorViewportForPurge(reason?: string): void {
  purgeGeneration += 1;
  openRequestSequence += 1;
  wipeEditorSaveControlsState();
  destroyEditorViewportWatermark(true);
  wipeTrackedDomControls();
  editorState.activeBuffer = null;
  editorState.pendingOpenDocumentId = null;
  editorState.hasOpenRustEditorSession = false;
  editorState.ipc = DEFAULT_EDITOR_IPC;
  editorState.activeSheetIndex = 0;
  editorState.activeSlideIndex = 0;
  editorState.busy = false;
  editorState.error = null;
  editorState.notice = reason ? "Document closed and cleared from memory." : null;
  if (editorState.health) {
    editorState.health = {
      ...editorState.health,
      health: "stopped",
      bound_endpoint: undefined,
      pid: undefined,
      active_editor_sessions: 0,
      last_teardown_reason: reason,
    };
  }
}

/**
 * Returns the active editor document session ID, if one is mounted in the viewport.
 */
export function getActiveEditorDocumentId(): string | null {
  return editorState.activeBuffer?.document_session_id ?? null;
}

/**
 * Returns the document session ID currently awaiting `editor_open_session` or
 * watermark verification, if any.
 */
export function getPendingEditorDocumentId(): string | null {
  return editorState.pendingOpenDocumentId;
}

/**
 * Returns the document session ID currently held in fail-closed blocked state
 * inside the editor viewport, if any.
 */
export function getBlockedEditorDocumentId(): string | null {
  return editorState.watermarkBlockedDocId;
}

/**
 * Returns the currently mounted `.editor-viewport-surface` element, if any.
 */
export function getActiveEditorSurfaceElement(): HTMLElement | null {
  return activeSurfaceEl;
}

/**
 * Returns the active `#44` `WatermarkController` mounted over `.editor-viewport-surface`, if any.
 */
export function getActiveEditorWatermarkController(): WatermarkController | null {
  return activeWatermarkController;
}

/**
 * Updates the active editable viewport's watermark spec when `main.ts` refreshes
 * server-verified watermark metadata for the same open document session.
 */
export function syncEditorWatermarkSpec(
  documentSessionId: string,
  spec: WatermarkSpecDto,
): void {
  const activeDocId =
    editorState.activeBuffer?.document_session_id ??
    editorState.watermarkBlockedDocId;
  if (activeDocId !== documentSessionId || editorState.watermarkTamperLocked) {
    return;
  }
  if (spec.document_session_id !== documentSessionId) {
    lockEditorViewportFailClosed(
      documentSessionId,
      "Watermark verification did not match this document. Display has been blocked.",
    );
    return;
  }
  const violation = validateWatermarkSpecForEditor(
    spec,
    documentSessionId,
    editorState.watermarkRequired,
  );
  if (violation) {
    editorState.watermarkSpec = spec;
    editorState.watermarkRequired =
      editorState.watermarkRequired || spec.watermark_required;
    lockEditorViewportFailClosed(documentSessionId, violation);
    return;
  }
  if (editorState.activeBuffer === null) {
    // Recovered from an earlier watermark verification error while no plaintext
    // buffer is mounted: clear the blocked placeholder and tear down the transient
    // fail-closed guard rather than rendering an empty watermarked surface.
    destroyEditorViewportWatermark(true);
    editorState.error = null;
    return;
  }
  editorState.watermarkSpec = spec;
  editorState.watermarkRequired =
    editorState.watermarkRequired || spec.watermark_required;
  editorState.watermarkError = null;
  if (activeWatermarkController && !activeWatermarkController.isFailClosed()) {
    activeWatermarkController.updateSpec(spec);
  }
}

/**
 * Engages fail-closed scrubbing on the editable viewport if server watermark
 * re-verification fails for the currently mounted or pending document session.
 */
export function syncEditorWatermarkError(
  documentSessionId: string,
  errorMessage: string,
): void {
  const matchesDocument =
    editorState.activeBuffer?.document_session_id === documentSessionId ||
    editorState.pendingOpenDocumentId === documentSessionId ||
    editorState.watermarkBlockedDocId === documentSessionId;
  if (!matchesDocument) {
    return;
  }
  purgeGeneration += 1;
  openRequestSequence += 1;
  editorState.pendingOpenDocumentId = null;
  editorState.busy = false;
  editorState.watermarkSpec = null;
  editorState.watermarkError = errorMessage;
  editorState.watermarkBlockedDocId = documentSessionId;
  editorState.activeBuffer = null;
  editorState.error = errorMessage;
  destroyEditorViewportWatermark(false);
  wipeEditorSaveControlsState();
  scrubEditorSurfacePreservingFailClosedBanner();
}

/**
 * Synchronizes a tamper-lock / claim-expiration fail-closed event from `main.ts`
 * onto the editable viewport if it is displaying or opening `documentSessionId`.
 */
export function lockEditorViewportFailClosed(
  documentSessionId: string,
  reason: string,
): void {
  handleRuntimeEditorWatermarkFailClosed(documentSessionId, reason);
}

/**
 * Mounts `#44`'s tamper-resistant `<canvas>` watermark overlay (or fail-closed guard)
 * over the currently rendered `.editor-viewport-surface`.
 *
 * Call this immediately AFTER appending the rendered card to the connected DOM root
 * so the initial canvas draw executes synchronously with real bounding-rect dimensions.
 */
export function mountEditorViewportWatermark(): WatermarkController | null {
  destroyEditorViewportWatermark(false);
  if (!activeSurfaceEl) {
    return null;
  }
  const docId =
    editorState.activeBuffer?.document_session_id ??
    editorState.watermarkBlockedDocId;
  if (!docId) {
    return null;
  }

  const surface = activeSurfaceEl;
  const spec = editorState.watermarkSpec;
  const matchingSpec =
    spec !== null && spec.document_session_id === docId ? spec : null;

  if (editorState.watermarkTamperLocked) {
    const reason =
      editorState.watermarkTamperReason ??
      "Document display was locked for security. Close and reopen the document to continue.";
    scrubEditorSurfacePreservingFailClosedBanner();
    activeWatermarkController = matchingSpec
      ? attachWatermarkOverlay(surface, matchingSpec, {
          initialFailClosedReason: reason,
        })
      : attachFailClosedGuard(surface, reason);
    return activeWatermarkController;
  }

  if (editorState.watermarkError !== null) {
    scrubEditorSurfacePreservingFailClosedBanner();
    activeWatermarkController = attachFailClosedGuard(
      surface,
      editorState.watermarkError,
      "Document Blocked — Watermark Verification Failed",
    );
    return activeWatermarkController;
  }

  if (spec) {
    const specViolation = validateWatermarkSpecForEditor(
      spec,
      docId,
      editorState.watermarkRequired,
    );
    if (specViolation) {
      purgeGeneration += 1;
      editorState.pendingOpenDocumentId = null;
      editorState.busy = false;
      editorState.watermarkTamperLocked = true;
      editorState.watermarkTamperReason = specViolation;
      editorState.watermarkBlockedDocId = docId;
      editorState.activeBuffer = null;
      editorState.error = specViolation;
      scrubEditorSurfacePreservingFailClosedBanner();
      activeWatermarkController = matchingSpec
        ? attachWatermarkOverlay(surface, matchingSpec, {
            initialFailClosedReason: specViolation,
          })
        : attachFailClosedGuard(
            surface,
            specViolation,
            "Document Blocked — Watermark Mismatch",
          );
      return activeWatermarkController;
    }

    const controller = attachWatermarkOverlay(surface, spec, {
      onFailClosed: (reason) =>
        handleRuntimeEditorWatermarkFailClosed(docId, reason),
    });
    activeWatermarkController = controller;
    if (controller.isFailClosed()) {
      const reason =
        controller.getFailClosedReason() ??
        "Unable to initialize the security watermark. Editing has been blocked.";
      handleRuntimeEditorWatermarkFailClosed(docId, reason);
    }
    return controller;
  }

  if (editorState.watermarkRequired) {
    scrubEditorSurfacePreservingFailClosedBanner();
    activeWatermarkController = attachFailClosedGuard(
      surface,
      "This document requires a verified watermark before it can be displayed.",
      "Verifying Document Watermark…",
    );
    return activeWatermarkController;
  }

  return null;
}

/**
 * Refreshes live runtime health from Rust `EditorRuntimeManager`.
 */
export async function refreshEditorHealth(onRender: () => void): Promise<void> {
  const generation = purgeGeneration;
  editorState.busy = true;
  onRender();
  try {
    const health = await editorState.ipc.editorHealth();
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.health = health;
    editorState.error = null;
  } catch (err) {
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (generation === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

/**
 * Opens an active `Editable` Rust document session inside the embedded editor viewport,
 * fetching and verifying the server-anchored `#44` `WatermarkSpecDto` via Rust IPC
 * before exposing editable plaintext controls in the DOM.
 */
export async function openInEmbeddedEditor(
  documentSessionId: string,
  expectedSessionId: string | undefined,
  onRender: () => void,
  options?: OpenInEmbeddedEditorOptions,
): Promise<void> {
  // Invalidate any in-flight dispatchEdit, handleCloseEditorSession, refreshEditorHealth,
  // or prior openInEmbeddedEditor before switching/clearing document or watermark state.
  purgeGeneration += 1;
  openRequestSequence += 1;
  const generation = purgeGeneration;
  const openSeq = openRequestSequence;
  const ipc: EditorViewportIpcDeps = {
    ...DEFAULT_EDITOR_IPC,
    ...options?.ipc,
  };

  wipeEditorSaveControlsState();
  destroyEditorViewportWatermark(true);
  wipeTrackedDomControls();
  editorState.activeBuffer = null;
  editorState.hasOpenRustEditorSession = false;
  editorState.ipc = ipc;
  editorState.watermarkRequired = options?.watermarkRequired ?? true;
  editorState.onWatermarkFailClosed = options?.onWatermarkFailClosed ?? null;
  editorState.error = null;
  editorState.notice = null;

  if (options?.isTamperLocked) {
    const reason =
      options.tamperReason ??
      "Document display was locked for security. Close and reopen the document to continue.";
    editorState.watermarkTamperLocked = true;
    editorState.watermarkTamperReason = reason;
    editorState.watermarkBlockedDocId = documentSessionId;
    editorState.error = reason;
    editorState.pendingOpenDocumentId = null;
    editorState.busy = false;
    onRender();
    return;
  }

  editorState.pendingOpenDocumentId = documentSessionId;
  editorState.busy = true;
  onRender();
  try {
    // Fetch Rust/server-verified watermark specification BEFORE loading plaintext into the DOM
    // so mandatory watermark failures fail closed with zero plaintext exposure.
    let spec: WatermarkSpecDto;
    try {
      spec = await ipc.getDocumentWatermarkSpec({
        document_session_id: documentSessionId,
        force_refresh: false,
      });
    } catch (wmErr) {
      if (
        generation !== purgeGeneration ||
        openSeq !== openRequestSequence ||
        editorState.pendingOpenDocumentId !== documentSessionId
      ) {
        return;
      }
      const message = formatIpcError(wmErr);
      editorState.watermarkSpec = null;
      editorState.watermarkError = message;
      editorState.watermarkBlockedDocId = documentSessionId;
      editorState.error = `Watermark verification failed: ${message}`;
      options?.onWatermarkError?.(documentSessionId, message);
      return;
    }

    if (
      generation !== purgeGeneration ||
      openSeq !== openRequestSequence ||
      editorState.pendingOpenDocumentId !== documentSessionId
    ) {
      return;
    }

    if (spec.document_session_id !== documentSessionId) {
      const mismatchReason =
        "Watermark verification did not match this document. Display has been blocked.";
      editorState.watermarkSpec = null;
      editorState.watermarkError = mismatchReason;
      editorState.watermarkBlockedDocId = documentSessionId;
      editorState.error = mismatchReason;
      options?.onWatermarkError?.(documentSessionId, mismatchReason);
      return;
    }

    const requiredByDocument = editorState.watermarkRequired;
    const specViolation = validateWatermarkSpecForEditor(
      spec,
      documentSessionId,
      requiredByDocument,
    );
    if (specViolation) {
      editorState.watermarkSpec = spec;
      editorState.watermarkRequired =
        requiredByDocument || spec.watermark_required;
      editorState.watermarkTamperLocked = true;
      editorState.watermarkTamperReason = specViolation;
      editorState.watermarkBlockedDocId = documentSessionId;
      editorState.error = specViolation;
      options?.onWatermarkFailClosed?.(documentSessionId, specViolation);
      return;
    }

    const buffer = await ipc.editorOpenSession({
      document_session_id: documentSessionId,
      expected_session_id: expectedSessionId,
    });
    if (
      generation !== purgeGeneration ||
      openSeq !== openRequestSequence ||
      editorState.pendingOpenDocumentId !== documentSessionId
    ) {
      return;
    }
    if (buffer.document_session_id !== documentSessionId) {
      const mismatchReason =
        "Document session mismatch. Display has been blocked.";
      editorState.watermarkSpec = null;
      editorState.watermarkError = mismatchReason;
      editorState.watermarkBlockedDocId = documentSessionId;
      editorState.error = mismatchReason;
      options?.onWatermarkError?.(documentSessionId, mismatchReason);
      return;
    }

    editorState.watermarkSpec = spec;
    editorState.watermarkRequired =
      requiredByDocument || spec.watermark_required;
    editorState.watermarkError = null;
    editorState.watermarkBlockedDocId = null;
    editorState.hasOpenRustEditorSession = true;
    editorState.activeBuffer = buffer;
    syncSaveControlsDocument(buffer.document_session_id);
    editorState.health = buffer.runtime;
    editorState.activeSheetIndex = 0;
    editorState.activeSlideIndex = 0;
    editorState.notice = `Opened "${buffer.original_filename}" in the document editor.`;
    options?.onWatermarkSpecLoaded?.(spec);
  } catch (err) {
    if (
      generation !== purgeGeneration ||
      openSeq !== openRequestSequence ||
      editorState.pendingOpenDocumentId !== documentSessionId
    ) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (
      generation === purgeGeneration &&
      openSeq === openRequestSequence &&
      editorState.pendingOpenDocumentId === documentSessionId
    ) {
      editorState.pendingOpenDocumentId = null;
      editorState.busy = false;
      onRender();
    }
  }
}

/**
 * Opens an editable document directly through Rust `#37` `editor_io_open_document`
 * (authenticated in-memory duplex pipe with deterministic previous-session purge on
 * document switch), validating preconditions before touching any prior open buffer
 * and verifying `#44`'s server-anchored `WatermarkSpecDto` fail-closed BEFORE
 * rendering any plaintext buffer into the WebView DOM.
 */
export async function openEditableDocumentViaMemoryPipe(
  request: EditorIoOpenRequest,
  onRender: () => void,
  options?: OpenInEmbeddedEditorOptions,
): Promise<EditorIoOpenResponseDto | null> {
  // Low #11a: Validate client-side preconditions BEFORE mutating or wiping any prior
  // open document buffer, controls, or watermark overlay.
  if (
    !request.workspace_id.trim() ||
    !request.resource_id.trim() ||
    (request.passphrase !== undefined && request.passphrase.length === 0)
  ) {
    editorState.error =
      "Workspace ID and document ID are required to open a document.";
    onRender();
    return null;
  }

  const startPurgeGen = purgeGeneration;
  const openSeq = ++openRequestSequence;
  const ipc: EditorViewportIpcDeps = {
    ...DEFAULT_EDITOR_IPC,
    ...options?.ipc,
  };

  // Preserve any currently open document buffer & watermark while the new open IPC is in flight
  // so failed opens (wrong passphrase, ViewOnly, .pdf, watermark failure) leave prior edits intact.
  editorState.busy = true;
  editorState.error = null;
  onRender();

  let opened: EditorIoOpenResponseDto;
  try {
    opened = await ipc.editorIoOpenDocument({
      ...request,
      close_previous_editor_sessions:
        request.close_previous_editor_sessions ?? true,
    });
  } catch (err) {
    if (startPurgeGen !== purgeGeneration || openSeq !== openRequestSequence) {
      return null;
    }
    if (editorState.activeBuffer === null) {
      editorState.pendingOpenDocumentId = null;
    }
    editorState.error = formatIpcError(err);
    editorState.busy = false;
    onRender();
    throw err;
  }

  if (startPurgeGen !== purgeGeneration || openSeq !== openRequestSequence) {
    return null;
  }

  // New open succeeded in Rust: now synchronously scrub prior document controls & watermark.
  purgeGeneration += 1;
  const generation = purgeGeneration;
  const docId = opened.document.document_session_id;

  wipeEditorSaveControlsState();
  destroyEditorViewportWatermark(true);
  wipeTrackedDomControls();
  editorState.activeBuffer = null;
  editorState.ipc = ipc;
  editorState.pendingOpenDocumentId = docId;
  editorState.hasOpenRustEditorSession = true;
  editorState.watermarkRequired = opened.document.watermark_required;
  editorState.onWatermarkFailClosed = options?.onWatermarkFailClosed ?? null;
  editorState.error = null;
  editorState.notice = null;
  editorState.busy = true;

  try {
    if (opened.buffer.document_session_id !== docId) {
      const mismatchReason =
        "Document session mismatch. Display has been blocked.";
      editorState.watermarkSpec = null;
      editorState.watermarkError = mismatchReason;
      editorState.watermarkBlockedDocId = docId;
      editorState.error = mismatchReason;
      options?.onWatermarkError?.(docId, mismatchReason);
      return opened;
    }

    // Prefer the Rust-assembled, server-verified `#44` watermark spec returned by
    // `editor_io_open_document` (verified before Rust transferred plaintext), falling
    // back to `getDocumentWatermarkSpec` only if absent or null in legacy mocks.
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
          generation !== purgeGeneration ||
          openSeq !== openRequestSequence ||
          editorState.pendingOpenDocumentId !== docId
        ) {
          return null;
        }
        const message = formatIpcError(wmErr);
        editorState.watermarkSpec = null;
        editorState.watermarkError = message;
        editorState.watermarkBlockedDocId = docId;
        editorState.error = `Watermark verification failed: ${message}`;
        options?.onWatermarkError?.(docId, message);
        return opened;
      }
    }

    if (
      generation !== purgeGeneration ||
      openSeq !== openRequestSequence ||
      editorState.pendingOpenDocumentId !== docId
    ) {
      return null;
    }

    if (spec.document_session_id !== docId) {
      const mismatchReason =
        "Watermark verification did not match this document. Display has been blocked.";
      editorState.watermarkSpec = null;
      editorState.watermarkError = mismatchReason;
      editorState.watermarkBlockedDocId = docId;
      editorState.error = mismatchReason;
      options?.onWatermarkError?.(docId, mismatchReason);
      return opened;
    }

    const requiredByDocument =
      opened.document.watermark_required || editorState.watermarkRequired;
    const specViolation = validateWatermarkSpecForEditor(
      spec,
      docId,
      requiredByDocument,
    );
    if (specViolation) {
      editorState.watermarkSpec = spec;
      editorState.watermarkRequired =
        requiredByDocument || spec.watermark_required;
      editorState.watermarkTamperLocked = true;
      editorState.watermarkTamperReason = specViolation;
      editorState.watermarkBlockedDocId = docId;
      editorState.error = specViolation;
      options?.onWatermarkFailClosed?.(docId, specViolation);
      return opened;
    }

    editorState.watermarkSpec = spec;
    editorState.watermarkRequired =
      requiredByDocument || spec.watermark_required;
    editorState.watermarkError = null;
    editorState.watermarkBlockedDocId = null;
    editorState.activeBuffer = opened.buffer;
    syncSaveControlsDocument(opened.buffer.document_session_id);
    editorState.health = opened.buffer.runtime;
    editorState.activeSheetIndex = 0;
    editorState.activeSlideIndex = 0;
    editorState.notice = `Opened "${opened.buffer.original_filename}" in the document editor.`;
    options?.onWatermarkSpecLoaded?.(spec);
    return opened;
  } finally {
    if (generation === purgeGeneration && openSeq === openRequestSequence) {
      editorState.pendingOpenDocumentId = null;
      editorState.busy = false;
      onRender();
    }
  }
}

async function dispatchEdit(
  documentSessionId: string,
  operation: EditorEditOperation,
  onRender: () => void,
): Promise<void> {
  if (
    editorState.watermarkTamperLocked ||
    editorState.watermarkBlockedDocId !== null ||
    editorState.watermarkError !== null ||
    editorState.activeBuffer?.document_session_id !== documentSessionId ||
    (editorState.watermarkSpec !== null &&
      editorState.watermarkSpec.document_session_id !== documentSessionId) ||
    activeWatermarkController?.isFailClosed()
  ) {
    return;
  }
  const generation = purgeGeneration;
  editorState.busy = true;
  editorState.error = null;
  onRender();
  try {
    const updated = await editorState.ipc.editorApplyEdit({
      document_session_id: documentSessionId,
      operation,
    });
    if (
      generation !== purgeGeneration ||
      editorState.watermarkTamperLocked ||
      editorState.watermarkBlockedDocId !== null ||
      editorState.watermarkError !== null ||
      editorState.activeBuffer?.document_session_id !== documentSessionId ||
      updated.document_session_id !== documentSessionId ||
      (editorState.watermarkSpec !== null &&
        editorState.watermarkSpec.document_session_id !== documentSessionId) ||
      activeWatermarkController?.isFailClosed()
    ) {
      return;
    }
    editorState.activeBuffer = updated;
    editorState.health = updated.runtime;
    editorState.notice = `Changes applied (revision ${updated.revision}).`;
  } catch (err) {
    if (
      generation !== purgeGeneration ||
      editorState.watermarkTamperLocked ||
      editorState.watermarkBlockedDocId !== null ||
      editorState.watermarkError !== null ||
      editorState.activeBuffer?.document_session_id !== documentSessionId
    ) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (generation === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

async function handleCloseEditorSession(
  documentSessionId: string,
  onRender: () => void,
  saveOptions?: EditorViewportSaveOptions,
): Promise<void> {
  const ipc = editorState.ipc;
  const closeIo =
    saveOptions?.saveIpc?.editorIoCloseDocument ?? ipc.editorIoCloseDocument;
  wipeEditorViewportForPurge("editor_close");
  let activeGeneration = purgeGeneration;

  editorState.busy = true;
  onRender();
  try {
    const res = await closeIo({
      document_session_id: documentSessionId,
      close_document_session: true,
    });
    if (activeGeneration !== purgeGeneration) {
      return;
    }
    editorState.notice = "Document closed and cleared from memory.";
    saveOptions?.onDocumentClosed?.(documentSessionId, res);
    try {
      const health = await ipc.editorHealth();
      if (activeGeneration === purgeGeneration) {
        editorState.health = health;
      }
    } catch {
      // Best-effort health refresh after deterministic Rust buffer close.
    }
  } catch (err) {
    if (activeGeneration !== purgeGeneration) {
      return;
    }
    wipeEditorViewportForPurge("editor_close_error");
    activeGeneration = purgeGeneration;
    editorState.error = formatIpcError(err);
    saveOptions?.onDocumentClosed?.(documentSessionId, undefined);
  } finally {
    if (activeGeneration === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

function renderTxtSurface(
  buffer: EditorBufferDto,
  text: string,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div");
  const textarea = trackLiveControl(createEl("textarea", "editor-txt-area"));
  textarea.value = text;
  textarea.spellcheck = false;
  textarea.disabled = disabled;
  textarea.setAttribute("aria-label", "Plain text document editor");
  container.appendChild(textarea);

  const footer = createEl("div", "editor-surface-footer");
  const applyBtn = createEl("button", "btn btn-primary btn-sm", "Apply Changes");
  applyBtn.type = "button";
  applyBtn.disabled = disabled;
  applyBtn.addEventListener("click", () => {
    void dispatchEdit(
      buffer.document_session_id,
      { op: "replace_text", text: textarea.value },
      onRender,
    );
  });
  footer.appendChild(applyBtn);
  container.appendChild(footer);
  return container;
}

function renderDocxSurface(
  buffer: EditorBufferDto,
  doc: DocxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div", "editor-docx-list");

  doc.paragraphs.forEach((paragraph, index) => {
    const row = createEl("div", "editor-docx-row");
    const head = createEl("div", "editor-docx-row-head");
    head.appendChild(createEl("span", "mono", `Paragraph ${index + 1}`));

    const actions = createEl("div", "editor-row-actions");
    const input = trackLiveControl(createEl("textarea", "editor-docx-input"));
    input.value = paragraph;
    input.disabled = disabled;
    input.setAttribute("aria-label", `Paragraph ${index + 1}`);

    const saveBtn = createEl("button", "btn btn-primary btn-sm", "Apply");
    saveBtn.type = "button";
    saveBtn.disabled = disabled;
    saveBtn.addEventListener("click", () => {
      void dispatchEdit(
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
      void dispatchEdit(
        buffer.document_session_id,
        { op: "delete_docx_paragraph", index },
        onRender,
      );
    });
    actions.appendChild(delBtn);

    head.appendChild(actions);
    row.appendChild(head);
    row.appendChild(input);
    container.appendChild(row);
  });

  const footer = createEl("div", "editor-surface-footer");
  const addBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Paragraph");
  addBtn.type = "button";
  addBtn.disabled = disabled;
  addBtn.addEventListener("click", () => {
    void dispatchEdit(
      buffer.document_session_id,
      { op: "append_docx_paragraph", text: "" },
      onRender,
    );
  });
  footer.appendChild(addBtn);
  container.appendChild(footer);
  return container;
}

function renderXlsxSurface(
  buffer: EditorBufferDto,
  wb: XlsxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div");
  const safeSheetIdx =
    editorState.activeSheetIndex < wb.sheets.length
      ? editorState.activeSheetIndex
      : 0;
  editorState.activeSheetIndex = safeSheetIdx;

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
      editorState.activeSheetIndex = idx;
      onRender();
    });
    tabs.appendChild(tabBtn);
  });

  const addForm = createEl("form", "editor-xlsx-add-form");
  const nameInput = trackLiveControl(
    createEl("input", "editor-xlsx-sheet-input"),
  );
  nameInput.type = "text";
  nameInput.placeholder = "New sheet name";
  nameInput.disabled = disabled;
  const addSheetBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Sheet");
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
    void dispatchEdit(
      buffer.document_session_id,
      { op: "add_xlsx_sheet", name: sheetName },
      onRender,
    );
  });
  tabs.appendChild(addForm);
  container.appendChild(tabs);

  const activeSheet = wb.sheets[safeSheetIdx];
  if (!activeSheet) {
    container.appendChild(createEl("p", "empty-state", "This workbook has no sheets."));
    return container;
  }

  const rowCount = Math.max(activeSheet.rows.length + 1, 3);
  const colCount = Math.max(
    activeSheet.rows.reduce((max, row) => Math.max(max, row.length), 0) + 1,
    4,
  );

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
      const cellInput = trackLiveControl(createEl("input", "editor-xlsx-cell"));
      cellInput.type = "text";
      cellInput.value = existingRow?.[c] ?? "";
      cellInput.disabled = disabled;
      cellInput.setAttribute("aria-label", `${activeSheet.name} ${columnLetters(c)}${r + 1}`);
      cellInput.addEventListener("change", () => {
        void dispatchEdit(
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

function renderPptxSurface(
  buffer: EditorBufferDto,
  deck: PptxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const layout = createEl("div", "editor-pptx-layout");
  const safeSlideIdx =
    editorState.activeSlideIndex < deck.slides.length
      ? editorState.activeSlideIndex
      : 0;
  editorState.activeSlideIndex = safeSlideIdx;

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
      editorState.activeSlideIndex = idx;
      onRender();
    });
    sidebar.appendChild(btn);
  });

  const addSlideBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Slide");
  addSlideBtn.type = "button";
  addSlideBtn.disabled = disabled;
  addSlideBtn.addEventListener("click", () => {
    editorState.activeSlideIndex = deck.slides.length;
    void dispatchEdit(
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
  layout.appendChild(sidebar);

  const stage = createEl("div", "editor-pptx-stage");
  const activeSlide = deck.slides[safeSlideIdx];
  if (!activeSlide) {
    stage.appendChild(createEl("p", "empty-state", "This presentation has no slides. Click + Add Slide."));
  } else {
    const titleInput = trackLiveControl(createEl("input", "editor-pptx-input"));
    titleInput.type = "text";
    titleInput.value = activeSlide.title;
    titleInput.placeholder = "Slide title";
    titleInput.disabled = disabled;
    titleInput.setAttribute("aria-label", "Slide title");
    stage.appendChild(titleInput);

    const bodyInput = trackLiveControl(createEl("textarea", "editor-pptx-body"));
    bodyInput.value = activeSlide.body;
    bodyInput.placeholder = "Slide content";
    bodyInput.disabled = disabled;
    bodyInput.setAttribute("aria-label", "Slide body");
    stage.appendChild(bodyInput);

    const actions = createEl("div", "editor-surface-footer");
    const delBtn = createEl("button", "btn btn-danger btn-sm", "Delete Slide");
    delBtn.type = "button";
    delBtn.disabled = disabled;
    delBtn.addEventListener("click", () => {
      void dispatchEdit(
        buffer.document_session_id,
        { op: "delete_pptx_slide", slide_index: safeSlideIdx },
        onRender,
      );
    });
    actions.appendChild(delBtn);

    const applyBtn = createEl("button", "btn btn-primary btn-sm", "Apply Slide Changes");
    applyBtn.type = "button";
    applyBtn.disabled = disabled;
    applyBtn.addEventListener("click", () => {
      void dispatchEdit(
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

  layout.appendChild(stage);
  return layout;
}

/**
 * Renders the embedded document editor viewport card inside the Tauri desktop shell.
 *
 * Strictly obeys hardened CSP: zero `<iframe>`, zero `fetch()`, zero inline styles.
 */
export function renderEditorViewportCard(
  parentBusy: boolean,
  onRender: () => void,
  saveOptions?: EditorViewportSaveOptions,
): HTMLElement {
  // Deterministically tear down any active watermark controller and scrub previously
  // mounted DOM input/textarea values on every re-render.
  destroyEditorViewportWatermark(false);
  wipeTrackedDomControls();

  const disabled = parentBusy || editorState.busy || isEditorSaveBusy();
  const card = createEl("section", "card editor-card");

  const headerRow = createEl("div", "editor-header-row");
  headerRow.appendChild(createEl("h2", "card-title", "Document Editor"));
  card.appendChild(headerRow);

  const health = editorState.activeBuffer?.runtime ?? editorState.health;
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
    createEl("span", "editor-pill editor-transport-badge", "Offline · Sandboxed"),
  );

  const buffer = editorState.activeBuffer;
  const activeOrBlockedDocId =
    buffer?.document_session_id ?? editorState.watermarkBlockedDocId;
  if (buffer) {
    statusBar.appendChild(
      createEl(
        "span",
        "editor-pill editor-format-badge",
        `.${buffer.format.toUpperCase()}`,
      ),
    );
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

  const specForActiveDoc =
    activeOrBlockedDocId !== null &&
    editorState.watermarkSpec !== null &&
    editorState.watermarkSpec.document_session_id === activeOrBlockedDocId
      ? editorState.watermarkSpec
      : null;
  const specMismatch =
    activeOrBlockedDocId !== null &&
    editorState.watermarkSpec !== null &&
    editorState.watermarkSpec.document_session_id !== activeOrBlockedDocId;

  if (editorState.watermarkTamperLocked) {
    statusBar.appendChild(
      createEl("span", "editor-pill editor-health-failed", "Security Locked"),
    );
  } else if (editorState.watermarkError !== null || specMismatch) {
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
      createEl("span", "editor-pill editor-transport-badge", "Watermark Active"),
    );
  }

  const toolbarActions = createEl("div", "editor-toolbar-actions");
  const healthBtn = createEl("button", "btn btn-secondary btn-sm", "Refresh Status");
  healthBtn.type = "button";
  healthBtn.disabled = disabled;
  healthBtn.addEventListener("click", () => {
    void refreshEditorHealth(onRender);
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
    closeBtn.addEventListener("click", () => {
      void handleCloseEditorSession(activeOrBlockedDocId, onRender, saveOptions);
    });
    toolbarActions.appendChild(closeBtn);
  }

  statusBar.appendChild(toolbarActions);
  card.appendChild(statusBar);

  if (editorState.notice) {
    card.appendChild(
      createEl("div", "editor-banner editor-banner-notice", editorState.notice),
    );
  }
  if (editorState.error) {
    card.appendChild(
      createEl("div", "editor-banner editor-banner-error", editorState.error),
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
    editorState.watermarkTamperLocked ||
    editorState.watermarkError !== null ||
    (editorState.watermarkSpec !== null &&
      validateWatermarkSpecForEditor(
        editorState.watermarkSpec,
        activeOrBlockedDocId,
        editorState.watermarkRequired,
      ) !== null) ||
    (editorState.watermarkSpec === null && editorState.watermarkRequired);

  if (buffer && !isFailClosed) {
    card.appendChild(
      createEl(
        "p",
        "editor-meta-strip mono",
        `${buffer.virtual_path} · ${buffer.plaintext_bytes} B · Zero local disk writes`,
      ),
    );
    card.appendChild(
      renderEditorSaveControlsBar(buffer, disabled, {
        expectedSessionId: saveOptions?.expectedSessionId,
        documentLabel: buffer.original_filename,
        onRender,
        runWithJitAuth: saveOptions?.runWithJitAuth,
        ipc: saveOptions?.saveIpc,
        onSaved: (res) => {
          if (
            editorState.activeBuffer &&
            editorState.activeBuffer.document_session_id ===
              res.document_session_id
          ) {
            editorState.activeBuffer = {
              ...editorState.activeBuffer,
              dirty: false,
              modified_at: res.modified_at,
              plaintext_bytes: res.plaintext_bytes,
              plaintext_sha256: res.plaintext_sha256,
            };
          }
          saveOptions?.onDocumentSaved?.(res);
        },
        onBeforeClose: () => {
          wipeEditorViewportForPurge("editor_io_close");
        },
        onClosed: (docId, res) => {
          if (
            editorState.activeBuffer?.document_session_id === docId ||
            editorState.watermarkBlockedDocId === docId
          ) {
            wipeEditorViewportForPurge("editor_io_close");
          }
          saveOptions?.onDocumentClosed?.(docId, res);
        },
      }),
    );
  }

  // Dedicated viewport surface container protected by #44 dynamic watermark overlay.
  const surface = createEl("div", "editor-viewport-surface");
  surface.setAttribute("data-editor-viewport-surface", "true");
  activeSurfaceEl = surface;

  if (buffer && !isFailClosed) {
    switch (buffer.content.format) {
      case "txt":
      case "markdown":
        surface.appendChild(
          renderTxtSurface(buffer, buffer.content.text, disabled, onRender),
        );
        break;
      case "docx":
        surface.appendChild(
          renderDocxSurface(buffer, buffer.content, disabled, onRender),
        );
        break;
      case "xlsx":
        surface.appendChild(
          renderXlsxSurface(buffer, buffer.content, disabled, onRender),
        );
        break;
      case "pptx":
        surface.appendChild(
          renderPptxSurface(buffer, buffer.content, disabled, onRender),
        );
        break;
    }
  }

  card.appendChild(surface);
  return card;
}

/**
 * Triggers saving the currently active editable document (used by `Cmd/Ctrl+S`).
 * Returns `true` if a save was initiated, `false` if no editable document is active.
 */
export function triggerActiveEditorSave(
  onRender: () => void,
  saveOptions?: EditorViewportSaveOptions,
  rotateKey = false,
): boolean {
  const buffer = editorState.activeBuffer;
  if (!buffer || editorState.busy || isEditorSaveBusy()) {
    return false;
  }
  if (
    editorState.watermarkTamperLocked ||
    editorState.watermarkError !== null ||
    (editorState.watermarkSpec === null && editorState.watermarkRequired)
  ) {
    return false;
  }
  void executeEditorSave(buffer.document_session_id, undefined, rotateKey, {
    expectedSessionId: saveOptions?.expectedSessionId,
    documentLabel: buffer.original_filename,
    onRender,
    runWithJitAuth: saveOptions?.runWithJitAuth,
    ipc: saveOptions?.saveIpc,
    onSaved: (res) => {
      if (
        editorState.activeBuffer &&
        editorState.activeBuffer.document_session_id === res.document_session_id
      ) {
        editorState.activeBuffer = {
          ...editorState.activeBuffer,
          dirty: false,
          modified_at: res.modified_at,
          plaintext_bytes: res.plaintext_bytes,
          plaintext_sha256: res.plaintext_sha256,
        };
      }
      saveOptions?.onDocumentSaved?.(res);
    },
    onBeforeClose: () => {
      wipeEditorViewportForPurge("editor_io_close");
    },
    onClosed: (docId, res) => {
      if (
        editorState.activeBuffer?.document_session_id === docId ||
        editorState.watermarkBlockedDocId === docId
      ) {
        wipeEditorViewportForPurge("editor_io_close");
      }
      saveOptions?.onDocumentClosed?.(docId, res);
    },
  });
  return true;
}
