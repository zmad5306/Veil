/**
 * View-only Data Leak Prevention (DLP) lockdown and instant WebView memory/canvas
 * zeroization primitives (#41; HLR §6).
 *
 * Security Guarantees:
 * - Blocks Save (`Ctrl/Cmd+S`), Print (`Ctrl/Cmd+P`, `window.print()`, `beforeprint`),
 *   right-click / keyboard context menus, clipboard copy/cut, text selection,
 *   drag-and-drop exfiltration, and production/release WebView DevTools shortcuts.
 * - Immediately overwrites retained `Uint8Array` / `ArrayBuffer` buffers with zeros
 *   (`fill(0)`), cancels active PDF.js render tasks, destroys `PDFDocumentProxy`,
 *   closes any `ImageBitmap`, clears Canvas2D pixels and resizes to `0x0`, and deletes
 *   WebGL2 textures/buffers/programs + clears framebuffers + loses WebGL context.
 */

export type BlockedDlpAction =
  | "save"
  | "print"
  | "context_menu"
  | "clipboard_copy"
  | "clipboard_cut"
  | "selection"
  | "drag_drop"
  | "devtools"
  | "view_source";

export interface ViewerDlpOptions {
  devtoolsDisabled: boolean;
  onBlockedAction?: (action: BlockedDlpAction) => void;
  onBeforePrint?: () => void;
}

export interface DlpEventLike {
  preventDefault(): void;
  stopImmediatePropagation?(): void;
  stopPropagation?(): void;
  target?: unknown;
}

export interface DlpKeyboardEventLike extends DlpEventLike {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
}

export interface DlpClipboardEventLike extends DlpEventLike {
  clipboardData?: {
    clearData?(): void;
    setData?(format: string, data: string): void;
  } | null;
}

export interface DlpEventTargetLike {
  addEventListener(
    type: string,
    listener: (event: DlpEventLike) => void,
    options?: boolean | AddEventListenerOptions,
  ): void;
  removeEventListener(
    type: string,
    listener: (event: DlpEventLike) => void,
    options?: boolean | EventListenerOptions,
  ): void;
}

export interface DlpWindowLike extends DlpEventTargetLike {
  print?: () => void;
}

export interface DlpNodeLike extends DlpEventTargetLike {
  contains?(other: unknown): boolean;
}

export interface ViewerDlpGuardHandle {
  detach(): void;
  isAttached(): boolean;
}

export interface ScrubbableCanvas2DContext {
  save?(): void;
  restore?(): void;
  setTransform?(
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
  ): void;
  clearRect(x: number, y: number, w: number, h: number): void;
  fillRect(x: number, y: number, w: number, h: number): void;
  fillStyle: string | CanvasGradient | CanvasPattern;
}

export interface ScrubbableCanvas2D {
  width: number;
  height: number;
  getContext(contextId: "2d"): ScrubbableCanvas2DContext | null;
}

export interface WebGlLoseContextExtension {
  loseContext(): void;
}

export interface ScrubbableWebGL2Context {
  readonly FRAMEBUFFER: number;
  readonly COLOR_BUFFER_BIT: number;
  readonly DEPTH_BUFFER_BIT: number;
  bindFramebuffer(target: number, framebuffer: WebGLFramebuffer | null): void;
  viewport(x: number, y: number, width: number, height: number): void;
  clearColor(red: number, green: number, blue: number, alpha: number): void;
  clear(mask: number): void;
  deleteTexture(texture: WebGLTexture | null): void;
  deleteBuffer(buffer: WebGLBuffer | null): void;
  deleteVertexArray?(vertexArray: WebGLVertexArrayObject | null): void;
  deleteShader?(shader: WebGLShader | null): void;
  deleteProgram(program: WebGLProgram | null): void;
  getExtension(name: "WEBGL_lose_context"): WebGlLoseContextExtension | null;
}

export interface WebGlScrubResources {
  gl: ScrubbableWebGL2Context;
  textures: Array<WebGLTexture | null>;
  buffers: Array<WebGLBuffer | null>;
  vertexArrays?: Array<WebGLVertexArrayObject | null>;
  shaders?: Array<WebGLShader | null>;
  programs: Array<WebGLProgram | null>;
}

export interface ScrubbableWebGLCanvas {
  width: number;
  height: number;
}

export interface CancelableRenderTask {
  cancel(): void;
}

export interface DestroyablePdfDocument {
  destroy(): Promise<void> | void;
}

export interface ClosableBitmap {
  close(): void;
}

export interface ViewerPurgeReport {
  zeroizedBytes: number;
  zeroizedBuffers: number;
  clearedCanvases: number;
  destroyedDocuments: number;
  closedBitmaps: number;
  canceledRenderTasks: number;
}

function blockEvent(event: DlpEventLike): void {
  event.preventDefault();
  if (typeof event.stopImmediatePropagation === "function") {
    event.stopImmediatePropagation();
  } else if (typeof event.stopPropagation === "function") {
    event.stopPropagation();
  }
}

function isEditableFormControlOutsideViewer(
  target: unknown,
  viewerRoot: DlpNodeLike,
): boolean {
  if (!target || typeof target !== "object") {
    return false;
  }
  const maybeNode = target as { tagName?: unknown; isContentEditable?: unknown };
  if (typeof viewerRoot.contains === "function" && viewerRoot.contains(target)) {
    return false;
  }
  const tag =
    typeof maybeNode.tagName === "string" ? maybeNode.tagName.toUpperCase() : "";
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    maybeNode.isContentEditable === true
  );
}

/**
 * Classifies a keyboard event against the view-only DLP restriction matrix.
 * Returns the blocked action name or `null` if the shortcut is permitted.
 */
export function classifyBlockedShortcut(
  event: DlpKeyboardEventLike,
  viewerRoot: DlpNodeLike,
  devtoolsDisabled: boolean,
): BlockedDlpAction | null {
  const key = event.key.toLowerCase();
  const primaryMod = event.ctrlKey || event.metaKey;

  if (primaryMod && !event.altKey && key === "s") {
    return "save";
  }
  if (primaryMod && !event.altKey && key === "p") {
    return "print";
  }

  if (devtoolsDisabled) {
    if (key === "f12") {
      return "devtools";
    }
    if (
      event.ctrlKey &&
      event.shiftKey &&
      (key === "i" || key === "j" || key === "c")
    ) {
      return "devtools";
    }
    if (
      event.metaKey &&
      event.altKey &&
      (key === "i" || key === "j" || key === "c")
    ) {
      return "devtools";
    }
    if (primaryMod && !event.shiftKey && !event.altKey && key === "u") {
      return "view_source";
    }
  }

  // Block clipboard copy/cut and select-all whenever focus is inside the viewer
  // or not inside an external form input (e.g., passphrase / search input).
  if (
    primaryMod &&
    !event.altKey &&
    !isEditableFormControlOutsideViewer(event.target, viewerRoot)
  ) {
    if (key === "c") {
      return "clipboard_copy";
    }
    if (key === "x") {
      return "clipboard_cut";
    }
    if (key === "a") {
      return "selection";
    }
  }

  return null;
}

/**
 * Attaches capture-phase view-only DLP lockdown listeners and overrides `window.print`
 * for the lifetime of an active view-only document session.
 */
export function attachViewerDlpGuards(
  targetDocument: DlpEventTargetLike,
  targetWindow: DlpWindowLike,
  viewerRoot: DlpNodeLike,
  options: ViewerDlpOptions,
): ViewerDlpGuardHandle {
  let attached = true;

  const notify = (action: BlockedDlpAction): void => {
    options.onBlockedAction?.(action);
  };

  const onKeyDown = (rawEvent: DlpEventLike): void => {
    const keyEvent = rawEvent as DlpKeyboardEventLike;
    const blocked = classifyBlockedShortcut(
      keyEvent,
      viewerRoot,
      options.devtoolsDisabled,
    );
    if (blocked !== null) {
      blockEvent(keyEvent);
      notify(blocked);
    }
  };

  const onContextMenu = (event: DlpEventLike): void => {
    blockEvent(event);
    notify("context_menu");
  };

  const onCopy = (rawEvent: DlpEventLike): void => {
    if (isEditableFormControlOutsideViewer(rawEvent.target, viewerRoot)) {
      return;
    }
    const clipEvent = rawEvent as DlpClipboardEventLike;
    try {
      clipEvent.clipboardData?.clearData?.();
      clipEvent.clipboardData?.setData?.("text/plain", "");
    } catch {
      // Ignore restricted clipboardData mutations.
    }
    blockEvent(clipEvent);
    notify("clipboard_copy");
  };

  const onCut = (rawEvent: DlpEventLike): void => {
    if (isEditableFormControlOutsideViewer(rawEvent.target, viewerRoot)) {
      return;
    }
    const clipEvent = rawEvent as DlpClipboardEventLike;
    try {
      clipEvent.clipboardData?.clearData?.();
      clipEvent.clipboardData?.setData?.("text/plain", "");
    } catch {
      // Ignore restricted clipboardData mutations.
    }
    blockEvent(clipEvent);
    notify("clipboard_cut");
  };

  const onSelectStart = (event: DlpEventLike): void => {
    blockEvent(event);
    notify("selection");
  };

  const onDragBlocked = (event: DlpEventLike): void => {
    blockEvent(event);
    notify("drag_drop");
  };

  const onBeforePrint = (event: DlpEventLike): void => {
    blockEvent(event);
    options.onBeforePrint?.();
    notify("print");
  };

  const originalPrint = targetWindow.print;
  let printOverridden = false;
  try {
    targetWindow.print = (): void => {
      options.onBeforePrint?.();
      notify("print");
    };
    printOverridden = true;
  } catch {
    // Non-writable window.print in frozen environments; shortcut + @media print still guard.
  }

  targetWindow.addEventListener("keydown", onKeyDown, true);
  targetWindow.addEventListener("beforeprint", onBeforePrint, true);
  targetDocument.addEventListener("contextmenu", onContextMenu, true);
  targetDocument.addEventListener("copy", onCopy, true);
  targetDocument.addEventListener("cut", onCut, true);
  targetDocument.addEventListener("dragstart", onDragBlocked, true);
  targetDocument.addEventListener("dragover", onDragBlocked, true);
  targetDocument.addEventListener("drop", onDragBlocked, true);
  viewerRoot.addEventListener("selectstart", onSelectStart, true);

  return {
    detach(): void {
      if (!attached) {
        return;
      }
      attached = false;
      targetWindow.removeEventListener("keydown", onKeyDown, true);
      targetWindow.removeEventListener("beforeprint", onBeforePrint, true);
      targetDocument.removeEventListener("contextmenu", onContextMenu, true);
      targetDocument.removeEventListener("copy", onCopy, true);
      targetDocument.removeEventListener("cut", onCut, true);
      targetDocument.removeEventListener("dragstart", onDragBlocked, true);
      targetDocument.removeEventListener("dragover", onDragBlocked, true);
      targetDocument.removeEventListener("drop", onDragBlocked, true);
      viewerRoot.removeEventListener("selectstart", onSelectStart, true);
      if (printOverridden) {
        try {
          targetWindow.print = originalPrint;
        } catch {
          // Ignore restore errors on non-configurable globals.
        }
      }
    },
    isAttached(): boolean {
      return attached;
    },
  };
}

/**
 * Overwrites a `Uint8Array` or `ArrayBuffer` in-place with zeros (`0x00`).
 * Safely returns `0` if the underlying buffer was already detached.
 */
export function zeroizeBuffer(
  buf: Uint8Array | ArrayBuffer | null | undefined,
): number {
  if (!buf) {
    return 0;
  }
  try {
    const view = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    if (view.byteLength === 0 || view.buffer.byteLength === 0) {
      return 0;
    }
    view.fill(0);
    return view.byteLength;
  } catch {
    return 0;
  }
}

/**
 * Overwrites all pixels on a 2D `<canvas>` with transparent black and resets its
 * backing store dimensions to `0x0` so decoded raster frames do not linger in GPU/RAM.
 */
export function clearCanvas2d(canvas: ScrubbableCanvas2D): void {
  const ctx = canvas.getContext("2d");
  if (ctx) {
    ctx.save?.();
    ctx.setTransform?.(1, 0, 0, 1, 0, 0);
    const w = Math.max(canvas.width, 1);
    const h = Math.max(canvas.height, 1);
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "rgba(0, 0, 0, 0)";
    ctx.fillRect(0, 0, w, h);
    ctx.restore?.();
  }
  canvas.width = 0;
  canvas.height = 0;
}

/**
 * Deletes all WebGL2 GPU resources (textures, buffers, VAOs, shaders, programs),
 * clears the framebuffer to transparent black, shrinks the canvas to `0x0`, and
 * explicitly invokes `WEBGL_lose_context.loseContext()` to release GPU backing memory.
 */
export function clearWebGl2Canvas(
  canvas: ScrubbableWebGLCanvas,
  resources: WebGlScrubResources,
): void {
  const { gl } = resources;

  for (const tex of resources.textures) {
    if (tex) {
      gl.deleteTexture(tex);
    }
  }
  resources.textures.length = 0;

  for (const buf of resources.buffers) {
    if (buf) {
      gl.deleteBuffer(buf);
    }
  }
  resources.buffers.length = 0;

  if (resources.vertexArrays) {
    for (const vao of resources.vertexArrays) {
      if (vao) {
        gl.deleteVertexArray?.(vao);
      }
    }
    resources.vertexArrays.length = 0;
  }

  if (resources.shaders) {
    for (const shader of resources.shaders) {
      if (shader) {
        gl.deleteShader?.(shader);
      }
    }
    resources.shaders.length = 0;
  }

  for (const prog of resources.programs) {
    if (prog) {
      gl.deleteProgram(prog);
    }
  }
  resources.programs.length = 0;

  gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  gl.viewport(0, 0, Math.max(canvas.width, 1), Math.max(canvas.height, 1));
  gl.clearColor(0, 0, 0, 0);
  gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

  canvas.width = 0;
  canvas.height = 0;

  try {
    gl.getExtension("WEBGL_lose_context")?.loseContext();
  } catch {
    // Some software WebGL implementations do not expose WEBGL_lose_context.
  }
}

/**
 * Tracks all WebView-side decrypted buffers, PDF.js handles, `ImageBitmap` objects,
 * and Canvas2D / WebGL2 contexts for deterministic, single-call zeroization on close,
 * lock, logout, workspace switch, or window unload.
 */
export class ViewerMemoryScrubber {
  private readonly buffers = new Set<Uint8Array | ArrayBuffer>();
  private readonly canvases2d = new Set<ScrubbableCanvas2D>();
  private readonly webglCanvases = new Map<
    ScrubbableWebGLCanvas,
    WebGlScrubResources
  >();
  private readonly bitmaps = new Set<ClosableBitmap>();
  private readonly renderTasks = new Set<CancelableRenderTask>();
  private readonly pdfDocuments = new Set<DestroyablePdfDocument>();

  trackBuffer(buffer: Uint8Array | ArrayBuffer): void {
    this.buffers.add(buffer);
  }

  zeroizeAndUntrackBuffer(buffer: Uint8Array | ArrayBuffer): number {
    this.buffers.delete(buffer);
    return zeroizeBuffer(buffer);
  }

  trackCanvas2d(canvas: ScrubbableCanvas2D): void {
    this.canvases2d.add(canvas);
  }

  trackWebGl2(
    canvas: ScrubbableWebGLCanvas,
    resources: WebGlScrubResources,
  ): void {
    this.webglCanvases.set(canvas, resources);
  }

  trackBitmap(bitmap: ClosableBitmap): void {
    this.bitmaps.add(bitmap);
  }

  closeAndUntrackBitmap(bitmap: ClosableBitmap): void {
    this.bitmaps.delete(bitmap);
    try {
      bitmap.close();
    } catch {
      // Ignore already-closed ImageBitmap.
    }
  }

  trackRenderTask(task: CancelableRenderTask): void {
    this.renderTasks.add(task);
  }

  untrackRenderTask(task: CancelableRenderTask): void {
    this.renderTasks.delete(task);
  }

  trackPdfDocument(doc: DestroyablePdfDocument): void {
    this.pdfDocuments.add(doc);
  }

  /**
   * Synchronously scrubs all tracked raw buffers, bitmaps, render tasks, and
   * Canvas2D/WebGL2 backing stores (suitable for `beforeunload`/`pagehide`).
   */
  purgeSync(): ViewerPurgeReport {
    let canceledRenderTasks = 0;
    for (const task of this.renderTasks) {
      try {
        task.cancel();
      } catch {
        // Ignore already-finished tasks.
      }
      canceledRenderTasks += 1;
    }
    this.renderTasks.clear();

    let closedBitmaps = 0;
    for (const bitmap of this.bitmaps) {
      try {
        bitmap.close();
      } catch {
        // Ignore already-closed bitmaps.
      }
      closedBitmaps += 1;
    }
    this.bitmaps.clear();

    let zeroizedBytes = 0;
    let zeroizedBuffers = 0;
    for (const buf of this.buffers) {
      zeroizedBytes += zeroizeBuffer(buf);
      zeroizedBuffers += 1;
    }
    this.buffers.clear();

    let clearedCanvases = 0;
    for (const canvas of this.canvases2d) {
      clearCanvas2d(canvas);
      clearedCanvases += 1;
    }
    this.canvases2d.clear();

    for (const [canvas, resources] of this.webglCanvases.entries()) {
      clearWebGl2Canvas(canvas, resources);
      clearedCanvases += 1;
    }
    this.webglCanvases.clear();

    let destroyedDocuments = 0;
    for (const doc of this.pdfDocuments) {
      try {
        void doc.destroy();
      } catch {
        // Ignore teardown failures during synchronous unload.
      }
      destroyedDocuments += 1;
    }
    this.pdfDocuments.clear();

    return {
      zeroizedBytes,
      zeroizedBuffers,
      clearedCanvases,
      destroyedDocuments,
      closedBitmaps,
      canceledRenderTasks,
    };
  }

  /**
   * Cancels active render tasks, awaits PDF.js document destruction, closes any
   * bitmaps, zeroes all tracked buffers with `fill(0)`, and scrubs every Canvas2D
   * and WebGL2 context.
   */
  async purgeAll(): Promise<ViewerPurgeReport> {
    let canceledRenderTasks = 0;
    for (const task of this.renderTasks) {
      try {
        task.cancel();
      } catch {
        // Ignore already-completed render task.
      }
      canceledRenderTasks += 1;
    }
    this.renderTasks.clear();

    let destroyedDocuments = 0;
    const docs = Array.from(this.pdfDocuments);
    this.pdfDocuments.clear();
    for (const doc of docs) {
      try {
        await doc.destroy();
      } catch {
        // Ignore already-destroyed PDFDocumentProxy.
      }
      destroyedDocuments += 1;
    }

    let closedBitmaps = 0;
    for (const bitmap of this.bitmaps) {
      try {
        bitmap.close();
      } catch {
        // Ignore already-closed ImageBitmap.
      }
      closedBitmaps += 1;
    }
    this.bitmaps.clear();

    let zeroizedBytes = 0;
    let zeroizedBuffers = 0;
    for (const buf of this.buffers) {
      zeroizedBytes += zeroizeBuffer(buf);
      zeroizedBuffers += 1;
    }
    this.buffers.clear();

    let clearedCanvases = 0;
    for (const canvas of this.canvases2d) {
      clearCanvas2d(canvas);
      clearedCanvases += 1;
    }
    this.canvases2d.clear();

    for (const [canvas, resources] of this.webglCanvases.entries()) {
      clearWebGl2Canvas(canvas, resources);
      clearedCanvases += 1;
    }
    this.webglCanvases.clear();

    return {
      zeroizedBytes,
      zeroizedBuffers,
      clearedCanvases,
      destroyedDocuments,
      closedBitmaps,
      canceledRenderTasks,
    };
  }
}
