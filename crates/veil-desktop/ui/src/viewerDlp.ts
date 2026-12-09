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
  code?: string;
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

export interface DestroyableLoadingTask {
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
  destroyedLoadingTasks: number;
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
 * Matches BOTH logical `event.key` and physical `event.code` so macOS Option-composed
 * dead keys (`Cmd+Option+I/J/C/U`) and non-Latin keyboard layouts cannot bypass DLP.
 * Returns the blocked action name or `null` if the shortcut is permitted.
 */
export function classifyBlockedShortcut(
  event: DlpKeyboardEventLike,
  viewerRoot: DlpNodeLike,
  devtoolsDisabled: boolean,
): BlockedDlpAction | null {
  const key = (event.key ?? "").toLowerCase();
  const code = event.code ?? "";
  const primaryMod = event.ctrlKey || event.metaKey;
  const matchesKey = (logicalKey: string, physicalCode: string): boolean =>
    key === logicalKey || code === physicalCode;

  if (primaryMod && !event.altKey && matchesKey("s", "KeyS")) {
    return "save";
  }
  if (primaryMod && !event.altKey && matchesKey("p", "KeyP")) {
    return "print";
  }

  // Keyboard context-menu shortcuts (`ContextMenu` / Apps key and `Shift+F10`).
  if (key === "contextmenu" || code === "ContextMenu") {
    return "context_menu";
  }
  if (
    event.shiftKey &&
    !event.ctrlKey &&
    !event.metaKey &&
    !event.altKey &&
    (key === "f10" || code === "F10")
  ) {
    return "context_menu";
  }

  if (devtoolsDisabled) {
    if (key === "f12" || code === "F12") {
      return "devtools";
    }
    if (
      event.ctrlKey &&
      event.shiftKey &&
      (matchesKey("i", "KeyI") ||
        matchesKey("j", "KeyJ") ||
        matchesKey("c", "KeyC"))
    ) {
      return "devtools";
    }
    if (
      event.metaKey &&
      event.altKey &&
      (matchesKey("i", "KeyI") ||
        matchesKey("j", "KeyJ") ||
        matchesKey("c", "KeyC"))
    ) {
      return "devtools";
    }
    if (
      (primaryMod &&
        !event.shiftKey &&
        !event.altKey &&
        matchesKey("u", "KeyU")) ||
      (event.metaKey &&
        event.altKey &&
        !event.shiftKey &&
        matchesKey("u", "KeyU"))
    ) {
      return "view_source";
    }
  }

  // Block clipboard copy/cut and select-all whenever focus is inside the viewer
  // or not inside an external form input (e.g., passphrase / search input).
  if (!isEditableFormControlOutsideViewer(event.target, viewerRoot)) {
    if (primaryMod && !event.altKey) {
      if (matchesKey("c", "KeyC")) {
        return "clipboard_copy";
      }
      if (matchesKey("x", "KeyX")) {
        return "clipboard_cut";
      }
      if (matchesKey("a", "KeyA")) {
        return "selection";
      }
    }

    // Legacy Windows/Linux clipboard shortcuts: `Ctrl+Insert` (copy) & `Shift+Delete` (cut).
    if (
      event.ctrlKey &&
      !event.metaKey &&
      !event.altKey &&
      !event.shiftKey &&
      (key === "insert" || code === "Insert")
    ) {
      return "clipboard_copy";
    }
    if (
      event.shiftKey &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.altKey &&
      (key === "delete" || code === "Delete")
    ) {
      return "clipboard_cut";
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

  const hadOwnPrint = Object.prototype.hasOwnProperty.call(targetWindow, "print");
  const originalPrintDescriptor = hadOwnPrint
    ? Object.getOwnPropertyDescriptor(targetWindow, "print")
    : undefined;
  const originalPrint = targetWindow.print;
  const blockedPrint = (): void => {
    options.onBeforePrint?.();
    notify("print");
  };
  let printOverrideMode: "none" | "assign" | "define" = "none";
  try {
    targetWindow.print = blockedPrint;
    if (targetWindow.print === blockedPrint) {
      printOverrideMode = "assign";
    }
  } catch {
    // Direct assignment can throw when `Window.prototype` is frozen or `print` is inherited non-writable.
  }
  if (printOverrideMode === "none") {
    try {
      Object.defineProperty(targetWindow, "print", {
        value: blockedPrint,
        configurable: true,
        writable: true,
      });
      if (targetWindow.print === blockedPrint) {
        printOverrideMode = "define";
      }
    } catch {
      // Non-configurable window.print; shortcut + beforeprint + @media print still guard.
    }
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
      if (printOverrideMode === "assign") {
        try {
          targetWindow.print = originalPrint;
        } catch {
          // Ignore restore errors on non-configurable globals.
        }
      } else if (printOverrideMode === "define") {
        try {
          if (hadOwnPrint && originalPrintDescriptor) {
            Object.defineProperty(targetWindow, "print", originalPrintDescriptor);
          } else {
            delete (targetWindow as { print?: unknown }).print;
          }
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
  private readonly loadingTasks = new Set<DestroyableLoadingTask>();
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

  trackLoadingTask(task: DestroyableLoadingTask): void {
    this.loadingTasks.add(task);
  }

  untrackLoadingTask(task: DestroyableLoadingTask): void {
    this.loadingTasks.delete(task);
  }

  trackPdfDocument(doc: DestroyablePdfDocument): void {
    this.pdfDocuments.add(doc);
  }

  hasTrackedResources(): boolean {
    return (
      this.buffers.size > 0 ||
      this.canvases2d.size > 0 ||
      this.webglCanvases.size > 0 ||
      this.bitmaps.size > 0 ||
      this.renderTasks.size > 0 ||
      this.loadingTasks.size > 0 ||
      this.pdfDocuments.size > 0
    );
  }

  /**
   * Synchronously scrubs all tracked raw buffers, bitmaps, render/loading tasks,
   * and Canvas2D/WebGL2 backing stores (suitable for `beforeunload`/`pagehide`/`beforeprint`).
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

    let destroyedLoadingTasks = 0;
    for (const task of this.loadingTasks) {
      try {
        void task.destroy();
      } catch {
        // Ignore already-destroyed loading tasks.
      }
      destroyedLoadingTasks += 1;
    }
    this.loadingTasks.clear();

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

    return {
      zeroizedBytes,
      zeroizedBuffers,
      clearedCanvases,
      destroyedDocuments,
      destroyedLoadingTasks,
      closedBitmaps,
      canceledRenderTasks,
    };
  }

  /**
   * Synchronously cancels active render tasks, closes ImageBitmaps, and scrubs all
   * Canvas2D and WebGL2 contexts before awaiting asynchronous PDF loading-task /
   * document teardown and deterministically zeroizing all tracked raw & worker buffers.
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

    // Synchronously release decoded bitmaps and blank all Canvas2D/WebGL2 backing
    // stores BEFORE awaiting async PDF teardown so pixels vanish immediately on
    // lock/logout/switch and a delayed `doc.destroy()` can never wipe a newer
    // document's shared `<canvas>` element.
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

    let destroyedLoadingTasks = 0;
    const loaders = Array.from(this.loadingTasks);
    this.loadingTasks.clear();
    for (const task of loaders) {
      try {
        await task.destroy();
      } catch {
        // Ignore already-destroyed loading task.
      }
      destroyedLoadingTasks += 1;
    }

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

    let zeroizedBytes = 0;
    let zeroizedBuffers = 0;
    for (const buf of this.buffers) {
      zeroizedBytes += zeroizeBuffer(buf);
      zeroizedBuffers += 1;
    }
    this.buffers.clear();

    return {
      zeroizedBytes,
      zeroizedBuffers,
      clearedCanvases,
      destroyedDocuments,
      destroyedLoadingTasks,
      closedBitmaps,
      canceledRenderTasks,
    };
  }
}

export interface PrintLeaseOptions {
  onBeforePrint: () => void;
  onBlockedPrintAction?: () => void;
}

export interface ViewOnlyDlpLeaseOptions {
  viewerRoot: DlpNodeLike;
  devtoolsDisabled: boolean;
  isActivePane?: () => boolean;
  onBlockedAction?: (action: BlockedDlpAction) => void;
  onBeforePrint: () => void;
}

export interface DlpLeaseHandle {
  release(): void;
  isActive(): boolean;
}

/**
 * Reference-counted multi-tab Print & View-Only DLP coordinator (Story #150).
 *
 * Guarantees:
 * - Opening N tabs installs ONE shared `window.print` / `beforeprint` / `Ctrl+P` guard.
 * - Closing 1 of N tabs decrements the refcount without restoring `window.print` or
 *   removing protection for sibling tabs; original `window.print` is restored strictly
 *   when the last print lease releases (`count: 1 -> 0`).
 * - In Split View (View-Only PDF + Editable DOCX/MD), view-only DLP (copy/cut/selection/
 *   context-menu/drag-drop/save) is enforced on the view-only pane without breaking
 *   editing or saving in the editable sibling pane.
 */
export class PrintAndDlpCoordinator {
  private readonly targetDocument: DlpEventTargetLike;
  private readonly targetWindow: DlpWindowLike;
  private nextLeaseId = 1;
  private readonly printLeases = new Map<number, PrintLeaseOptions>();
  private readonly viewOnlyLeases = new Map<
    number,
    ViewOnlyDlpLeaseOptions & {
      printLease: DlpLeaseHandle;
      onSelectStart: (event: DlpEventLike) => void;
    }
  >();

  private printGuardsAttached = false;
  private hadOwnPrint = false;
  private originalPrintDescriptor: PropertyDescriptor | undefined;
  private originalPrint: (() => void) | undefined;
  private printOverrideMode: "none" | "assign" | "define" = "none";

  private viewOnlyGuardsAttached = false;

  private readonly onWindowBeforePrint = (event: DlpEventLike): void => {
    if (this.printLeases.size === 0) {
      return;
    }
    blockEvent(event);
    const snapshot = Array.from(this.printLeases.values());
    for (const lease of snapshot) {
      lease.onBeforePrint();
      lease.onBlockedPrintAction?.();
    }
  };

  private readonly onWindowPrintKeyDown = (rawEvent: DlpEventLike): void => {
    if (this.printLeases.size === 0) {
      return;
    }
    const keyEvent = rawEvent as DlpKeyboardEventLike;
    const key = (keyEvent.key ?? "").toLowerCase();
    const code = keyEvent.code ?? "";
    const primaryMod = keyEvent.ctrlKey || keyEvent.metaKey;
    if (primaryMod && !keyEvent.altKey && (key === "p" || code === "KeyP")) {
      blockEvent(keyEvent);
      const snapshot = Array.from(this.printLeases.values());
      for (const lease of snapshot) {
        lease.onBeforePrint();
        lease.onBlockedPrintAction?.();
      }
    }
  };

  private readonly onViewOnlyKeyDown = (rawEvent: DlpEventLike): void => {
    if (this.viewOnlyLeases.size === 0) {
      return;
    }
    const keyEvent = rawEvent as DlpKeyboardEventLike;
    const targetLease = this.findLeaseForTarget(keyEvent.target);
    const anyDevtoolsDisabled = Array.from(this.viewOnlyLeases.values()).some(
      (lease) => lease.devtoolsDisabled,
    );

    if (targetLease) {
      const blocked = classifyBlockedShortcut(
        keyEvent,
        targetLease.viewerRoot,
        targetLease.devtoolsDisabled,
      );
      if (blocked !== null && blocked !== "print") {
        blockEvent(keyEvent);
        targetLease.onBlockedAction?.(blocked);
      }
      return;
    }

    // Outside any view-only pane root:
    // 1. Always enforce devtools / view_source if ANY view-only lease disables devtools.
    const dummyRoot: DlpNodeLike = {
      addEventListener() {},
      removeEventListener() {},
      contains() {
        return false;
      },
    };
    const globalBlocked = classifyBlockedShortcut(
      keyEvent,
      dummyRoot,
      anyDevtoolsDisabled,
    );
    if (globalBlocked === "devtools" || globalBlocked === "view_source") {
      blockEvent(keyEvent);
      for (const lease of Array.from(this.viewOnlyLeases.values())) {
        if (lease.devtoolsDisabled) {
          lease.onBlockedAction?.(globalBlocked);
        }
      }
      return;
    }

    // 2. If target is inside an editable form control or another non-viewer pane, do NOT
    // block sibling editable shortcuts (e.g. Split View PDF + Editable Markdown/DOCX).
    if (this.isEditableControlTarget(keyEvent.target)) {
      return;
    }
    if (this.isInsideSiblingEditablePane(keyEvent.target)) {
      return;
    }

    const activeLease = this.findActiveViewOnlyLease();
    if (!activeLease) {
      return;
    }
    const activeBlocked = classifyBlockedShortcut(
      keyEvent,
      activeLease.viewerRoot,
      activeLease.devtoolsDisabled,
    );
    if (activeBlocked !== null && activeBlocked !== "print") {
      blockEvent(keyEvent);
      activeLease.onBlockedAction?.(activeBlocked);
    }
  };

  private readonly onViewOnlyContextMenu = (event: DlpEventLike): void => {
    if (
      !this.findLeaseForTarget(event.target) &&
      this.isInsideTabBar(event.target)
    ) {
      return;
    }
    const lease = this.resolveScopedViewOnlyLease(event.target);
    if (!lease) {
      return;
    }
    blockEvent(event);
    lease.onBlockedAction?.("context_menu");
  };

  private readonly onViewOnlyCopy = (rawEvent: DlpEventLike): void => {
    const lease = this.resolveScopedViewOnlyLease(rawEvent.target);
    if (!lease) {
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
    lease.onBlockedAction?.("clipboard_copy");
  };

  private readonly onViewOnlyCut = (rawEvent: DlpEventLike): void => {
    const lease = this.resolveScopedViewOnlyLease(rawEvent.target);
    if (!lease) {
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
    lease.onBlockedAction?.("clipboard_cut");
  };

  private readonly onViewOnlyDragBlocked = (event: DlpEventLike): void => {
    const lease = this.resolveScopedViewOnlyLease(event.target);
    if (!lease) {
      return;
    }
    blockEvent(event);
    lease.onBlockedAction?.("drag_drop");
  };

  constructor(
    targetDocument: DlpEventTargetLike,
    targetWindow: DlpWindowLike,
  ) {
    this.targetDocument = targetDocument;
    this.targetWindow = targetWindow;
  }

  private findLeaseForTarget(
    target: unknown,
  ): ViewOnlyDlpLeaseOptions | null {
    if (!target || typeof target !== "object") {
      return null;
    }
    for (const lease of this.viewOnlyLeases.values()) {
      if (
        typeof lease.viewerRoot.contains === "function" &&
        lease.viewerRoot.contains(target)
      ) {
        return lease;
      }
    }
    return null;
  }

  private findActiveViewOnlyLease(): ViewOnlyDlpLeaseOptions | null {
    for (const lease of this.viewOnlyLeases.values()) {
      if (lease.isActivePane ? lease.isActivePane() : true) {
        return lease;
      }
    }
    return null;
  }

  private resolveElementTarget(
    target: unknown,
  ): {
    tagName?: unknown;
    isContentEditable?: unknown;
    closest?: (selector: string) => unknown;
  } | null {
    if (!target || typeof target !== "object") {
      return null;
    }
    const candidate = target as {
      tagName?: unknown;
      isContentEditable?: unknown;
      closest?: (selector: string) => unknown;
      parentElement?: unknown;
      parentNode?: unknown;
    };
    if (typeof Element !== "undefined" && target instanceof Element) {
      return candidate;
    }
    if (
      typeof candidate.closest === "function" ||
      typeof candidate.tagName === "string"
    ) {
      return candidate;
    }
    const parent = candidate.parentElement ?? candidate.parentNode;
    if (parent && typeof parent === "object") {
      return parent as {
        tagName?: unknown;
        isContentEditable?: unknown;
        closest?: (selector: string) => unknown;
      };
    }
    return null;
  }

  private isEditableControlTarget(target: unknown): boolean {
    const maybeNode = this.resolveElementTarget(target);
    if (!maybeNode) {
      return false;
    }
    const tag =
      typeof maybeNode.tagName === "string"
        ? maybeNode.tagName.toUpperCase()
        : "";
    return (
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      maybeNode.isContentEditable === true
    );
  }

  private isInsideSiblingEditablePane(target: unknown): boolean {
    const maybeEl = this.resolveElementTarget(target);
    if (!maybeEl || typeof maybeEl.closest !== "function") {
      return false;
    }
    try {
      return Boolean(maybeEl.closest('[data-tab-access-mode="editable"]'));
    } catch {
      return false;
    }
  }

  private isInsideTabBar(target: unknown): boolean {
    const maybeEl = this.resolveElementTarget(target);
    if (!maybeEl || typeof maybeEl.closest !== "function") {
      return false;
    }
    try {
      return Boolean(maybeEl.closest(".veil-tab-bar"));
    } catch {
      return false;
    }
  }

  private resolveScopedViewOnlyLease(
    target: unknown,
  ): ViewOnlyDlpLeaseOptions | null {
    const direct = this.findLeaseForTarget(target);
    if (direct) {
      return direct;
    }
    if (
      this.isEditableControlTarget(target) ||
      this.isInsideSiblingEditablePane(target)
    ) {
      return null;
    }
    return this.findActiveViewOnlyLease();
  }

  private installPrintGuardsIfNeeded(): void {
    if (this.printGuardsAttached) {
      return;
    }
    this.printGuardsAttached = true;
    this.hadOwnPrint = Object.prototype.hasOwnProperty.call(
      this.targetWindow,
      "print",
    );
    this.originalPrintDescriptor = this.hadOwnPrint
      ? Object.getOwnPropertyDescriptor(this.targetWindow, "print")
      : undefined;
    this.originalPrint = this.targetWindow.print;
    this.printOverrideMode = "none";

    const blockedPrint = (): void => {
      const snapshot = Array.from(this.printLeases.values());
      for (const lease of snapshot) {
        lease.onBeforePrint();
        lease.onBlockedPrintAction?.();
      }
    };

    try {
      this.targetWindow.print = blockedPrint;
      if (this.targetWindow.print === blockedPrint) {
        this.printOverrideMode = "assign";
      }
    } catch {
      // Direct assignment can throw when prototype is frozen.
    }
    if (this.printOverrideMode === "none") {
      try {
        Object.defineProperty(this.targetWindow, "print", {
          value: blockedPrint,
          configurable: true,
          writable: true,
        });
        if (this.targetWindow.print === blockedPrint) {
          this.printOverrideMode = "define";
        }
      } catch {
        // Non-configurable window.print; shortcut + beforeprint + @media print still guard.
      }
    }

    this.targetWindow.addEventListener("beforeprint", this.onWindowBeforePrint, true);
    this.targetWindow.addEventListener("keydown", this.onWindowPrintKeyDown, true);
  }

  private teardownPrintGuardsIfUnused(): void {
    if (!this.printGuardsAttached || this.printLeases.size > 0) {
      return;
    }
    this.printGuardsAttached = false;
    this.targetWindow.removeEventListener(
      "beforeprint",
      this.onWindowBeforePrint,
      true,
    );
    this.targetWindow.removeEventListener(
      "keydown",
      this.onWindowPrintKeyDown,
      true,
    );

    if (this.printOverrideMode === "assign") {
      try {
        this.targetWindow.print = this.originalPrint;
      } catch {
        // Ignore restore errors on non-configurable globals.
      }
    } else if (this.printOverrideMode === "define") {
      try {
        if (this.hadOwnPrint && this.originalPrintDescriptor) {
          Object.defineProperty(
            this.targetWindow,
            "print",
            this.originalPrintDescriptor,
          );
        } else {
          delete (this.targetWindow as { print?: unknown }).print;
        }
      } catch {
        // Ignore restore errors on non-configurable globals.
      }
    }
    this.printOverrideMode = "none";
  }

  private installViewOnlyGuardsIfNeeded(): void {
    if (this.viewOnlyGuardsAttached) {
      return;
    }
    this.viewOnlyGuardsAttached = true;
    this.targetWindow.addEventListener("keydown", this.onViewOnlyKeyDown, true);
    this.targetDocument.addEventListener(
      "contextmenu",
      this.onViewOnlyContextMenu,
      true,
    );
    this.targetDocument.addEventListener("copy", this.onViewOnlyCopy, true);
    this.targetDocument.addEventListener("cut", this.onViewOnlyCut, true);
    this.targetDocument.addEventListener(
      "dragstart",
      this.onViewOnlyDragBlocked,
      true,
    );
    this.targetDocument.addEventListener(
      "dragover",
      this.onViewOnlyDragBlocked,
      true,
    );
    this.targetDocument.addEventListener(
      "drop",
      this.onViewOnlyDragBlocked,
      true,
    );
  }

  private teardownViewOnlyGuardsIfUnused(): void {
    if (!this.viewOnlyGuardsAttached || this.viewOnlyLeases.size > 0) {
      return;
    }
    this.viewOnlyGuardsAttached = false;
    this.targetWindow.removeEventListener(
      "keydown",
      this.onViewOnlyKeyDown,
      true,
    );
    this.targetDocument.removeEventListener(
      "contextmenu",
      this.onViewOnlyContextMenu,
      true,
    );
    this.targetDocument.removeEventListener("copy", this.onViewOnlyCopy, true);
    this.targetDocument.removeEventListener("cut", this.onViewOnlyCut, true);
    this.targetDocument.removeEventListener(
      "dragstart",
      this.onViewOnlyDragBlocked,
      true,
    );
    this.targetDocument.removeEventListener(
      "dragover",
      this.onViewOnlyDragBlocked,
      true,
    );
    this.targetDocument.removeEventListener(
      "drop",
      this.onViewOnlyDragBlocked,
      true,
    );
  }

  acquirePrintGuard(options: PrintLeaseOptions): DlpLeaseHandle {
    const id = this.nextLeaseId;
    this.nextLeaseId += 1;
    this.printLeases.set(id, options);
    this.installPrintGuardsIfNeeded();
    let active = true;
    return {
      release: (): void => {
        if (!active) {
          return;
        }
        active = false;
        this.printLeases.delete(id);
        this.teardownPrintGuardsIfUnused();
      },
      isActive: (): boolean => active,
    };
  }

  acquireViewOnlyDlpGuard(options: ViewOnlyDlpLeaseOptions): DlpLeaseHandle {
    const id = this.nextLeaseId;
    this.nextLeaseId += 1;
    const printLease = this.acquirePrintGuard({
      onBeforePrint: options.onBeforePrint,
      onBlockedPrintAction: () => options.onBlockedAction?.("print"),
    });
    const onSelectStart = (event: DlpEventLike): void => {
      blockEvent(event);
      options.onBlockedAction?.("selection");
    };
    options.viewerRoot.addEventListener("selectstart", onSelectStart, true);
    this.viewOnlyLeases.set(id, {
      ...options,
      printLease,
      onSelectStart,
    });
    this.installViewOnlyGuardsIfNeeded();

    let active = true;
    return {
      release: (): void => {
        if (!active) {
          return;
        }
        active = false;
        const entry = this.viewOnlyLeases.get(id);
        if (entry) {
          entry.viewerRoot.removeEventListener(
            "selectstart",
            entry.onSelectStart,
            true,
          );
          entry.printLease.release();
          this.viewOnlyLeases.delete(id);
        }
        this.teardownViewOnlyGuardsIfUnused();
      },
      isActive: (): boolean => active,
    };
  }

  getPrintLeaseCount(): number {
    return this.printLeases.size;
  }

  getViewOnlyLeaseCount(): number {
    return this.viewOnlyLeases.size;
  }
}

let sharedPrintAndDlpCoordinator: PrintAndDlpCoordinator | null = null;

export function getSharedPrintAndDlpCoordinator(): PrintAndDlpCoordinator | null {
  if (sharedPrintAndDlpCoordinator) {
    return sharedPrintAndDlpCoordinator;
  }
  if (typeof document === "undefined" || typeof window === "undefined") {
    return null;
  }
  sharedPrintAndDlpCoordinator = new PrintAndDlpCoordinator(
    document as unknown as DlpEventTargetLike,
    window as unknown as DlpWindowLike,
  );
  return sharedPrintAndDlpCoordinator;
}
