/**
 * Offline PDF.js + Hardware-Accelerated WebGL2/Canvas View-Only Document Viewer (#40, #41).
 *
 * Security & CSP Architecture:
 * - Strictly complies with `default-src 'none'; script-src 'self'; style-src 'self';
 *   connect-src 'self'; worker-src 'none'; frame-src 'none'` (zero inline styles, zero
 *   `<style>` injection, zero `URL.createObjectURL`, zero `blob:` URLs, zero `<img src>`,
 *   zero external CDNs, zero `eval` / `new Function`).
 * - Configures bundled `pdfjs-dist` to execute via its in-bundle main-thread fake worker
 *   (`globalThis.pdfjsWorker`) with `isEvalSupported: false`, `useSystemFonts: false`,
 *   and `disableFontFace: true`.
 * - Decodes `.png`, `.jpg`/`.jpeg`, and `.webp` bytes strictly in RAM via
 *   `createImageBitmap(new Blob([bytes], { type }))`, uploads to a WebGL2 shader pipeline
 *   (or Canvas2D fallback), immediately calls `bitmap.close()`, and immediately zeroes
 *   the encoded `Uint8Array` via `ViewerMemoryScrubber`.
 * - Enforces full view-only DLP lockdown (`viewerDlp.ts`) and instant zeroization +
 *   Rust `PurgeRegistry::on_file_close()` cleanup with zero disk/storage writes.
 */

import * as pdfjsLib from "pdfjs-dist/legacy/build/pdf.mjs";
import type {
  PDFDocumentLoadingTask,
  PDFDocumentProxy,
  RenderTask,
} from "pdfjs-dist/legacy/build/pdf.mjs";
import * as pdfjsWorker from "pdfjs-dist/legacy/build/pdf.worker.mjs";

import { loadOfflineStandardFontBytes } from "./pdfStandardFontsData.ts";
import {
  attachViewerDlpGuards,
  ViewerMemoryScrubber,
  zeroizeBuffer,
  type BlockedDlpAction,
  type DlpLeaseHandle,
  type PrintAndDlpCoordinator,
  type ViewerDlpGuardHandle,
  type ViewerPurgeReport,
} from "./viewerDlp.ts";
import {
  closeViewOnlyDocument,
  fetchViewOnlyPayload,
  openViewOnlyDescriptor,
  type CloseViewOnlyDocumentResponseDto,
  type ViewOnlyDocumentDescriptorDto,
  type ViewOnlyDocumentRequest,
} from "./viewerIpc.ts";

const MIN_ZOOM = 0.25;
const MAX_ZOOM = 4.0;
const ZOOM_STEP = 0.25;
const DEFAULT_IMAGE_CANVAS_WIDTH = 960;
const DEFAULT_IMAGE_CANVAS_HEIGHT = 460;
export const MAX_VIEWER_CANVAS_SIDE_PX = 8192;
export const MAX_VIEWER_CANVAS_PIXELS = 32 * 1024 * 1024;
export const MAX_VIEWER_IMAGE_SIDE_PX = 16384;
export const MAX_VIEWER_IMAGE_PIXELS = 64 * 1024 * 1024;
export const MAX_PDF_EMBEDDED_IMAGE_PIXELS = 16 * 1024 * 1024;
export const MAX_PDF_PAGES = 10_000;

export function clampViewerCanvasDimensions(
  width: number,
  height: number,
): { width: number; height: number; scaleFactor: number } {
  const safeW = Number.isFinite(width) && width > 0 ? width : 1;
  const safeH = Number.isFinite(height) && height > 0 ? height : 1;
  let factor = 1.0;
  if (safeW > MAX_VIEWER_CANVAS_SIDE_PX) {
    factor = Math.min(factor, MAX_VIEWER_CANVAS_SIDE_PX / safeW);
  }
  if (safeH > MAX_VIEWER_CANVAS_SIDE_PX) {
    factor = Math.min(factor, MAX_VIEWER_CANVAS_SIDE_PX / safeH);
  }
  const scaledPixels = safeW * factor * (safeH * factor);
  if (scaledPixels > MAX_VIEWER_CANVAS_PIXELS) {
    factor *= Math.sqrt(MAX_VIEWER_CANVAS_PIXELS / scaledPixels);
  }
  const outW = Math.min(
    MAX_VIEWER_CANVAS_SIDE_PX,
    Math.max(1, Math.floor(safeW * factor)),
  );
  let outH = Math.min(
    MAX_VIEWER_CANVAS_SIDE_PX,
    Math.max(1, Math.floor(safeH * factor)),
  );
  if (outW * outH > MAX_VIEWER_CANVAS_PIXELS) {
    outH = Math.max(1, Math.floor(MAX_VIEWER_CANVAS_PIXELS / outW));
  }
  return { width: outW, height: outH, scaleFactor: factor };
}

export function computeBoundedPdfRenderPlan(
  rawViewportWidth: number,
  rawViewportHeight: number,
  requestedScale: number,
): { scale: number; width: number; height: number } {
  if (
    !Number.isFinite(rawViewportWidth) ||
    !Number.isFinite(rawViewportHeight) ||
    rawViewportWidth <= 0 ||
    rawViewportHeight <= 0 ||
    !Number.isFinite(requestedScale) ||
    requestedScale <= 0
  ) {
    throw new Error("PDF page dimensions are invalid");
  }
  const clamped = clampViewerCanvasDimensions(
    rawViewportWidth,
    rawViewportHeight,
  );
  const scale =
    clamped.scaleFactor < 1.0
      ? requestedScale * clamped.scaleFactor
      : requestedScale;
  if (!Number.isFinite(scale) || scale <= 0) {
    throw new Error("PDF page dimensions exceed safe rendering limits");
  }
  return { scale, width: clamped.width, height: clamped.height };
}

const WEBGL2_VERTEX_SHADER_SRC = `#version 300 es
precision highp float;

in vec2 a_position;
in vec2 a_texCoord;

uniform vec2 u_imageSize;
uniform vec2 u_viewportSize;
uniform float u_zoom;
uniform vec2 u_pan;

out vec2 v_texCoord;

void main() {
  float imgAspect = max(u_imageSize.x, 1.0) / max(u_imageSize.y, 1.0);
  float vpAspect = max(u_viewportSize.x, 1.0) / max(u_viewportSize.y, 1.0);

  vec2 fitScale = imgAspect > vpAspect
    ? vec2(1.0, vpAspect / imgAspect)
    : vec2(imgAspect / vpAspect, 1.0);

  vec2 scaled = a_position * fitScale * u_zoom;
  vec2 panNdc = vec2(
    (u_pan.x / max(u_viewportSize.x, 1.0)) * 2.0,
    -(u_pan.y / max(u_viewportSize.y, 1.0)) * 2.0
  );

  gl_Position = vec4(scaled + panNdc, 0.0, 1.0);
  v_texCoord = a_texCoord;
}
`;

const WEBGL2_FRAGMENT_SHADER_SRC = `#version 300 es
precision highp float;

in vec2 v_texCoord;
uniform sampler2D u_texture;
out vec4 outColor;

void main() {
  outColor = texture(u_texture, v_texCoord);
}
`;

interface FakeWorkerPortLike {
  addEventListener?(
    type: string,
    listener: (event: { data?: unknown }) => void,
  ): void;
}

type PdfWorkerBufferObserver = (buffer: ArrayBuffer) => void;
const pdfWorkerBufferObservers = new Set<PdfWorkerBufferObserver>();
const pdfWorkerPortObservers = new WeakMap<
  FakeWorkerPortLike,
  Set<PdfWorkerBufferObserver>
>();

function registerPdfWorkerPortBufferObserver(
  port: FakeWorkerPortLike,
  observer: PdfWorkerBufferObserver,
): () => void {
  let observers = pdfWorkerPortObservers.get(port);
  if (!observers) {
    observers = new Set<PdfWorkerBufferObserver>();
    pdfWorkerPortObservers.set(port, observers);
  }
  observers.add(observer);
  return () => {
    const current = pdfWorkerPortObservers.get(port);
    if (current) {
      current.delete(observer);
      if (current.size === 0) {
        pdfWorkerPortObservers.delete(port);
      }
    }
  };
}

/**
 * Reference-counted tracker for transferred PDF.js fake-worker `ArrayBuffer`s.
 * Ensures closing PDF Tab A does NOT zeroize a shared/concurrently-observed
 * worker buffer still owned by open PDF Tab B, while guaranteeing deterministic
 * `zeroizeBuffer()` the instant the last owning viewer purges.
 */
const sharedPdfWorkerBufferRefCounts = new Map<ArrayBuffer, number>();

function acquireSharedPdfWorkerBuffer(buf: ArrayBuffer): void {
  sharedPdfWorkerBufferRefCounts.set(
    buf,
    (sharedPdfWorkerBufferRefCounts.get(buf) ?? 0) + 1,
  );
}

function releaseSharedPdfWorkerBuffer(buf: ArrayBuffer): number {
  const prev = sharedPdfWorkerBufferRefCounts.get(buf) ?? 0;
  if (prev <= 1) {
    sharedPdfWorkerBufferRefCounts.delete(buf);
    return zeroizeBuffer(buf);
  }
  sharedPdfWorkerBufferRefCounts.set(buf, prev - 1);
  return 0;
}

function collectBinaryBuffers(
  value: unknown,
  seenBuffers: WeakSet<ArrayBuffer>,
  visited: WeakSet<object>,
  onFound: (buffer: ArrayBuffer) => void,
): void {
  if (!value || typeof value !== "object") {
    return;
  }
  if (value instanceof ArrayBuffer) {
    if (value.byteLength > 0 && !seenBuffers.has(value)) {
      seenBuffers.add(value);
      onFound(value);
    }
    return;
  }
  if (ArrayBuffer.isView(value)) {
    const buf = value.buffer;
    if (
      buf instanceof ArrayBuffer &&
      buf.byteLength > 0 &&
      !seenBuffers.has(buf)
    ) {
      seenBuffers.add(buf);
      onFound(buf);
    }
    return;
  }
  if (visited.has(value)) {
    return;
  }
  visited.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      collectBinaryBuffers(item, seenBuffers, visited, onFound);
    }
    return;
  }
  if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      collectBinaryBuffers(k, seenBuffers, visited, onFound);
      collectBinaryBuffers(v, seenBuffers, visited, onFound);
    }
    return;
  }
  if (value instanceof Set) {
    for (const item of value.values()) {
      collectBinaryBuffers(item, seenBuffers, visited, onFound);
    }
    return;
  }
  for (const key of Object.keys(value)) {
    collectBinaryBuffers(
      (value as Record<string, unknown>)[key],
      seenBuffers,
      visited,
      onFound,
    );
  }
}

const WRAPPED_PDFJS_WORKER = {
  ...pdfjsWorker,
  WorkerMessageHandler: {
    setup(handler: unknown, port: FakeWorkerPortLike): void {
      if (port && typeof port.addEventListener === "function") {
        const seenBuffers = new WeakSet<ArrayBuffer>();
        port.addEventListener("message", (event) => {
          const visited = new WeakSet<object>();
          collectBinaryBuffers(event?.data, seenBuffers, visited, (buf) => {
            const portObservers = pdfWorkerPortObservers.get(port);
            if (portObservers) {
              for (const observer of portObservers) {
                observer(buf);
              }
            }
            for (const observer of pdfWorkerBufferObservers) {
              observer(buf);
            }
          });
        });
      }
      (
        pdfjsWorker.WorkerMessageHandler as {
          setup: (h: unknown, p: FakeWorkerPortLike) => void;
        }
      ).setup(handler, port);
    },
  },
};

/**
 * Registers an observer notified whenever PDF.js's in-process fake worker receives
 * a transferred or cloned binary buffer over its `LoopbackPort`, enabling deterministic
 * zeroization (`fill(0)`) of worker-side plaintext buffers on close/purge.
 */
export function registerPdfWorkerBufferObserver(
  observer: (buffer: ArrayBuffer) => void,
): () => void {
  pdfWorkerBufferObservers.add(observer);
  return () => {
    pdfWorkerBufferObservers.delete(observer);
  };
}

/**
 * Registers the bundled PDF.js worker module (wrapped to track transferred worker-side
 * binary buffers for deterministic zeroization) on `globalThis.pdfjsWorker` so PDF.js
 * uses its synchronous-import main-thread fake worker without spawning `new Worker(...)`
 * or creating `blob:` URLs under `worker-src 'none'`.
 */
export function ensureOfflinePdfWorkerConfigured(): void {
  const globalTarget = globalThis as Record<string, unknown>;
  if (globalTarget["pdfjsWorker"] !== WRAPPED_PDFJS_WORKER) {
    globalTarget["pdfjsWorker"] = WRAPPED_PDFJS_WORKER;
  }
}

/**
 * Offline PDF.js `StandardFontDataFactory` serving all 14 PDF Standard-14 font assets
 * strictly from bundled local bytes with zero `fetch()`, zero `XMLHttpRequest`, zero
 * `blob:` URLs, zero `<style>` injection, and zero external network requests.
 */
export class OfflineStandardFontDataFactory {
  constructor(_options?: { baseUrl?: string | null }) {}

  async fetch({ filename }: { filename: string }): Promise<Uint8Array> {
    return loadOfflineStandardFontBytes(filename);
  }
}

interface WebGlImagePipeline {
  kind: "webgl2";
  gl: WebGL2RenderingContext;
  program: WebGLProgram;
  vao: WebGLVertexArrayObject;
  texture: WebGLTexture;
  imageWidth: number;
  imageHeight: number;
  uImageSize: WebGLUniformLocation | null;
  uViewportSize: WebGLUniformLocation | null;
  uZoom: WebGLUniformLocation | null;
  uPan: WebGLUniformLocation | null;
}

interface Canvas2dImagePipeline {
  kind: "canvas2d";
  backingCanvas: HTMLCanvasElement;
  imageWidth: number;
  imageHeight: number;
}

type ActiveImagePipeline = WebGlImagePipeline | Canvas2dImagePipeline;

export interface ViewerIpcClient {
  openViewOnlyDescriptor(
    request: ViewOnlyDocumentRequest,
  ): Promise<ViewOnlyDocumentDescriptorDto>;
  fetchViewOnlyPayload(request: ViewOnlyDocumentRequest): Promise<Uint8Array>;
  closeViewOnlyDocument(
    request: ViewOnlyDocumentRequest,
  ): Promise<CloseViewOnlyDocumentResponseDto>;
  pdfGetDocument?: typeof pdfjsLib.getDocument;
}

const DEFAULT_VIEWER_IPC: ViewerIpcClient = {
  openViewOnlyDescriptor,
  fetchViewOnlyPayload,
  closeViewOnlyDocument,
};

export interface SecureViewerCallbacks {
  onStatusNotice?: (message: string) => void;
  onError?: (message: string) => void;
  onDocumentClosed?: (result: CloseViewOnlyDocumentResponseDto | null) => void;
  onRequestCloseTab?: (documentSessionId: string) => void | Promise<void>;
  onViewportOpen?: (documentSessionId: string) => void;
  onViewportPurged?: () => void;
  onViewStateChanged?: () => void;
  printDlpCoordinator?: PrintAndDlpCoordinator | null;
  isActivePane?: () => boolean;
}

function clampZoom(value: number): number {
  const rounded = Math.round(value * 100) / 100;
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, rounded));
}

function compileShader(
  gl: WebGL2RenderingContext,
  type: number,
  source: string,
): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) {
    return null;
  }
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

function formatDlpActionLabel(action: BlockedDlpAction): string {
  switch (action) {
    case "save":
      return "Saving";
    case "print":
      return "Printing";
    case "context_menu":
      return "Context menu";
    case "clipboard_copy":
      return "Copying";
    case "clipboard_cut":
      return "Cutting";
    case "selection":
      return "Text selection";
    case "drag_drop":
      return "Dragging content";
    case "devtools":
      return "Developer tools";
    case "view_source":
      return "Viewing source";
  }
}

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

/**
 * Stateful, CSP-hardened secure view-only document renderer controlling a
 * persistent DOM card so parent re-renders never destroy live WebGL2/PDF canvases.
 */
export class SecureViewerController {
  private readonly callbacks: SecureViewerCallbacks;
  private readonly ipc: ViewerIpcClient;
  private scrubber = new ViewerMemoryScrubber();
  private readonly pendingPurgeScrubbers = new Set<ViewerMemoryScrubber>();

  private readonly cardEl: HTMLElement;
  private readonly titleEl: HTMLElement;
  private readonly subtitleEl: HTMLElement;
  private readonly badgesEl: HTMLElement;
  private readonly zoomReadoutEl: HTMLElement;
  private readonly pageControlsEl: HTMLElement;
  private readonly prevPageBtn: HTMLButtonElement;
  private readonly nextPageBtn: HTMLButtonElement;
  private readonly pageInputEl: HTMLInputElement;
  private readonly pageTotalEl: HTMLElement;
  private readonly dlpAlertEl: HTMLElement;
  private readonly stageFrameEl: HTMLElement;
  private readonly stageEl: HTMLElement;
  private readonly loadingEl: HTMLElement;
  private readonly pdfCanvasEl: HTMLCanvasElement;
  private imageCanvasEl: HTMLCanvasElement;

  private activeDescriptor: ViewOnlyDocumentDescriptorDto | null = null;
  private loadingDocumentSessionId: string | null = null;
  private dlpGuard: ViewerDlpGuardHandle | null = null;
  private dlpLease: DlpLeaseHandle | null = null;
  private pdfDoc: PDFDocumentProxy | null = null;
  private activeLoadingTask: PDFDocumentLoadingTask | null = null;
  private activePdfWorker: InstanceType<typeof pdfjsLib.PDFWorker> | null =
    null;
  private activeRenderTask: RenderTask | null = null;
  private imagePipeline: ActiveImagePipeline | null = null;
  private unregisterPdfWorkerObserver: (() => void) | null = null;
  private ownedWorkerBuffers = new Set<ArrayBuffer>();
  private disposed = false;

  private currentPage = 1;
  private totalPages = 1;
  private zoom = 1.0;
  private panX = 0;
  private panY = 0;
  private isPanning = false;
  private panStartX = 0;
  private panStartY = 0;
  private panOriginX = 0;
  private panOriginY = 0;
  private loadSequence = 0;
  private pdfRenderSequence = 0;

  private readonly onUnloadBound: () => void;

  constructor(
    callbacks: SecureViewerCallbacks = {},
    ipc: Partial<ViewerIpcClient> = {},
  ) {
    this.callbacks = callbacks;
    this.ipc = {
      ...DEFAULT_VIEWER_IPC,
      ...ipc,
    };

    this.cardEl = createEl("section", "card viewer-card viewer-card-hidden");
    this.cardEl.setAttribute("data-veil-component", "secure-view-only-viewer");

    const header = createEl("div", "viewer-header");
    const titleGroup = createEl("div", "viewer-title-group");
    this.titleEl = createEl("h2", "card-title", "Document Viewer");
    this.subtitleEl = createEl("p", "doc-sub mono", "");
    titleGroup.appendChild(this.titleEl);
    titleGroup.appendChild(this.subtitleEl);
    header.appendChild(titleGroup);

    this.badgesEl = createEl("div", "viewer-badges");
    header.appendChild(this.badgesEl);
    this.cardEl.appendChild(header);

    const toolbar = createEl("div", "viewer-toolbar");

    const zoomGroup = createEl("div", "viewer-control-group");
    const zoomOutBtn = createEl("button", "btn btn-secondary btn-sm", "Zoom -");
    zoomOutBtn.type = "button";
    zoomOutBtn.addEventListener("click", () => {
      this.adjustZoom(-ZOOM_STEP);
    });
    const zoomResetBtn = createEl("button", "btn btn-secondary btn-sm", "Reset");
    zoomResetBtn.type = "button";
    zoomResetBtn.addEventListener("click", () => {
      this.resetViewport();
    });
    const zoomInBtn = createEl("button", "btn btn-secondary btn-sm", "Zoom +");
    zoomInBtn.type = "button";
    zoomInBtn.addEventListener("click", () => {
      this.adjustZoom(ZOOM_STEP);
    });
    this.zoomReadoutEl = createEl("span", "viewer-readout mono", "100%");
    zoomGroup.appendChild(zoomOutBtn);
    zoomGroup.appendChild(this.zoomReadoutEl);
    zoomGroup.appendChild(zoomInBtn);
    zoomGroup.appendChild(zoomResetBtn);
    toolbar.appendChild(zoomGroup);

    this.pageControlsEl = createEl("div", "viewer-control-group");
    this.prevPageBtn = createEl("button", "btn btn-secondary btn-sm", "Prev Page");
    this.prevPageBtn.type = "button";
    this.prevPageBtn.addEventListener("click", () => {
      void this.goToPage(this.currentPage - 1);
    });
    this.pageInputEl = createEl("input", "viewer-page-input mono");
    this.pageInputEl.type = "number";
    this.pageInputEl.min = "1";
    this.pageInputEl.value = "1";
    this.pageInputEl.setAttribute("aria-label", "Page number");
    this.pageInputEl.addEventListener("change", () => {
      const parsed = Number.parseInt(this.pageInputEl.value, 10);
      if (Number.isFinite(parsed)) {
        void this.goToPage(parsed);
      } else {
        this.pageInputEl.value = String(this.currentPage);
      }
    });
    this.pageTotalEl = createEl("span", "viewer-readout mono", "/ 1");
    this.nextPageBtn = createEl("button", "btn btn-secondary btn-sm", "Next Page");
    this.nextPageBtn.type = "button";
    this.nextPageBtn.addEventListener("click", () => {
      void this.goToPage(this.currentPage + 1);
    });
    this.pageControlsEl.appendChild(this.prevPageBtn);
    this.pageControlsEl.appendChild(this.pageInputEl);
    this.pageControlsEl.appendChild(this.pageTotalEl);
    this.pageControlsEl.appendChild(this.nextPageBtn);
    toolbar.appendChild(this.pageControlsEl);

    const actionsGroup = createEl("div", "viewer-control-group");
    const closeBtn = createEl("button", "btn btn-danger btn-sm", "Close");
    closeBtn.type = "button";
    closeBtn.setAttribute("data-viewer-close-btn", "true");
    closeBtn.addEventListener("click", () => {
      const activeDocId = this.getDisplayedDocumentSessionId();
      if (this.callbacks.onRequestCloseTab && activeDocId) {
        void this.callbacks.onRequestCloseTab(activeDocId);
        return;
      }
      void this.closeActiveDocument({ notifyRust: true, reason: "user_close" });
    });
    actionsGroup.appendChild(closeBtn);
    toolbar.appendChild(actionsGroup);

    this.cardEl.appendChild(toolbar);

    this.dlpAlertEl = createEl("div", "viewer-dlp-alert viewer-dlp-alert-hidden");
    this.cardEl.appendChild(this.dlpAlertEl);

    this.stageFrameEl = createEl("div", "viewer-stage-frame");
    this.stageFrameEl.setAttribute("data-veil-watermark-host", "view-only");

    this.stageEl = createEl("div", "viewer-stage");
    this.stageEl.setAttribute("data-veil-viewport", "view-only");
    this.stageEl.setAttribute("tabindex", "0");

    this.loadingEl = createEl(
      "div",
      "viewer-loading viewer-loading-hidden",
      "Loading document…",
    );
    this.pdfCanvasEl = createEl("canvas", "viewer-canvas viewer-canvas-hidden");
    this.imageCanvasEl = createEl(
      "canvas",
      "viewer-canvas viewer-canvas-image viewer-canvas-hidden",
    );

    this.stageEl.appendChild(this.loadingEl);
    this.stageEl.appendChild(this.pdfCanvasEl);
    this.stageEl.appendChild(this.imageCanvasEl);
    this.stageFrameEl.appendChild(this.stageEl);
    this.cardEl.appendChild(this.stageFrameEl);

    this.wireStageNavigation();

    this.onUnloadBound = (): void => {
      this.loadSequence += 1;
      this.pdfRenderSequence += 1;
      this.activeDescriptor = null;
      this.loadingDocumentSessionId = null;
      this.pdfDoc = null;
      this.activeLoadingTask = null;
      this.activeRenderTask = null;
      this.imagePipeline = null;
      const previousScrubber = this.scrubber;
      this.scrubber = new ViewerMemoryScrubber();
      previousScrubber.purgeSync();
      for (const pending of this.pendingPurgeScrubbers) {
        pending.purgeSync();
      }
      this.releaseAllOwnedWorkerBuffers();
      this.unregisterPdfWorkerObserver?.();
      this.unregisterPdfWorkerObserver = null;
      this.destroyActivePdfWorker();
      this.detachDlp();
      this.callbacks.onViewportPurged?.();
    };
    window.addEventListener("pagehide", this.onUnloadBound);
    window.addEventListener("unload", this.onUnloadBound);
  }

  /**
   * Releases global window listeners (`pagehide`/`unload`) and scrubs local
   * buffers when permanently tearing down a closed tab's `SecureViewerController`.
   */
  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    window.removeEventListener("pagehide", this.onUnloadBound);
    window.removeEventListener("unload", this.onUnloadBound);
    void this.purgeLocalOnly("dispose");
  }

  private detachDlp(): void {
    this.dlpGuard?.detach();
    this.dlpGuard = null;
    this.dlpLease?.release();
    this.dlpLease = null;
  }

  private destroyActivePdfWorker(): void {
    const worker = this.activePdfWorker;
    this.activePdfWorker = null;
    if (worker) {
      try {
        worker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
    }
  }

  private releaseAllOwnedWorkerBuffers(): number {
    let zeroizedBytes = 0;
    for (const buf of this.ownedWorkerBuffers) {
      zeroizedBytes += releaseSharedPdfWorkerBuffer(buf);
    }
    this.ownedWorkerBuffers.clear();
    return zeroizedBytes;
  }

  /** Returns the persistent viewer card DOM node for mounting in `main.ts`. */
  getElement(): HTMLElement {
    return this.cardEl;
  }

  /**
   * Returns the view-only scrollable viewport stage element
   * (`[data-veil-viewport="view-only"]`) containing the PDF and image canvases.
   */
  getViewportElement(): HTMLElement {
    return this.stageEl;
  }

  /**
   * Returns the non-scrolling, relative-positioned outer viewport frame
   * (`[data-veil-watermark-host="view-only"]`) wrapping `.viewer-stage` so
   * dynamic watermark overlays (#44) remain pinned over the visible viewport
   * across PDF scrolling, zooming, page switches, and canvas swaps.
   */
  getWatermarkHostElement(): HTMLElement {
    return this.stageFrameEl;
  }

  getActiveDocumentSessionId(): string | null {
    return this.activeDescriptor?.document_session_id ?? null;
  }

  getZoom(): number {
    return this.zoom;
  }

  setZoom(nextZoom: number): void {
    const next = clampZoom(nextZoom);
    if (next === this.zoom) {
      return;
    }
    this.zoom = next;
    this.updateToolbarReadouts();
    if (this.pdfDoc) {
      void this.renderCurrentPdfPage();
    } else if (this.imagePipeline) {
      this.drawActiveImageFrame();
    }
  }

  getStatusSummary(): string {
    const pct = `${Math.round(this.zoom * 100)}%`;
    if (this.activeDescriptor?.format === "pdf") {
      return `Page ${this.currentPage} of ${this.totalPages} · View only · ${pct}`;
    }
    if (this.imagePipeline) {
      return `${this.imagePipeline.imageWidth}×${this.imagePipeline.imageHeight} · View only · ${pct}`;
    }
    return `View only · ${pct}`;
  }

  /**
   * Returns the document session ID currently displayed or loading in the viewer
   * card so watermark overlays stay attached across incidental UI re-renders.
   */
  getDisplayedDocumentSessionId(): string | null {
    return (
      this.activeDescriptor?.document_session_id ??
      this.loadingDocumentSessionId
    );
  }

  /**
   * Opens and renders an already-decrypted Rust document session strictly from raw
   * binary IPC bytes, attaching view-only DLP lockdown before displaying any pixels.
   */
  async openDocument(
    documentSessionId: string,
    expectedSessionId?: string,
  ): Promise<ViewOnlyDocumentDescriptorDto | null> {
    // Capture the monotonic load sequence synchronously BEFORE any `await` so a
    // concurrent `purgeLocalOnly("lock_session")` or newer `openDocument()` invoked
    // while awaiting prior-document teardown always invalidates this load.
    const seq = ++this.loadSequence;
    this.pdfRenderSequence += 1;

    if (
      this.activeDescriptor !== null ||
      this.pdfDoc !== null ||
      this.activeLoadingTask !== null ||
      this.activePdfWorker !== null ||
      this.imagePipeline !== null ||
      this.dlpGuard !== null ||
      this.dlpLease !== null ||
      this.unregisterPdfWorkerObserver !== null ||
      this.ownedWorkerBuffers.size > 0 ||
      this.scrubber.hasTrackedResources()
    ) {
      await this.purgeLocalResources("switch_document", false);
    }

    if (seq !== this.loadSequence) {
      return null;
    }

    const sessionScrubber = this.scrubber;

    this.loadingDocumentSessionId = documentSessionId;
    this.cardEl.classList.remove("viewer-card-hidden");
    this.loadingEl.textContent = "Loading document…";
    this.loadingEl.classList.remove("viewer-loading-hidden");
    this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.dlpAlertEl.classList.add("viewer-dlp-alert-hidden");
    this.callbacks.onViewportOpen?.(documentSessionId);
    if (seq !== this.loadSequence) {
      return null;
    }

    let rawBytes: Uint8Array | null = null;
    try {
      const descriptor = await this.ipc.openViewOnlyDescriptor({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });
      if (seq !== this.loadSequence) {
        return null;
      }

      this.activeDescriptor = descriptor;
      this.loadingDocumentSessionId = null;
      this.zoom = 1.0;
      this.panX = 0;
      this.panY = 0;
      this.currentPage = 1;
      this.totalPages = 1;

      this.attachDlpForDescriptor(descriptor);
      this.updateHeaderAndBadges(descriptor);

      rawBytes = await this.ipc.fetchViewOnlyPayload({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });

      if (seq !== this.loadSequence) {
        zeroizeBuffer(rawBytes);
        rawBytes = null;
        return null;
      }

      sessionScrubber.trackBuffer(rawBytes);

      if (descriptor.format === "pdf") {
        await this.renderPdfDocument(rawBytes, seq, sessionScrubber);
      } else {
        await this.renderImageDocument(
          rawBytes,
          descriptor.mime_type,
          seq,
          sessionScrubber,
        );
      }
      rawBytes = null;

      if (seq !== this.loadSequence || this.activeDescriptor === null) {
        await sessionScrubber.purgeAll();
        return null;
      }

      this.loadingEl.classList.add("viewer-loading-hidden");
      this.callbacks.onStatusNotice?.(
        `Opened "${descriptor.display_name}" in protected view-only mode.`,
      );
      return descriptor;
    } catch (err) {
      if (rawBytes) {
        sessionScrubber.zeroizeAndUntrackBuffer(rawBytes);
        rawBytes = null;
      }
      if (seq === this.loadSequence) {
        await this.purgeLocalOnly("open_failed");
      }
      throw err;
    }
  }

  /**
   * Immediately scrubs all WebView buffers and canvas/WebGL contexts, detaches
   * DLP guards, and optionally invokes Rust `close_view_only_document` to trigger
   * `PurgeRegistry::on_file_close()` with zero disk or storage backend writes.
   */
  async closeActiveDocument(options?: {
    notifyRust?: boolean;
    reason?: string;
  }): Promise<CloseViewOnlyDocumentResponseDto | null> {
    const activeId =
      this.activeDescriptor?.document_session_id ??
      this.loadingDocumentSessionId ??
      null;
    const notifyRust = options?.notifyRust ?? true;
    const reason = options?.reason ?? "close";

    await this.purgeLocalOnly(reason);

    let rustResponse: CloseViewOnlyDocumentResponseDto | null = null;
    if (notifyRust && activeId) {
      try {
        rustResponse = await this.ipc.closeViewOnlyDocument({
          document_session_id: activeId,
        });
        this.callbacks.onStatusNotice?.(
          "Document closed and cleared from memory.",
        );
      } catch (err) {
        this.callbacks.onError?.(
          err instanceof Error ? err.message : String(err),
        );
      }
    }

    this.callbacks.onDocumentClosed?.(rustResponse);
    return rustResponse;
  }

  /**
   * Deterministically zeroes all WebView-side `Uint8Array` and PDF.js fake-worker
   * buffers, cancels active PDF loading/render tasks, destroys `PDFDocumentProxy`,
   * clears Canvas2D / WebGL2 contexts, replaces the permanently-lost WebGL2 `<canvas>`,
   * and detaches DLP guards (used on session lock, logout, or window purge events).
   */
  async purgeLocalOnly(reason = "purge"): Promise<ViewerPurgeReport> {
    return this.purgeLocalResources(reason, true);
  }

  private async purgeLocalResources(
    _reason: string,
    invalidateLoadSequence: boolean,
  ): Promise<ViewerPurgeReport> {
    if (invalidateLoadSequence) {
      this.loadSequence += 1;
    }
    this.pdfRenderSequence += 1;
    const expectedSeq = this.loadSequence;

    // Synchronously detach active state, observers, DLP guards, and swap in a fresh
    // `ViewerMemoryScrubber` BEFORE awaiting async PDF teardown so any concurrent or
    // same-tick `openDocument()` tracks its resources in isolation and can never be
    // clobbered when `previousScrubber.purgeAll()` finishes asynchronously.
    this.activeDescriptor = null;
    this.loadingDocumentSessionId = null;
    this.pdfDoc = null;
    this.activeLoadingTask = null;
    const workerToDestroy = this.activePdfWorker;
    this.activePdfWorker = null;
    this.activeRenderTask = null;
    this.imagePipeline = null;

    this.unregisterPdfWorkerObserver?.();
    this.unregisterPdfWorkerObserver = null;
    const releasedWorkerBytes = this.releaseAllOwnedWorkerBuffers();

    this.detachDlp();

    const previousScrubber = this.scrubber;
    this.scrubber = new ViewerMemoryScrubber();
    this.pendingPurgeScrubbers.add(previousScrubber);

    // `purgeAll()` synchronously cancels render tasks, closes ImageBitmaps, clears
    // Canvas2D backing stores, and releases/loses WebGL2 contexts BEFORE its first
    // `await` (`loadingTask.destroy()` / `doc.destroy()`).
    const purgePromise = previousScrubber.purgeAll();

    // `clearWebGl2Canvas()` invokes `WEBGL_lose_context.loseContext()`, permanently
    // placing the old `<canvas>` into a lost WebGL2 state; swap in a fresh element
    // synchronously before awaiting async teardown so subsequent opens never collide.
    this.replaceImageCanvasElement();

    this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.loadingEl.classList.add("viewer-loading-hidden");
    this.dlpAlertEl.classList.add("viewer-dlp-alert-hidden");
    this.stageEl.classList.remove("viewer-stage-image", "viewer-stage-panning");
    this.cardEl.classList.add("viewer-card-hidden");
    this.callbacks.onViewportPurged?.();

    try {
      const report = await purgePromise;
      const mergedReport: ViewerPurgeReport =
        releasedWorkerBytes > 0
          ? {
              ...report,
              zeroizedBytes: report.zeroizedBytes + releasedWorkerBytes,
            }
          : report;
      // All DOM/handle resets already occurred synchronously before `await`; never
      // touch controller or DOM state if a newer load/purge superseded `expectedSeq`.
      if (expectedSeq !== this.loadSequence) {
        return mergedReport;
      }
      return mergedReport;
    } finally {
      if (workerToDestroy) {
        try {
          workerToDestroy.destroy();
        } catch {
          // Ignore already-destroyed PDFWorker.
        }
      }
      this.pendingPurgeScrubbers.delete(previousScrubber);
    }
  }

  private replaceImageCanvasElement(): HTMLCanvasElement {
    const freshCanvas = createEl(
      "canvas",
      "viewer-canvas viewer-canvas-image viewer-canvas-hidden",
    );
    const oldCanvas = this.imageCanvasEl;
    if (oldCanvas.parentNode === this.stageEl) {
      this.stageEl.replaceChild(freshCanvas, oldCanvas);
    } else if (typeof oldCanvas.replaceWith === "function") {
      oldCanvas.replaceWith(freshCanvas);
    } else {
      const overlayChild = Array.from(this.stageEl.children).find(
        (child) =>
          child.classList.contains("veil-watermark-layer") ||
          child.classList.contains("veil-watermark-fail-closed-banner"),
      );
      if (overlayChild && typeof this.stageEl.insertBefore === "function") {
        this.stageEl.insertBefore(freshCanvas, overlayChild);
      } else {
        this.stageEl.appendChild(freshCanvas);
      }
    }
    this.imageCanvasEl = freshCanvas;
    return freshCanvas;
  }

  private attachDlpForDescriptor(descriptor: ViewOnlyDocumentDescriptorDto): void {
    this.detachDlp();
    const isDevMode = Boolean(
      (import.meta as { env?: { DEV?: boolean } }).env?.DEV,
    );
    const devtoolsDisabled =
      descriptor.dlp_policy.devtools_disabled || !isDevMode;
    const onBlockedAction = (action: BlockedDlpAction): void => {
      this.dlpAlertEl.textContent = `Action blocked: ${formatDlpActionLabel(action)}.`;
      this.dlpAlertEl.classList.remove("viewer-dlp-alert-hidden");
    };
    const onBeforePrint = (): void => {
      // Defense-in-depth: invalidate in-flight loads, scrub buffers & canvases,
      // reset all controller handles, and replace the lost WebGL2 `<canvas>`.
      this.loadSequence += 1;
      this.pdfRenderSequence += 1;
      this.activeDescriptor = null;
      this.loadingDocumentSessionId = null;
      this.pdfDoc = null;
      this.activeLoadingTask = null;
      this.activeRenderTask = null;
      this.imagePipeline = null;
      const previousScrubber = this.scrubber;
      this.scrubber = new ViewerMemoryScrubber();
      previousScrubber.purgeSync();
      for (const pending of this.pendingPurgeScrubbers) {
        pending.purgeSync();
      }
      this.releaseAllOwnedWorkerBuffers();
      this.unregisterPdfWorkerObserver?.();
      this.unregisterPdfWorkerObserver = null;
      this.destroyActivePdfWorker();
      this.detachDlp();
      this.replaceImageCanvasElement();
      this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
      this.imageCanvasEl.classList.add("viewer-canvas-hidden");
      this.loadingEl.classList.add("viewer-loading-hidden");
      this.stageEl.classList.remove(
        "viewer-stage-image",
        "viewer-stage-panning",
      );
      this.cardEl.classList.add("viewer-card-hidden");
      this.callbacks.onViewportPurged?.();
      this.callbacks.onStatusNotice?.(
        "Printing is disabled for protected documents. The document was closed and cleared from memory.",
      );
    };

    if (this.callbacks.printDlpCoordinator) {
      this.dlpLease = this.callbacks.printDlpCoordinator.acquireViewOnlyDlpGuard({
        viewerRoot: this.stageEl,
        devtoolsDisabled,
        isActivePane: this.callbacks.isActivePane,
        onBlockedAction,
        onBeforePrint,
      });
      return;
    }

    this.dlpGuard = attachViewerDlpGuards(document, window, this.stageEl, {
      devtoolsDisabled,
      onBlockedAction,
      onBeforePrint,
    });
  }

  /**
   * Synchronizes the active viewer header after the open document (or an ancestor
   * folder) is renamed or moved so the displayed title and path never stay stale.
   */
  public syncActiveVirtualPath(
    virtualPath: string,
    displayName?: string,
  ): boolean {
    if (!this.activeDescriptor) {
      return false;
    }
    const nextName =
      displayName ??
      virtualPath.split("/").filter(Boolean).pop() ??
      this.activeDescriptor.display_name;
    this.activeDescriptor = {
      ...this.activeDescriptor,
      virtual_path: virtualPath,
      display_name: nextName,
    };
    this.updateHeaderAndBadges(this.activeDescriptor);
    return true;
  }

  private updateHeaderAndBadges(descriptor: ViewOnlyDocumentDescriptorDto): void {
    this.titleEl.textContent = descriptor.display_name;
    this.subtitleEl.textContent = `${descriptor.virtual_path} · ${descriptor.mime_type} · ${descriptor.byte_length} B`;

    this.badgesEl.replaceChildren();
    const pipelineLabel =
      descriptor.format === "pdf" ? "PDF Document" : "Image";
    this.badgesEl.appendChild(createEl("span", "viewer-badge", pipelineLabel));
    this.badgesEl.appendChild(
      createEl(
        "span",
        "viewer-badge viewer-badge-dlp",
        "Protected · View-Only",
      ),
    );
    if (descriptor.watermark_required) {
      this.badgesEl.appendChild(
        createEl(
          "span",
          "viewer-badge viewer-badge-watermark",
          descriptor.watermark_label
            ? `Watermarked · ${descriptor.watermark_label}`
            : "Watermarked",
        ),
      );
    }

    const isPdf = descriptor.format === "pdf";
    this.pageControlsEl.classList.toggle("viewer-card-hidden", !isPdf);
    this.updateToolbarReadouts();
  }

  private updateToolbarReadouts(): void {
    this.zoomReadoutEl.textContent = `${Math.round(this.zoom * 100)}%`;
    this.pageInputEl.value = String(this.currentPage);
    this.pageInputEl.max = String(this.totalPages);
    this.pageTotalEl.textContent = `/ ${this.totalPages}`;
    this.prevPageBtn.disabled = this.currentPage <= 1;
    this.nextPageBtn.disabled = this.currentPage >= this.totalPages;
    this.callbacks.onViewStateChanged?.();
  }

  private async renderPdfDocument(
    rawBytes: Uint8Array,
    seq: number,
    sessionScrubber: ViewerMemoryScrubber,
  ): Promise<void> {
    if (seq !== this.loadSequence) {
      sessionScrubber.zeroizeAndUntrackBuffer(rawBytes);
      return;
    }

    ensureOfflinePdfWorkerConfigured();

    // Hand PDF.js a dedicated copy so the IPC buffer is zeroized immediately
    // and track transferred worker-side ArrayBuffers via ref-counting so closing
    // one PDF tab never zeroes a live sibling PDF tab's buffers.
    const workerCopy = new Uint8Array(rawBytes.byteLength);
    workerCopy.set(rawBytes);
    sessionScrubber.trackBuffer(workerCopy);
    sessionScrubber.zeroizeAndUntrackBuffer(rawBytes);

    // Allocate a dedicated PDFWorker per viewer load so each open PDF tab owns
    // its own LoopbackPort and worker-side ArrayBuffers strictly in isolation:
    // closing Tab B immediately zeroes 100% of Tab B's buffers while Tab A stays intact.
    const pdfWorker = new pdfjsLib.PDFWorker();
    this.destroyActivePdfWorker();
    this.activePdfWorker = pdfWorker;
    try {
      await pdfWorker.promise;
    } catch (err) {
      if (this.activePdfWorker === pdfWorker) {
        this.activePdfWorker = null;
      }
      try {
        pdfWorker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
      sessionScrubber.zeroizeAndUntrackBuffer(workerCopy);
      if (seq !== this.loadSequence) {
        return;
      }
      throw err;
    }

    if (seq !== this.loadSequence) {
      if (this.activePdfWorker === pdfWorker) {
        this.activePdfWorker = null;
      }
      try {
        pdfWorker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
      sessionScrubber.zeroizeAndUntrackBuffer(workerCopy);
      return;
    }

    const workerPort = (pdfWorker.port ?? null) as FakeWorkerPortLike | null;
    const loadWorkerBuffers = new Set<ArrayBuffer>();
    const onWorkerBuffer: PdfWorkerBufferObserver = (buf) => {
      if (loadWorkerBuffers.has(buf)) {
        return;
      }
      loadWorkerBuffers.add(buf);
      if (seq === this.loadSequence) {
        if (!this.ownedWorkerBuffers.has(buf)) {
          this.ownedWorkerBuffers.add(buf);
          acquireSharedPdfWorkerBuffer(buf);
        }
      } else if (
        !this.ownedWorkerBuffers.has(buf) &&
        !sharedPdfWorkerBufferRefCounts.has(buf)
      ) {
        // Stale observer: never decrement or zeroize a live sibling tab's buffer.
        zeroizeBuffer(buf);
      }
    };
    const unregisterObserver = workerPort
      ? registerPdfWorkerPortBufferObserver(workerPort, onWorkerBuffer)
      : registerPdfWorkerBufferObserver(onWorkerBuffer);
    this.unregisterPdfWorkerObserver?.();
    this.unregisterPdfWorkerObserver = unregisterObserver;

    const getPdfDoc = this.ipc.pdfGetDocument ?? pdfjsLib.getDocument;
    const loadingTask = getPdfDoc({
      data: workerCopy,
      worker: pdfWorker,
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      useWorkerFetch: false,
      maxImageSize: MAX_PDF_EMBEDDED_IMAGE_PIXELS,
      StandardFontDataFactory: OfflineStandardFontDataFactory,
      stopAtErrors: false,
    });
    this.activeLoadingTask = loadingTask;
    sessionScrubber.trackLoadingTask(loadingTask);

    let doc: PDFDocumentProxy;
    try {
      doc = await loadingTask.promise;
    } catch (err) {
      sessionScrubber.zeroizeAndUntrackBuffer(workerCopy);
      unregisterObserver();
      if (this.unregisterPdfWorkerObserver === unregisterObserver) {
        this.unregisterPdfWorkerObserver = null;
      }
      if (this.activePdfWorker === pdfWorker) {
        this.activePdfWorker = null;
      }
      try {
        pdfWorker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
      for (const buf of loadWorkerBuffers) {
        if (this.ownedWorkerBuffers.delete(buf)) {
          releaseSharedPdfWorkerBuffer(buf);
        }
      }
      if (seq !== this.loadSequence) {
        return;
      }
      throw err;
    } finally {
      sessionScrubber.untrackLoadingTask(loadingTask);
      if (this.activeLoadingTask === loadingTask) {
        this.activeLoadingTask = null;
      }
      if (!workerPort) {
        // Fallback path without a dedicated port: never leave a global observer
        // registered after loadingTask settles so idle PDF tabs never claim a
        // sibling PDF tab's buffers.
        unregisterObserver();
        if (this.unregisterPdfWorkerObserver === unregisterObserver) {
          this.unregisterPdfWorkerObserver = null;
        }
      }
    }

    if (seq !== this.loadSequence) {
      unregisterObserver();
      if (this.unregisterPdfWorkerObserver === unregisterObserver) {
        this.unregisterPdfWorkerObserver = null;
      }
      try {
        await doc.destroy();
      } catch {
        // Ignore already-destroyed PDFDocumentProxy.
      }
      if (this.activePdfWorker === pdfWorker) {
        this.activePdfWorker = null;
      }
      try {
        pdfWorker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
      sessionScrubber.zeroizeAndUntrackBuffer(workerCopy);
      for (const buf of loadWorkerBuffers) {
        if (this.ownedWorkerBuffers.delete(buf)) {
          releaseSharedPdfWorkerBuffer(buf);
        }
      }
      return;
    }

    if (
      !Number.isInteger(doc.numPages) ||
      doc.numPages < 1 ||
      doc.numPages > MAX_PDF_PAGES
    ) {
      unregisterObserver();
      if (this.unregisterPdfWorkerObserver === unregisterObserver) {
        this.unregisterPdfWorkerObserver = null;
      }
      try {
        await doc.destroy();
      } catch {
        // Ignore already-destroyed PDFDocumentProxy.
      }
      if (this.activePdfWorker === pdfWorker) {
        this.activePdfWorker = null;
      }
      try {
        pdfWorker.destroy();
      } catch {
        // Ignore already-destroyed PDFWorker.
      }
      sessionScrubber.zeroizeAndUntrackBuffer(workerCopy);
      for (const buf of loadWorkerBuffers) {
        if (this.ownedWorkerBuffers.delete(buf)) {
          releaseSharedPdfWorkerBuffer(buf);
        }
      }
      throw new Error(
        `PDF document page count exceeds safety limit (${MAX_PDF_PAGES})`,
      );
    }

    this.pdfDoc = doc;
    sessionScrubber.trackPdfDocument(doc);
    sessionScrubber.trackCanvas2d(this.pdfCanvasEl);
    this.totalPages = doc.numPages;
    this.currentPage = 1;

    this.stageEl.classList.remove("viewer-stage-image");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.pdfCanvasEl.classList.remove("viewer-canvas-hidden");

    this.updateToolbarReadouts();
    await this.renderCurrentPdfPage(seq);
  }

  private async renderCurrentPdfPage(expectedLoadSeq?: number): Promise<void> {
    const loadSeq = expectedLoadSeq ?? this.loadSequence;
    const doc = this.pdfDoc;
    if (loadSeq !== this.loadSequence || !doc) {
      return;
    }

    const sessionScrubber = this.scrubber;
    const renderSeq = ++this.pdfRenderSequence;

    if (this.activeRenderTask) {
      try {
        this.activeRenderTask.cancel();
      } catch {
        // Ignore already-finished task.
      }
      sessionScrubber.untrackRenderTask(this.activeRenderTask);
      this.activeRenderTask = null;
    }

    const page = await doc.getPage(this.currentPage);
    if (
      loadSeq !== this.loadSequence ||
      renderSeq !== this.pdfRenderSequence ||
      this.pdfDoc !== doc
    ) {
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const requestedScale = this.zoom * dpr;
    const rawViewport = page.getViewport({ scale: requestedScale });
    const renderPlan = computeBoundedPdfRenderPlan(
      rawViewport.width,
      rawViewport.height,
      requestedScale,
    );
    const viewport =
      renderPlan.scale !== requestedScale
        ? page.getViewport({ scale: renderPlan.scale })
        : rawViewport;
    const finalCanvasDims = clampViewerCanvasDimensions(
      viewport.width,
      viewport.height,
    );

    this.pdfCanvasEl.width = finalCanvasDims.width;
    this.pdfCanvasEl.height = finalCanvasDims.height;

    const ctx = this.pdfCanvasEl.getContext("2d");
    if (!ctx) {
      throw new Error("Failed to acquire 2D canvas context for PDF rendering");
    }

    if (
      loadSeq !== this.loadSequence ||
      renderSeq !== this.pdfRenderSequence ||
      this.pdfDoc !== doc
    ) {
      return;
    }

    const renderTask = page.render({
      canvasContext: ctx,
      viewport,
    });
    this.activeRenderTask = renderTask;
    sessionScrubber.trackRenderTask(renderTask);

    try {
      await renderTask.promise;
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      if (
        name !== "RenderingCancelledException" &&
        loadSeq === this.loadSequence &&
        renderSeq === this.pdfRenderSequence
      ) {
        throw err;
      }
    } finally {
      sessionScrubber.untrackRenderTask(renderTask);
      if (this.activeRenderTask === renderTask) {
        this.activeRenderTask = null;
      }
    }
  }

  private async renderImageDocument(
    rawBytes: Uint8Array,
    mimeType: string,
    seq: number,
    sessionScrubber: ViewerMemoryScrubber,
  ): Promise<void> {
    if (seq !== this.loadSequence) {
      sessionScrubber.zeroizeAndUntrackBuffer(rawBytes);
      return;
    }

    // Decode strictly in RAM without URL.createObjectURL, <img src="...">, or extra byte copies.
    let bitmap: ImageBitmap | null = null;
    try {
      bitmap = await createImageBitmap(
        new Blob([rawBytes as BlobPart], { type: mimeType }),
      );
      if (seq === this.loadSequence) {
        sessionScrubber.trackBitmap(bitmap);
      }
    } finally {
      sessionScrubber.zeroizeAndUntrackBuffer(rawBytes);
    }

    if (seq !== this.loadSequence) {
      sessionScrubber.closeAndUntrackBitmap(bitmap);
      return;
    }

    try {
      if (
        !Number.isFinite(bitmap.width) ||
        !Number.isFinite(bitmap.height) ||
        bitmap.width <= 0 ||
        bitmap.height <= 0 ||
        bitmap.width > MAX_VIEWER_IMAGE_SIDE_PX ||
        bitmap.height > MAX_VIEWER_IMAGE_SIDE_PX ||
        bitmap.width * bitmap.height > MAX_VIEWER_IMAGE_PIXELS
      ) {
        throw new Error(
          `Image dimensions (${bitmap.width}×${bitmap.height}) exceed viewer safety limits.`,
        );
      }

      this.stageEl.classList.add("viewer-stage-image");
      this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
      this.imageCanvasEl.classList.remove("viewer-canvas-hidden");

      const stageRect = this.stageEl.getBoundingClientRect();
      const clampedStage = clampViewerCanvasDimensions(
        Math.max(320, Math.floor(stageRect.width || DEFAULT_IMAGE_CANVAS_WIDTH)),
        Math.max(
          320,
          Math.floor(stageRect.height || DEFAULT_IMAGE_CANVAS_HEIGHT),
        ),
      );
      const canvasW = clampedStage.width;
      const canvasH = clampedStage.height;
      this.imageCanvasEl.width = canvasW;
      this.imageCanvasEl.height = canvasH;

      const webgl = this.initWebGl2ImagePipeline(
        this.imageCanvasEl,
        bitmap,
        sessionScrubber,
      );
      if (webgl) {
        this.imagePipeline = webgl;
      } else {
        // If `getContext("webgl2")` succeeded before failing shader/program setup, the
        // HTML Canvas spec forbids ever acquiring a `"2d"` context on that same element.
        // Always swap in a fresh `<canvas>` before initializing the Canvas2D fallback.
        const freshCanvas = this.replaceImageCanvasElement();
        freshCanvas.classList.remove("viewer-canvas-hidden");
        freshCanvas.width = canvasW;
        freshCanvas.height = canvasH;
        this.imagePipeline = this.initCanvas2dImageFallback(
          bitmap,
          sessionScrubber,
        );
      }
    } finally {
      // Immediately release decoded ImageBitmap pixels right after GPU/canvas upload.
      sessionScrubber.closeAndUntrackBitmap(bitmap);
    }

    if (seq !== this.loadSequence) {
      return;
    }

    this.drawActiveImageFrame();
  }

  private initWebGl2ImagePipeline(
    canvas: HTMLCanvasElement,
    bitmap: ImageBitmap,
    sessionScrubber: ViewerMemoryScrubber,
  ): WebGlImagePipeline | null {
    const gl = canvas.getContext("webgl2", {
      alpha: true,
      antialias: true,
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      return null;
    }

    const loseAbandonedContext = (): void => {
      try {
        gl.getExtension("WEBGL_lose_context")?.loseContext();
      } catch {
        // Ignore if software WebGL lacks WEBGL_lose_context.
      }
    };

    const vs = compileShader(gl, gl.VERTEX_SHADER, WEBGL2_VERTEX_SHADER_SRC);
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, WEBGL2_FRAGMENT_SHADER_SRC);
    if (!vs || !fs) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      loseAbandonedContext();
      return null;
    }

    const program = gl.createProgram();
    if (!program) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      loseAbandonedContext();
      return null;
    }
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      gl.deleteProgram(program);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      loseAbandonedContext();
      return null;
    }

    const vao = gl.createVertexArray();
    const positionBuffer = gl.createBuffer();
    const texCoordBuffer = gl.createBuffer();
    const texture = gl.createTexture();
    if (!vao || !positionBuffer || !texCoordBuffer || !texture) {
      gl.deleteProgram(program);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      if (vao) gl.deleteVertexArray(vao);
      if (positionBuffer) gl.deleteBuffer(positionBuffer);
      if (texCoordBuffer) gl.deleteBuffer(texCoordBuffer);
      if (texture) gl.deleteTexture(texture);
      loseAbandonedContext();
      return null;
    }

    gl.bindVertexArray(vao);

    const posLoc = gl.getAttribLocation(program, "a_position");
    gl.bindBuffer(gl.ARRAY_BUFFER, positionBuffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]),
      gl.STATIC_DRAW,
    );
    gl.enableVertexAttribArray(posLoc);
    gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

    const texLoc = gl.getAttribLocation(program, "a_texCoord");
    gl.bindBuffer(gl.ARRAY_BUFFER, texCoordBuffer);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0]),
      gl.STATIC_DRAW,
    );
    gl.enableVertexAttribArray(texLoc);
    gl.vertexAttribPointer(texLoc, 2, gl.FLOAT, false, 0, 0);

    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texImage2D(
      gl.TEXTURE_2D,
      0,
      gl.RGBA,
      gl.RGBA,
      gl.UNSIGNED_BYTE,
      bitmap,
    );

    sessionScrubber.trackWebGl2(canvas, {
      gl,
      textures: [texture],
      buffers: [positionBuffer, texCoordBuffer],
      vertexArrays: [vao],
      shaders: [vs, fs],
      programs: [program],
    });

    return {
      kind: "webgl2",
      gl,
      program,
      vao,
      texture,
      imageWidth: bitmap.width,
      imageHeight: bitmap.height,
      uImageSize: gl.getUniformLocation(program, "u_imageSize"),
      uViewportSize: gl.getUniformLocation(program, "u_viewportSize"),
      uZoom: gl.getUniformLocation(program, "u_zoom"),
      uPan: gl.getUniformLocation(program, "u_pan"),
    };
  }

  private initCanvas2dImageFallback(
    bitmap: ImageBitmap,
    sessionScrubber: ViewerMemoryScrubber,
  ): Canvas2dImagePipeline {
    const backingCanvas = document.createElement("canvas");
    const clampedBacking = clampViewerCanvasDimensions(
      bitmap.width,
      bitmap.height,
    );
    backingCanvas.width = clampedBacking.width;
    backingCanvas.height = clampedBacking.height;
    const backingCtx = backingCanvas.getContext("2d");
    if (!backingCtx) {
      throw new Error(
        "Failed to acquire Canvas2D fallback context for image rendering",
      );
    }
    backingCtx.drawImage(
      bitmap,
      0,
      0,
      clampedBacking.width,
      clampedBacking.height,
    );

    sessionScrubber.trackCanvas2d(backingCanvas);
    sessionScrubber.trackCanvas2d(this.imageCanvasEl);

    return {
      kind: "canvas2d",
      backingCanvas,
      imageWidth: clampedBacking.width,
      imageHeight: clampedBacking.height,
    };
  }

  private drawActiveImageFrame(): void {
    const pipeline = this.imagePipeline;
    if (!pipeline) {
      return;
    }

    if (pipeline.kind === "webgl2") {
      const { gl, program, vao, texture } = pipeline;
      const w = Math.max(1, this.imageCanvasEl.width);
      const h = Math.max(1, this.imageCanvasEl.height);
      gl.viewport(0, 0, w, h);
      gl.clearColor(0.024, 0.039, 0.078, 1.0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.useProgram(program);
      gl.bindVertexArray(vao);
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.uniform2f(pipeline.uImageSize, pipeline.imageWidth, pipeline.imageHeight);
      gl.uniform2f(pipeline.uViewportSize, w, h);
      gl.uniform1f(pipeline.uZoom, this.zoom);
      gl.uniform2f(pipeline.uPan, this.panX, this.panY);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
      return;
    }

    const ctx = this.imageCanvasEl.getContext("2d");
    if (!ctx) {
      return;
    }
    const w = this.imageCanvasEl.width;
    const h = this.imageCanvasEl.height;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const fit = Math.min(w / Math.max(pipeline.imageWidth, 1), h / Math.max(pipeline.imageHeight, 1));
    const drawW = pipeline.imageWidth * fit * this.zoom;
    const drawH = pipeline.imageHeight * fit * this.zoom;
    const dx = (w - drawW) / 2 + this.panX;
    const dy = (h - drawH) / 2 + this.panY;
    ctx.drawImage(pipeline.backingCanvas, dx, dy, drawW, drawH);
  }

  private adjustZoom(delta: number): void {
    const next = clampZoom(this.zoom + delta);
    if (next === this.zoom) {
      return;
    }
    this.zoom = next;
    this.updateToolbarReadouts();
    if (this.pdfDoc) {
      void this.renderCurrentPdfPage();
    } else if (this.imagePipeline) {
      this.drawActiveImageFrame();
    }
  }

  private resetViewport(): void {
    this.zoom = 1.0;
    this.panX = 0;
    this.panY = 0;
    this.stageEl.scrollLeft = 0;
    this.stageEl.scrollTop = 0;
    this.updateToolbarReadouts();
    if (this.pdfDoc) {
      void this.renderCurrentPdfPage();
    } else if (this.imagePipeline) {
      this.drawActiveImageFrame();
    }
  }

  private async goToPage(pageNumber: number): Promise<void> {
    if (!this.pdfDoc) {
      return;
    }
    const clamped = Math.min(this.totalPages, Math.max(1, Math.trunc(pageNumber)));
    if (clamped === this.currentPage) {
      this.pageInputEl.value = String(this.currentPage);
      return;
    }
    this.currentPage = clamped;
    this.updateToolbarReadouts();
    try {
      await this.renderCurrentPdfPage();
    } catch (err) {
      this.callbacks.onError?.(
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  private wireStageNavigation(): void {
    this.stageEl.addEventListener(
      "wheel",
      (event) => {
        if (!this.activeDescriptor || !event.ctrlKey) {
          return;
        }
        event.preventDefault();
        this.adjustZoom(event.deltaY < 0 ? ZOOM_STEP : -ZOOM_STEP);
      },
      { passive: false },
    );

    this.stageEl.addEventListener("pointerdown", (event) => {
      if (!this.activeDescriptor || event.button !== 0) {
        return;
      }
      event.preventDefault();
      this.isPanning = true;
      this.panStartX = event.clientX;
      this.panStartY = event.clientY;
      this.panOriginX = this.pdfDoc ? this.stageEl.scrollLeft : this.panX;
      this.panOriginY = this.pdfDoc ? this.stageEl.scrollTop : this.panY;
      this.stageEl.classList.add("viewer-stage-panning");
      try {
        this.stageEl.setPointerCapture(event.pointerId);
      } catch {
        // Ignore if synthetic pointer event lacks capture ID.
      }
    });

    this.stageEl.addEventListener("pointermove", (event) => {
      if (!this.isPanning || !this.activeDescriptor) {
        return;
      }
      const dx = event.clientX - this.panStartX;
      const dy = event.clientY - this.panStartY;
      if (this.pdfDoc) {
        this.stageEl.scrollLeft = this.panOriginX - dx;
        this.stageEl.scrollTop = this.panOriginY - dy;
      } else if (this.imagePipeline) {
        this.panX = this.panOriginX + dx;
        this.panY = this.panOriginY + dy;
        this.drawActiveImageFrame();
      }
    });

    const endPan = (event: PointerEvent): void => {
      if (!this.isPanning) {
        return;
      }
      this.isPanning = false;
      this.stageEl.classList.remove("viewer-stage-panning");
      try {
        this.stageEl.releasePointerCapture(event.pointerId);
      } catch {
        // Ignore if pointer was not captured.
      }
    };

    this.stageEl.addEventListener("pointerup", endPan);
    this.stageEl.addEventListener("pointercancel", endPan);
  }
}
