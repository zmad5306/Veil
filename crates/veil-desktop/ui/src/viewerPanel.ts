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

import "./viewerPanel.css";

import * as pdfjsLib from "pdfjs-dist/legacy/build/pdf.mjs";
import type { PDFDocumentProxy, RenderTask } from "pdfjs-dist/legacy/build/pdf.mjs";
import * as pdfjsWorker from "pdfjs-dist/legacy/build/pdf.worker.mjs";

import {
  attachViewerDlpGuards,
  ViewerMemoryScrubber,
  type BlockedDlpAction,
  type ViewerDlpGuardHandle,
  type ViewerPurgeReport,
} from "./viewerDlp";
import {
  closeViewOnlyDocument,
  fetchViewOnlyPayload,
  openViewOnlyDescriptor,
  type CloseViewOnlyDocumentResponseDto,
  type ViewOnlyDocumentDescriptorDto,
} from "./viewerIpc";

const MIN_ZOOM = 0.25;
const MAX_ZOOM = 4.0;
const ZOOM_STEP = 0.25;
const DEFAULT_IMAGE_CANVAS_WIDTH = 960;
const DEFAULT_IMAGE_CANVAS_HEIGHT = 460;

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

let pdfWorkerConfigured = false;

/**
 * Registers the bundled PDF.js worker module on `globalThis.pdfjsWorker` so PDF.js
 * uses its synchronous-import main-thread fake worker without spawning `new Worker(...)`
 * or creating `blob:` URLs under `worker-src 'none'`.
 */
export function ensureOfflinePdfWorkerConfigured(): void {
  if (pdfWorkerConfigured) {
    return;
  }
  const globalTarget = globalThis as Record<string, unknown>;
  if (!globalTarget["pdfjsWorker"]) {
    globalTarget["pdfjsWorker"] = pdfjsWorker;
  }
  pdfWorkerConfigured = true;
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

export interface SecureViewerCallbacks {
  onStatusNotice?: (message: string) => void;
  onError?: (message: string) => void;
  onDocumentClosed?: (result: CloseViewOnlyDocumentResponseDto | null) => void;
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
      return "Save shortcut (Ctrl/Cmd+S)";
    case "print":
      return "Print action (Ctrl/Cmd+P / window.print)";
    case "context_menu":
      return "Context menu";
    case "clipboard_copy":
      return "Clipboard copy";
    case "clipboard_cut":
      return "Clipboard cut";
    case "selection":
      return "Text selection";
    case "drag_drop":
      return "Drag-and-drop exfiltration";
    case "devtools":
      return "Developer Tools shortcut";
    case "view_source":
      return "View Source shortcut";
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
  private readonly scrubber = new ViewerMemoryScrubber();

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
  private readonly stageEl: HTMLElement;
  private readonly loadingEl: HTMLElement;
  private readonly pdfCanvasEl: HTMLCanvasElement;
  private readonly imageCanvasEl: HTMLCanvasElement;

  private activeDescriptor: ViewOnlyDocumentDescriptorDto | null = null;
  private dlpGuard: ViewerDlpGuardHandle | null = null;
  private pdfDoc: PDFDocumentProxy | null = null;
  private activeRenderTask: RenderTask | null = null;
  private imagePipeline: ActiveImagePipeline | null = null;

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

  private readonly onUnloadBound: () => void;

  constructor(callbacks: SecureViewerCallbacks = {}) {
    this.callbacks = callbacks;

    this.cardEl = createEl("section", "card viewer-card viewer-card-hidden");
    this.cardEl.setAttribute("data-veil-component", "secure-view-only-viewer");

    const header = createEl("div", "viewer-header");
    const titleGroup = createEl("div", "viewer-title-group");
    this.titleEl = createEl("h2", "card-title", "Secure View-Only Renderer");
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
    const closeBtn = createEl("button", "btn btn-danger btn-sm", "Close & Zeroize");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", () => {
      void this.closeActiveDocument({ notifyRust: true, reason: "user_close" });
    });
    actionsGroup.appendChild(closeBtn);
    toolbar.appendChild(actionsGroup);

    this.cardEl.appendChild(toolbar);

    this.dlpAlertEl = createEl("div", "viewer-dlp-alert viewer-dlp-alert-hidden");
    this.cardEl.appendChild(this.dlpAlertEl);

    this.stageEl = createEl("div", "viewer-stage");
    this.stageEl.setAttribute("data-veil-viewport", "view-only");
    this.stageEl.setAttribute("tabindex", "0");

    this.loadingEl = createEl(
      "div",
      "viewer-loading viewer-loading-hidden",
      "Decrypting and rendering strictly in RAM...",
    );
    this.pdfCanvasEl = createEl("canvas", "viewer-canvas viewer-canvas-hidden");
    this.imageCanvasEl = createEl(
      "canvas",
      "viewer-canvas viewer-canvas-image viewer-canvas-hidden",
    );

    this.stageEl.appendChild(this.loadingEl);
    this.stageEl.appendChild(this.pdfCanvasEl);
    this.stageEl.appendChild(this.imageCanvasEl);
    this.cardEl.appendChild(this.stageEl);

    this.wireStageNavigation();

    this.onUnloadBound = (): void => {
      this.scrubber.purgeSync();
      this.dlpGuard?.detach();
      this.dlpGuard = null;
    };
    window.addEventListener("beforeunload", this.onUnloadBound);
    window.addEventListener("pagehide", this.onUnloadBound);
  }

  /** Returns the persistent viewer card DOM node for mounting in `main.ts`. */
  getElement(): HTMLElement {
    return this.cardEl;
  }

  /**
   * Returns the relative-positioned view-only viewport container element
   * (`[data-veil-viewport="view-only"]`) for dynamic watermark overlays (#44).
   */
  getViewportElement(): HTMLElement {
    return this.stageEl;
  }

  getActiveDocumentSessionId(): string | null {
    return this.activeDescriptor?.document_session_id ?? null;
  }

  /**
   * Opens and renders an already-decrypted Rust document session strictly from raw
   * binary IPC bytes, attaching view-only DLP lockdown before displaying any pixels.
   */
  async openDocument(
    documentSessionId: string,
    expectedSessionId?: string,
  ): Promise<ViewOnlyDocumentDescriptorDto> {
    const seq = ++this.loadSequence;

    // Zeroize any previously active view-only document in the WebView before opening another.
    if (this.activeDescriptor !== null) {
      await this.purgeLocalOnly("switch_document");
    }

    this.cardEl.classList.remove("viewer-card-hidden");
    this.loadingEl.textContent = "Verifying format & loading raw binary buffer from Rust...";
    this.loadingEl.classList.remove("viewer-loading-hidden");
    this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.dlpAlertEl.classList.add("viewer-dlp-alert-hidden");

    let rawBytes: Uint8Array | null = null;
    try {
      const descriptor = await openViewOnlyDescriptor({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });
      if (seq !== this.loadSequence) {
        return descriptor;
      }

      this.activeDescriptor = descriptor;
      this.zoom = 1.0;
      this.panX = 0;
      this.panY = 0;
      this.currentPage = 1;
      this.totalPages = 1;

      this.attachDlpForDescriptor(descriptor);
      this.updateHeaderAndBadges(descriptor);

      rawBytes = await fetchViewOnlyPayload({
        document_session_id: documentSessionId,
        expected_session_id: expectedSessionId,
      });
      this.scrubber.trackBuffer(rawBytes);

      if (seq !== this.loadSequence) {
        this.scrubber.zeroizeAndUntrackBuffer(rawBytes);
        return descriptor;
      }

      if (descriptor.format === "pdf") {
        await this.renderPdfDocument(rawBytes, seq);
      } else {
        await this.renderImageDocument(rawBytes, descriptor.mime_type, seq);
      }

      this.loadingEl.classList.add("viewer-loading-hidden");
      this.callbacks.onStatusNotice?.(
        `Rendering "${descriptor.display_name}" (${descriptor.mime_type}) strictly in memory with view-only DLP active.`,
      );
      return descriptor;
    } catch (err) {
      if (rawBytes) {
        this.scrubber.zeroizeAndUntrackBuffer(rawBytes);
      }
      await this.purgeLocalOnly("open_failed");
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
    const activeId = this.activeDescriptor?.document_session_id ?? null;
    const notifyRust = options?.notifyRust ?? true;
    const reason = options?.reason ?? "close";

    this.loadSequence += 1;
    const report = await this.purgeLocalOnly(reason);

    let rustResponse: CloseViewOnlyDocumentResponseDto | null = null;
    if (notifyRust && activeId) {
      rustResponse = await closeViewOnlyDocument({
        document_session_id: activeId,
      });
      this.callbacks.onStatusNotice?.(
        `Closed view-only document: zeroed ${report.zeroizedBytes} WebView byte(s), cleared ${report.clearedCanvases} canvas(es), scrubbed ${rustResponse.purged_targets} Rust buffer(s) (0 disk/storage writes).`,
      );
    }

    this.callbacks.onDocumentClosed?.(rustResponse);
    return rustResponse;
  }

  /**
   * Deterministically zeroes all WebView-side `Uint8Array` buffers, cancels PDF.js
   * render tasks, destroys `PDFDocumentProxy`, clears Canvas2D / WebGL2 contexts,
   * and detaches DLP guards (used on session lock, logout, or window purge events).
   */
  async purgeLocalOnly(_reason = "purge"): Promise<ViewerPurgeReport> {
    this.activeDescriptor = null;
    this.pdfDoc = null;
    this.activeRenderTask = null;
    this.imagePipeline = null;

    const report = await this.scrubber.purgeAll();

    this.dlpGuard?.detach();
    this.dlpGuard = null;

    this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.loadingEl.classList.add("viewer-loading-hidden");
    this.dlpAlertEl.classList.add("viewer-dlp-alert-hidden");
    this.stageEl.classList.remove("viewer-stage-image", "viewer-stage-panning");
    this.cardEl.classList.add("viewer-card-hidden");

    return report;
  }

  private attachDlpForDescriptor(descriptor: ViewOnlyDocumentDescriptorDto): void {
    this.dlpGuard?.detach();
    const devtoolsDisabled =
      descriptor.dlp_policy.devtools_disabled || !import.meta.env.DEV;
    this.dlpGuard = attachViewerDlpGuards(document, window, this.stageEl, {
      devtoolsDisabled,
      onBlockedAction: (action) => {
        this.dlpAlertEl.textContent = `DLP policy blocked: ${formatDlpActionLabel(action)}.`;
        this.dlpAlertEl.classList.remove("viewer-dlp-alert-hidden");
      },
      onBeforePrint: () => {
        // Defense-in-depth: wipe canvases immediately if OS print triggers externally.
        this.scrubber.purgeSync();
        this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
        this.imageCanvasEl.classList.add("viewer-canvas-hidden");
      },
    });
  }

  private updateHeaderAndBadges(descriptor: ViewOnlyDocumentDescriptorDto): void {
    this.titleEl.textContent = `Secure View-Only Renderer · ${descriptor.display_name}`;
    this.subtitleEl.textContent = `${descriptor.virtual_path} · ${descriptor.mime_type} · ${descriptor.byte_length} B · sha256: ${descriptor.plaintext_sha256.slice(0, 16)}…`;

    this.badgesEl.replaceChildren();
    const pipelineLabel =
      descriptor.format === "pdf"
        ? "PDF.js Offline Canvas"
        : "WebGL2 / Canvas Image Pipeline";
    this.badgesEl.appendChild(createEl("span", "viewer-badge", pipelineLabel));
    this.badgesEl.appendChild(
      createEl(
        "span",
        "viewer-badge viewer-badge-dlp",
        descriptor.dlp_policy.devtools_disabled
          ? "DLP Locked · DevTools Off"
          : "DLP Locked · View-Only",
      ),
    );
    if (descriptor.watermark_required) {
      this.badgesEl.appendChild(
        createEl(
          "span",
          "viewer-badge viewer-badge-watermark",
          `Watermark: ${descriptor.watermark_label ?? "REQUIRED"}`,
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
  }

  private async renderPdfDocument(
    rawBytes: Uint8Array,
    seq: number,
  ): Promise<void> {
    ensureOfflinePdfWorkerConfigured();

    // Hand PDF.js a dedicated copy so the IPC buffer is zeroized immediately
    // after loading completes and the worker copy is tracked for zeroization on close.
    const workerCopy = new Uint8Array(rawBytes.byteLength);
    workerCopy.set(rawBytes);
    this.scrubber.trackBuffer(workerCopy);
    this.scrubber.zeroizeAndUntrackBuffer(rawBytes);

    const loadingTask = pdfjsLib.getDocument({
      data: workerCopy,
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      stopAtErrors: false,
    });

    const doc = await loadingTask.promise;
    if (seq !== this.loadSequence) {
      await doc.destroy();
      this.scrubber.zeroizeAndUntrackBuffer(workerCopy);
      return;
    }

    this.pdfDoc = doc;
    this.scrubber.trackPdfDocument(doc);
    this.scrubber.trackCanvas2d(this.pdfCanvasEl);
    this.totalPages = Math.max(doc.numPages, 1);
    this.currentPage = 1;

    this.stageEl.classList.remove("viewer-stage-image");
    this.imageCanvasEl.classList.add("viewer-canvas-hidden");
    this.pdfCanvasEl.classList.remove("viewer-canvas-hidden");

    this.updateToolbarReadouts();
    await this.renderCurrentPdfPage();
  }

  private async renderCurrentPdfPage(): Promise<void> {
    if (!this.pdfDoc) {
      return;
    }

    if (this.activeRenderTask) {
      try {
        this.activeRenderTask.cancel();
      } catch {
        // Ignore already-finished task.
      }
      this.scrubber.untrackRenderTask(this.activeRenderTask);
      this.activeRenderTask = null;
    }

    const page = await this.pdfDoc.getPage(this.currentPage);
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const viewport = page.getViewport({ scale: this.zoom * dpr });

    this.pdfCanvasEl.width = Math.max(1, Math.floor(viewport.width));
    this.pdfCanvasEl.height = Math.max(1, Math.floor(viewport.height));

    const ctx = this.pdfCanvasEl.getContext("2d");
    if (!ctx) {
      throw new Error("Failed to acquire 2D canvas context for PDF rendering");
    }

    const renderTask = page.render({
      canvasContext: ctx,
      viewport,
    });
    this.activeRenderTask = renderTask;
    this.scrubber.trackRenderTask(renderTask);

    try {
      await renderTask.promise;
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      if (name !== "RenderingCancelledException") {
        throw err;
      }
    } finally {
      this.scrubber.untrackRenderTask(renderTask);
      if (this.activeRenderTask === renderTask) {
        this.activeRenderTask = null;
      }
    }
  }

  private async renderImageDocument(
    rawBytes: Uint8Array,
    mimeType: string,
    seq: number,
  ): Promise<void> {
    // Decode strictly in RAM without URL.createObjectURL or <img src="...">!
    const blobBytes = new Uint8Array(rawBytes.byteLength);
    blobBytes.set(rawBytes);
    this.scrubber.trackBuffer(blobBytes);

    let bitmap: ImageBitmap | null = null;
    try {
      bitmap = await createImageBitmap(new Blob([blobBytes], { type: mimeType }));
      this.scrubber.trackBitmap(bitmap);
    } finally {
      this.scrubber.zeroizeAndUntrackBuffer(blobBytes);
      this.scrubber.zeroizeAndUntrackBuffer(rawBytes);
    }

    if (seq !== this.loadSequence) {
      this.scrubber.closeAndUntrackBitmap(bitmap);
      return;
    }

    try {
      this.stageEl.classList.add("viewer-stage-image");
      this.pdfCanvasEl.classList.add("viewer-canvas-hidden");
      this.imageCanvasEl.classList.remove("viewer-canvas-hidden");

      const stageRect = this.stageEl.getBoundingClientRect();
      const canvasW = Math.max(
        320,
        Math.floor(stageRect.width || DEFAULT_IMAGE_CANVAS_WIDTH),
      );
      const canvasH = Math.max(
        320,
        Math.floor(stageRect.height || DEFAULT_IMAGE_CANVAS_HEIGHT),
      );
      this.imageCanvasEl.width = canvasW;
      this.imageCanvasEl.height = canvasH;

      const webgl = this.initWebGl2ImagePipeline(this.imageCanvasEl, bitmap);
      if (webgl) {
        this.imagePipeline = webgl;
      } else {
        this.imagePipeline = this.initCanvas2dImageFallback(bitmap);
      }
    } finally {
      // Immediately release decoded ImageBitmap pixels right after GPU/canvas upload.
      this.scrubber.closeAndUntrackBitmap(bitmap);
    }

    this.drawActiveImageFrame();
  }

  private initWebGl2ImagePipeline(
    canvas: HTMLCanvasElement,
    bitmap: ImageBitmap,
  ): WebGlImagePipeline | null {
    const gl = canvas.getContext("webgl2", {
      alpha: true,
      antialias: true,
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      return null;
    }

    const vs = compileShader(gl, gl.VERTEX_SHADER, WEBGL2_VERTEX_SHADER_SRC);
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, WEBGL2_FRAGMENT_SHADER_SRC);
    if (!vs || !fs) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      return null;
    }

    const program = gl.createProgram();
    if (!program) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return null;
    }
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      gl.deleteProgram(program);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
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

    this.scrubber.trackWebGl2(canvas, {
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

  private initCanvas2dImageFallback(bitmap: ImageBitmap): Canvas2dImagePipeline {
    const backingCanvas = document.createElement("canvas");
    backingCanvas.width = Math.max(1, bitmap.width);
    backingCanvas.height = Math.max(1, bitmap.height);
    const backingCtx = backingCanvas.getContext("2d");
    if (!backingCtx) {
      throw new Error("Failed to acquire Canvas2D fallback context for image rendering");
    }
    backingCtx.drawImage(bitmap, 0, 0);

    this.scrubber.trackCanvas2d(backingCanvas);
    this.scrubber.trackCanvas2d(this.imageCanvasEl);

    return {
      kind: "canvas2d",
      backingCanvas,
      imageWidth: bitmap.width,
      imageHeight: bitmap.height,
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
