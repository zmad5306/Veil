/**
 * Native Node 22 verification suite for View-Only PDF.js + Canvas/WebGL Renderer
 * and DLP Lockdown / Instant Buffer Zeroization (#40, #41).
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as pdfjsLib from "pdfjs-dist/legacy/build/pdf.mjs";

import {
  attachViewerDlpGuards,
  clearCanvas2d,
  clearWebGl2Canvas,
  ViewerMemoryScrubber,
  zeroizeBuffer,
} from "../src/viewerDlp.ts";
import {
  isSupportedViewOnlyDocument,
  normalizeViewOnlyPayloadBytes,
} from "../src/viewerIpc.ts";
import {
  ensureOfflinePdfWorkerConfigured,
  OfflineStandardFontDataFactory,
  registerPdfWorkerBufferObserver,
  SecureViewerController,
} from "../src/viewerPanel.ts";
import {
  attachFailClosedGuard,
  attachWatermarkOverlay,
} from "../src/watermarkOverlay.ts";
import {
  getActiveEditorDocumentId,
  getActiveEditorSurfaceElement,
  getActiveEditorWatermarkController,
  getBlockedEditorDocumentId,
  getPendingEditorDocumentId,
  lockEditorViewportFailClosed,
  mountEditorViewportWatermark,
  openInEmbeddedEditor,
  renderEditorViewportCard,
  syncEditorWatermarkError,
  syncEditorWatermarkSpec,
  wipeEditorViewportForPurge,
} from "../src/editorViewport.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

// Ensure the wrapped offline worker (tracking transferred fake-worker buffers)
// is installed BEFORE any `pdfjsLib.getDocument()` call caches `PDFWorker._setupFakeWorkerGlobal`.
ensureOfflinePdfWorkerConfigured();

class MockEventTarget {
  constructor() {
    this.listeners = new Map();
  }

  addEventListener(type, fn, capture = false) {
    const key = `${type}:${Boolean(capture)}`;
    if (!this.listeners.has(key)) {
      this.listeners.set(key, new Set());
    }
    this.listeners.get(key).add(fn);
  }

  removeEventListener(type, fn, capture = false) {
    const key = `${type}:${Boolean(capture)}`;
    this.listeners.get(key)?.delete(fn);
  }

  listenerCount(type, capture = true) {
    return this.listeners.get(`${type}:${Boolean(capture)}`)?.size ?? 0;
  }

  dispatch(type, event, capture = true) {
    const key = `${type}:${Boolean(capture)}`;
    for (const fn of Array.from(this.listeners.get(key) ?? [])) {
      fn(event);
    }
  }
}

const activeMutationObservers = new Set();

function notifyMockMutation(target, record) {
  for (const obs of activeMutationObservers) {
    obs._enqueue(target, record);
  }
}

class MockMutationObserver {
  constructor(callback) {
    this._callback = callback;
    this._target = null;
    this._options = null;
    this._records = [];
    this._scheduled = false;
  }

  observe(target, options = {}) {
    this._target = target;
    this._options = options;
    activeMutationObservers.add(this);
  }

  disconnect() {
    activeMutationObservers.delete(this);
    this._records.length = 0;
    this._target = null;
  }

  takeRecords() {
    return this._records.splice(0, this._records.length);
  }

  _enqueue(target, record) {
    if (!this._target || !this._options) return;
    const isTargetMatch =
      target === this._target ||
      (this._options.subtree &&
        typeof this._target.contains === "function" &&
        this._target.contains(target));
    if (!isTargetMatch) return;
    if (record.type === "childList" && !this._options.childList) return;
    if (record.type === "attributes") {
      if (!this._options.attributes) return;
      if (
        Array.isArray(this._options.attributeFilter) &&
        !this._options.attributeFilter.includes(record.attributeName)
      ) {
        return;
      }
    }
    this._records.push({ target, ...record });
    if (!this._scheduled) {
      this._scheduled = true;
      queueMicrotask(() => {
        this._scheduled = false;
        if (!activeMutationObservers.has(this) || this._records.length === 0) {
          return;
        }
        const batch = this._records.splice(0, this._records.length);
        this._callback(batch, this);
      });
    }
  }
}

class MockClassList {
  constructor(initial = "", owner = null) {
    this._set = new Set(initial.split(/\s+/).filter(Boolean));
    this._owner = owner;
  }

  _emit() {
    if (this._owner) {
      notifyMockMutation(this._owner, {
        type: "attributes",
        attributeName: "class",
      });
    }
  }

  add(...names) {
    let changed = false;
    for (const n of names) {
      if (!this._set.has(n)) {
        this._set.add(n);
        changed = true;
      }
    }
    if (changed) this._emit();
  }

  remove(...names) {
    let changed = false;
    for (const n of names) {
      if (this._set.delete(n)) {
        changed = true;
      }
    }
    if (changed) this._emit();
  }

  toggle(name, force) {
    if (force === undefined) {
      if (this._set.has(name)) {
        this._set.delete(name);
        this._emit();
        return false;
      }
      this._set.add(name);
      this._emit();
      return true;
    }
    if (force) {
      if (!this._set.has(name)) {
        this._set.add(name);
        this._emit();
      }
      return true;
    }
    if (this._set.delete(name)) {
      this._emit();
    }
    return false;
  }

  contains(name) {
    return this._set.has(name);
  }
}

class MockElement extends MockEventTarget {
  constructor(tagName) {
    super();
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.scrollLeft = 0;
    this.scrollTop = 0;
    this.clientLeft = 1;
    this.clientTop = 1;
    this.clientWidth = 798;
    this.clientHeight = 478;
    this._connected = true;
    this.classList = new MockClassList("", this);
  }

  get parentElement() {
    return this.parentNode;
  }

  get firstElementChild() {
    return this.children[0] ?? null;
  }

  get lastElementChild() {
    return this.children[this.children.length - 1] ?? null;
  }

  get isConnected() {
    return this._connected;
  }

  get className() {
    return Array.from(this.classList._set).join(" ");
  }

  set className(val) {
    this.classList = new MockClassList(String(val ?? ""), this);
    notifyMockMutation(this, { type: "attributes", attributeName: "class" });
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    notifyMockMutation(this, { type: "attributes", attributeName: name });
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  hasAttribute(name) {
    return this.attributes.has(name);
  }

  removeAttribute(name) {
    if (this.attributes.delete(name)) {
      notifyMockMutation(this, { type: "attributes", attributeName: name });
    }
  }

  appendChild(child) {
    if (child.parentNode && child.parentNode !== this) {
      child.parentNode.removeChild(child);
    } else if (child.parentNode === this) {
      const idx = this.children.indexOf(child);
      if (idx !== -1) this.children.splice(idx, 1);
    }
    child.parentNode = this;
    child._connected = this._connected;
    this.children.push(child);
    notifyMockMutation(this, { type: "childList" });
    return child;
  }

  insertBefore(newChild, refChild) {
    if (!refChild) {
      return this.appendChild(newChild);
    }
    const idx = this.children.indexOf(refChild);
    if (idx === -1) {
      return this.appendChild(newChild);
    }
    if (newChild.parentNode) {
      newChild.parentNode.removeChild(newChild);
    }
    newChild.parentNode = this;
    newChild._connected = this._connected;
    this.children.splice(idx, 0, newChild);
    notifyMockMutation(this, { type: "childList" });
    return newChild;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx === -1) {
      throw new Error("child not found");
    }
    this.children.splice(idx, 1);
    child.parentNode = null;
    child._connected = false;
    notifyMockMutation(this, { type: "childList" });
    return child;
  }

  replaceChild(newChild, oldChild) {
    const idx = this.children.indexOf(oldChild);
    if (idx === -1) {
      throw new Error("oldChild not found");
    }
    oldChild.parentNode = null;
    oldChild._connected = false;
    newChild.parentNode = this;
    newChild._connected = this._connected;
    this.children[idx] = newChild;
    notifyMockMutation(this, { type: "childList" });
    return oldChild;
  }

  replaceChildren(...nodes) {
    for (const c of this.children) {
      c.parentNode = null;
      c._connected = false;
    }
    this.children = [];
    for (const n of nodes) this.appendChild(n);
    notifyMockMutation(this, { type: "childList" });
  }

  contains(target) {
    if (target === this) return true;
    for (const c of this.children) {
      if (typeof c.contains === "function" && c.contains(target)) {
        return true;
      }
    }
    return false;
  }

  getBoundingClientRect() {
    if (
      this.classList.contains("veil-watermark-layer") ||
      this.classList.contains("veil-watermark-canvas")
    ) {
      return { width: 798, height: 478, top: 1, left: 1, right: 799, bottom: 479 };
    }
    return { width: 800, height: 480, top: 0, left: 0, right: 800, bottom: 480 };
  }

  setPointerCapture() {}
  releasePointerCapture() {}
}

/**
 * HTML-Canvas-specification-compliant mock `<canvas>` element:
 * - Once `"webgl2"` is acquired, `"2d"` ALWAYS returns `null` forever.
 * - Once `WEBGL_lose_context.loseContext()` is called, the context is permanently
 *   lost (`createShader()` returns `null`).
 * - Supports injecting shader compile failure to verify WebGL2 -> Canvas2D fallback.
 */
class SpecCompliantMockCanvas extends MockElement {
  constructor(options = {}) {
    super("canvas");
    this.width = 0;
    this.height = 0;
    this.boundContextType = null;
    this.webglLost = false;
    this.failShaderCompile = Boolean(options.failShaderCompile);
    this.drawOps = [];
    this.glCalls = [];
    this._ctx2d = null;
    this._ctxGl = null;
  }

  getContext(kind) {
    if (kind === "2d") {
      if (this.boundContextType && this.boundContextType !== "2d") {
        // HTML Canvas spec: cannot acquire "2d" on a canvas bound to "webgl2".
        return null;
      }
      this.boundContextType = "2d";
      if (!this._ctx2d) {
        const ops = this.drawOps;
        this._ctx2d = {
          canvas: this,
          fillStyle: "#000",
          strokeStyle: "#000",
          font: "10px sans-serif",
          lineWidth: 1,
          lineCap: "butt",
          lineJoin: "miter",
          miterLimit: 10,
          globalAlpha: 1,
          globalCompositeOperation: "source-over",
          save() {},
          restore() {},
          scale() {},
          rotate() {},
          translate() {},
          transform() {},
          setTransform() {},
          resetTransform() {},
          getTransform() {
            return { a: 1, b: 0, c: 0, d: 1, e: 0, f: 0 };
          },
          beginPath() {
            ops.push("beginPath");
          },
          closePath() {
            ops.push("closePath");
          },
          moveTo() {
            ops.push("moveTo");
          },
          lineTo() {
            ops.push("lineTo");
          },
          bezierCurveTo() {
            ops.push("bezierCurveTo");
          },
          quadraticCurveTo() {
            ops.push("quadraticCurveTo");
          },
          rect() {
            ops.push("rect");
          },
          clip() {},
          fill() {
            ops.push("fill");
          },
          stroke() {
            ops.push("stroke");
          },
          fillRect() {
            ops.push("fillRect");
          },
          strokeRect() {
            ops.push("strokeRect");
          },
          clearRect() {
            ops.push("clearRect");
          },
          fillText(text) {
            ops.push(`fillText:${text}`);
          },
          strokeText(text) {
            ops.push(`strokeText:${text}`);
          },
          measureText(text) {
            return { width: String(text).length * 6 };
          },
          drawImage() {
            ops.push("drawImage");
          },
          createImageData(w, h) {
            return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
          },
          putImageData() {
            ops.push("putImageData");
          },
          getImageData(x, y, w, h) {
            return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
          },
          setLineDash() {},
          getLineDash() {
            return [];
          },
        };
      }
      return this._ctx2d;
    }

    if (kind === "webgl2") {
      if (this.boundContextType && this.boundContextType !== "webgl2") {
        return null;
      }
      this.boundContextType = "webgl2";
      if (!this._ctxGl) {
        const self = this;
        const calls = this.glCalls;
        this._ctxGl = {
          VERTEX_SHADER: 0x8b31,
          FRAGMENT_SHADER: 0x8b30,
          COMPILE_STATUS: 0x8b81,
          LINK_STATUS: 0x8b82,
          ARRAY_BUFFER: 0x8892,
          STATIC_DRAW: 0x88e4,
          FLOAT: 0x1406,
          TEXTURE_2D: 0x0de1,
          TEXTURE0: 0x84c0,
          TEXTURE_WRAP_S: 0x2802,
          TEXTURE_WRAP_T: 0x2803,
          TEXTURE_MIN_FILTER: 0x2801,
          TEXTURE_MAG_FILTER: 0x2800,
          CLAMP_TO_EDGE: 0x812f,
          LINEAR: 0x2601,
          RGBA: 0x1908,
          UNSIGNED_BYTE: 0x1401,
          FRAMEBUFFER: 0x8d40,
          COLOR_BUFFER_BIT: 0x4000,
          DEPTH_BUFFER_BIT: 0x0100,
          TRIANGLES: 0x0004,
          createShader() {
            if (self.webglLost) return null;
            return { kind: "shader" };
          },
          shaderSource() {},
          compileShader() {},
          getShaderParameter() {
            return !self.webglLost && !self.failShaderCompile;
          },
          deleteShader() {
            calls.push("deleteShader");
          },
          createProgram() {
            return self.webglLost ? null : { kind: "program" };
          },
          attachShader() {},
          linkProgram() {},
          getProgramParameter() {
            return !self.webglLost;
          },
          deleteProgram() {
            calls.push("deleteProgram");
          },
          createVertexArray() {
            return self.webglLost ? null : { kind: "vao" };
          },
          deleteVertexArray() {
            calls.push("deleteVertexArray");
          },
          createBuffer() {
            return self.webglLost ? null : { kind: "buffer" };
          },
          deleteBuffer() {
            calls.push("deleteBuffer");
          },
          createTexture() {
            return self.webglLost ? null : { kind: "texture" };
          },
          deleteTexture() {
            calls.push("deleteTexture");
          },
          bindVertexArray() {},
          getAttribLocation() {
            return 0;
          },
          bindBuffer() {},
          bufferData() {},
          enableVertexAttribArray() {},
          vertexAttribPointer() {},
          bindTexture() {},
          texParameteri() {},
          texImage2D() {
            calls.push("texImage2D");
          },
          getUniformLocation() {
            return { kind: "uniform" };
          },
          bindFramebuffer() {},
          viewport() {},
          clearColor() {},
          clear() {
            calls.push("clear");
          },
          useProgram() {},
          activeTexture() {},
          uniform2f() {},
          uniform1f() {},
          drawArrays() {
            calls.push("drawArrays");
            self.drawOps.push("webgl:drawArrays");
          },
          getExtension(name) {
            if (name === "WEBGL_lose_context") {
              return {
                loseContext() {
                  self.webglLost = true;
                  calls.push("loseContext");
                },
              };
            }
            return null;
          },
        };
      }
      return this._ctxGl;
    }

    return null;
  }
}

function makeEvent(extra = {}) {
  return {
    defaultPrevented: false,
    immediatePropagationStopped: false,
    preventDefault() {
      this.defaultPrevented = true;
    },
    stopImmediatePropagation() {
      this.immediatePropagationStopped = true;
    },
    ...extra,
  };
}

function makeDescriptor(overrides = {}) {
  return {
    document_session_id: "doc-session-1",
    workspace_id: "ws-1",
    resource_id: "res-1",
    display_name: "secret.pdf",
    virtual_path: "/Vault/secret.pdf",
    mime_type: "application/pdf",
    format: "pdf",
    renderer_kind: "pdfjs_canvas",
    byte_length: 256,
    plaintext_sha256: "a".repeat(64),
    access_mode: "view_only",
    watermark_required: false,
    dlp_policy: {
      block_save: true,
      block_print: true,
      block_context_menu: true,
      block_clipboard: true,
      block_drag_drop: true,
      block_selection: true,
      devtools_disabled: true,
      zeroize_on_close: true,
      zero_disk_writes: true,
    },
    ...overrides,
  };
}

/**
 * Builds a valid multi-page PDF using Standard-14 `/BaseFont /Helvetica`
 * containing arbitrary plaintext strings on pages 1 and 2.
 */
function buildHelveticaTwoPagePdf(page1Text, page2Text, commentSecret = "") {
  const s1 = `BT /F1 18 Tf 72 720 Td (${page1Text}) Tj ET\n`;
  const s2 = `BT /F1 18 Tf 72 720 Td (${page2Text}) Tj ET\n`;
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    `6 0 obj\n<< /Length ${s1.length} >>\nstream\n${s1}endstream\nendobj\n`,
    `7 0 obj\n<< /Length ${s2.length} >>\nstream\n${s2}endstream\nendobj\n`,
  ];

  let out = `%PDF-1.4\n${commentSecret ? `% ${commentSecret}\n` : ""}`;
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(out.length);
    out += obj;
  }
  const xrefOffset = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    out += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return new TextEncoder().encode(out);
}

function bufferContainsAscii(buf, needle) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const needleBytes = new TextEncoder().encode(needle);
  if (needleBytes.length === 0 || bytes.length < needleBytes.length) {
    return false;
  }
  outer: for (let i = 0; i <= bytes.length - needleBytes.length; i += 1) {
    for (let j = 0; j < needleBytes.length; j += 1) {
      if (bytes[i + j] !== needleBytes[j]) continue outer;
    }
    return true;
  }
  return false;
}

function installMockDomEnvironment(options = {}) {
  const createdCanvases = [];
  const createdStyleTags = [];
  const mockDocument = new MockEventTarget();
  mockDocument.createElement = (tag) => {
    const lower = String(tag).toLowerCase();
    if (lower === "style") {
      createdStyleTags.push(tag);
    }
    if (lower === "canvas") {
      const canvas = new SpecCompliantMockCanvas(
        typeof options.canvasOptions === "function"
          ? options.canvasOptions(createdCanvases.length)
          : options.canvasOptions,
      );
      createdCanvases.push(canvas);
      return canvas;
    }
    return new MockElement(lower);
  };

  const mockWindow = new MockEventTarget();
  mockWindow.devicePixelRatio = 1;
  mockWindow.print = () => {};
  mockWindow.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
  mockWindow.cancelAnimationFrame = (id) => clearTimeout(id);
  const activeIntervals = new Set();
  mockWindow.setInterval = (cb, ms) => {
    const id = setInterval(cb, ms);
    activeIntervals.add(id);
    return id;
  };
  mockWindow.clearInterval = (id) => {
    activeIntervals.delete(id);
    clearInterval(id);
  };
  mockWindow.getComputedStyle = (el) => {
    const isLayer = el?.classList?.contains("veil-watermark-layer");
    const isCanvas = el?.classList?.contains("veil-watermark-canvas");
    return {
      position: isLayer || isCanvas ? "absolute" : "relative",
      display: "block",
      visibility: "visible",
      opacity: "1",
      pointerEvents: isLayer || isCanvas ? "none" : "auto",
      filter: "none",
      clipPath: "none",
      transform: "none",
      zIndex: isLayer ? "2147483647" : "auto",
      getPropertyValue(prop) {
        if (prop === "object-fit") return "fill";
        if (prop === "object-position") return "50% 50%";
        if (prop === "clip") return "auto";
        if (prop === "rotate" || prop === "scale" || prop === "translate") return "none";
        if (prop === "backface-visibility") return "visible";
        if (prop === "content-visibility") return "visible";
        if (prop === "mask-image" || prop === "-webkit-mask-image") return "none";
        if (prop.startsWith("padding-") || prop.startsWith("border-")) return "0px";
        return "";
      },
    };
  };

  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevCreateImageBitmap = globalThis.createImageBitmap;
  const prevMutationObserver = globalThis.MutationObserver;

  globalThis.document = mockDocument;
  globalThis.window = mockWindow;
  globalThis.MutationObserver = MockMutationObserver;
  globalThis.createImageBitmap = async () => ({
    width: 128,
    height: 96,
    closed: false,
    close() {
      this.closed = true;
    },
  });

  return {
    mockDocument,
    mockWindow,
    createdCanvases,
    createdStyleTags,
    activeIntervals,
    restore() {
      for (const id of activeIntervals) {
        clearInterval(id);
      }
      activeIntervals.clear();
      activeMutationObservers.clear();
      globalThis.document = prevDocument;
      globalThis.window = prevWindow;
      globalThis.createImageBitmap = prevCreateImageBitmap;
      globalThis.MutationObserver = prevMutationObserver;
    },
  };
}

test("attachViewerDlpGuards blocks full shortcut matrix (including Ctrl+Insert, Shift+Delete, Shift+F10, ContextMenu, macOS Option dead-keys, non-Latin codes) and handles frozen window.print prototype", () => {
  const docTarget = new MockEventTarget();
  const winTarget = new MockEventTarget();
  let originalPrintCalls = 0;
  winTarget.print = () => {
    originalPrintCalls += 1;
  };

  const viewerInnerNode = { tagName: "CANVAS" };
  const outsideInputNode = { tagName: "INPUT" };
  const viewerRoot = new MockEventTarget();
  viewerRoot.contains = (node) => node === viewerInnerNode || node === viewerRoot;

  const blocked = [];
  let beforePrintCallbacks = 0;

  const guard = attachViewerDlpGuards(docTarget, winTarget, viewerRoot, {
    devtoolsDisabled: true,
    onBlockedAction: (action) => blocked.push(action),
    onBeforePrint: () => {
      beforePrintCallbacks += 1;
    },
  });

  assert.equal(guard.isAttached(), true);

  // Save: Ctrl+S, Cmd+S, and non-Latin keyboard layout using physical `code: "KeyS"`
  for (const spec of [
    { key: "s", code: "KeyS", ctrlKey: true, metaKey: false },
    { key: "s", code: "KeyS", ctrlKey: false, metaKey: true },
    { key: "ы", code: "KeyS", ctrlKey: true, metaKey: false },
  ]) {
    const ev = makeEvent({
      shiftKey: false,
      altKey: false,
      target: viewerInnerNode,
      ...spec,
    });
    winTarget.dispatch("keydown", ev);
    assert.equal(ev.defaultPrevented, true);
    assert.equal(ev.immediatePropagationStopped, true);
  }

  // Print: Ctrl+P, window.print(), beforeprint
  const printKey = makeEvent({
    key: "p",
    code: "KeyP",
    ctrlKey: true,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    target: viewerInnerNode,
  });
  winTarget.dispatch("keydown", printKey);
  assert.equal(printKey.defaultPrevented, true);

  winTarget.print();
  assert.equal(originalPrintCalls, 0);
  assert.equal(beforePrintCallbacks, 1);

  const beforePrintEv = makeEvent();
  winTarget.dispatch("beforeprint", beforePrintEv);
  assert.equal(beforePrintEv.defaultPrevented, true);
  assert.equal(beforePrintCallbacks, 2);

  // Context menu: right-click, Shift+F10, and ContextMenu/Apps key
  const ctxEv = makeEvent({ target: viewerInnerNode });
  docTarget.dispatch("contextmenu", ctxEv);
  assert.equal(ctxEv.defaultPrevented, true);

  for (const spec of [
    { key: "F10", code: "F10", ctrlKey: false, metaKey: false, shiftKey: true, altKey: false },
    { key: "ContextMenu", code: "ContextMenu", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false },
  ]) {
    const ev = makeEvent({ ...spec, target: viewerInnerNode });
    winTarget.dispatch("keydown", ev);
    assert.equal(ev.defaultPrevented, true, `expected ${spec.key} to be blocked`);
  }

  // Clipboard Copy/Cut: copy/cut events, Ctrl+C, Ctrl+Insert, Shift+Delete
  let clearedClipboard = 0;
  const copyEv = makeEvent({
    target: viewerInnerNode,
    clipboardData: {
      clearData() {
        clearedClipboard += 1;
      },
      setData() {},
    },
  });
  docTarget.dispatch("copy", copyEv);
  assert.equal(copyEv.defaultPrevented, true);
  assert.equal(clearedClipboard, 1);

  const cutEv = makeEvent({ target: viewerInnerNode });
  docTarget.dispatch("cut", cutEv);
  assert.equal(cutEv.defaultPrevented, true);

  for (const spec of [
    { key: "c", code: "KeyC", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
    { key: "Insert", code: "Insert", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
    { key: "Delete", code: "Delete", ctrlKey: false, metaKey: false, shiftKey: true, altKey: false },
  ]) {
    const inside = makeEvent({ ...spec, target: viewerInnerNode });
    winTarget.dispatch("keydown", inside);
    assert.equal(inside.defaultPrevented, true, `expected ${spec.key} blocked inside viewer`);

    const outside = makeEvent({ ...spec, target: outsideInputNode });
    winTarget.dispatch("keydown", outside);
    assert.equal(outside.defaultPrevented, false, `expected ${spec.key} permitted on external input`);
  }

  // Selection & Drag-and-Drop
  const selectEv = makeEvent({ target: viewerInnerNode });
  viewerRoot.dispatch("selectstart", selectEv);
  assert.equal(selectEv.defaultPrevented, true);

  for (const dragType of ["dragstart", "dragover", "drop"]) {
    const dragEv = makeEvent({ target: viewerInnerNode });
    docTarget.dispatch(dragType, dragEv);
    assert.equal(dragEv.defaultPrevented, true);
  }

  // DevTools & View Source shortcuts — including macOS Option-composed dead/symbol keys
  const devtoolsKeys = [
    { key: "F12", code: "F12", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false },
    { key: "I", code: "KeyI", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "J", code: "KeyJ", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "C", code: "KeyC", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "Dead", code: "KeyI", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "ˆ", code: "KeyI", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "∆", code: "KeyJ", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "ç", code: "KeyC", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "¨", code: "KeyU", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "u", code: "KeyU", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
  ];
  for (const spec of devtoolsKeys) {
    const ev = makeEvent({ ...spec, target: viewerInnerNode });
    winTarget.dispatch("keydown", ev);
    assert.equal(ev.defaultPrevented, true, `expected ${spec.key}/${spec.code} to be blocked`);
  }

  for (const expectedAction of [
    "save",
    "print",
    "context_menu",
    "clipboard_copy",
    "clipboard_cut",
    "selection",
    "drag_drop",
    "devtools",
    "view_source",
  ]) {
    assert.ok(blocked.includes(expectedAction), `expected blocked action: ${expectedAction}`);
  }

  guard.detach();
  assert.equal(guard.isAttached(), false);
  winTarget.print();
  assert.equal(originalPrintCalls, 1);

  // Frozen prototype `window.print` fallback via `Object.defineProperty`
  let protoPrintCalls = 0;
  const frozenProto = Object.freeze({
    print() {
      protoPrintCalls += 1;
    },
    addEventListener: MockEventTarget.prototype.addEventListener,
    removeEventListener: MockEventTarget.prototype.removeEventListener,
  });
  const frozenWin = Object.create(frozenProto);
  frozenWin.listeners = new Map();

  let frozenBlockedCount = 0;
  const frozenGuard = attachViewerDlpGuards(docTarget, frozenWin, viewerRoot, {
    devtoolsDisabled: true,
    onBlockedAction: (a) => {
      if (a === "print") frozenBlockedCount += 1;
    },
  });
  frozenWin.print();
  assert.equal(protoPrintCalls, 0, "frozen-prototype window.print must be intercepted via defineProperty");
  assert.equal(frozenBlockedCount, 1);

  frozenGuard.detach();
  frozenWin.print();
  assert.equal(protoPrintCalls, 1, "detach() must cleanly restore inherited prototype window.print");
});

test("zeroizeBuffer, clearCanvas2d, clearWebGl2Canvas, and ViewerMemoryScrubber wipe all buffers and GPU/canvas state", async () => {
  const secretBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  assert.equal(zeroizeBuffer(secretBytes), 8);
  assert.deepEqual(Array.from(secretBytes), [0, 0, 0, 0, 0, 0, 0, 0]);

  const ab = new ArrayBuffer(16);
  new Uint8Array(ab).fill(0xaa);
  const transferred = structuredClone(ab, { transfer: [ab] });
  assert.equal(zeroizeBuffer(ab), 0);
  assert.equal(zeroizeBuffer(transferred), 16);
  assert.equal(new Uint8Array(transferred).every((b) => b === 0), true);

  let clearedRect = false;
  let filledRect = false;
  const mockCanvas2d = {
    width: 800,
    height: 600,
    getContext(kind) {
      assert.equal(kind, "2d");
      return {
        fillStyle: "",
        save() {},
        restore() {},
        setTransform() {},
        clearRect(x, y, w, h) {
          assert.equal(x, 0);
          assert.equal(y, 0);
          assert.equal(w, 800);
          assert.equal(h, 600);
          clearedRect = true;
        },
        fillRect() {
          filledRect = true;
        },
      };
    },
  };
  clearCanvas2d(mockCanvas2d);
  assert.equal(clearedRect, true);
  assert.equal(filledRect, true);
  assert.equal(mockCanvas2d.width, 0);
  assert.equal(mockCanvas2d.height, 0);

  const glCalls = [];
  const mockGl = {
    FRAMEBUFFER: 0x8d40,
    COLOR_BUFFER_BIT: 0x4000,
    DEPTH_BUFFER_BIT: 0x0100,
    deleteTexture: () => glCalls.push("deleteTexture"),
    deleteBuffer: () => glCalls.push("deleteBuffer"),
    deleteVertexArray: () => glCalls.push("deleteVertexArray"),
    deleteShader: () => glCalls.push("deleteShader"),
    deleteProgram: () => glCalls.push("deleteProgram"),
    bindFramebuffer: () => glCalls.push("bindFramebuffer"),
    viewport: () => glCalls.push("viewport"),
    clearColor: () => glCalls.push("clearColor"),
    clear: () => glCalls.push("clear"),
    getExtension(name) {
      assert.equal(name, "WEBGL_lose_context");
      return {
        loseContext() {
          glCalls.push("loseContext");
        },
      };
    },
  };
  const mockGlCanvas = { width: 1024, height: 768 };
  clearWebGl2Canvas(mockGlCanvas, {
    gl: mockGl,
    textures: [{}],
    buffers: [{}, {}],
    vertexArrays: [{}],
    shaders: [{}, {}],
    programs: [{}],
  });
  assert.equal(mockGlCanvas.width, 0);
  assert.equal(mockGlCanvas.height, 0);
  assert.ok(glCalls.includes("deleteTexture"));
  assert.ok(glCalls.includes("deleteBuffer"));
  assert.ok(glCalls.includes("deleteProgram"));
  assert.ok(glCalls.includes("clear"));
  assert.ok(glCalls.includes("loseContext"));

  const scrubber = new ViewerMemoryScrubber();
  const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  let bitmapClosed = false;
  let taskCanceled = false;
  let loaderDestroyed = false;
  let pdfDestroyed = false;

  scrubber.trackBuffer(payload);
  scrubber.trackBitmap({ close: () => (bitmapClosed = true) });
  scrubber.trackRenderTask({ cancel: () => (taskCanceled = true) });
  scrubber.trackLoadingTask({
    async destroy() {
      loaderDestroyed = true;
    },
  });
  scrubber.trackPdfDocument({
    async destroy() {
      pdfDestroyed = true;
    },
  });
  const c2d = {
    width: 100,
    height: 100,
    getContext: () => ({
      fillStyle: "",
      clearRect() {},
      fillRect() {},
    }),
  };
  scrubber.trackCanvas2d(c2d);

  const report = await scrubber.purgeAll();
  assert.equal(report.zeroizedBytes, 10);
  assert.equal(report.zeroizedBuffers, 1);
  assert.equal(report.clearedCanvases, 1);
  assert.equal(report.destroyedDocuments, 1);
  assert.equal(report.destroyedLoadingTasks, 1);
  assert.equal(report.closedBitmaps, 1);
  assert.equal(report.canceledRenderTasks, 1);
  assert.equal(payload.every((b) => b === 0), true);
  assert.equal(bitmapClosed, true);
  assert.equal(taskCanceled, true);
  assert.equal(loaderDestroyed, true);
  assert.equal(pdfDestroyed, true);
  assert.equal(c2d.width, 0);
  assert.equal(c2d.height, 0);
});

test("[HIGH-3] PDF.js fake-worker plaintext buffers are deterministically zeroized on close/purge", async () => {
  assert.equal(typeof globalThis.Worker, "undefined");
  ensureOfflinePdfWorkerConfigured();

  const SECRET_MARKER = "VEIL_TOP_SECRET_PDF_MARKER_9876543210";
  const pdfBytes = buildHelveticaTwoPagePdf(
    "CONFIDENTIAL PAGE 1",
    "CONFIDENTIAL PAGE 2",
    SECRET_MARKER,
  );
  const scrubber = new ViewerMemoryScrubber();
  const capturedWorkerBuffers = [];

  const unregister = registerPdfWorkerBufferObserver((buf) => {
    capturedWorkerBuffers.push(buf);
    scrubber.trackBuffer(buf);
  });

  try {
    const workerCopy = new Uint8Array(pdfBytes.byteLength);
    workerCopy.set(pdfBytes);
    scrubber.trackBuffer(workerCopy);

    const loadingTask = pdfjsLib.getDocument({
      data: workerCopy,
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      useWorkerFetch: false,
      StandardFontDataFactory: OfflineStandardFontDataFactory,
    });
    scrubber.trackLoadingTask(loadingTask);

    const doc = await loadingTask.promise;
    scrubber.untrackLoadingTask(loadingTask);
    scrubber.trackPdfDocument(doc);
    assert.equal(doc.numPages, 2);

    // Verify we actually captured the transferred worker-side plaintext buffer BEFORE purge.
    assert.ok(
      capturedWorkerBuffers.length > 0,
      "must capture transferred worker-side ArrayBuffers from PDF.js fake worker",
    );
    assert.equal(
      capturedWorkerBuffers.some((b) => bufferContainsAscii(b, SECRET_MARKER)),
      true,
      "expected captured worker-side buffer to hold PDF plaintext prior to purge",
    );

    const report = await scrubber.purgeAll();
    assert.ok(report.zeroizedBytes >= pdfBytes.byteLength);

    // Every captured worker-side buffer MUST be completely zeroized after purge!
    for (const buf of capturedWorkerBuffers) {
      const view = new Uint8Array(buf);
      assert.equal(
        view.every((byte) => byte === 0),
        true,
        `expected worker-side buffer (${view.byteLength} B) to be all zeros after purge`,
      );
      assert.equal(
        bufferContainsAscii(buf, SECRET_MARKER),
        false,
        "secret marker must never remain in any worker-side buffer after purge",
      );
    }
  } finally {
    unregister();
  }
});

test("[MEDIUM-2] Offline Standard-14 PDF font rendering draws real Helvetica glyphs with zero warnings and zero network/style calls", async () => {
  const env = installMockDomEnvironment();
  const warnings = [];
  const fetchCalls = [];
  const xhrConstructs = [];

  const origWarn = console.warn;
  const origFetch = globalThis.fetch;
  const origXhr = globalThis.XMLHttpRequest;

  console.warn = (...args) => {
    warnings.push(args.map(String).join(" "));
  };
  globalThis.fetch = (...args) => {
    fetchCalls.push(args);
    throw new Error("Unexpected network fetch during offline PDF render");
  };
  globalThis.XMLHttpRequest = class {
    constructor() {
      xhrConstructs.push("XMLHttpRequest");
      throw new Error("Unexpected XMLHttpRequest during offline PDF render");
    }
  };

  try {
    const pdfBytes = buildHelveticaTwoPagePdf("VEIL PAGE 1", "VEIL PAGE 2");
    const loadingTask = pdfjsLib.getDocument({
      data: pdfBytes,
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      useWorkerFetch: false,
      StandardFontDataFactory: OfflineStandardFontDataFactory,
    });
    const doc = await loadingTask.promise;
    assert.equal(doc.numPages, 2);

    for (const pageNum of [1, 2]) {
      const page = await doc.getPage(pageNum);
      const viewport = page.getViewport({ scale: 1.0 });
      const canvas = new SpecCompliantMockCanvas();
      canvas.width = Math.floor(viewport.width);
      canvas.height = Math.floor(viewport.height);
      const ctx = canvas.getContext("2d");

      await page.render({ canvasContext: ctx, viewport }).promise;

      const glyphOps = canvas.drawOps.filter(
        (op) =>
          op === "fill" ||
          op === "stroke" ||
          op.startsWith("fillText:") ||
          op.startsWith("strokeText:") ||
          op === "bezierCurveTo" ||
          op === "lineTo",
      );
      assert.ok(
        glyphOps.length > 0,
        `expected non-empty Helvetica glyph drawing operations on page ${pageNum}, got ${canvas.drawOps.length} ops`,
      );
    }

    await doc.destroy();

    assert.equal(
      warnings.some((w) => w.includes("standardFontDataUrl")),
      false,
      `unexpected standardFontDataUrl warning: ${warnings.join(" | ")}`,
    );
    assert.equal(
      warnings.some((w) => w.includes("getPathGenerator - ignoring character")),
      false,
      `unexpected dropped glyph warning: ${warnings.join(" | ")}`,
    );
    assert.equal(fetchCalls.length, 0, "offline Standard-14 font rendering must make zero fetch() calls");
    assert.equal(xhrConstructs.length, 0, "offline Standard-14 font rendering must make zero XMLHttpRequest calls");
    assert.equal(env.createdStyleTags.length, 0, "offline Standard-14 font rendering must create zero <style> tags");
  } finally {
    console.warn = origWarn;
    globalThis.fetch = origFetch;
    globalThis.XMLHttpRequest = origXhr;
    env.restore();
  }
});

test("[HIGH-1] SecureViewerController prevents post-lock plaintext resurrection and isolates superseded load errors from active sessions", async () => {
  const env = installMockDomEnvironment();
  try {
    // Part A: In-flight `openDocument()` interrupted by `purgeLocalOnly("lock_session")`
    let resolvePayload;
    const payloadPromise = new Promise((resolve) => {
      resolvePayload = resolve;
    });
    const pdfPayload = buildHelveticaTwoPagePdf("POST LOCK SECRET", "PAGE 2");
    const statusNotices = [];

    const controller = new SecureViewerController(
      {
        onStatusNotice: (m) => statusNotices.push(m),
      },
      {
        openViewOnlyDescriptor: async (req) =>
          makeDescriptor({ document_session_id: req.document_session_id }),
        fetchViewOnlyPayload: async () => payloadPromise,
      },
    );

    const pdfCanvas = env.createdCanvases[0];
    const openPromise = controller.openDocument("doc-locked-race", "sess-1");

    // Yield microtasks so `openViewOnlyDescriptor` completes and `openDocument` awaits `fetchViewOnlyPayload`.
    await Promise.resolve();
    await Promise.resolve();

    // Session locks while payload fetch is in-flight!
    await controller.purgeLocalOnly("lock_session");
    assert.equal(controller.getActiveDocumentSessionId(), null);
    assert.equal(env.mockWindow.listenerCount("keydown", true), 0);

    // Now the stale IPC payload arrives post-lock.
    resolvePayload(pdfPayload);
    await openPromise;

    assert.equal(controller.getActiveDocumentSessionId(), null, "activeDescriptor must remain null post-lock");
    assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), true, "PDF canvas must stay hidden post-lock");
    assert.equal(pdfCanvas.width, 0, "PDF canvas width must remain 0 post-lock");
    assert.equal(pdfCanvas.height, 0, "PDF canvas height must remain 0 post-lock");
    assert.equal(
      pdfCanvas.drawOps.filter((op) => op !== "clearRect" && op !== "fillRect").length,
      0,
      "zero draw operations may execute post-lock",
    );
    assert.equal(env.mockWindow.listenerCount("keydown", true), 0, "DLP guard must stay detached post-lock");
    assert.equal(pdfPayload.every((b) => b === 0), true, "late IPC payload must be zeroized immediately");
    assert.equal(
      statusNotices.some((m) => m.includes("Rendering")),
      false,
      "stale load must not emit Rendering notice post-lock",
    );

    // Part B: Superseded load throwing an error MUST NOT purge or detach DLP on a newer active session
    let rejectStale;
    const stalePayloadPromise = new Promise((_resolve, reject) => {
      rejectStale = reject;
    });
    const controller2 = new SecureViewerController(
      {},
      {
        openViewOnlyDescriptor: async (req) =>
          makeDescriptor({ document_session_id: req.document_session_id }),
        fetchViewOnlyPayload: async (req) => {
          if (req.document_session_id === "doc-stale") {
            return stalePayloadPromise;
          }
          return buildHelveticaTwoPagePdf("ACTIVE DOC", "PAGE 2");
        },
      },
    );

    const staleOpen = controller2.openDocument("doc-stale", "sess-1");
    await Promise.resolve();
    await Promise.resolve();

    // Start and complete a newer load `doc-active` while `doc-stale` is still pending.
    await controller2.openDocument("doc-active", "sess-1");
    assert.equal(controller2.getActiveDocumentSessionId(), "doc-active");
    assert.equal(env.mockWindow.listenerCount("keydown", true), 1);

    // Now fail `doc-stale` — must NOT wipe `doc-active` or detach its DLP guard!
    rejectStale(new Error("simulated stale IPC error"));
    await assert.rejects(staleOpen, /simulated stale IPC error/);

    assert.equal(controller2.getActiveDocumentSessionId(), "doc-active");
    assert.equal(
      env.mockWindow.listenerCount("keydown", true),
      1,
      "superseded load failure must never detach newer session's DLP guard",
    );

    // Part C: `beforeprint` fully resets controller state and replaces WebGL canvas
    const stageEl = controller2.getViewportElement();
    const canvasBeforePrint = stageEl.children[2];
    const bpEv = makeEvent();
    env.mockWindow.dispatch("beforeprint", bpEv, true);
    assert.equal(bpEv.defaultPrevented, true);
    assert.equal(controller2.getActiveDocumentSessionId(), null);
    assert.notEqual(
      stageEl.children[2],
      canvasBeforePrint,
      "onBeforePrint must swap in a fresh image canvas element",
    );
  } finally {
    env.restore();
  }
});

test("[HIGH-1b] SecureViewerController prevents post-lock resurrection, stale-load clobber, and same-tick purge clobber during async switch_document teardown", async () => {
  // Helper to wrap an active controller's PDFDocumentProxy.destroy() behind a manual deferred gate.
  function gateActivePdfDestroy(controller) {
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const state = { called: false, finished: false };
    const doc = controller.pdfDoc;
    assert.ok(doc, "expected an active PDFDocumentProxy to gate");
    const realDestroy = doc.destroy.bind(doc);
    doc.destroy = async () => {
      state.called = true;
      await gate;
      const result = await realDestroy();
      state.finished = true;
      return result;
    };
    return { state, release };
  }

  // Probe 1D: Doc A open with slow async docA.destroy(); openDocument("doc-B") suspends in
  // "switch_document" purge; concurrent purgeLocalOnly("lock_session") runs; after docA.destroy()
  // resolves, doc-B MUST NOT be fetched/rendered and all state/canvas/DLP must remain locked & clean.
  {
    const env = installMockDomEnvironment();
    const docAWorkerBuffers = [];
    const unregisterCapture = registerPdfWorkerBufferObserver((buf) => {
      docAWorkerBuffers.push(buf);
    });
    try {
      const ipcCalls = [];
      const statusNotices = [];
      const controller = new SecureViewerController(
        { onStatusNotice: (m) => statusNotices.push(m) },
        {
          openViewOnlyDescriptor: async (req) => {
            ipcCalls.push(`open:${req.document_session_id}`);
            return makeDescriptor({
              document_session_id: req.document_session_id,
              display_name: `${req.document_session_id}.pdf`,
            });
          },
          fetchViewOnlyPayload: async (req) => {
            ipcCalls.push(`fetch:${req.document_session_id}`);
            return buildHelveticaTwoPagePdf(
              `SECRET_${req.document_session_id}`,
              "PAGE 2",
              `MARKER_${req.document_session_id}`,
            );
          },
        },
      );

      await controller.openDocument("doc-A", "sess-1");
      unregisterCapture();
      assert.equal(controller.getActiveDocumentSessionId(), "doc-A");
      assert.ok(docAWorkerBuffers.length > 0, "must capture doc-A worker buffers");

      const pdfCanvas = env.createdCanvases[0];
      const cardEl = controller.getElement();
      const { state: destroyState, release: releaseDocA } = gateActivePdfDestroy(controller);

      // Start openDocument("doc-B") -> suspends inside switch_document awaiting docA.destroy().
      const openBPromise = controller.openDocument("doc-B", "sess-1");
      assert.equal(destroyState.called, true, "doc-A destroy must begin synchronously");
      assert.equal(destroyState.finished, false, "doc-A destroy must still be pending");

      // Concurrent lock_session runs while doc-B is suspended in switch_document teardown.
      await controller.purgeLocalOnly("lock_session");
      assert.equal(controller.getActiveDocumentSessionId(), null);
      assert.equal(cardEl.classList.contains("viewer-card-hidden"), true);
      assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), true);
      assert.equal(pdfCanvas.width, 0);
      assert.equal(pdfCanvas.height, 0);
      assert.equal(env.mockWindow.listenerCount("keydown", true), 0);

      // Now let docA.destroy() finish!
      releaseDocA();
      const openBResult = await openBPromise;

      assert.equal(openBResult, null, "locked-out doc-B open must resolve to null");
      assert.equal(destroyState.finished, true, "doc-A destroy must have completed");
      assert.equal(
        ipcCalls.some((c) => c.endsWith(":doc-B")),
        false,
        `doc-B must make zero IPC calls post-lock, got: ${ipcCalls.join(", ")}`,
      );
      assert.equal(controller.getActiveDocumentSessionId(), null, "activeDescriptor must remain null post-lock");
      assert.equal(controller.pdfDoc, null, "pdfDoc must remain null post-lock");
      assert.equal(cardEl.classList.contains("viewer-card-hidden"), true, "viewer card must stay hidden post-lock");
      assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), true, "PDF canvas must stay hidden post-lock");
      assert.equal(pdfCanvas.width, 0, "PDF canvas width must remain 0 post-lock");
      assert.equal(pdfCanvas.height, 0, "PDF canvas height must remain 0 post-lock");
      assert.equal(env.mockWindow.listenerCount("keydown", true), 0, "DLP guard must remain detached post-lock");
      assert.equal(
        statusNotices.some((m) => m.includes("doc-B")),
        false,
        "doc-B must not emit any status notice post-lock",
      );
      for (const buf of docAWorkerBuffers) {
        if (buf.byteLength > 0) {
          assert.equal(
            new Uint8Array(buf).every((b) => b === 0),
            true,
            "every doc-A worker ArrayBuffer must be 100% zeroized",
          );
        }
      }
    } finally {
      unregisterCapture();
      env.restore();
    }
  }

  // Probe 1E: Doc A open with slow async docA.destroy(); openDocument("doc-B") suspends in
  // "switch_document" purge; concurrent openDocument("doc-C") completes; after docA.destroy()
  // resolves, doc-C MUST remain intact, active, visible, and unclobbered!
  {
    const env = installMockDomEnvironment();
    const docAWorkerBuffers = [];
    const unregisterCapture = registerPdfWorkerBufferObserver((buf) => {
      docAWorkerBuffers.push(buf);
    });
    try {
      const ipcCalls = [];
      const controller = new SecureViewerController(
        {},
        {
          openViewOnlyDescriptor: async (req) => {
            ipcCalls.push(`open:${req.document_session_id}`);
            return makeDescriptor({
              document_session_id: req.document_session_id,
              display_name: `${req.document_session_id}.pdf`,
            });
          },
          fetchViewOnlyPayload: async (req) => {
            ipcCalls.push(`fetch:${req.document_session_id}`);
            return buildHelveticaTwoPagePdf(
              `CONTENT_${req.document_session_id}`,
              "PAGE 2",
              `MARKER_${req.document_session_id}`,
            );
          },
        },
      );

      await controller.openDocument("doc-A", "sess-1");
      unregisterCapture();
      assert.ok(docAWorkerBuffers.length > 0, "must capture doc-A worker buffers");

      const pdfCanvas = env.createdCanvases[0];
      const cardEl = controller.getElement();
      const { state: destroyState, release: releaseDocA } = gateActivePdfDestroy(controller);

      // Start stale openDocument("doc-B") -> suspends awaiting docA.destroy().
      const openBPromise = controller.openDocument("doc-B", "sess-1");
      assert.equal(destroyState.called, true);
      assert.equal(destroyState.finished, false);

      // Newer openDocument("doc-C") runs and completes while doc-B is awaiting docA.destroy().
      const docCDescriptor = await controller.openDocument("doc-C", "sess-1");
      assert.equal(docCDescriptor?.document_session_id, "doc-C");
      assert.equal(controller.getActiveDocumentSessionId(), "doc-C");
      const docCWidth = pdfCanvas.width;
      const docCHeight = pdfCanvas.height;
      assert.ok(docCWidth > 0 && docCHeight > 0, "doc-C must render non-zero PDF canvas");
      assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), false);
      assert.equal(cardEl.classList.contains("viewer-card-hidden"), false);
      assert.equal(env.mockWindow.listenerCount("keydown", true), 1);

      // Now resolve docA.destroy() so older openDocument("doc-B") resumes!
      releaseDocA();
      const openBResult = await openBPromise;

      assert.equal(openBResult, null, "superseded doc-B open must resolve to null");
      assert.equal(destroyState.finished, true);
      assert.equal(
        ipcCalls.some((c) => c.endsWith(":doc-B")),
        false,
        `superseded doc-B must make zero IPC calls, got: ${ipcCalls.join(", ")}`,
      );
      assert.equal(controller.getActiveDocumentSessionId(), "doc-C", "doc-C must remain active and unclobbered");
      assert.equal(cardEl.classList.contains("viewer-card-hidden"), false, "doc-C card must remain visible");
      assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), false, "doc-C PDF canvas must remain visible");
      assert.equal(pdfCanvas.width, docCWidth, "delayed doc-A purge must NOT clear doc-C canvas width");
      assert.equal(pdfCanvas.height, docCHeight, "delayed doc-A purge must NOT clear doc-C canvas height");
      assert.equal(env.mockWindow.listenerCount("keydown", true), 1, "doc-C DLP guard must remain attached");
      for (const buf of docAWorkerBuffers) {
        if (buf.byteLength > 0) {
          assert.equal(
            new Uint8Array(buf).every((b) => b === 0),
            true,
            "every doc-A worker ArrayBuffer must be 100% zeroized",
          );
        }
      }

      await controller.purgeLocalOnly("cleanup");
    } finally {
      unregisterCapture();
      env.restore();
    }
  }

  // Same-tick purgeLocalOnly() + openDocument("doc-D"): unawaited purgeLocalOnly() suspending
  // on slow docA.destroy() MUST NOT clobber a synchronously started openDocument("doc-D").
  {
    const env = installMockDomEnvironment();
    const docAWorkerBuffers = [];
    const unregisterCapture = registerPdfWorkerBufferObserver((buf) => {
      docAWorkerBuffers.push(buf);
    });
    try {
      const controller = new SecureViewerController(
        {},
        {
          openViewOnlyDescriptor: async (req) =>
            makeDescriptor({
              document_session_id: req.document_session_id,
              display_name: `${req.document_session_id}.pdf`,
            }),
          fetchViewOnlyPayload: async (req) =>
            buildHelveticaTwoPagePdf(
              `CONTENT_${req.document_session_id}`,
              "PAGE 2",
              `MARKER_${req.document_session_id}`,
            ),
        },
      );

      await controller.openDocument("doc-A", "sess-1");
      unregisterCapture();
      assert.ok(docAWorkerBuffers.length > 0, "must capture doc-A worker buffers");

      const pdfCanvas = env.createdCanvases[0];
      const cardEl = controller.getElement();
      const { state: destroyState, release: releaseDocA } = gateActivePdfDestroy(controller);

      // Fire purgeLocalOnly() and immediately start openDocument("doc-D") synchronously on the same tick!
      const purgePromise = controller.purgeLocalOnly("same_tick_purge");
      const openDPromise = controller.openDocument("doc-D", "sess-1");

      assert.equal(destroyState.called, true);
      assert.equal(destroyState.finished, false);

      const docDDescriptor = await openDPromise;
      assert.equal(docDDescriptor?.document_session_id, "doc-D");
      const docDWidth = pdfCanvas.width;
      const docDHeight = pdfCanvas.height;
      assert.ok(docDWidth > 0 && docDHeight > 0);
      assert.equal(env.mockWindow.listenerCount("keydown", true), 1);

      // Now let the earlier purgeLocalOnly()'s docA.destroy() finish.
      releaseDocA();
      await purgePromise;

      assert.equal(destroyState.finished, true);
      assert.equal(controller.getActiveDocumentSessionId(), "doc-D", "doc-D must remain active after earlier purge resolves");
      assert.equal(cardEl.classList.contains("viewer-card-hidden"), false, "earlier purge must not hide doc-D card");
      assert.equal(pdfCanvas.classList.contains("viewer-canvas-hidden"), false, "earlier purge must not hide doc-D canvas");
      assert.equal(pdfCanvas.width, docDWidth, "earlier purge must not wipe doc-D canvas width");
      assert.equal(pdfCanvas.height, docDHeight, "earlier purge must not wipe doc-D canvas height");
      assert.equal(env.mockWindow.listenerCount("keydown", true), 1, "earlier purge must not detach doc-D DLP guard");
      for (const buf of docAWorkerBuffers) {
        if (buf.byteLength > 0) {
          assert.equal(
            new Uint8Array(buf).every((b) => b === 0),
            true,
            "every doc-A worker ArrayBuffer must be 100% zeroized",
          );
        }
      }

      await controller.purgeLocalOnly("cleanup");
    } finally {
      unregisterCapture();
      env.restore();
    }
  }
});

test("[HIGH-2] SecureViewerController replaces permanently-lost WebGL2 <canvas> on purge and before Canvas2D fallback", async () => {
  // First 3 image canvases succeed WebGL2; the 4th simulates shader compile failure AFTER acquiring WebGL2.
  let imageCanvasSpawnCount = 0;
  const env = installMockDomEnvironment({
    canvasOptions(totalCanvasIndex) {
      // Index 0 = pdfCanvasEl, Index 1 = initial imageCanvasEl
      if (totalCanvasIndex >= 1) {
        imageCanvasSpawnCount += 1;
        // Make the 3rd image canvas (after 2nd purge) fail WebGL2 shader compilation
        return { failShaderCompile: imageCanvasSpawnCount === 3 };
      }
      return {};
    },
  });

  try {
    const errors = [];
    const closedResults = [];
    const controller = new SecureViewerController(
      {
        onError: (e) => errors.push(e),
        onDocumentClosed: (r) => closedResults.push(r),
      },
      {
        openViewOnlyDescriptor: async (req) =>
          makeDescriptor({
            document_session_id: req.document_session_id,
            display_name: `${req.document_session_id}.png`,
            virtual_path: `/Img/${req.document_session_id}.png`,
            mime_type: "image/png",
            format: "png",
            renderer_kind: "webgl_canvas",
          }),
        fetchViewOnlyPayload: async () => new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        closeViewOnlyDocument: async () => {
          throw new Error("session already closed in Rust");
        },
      },
    );

    const stageEl = controller.getViewportElement();

    // 1. Open first image -> renders via WebGL2 on first imageCanvasEl
    const firstCanvas = stageEl.children[2];
    await controller.openDocument("img-1", "sess-1");
    assert.equal(firstCanvas.boundContextType, "webgl2");
    assert.ok(firstCanvas.glCalls.includes("drawArrays"));

    // 2. Close (even when Rust IPC returns error) -> triggers loseContext() on firstCanvas,
    //    swaps in a fresh canvas, reports error via onError, and still calls onDocumentClosed(null).
    await controller.closeActiveDocument({ notifyRust: true, reason: "user_close" });
    assert.equal(firstCanvas.webglLost, true, "first canvas WebGL2 context must be lost on purge");
    assert.equal(errors.length, 1);
    assert.deepEqual(closedResults, [null]);

    const secondCanvas = stageEl.children[2];
    assert.notEqual(secondCanvas, firstCanvas, "purgeLocalOnly must replace lost WebGL2 <canvas>");

    // 3. Open second image -> renders cleanly via WebGL2 on fresh secondCanvas!
    await controller.openDocument("img-2", "sess-1");
    assert.equal(secondCanvas.boundContextType, "webgl2");
    assert.equal(secondCanvas.webglLost, false);
    assert.ok(secondCanvas.glCalls.includes("drawArrays"));
    assert.equal(secondCanvas.classList.contains("viewer-canvas-hidden"), false);

    // 4. Purge again -> thirdCanvas will fail WebGL2 shader compile after acquiring "webgl2" context!
    await controller.purgeLocalOnly("switch_to_fallback_test");
    const failingWebGlCanvas = stageEl.children[2];
    assert.equal(failingWebGlCanvas.failShaderCompile, true);

    // Open third image -> WebGL2 shader compile fails, controller swaps in a fresh untainted
    // 4th canvas, acquires "2d" context cleanly, and draws via Canvas2D fallback!
    await controller.openDocument("img-3", "sess-1");
    const fallbackCanvas = stageEl.children[2];
    assert.notEqual(
      fallbackCanvas,
      failingWebGlCanvas,
      "WebGL2 shader failure must replace tainted WebGL2 <canvas> before Canvas2D fallback",
    );
    assert.equal(failingWebGlCanvas.webglLost, true, "abandoned WebGL2 context must be lost");
    assert.equal(fallbackCanvas.boundContextType, "2d");
    assert.equal(fallbackCanvas.classList.contains("viewer-canvas-hidden"), false);
    assert.ok(
      fallbackCanvas.drawOps.includes("drawImage"),
      "Canvas2D fallback must draw image onto the fresh untainted <canvas>",
    );
  } finally {
    env.restore();
  }
});

test("isSupportedViewOnlyDocument enforces exact extension-to-MIME pairing and rejects dotfiles", () => {
  assert.equal(isSupportedViewOnlyDocument("/Vault/report.pdf", "application/pdf"), true);
  assert.equal(isSupportedViewOnlyDocument("/Vault/photo.JPG", "image/jpeg; charset=binary"), true);
  assert.equal(isSupportedViewOnlyDocument("/Vault/diagram.png", "image/png"), true);
  assert.equal(isSupportedViewOnlyDocument("/Vault/banner.webp", "image/webp"), true);

  // Mismatched extension vs MIME must be rejected
  assert.equal(isSupportedViewOnlyDocument("/Vault/report.pdf", "image/png"), false);
  assert.equal(isSupportedViewOnlyDocument("/Vault/diagram.png", "application/pdf"), false);
  // Empty-stem dotfiles must be rejected
  assert.equal(isSupportedViewOnlyDocument(".pdf", "application/pdf"), false);
  assert.equal(isSupportedViewOnlyDocument("/Vault/.png", "image/png"), false);
});

test("built UI bundle and TypeScript sources comply strictly with Veil CSP (zero CDN, zero createObjectURL, zero inline styles, zero Date.now in watermark, bundled offline Standard-14 fonts, @media print present)", () => {
  const srcDir = path.join(UI_ROOT, "src");
  for (const name of [
    "ipc.ts",
    "desktopSecurityGuards.ts",
    "viewerIpc.ts",
    "viewerDlp.ts",
    "viewerPanel.ts",
    "pdfStandardFontsData.ts",
    "watermarkIpc.ts",
    "watermarkOverlay.ts",
    "editorIpc.ts",
    "editorViewport.ts",
    "main.ts",
  ]) {
    const content = fs.readFileSync(path.join(srcDir, name), "utf8");
    const codeOnly = content
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    assert.equal(codeOnly.includes("createObjectURL"), false, `${name} must never call URL.createObjectURL`);
    assert.equal(codeOnly.includes("blob:"), false, `${name} must never construct blob: URLs`);
    assert.equal(/\bnew\s+Function\b|\beval\s*\(/.test(codeOnly), false, `${name} must never invoke eval or new Function`);
    assert.equal(/https?:\/\//i.test(codeOnly), false, `${name} must never embed external http(s) URLs`);
    assert.equal(
      codeOnly.includes('setAttribute("style"') ||
        codeOnly.includes('createElement("style"') ||
        /\.style\s*\./.test(codeOnly),
      false,
      `${name} must never inject inline style attributes, .style mutations, or <style> tags`,
    );
    if (
      name === "watermarkIpc.ts" ||
      name === "watermarkOverlay.ts" ||
      name === "editorViewport.ts" ||
      name === "desktopSecurityGuards.ts"
    ) {
      assert.equal(
        /\bDate\.now\s*\(/.test(codeOnly),
        false,
        `${name} must never read local wall-clock Date.now()`,
      );
    }
  }

  const distDir = path.join(UI_ROOT, "dist");
  assert.equal(fs.existsSync(path.join(distDir, "index.html")), true, "dist/index.html must exist");

  const indexHtml = fs.readFileSync(path.join(distDir, "index.html"), "utf8");
  assert.equal(/https?:\/\//i.test(indexHtml), false, "dist/index.html must contain zero external URLs");
  assert.equal(/<style\b/i.test(indexHtml), false, "dist/index.html must contain zero inline <style> tags");

  const assetsDir = path.join(distDir, "assets");
  const assetFiles = fs.readdirSync(assetsDir);
  const cssFile = assetFiles.find((f) => f.endsWith(".css"));
  const jsFile = assetFiles.find((f) => f.endsWith(".js"));
  assert.ok(cssFile, "built CSS bundle must exist");
  assert.ok(jsFile, "built JS bundle must exist");

  const cssBundle = fs.readFileSync(path.join(assetsDir, cssFile), "utf8");
  assert.ok(cssBundle.includes("@media print"), "CSS bundle must include @media print blanking");
  assert.ok(cssBundle.includes(".viewer-stage"), "CSS bundle must include .viewer-stage styles");
  assert.ok(
    cssBundle.includes(".viewer-stage-frame"),
    "CSS bundle must include .viewer-stage-frame non-scrolling watermark host styles",
  );
  assert.ok(
    cssBundle.includes(".veil-watermark-layer"),
    "CSS bundle must include .veil-watermark-layer styles",
  );

  const jsBundle = fs.readFileSync(path.join(assetsDir, jsFile), "utf8");
  assert.equal(
    /cdnjs\.cloudflare\.com|unpkg\.com|cdn\.jsdelivr\.net/i.test(jsBundle),
    false,
    "JS bundle must contain zero external CDN URLs",
  );
  assert.ok(jsBundle.includes("pdfjsWorker"), "JS bundle must wire offline globalThis.pdfjsWorker");
  assert.ok(
    jsBundle.includes("LiberationSans-Regular.ttf") && jsBundle.includes("FoxitSerif.pfb"),
    "JS bundle must inline offline PDF Standard-14 font assets",
  );
});

test("[#44 + #40/#41] SecureViewerController view-only viewport hosts dynamic watermark overlay with zero exposure window, zero false-positive lockouts across PDF page/zoom/pan and WebGL2 fallback, and fail-closed tamper defense", async () => {
  const env = installMockDomEnvironment({
    canvasOptions: (idx) => (idx === 5 ? { failShaderCompile: true } : {}),
  });

  try {
    const spec = {
      document_session_id: "doc-wm-1",
      workspace_id: "ws-1",
      resource_id: "res-1",
      claim_id: "claim-1",
      access_mode: "view_only",
      watermark_required: true,
      watermark_label: "CONFIDENTIAL · BOARD",
      user_id: "usr-42",
      username: "alice@example.com",
      session_id: "sess-1",
      client_ip: "203.0.113.42",
      server_time_utc: "2026-12-05T00:00:00Z",
      server_time_utc_ms: Date.parse("2026-12-05T00:00:00Z"),
      opened_at: "2026-12-05T00:00:00Z",
      claim_expires_at: "2026-12-05T01:00:00Z",
      server_verified: true,
    };

    const events = [];
    let wmController = null;
    const failClosedReasons = [];

    const pdfBytes = buildHelveticaTwoPagePdf(
      "Page One Confidential",
      "Page Two Confidential",
    );

    const viewer = new SecureViewerController(
      {
        onViewportOpen(docId) {
          events.push(`viewport_open:${docId}`);
          wmController?.destroy();
          wmController = attachWatermarkOverlay(
            viewer.getWatermarkHostElement(),
            spec,
            {
              onFailClosed(reason) {
                failClosedReasons.push(reason);
              },
            },
          );
        },
        onViewportPurged() {
          events.push("viewport_purged");
          wmController?.destroy();
          wmController = null;
        },
      },
      {
        openViewOnlyDescriptor: async (req) => {
          events.push(`ipc_descriptor:${req.document_session_id}`);
          // Watermark MUST already be mounted before IPC even completes (zero exposure window).
          const hostEl = viewer.getWatermarkHostElement();
          assert.ok(
            hostEl.lastElementChild?.classList.contains("veil-watermark-layer"),
            "watermark layer must already cover view-only host before descriptor/payload IPC",
          );
          if (req.document_session_id === "doc-wm-img") {
            return makeDescriptor({
              document_session_id: "doc-wm-img",
              display_name: "photo.png",
              virtual_path: "/Vault/photo.png",
              mime_type: "image/png",
              format: "png",
              renderer_kind: "webgl_canvas",
              watermark_required: true,
            });
          }
          return makeDescriptor({
            document_session_id: req.document_session_id,
            watermark_required: true,
          });
        },
        fetchViewOnlyPayload: async (req) => {
          events.push(`ipc_payload:${req.document_session_id}`);
          if (req.document_session_id === "doc-wm-img") {
            return new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
          }
          return new Uint8Array(pdfBytes);
        },
        closeViewOnlyDocument: async (req) => ({
          document_session_id: req.document_session_id,
          closed: true,
          purged_targets: 2,
          remaining_open_sessions: 0,
        }),
      },
    );

    // 1. Open multi-page PDF -> watermark attaches before payload fetch & stays intact
    await viewer.openDocument("doc-wm-1", "sess-1");
    assert.equal(events[0], "viewport_open:doc-wm-1");
    assert.equal(events[1], "ipc_descriptor:doc-wm-1");
    assert.equal(events[2], "ipc_payload:doc-wm-1");
    assert.ok(wmController);
    assert.equal(wmController.isFailClosed(), false);
    assert.equal(wmController.verifyIntegrity(), true);

    const hostEl = viewer.getWatermarkHostElement();
    const stageEl = viewer.getViewportElement();
    assert.equal(stageEl.parentElement, hostEl);
    assert.ok(
      hostEl.lastElementChild.classList.contains("veil-watermark-layer"),
      "watermark layer must stay lastElementChild of viewer-stage-frame",
    );

    // 2. Exercise PDF page navigation, zoom, reset, and pointer pan -> ZERO false-positive tamper lockouts!
    await viewer.goToPage(2);
    viewer.adjustZoom(0.5);
    viewer.adjustZoom(-0.25);
    stageEl.dispatch(
      "pointerdown",
      makeEvent({ button: 0, clientX: 100, clientY: 100, pointerId: 1 }),
      false,
    );
    stageEl.dispatch(
      "pointermove",
      makeEvent({ clientX: 60, clientY: 40, pointerId: 1 }),
      false,
    );
    stageEl.dispatch("pointerup", makeEvent({ pointerId: 1 }), false);
    viewer.resetViewport();
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(wmController.isFailClosed(), false, "PDF page/zoom/pan must not trigger false-positive lockout");
    assert.equal(wmController.verifyIntegrity(), true);
    assert.equal(failClosedReasons.length, 0);

    // 3. Switch to image document -> triggers purgeLocalResources + image canvas render -> ZERO false-positive lockout
    await viewer.openDocument("doc-wm-img", "sess-1");
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(wmController);
    assert.equal(wmController.isFailClosed(), false, "switching to image document must preserve active watermark");
    assert.equal(wmController.verifyIntegrity(), true);

    // 4. Simulate persistent tamper against the view-only watermark layer -> fail-closed lockdown engages!
    for (let i = 0; i < 3; i += 1) {
      const layer = hostEl.lastElementChild;
      if (layer && layer.classList.contains("veil-watermark-layer")) {
        hostEl.removeChild(layer);
      }
      await new Promise((r) => setTimeout(r, 0));
    }
    assert.equal(wmController.isFailClosed(), true, "repeated watermark removal must lock view-only host fail-closed");
    assert.equal(hostEl.classList.contains("veil-watermark-tamper-locked"), true);
    assert.ok(
      hostEl.lastElementChild.classList.contains("veil-watermark-fail-closed-banner"),
      "fail-closed banner must cover view-only host",
    );
    assert.equal(failClosedReasons.length, 1);

    // 5. Close/purge detaches watermark cleanly with zero leftover layer/banner/classes
    await viewer.closeActiveDocument({ notifyRust: true, reason: "user_close" });
    assert.equal(wmController, null);
    assert.equal(hostEl.classList.contains("veil-watermark-host"), false);
    assert.equal(hostEl.classList.contains("veil-watermark-tamper-locked"), false);
    assert.equal(hostEl.children.length, 1, "only .viewer-stage should remain inside .viewer-stage-frame after purge");

    // 6. Verify attachFailClosedGuard blocks view-only viewport fail-closed while pending spec
    const pendingGuard = attachFailClosedGuard(
      hostEl,
      "Policy mandates server-verified watermark before display.",
      "Verifying Server Watermark Specification…",
    );
    assert.equal(pendingGuard.isFailClosed(), true);
    assert.equal(hostEl.classList.contains("veil-watermark-tamper-locked"), true);
    assert.ok(hostEl.lastElementChild.classList.contains("veil-watermark-fail-closed-banner"));
    // Attempting to strip tamper-locked class is immediately healed by MutationObserver
    hostEl.classList.remove("veil-watermark-tamper-locked");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(
      hostEl.classList.contains("veil-watermark-tamper-locked"),
      true,
      "fail-closed guard on view-only viewport must self-heal against class removal",
    );
    pendingGuard.destroy();
    assert.equal(env.createdStyleTags.length, 0, "zero <style> tags may be created");
  } finally {
    env.restore();
  }
});

function findElementsByTag(root, tagName) {
  const target = tagName.toUpperCase();
  const out = [];
  const visit = (node) => {
    if (!node) return;
    if (node.tagName === target) {
      out.push(node);
    }
    for (const child of node.children ?? []) {
      visit(child);
    }
  };
  visit(root);
  return out;
}

function makeEditableBuffer(overrides = {}) {
  return {
    document_session_id: "doc-edit-1",
    workspace_id: "ws-1",
    resource_id: "res-edit-1",
    original_filename: "notes.txt",
    virtual_path: "/Vault/notes.txt",
    format: "txt",
    revision: 1,
    dirty: false,
    plaintext_bytes: 28,
    plaintext_sha256: "b".repeat(64),
    opened_at: "2026-12-05T00:00:00Z",
    modified_at: "2026-12-05T00:00:00Z",
    runtime: {
      backend_kind: "simulated",
      health: "healthy",
      bound_endpoint: "127.0.0.1:49200",
      external_network_disabled: true,
      disk_persistence_disabled: true,
      restart_count: 0,
      max_restarts: 3,
      active_editor_sessions: 1,
      detail: "Healthy",
    },
    content: {
      format: "txt",
      text: "Top Secret Editable Draft 42",
    },
    ...overrides,
  };
}

function makeEditableWatermarkSpec(overrides = {}) {
  return {
    document_session_id: "doc-edit-1",
    workspace_id: "ws-1",
    resource_id: "res-edit-1",
    claim_id: "claim-edit-1",
    access_mode: "editable",
    watermark_required: true,
    watermark_label: "CONFIDENTIAL-EDIT",
    user_id: "user-edit-1",
    username: "alice@example.com",
    session_id: "sess-edit-1",
    client_ip: "203.0.113.77",
    observed_client_ip: "203.0.113.77",
    server_time_utc: "2026-12-05T00:00:00Z",
    server_time_utc_ms: Date.parse("2026-12-05T00:00:00Z"),
    opened_at: "2026-12-05T00:00:00Z",
    claim_expires_at: "2026-12-05T01:00:00Z",
    server_verified: true,
    ...overrides,
  };
}

test("[#44 + #36] Editable viewport attaches dynamic watermark over .editor-viewport-surface with unblocked controls, clean re-render teardown, and deterministic purge", async () => {
  const env = installMockDomEnvironment();
  try {
    wipeEditorViewportForPurge("test_init");
    const callOrder = [];
    const spec = makeEditableWatermarkSpec();
    const buffer = makeEditableBuffer();
    const root = document.createElement("div");

    let renderCount = 0;
    const renderAll = () => {
      renderCount += 1;
      root.replaceChildren();
      const card = renderEditorViewportCard(false, renderAll);
      root.appendChild(card);
      mountEditorViewportWatermark();
    };

    await openInEmbeddedEditor("doc-edit-1", "sess-edit-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async (req) => {
          callOrder.push(`watermark:${req.document_session_id}`);
          return spec;
        },
        editorOpenSession: async (req) => {
          callOrder.push(`editor_open:${req.document_session_id}`);
          return buffer;
        },
      },
    });

    assert.deepEqual(callOrder, ["watermark:doc-edit-1", "editor_open:doc-edit-1"]);
    assert.ok(renderCount >= 2);
    assert.equal(getActiveEditorDocumentId(), "doc-edit-1");

    const surface = getActiveEditorSurfaceElement();
    assert.ok(surface, "editor viewport surface must be mounted");
    assert.equal(surface.getAttribute("data-editor-viewport-surface"), "true");
    assert.ok(
      surface.lastElementChild?.classList.contains("veil-watermark-layer"),
      "watermark layer must cover .editor-viewport-surface as lastElementChild",
    );

    const controller = getActiveEditorWatermarkController();
    assert.ok(controller, "WatermarkController must be active on editable surface");
    assert.equal(controller.isFailClosed(), false);
    assert.equal(controller.verifyIntegrity(), true);

    const canvas = surface.lastElementChild.firstElementChild;
    assert.equal(canvas.tagName, "CANVAS");
    assert.ok(
      canvas.drawOps.some((op) => op.includes("alice@example.com") && op.includes("203.0.113.77")),
      "editable viewport watermark canvas must draw verified identity and client IP",
    );

    // Editable controls remain present and unblocked for typing.
    const textareas = findElementsByTag(surface, "textarea");
    assert.equal(textareas.length, 1);
    assert.equal(textareas[0].value, "Top Secret Editable Draft 42");
    assert.equal(textareas[0].disabled, false);

    // Re-rendering must deterministically destroy the prior WatermarkController without leaks.
    assert.equal(activeMutationObservers.size, 1);
    assert.equal(env.activeIntervals.size, 1);
    renderAll();
    renderAll();
    assert.equal(activeMutationObservers.size, 1, "no orphaned MutationObservers across re-renders");
    assert.equal(env.activeIntervals.size, 1, "no orphaned intervals across re-renders");

    const liveTextareaBeforePurge = findElementsByTag(
      getActiveEditorSurfaceElement(),
      "textarea",
    )[0];
    assert.equal(liveTextareaBeforePurge.value, "Top Secret Editable Draft 42");

    // Purge/lock tears down watermark controller, zeroes live textarea, and leaks zero observers/intervals.
    wipeEditorViewportForPurge("session_locked");
    assert.equal(liveTextareaBeforePurge.value, "", "live textarea value must be scrubbed on purge");
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getActiveEditorWatermarkController(), null);
    assert.equal(activeMutationObservers.size, 0, "zero MutationObservers after purge");
    assert.equal(env.activeIntervals.size, 0, "zero intervals after purge");
    assert.equal(env.createdStyleTags.length, 0, "zero <style> tags may be created");
  } finally {
    wipeEditorViewportForPurge("test_cleanup");
    env.restore();
  }
});

test("[#44 + #36] Editable viewport enforces fail-closed blocking on watermark IPC error, runtime tamper scrubbing, and purgeGeneration stale promise rejection", async () => {
  const env = installMockDomEnvironment();
  try {
    wipeEditorViewportForPurge("test_init");
    const root = document.createElement("div");

    const renderAll = () => {
      root.replaceChildren();
      const card = renderEditorViewportCard(false, renderAll);
      root.appendChild(card);
      mountEditorViewportWatermark();
    };

    // 1. Watermark IPC failure -> fail-closed BEFORE editorOpenSession is ever invoked!
    let editorOpenCalledOnFailure = false;
    await openInEmbeddedEditor("doc-fail-1", "sess-edit-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => {
          throw new Error("server /v1/auth/me unreachable");
        },
        editorOpenSession: async () => {
          editorOpenCalledOnFailure = true;
          return makeEditableBuffer({ document_session_id: "doc-fail-1" });
        },
      },
    });

    assert.equal(
      editorOpenCalledOnFailure,
      false,
      "plaintext must never be fetched via editor_open_session when watermark verification fails",
    );
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-fail-1");
    const failedSurface = getActiveEditorSurfaceElement();
    assert.ok(failedSurface);
    assert.equal(
      findElementsByTag(failedSurface, "textarea").length,
      0,
      "zero editable plaintext controls may render when fail-closed",
    );
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
    assert.equal(failedSurface.classList.contains("veil-watermark-tamper-locked"), true);
    assert.ok(
      failedSurface.lastElementChild?.classList.contains("veil-watermark-fail-closed-banner"),
    );

    // 2. Runtime tamper during active editing -> scrubs live textarea & strips plaintext DOM immediately!
    const tamperCallbacks = [];
    await openInEmbeddedEditor("doc-edit-2", "sess-edit-1", renderAll, {
      watermarkRequired: true,
      onWatermarkFailClosed: (docId, reason) => {
        tamperCallbacks.push({ docId, reason });
      },
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-edit-2" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-edit-2",
            content: { format: "txt", text: "Sensitive M&A Numbers" },
          }),
      },
    });

    const activeSurface = getActiveEditorSurfaceElement();
    assert.ok(activeSurface);
    const liveTextarea = findElementsByTag(activeSurface, "textarea")[0];
    assert.equal(liveTextarea.value, "Sensitive M&A Numbers");

    // Simulate persistent attacker removal of .veil-watermark-layer 3 times
    for (let i = 0; i < 3; i += 1) {
      const layer = activeSurface.lastElementChild;
      if (layer && layer.classList.contains("veil-watermark-layer")) {
        activeSurface.removeChild(layer);
      }
      await new Promise((r) => setTimeout(r, 0));
    }

    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
    assert.equal(tamperCallbacks.length, 1);
    assert.equal(tamperCallbacks[0].docId, "doc-edit-2");
    assert.equal(liveTextarea.value, "", "live textarea must be scrubbed synchronously on tamper");
    assert.equal(liveTextarea.disabled, true);
    assert.equal(getActiveEditorDocumentId(), null, "activeBuffer must be dropped on tamper");
    assert.equal(getBlockedEditorDocumentId(), "doc-edit-2");
    assert.equal(
      findElementsByTag(activeSurface, "textarea").length,
      0,
      "plaintext DOM nodes must be removed from surface on tamper",
    );
    assert.ok(
      activeSurface.lastElementChild?.classList.contains("veil-watermark-fail-closed-banner"),
    );

    // Subsequent re-render keeps fail-closed lock intact with zero plaintext controls
    renderAll();
    const lockedSurface = getActiveEditorSurfaceElement();
    assert.ok(lockedSurface);
    assert.equal(findElementsByTag(lockedSurface, "textarea").length, 0);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);

    // 3. Stale post-logout/purge watermark promise guarded by purgeGeneration NEVER attaches!
    wipeEditorViewportForPurge("logout");
    assert.equal(activeMutationObservers.size, 0);
    assert.equal(env.activeIntervals.size, 0);

    let resolveStaleSpec;
    let editorOpenCalledAfterPurge = false;
    const staleOpenPromise = openInEmbeddedEditor("doc-stale-3", "sess-edit-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: () =>
          new Promise((resolve) => {
            resolveStaleSpec = resolve;
          }),
        editorOpenSession: async () => {
          editorOpenCalledAfterPurge = true;
          return makeEditableBuffer({ document_session_id: "doc-stale-3" });
        },
      },
    });

    // Lock/logout fires while getDocumentWatermarkSpec is in flight
    wipeEditorViewportForPurge("session_locked");
    resolveStaleSpec(makeEditableWatermarkSpec({ document_session_id: "doc-stale-3" }));
    await staleOpenPromise;

    assert.equal(editorOpenCalledAfterPurge, false);
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), null);
    assert.equal(getActiveEditorWatermarkController(), null);
    assert.equal(activeMutationObservers.size, 0);
    assert.equal(env.activeIntervals.size, 0);
    assert.equal(env.createdStyleTags.length, 0, "zero <style> tags may be created");
  } finally {
    wipeEditorViewportForPurge("test_cleanup");
    env.restore();
  }
});

function findButtonByText(root, label) {
  return findElementsByTag(root, "button").find((btn) => btn.textContent === label) ?? null;
}

test("[#44 + #36] Stale dispatchEdit and handleCloseEditorSession racing openInEmbeddedEditor never bypass watermarks, cross-pair specs, or clobber new document state, and mismatched spec fails closed", async () => {
  const env = installMockDomEnvironment();
  try {
    wipeEditorViewportForPurge("test_init");
    const root = document.createElement("div");

    const renderAll = () => {
      root.replaceChildren();
      const card = renderEditorViewportCard(false, renderAll);
      root.appendChild(card);
      mountEditorViewportWatermark();
    };

    // 1A. Mandatory watermark bypass race:
    // Doc A (watermarkRequired: true) has in-flight dispatchEdit while Doc B (watermarkRequired: false) starts opening.
    let resolveEditA1;
    await openInEmbeddedEditor("doc-race-a", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({
            document_session_id: "doc-race-a",
            watermark_required: true,
            watermark_label: "DOC-A-MANDATORY",
          }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-race-a",
            original_filename: "secret-a.txt",
            content: { format: "txt", text: "Doc A Confidential v1" },
          }),
        editorApplyEdit: () =>
          new Promise((resolve) => {
            resolveEditA1 = resolve;
          }),
      },
    });

    const applyBtnA1 = findButtonByText(root, "Apply Changes");
    assert.ok(applyBtnA1, "Apply Changes button must be mounted for Doc A");
    applyBtnA1.dispatch("click", makeEvent(), false);
    assert.equal(typeof resolveEditA1, "function", "dispatchEdit(doc-race-a) must be in flight");

    let resolveSpecB1;
    const openB1Promise = openInEmbeddedEditor("doc-race-b", "sess-race-1", renderAll, {
      watermarkRequired: false,
      ipc: {
        getDocumentWatermarkSpec: () =>
          new Promise((resolve) => {
            resolveSpecB1 = resolve;
          }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-race-b",
            original_filename: "public-b.txt",
            content: { format: "txt", text: "Doc B Optional Watermark" },
          }),
      },
    });

    assert.equal(getPendingEditorDocumentId(), "doc-race-b");
    assert.equal(getActiveEditorDocumentId(), null);

    // Late-resolving edit from Doc A must be rejected by generation guard (never renders unwatermarked Doc A!)
    resolveEditA1(
      makeEditableBuffer({
        document_session_id: "doc-race-a",
        revision: 2,
        dirty: true,
        content: { format: "txt", text: "Doc A Confidential v2 LEAK" },
      }),
    );
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(
      getActiveEditorDocumentId(),
      null,
      "stale dispatchEdit(doc-race-a) must not hydrate activeBuffer while doc-race-b is opening",
    );
    assert.equal(
      getPendingEditorDocumentId(),
      "doc-race-b",
      "stale dispatchEdit(doc-race-a) must not clobber pendingOpenDocumentId",
    );
    assert.equal(
      findElementsByTag(root, "textarea").length,
      0,
      "zero plaintext textareas may appear while Doc B is pending",
    );

    // Complete Doc B open cleanly
    resolveSpecB1(
      makeEditableWatermarkSpec({
        document_session_id: "doc-race-b",
        watermark_required: false,
        watermark_label: "DOC-B-OPTIONAL",
      }),
    );
    await openB1Promise;
    assert.equal(getActiveEditorDocumentId(), "doc-race-b");
    assert.equal(findElementsByTag(root, "textarea")[0].value, "Doc B Optional Watermark");

    // 1B. Cross-document watermark mismatch race:
    // Doc A has in-flight dispatchEdit; Doc B (watermarkRequired: true) opens and completes FIRST;
    // then Doc A's edit resolves -> must NOT overwrite Doc B's buffer under Doc B's watermark spec!
    let resolveEditA2;
    await openInEmbeddedEditor("doc-race-a", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({
            document_session_id: "doc-race-a",
            watermark_required: true,
            watermark_label: "DOC-A-ONLY",
          }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-race-a",
            content: { format: "txt", text: "Doc A Draft" },
          }),
        editorApplyEdit: () =>
          new Promise((resolve) => {
            resolveEditA2 = resolve;
          }),
      },
    });
    findButtonByText(root, "Apply Changes").dispatch("click", makeEvent(), false);
    assert.equal(typeof resolveEditA2, "function");

    await openInEmbeddedEditor("doc-race-b", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({
            document_session_id: "doc-race-b",
            watermark_required: true,
            watermark_label: "DOC-B-ONLY",
          }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-race-b",
            content: { format: "txt", text: "Doc B Active Content" },
          }),
      },
    });
    assert.equal(getActiveEditorDocumentId(), "doc-race-b");

    resolveEditA2(
      makeEditableBuffer({
        document_session_id: "doc-race-a",
        revision: 2,
        dirty: true,
        content: { format: "txt", text: "Doc A Cross-Spec Contamination" },
      }),
    );
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(
      getActiveEditorDocumentId(),
      "doc-race-b",
      "stale dispatchEdit(doc-race-a) must never replace active doc-race-b buffer",
    );
    assert.equal(findElementsByTag(root, "textarea")[0].value, "Doc B Active Content");
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), false);

    // 1C. syncEditorWatermarkError(docA) must invalidate in-flight dispatchEdit(docA)
    let resolveEditAfterError;
    await openInEmbeddedEditor("doc-err-race", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-err-race" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-err-race",
            content: { format: "txt", text: "Doc Err Initial" },
          }),
        editorApplyEdit: () =>
          new Promise((resolve) => {
            resolveEditAfterError = resolve;
          }),
      },
    });
    findButtonByText(root, "Apply Changes").dispatch("click", makeEvent(), false);
    assert.equal(typeof resolveEditAfterError, "function");

    syncEditorWatermarkError("doc-err-race", "server forced watermark refresh failed");
    renderAll();
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-err-race");
    assert.equal(findElementsByTag(root, "textarea").length, 0);

    resolveEditAfterError(
      makeEditableBuffer({
        document_session_id: "doc-err-race",
        revision: 2,
        dirty: true,
        content: { format: "txt", text: "Rehydrated Plaintext After Error" },
      }),
    );
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(
      getActiveEditorDocumentId(),
      null,
      "in-flight dispatchEdit must never re-hydrate activeBuffer after syncEditorWatermarkError",
    );
    assert.equal(getBlockedEditorDocumentId(), "doc-err-race");
    assert.equal(findElementsByTag(root, "textarea").length, 0);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);

    // 1D. Stale handleCloseEditorSession(docA) racing openInEmbeddedEditor(docB) —
    // neither rejection (editor_close_error) nor resolution may wipe or clobber Doc B!
    let rejectCloseA;
    await openInEmbeddedEditor("doc-close-a", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-close-a" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-close-a",
            content: { format: "txt", text: "Doc Close A" },
          }),
        editorIoCloseDocument: () =>
          new Promise((_, reject) => {
            rejectCloseA = reject;
          }),
      },
    });
    const closeBtnA = findButtonByText(root, "Close Document");
    assert.ok(closeBtnA);
    closeBtnA.dispatch("click", makeEvent(), false);
    assert.equal(typeof rejectCloseA, "function", "handleCloseEditorSession(doc-close-a) must be in flight");

    await openInEmbeddedEditor("doc-close-b", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-close-b" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-close-b",
            content: { format: "txt", text: "Doc Close B Survives" },
          }),
      },
    });
    assert.equal(getActiveEditorDocumentId(), "doc-close-b");

    // Reject stale close on Doc A -> must NOT wipe Doc B or inject error banner!
    rejectCloseA(new Error("simulated close IPC failure on Doc A"));
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(
      getActiveEditorDocumentId(),
      "doc-close-b",
      "stale handleCloseEditorSession rejection must not wipe Doc B",
    );
    const docBTextareas = findElementsByTag(root, "textarea");
    assert.equal(docBTextareas.length, 1);
    assert.equal(docBTextareas[0].value, "Doc Close B Survives");
    assert.equal(docBTextareas[0].disabled, false);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), false);

    // Also test stale handleCloseEditorSession RESOLUTION while Doc C is still opening:
    // must NOT clobber Doc C's busy state or notice!
    let resolveCloseB;
    await openInEmbeddedEditor("doc-close-b2", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-close-b2" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-close-b2",
            content: { format: "txt", text: "Doc Close B2" },
          }),
        editorIoCloseDocument: () =>
          new Promise((resolve) => {
            resolveCloseB = resolve;
          }),
      },
    });
    findButtonByText(root, "Close Document").dispatch("click", makeEvent(), false);
    assert.equal(typeof resolveCloseB, "function");

    let resolveSpecC;
    const openCPromise = openInEmbeddedEditor("doc-close-c", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: () =>
          new Promise((resolve) => {
            resolveSpecC = resolve;
          }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-close-c",
            content: { format: "txt", text: "Doc Close C Intact" },
          }),
      },
    });
    assert.equal(getPendingEditorDocumentId(), "doc-close-c");
    assert.equal(findButtonByText(root, "Refresh Status").disabled, true, "Doc C open must keep viewport busy");

    resolveCloseB({
      document_session_id: "doc-close-b2",
      editor_session_closed: true,
      io_channel_closed: true,
      document_session_closed: true,
      purged_targets: 1,
      remaining_io_channels: 0,
    });
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(
      findButtonByText(root, "Refresh Status").disabled,
      true,
      "stale handleCloseEditorSession finally must not clear busy of newer openInEmbeddedEditor",
    );
    assert.equal(getPendingEditorDocumentId(), "doc-close-c");

    resolveSpecC(makeEditableWatermarkSpec({ document_session_id: "doc-close-c" }));
    await openCPromise;
    assert.equal(getActiveEditorDocumentId(), "doc-close-c");
    assert.equal(findElementsByTag(root, "textarea")[0].value, "Doc Close C Intact");

    // 1E. Direct renderEditorViewportCard + mountEditorViewportWatermark fail-closed check
    // when watermarkSpec.document_session_id !== docId!
    const mutableSpec = makeEditableWatermarkSpec({
      document_session_id: "doc-mismatch-guard",
    });
    await openInEmbeddedEditor("doc-mismatch-guard", "sess-race-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => mutableSpec,
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-mismatch-guard",
            content: { format: "txt", text: "Must Never Render Under Wrong Spec" },
          }),
      },
    });
    assert.equal(getActiveEditorDocumentId(), "doc-mismatch-guard");
    assert.equal(findElementsByTag(root, "textarea").length, 1);

    // Mutate spec's document_session_id to simulate cross-document spec mismatch and re-render
    mutableSpec.document_session_id = "doc-other-session";
    renderAll();

    const mismatchSurface = getActiveEditorSurfaceElement();
    assert.ok(mismatchSurface);
    assert.equal(
      findElementsByTag(mismatchSurface, "textarea").length,
      0,
      "renderEditorViewportCard must fail closed with zero plaintext controls when spec.document_session_id !== docId",
    );
    assert.equal(
      getActiveEditorDocumentId(),
      null,
      "mountEditorViewportWatermark must drop activeBuffer on spec.document_session_id mismatch",
    );
    assert.equal(getBlockedEditorDocumentId(), "doc-mismatch-guard");
    assert.equal(
      getActiveEditorWatermarkController()?.isFailClosed(),
      true,
      "mountEditorViewportWatermark must mount a fail-closed guard on spec.document_session_id mismatch",
    );
    assert.ok(
      mismatchSurface.lastElementChild?.classList.contains("veil-watermark-fail-closed-banner"),
    );
  } finally {
    wipeEditorViewportForPurge("test_cleanup");
    env.restore();
  }
});

test("[#44 + #36] Runtime tamper-lock and watermark error arriving while openInEmbeddedEditor is in flight immediately lock fail-closed and discard late-resolving plaintext", async () => {
  const env = installMockDomEnvironment();
  try {
    wipeEditorViewportForPurge("test_init");
    const root = document.createElement("div");

    const renderAll = () => {
      root.replaceChildren();
      const card = renderEditorViewportCard(false, renderAll);
      root.appendChild(card);
      mountEditorViewportWatermark();
    };

    // 2A. lockEditorViewportFailClosed while awaiting getDocumentWatermarkSpec
    let resolveSpecPending;
    let openSessionCalledAfterTamper = false;
    const tamperReasons = [];
    const openPendingSpecPromise = openInEmbeddedEditor("doc-pending-lock-1", "sess-1", renderAll, {
      watermarkRequired: true,
      onWatermarkFailClosed: (docId, reason) => {
        tamperReasons.push({ docId, reason });
      },
      ipc: {
        getDocumentWatermarkSpec: () =>
          new Promise((resolve) => {
            resolveSpecPending = resolve;
          }),
        editorOpenSession: async () => {
          openSessionCalledAfterTamper = true;
          return makeEditableBuffer({
            document_session_id: "doc-pending-lock-1",
            content: { format: "txt", text: "NEVER EXPOSE 1" },
          });
        },
      },
    });

    assert.equal(getPendingEditorDocumentId(), "doc-pending-lock-1");
    assert.equal(getActiveEditorDocumentId(), null);

    // Card viewport triggers tamper-lock while editor open is awaiting spec
    lockEditorViewportFailClosed(
      "doc-pending-lock-1",
      "Card viewport watermark tampered while editor open was in flight",
    );
    renderAll();

    assert.equal(getPendingEditorDocumentId(), null);
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-lock-1");
    assert.equal(tamperReasons.length, 1);
    assert.equal(tamperReasons[0].docId, "doc-pending-lock-1");
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
    assert.equal(findElementsByTag(root, "textarea").length, 0);

    // Late-resolving spec must be discarded and must never invoke editorOpenSession
    resolveSpecPending(
      makeEditableWatermarkSpec({ document_session_id: "doc-pending-lock-1" }),
    );
    await openPendingSpecPromise;

    assert.equal(
      openSessionCalledAfterTamper,
      false,
      "editorOpenSession must never be invoked after pending open is tamper-locked",
    );
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-lock-1");
    assert.equal(findElementsByTag(root, "textarea").length, 0);

    // 2B. lockEditorViewportFailClosed while awaiting editorOpenSession (spec already resolved)
    let resolveBufferPending;
    const openPendingBufferPromise = openInEmbeddedEditor(
      "doc-pending-lock-2",
      "sess-1",
      renderAll,
      {
        watermarkRequired: true,
        ipc: {
          getDocumentWatermarkSpec: async () =>
            makeEditableWatermarkSpec({ document_session_id: "doc-pending-lock-2" }),
          editorOpenSession: () =>
            new Promise((resolve) => {
              resolveBufferPending = resolve;
            }),
        },
      },
    );

    await new Promise((r) => setTimeout(r, 0));
    assert.equal(typeof resolveBufferPending, "function", "editorOpenSession must be in flight");
    assert.equal(getPendingEditorDocumentId(), "doc-pending-lock-2");

    lockEditorViewportFailClosed(
      "doc-pending-lock-2",
      "Secure viewer tampered while editorOpenSession was in flight",
    );
    renderAll();

    assert.equal(getPendingEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-lock-2");
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
    assert.equal(findElementsByTag(root, "textarea").length, 0);

    // Late-resolving plaintext buffer must be completely discarded
    resolveBufferPending(
      makeEditableBuffer({
        document_session_id: "doc-pending-lock-2",
        content: { format: "txt", text: "TOP SECRET PLAINTEXT MUST NOT RENDER" },
      }),
    );
    await openPendingBufferPromise;

    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-lock-2");
    assert.equal(findElementsByTag(root, "textarea").length, 0);
    renderAll();
    assert.equal(findElementsByTag(root, "textarea").length, 0);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);

    // 2C. syncEditorWatermarkError while awaiting editorOpenSession
    let resolveBufferAfterWmErr;
    const openPendingErrPromise = openInEmbeddedEditor(
      "doc-pending-err-3",
      "sess-1",
      renderAll,
      {
        watermarkRequired: true,
        ipc: {
          getDocumentWatermarkSpec: async () =>
            makeEditableWatermarkSpec({ document_session_id: "doc-pending-err-3" }),
          editorOpenSession: () =>
            new Promise((resolve) => {
              resolveBufferAfterWmErr = resolve;
            }),
        },
      },
    );

    await new Promise((r) => setTimeout(r, 0));
    assert.equal(typeof resolveBufferAfterWmErr, "function");
    assert.equal(getPendingEditorDocumentId(), "doc-pending-err-3");

    syncEditorWatermarkError(
      "doc-pending-err-3",
      "force_refresh watermark verification failed while opening editor",
    );
    renderAll();

    assert.equal(getPendingEditorDocumentId(), null);
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-err-3");
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
    assert.equal(findElementsByTag(root, "textarea").length, 0);

    resolveBufferAfterWmErr(
      makeEditableBuffer({
        document_session_id: "doc-pending-err-3",
        content: { format: "txt", text: "MUST BE DISCARDED ON WATERMARK ERROR" },
      }),
    );
    await openPendingErrPromise;

    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-pending-err-3");
    assert.equal(findElementsByTag(root, "textarea").length, 0);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);
  } finally {
    wipeEditorViewportForPurge("test_cleanup");
    env.restore();
  }
});

test("[#44 + #36] syncEditorWatermarkSpec recovery with activeBuffer === null clears watermarkBlockedDocId without rendering an empty watermarked surface", async () => {
  const env = installMockDomEnvironment();
  try {
    wipeEditorViewportForPurge("test_init");
    const root = document.createElement("div");

    const renderAll = () => {
      root.replaceChildren();
      const card = renderEditorViewportCard(false, renderAll);
      root.appendChild(card);
      mountEditorViewportWatermark();
    };

    // Initial open fails watermark IPC -> enters fail-closed blocked state with activeBuffer === null
    await openInEmbeddedEditor("doc-recover-1", "sess-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => {
          throw new Error("temporary network outage");
        },
        editorOpenSession: async () =>
          makeEditableBuffer({ document_session_id: "doc-recover-1" }),
      },
    });

    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-recover-1");
    assert.ok(getActiveEditorSurfaceElement());
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), true);

    // User clicks "Verify Watermark" and server returns a valid spec while activeBuffer === null
    syncEditorWatermarkSpec(
      "doc-recover-1",
      makeEditableWatermarkSpec({ document_session_id: "doc-recover-1" }),
    );
    renderAll();

    assert.equal(
      getBlockedEditorDocumentId(),
      null,
      "watermarkBlockedDocId must be cleared on recovery while activeBuffer is null",
    );
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(
      getActiveEditorSurfaceElement(),
      null,
      "must not render an empty watermarked .editor-viewport-surface when activeBuffer is null",
    );
    assert.equal(getActiveEditorWatermarkController(), null);
    assert.equal(activeMutationObservers.size, 0, "zero orphaned MutationObservers after recovery");
    assert.equal(env.activeIntervals.size, 0, "zero orphaned intervals after recovery");

    // User can now cleanly click "Open in Editor" without any false tamper-lock carryover
    await openInEmbeddedEditor("doc-recover-1", "sess-1", renderAll, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeEditableWatermarkSpec({ document_session_id: "doc-recover-1" }),
        editorOpenSession: async () =>
          makeEditableBuffer({
            document_session_id: "doc-recover-1",
            content: { format: "txt", text: "Recovered Cleanly" },
          }),
      },
    });

    assert.equal(getActiveEditorDocumentId(), "doc-recover-1");
    assert.equal(getBlockedEditorDocumentId(), null);
    assert.equal(getActiveEditorWatermarkController()?.isFailClosed(), false);
    assert.equal(findElementsByTag(root, "textarea")[0].value, "Recovered Cleanly");
  } finally {
    wipeEditorViewportForPurge("test_cleanup");
    env.restore();
  }
});

test("normalizeViewOnlyPayloadBytes handles ArrayBuffer, Uint8Array, and macOS postMessage byte arrays (zeroing transient array) while rejecting strings/objects", () => {
  const fromU8 = normalizeViewOnlyPayloadBytes(new Uint8Array([0x25, 0x50, 0x44, 0x46]));
  assert.deepEqual(Array.from(fromU8), [0x25, 0x50, 0x44, 0x46]);

  const ab = new Uint8Array([0x89, 0x50, 0x4e, 0x47]).buffer;
  const fromAb = normalizeViewOnlyPayloadBytes(ab);
  assert.deepEqual(Array.from(fromAb), [0x89, 0x50, 0x4e, 0x47]);

  const transientArray = [0x25, 0x50, 0x44, 0x46, 0x2d];
  const fromArr = normalizeViewOnlyPayloadBytes(transientArray);
  assert.deepEqual(Array.from(fromArr), [0x25, 0x50, 0x44, 0x46, 0x2d]);
  assert.deepEqual(
    transientArray,
    [0, 0, 0, 0, 0],
    "transient postMessage byte array must be scrubbed immediately",
  );

  assert.throws(() => normalizeViewOnlyPayloadBytes("JVBERi0xLjQ="), /Security policy violation/);
  assert.throws(() => normalizeViewOnlyPayloadBytes({ bytes: [1, 2] }), /Security policy violation/);
  assert.throws(() => normalizeViewOnlyPayloadBytes([1, 256, 3]), /malformed byte element/);
  assert.throws(() => normalizeViewOnlyPayloadBytes([-1]), /malformed byte element/);
});

test("[Wave 3 HIGH-2] watermark refresh() handles repeated Split View / Focus Mode layout growth without false tamper lockout while still catching real DOM tamper", () => {
  const env = installMockDomEnvironment();
  try {
    const viewport = document.createElement("div");
    let currentWidth = 400;
    let currentHeight = 300;
    Object.defineProperty(viewport, "clientWidth", {
      get: () => currentWidth,
      configurable: true,
    });
    Object.defineProperty(viewport, "clientHeight", {
      get: () => currentHeight,
      configurable: true,
    });
    Object.defineProperty(viewport, "clientLeft", { value: 0, configurable: true });
    Object.defineProperty(viewport, "clientTop", { value: 0, configurable: true });
    viewport.getBoundingClientRect = () => ({
      width: currentWidth,
      height: currentHeight,
      top: 0,
      left: 0,
      right: currentWidth,
      bottom: currentHeight,
    });

    const spec = makeEditableWatermarkSpec({ document_session_id: "doc-split-resize" });
    const failClosedReasons = [];
    const wm = attachWatermarkOverlay(viewport, spec, {
      onFailClosed(reason) {
        failClosedReasons.push(reason);
      },
    });

    const layer = viewport.lastElementChild;
    const canvas = layer.firstElementChild;
    const syncOverlayRect = () => ({
      width: currentWidth,
      height: currentHeight,
      top: 0,
      left: 0,
      right: currentWidth,
      bottom: currentHeight,
    });
    layer.getBoundingClientRect = syncOverlayRect;
    canvas.getBoundingClientRect = syncOverlayRect;

    // Simulate 5 rapid Split View divider drag / Focus Mode growth steps within < 5s
    // (each > 15% larger than the previous canvas backing store before ResizeObserver fires).
    for (const nextWidth of [500, 620, 760, 920, 1100]) {
      currentWidth = nextWidth;
      currentHeight = Math.round(nextWidth * 0.6);
      wm.refresh();
      assert.equal(
        wm.isFailClosed(),
        false,
        `benign layout growth to ${nextWidth}px must NOT trigger tamper lockout`,
      );
      assert.ok(
        canvas.width >= currentWidth,
        `canvas backing store must resize to >= ${currentWidth}px (got ${canvas.width})`,
      );
    }
    assert.equal(failClosedReasons.length, 0);

    // Real DOM tampering (e.g., setting forbidden `hidden` attribute on watermark layer)
    // MUST still trigger fail-closed lockout across repeated tamper strikes.
    for (let i = 0; i < 4 && !wm.isFailClosed(); i += 1) {
      layer.setAttribute("hidden", "");
      wm.refresh();
    }
    assert.equal(
      wm.isFailClosed(),
      true,
      "real DOM tamper must still fail-closed lock the watermark overlay",
    );
    assert.ok(failClosedReasons.length > 0);
    wm.destroy();
  } finally {
    env.restore();
  }
});

test("[Wave 3 HIGH-3] concurrent multi-tab PDF viewers isolate fake-worker ArrayBuffers so closing Tab B zeroes Tab B immediately while Tab A stays intact, and stale observers never zeroize siblings", async () => {
  const env = installMockDomEnvironment();
  ensureOfflinePdfWorkerConfigured();

  const MARKER_A = "VEIL_TAB_A_PDF_SECRET_1111111111";
  const MARKER_B = "VEIL_TAB_B_PDF_SECRET_2222222222";
  const MARKER_C = "VEIL_TAB_C_PDF_SECRET_3333333333";

  const tabABuffers = [];
  const tabBBuffers = [];
  const tabCBuffers = [];

  let activeCaptureTarget = null;
  const unregisterCapture = registerPdfWorkerBufferObserver((buf) => {
    if (activeCaptureTarget) {
      activeCaptureTarget.push(buf);
    }
  });

  const makePdfViewer = (markerByDocId) =>
    new SecureViewerController(
      {},
      {
        openViewOnlyDescriptor: async (req) =>
          makeDescriptor({
            document_session_id: req.document_session_id,
            display_name: `${req.document_session_id}.pdf`,
          }),
        fetchViewOnlyPayload: async (req) =>
          buildHelveticaTwoPagePdf(
            `CONTENT_${req.document_session_id}`,
            "PAGE 2",
            markerByDocId[req.document_session_id],
          ),
      },
    );

  const viewerA = makePdfViewer({ "pdf-tab-a": MARKER_A });
  const viewerB = makePdfViewer({ "pdf-tab-b": MARKER_B });
  const viewerC = makePdfViewer({ "pdf-tab-c": MARKER_C });

  try {
    // 1. Open PDF Tab A
    activeCaptureTarget = tabABuffers;
    const descA = await viewerA.openDocument("pdf-tab-a", "sess-multi-pdf");
    assert.equal(descA?.document_session_id, "pdf-tab-a");
    assert.equal(
      tabABuffers.some((b) => bufferContainsAscii(b, MARKER_A)),
      true,
      "Tab A must have plaintext PDF buffer in its fake worker",
    );

    // 2. While Tab A remains open, open PDF Tab B
    activeCaptureTarget = tabBBuffers;
    const descB = await viewerB.openDocument("pdf-tab-b", "sess-multi-pdf");
    assert.equal(descB?.document_session_id, "pdf-tab-b");
    assert.equal(
      tabBBuffers.some((b) => bufferContainsAscii(b, MARKER_B)),
      true,
      "Tab B must have plaintext PDF buffer in its fake worker",
    );

    // 3. Close ONLY Tab B while Tab A stays open -> Tab B's buffers MUST be 100% zeroized immediately!
    const purgeB = await viewerB.purgeLocalOnly("close_tab_b");
    assert.ok(
      purgeB.zeroizedBytes > 0,
      "closing Tab B must zeroize Tab B's worker buffers immediately (not leaked into Tab A)",
    );
    for (const buf of tabBBuffers) {
      assert.equal(
        new Uint8Array(buf).every((byte) => byte === 0),
        true,
        "every Tab B worker ArrayBuffer must be 100% zeroized while Tab A remains open",
      );
      assert.equal(bufferContainsAscii(buf, MARKER_B), false);
    }

    // 4. Tab A MUST still be intact and NOT zeroized!
    assert.equal(viewerA.getActiveDocumentSessionId(), "pdf-tab-a");
    assert.equal(
      tabABuffers.some((b) => bufferContainsAscii(b, MARKER_A)),
      true,
      "closing Tab B must leave Tab A's live worker buffer intact",
    );

    // 5. Simulate a cancelled/stale load on viewerB alongside a live Tab C open:
    //    viewerB's stale state must NEVER zeroize live Tab C's buffer!
    activeCaptureTarget = tabCBuffers;
    const descC = await viewerC.openDocument("pdf-tab-c", "sess-multi-pdf");
    assert.equal(descC?.document_session_id, "pdf-tab-c");
    assert.equal(
      tabCBuffers.some((b) => bufferContainsAscii(b, MARKER_C)),
      true,
      "Tab C live buffer must remain intact and never be zeroized by stale/closed Tab B",
    );

    await viewerA.purgeLocalOnly("cleanup_a");
    await viewerC.purgeLocalOnly("cleanup_c");
    for (const buf of [...tabABuffers, ...tabCBuffers]) {
      assert.equal(
        new Uint8Array(buf).every((byte) => byte === 0),
        true,
        "all remaining PDF worker buffers must be zeroized on cleanup",
      );
    }
  } finally {
    viewerA.dispose();
    viewerB.dispose();
    viewerC.dispose();
    unregisterCapture();
    env.restore();
  }
});

test("[#150 M4] watermark setInterval heartbeat redraws widened Split View pane before coverage check without false tamper lockout", () => {
  const env = installMockDomEnvironment();
  const capturedIntervals = [];
  const origSetInterval = window.setInterval;
  window.setInterval = (fn, ms) => {
    capturedIntervals.push(fn);
    return origSetInterval(fn, ms);
  };
  try {
    const viewport = document.createElement("div");
    let currentWidth = 360;
    let currentHeight = 280;
    Object.defineProperty(viewport, "clientWidth", {
      get: () => currentWidth,
      configurable: true,
    });
    Object.defineProperty(viewport, "clientHeight", {
      get: () => currentHeight,
      configurable: true,
    });
    Object.defineProperty(viewport, "clientLeft", { value: 0, configurable: true });
    Object.defineProperty(viewport, "clientTop", { value: 0, configurable: true });
    viewport.getBoundingClientRect = () => ({
      width: currentWidth,
      height: currentHeight,
      top: 0,
      left: 0,
      right: currentWidth,
      bottom: currentHeight,
    });

    const spec = makeEditableWatermarkSpec({ document_session_id: "doc-interval-resize" });
    const reasons = [];
    const wm = attachWatermarkOverlay(viewport, spec, {
      onFailClosed: (reason) => reasons.push(reason),
    });
    assert.equal(capturedIntervals.length, 1);

    const layer = viewport.lastElementChild;
    const canvas = layer.firstElementChild;
    const syncRect = () => ({
      width: currentWidth,
      height: currentHeight,
      top: 0,
      left: 0,
      right: currentWidth,
      bottom: currentHeight,
    });
    layer.getBoundingClientRect = syncRect;
    canvas.getBoundingClientRect = syncRect;

    // Widen pane >2x without calling refresh() and fire the 1s interval heartbeat 5 times.
    for (const nextWidth of [640, 960, 1280, 1440, 1600]) {
      currentWidth = nextWidth;
      currentHeight = Math.round(nextWidth * 0.6);
      capturedIntervals[0]();
      assert.equal(
        wm.isFailClosed(),
        false,
        `setInterval heartbeat during Split View widen to ${nextWidth}px must NOT false-positive fail-close`,
      );
      assert.ok(canvas.width >= currentWidth);
    }
    assert.equal(reasons.length, 0);

    // Real DOM tamper MUST still trigger fail-closed via the 1s heartbeat.
    for (let i = 0; i < 4 && !wm.isFailClosed(); i += 1) {
      layer.setAttribute("hidden", "");
      capturedIntervals[0]();
    }
    assert.equal(wm.isFailClosed(), true);
    assert.ok(reasons.length > 0);
    wm.destroy();
  } finally {
    window.setInterval = origSetInterval;
    env.restore();
  }
});

test("[#150 L3] live dual-watermark Split View runtime isolates tamper on Pane A while Pane B remains intact", () => {
  const env = installMockDomEnvironment();
  try {
    const createPane = (docId) => {
      const viewport = document.createElement("div");
      Object.defineProperty(viewport, "clientWidth", { value: 500, configurable: true });
      Object.defineProperty(viewport, "clientHeight", { value: 400, configurable: true });
      Object.defineProperty(viewport, "clientLeft", { value: 0, configurable: true });
      Object.defineProperty(viewport, "clientTop", { value: 0, configurable: true });
      const rect = () => ({ width: 500, height: 400, top: 0, left: 0, right: 500, bottom: 400 });
      viewport.getBoundingClientRect = rect;
      const spec = makeEditableWatermarkSpec({ document_session_id: docId });
      const failReasons = [];
      const wm = attachWatermarkOverlay(viewport, spec, {
        onFailClosed: (reason) => failReasons.push(reason),
      });
      const layer = viewport.lastElementChild;
      const canvas = layer.firstElementChild;
      layer.getBoundingClientRect = rect;
      canvas.getBoundingClientRect = rect;
      return { viewport, layer, canvas, wm, failReasons };
    };

    const paneA = createPane("split-doc-a");
    const paneB = createPane("split-doc-b");
    assert.equal(paneA.wm.isFailClosed(), false);
    assert.equal(paneB.wm.isFailClosed(), false);

    // Tamper ONLY with Pane A's watermark layer until Pane A fail-closes.
    for (let i = 0; i < 4 && !paneA.wm.isFailClosed(); i += 1) {
      paneA.layer.setAttribute("hidden", "");
      paneA.wm.refresh();
    }

    assert.equal(paneA.wm.isFailClosed(), true, "tampered Pane A must fail-close");
    assert.ok(paneA.failReasons.length > 0);
    assert.equal(
      paneB.wm.isFailClosed(),
      false,
      "untouched sibling Split View Pane B must remain open and intact",
    );
    assert.equal(paneB.failReasons.length, 0);
    assert.equal(paneB.wm.verifyIntegrity(), true);

    paneA.wm.destroy();
    paneB.wm.destroy();
  } finally {
    env.restore();
  }
});

test("[BUG 2] SecureViewerController Close invokes onRequestCloseTab synchronously for active and loading docs without waiting on async teardown, and falls back to closeActiveDocument standalone", async () => {
  const env = installMockDomEnvironment();
  ensureOfflinePdfWorkerConfigured();

  // Case A: Active loaded PDF with `onRequestCloseTab` wired and a pending/never-resolving `closeViewOnlyDocument` IPC
  const requestedActive = [];
  let activeIpcCloseCalls = 0;
  let activeClosedCallbacks = 0;
  const activeViewer = new SecureViewerController(
    {
      onRequestCloseTab: (docId) => {
        requestedActive.push(docId);
      },
      onDocumentClosed: () => {
        activeClosedCallbacks += 1;
      },
    },
    {
      openViewOnlyDescriptor: async (req) =>
        makeDescriptor({
          document_session_id: req.document_session_id,
          display_name: "Quarterly.pdf",
        }),
      fetchViewOnlyPayload: async () =>
        buildHelveticaTwoPagePdf("QUARTERLY REPORT", "PAGE 2"),
      closeViewOnlyDocument: async () => {
        activeIpcCloseCalls += 1;
        return new Promise(() => {});
      },
    },
  );

  // Case B: Mid-load PDF (`loadingDocumentSessionId` set, `activeDescriptor === null`) with `onRequestCloseTab` wired
  let resolveLoadingDescriptor = null;
  const requestedLoading = [];
  let loadingIpcCloseCalls = 0;
  const loadingViewer = new SecureViewerController(
    {
      onRequestCloseTab: (docId) => {
        requestedLoading.push(docId);
      },
    },
    {
      openViewOnlyDescriptor: async (req) =>
        new Promise((resolve) => {
          resolveLoadingDescriptor = () =>
            resolve(
              makeDescriptor({
                document_session_id: req.document_session_id,
                display_name: "Loading.pdf",
              }),
            );
        }),
      fetchViewOnlyPayload: async () =>
        buildHelveticaTwoPagePdf("LOADING DOC", "PAGE 2"),
      closeViewOnlyDocument: async () => {
        loadingIpcCloseCalls += 1;
        return { document_session_id: "doc-viewer-loading", closed: true };
      },
    },
  );

  // Case C: Standalone fallback (no `onRequestCloseTab` wired) -> still invokes closeActiveDocument + IPC + onDocumentClosed
  const standaloneIpcCloseArgs = [];
  const standaloneClosedResults = [];
  const standaloneViewer = new SecureViewerController(
    {
      onDocumentClosed: (res) => {
        standaloneClosedResults.push(res);
      },
    },
    {
      openViewOnlyDescriptor: async (req) =>
        makeDescriptor({
          document_session_id: req.document_session_id,
          display_name: "Standalone.pdf",
        }),
      fetchViewOnlyPayload: async () =>
        buildHelveticaTwoPagePdf("STANDALONE DOC", "PAGE 2"),
      closeViewOnlyDocument: async (req) => {
        standaloneIpcCloseArgs.push(req);
        return {
          document_session_id: req.document_session_id,
          closed: true,
        };
      },
    },
  );

  try {
    // --- Verify Case A (active document) ---
    const activeDesc = await activeViewer.openDocument("doc-viewer-active", "sess-bug2");
    assert.equal(activeDesc?.document_session_id, "doc-viewer-active");
    const activeCloseBtn = findElementsByTag(activeViewer.getElement(), "button").find(
      (b) => b.getAttribute("data-viewer-close-btn") === "true",
    );
    assert.ok(activeCloseBtn, "SecureViewerController must tag its toolbar Close button with data-viewer-close-btn='true'");
    assert.equal(activeCloseBtn.textContent, "Close");

    // Click synchronously: onRequestCloseTab MUST fire immediately on the click tick without invoking IPC.
    activeCloseBtn.dispatch("click", makeEvent(), false);
    assert.deepEqual(
      requestedActive,
      ["doc-viewer-active"],
      "clicking Close on an active viewer tab must invoke onRequestCloseTab synchronously",
    );
    assert.equal(
      activeIpcCloseCalls,
      0,
      "clicking Close with onRequestCloseTab wired must NOT directly call closeViewOnlyDocument IPC",
    );
    assert.equal(
      activeClosedCallbacks,
      0,
      "clicking Close with onRequestCloseTab wired must NOT wait on closeActiveDocument -> onDocumentClosed",
    );
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(activeIpcCloseCalls, 0);
    assert.equal(activeClosedCallbacks, 0);

    // --- Verify Case B (loading state: loadingDocumentSessionId set, activeDescriptor === null) ---
    const loadingOpenPromise = loadingViewer.openDocument("doc-viewer-loading", "sess-bug2");
    assert.equal(loadingViewer.getActiveDocumentSessionId(), null);
    assert.equal(loadingViewer.getDisplayedDocumentSessionId(), "doc-viewer-loading");
    const loadingCloseBtn = findElementsByTag(loadingViewer.getElement(), "button").find(
      (b) => b.getAttribute("data-viewer-close-btn") === "true",
    );
    assert.ok(loadingCloseBtn);

    loadingCloseBtn.dispatch("click", makeEvent(), false);
    assert.deepEqual(
      requestedLoading,
      ["doc-viewer-loading"],
      "clicking Close while viewer is still loading must invoke onRequestCloseTab synchronously with loadingDocumentSessionId",
    );
    assert.equal(loadingIpcCloseCalls, 0);

    await loadingViewer.purgeLocalOnly("test_cleanup_loading");
    if (resolveLoadingDescriptor) {
      resolveLoadingDescriptor();
    }
    await loadingOpenPromise;

    // --- Verify Case C (standalone fallback without onRequestCloseTab) ---
    const standaloneDesc = await standaloneViewer.openDocument("doc-viewer-standalone", "sess-bug2");
    assert.equal(standaloneDesc?.document_session_id, "doc-viewer-standalone");
    const standaloneCloseBtn = findElementsByTag(standaloneViewer.getElement(), "button").find(
      (b) => b.getAttribute("data-viewer-close-btn") === "true",
    );
    assert.ok(standaloneCloseBtn);

    standaloneCloseBtn.dispatch("click", makeEvent(), false);
    // Allow async purgeLocalOnly + closeViewOnlyDocument IPC to settle.
    await new Promise((r) => setTimeout(r, 25));

    assert.deepEqual(standaloneIpcCloseArgs, [
      { document_session_id: "doc-viewer-standalone" },
    ]);
    assert.equal(standaloneClosedResults.length, 1);
    assert.equal(standaloneClosedResults[0]?.document_session_id, "doc-viewer-standalone");
    assert.equal(standaloneViewer.getActiveDocumentSessionId(), null);
  } finally {
    await activeViewer.purgeLocalOnly("test_cleanup_active");
    activeViewer.dispose();
    loadingViewer.dispose();
    standaloneViewer.dispose();
    env.restore();
  }
});





