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
import * as pdfjsWorker from "pdfjs-dist/legacy/build/pdf.worker.mjs";

import {
  attachViewerDlpGuards,
  clearCanvas2d,
  clearWebGl2Canvas,
  ViewerMemoryScrubber,
  zeroizeBuffer,
} from "../src/viewerDlp.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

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

  dispatch(type, event, capture = true) {
    const key = `${type}:${Boolean(capture)}`;
    for (const fn of this.listeners.get(key) ?? []) {
      fn(event);
    }
  }
}

function makeEvent(extra = {}) {
  const evt = {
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
  return evt;
}

test("attachViewerDlpGuards blocks save, print, contextmenu, copy/cut, selection, drag-drop, and release devtools", () => {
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

  // Save: Ctrl+S and Cmd+S
  for (const mod of [{ ctrlKey: true, metaKey: false }, { ctrlKey: false, metaKey: true }]) {
    const ev = makeEvent({
      key: "s",
      shiftKey: false,
      altKey: false,
      target: viewerInnerNode,
      ...mod,
    });
    winTarget.dispatch("keydown", ev);
    assert.equal(ev.defaultPrevented, true);
    assert.equal(ev.immediatePropagationStopped, true);
  }

  // Print: Ctrl+P, window.print(), beforeprint
  const printKey = makeEvent({
    key: "p",
    ctrlKey: true,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    target: viewerInnerNode,
  });
  winTarget.dispatch("keydown", printKey);
  assert.equal(printKey.defaultPrevented, true);

  winTarget.print();
  assert.equal(originalPrintCalls, 0, "window.print must be intercepted while DLP guard is active");
  assert.equal(beforePrintCallbacks, 1);

  const beforePrintEv = makeEvent();
  winTarget.dispatch("beforeprint", beforePrintEv);
  assert.equal(beforePrintEv.defaultPrevented, true);
  assert.equal(beforePrintCallbacks, 2);

  // Context menu
  const ctxEv = makeEvent({ target: viewerInnerNode });
  docTarget.dispatch("contextmenu", ctxEv);
  assert.equal(ctxEv.defaultPrevented, true);

  // Copy & Cut inside viewer (and clipboard clearing)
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

  // Ctrl+C blocked inside viewer, but permitted on an unrelated external <input>
  const copyShortcutInside = makeEvent({
    key: "c",
    ctrlKey: true,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    target: viewerInnerNode,
  });
  winTarget.dispatch("keydown", copyShortcutInside);
  assert.equal(copyShortcutInside.defaultPrevented, true);

  const copyShortcutOutside = makeEvent({
    key: "c",
    ctrlKey: true,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    target: outsideInputNode,
  });
  winTarget.dispatch("keydown", copyShortcutOutside);
  assert.equal(copyShortcutOutside.defaultPrevented, false);

  // Selection & Drag-and-Drop
  const selectEv = makeEvent({ target: viewerInnerNode });
  viewerRoot.dispatch("selectstart", selectEv);
  assert.equal(selectEv.defaultPrevented, true);

  for (const dragType of ["dragstart", "dragover", "drop"]) {
    const dragEv = makeEvent({ target: viewerInnerNode });
    docTarget.dispatch(dragType, dragEv);
    assert.equal(dragEv.defaultPrevented, true);
  }

  // DevTools shortcuts in release mode (`devtoolsDisabled: true`)
  const devtoolsKeys = [
    { key: "F12", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false },
    { key: "I", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "J", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "C", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    { key: "i", ctrlKey: false, metaKey: true, shiftKey: false, altKey: true },
    { key: "u", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
  ];
  for (const spec of devtoolsKeys) {
    const ev = makeEvent({ ...spec, target: viewerInnerNode });
    winTarget.dispatch("keydown", ev);
    assert.equal(ev.defaultPrevented, true, `expected ${spec.key} to be blocked`);
  }

  assert.ok(blocked.includes("save"));
  assert.ok(blocked.includes("print"));
  assert.ok(blocked.includes("context_menu"));
  assert.ok(blocked.includes("clipboard_copy"));
  assert.ok(blocked.includes("clipboard_cut"));
  assert.ok(blocked.includes("selection"));
  assert.ok(blocked.includes("drag_drop"));
  assert.ok(blocked.includes("devtools"));
  assert.ok(blocked.includes("view_source"));

  // Detach restores window.print cleanly and stops intercepting
  guard.detach();
  assert.equal(guard.isAttached(), false);
  winTarget.print();
  assert.equal(originalPrintCalls, 1);
});

test("zeroizeBuffer, clearCanvas2d, clearWebGl2Canvas, and ViewerMemoryScrubber wipe all buffers and GPU/canvas state", async () => {
  // 1. Uint8Array zeroization
  const secretBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  const zeroedCount = zeroizeBuffer(secretBytes);
  assert.equal(zeroedCount, 8);
  assert.deepEqual(Array.from(secretBytes), [0, 0, 0, 0, 0, 0, 0, 0]);

  // 2. Detached ArrayBuffer does not throw
  const ab = new ArrayBuffer(16);
  new Uint8Array(ab).fill(0xaa);
  const transferred = structuredClone(ab, { transfer: [ab] });
  assert.equal(zeroizeBuffer(ab), 0);
  assert.equal(zeroizeBuffer(transferred), 16);
  assert.equal(new Uint8Array(transferred).every((b) => b === 0), true);

  // 3. Canvas2D clear sequence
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

  // 4. WebGL2 scrub sequence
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

  // 5. Full ViewerMemoryScrubber orchestration
  const scrubber = new ViewerMemoryScrubber();
  const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  let bitmapClosed = false;
  let taskCanceled = false;
  let pdfDestroyed = false;

  scrubber.trackBuffer(payload);
  scrubber.trackBitmap({ close: () => (bitmapClosed = true) });
  scrubber.trackRenderTask({ cancel: () => (taskCanceled = true) });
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
  assert.equal(report.closedBitmaps, 1);
  assert.equal(report.canceledRenderTasks, 1);
  assert.equal(payload.every((b) => b === 0), true);
  assert.equal(bitmapClosed, true);
  assert.equal(taskCanceled, true);
  assert.equal(pdfDestroyed, true);
  assert.equal(c2d.width, 0);
  assert.equal(c2d.height, 0);
});

test("bundled offline pdfjs-dist parses a multi-page PDF via globalThis.pdfjsWorker with zero Web Worker or blob: URLs", async () => {
  // Confirm Worker is NOT defined in Node runtime, proving zero `new Worker(...)` usage.
  assert.equal(typeof globalThis.Worker, "undefined");

  globalThis.pdfjsWorker = pdfjsWorker;

  const pdfSource = [
    "%PDF-1.4\n",
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    "4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    "trailer\n<< /Root 1 0 R >>\n%%EOF\n",
  ].join("");
  const ipcBytes = new TextEncoder().encode(pdfSource);
  const workerCopy = new Uint8Array(ipcBytes.byteLength);
  workerCopy.set(ipcBytes);
  assert.equal(zeroizeBuffer(ipcBytes), ipcBytes.byteLength);
  assert.equal(ipcBytes.every((b) => b === 0), true);

  const loadingTask = pdfjsLib.getDocument({
    data: workerCopy,
    isEvalSupported: false,
    useSystemFonts: false,
    disableFontFace: true,
  });
  const doc = await loadingTask.promise;
  assert.equal(doc.numPages, 2);

  const page1 = await doc.getPage(1);
  const vp1 = page1.getViewport({ scale: 1.5 });
  assert.equal(Math.round(vp1.width), 918);
  assert.equal(Math.round(vp1.height), 1188);

  const page2 = await doc.getPage(2);
  const vp2 = page2.getViewport({ scale: 1.0 });
  assert.equal(Math.round(vp2.width), 612);
  assert.equal(Math.round(vp2.height), 792);

  await doc.destroy();
  // PDF.js transfers ownership of `workerCopy.buffer` into the fake worker;
  // `zeroizeBuffer` must safely zeroize if still attached or return 0 if detached.
  const remainingZeroed = zeroizeBuffer(workerCopy);
  if (remainingZeroed > 0) {
    assert.equal(workerCopy.every((b) => b === 0), true);
  } else {
    assert.equal(workerCopy.buffer.byteLength, 0);
  }
});

test("built UI bundle and TypeScript sources comply strictly with Veil CSP (zero CDN, zero createObjectURL, zero inline styles, @media print present)", () => {
  // 1. Audit our own TS source files for forbidden exfiltration/CSP-breaking APIs.
  const srcDir = path.join(UI_ROOT, "src");
  for (const name of ["viewerIpc.ts", "viewerDlp.ts", "viewerPanel.ts", "main.ts"]) {
    const content = fs.readFileSync(path.join(srcDir, name), "utf8");
    // Strip block & line comments before checking code tokens.
    const codeOnly = content
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    assert.equal(
      codeOnly.includes("createObjectURL"),
      false,
      `${name} must never call URL.createObjectURL`,
    );
    assert.equal(
      codeOnly.includes("blob:"),
      false,
      `${name} must never construct blob: URLs`,
    );
    assert.equal(
      /\bnew\s+Function\b|\beval\s*\(/.test(codeOnly),
      false,
      `${name} must never invoke eval or new Function`,
    );
    assert.equal(
      /https?:\/\//i.test(codeOnly),
      false,
      `${name} must never embed external http(s) URLs`,
    );
    assert.equal(
      codeOnly.includes('setAttribute("style"') || codeOnly.includes("createElement(\"style\""),
      false,
      `${name} must never inject inline style attributes or <style> tags`,
    );
  }

  // 2. Audit built dist/ artifacts if built (always built in CI & verification).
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

  const jsBundle = fs.readFileSync(path.join(assetsDir, jsFile), "utf8");
  assert.equal(
    /cdnjs\.cloudflare\.com|unpkg\.com|cdn\.jsdelivr\.net/i.test(jsBundle),
    false,
    "JS bundle must contain zero external CDN URLs",
  );
  assert.ok(
    jsBundle.includes("pdfjsWorker"),
    "JS bundle must wire offline globalThis.pdfjsWorker",
  );
});
