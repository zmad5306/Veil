import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyDisplayProtectionPolicySnapshot,
  DesktopWatermarkCoordinator,
  handleSessionPurgedPolicyEvent,
} from "../src/desktopSecurityGuards.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import {
  clampDpr,
  clampEffectiveDpr,
  clampZoom,
  computeEffectiveCanvasMetrics,
  computeFitWidthZoom,
  computeVisibleTileGrid,
  computeWriterPageIndicator,
  cssPxToTwips,
  LOK_KEY_BACKSPACE,
  LOK_KEY_MOD1,
  LOK_KEY_RETURN,
  LOK_KEY_SHIFT,
  mapDomKeyboardEventToLokKey,
  mapDomMouseButtonsToLok,
  rectsIntersectTwips,
  twipRectToViewportDeviceRect,
  twipsToCssPx,
} from "../src/lokCoords.ts";
import {
  detectLokDocumentFormat,
  EVENT_LOK_CELL_ADDRESS,
  EVENT_LOK_CELL_FORMULA,
  EVENT_LOK_CURSOR,
  EVENT_LOK_STATE_CHANGED,
  isBlockedUnoCommandClient,
  isOfficeLokFilename,
  LOK_TILE_BINARY_HEADER_BYTES,
  normalizeLokBinaryTilePayload,
  normalizeLokRgbaBytes,
} from "../src/lokIpc.ts";
import {
  applyLokStateChangedToState,
  createInitialRibbonState,
  hexColorToLokRgbInt,
} from "../src/lokRibbon.ts";
import { LokTileCache } from "../src/lokTileCache.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const DESKTOP_ROOT = path.resolve(UI_ROOT, "..");

// ---------------------------------------------------------------------------
// Minimal Pure-Node DOM + Canvas2D Harness (Zero external test libraries)
// ---------------------------------------------------------------------------

class MockClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  _syncFromString(str) {
    this.set.clear();
    for (const part of String(str ?? "").split(/\s+/)) {
      if (part) this.set.add(part);
    }
  }
  add(...names) {
    for (const n of names) {
      if (n) this.set.add(n);
    }
  }
  remove(...names) {
    for (const n of names) {
      this.set.delete(n);
    }
  }
  contains(name) {
    return this.set.has(name);
  }
  toString() {
    return Array.from(this.set).join(" ");
  }
}

class MockCanvas2DContext {
  constructor(canvas) {
    this.canvas = canvas;
    this.fillStyle = "#000000";
    this.putImageDataCalls = [];
    this.clearRectCalls = [];
    this.fillRectCalls = [];
  }
  putImageData(imgData, dx, dy) {
    this.putImageDataCalls.push({
      width: imgData.width,
      height: imgData.height,
      dx,
      dy,
      firstPixel: [
        imgData.data[0],
        imgData.data[1],
        imgData.data[2],
        imgData.data[3],
      ],
    });
  }
  clearRect(x, y, w, h) {
    this.clearRectCalls.push({ x, y, w, h });
  }
  fillRect(x, y, w, h) {
    this.fillRectCalls.push({ x, y, w, h, fillStyle: this.fillStyle });
  }
  createImageData(w, h) {
    return {
      width: w,
      height: h,
      data: new Uint8ClampedArray(w * h * 4),
    };
  }
}

class MockElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this.classList = new MockClassList(this);
    this._textContent = "";
    this.value = "";
    this.type = "";
    this.disabled = false;
    this.title = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.tabIndex = -1;
    this.min = "";
    this.max = "";
    this.width = 0;
    this.height = 0;
    this.clientWidth = 960;
    this.clientHeight = 640;
    this._ctx2d = null;
  }
  get className() {
    return this.classList.toString();
  }
  set className(val) {
    this.classList._syncFromString(val);
  }
  get textContent() {
    return this._textContent;
  }
  set textContent(val) {
    this._textContent = String(val ?? "");
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    for (const c of this.children) {
      c.parentNode = null;
    }
    this.children = [];
    for (const n of nodes) {
      this.appendChild(n);
    }
  }
  setAttribute(k, v) {
    this.attributes.set(k, String(v));
  }
  getAttribute(k) {
    return this.attributes.get(k) ?? null;
  }
  addEventListener(type, fn, capture = false) {
    const key = `${type}:${capture ? "cap" : "bub"}`;
    const list = this.listeners.get(key) ?? [];
    list.push(fn);
    this.listeners.set(key, list);
  }
  removeEventListener(type, fn, capture = false) {
    const key = `${type}:${capture ? "cap" : "bub"}`;
    const list = this.listeners.get(key) ?? [];
    this.listeners.set(
      key,
      list.filter((f) => f !== fn),
    );
  }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode ?? null;
    }
    return false;
  }
  dispatchEvent(evt) {
    if (!evt.target) {
      evt.target = this;
    }
    // Capture phase from window -> ancestors -> target
    const ancestors = [];
    let cur = this.parentNode;
    while (cur) {
      ancestors.push(cur);
      cur = cur.parentNode;
    }
    ancestors.reverse();

    if (globalThis.window && typeof globalThis.window._dispatchPhase === "function") {
      globalThis.window._dispatchPhase(evt, "cap");
      if (evt._stoppedImmediate || evt._stopped) return;
    }
    for (const anc of ancestors) {
      const capList = anc.listeners.get(`${evt.type}:cap`) ?? [];
      for (const fn of [...capList]) {
        fn(evt);
        if (evt._stoppedImmediate) return;
      }
      if (evt._stopped) return;
    }
    for (const suffix of ["cap", "bub"]) {
      const list = this.listeners.get(`${evt.type}:${suffix}`) ?? [];
      for (const fn of [...list]) {
        fn(evt);
        if (evt._stoppedImmediate) return;
      }
    }
    if (evt._stopped) return;
    for (const anc of ancestors.reverse()) {
      const bubList = anc.listeners.get(`${evt.type}:bub`) ?? [];
      for (const fn of [...bubList]) {
        fn(evt);
        if (evt._stoppedImmediate) return;
      }
      if (evt._stopped) return;
    }
    if (globalThis.window && typeof globalThis.window._dispatchPhase === "function") {
      globalThis.window._dispatchPhase(evt, "bub");
    }
  }
  focus() {
    this._focused = true;
  }
  getBoundingClientRect() {
    return { left: 0, top: 0, width: this.clientWidth, height: this.clientHeight };
  }
  getContext(kind) {
    if (kind === "2d") {
      if (!this._ctx2d) {
        this._ctx2d = new MockCanvas2DContext(this);
      }
      return this._ctx2d;
    }
    return null;
  }
  querySelectorAll(predicate) {
    const out = [];
    const walk = (node) => {
      if (predicate(node)) out.push(node);
      for (const ch of node.children) walk(ch);
    };
    walk(this);
    return out;
  }
}

function installMockDomGlobals() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const windowListeners = new Map();
  let nativePrintCalls = 0;
  const originalPrint = () => {
    nativePrintCalls += 1;
  };

  globalThis.document = {
    createElement: (tag) => new MockElement(tag),
  };
  globalThis.window = {
    devicePixelRatio: 2,
    print: originalPrint,
    _getNativePrintCalls: () => nativePrintCalls,
    _originalPrint: originalPrint,
    _countWindowListeners: () => {
      let total = 0;
      for (const list of windowListeners.values()) {
        total += list.length;
      }
      return total;
    },
    _dispatchPhase(evt, phase) {
      const list = windowListeners.get(`${evt.type}:${phase}`) ?? [];
      for (const fn of [...list]) {
        fn(evt);
        if (evt._stoppedImmediate) return;
      }
    },
    addEventListener(type, fn, capture = false) {
      const key = `${type}:${capture ? "cap" : "bub"}`;
      const list = windowListeners.get(key) ?? [];
      list.push(fn);
      windowListeners.set(key, list);
    },
    removeEventListener(type, fn, capture = false) {
      const key = `${type}:${capture ? "cap" : "bub"}`;
      const list = windowListeners.get(key) ?? [];
      windowListeners.set(
        key,
        list.filter((f) => f !== fn),
      );
    },
    dispatchEvent(evt) {
      for (const suffix of ["cap", "bub"]) {
        const list = windowListeners.get(`${evt.type}:${suffix}`) ?? [];
        for (const fn of [...list]) {
          fn(evt);
          if (evt._stoppedImmediate) return;
        }
      }
    },
  };

  return () => {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  };
}

function makeBinaryTileFrame(width, height, fillByte) {
  const rgbaLen = width * height * 4;
  const buf = new ArrayBuffer(LOK_TILE_BINARY_HEADER_BYTES + rgbaLen);
  const view = new DataView(buf);
  view.setUint32(0, width, true);
  view.setUint32(4, height, true);
  const bytes = new Uint8Array(buf, LOK_TILE_BINARY_HEADER_BYTES);
  bytes.fill(fillByte);
  return buf;
}

function makeSampleOpenResponse(docType, format, overrides = {}) {
  const docId = overrides.docId ?? "doc-lok-001";
  const nowMs = 1_750_000_000_000;
  const expiresIso = new Date(nowMs + 3_600_000).toISOString();
  const parts =
    docType === "spreadsheet"
      ? [
          { index: 0, name: "Sheet1" },
          { index: 1, name: "Sheet2" },
        ]
      : docType === "presentation"
        ? [
            { index: 0, name: "Slide 1" },
            { index: 1, name: "Slide 2" },
          ]
        : [{ index: 0, name: "Page 1" }];

  return {
    document: {
      document_session_id: docId,
      workspace_id: "ws_test_1",
      resource_id: "res_office_1",
      opaque_blob_id: "blob_001",
      key_version: 1,
      cipher_suite: "xchacha20poly1305",
      claim_id: "claim-1",
      server_key_id: "ed25519-k1",
      access_mode: "editable",
      watermark_required: overrides.watermarkRequired ?? true,
      watermark_label: "CONFIDENTIAL",
      original_filename: `sample.${format}`,
      virtual_path: `docs/sample.${format}`,
      mime_hint: "application/octet-stream",
      document_version: 1,
      plaintext_bytes: 2048,
      plaintext_sha256: "abc123",
      created_at: new Date(nowMs - 10_000).toISOString(),
      modified_at: new Date(nowMs - 5_000).toISOString(),
      opened_at: new Date(nowMs).toISOString(),
      claim_expires_at: expiresIso,
    },
    metadata: {
      doc_type: docType,
      width_twips: 12240,
      height_twips: 15840,
      parts,
      active_part: 0,
    },
    format,
    channel_id: "chan-001",
    watermark_spec: {
      document_session_id: docId,
      workspace_id: "ws_test_1",
      resource_id: "res_office_1",
      claim_id: "claim-1",
      access_mode: "editable",
      watermark_required: overrides.watermarkRequired ?? true,
      watermark_label: "CONFIDENTIAL",
      user_id: "user-1",
      username: "alice@example.com",
      session_id: "sess-1",
      client_ip: "10.0.0.1",
      server_time_utc: new Date(nowMs).toISOString(),
      server_time_utc_ms: nowMs,
      opened_at: new Date(nowMs).toISOString(),
      claim_expires_at: expiresIso,
      server_verified: overrides.serverVerified ?? true,
    },
    sandbox_tier: "linux_namespaces",
    purged_previous_sessions: 0,
  };
}

function createEventBusIpcMock(overrides = {}) {
  const handlers = {
    invalidateTiles: [],
    cursor: [],
    selection: [],
    stateChanged: [],
    cellFormula: [],
    cellAddress: [],
    documentSizeChanged: [],
    partsChanged: [],
  };
  let unlistenCount = 0;
  const register = (key) => async (fn) => {
    handlers[key].push(fn);
    return () => {
      unlistenCount += 1;
      handlers[key] = handlers[key].filter((h) => h !== fn);
    };
  };

  const calls = {
    renderTile: [],
    renderPartPreview: [],
    postKey: [],
    postMouse: [],
    postUno: [],
    setPart: [],
    setCellFormula: [],
    setClientZoom: [],
    saveDocument: [],
    closeDocument: [],
  };

  const ipc = {
    lokRuntimeStatus: async () => ({
      available: true,
      discovery_source: "system_path",
      display_path: "/usr/lib/libreoffice/program",
      worker_binary_available: true,
      sandbox_tier: "linux_namespaces",
      sandbox_compliant: true,
      supported_formats: ["docx", "xlsx", "pptx"],
      fallback_available: true,
      detail: "Ready",
    }),
    lokRenderTile: async (req) => {
      calls.renderTile.push(req);
      const rgba = new Uint8ClampedArray(
        req.canvas_width_px * req.canvas_height_px * 4,
      );
      rgba.fill(0x7a);
      return {
        width: req.canvas_width_px,
        height: req.canvas_height_px,
        rgba,
      };
    },
    lokRenderPartPreview: async (req) => {
      calls.renderPartPreview.push(req);
      const w = Math.min(80, req.max_width_px);
      const h = Math.min(45, req.max_height_px);
      const rgba = new Uint8ClampedArray(w * h * 4);
      rgba.fill((req.part + 1) * 40);
      return { width: w, height: h, rgba };
    },
    lokPostKey: async (req) => {
      calls.postKey.push(req);
      return { ok: true, events_emitted: 0 };
    },
    lokPostMouse: async (req) => {
      calls.postMouse.push(req);
      return { ok: true, events_emitted: 0 };
    },
    lokPostUnoCommand: async (req) => {
      calls.postUno.push(req);
      return { ok: true, events_emitted: 0 };
    },
    lokSetPart: async (req) => {
      calls.setPart.push(req);
      return {
        doc_type: overrides.docType ?? "presentation",
        width_twips: 12240,
        height_twips: 15840,
        parts: overrides.parts ?? [
          { index: 0, name: "Slide 1" },
          { index: 1, name: "Slide 2" },
        ],
        active_part: req.part,
      };
    },
    lokSetCellFormula: async (req) => {
      calls.setCellFormula.push(req);
      return { ok: true, events_emitted: 1 };
    },
    lokSetClientZoom: async (req) => {
      calls.setClientZoom.push(req);
      return { ok: true, events_emitted: 0 };
    },
    lokSaveDocument: async (req) => {
      calls.saveDocument.push(req);
      return {
        document_session_id: req.document_session_id,
        workspace_id: "ws_test_1",
        resource_id: "res_office_1",
        previous_opaque_blob_id: "blob_001",
        opaque_blob_id: req.rotate_key ? "blob_002" : "blob_001",
        blob_version: "v2",
        previous_key_version: 1,
        key_version: req.rotate_key ? 2 : 1,
        rotated: Boolean(req.rotate_key),
        nonce_refreshed: true,
        cipher_suite: "xchacha20poly1305",
        document_version: 2,
        plaintext_bytes: 2048,
        ciphertext_bytes: 2200,
        plaintext_sha256: "def456",
        modified_at: new Date().toISOString(),
        revoked_previous_envelopes: req.rotate_key ? 1 : 0,
        stored_new_envelopes: req.rotate_key ? 1 : 0,
        closed_after_save: false,
        purged_targets: 4,
      };
    },
    lokCloseDocument: async (req) => {
      calls.closeDocument.push(req);
      return {
        document_session_id: req.document_session_id,
        editor_session_closed: true,
        io_channel_closed: true,
        document_session_closed: true,
        purged_targets: 5,
        remaining_io_channels: 0,
      };
    },
    listenInvalidateTiles: register("invalidateTiles"),
    listenCursor: register("cursor"),
    listenSelection: register("selection"),
    listenStateChanged: register("stateChanged"),
    listenCellFormula: register("cellFormula"),
    listenCellAddress: register("cellAddress"),
    listenDocumentSizeChanged: register("documentSizeChanged"),
    listenPartsChanged: register("partsChanged"),
    ...overrides.ipc,
  };

  return {
    ipc,
    calls,
    emit(channel, payload) {
      for (const fn of [...handlers[channel]]) {
        fn(payload);
      }
    },
    getUnlistenCount: () => unlistenCount,
    getActiveListenerCount: () =>
      Object.values(handlers).reduce((sum, list) => sum + list.length, 0),
  };
}

// ---------------------------------------------------------------------------
// Area 1: Twips <-> Pixel & HiDPI Tile Grid Math
// ---------------------------------------------------------------------------

test("1. twips <-> CSS/device pixel math, HiDPI tile grid clamping, and VCL keyboard mapping", () => {
  // 1440 twips = 1 inch = 96 CSS px at 100% zoom
  assert.equal(twipsToCssPx(1440, 1.0), 96);
  assert.equal(cssPxToTwips(96, 1.0), 1440);
  // At 200% zoom: 1440 twips = 192 CSS px; 96 CSS px = 720 twips
  assert.equal(twipsToCssPx(1440, 2.0), 192);
  assert.equal(cssPxToTwips(96, 2.0), 720);
  // At 50% zoom: 1440 twips = 48 CSS px; 96 CSS px = 2880 twips
  assert.equal(twipsToCssPx(1440, 0.5), 48);
  assert.equal(cssPxToTwips(96, 0.5), 2880);

  assert.equal(clampZoom(0.1), 0.5);
  assert.equal(clampZoom(5.0), 2.0);
  assert.equal(clampDpr(0.5), 1);
  assert.equal(clampDpr(4.5), 3);

  const fit = computeFitWidthZoom(12240, 848, 32); // 12240 twips = 816 CSS px -> 816/816 = 1.0
  assert.equal(fit, 1.0);

  const devRect = twipRectToViewportDeviceRect(
    { x: 1440, y: 2880, width: 720, height: 360 },
    10,
    20,
    1.0,
    2,
  );
  assert.deepEqual(devRect, { x: 172, y: 344, width: 96, height: 48 });

  const tiles = computeVisibleTileGrid({
    part: 0,
    docWidthTwips: 12240,
    docHeightTwips: 15840,
    scrollXCss: 0,
    scrollYCss: 0,
    viewportWidthCss: 600,
    viewportHeightCss: 500,
    zoom: 1.0,
    dpr: 2,
    tileSizeCssPx: 256,
  });
  assert.ok(tiles.length >= 6);
  for (const t of tiles) {
    assert.ok(t.canvasWidthPx >= 1 && t.canvasWidthPx <= 2048);
    assert.ok(t.canvasHeightPx >= 1 && t.canvasHeightPx <= 2048);
    assert.ok(t.tileWidthTwips > 0 && t.tileHeightTwips > 0);
  }

  assert.equal(
    rectsIntersectTwips(
      { x: 0, y: 0, width: 100, height: 100 },
      { x: 50, y: 50, width: 100, height: 100 },
    ),
    true,
  );
  assert.equal(
    rectsIntersectTwips(
      { x: 0, y: 0, width: 100, height: 100 },
      { x: 100, y: 0, width: 100, height: 100 },
    ),
    false,
  );

  // VCL key & mouse mappings
  assert.deepEqual(mapDomKeyboardEventToLokKey({ key: "a" }), {
    charCode: 97,
    keyCode: 0,
  });
  assert.deepEqual(
    mapDomKeyboardEventToLokKey({ key: "Enter", shiftKey: true }),
    { charCode: 0, keyCode: LOK_KEY_RETURN | LOK_KEY_SHIFT },
  );
  assert.deepEqual(
    mapDomKeyboardEventToLokKey({ key: "Backspace", ctrlKey: true }),
    { charCode: 0, keyCode: LOK_KEY_BACKSPACE | LOK_KEY_MOD1 },
  );
  assert.equal(mapDomKeyboardEventToLokKey({ key: "Shift" }), null);
  assert.equal(mapDomMouseButtonsToLok(0), 1);
  assert.equal(mapDomMouseButtonsToLok(2), 4);

  assert.deepEqual(computeWriterPageIndicator(0, 31680, 1.0), {
    currentPage: 1,
    totalPages: 2,
  });
  assert.deepEqual(computeWriterPageIndicator(1100, 31680, 1.0), {
    currentPage: 2,
    totalPages: 2,
  });
});

// ---------------------------------------------------------------------------
// Area 2: Bounded LRU Tile Cache & Deterministic Uint8ClampedArray Zeroization
// ---------------------------------------------------------------------------

test("2. LokTileCache enforces LRU eviction, dirty invalidation, and purgeAll with Uint8ClampedArray.fill(0)", () => {
  const cache = new LokTileCache({ maxEntries: 2, maxBytes: 1024 });

  const buf1 = new Uint8ClampedArray(64).fill(0xaa);
  const buf2 = new Uint8ClampedArray(64).fill(0xbb);
  const buf3 = new Uint8ClampedArray(64).fill(0xcc);

  cache.set({
    key: "p0:t1",
    part: 0,
    zoomBucket: 100,
    rectTwips: { x: 0, y: 0, width: 100, height: 100 },
    width: 4,
    height: 4,
    rgba: buf1,
    byteLength: buf1.byteLength,
  });
  cache.set({
    key: "p0:t2",
    part: 0,
    zoomBucket: 100,
    rectTwips: { x: 200, y: 0, width: 100, height: 100 },
    width: 4,
    height: 4,
    rgba: buf2,
    byteLength: buf2.byteLength,
  });

  // Touch t1 so t2 becomes LRU
  assert.ok(cache.get("p0:t1"));

  // Adding t3 must evict t2 and zero buf2 in place!
  const evictSummary = cache.set({
    key: "p1:t3",
    part: 1,
    zoomBucket: 100,
    rectTwips: { x: 0, y: 0, width: 100, height: 100 },
    width: 4,
    height: 4,
    rgba: buf3,
    byteLength: buf3.byteLength,
  });
  assert.equal(evictSummary.zeroizedTiles, 1);
  assert.equal(buf2.every((b) => b === 0), true, "evicted tile buffer MUST be zeroed");
  assert.equal(buf1[0], 0xaa, "MRU tile must stay intact");

  // Dirty rect invalidation on part 0 must zero ONLY intersecting tiles on part 0
  const inv = cache.invalidateRect(0, { x: 10, y: 10, width: 20, height: 20 });
  assert.equal(inv.zeroizedTiles, 1);
  assert.equal(buf1.every((b) => b === 0), true, "invalidated tile buffer MUST be zeroed");
  assert.equal(buf3[0], 0xcc, "other part tile must stay intact");

  // purgeAll must zero all remaining buffers
  const purged = cache.purgeAll();
  assert.equal(purged.zeroizedTiles, 1);
  assert.equal(buf3.every((b) => b === 0), true, "purged tile buffer MUST be zeroed");
  assert.equal(cache.size, 0);
  assert.equal(cache.byteSize, 0);
});

// ---------------------------------------------------------------------------
// Area 3: Binary Tile Normalization & Filename / UNO Guards
// ---------------------------------------------------------------------------

test("3. Binary tile normalization decodes ArrayBuffer/Uint8Array/number[] (zeroing transient arrays) and rejects invalid frames", () => {
  assert.equal(isOfficeLokFilename("report.docx"), true);
  assert.equal(isOfficeLokFilename("model.XLSX"), true);
  assert.equal(isOfficeLokFilename("deck.pptx"), true);
  assert.equal(isOfficeLokFilename("notes.md"), false);
  assert.equal(isOfficeLokFilename("readme.txt"), false);
  assert.equal(isOfficeLokFilename("bad\n.docx"), false);
  assert.equal(detectLokDocumentFormat("budget.xlsx"), "xlsx");

  // ArrayBuffer MUST also be scrubbed in-place after pixel extraction (default scrubSource=true)
  const frame = makeBinaryTileFrame(4, 3, 0x55);
  const decoded = normalizeLokBinaryTilePayload(frame);
  assert.equal(decoded.width, 4);
  assert.equal(decoded.height, 3);
  assert.equal(decoded.rgba.byteLength, 4 * 3 * 4);
  assert.equal(decoded.rgba[0], 0x55);
  assert.equal(
    new Uint8Array(frame).every((b) => b === 0),
    true,
    "transient ArrayBuffer IPC payload MUST be zeroed in-place after extraction",
  );

  // Transient number[] (macOS WKWebView fallback) MUST be zeroed in-place!
  const transient = Array.from(new Uint8Array(makeBinaryTileFrame(2, 2, 0x99)));
  const fromArr = normalizeLokBinaryTilePayload(transient);
  assert.equal(fromArr.width, 2);
  assert.equal(fromArr.height, 2);
  assert.equal(fromArr.rgba[0], 0x99);
  assert.equal(
    transient.every((v) => v === 0),
    true,
    "transient number[] payload MUST be zeroed in-place",
  );

  // Fail-closed rejections: Base64 string, truncated header, >2048 dim, wrong length
  assert.throws(() => normalizeLokBinaryTilePayload("AAAA"), /Unsupported/);
  assert.throws(() => normalizeLokBinaryTilePayload(new Uint8Array(4)), /Truncated/);
  assert.throws(
    () => normalizeLokBinaryTilePayload(makeBinaryTileFrame(2049, 2, 1)),
    /violate bounds/,
  );
  assert.throws(
    () => normalizeLokRgbaBytes(new Uint8Array(8), 2, 2),
    /mismatch/,
  );

  // UNO guard client-side defense-in-depth
  assert.equal(isBlockedUnoCommandClient(".uno:Bold"), false);
  assert.equal(isBlockedUnoCommandClient(".uno:InsertPage"), false);
  assert.equal(isBlockedUnoCommandClient(".uno:SaveAs"), true);
  assert.equal(isBlockedUnoCommandClient(".uno:Print"), true);
  assert.equal(isBlockedUnoCommandClient(".uno:RunMacro"), true);
  assert.equal(isBlockedUnoCommandClient(".uno:OpenHyperlinkOnCursor"), true);
  assert.equal(isBlockedUnoCommandClient(".uno:ExportToPDF"), true);
});

// ---------------------------------------------------------------------------
// Area 4: Mandatory #44 Watermark Gating & Fail-Closed Purge
// ---------------------------------------------------------------------------

test("4. Mandatory #44 watermark blocks unverified tiles, zeroes late-arriving tiles, and purges on tamper/display-loss/print", async () => {
  const restore = installMockDomGlobals();
  try {
    const pendingTiles = [];
    let tileFetchCount = 0;

    const bus = createEventBusIpcMock({
      ipc: {
        lokRenderTile: (req) => {
          tileFetchCount += 1;
          return new Promise((resolve) => {
            const rgba = new Uint8ClampedArray(
              req.canvas_width_px * req.canvas_height_px * 4,
            ).fill(0xee);
            pendingTiles.push({
              rgba,
              resolve: () =>
                resolve({
                  width: req.canvas_width_px,
                  height: req.canvas_height_px,
                  rgba,
                }),
            });
          });
        },
      },
    });

    const controller = new LokEditorController({ ipc: bus.ipc });

    // Unverified mandatory watermark -> MUST refuse to fetch any tiles!
    const unverifiedOpen = makeSampleOpenResponse("text", "docx", {
      watermarkRequired: true,
      serverVerified: false,
    });
    const okUnverified = await controller.openOpenedDocument(unverifiedOpen, "sess-1");
    assert.equal(okUnverified, false);
    assert.equal(tileFetchCount, 0, "MUST NOT fetch any tiles when mandatory watermark is unverified");

    // Verified mandatory watermark -> allows fetch; trigger runtime tamper mid-flight!
    const verifiedOpen = makeSampleOpenResponse("text", "docx", {
      watermarkRequired: true,
      serverVerified: true,
    });
    const openPromise = controller.openOpenedDocument(verifiedOpen, "sess-1");
    // Wait a microtask tick for tile fetches to kick off
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(tileFetchCount > 0, "tiles should start fetching once watermark is verified");

    // Trigger #44 tamper lock via DesktopWatermarkCoordinator
    const coordinator = new DesktopWatermarkCoordinator({
      getActiveSessionId: () => "sess-1",
      isDocumentActive: () => true,
      getDocumentWatermarkSpec: async () => verifiedOpen.watermark_spec,
      syncEditorWatermarkSpec: () => {},
      syncEditorWatermarkError: () => {},
      lockEditorViewportFailClosed: () => {},
      getDisplayedViewerDocId: () => null,
      purgeViewerLocalOnly: () => {},
      getDisplayedLokDocId: () => controller.getDisplayedDocumentSessionId(),
      lockLokViewportFailClosed: (docId, reason) =>
        controller.lockViewportFailClosed(docId, reason),
      purgeLokLocalOnly: (reason) => controller.purgeLocalOnly(reason),
      onStateChanged: () => {},
    });

    coordinator.recordRuntimeFailClosed("doc-lok-001", "canvas_removed_tamper");

    // Resolve ALL in-flight tile fetches AFTER fail-closed purge -> MUST zero EVERY buffer!
    for (const item of pendingTiles) {
      item.resolve();
    }
    await openPromise;

    assert.ok(pendingTiles.length > 0);
    for (const item of pendingTiles) {
      assert.equal(
        item.rgba.every((b) => b === 0),
        true,
        "every late-arriving tile buffer after tamper/purge MUST be zeroed via fill(0)",
      );
    }
    assert.equal(controller.getTileCache().size, 0);
    assert.equal(controller.getTileCanvas().width, 0);
    assert.equal(controller.getOverlayCanvas().width, 0);
    assert.equal(bus.getActiveListenerCount(), 0, "all veil://lok-* listeners must be detached");

    // Test display-capture loss & session-purged policy hooks
    let lokPurgeReasons = [];
    applyDisplayProtectionPolicySnapshot(
      {
        platform: "linux",
        configured_mode: "platform_adaptive",
        enforcement: "strict",
        sensitive_documents_allowed: false,
        denial_reason: "screen_capture_detected",
        windows: [],
      },
      true,
      {
        setDisplayProtection: () => {},
        purgeWorkspaceBrowser: () => {},
        destroyAllWatermarks: () => {},
        wipeEditorViewport: () => {},
        purgeViewerLocalOnly: () => {},
        purgeLokLocalOnly: (r) => lokPurgeReasons.push(r),
        clearOpenDocumentSessions: () => {},
        setErrorBanner: () => {},
        setNoticeBanner: () => {},
        clearAuthSecretInputs: () => {},
        clearLocalActiveSessionState: () => {},
        render: () => {},
        refreshSnapshot: () => {},
      },
    );
    assert.deepEqual(lokPurgeReasons, ["display_protection_failed"]);

    handleSessionPurgedPolicyEvent(
      { reason: "lock_session", purged_document_sessions: 1, purged_secret_targets: 2 },
      {
        setDisplayProtection: () => {},
        purgeWorkspaceBrowser: () => {},
        destroyAllWatermarks: () => {},
        wipeEditorViewport: () => {},
        purgeViewerLocalOnly: () => {},
        purgeLokLocalOnly: (r) => lokPurgeReasons.push(r),
        clearOpenDocumentSessions: () => {},
        setErrorBanner: () => {},
        setNoticeBanner: () => {},
        clearAuthSecretInputs: () => {},
        clearLocalActiveSessionState: () => {},
        render: () => {},
        refreshSnapshot: () => {},
      },
    );
    assert.deepEqual(lokPurgeReasons, [
      "display_protection_failed",
      "session_purged:lock_session",
    ]);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 5: Context-Aware Ribbon & veil://lok-state-changed Sync
// ---------------------------------------------------------------------------

test("5. Context-aware ribbon syncs with veil://lok-state-changed and dispatches allowlisted UNO commands", async () => {
  const restore = installMockDomGlobals();
  try {
    // Pure state reducer check
    const st = createInitialRibbonState("text", [{ index: 0, name: "Page 1" }], 0);
    assert.equal(applyLokStateChangedToState(st, ".uno:Bold", "true"), true);
    assert.equal(st.bold, true);
    assert.equal(applyLokStateChangedToState(st, ".uno:CenterPara", "true"), true);
    assert.equal(st.align, "center");
    assert.equal(applyLokStateChangedToState(st, ".uno:CharFontName", "DejaVu Sans;Regular"), true);
    assert.equal(st.fontFamily, "DejaVu Sans");
    assert.equal(applyLokStateChangedToState(st, ".uno:FontHeight", "18"), true);
    assert.equal(st.fontSize, "18");
    assert.equal(hexColorToLokRgbInt("#ff00aa"), 0xff00aa);

    const bus = createEventBusIpcMock();
    const controller = new LokEditorController({ ipc: bus.ipc });
    await controller.openOpenedDocument(
      makeSampleOpenResponse("text", "docx"),
      "sess-1",
    );

    // Emit state-changed from Rust -> ribbon button aria-pressed & active class update!
    bus.emit("stateChanged", {
      document_session_id: "doc-lok-001",
      command: ".uno:Bold",
      value: "true",
    });
    const boldBtn = controller
      .getRibbonController()
      .ribbonEl.querySelectorAll((n) => n.getAttribute("data-lok-cmd") === ".uno:Bold")[0];
    assert.ok(boldBtn);
    assert.equal(boldBtn.getAttribute("aria-pressed"), "true");
    assert.equal(boldBtn.classList.contains("lok-ribbon-btn-active"), true);

    // Clicking Bold dispatches .uno:Bold
    boldBtn.dispatchEvent({ type: "click" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(bus.calls.postUno[0]?.command, ".uno:Bold");

    // Dangerous UNO command MUST be rejected fail-closed without calling IPC
    const beforeCount = bus.calls.postUno.length;
    await controller.dispatchUnoCommand(".uno:SaveAs");
    await controller.dispatchUnoCommand(".uno:Print");
    assert.equal(bus.calls.postUno.length, beforeCount);

    await controller.closeActiveDocument({ notifyRust: true });
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 6: Calc Formula Bar & Bottom Sheet Tabs (Zero window.prompt())
// ---------------------------------------------------------------------------

test("6. Calc mode syncs Formula Bar (fx) and Sheet Tabs, submits formulas, and uses CSP-safe inline prompt", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock({
      docType: "spreadsheet",
      parts: [
        { index: 0, name: "Sheet1" },
        { index: 1, name: "Sheet2" },
      ],
    });
    const controller = new LokEditorController({ ipc: bus.ipc });
    await controller.openOpenedDocument(
      makeSampleOpenResponse("spreadsheet", "xlsx"),
      "sess-1",
    );

    const ribbon = controller.getRibbonController();
    assert.equal(ribbon.formulaBarEl.classList.contains("lok-hidden"), false);
    assert.equal(ribbon.sheetTabsEl.classList.contains("lok-hidden"), false);
    assert.equal(ribbon.slideRailEl.classList.contains("lok-hidden"), true);

    // Live sync from veil://lok-cell-address and veil://lok-cell-formula
    bus.emit("cellAddress", {
      document_session_id: "doc-lok-001",
      cell_address: "B4",
    });
    bus.emit("cellFormula", {
      document_session_id: "doc-lok-001",
      formula: "=SUM(A1:A10)",
    });

    assert.equal(ribbon.getState().cellAddress, "B4");
    assert.equal(ribbon.getState().cellFormula, "=SUM(A1:A10)");

    // Submit formula via apply button
    const applyBtn = ribbon.formulaBarEl.querySelectorAll(
      (n) => n.getAttribute("data-lok-formula-apply") === "true",
    )[0];
    assert.ok(applyBtn);
    applyBtn.dispatchEvent({ type: "click" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(bus.calls.setCellFormula.length, 1);
    assert.equal(bus.calls.setCellFormula[0].cell_address, "B4");
    assert.equal(bus.calls.setCellFormula[0].formula, "=SUM(A1:A10)");

    // Click Sheet2 tab -> lok_set_part(1)
    const sheet2Tab = ribbon.sheetTabsEl.querySelectorAll(
      (n) => n.getAttribute("data-lok-sheet-index") === "1",
    )[0];
    assert.ok(sheet2Tab);
    sheet2Tab.dispatchEvent({ type: "click" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(bus.calls.setPart[0]?.part, 1);

    // Open CSP-safe inline prompt for Add Sheet (zero window.prompt())
    ribbon.openInlinePrompt("add_sheet");
    assert.equal(ribbon.getActivePrompt(), "add_sheet");
    assert.equal(ribbon.promptHostEl.classList.contains("lok-hidden"), false);

    // Purge scrubs Formula Bar & inline prompt inputs
    controller.purgeLocalOnly("test_purge");
    const inputs = ribbon.formulaBarEl.querySelectorAll(
      (n) => n.tagName === "INPUT",
    );
    for (const inp of inputs) {
      assert.equal(inp.value, "", "Formula bar inputs MUST be cleared on purge");
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 7: Impress Slide Thumbnail Rail & Part Switching
// ---------------------------------------------------------------------------

test("7. Impress mode renders slide thumbnails via putImageData, switches slides, and zeroes preview cache on purge", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock({
      docType: "presentation",
      parts: [
        { index: 0, name: "Slide 1" },
        { index: 1, name: "Slide 2" },
      ],
    });
    const controller = new LokEditorController({ ipc: bus.ipc });
    await controller.openOpenedDocument(
      makeSampleOpenResponse("presentation", "pptx"),
      "sess-1",
    );

    const ribbon = controller.getRibbonController();
    assert.equal(ribbon.slideRailEl.classList.contains("lok-hidden"), false);
    assert.equal(bus.calls.renderPartPreview.length, 2, "must render both slide previews");
    assert.equal(controller.getPreviewCache().size, 2);

    const preview0 = controller.getPreviewCache().get("preview:0");
    assert.ok(preview0);
    const previewRgbaRef = preview0.rgba;
    assert.ok(previewRgbaRef[0] > 0);

    // Click Slide 2 thumbnail -> switches to part 1
    const slide2Btn = ribbon.slideRailEl.querySelectorAll(
      (n) => n.getAttribute("data-lok-slide-index") === "1",
    )[0];
    assert.ok(slide2Btn);
    slide2Btn.dispatchEvent({ type: "click" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(bus.calls.setPart[0]?.part, 1);

    // Purge must zero thumbnail RGBA buffer!
    controller.purgeLocalOnly("close_impress");
    assert.equal(
      previewRgbaRef.every((b) => b === 0),
      true,
      "slide thumbnail Uint8ClampedArray MUST be zeroed on purge",
    );
    assert.equal(controller.getPreviewCache().size, 0);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 8: Host OS Clipboard Isolation & Print Block
// ---------------------------------------------------------------------------

test("8. Host OS clipboard events & Ctrl+C/X/V are blocked and routed strictly to internal UNO commands; Ctrl+P purges", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock();
    const controller = new LokEditorController({ ipc: bus.ipc });
    await controller.openOpenedDocument(
      makeSampleOpenResponse("text", "docx"),
      "sess-1",
    );

    // Synthetic copy event on stage frame
    let cleared = false;
    let prevented = false;
    let setDataValue = null;
    const copyEvt = {
      type: "copy",
      clipboardData: {
        clearData: () => {
          cleared = true;
        },
        setData: (_mime, val) => {
          setDataValue = val;
        },
      },
      preventDefault: () => {
        prevented = true;
      },
      stopImmediatePropagation: () => {
        copyEvt._stoppedImmediate = true;
      },
    };
    controller.getWatermarkHostElement().dispatchEvent(copyEvt);
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(cleared, true);
    assert.equal(setDataValue, "");
    assert.equal(prevented, true);
    assert.equal(bus.calls.postUno.at(-1)?.command, ".uno:Copy");

    // Ctrl+V on canvas viewport routes to internal .uno:Paste
    const viewport = controller
      .getWatermarkHostElement()
      .querySelectorAll((n) => n.classList.contains("lok-canvas-viewport"))[0];
    assert.ok(viewport);
    let pastePrevented = false;
    viewport.dispatchEvent({
      type: "keydown",
      key: "v",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      preventDefault: () => {
        pastePrevented = true;
      },
      stopImmediatePropagation: () => {},
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(pastePrevented, true);
    assert.equal(bus.calls.postUno.at(-1)?.command, ".uno:Paste");

    // Ctrl+P triggers immediate fail-closed close & wipe!
    viewport.dispatchEvent({
      type: "keydown",
      key: "p",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      preventDefault: () => {},
      stopImmediatePropagation: () => {},
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(controller.getActiveDocumentSessionId(), null);
    assert.equal(bus.calls.closeDocument.length, 1);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 9: Graceful Fallback Banner When LibreOffice Is Not Installed
// ---------------------------------------------------------------------------

test("9. Graceful fallback banner displays LibreOffice setup guidance and invokes fallback callback", () => {
  const restore = installMockDomGlobals();
  try {
    let fallbackCalled = false;
    const controller = new LokEditorController({
      onRequestFallbackEditor: () => {
        fallbackCalled = true;
      },
    });
    controller.showRuntimeUnavailableNotice(
      {
        available: false,
        discovery_source: "unavailable",
        worker_binary_available: true,
        sandbox_tier: "os_pipe_only",
        sandbox_compliant: true,
        supported_formats: ["docx", "xlsx", "pptx"],
        fallback_available: true,
        detail:
          "Install LibreOffice or set VEIL_LOK_PROGRAM_PATH (see docs/libreofficekit-setup.md).",
      },
      { workspaceId: "ws_1", resourceId: "res_1", filename: "budget.xlsx" },
    );

    const card = controller.getElement();
    assert.equal(card.classList.contains("lok-card-hidden"), false);
    const banner = card.querySelectorAll(
      (n) => n.getAttribute("data-lok-fallback-banner") === "true",
    )[0];
    assert.ok(banner);
    assert.equal(banner.classList.contains("lok-hidden"), false);
    const fallbackBtn = banner.querySelectorAll((n) => n.tagName === "BUTTON")[0];
    assert.ok(fallbackBtn);
    fallbackBtn.dispatchEvent({ type: "click" });
    assert.equal(fallbackCalled, true);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 10: Static CSP, Zero-DOM-Injection & Frozen Config Security Audit
// ---------------------------------------------------------------------------

test("10. Static CSP, DOM-injection, zero-.style., zero-.css-in-ts, @media print & frozen config audit", () => {
  const lokTsFiles = [
    "lokIpc.ts",
    "lokCoords.ts",
    "lokTileCache.ts",
    "lokRibbon.ts",
    "lokCanvas.ts",
  ];

  const forbiddenPatterns = [
    { name: "innerHTML", re: /\binnerHTML\b/ },
    { name: "outerHTML", re: /\bouterHTML\b/ },
    { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
    { name: "document.write", re: /\bdocument\.write\b/ },
    { name: "DOMParser", re: /\bDOMParser\b/ },
    { name: "element.style.*", re: /\.style\./ },
    { name: 'setAttribute("style")', re: /setAttribute\s*\(\s*["']style["']/ },
    { name: 'createElement("style")', re: /createElement\s*\(\s*["']style["']/ },
    { name: "blob:", re: /\bblob:/ },
    { name: "createObjectURL", re: /\bcreateObjectURL\b/ },
    { name: "eval(", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\b/ },
    { name: "<iframe", re: /<iframe/i },
    { name: "Date.now(", re: /\bDate\.now\s*\(/ },
    { name: "localStorage", re: /\blocalStorage\b/ },
    { name: "sessionStorage", re: /\bsessionStorage\b/ },
    { name: "window.prompt(", re: /\bwindow\.prompt\s*\(/ },
    { name: ".css import inside Node-testable .ts", re: /from\s+["'][^"']+\.css["']|import\s+["'][^"']+\.css["']/ },
  ];

  for (const file of lokTsFiles) {
    const raw = fs.readFileSync(path.join(UI_ROOT, "src", file), "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.re.test(stripped),
        false,
        `Forbidden pattern "${pat.name}" detected in ui/src/${file}`,
      );
    }
  }

  // Verify lokEditor.css enforces @media print suppression
  const css = fs.readFileSync(
    path.join(UI_ROOT, "src", "lokEditor.css"),
    "utf8",
  );
  assert.match(css, /@media\s+print/, "lokEditor.css MUST contain @media print suppression");
  assert.match(css, /\.lok-tile-canvas/, "lokEditor.css MUST suppress .lok-tile-canvas on print");

  // Verify frozen Tauri CSP & capabilities remain strictly intact
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  assert.equal(tauriConf.app.withGlobalTauri, false);
  assert.equal(tauriConf.app.security.freezePrototype, true);
  assert.equal(tauriConf.app.security.csp.includes("'unsafe-inline'"), false);
  assert.equal(tauriConf.app.security.csp.includes("blob:"), false);

  const cap = JSON.parse(
    fs.readFileSync(
      path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"),
      "utf8",
    ),
  );
  assert.deepEqual(cap.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);
});

// ---------------------------------------------------------------------------
// Area 11: Non-Finite Coordinate & Tile Cache DoS / Poisoning Regressions
// ---------------------------------------------------------------------------

test("11. lokCoords & LokTileCache guard Infinity/NaN inputs, cap tile count, and scrub oversized replacements", () => {
  // Scalar helpers must never leak NaN or Infinity
  assert.equal(twipsToCssPx(Number.NaN, 1.0), 0);
  assert.equal(twipsToCssPx(Number.POSITIVE_INFINITY, 1.0), 0);
  assert.equal(cssPxToTwips(Number.NaN, 1.0), 0);
  assert.equal(cssPxToTwips(Number.NEGATIVE_INFINITY, 1.0), 0);

  const badDevRect = twipRectToViewportDeviceRect(
    {
      x: Number.NaN,
      y: Number.POSITIVE_INFINITY,
      width: Number.NaN,
      height: Number.NEGATIVE_INFINITY,
    },
    Number.NaN,
    Number.NEGATIVE_INFINITY,
    Number.NaN,
    Number.NaN,
  );
  assert.ok(Number.isFinite(badDevRect.x));
  assert.ok(Number.isFinite(badDevRect.y));
  assert.ok(Number.isFinite(badDevRect.width) && badDevRect.width >= 1);
  assert.ok(Number.isFinite(badDevRect.height) && badDevRect.height >= 1);

  const badPage = computeWriterPageIndicator(
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NaN,
  );
  assert.deepEqual(badPage, { currentPage: 1, totalPages: 1 });

  // Infinite doc/viewport must return [] immediately (no infinite loop or OOM)
  assert.deepEqual(
    computeVisibleTileGrid({
      part: 0,
      docWidthTwips: Number.POSITIVE_INFINITY,
      docHeightTwips: Number.POSITIVE_INFINITY,
      scrollXCss: 0,
      scrollYCss: 0,
      viewportWidthCss: Number.POSITIVE_INFINITY,
      viewportHeightCss: Number.POSITIVE_INFINITY,
      zoom: 1,
      dpr: 1,
    }),
    [],
  );
  assert.deepEqual(
    computeVisibleTileGrid({
      part: 0,
      docWidthTwips: 10_000_000,
      docHeightTwips: 10_000_000,
      scrollXCss: 0,
      scrollYCss: 0,
      viewportWidthCss: Number.POSITIVE_INFINITY,
      viewportHeightCss: Number.POSITIVE_INFINITY,
      zoom: 1,
      dpr: 1,
    }),
    [],
  );

  // Non-finite scroll/part sanitized & huge finite viewport capped at <= 256 tiles
  const hugeTiles = computeVisibleTileGrid({
    part: Number.NaN,
    docWidthTwips: 10_000_000,
    docHeightTwips: 10_000_000,
    scrollXCss: Number.NEGATIVE_INFINITY,
    scrollYCss: Number.NaN,
    viewportWidthCss: 100_000,
    viewportHeightCss: 100_000,
    zoom: 1,
    dpr: 1,
    tileSizeCssPx: 64,
  });
  assert.ok(hugeTiles.length > 0 && hugeTiles.length <= 256);
  for (const t of hugeTiles) {
    assert.equal(t.part, 0);
    assert.equal(t.key.includes("NaN"), false);
    assert.ok(Number.isFinite(t.destDeviceX));
    assert.ok(Number.isFinite(t.destDeviceY));
  }

  // normalizeLokRgbaBytes MUST zero transient number[] even when dimension check throws early!
  const transientBadDims = [0xaa, 0xbb, 0xcc, 0xdd];
  assert.throws(
    () => normalizeLokRgbaBytes(transientBadDims, 0, 1),
    /violate bounds/,
  );
  assert.equal(
    transientBadDims.every((v) => v === 0),
    true,
    "transient number[] MUST be zeroed even on early dimension validation throw",
  );

  // LokTileCache NaN options + NaN forged byteLength + oversized existing-key replacement
  const nanCache = new LokTileCache({
    maxEntries: Number.NaN,
    maxBytes: Number.NaN,
  });
  for (let i = 0; i < 120; i += 1) {
    nanCache.set({
      key: `k:${i}`,
      part: 0,
      zoomBucket: 100,
      rectTwips: { x: 0, y: 0, width: 10, height: 10 },
      width: 2,
      height: 2,
      rgba: new Uint8ClampedArray(16).fill(1),
      byteLength: Number.NaN,
    });
  }
  assert.ok(nanCache.size <= 96, "NaN maxEntries must fall back to bounded default");
  assert.ok(Number.isFinite(nanCache.byteSize) && nanCache.byteSize > 0);

  const boundedCache = new LokTileCache({ maxEntries: 4, maxBytes: 1024 });
  const priorBuf = new Uint8ClampedArray(64).fill(0x33);
  boundedCache.set({
    key: "k1",
    part: 0,
    zoomBucket: 100,
    rectTwips: { x: 0, y: 0, width: 10, height: 10 },
    width: 4,
    height: 4,
    rgba: priorBuf,
    byteLength: Number.NaN, // poisoned caller byteLength must be ignored!
  });
  assert.equal(boundedCache.byteSize, 64);

  // Replacing existing "k1" with oversized buffer MUST zero & evict prior "k1" too!
  const oversizedBuf = new Uint8ClampedArray(2048).fill(0x77);
  boundedCache.set({
    key: "k1",
    part: 0,
    zoomBucket: 100,
    rectTwips: { x: 0, y: 0, width: 10, height: 10 },
    width: 32,
    height: 16,
    rgba: oversizedBuf,
    byteLength: 2048,
  });
  assert.equal(boundedCache.has("k1"), false);
  assert.equal(boundedCache.byteSize, 0);
  assert.equal(priorBuf.every((b) => b === 0), true, "prior k1 buffer MUST be zeroed");
  assert.equal(oversizedBuf.every((b) => b === 0), true, "oversized buffer MUST be zeroed");
});

// ---------------------------------------------------------------------------
// Area 12: Complete DLP Print Override, Formula Bar & Shortcut Coverage
// ---------------------------------------------------------------------------

test("12. window.print() override, Calc formulaInput shortcuts, and F12/Shift+F10/Ctrl+Insert/non-Latin shortcuts are blocked fail-closed", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock({
      docType: "spreadsheet",
      parts: [{ index: 0, name: "Sheet1" }],
    });
    const controller = new LokEditorController({ ipc: bus.ipc });
    await controller.openOpenedDocument(
      makeSampleOpenResponse("spreadsheet", "xlsx"),
      "sess-1",
    );

    const makeKeyEvt = (props) => {
      const evt = {
        type: "keydown",
        key: "",
        code: "",
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        preventDefault() {
          this._prevented = true;
        },
        stopImmediatePropagation() {
          this._stoppedImmediate = true;
        },
        stopPropagation() {
          this._stopped = true;
        },
        ...props,
      };
      return evt;
    };

    const viewport = controller
      .getWatermarkHostElement()
      .querySelectorAll((n) => n.classList.contains("lok-canvas-viewport"))[0];
    const formulaInput = controller
      .getRibbonController()
      .formulaBarEl.querySelectorAll((n) =>
        n.classList.contains("lok-formula-input"),
      )[0];
    assert.ok(viewport);
    assert.ok(formulaInput);

    // 1. Canvas viewport: F12, Ctrl+Shift+I, Shift+F10, Ctrl+U, ContextMenu must be blocked and NEVER reach lokPostKey
    const blockedCanvasKeys = [
      { key: "F12", code: "F12" },
      { key: "I", code: "KeyI", ctrlKey: true, shiftKey: true },
      { key: "F10", code: "F10", shiftKey: true },
      { key: "u", code: "KeyU", ctrlKey: true },
      { key: "ContextMenu", code: "ContextMenu" },
    ];
    for (const spec of blockedCanvasKeys) {
      const e = makeKeyEvt(spec);
      viewport.dispatchEvent(e);
      assert.equal(e._prevented, true, `viewport shortcut ${spec.code || spec.key} MUST be prevented`);
    }
    assert.equal(bus.calls.postKey.length, 0, "blocked DLP shortcuts must NEVER reach lokPostKey");

    // 2. Non-Latin physical KeyC & legacy Ctrl+Insert / Shift+Delete / Shift+Insert on viewport & formulaInput
    const clipCases = [
      { target: viewport, evt: { key: "с", code: "KeyC", ctrlKey: true }, expectedUno: ".uno:Copy" },
      { target: viewport, evt: { key: "Insert", code: "Insert", ctrlKey: true }, expectedUno: ".uno:Copy" },
      { target: viewport, evt: { key: "Delete", code: "Delete", shiftKey: true }, expectedUno: ".uno:Cut" },
      { target: viewport, evt: { key: "Insert", code: "Insert", shiftKey: true }, expectedUno: ".uno:Paste" },
      { target: formulaInput, evt: { key: "c", code: "KeyC", ctrlKey: true }, expectedUno: ".uno:Copy" },
      { target: formulaInput, evt: { key: "x", code: "KeyX", ctrlKey: true }, expectedUno: ".uno:Cut" },
      { target: formulaInput, evt: { key: "v", code: "KeyV", ctrlKey: true }, expectedUno: ".uno:Paste" },
    ];
    for (const tc of clipCases) {
      const before = bus.calls.postUno.length;
      const e = makeKeyEvt(tc.evt);
      tc.target.dispatchEvent(e);
      await new Promise((r) => setTimeout(r, 5));
      assert.equal(e._prevented, true);
      assert.equal(bus.calls.postUno.length, before + 1);
      assert.equal(bus.calls.postUno.at(-1)?.command, tc.expectedUno);
    }
    assert.equal(bus.calls.postKey.length, 0);

    // 3. Ctrl+S on formulaInput blocked without closing document
    const ctrlS = makeKeyEvt({ key: "s", code: "KeyS", ctrlKey: true });
    formulaInput.dispatchEvent(ctrlS);
    assert.equal(ctrlS._prevented, true);
    assert.equal(controller.getActiveDocumentSessionId(), "doc-lok-001");

    // 4. Ctrl+P (non-Latin physical KeyP) on formulaInput immediately purges & closes!
    const ctrlP = makeKeyEvt({ key: "з", code: "KeyP", ctrlKey: true });
    formulaInput.dispatchEvent(ctrlP);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(ctrlP._prevented, true);
    assert.equal(controller.getActiveDocumentSessionId(), null);
    assert.equal(bus.calls.closeDocument.length, 1);

    // 5. Reopen and call programmatic window.print() -> native print NEVER runs, doc closes, window.print restored!
    await controller.openOpenedDocument(
      makeSampleOpenResponse("spreadsheet", "xlsx", { docId: "doc-lok-print" }),
      "sess-1",
    );
    assert.notEqual(globalThis.window.print, globalThis.window._originalPrint);
    globalThis.window.print();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(globalThis.window._getNativePrintCalls(), 0, "native window.print MUST NOT run");
    assert.equal(controller.getActiveDocumentSessionId(), null);
    assert.equal(bus.calls.closeDocument.length, 2);
    assert.equal(
      globalThis.window.print,
      globalThis.window._originalPrint,
      "original window.print MUST be restored after close",
    );
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 13: Fail-Closed DOM Metadata Leak & syncWatermarkSpec No-Op Regression
// ---------------------------------------------------------------------------

test("13. openOpenedDocument leaks zero DOM metadata when gated fail-closed, and syncWatermarkSpec avoids redundant renders", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock({
      docType: "spreadsheet",
      parts: [{ index: 0, name: "CONFIDENTIAL_LAYOFFS" }],
    });
    const controller = new LokEditorController({ ipc: bus.ipc });

    const makeSecretXlsx = (overrides = {}) => {
      const resp = makeSampleOpenResponse("spreadsheet", "xlsx", overrides);
      resp.document.original_filename = "TOP_SECRET_MERGER_Q4.xlsx";
      resp.metadata.parts = [{ index: 0, name: "CONFIDENTIAL_LAYOFFS" }];
      if (overrides.expired) {
        resp.watermark_spec.claim_expires_at = "2020-01-01T00:00:00.000Z";
      }
      return resp;
    };

    const assertNoDomLeak = () => {
      const card = controller.getElement();
      assert.equal(card.classList.contains("lok-card-hidden"), true, "card MUST stay hidden");
      assert.equal(controller.getActiveDocument(), null, "activeDocument MUST remain null");
      const allText = card
        .querySelectorAll(() => true)
        .map((n) => n.textContent)
        .join(" ");
      assert.equal(allText.includes("TOP_SECRET_MERGER_Q4"), false, "filename MUST NOT leak into DOM");
      assert.equal(allText.includes("CONFIDENTIAL_LAYOFFS"), false, "sheet name MUST NOT leak into DOM");
    };

    // Case A: displayProtectionBlocked = true
    controller.setDisplayProtectionBlocked(true);
    assert.equal(await controller.openOpenedDocument(makeSecretXlsx(), "sess-1"), false);
    assertNoDomLeak();
    controller.setDisplayProtectionBlocked(false);

    // Case B: unverified mandatory watermark
    assert.equal(
      await controller.openOpenedDocument(
        makeSecretXlsx({ serverVerified: false }),
        "sess-1",
      ),
      false,
    );
    assertNoDomLeak();

    // Case C: expired watermark claim
    assert.equal(
      await controller.openOpenedDocument(makeSecretXlsx({ expired: true }), "sess-1"),
      false,
    );
    assertNoDomLeak();

    // Case D: Valid open -> subsequent syncWatermarkSpec when already passing must NOT re-render tiles!
    const valid = makeSecretXlsx();
    assert.equal(await controller.openOpenedDocument(valid, "sess-1"), true);
    const tileCountAfterOpen = bus.calls.renderTile.length;
    controller.syncWatermarkSpec(
      valid.document.document_session_id,
      valid.watermark_spec,
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      bus.calls.renderTile.length,
      tileCountAfterOpen,
      "redundant syncWatermarkSpec when already passing MUST NOT re-render tiles",
    );
    controller.purgeLocalOnly("cleanup");
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 14: Mid-Flight Zoom Stale Tile Zeroization & Discarding
// ---------------------------------------------------------------------------

test("14. Mid-flight zoom change zeroes and discards late old-zoom tiles without caching or painting", async () => {
  const restore = installMockDomGlobals();
  try {
    const pendingZoom100 = [];
    let deferFirstBatch = true;

    const bus = createEventBusIpcMock({
      ipc: {
        lokRenderTile: (req) => {
          const rgba = new Uint8ClampedArray(
            req.canvas_width_px * req.canvas_height_px * 4,
          ).fill(deferFirstBatch ? 0x99 : 0x44);
          if (deferFirstBatch) {
            return new Promise((resolve) => {
              pendingZoom100.push({
                rgba,
                resolve: () =>
                  resolve({
                    width: req.canvas_width_px,
                    height: req.canvas_height_px,
                    rgba,
                  }),
              });
            });
          }
          return Promise.resolve({
            width: req.canvas_width_px,
            height: req.canvas_height_px,
            rgba,
          });
        },
      },
    });

    const controller = new LokEditorController({ ipc: bus.ipc });
    const openPromise = controller.openOpenedDocument(
      makeSampleOpenResponse("text", "docx"),
      "sess-1",
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(pendingZoom100.length > 0, "zoom 1.0 tiles should be in-flight");

    // Change zoom to 1.5 while zoom 1.0 tiles are still in-flight!
    deferFirstBatch = false;
    await controller.setZoom(1.5);
    const ctx = controller.getTileCanvas().getContext("2d");
    const paintsAfterZoom150 = ctx.putImageDataCalls.length;
    const cacheSizeAfterZoom150 = controller.getTileCache().size;
    assert.ok(cacheSizeAfterZoom150 > 0);

    // Resolve all stale zoom 1.0 tiles AFTER zoom changed to 1.5!
    for (const item of pendingZoom100) {
      item.resolve();
    }
    await openPromise;

    for (const item of pendingZoom100) {
      assert.equal(
        item.rgba.every((b) => b === 0),
        true,
        "stale old-zoom RGBA buffer MUST be zeroed via fill(0)",
      );
    }
    assert.equal(
      ctx.putImageDataCalls.length,
      paintsAfterZoom150,
      "stale old-zoom tiles MUST NOT paint onto zoomed canvas",
    );
    assert.equal(
      controller.getTileCache().size,
      cacheSizeAfterZoom150,
      "stale old-zoom tiles MUST NOT enter tileCache",
    );
    controller.purgeLocalOnly("cleanup");
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 15: Card-Wide DLP Clipboard/ContextMenu/Drag/SelectStart + Ctrl+Shift+V + keyup
// ---------------------------------------------------------------------------

test("15. Card-wide DLP blocks clipboard/contextmenu/drag/selectstart on renameSheetInput/fontSizeSelect/titleEl, blocks Ctrl+Shift+V, and suppresses keyup leaks", async () => {
  const restore = installMockDomGlobals();
  try {
    const bus = createEventBusIpcMock({
      docType: "spreadsheet",
      parts: [{ index: 0, name: "CONFIDENTIAL_LAYOFFS" }],
    });
    const controller = new LokEditorController({ ipc: bus.ipc });
    const openResp = makeSampleOpenResponse("spreadsheet", "xlsx");
    openResp.document.original_filename = "TOP_SECRET_MERGER_Q4.xlsx";
    openResp.metadata.parts = [{ index: 0, name: "CONFIDENTIAL_LAYOFFS" }];
    assert.equal(await controller.openOpenedDocument(openResp, "sess-1"), true);

    const card = controller.getElement();
    const ribbon = controller.getRibbonController();
    const viewport = controller
      .getWatermarkHostElement()
      .querySelectorAll((n) => n.classList.contains("lok-canvas-viewport"))[0];
    const titleEl = card.querySelectorAll((n) =>
      n.classList.contains("lok-card-title"),
    )[0];
    const passphraseInputs = card.querySelectorAll((n) =>
      n.classList.contains("lok-passphrase-input") ||
      (n.tagName === "INPUT" && n.type === "password"),
    );
    assert.equal(
      passphraseInputs.length,
      0,
      "Wave 2 LOK editor card must render ZERO persistent passphrase inputs",
    );
    const fontSizeSelect = ribbon.ribbonEl.querySelectorAll(
      (n) => n.tagName === "SELECT",
    )[1] ?? ribbon.ribbonEl.querySelectorAll((n) => n.tagName === "SELECT")[0];
    const formulaInput = ribbon.formulaBarEl.querySelectorAll((n) =>
      n.classList.contains("lok-formula-input"),
    )[0];
    const cellAddressInput = ribbon.formulaBarEl.querySelectorAll((n) =>
      n.classList.contains("lok-cell-address-input"),
    )[0];
    const sheetTab = ribbon.sheetTabsEl.querySelectorAll((n) =>
      n.classList.contains("lok-sheet-tab"),
    )[0];
    const renameBtn = ribbon.sheetTabsEl.querySelectorAll(
      (n) => n.tagName === "BUTTON" && n.textContent === "Rename",
    )[0];
    assert.ok(renameBtn, "Rename button must exist");
    renameBtn.dispatchEvent({ type: "click" });
    const renameSheetInput = ribbon.promptHostEl.querySelectorAll(
      (n) => n.tagName === "INPUT",
    )[0];
    assert.ok(viewport && titleEl && fontSizeSelect && formulaInput && cellAddressInput && sheetTab && renameSheetInput);

    const makeEvt = (type, props = {}) => ({
      type,
      key: "",
      code: "",
      ctrlKey: false,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      preventDefault() {
        this._prevented = true;
      },
      stopImmediatePropagation() {
        this._stoppedImmediate = true;
      },
      stopPropagation() {
        this._stopped = true;
      },
      ...props,
    });

    // 1. All 10 clipboard shortcuts (including Ctrl+Shift+V & non-Latin Russian layout)
    // MUST be blocked on BOTH outside-stage (.lok-card) elements AND inside-stage elements.
    const clipboardShortcuts = [
      { key: "c", code: "KeyC", ctrlKey: true, uno: ".uno:Copy" },
      { key: "x", code: "KeyX", ctrlKey: true, uno: ".uno:Cut" },
      { key: "v", code: "KeyV", ctrlKey: true, uno: ".uno:Paste" },
      { key: "V", code: "KeyV", ctrlKey: true, shiftKey: true, uno: ".uno:Paste" },
      { key: "Insert", code: "Insert", ctrlKey: true, uno: ".uno:Copy" },
      { key: "Delete", code: "Delete", shiftKey: true, uno: ".uno:Cut" },
      { key: "Insert", code: "Insert", shiftKey: true, uno: ".uno:Paste" },
      { key: "с", code: "KeyC", ctrlKey: true, uno: ".uno:Copy" },
      { key: "ч", code: "KeyX", ctrlKey: true, uno: ".uno:Cut" },
      { key: "м", code: "KeyV", ctrlKey: true, uno: ".uno:Paste" },
    ];

    // Outside stageFrameEl: MUST be prevented AND MUST NOT fire UNO commands!
    for (const [label, target] of [
      ["renameSheetInput", renameSheetInput],
      ["fontSizeSelect", fontSizeSelect],
      ["titleEl", titleEl],
    ]) {
      const unoBefore = bus.calls.postUno.length;
      for (const sc of clipboardShortcuts) {
        const e = makeEvt("keydown", sc);
        target.dispatchEvent(e);
        assert.equal(
          e._prevented,
          true,
          `${label} MUST block shortcut ${sc.code}/${sc.key} (shift=${sc.shiftKey ?? false})`,
        );
      }
      assert.equal(
        bus.calls.postUno.length,
        unoBefore,
        `${label} outside stageFrame MUST block fail-closed without dispatching UNO`,
      );
    }

    // Inside stageFrameEl (formulaInput, cellAddressInput, viewport): MUST prevent AND route to UNO!
    for (const [label, target] of [
      ["formulaInput", formulaInput],
      ["cellAddressInput", cellAddressInput],
      ["viewport", viewport],
    ]) {
      for (const sc of clipboardShortcuts) {
        const unoBefore = bus.calls.postUno.length;
        const e = makeEvt("keydown", sc);
        target.dispatchEvent(e);
        assert.equal(
          e._prevented,
          true,
          `${label} MUST block shortcut ${sc.code}/${sc.key} (shift=${sc.shiftKey ?? false})`,
        );
        assert.equal(
          bus.calls.postUno.length,
          unoBefore + 1,
          `${label} inside stageFrame MUST route ${sc.code} to ${sc.uno}`,
        );
        assert.equal(bus.calls.postUno.at(-1)?.command, sc.uno);
      }
    }

    // 2. All 8 DOM events MUST be blocked on card elements (outside & inside stageFrame)
    const domEvents = [
      "copy",
      "cut",
      "paste",
      "contextmenu",
      "dragstart",
      "dragover",
      "drop",
      "selectstart",
    ];
    for (const [label, target] of [
      ["renameSheetInput", renameSheetInput],
      ["fontSizeSelect", fontSizeSelect],
      ["titleEl", titleEl],
      ["formulaInput", formulaInput],
      ["sheetTab", sheetTab],
      ["viewport", viewport],
    ]) {
      for (const evtType of domEvents) {
        let cleared = false;
        const e = makeEvt(evtType, {
          clipboardData: {
            clearData() {
              cleared = true;
            },
            setData() {},
          },
        });
        target.dispatchEvent(e);
        assert.equal(
          e._prevented,
          true,
          `${label} MUST prevent DOM ${evtType}`,
        );
        if (evtType === "copy" || evtType === "cut" || evtType === "paste") {
          assert.equal(cleared, true, `${label} MUST clear clipboardData on ${evtType}`);
        }
      }
    }

    // 3. No passphrase input exemption exists anymore; card-wide DLP applies uniformly.

    // 4. keyup on canvasViewportEl MUST NOT forward blocked DLP shortcuts to lokPostKey
    const postKeyBefore = bus.calls.postKey.length;
    for (const blockedUp of [
      { key: "F12", code: "F12" },
      { key: "s", code: "KeyS", ctrlKey: true },
      { key: "c", code: "KeyC", ctrlKey: true },
      { key: "v", code: "KeyV", ctrlKey: true },
      { key: "V", code: "KeyV", ctrlKey: true, shiftKey: true },
    ]) {
      viewport.dispatchEvent(makeEvt("keyup", blockedUp));
    }
    assert.equal(
      bus.calls.postKey.length,
      postKeyBefore,
      "blocked shortcuts MUST NOT emit key_up IPC calls",
    );

    controller.purgeLocalOnly("cleanup");
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 16: window.print / Listener / DOM Leak Prevention & Watermark Gate Parity
// ---------------------------------------------------------------------------

test("16. Fail-closed onViewportOpen purge, mid-open listener rejection, and doc.watermark_required=false all prevent window.print/listener/DOM leaks", async () => {
  const restore = installMockDomGlobals();
  try {
    const makeSecretXlsx = (overrides = {}) => {
      const resp = makeSampleOpenResponse("spreadsheet", "xlsx", overrides);
      resp.document.original_filename = "TOP_SECRET_MERGER_Q4.xlsx";
      resp.metadata.parts = [{ index: 0, name: "CONFIDENTIAL_LAYOFFS" }];
      return resp;
    };

    const assertCleanState = (controller) => {
      const card = controller.getElement();
      assert.equal(card.classList.contains("lok-card-hidden"), true, "card MUST be hidden");
      assert.equal(controller.getActiveDocument(), null, "activeDocument MUST be null");
      assert.equal(
        globalThis.window.print,
        globalThis.window._originalPrint,
        "window.print MUST be restored (not hijacked)",
      );
      assert.equal(
        globalThis.window._countWindowListeners(),
        0,
        "ZERO global window listeners may leak",
      );
      const allText = card
        .querySelectorAll(() => true)
        .map((n) => n.textContent)
        .join(" ");
      assert.equal(allText.includes("TOP_SECRET_MERGER_Q4"), false, "filename MUST NOT leak");
      assert.equal(allText.includes("CONFIDENTIAL_LAYOFFS"), false, "sheet name MUST NOT leak");
    };

    // Case A: onViewportOpen synchronously calls purgeLocalOnly (matching main.ts fail-closed watermark attach)
    {
      const bus = createEventBusIpcMock({ docType: "spreadsheet" });
      let ctrl;
      ctrl = new LokEditorController({
        ipc: bus.ipc,
        onViewportOpen: () => {
          ctrl.purgeLocalOnly("watermark_overlay_failed");
        },
      });
      const ok = await ctrl.openOpenedDocument(makeSecretXlsx(), "sess-1");
      assert.equal(ok, false);
      assertCleanState(ctrl);
    }

    // Case B: attachLokEventListeners rejects mid-open -> partial listeners unlistened, DOM & window.print cleaned
    {
      let unlistenedCount = 0;
      const bus = createEventBusIpcMock({
        docType: "spreadsheet",
        ipc: {
          listenInvalidateTiles: async () => () => {
            unlistenedCount += 1;
          },
          listenCursor: async () => () => {
            unlistenedCount += 1;
          },
          listenSelection: async () => () => {
            unlistenedCount += 1;
          },
          listenStateChanged: async () => () => {
            unlistenedCount += 1;
          },
          listenCellFormula: async () => () => {
            unlistenedCount += 1;
          },
          listenCellAddress: async () => () => {
            unlistenedCount += 1;
          },
          listenDocumentSizeChanged: async () => () => {
            unlistenedCount += 1;
          },
          listenPartsChanged: async () => {
            throw new Error("simulated event listener registration failure");
          },
        },
      });
      const ctrl = new LokEditorController({ ipc: bus.ipc });
      const ok = await ctrl.openOpenedDocument(makeSecretXlsx(), "sess-1");
      assert.equal(ok, false, "mid-open listener failure MUST return false cleanly");
      assert.equal(
        unlistenedCount,
        7,
        "all 7 partially registered listeners MUST be unlistened on rejection",
      );
      assertCleanState(ctrl);
    }

    // Case C: doc.watermark_required === false MUST still enforce spec.watermark_required,
    // claim_expires_at, and spec.document_session_id matching desktopSecurityGuards.ts!
    {
      const bus = createEventBusIpcMock({ docType: "spreadsheet" });
      const ctrl = new LokEditorController({ ipc: bus.ipc });

      // C1: doc.watermark_required=false, spec.watermark_required=true, server_verified=false
      const c1 = makeSecretXlsx({ serverVerified: false });
      c1.document.watermark_required = false;
      c1.watermark_spec.watermark_required = true;
      assert.equal(await ctrl.openOpenedDocument(c1, "sess-1"), false);
      assertCleanState(ctrl);

      // C2: doc.watermark_required=false, expired claim_expires_at
      const c2 = makeSecretXlsx();
      c2.document.watermark_required = false;
      c2.watermark_spec.watermark_required = false;
      c2.watermark_spec.claim_expires_at = "2020-01-01T00:00:00.000Z";
      assert.equal(await ctrl.openOpenedDocument(c2, "sess-1"), false);
      assertCleanState(ctrl);

      // C3: doc.watermark_required=false, mismatched document_session_id
      const c3 = makeSecretXlsx();
      c3.document.watermark_required = false;
      c3.watermark_spec.watermark_required = false;
      c3.watermark_spec.document_session_id = "other-doc-id";
      assert.equal(await ctrl.openOpenedDocument(c3, "sess-1"), false);
      assertCleanState(ctrl);
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 17: lokCoords Finite-Input Infinite-Loop DoS & Infinity + lokIpc Edge Cases
// ---------------------------------------------------------------------------

test("17. lokCoords avoids infinite loop & Infinity on finite extremes, and lokIpc handles detached ArrayBuffer & NaN maxDimensionPx", () => {
  // 1. Finite-input infinite-loop DoS vector MUST return [] immediately
  const startMs = performance.now();
  const hungGrid = computeVisibleTileGrid({
    part: 0,
    docWidthTwips: 100,
    docHeightTwips: 1e22,
    scrollXCss: 1e20,
    scrollYCss: 1e20,
    viewportWidthCss: 800,
    viewportHeightCss: 600,
    zoom: 1.0,
    dpr: 1,
  });
  const elapsedMs = performance.now() - startMs;
  assert.deepEqual(hungGrid, []);
  assert.ok(elapsedMs < 200, `computeVisibleTileGrid must terminate immediately (took ${elapsedMs}ms)`);

  // 2. Scalar helpers MUST NEVER return Infinity / -Infinity / NaN even for Number.MAX_VALUE / 1e308
  const extremes = [Number.MAX_VALUE, -Number.MAX_VALUE, 1e308, -1e308, Infinity, -Infinity, NaN];
  const zooms = [NaN, Infinity, -Infinity, 0, 0.5, 1.0, 2.0];
  for (const val of extremes) {
    for (const z of zooms) {
      assert.equal(Number.isFinite(twipsToCssPx(val, z)), true, `twipsToCssPx(${val}, ${z}) must be finite`);
      assert.equal(Number.isFinite(cssPxToTwips(val, z)), true, `cssPxToTwips(${val}, ${z}) must be finite`);
    }
  }
  assert.equal(Number.isFinite(computeFitWidthZoom(Number.MAX_VALUE, Number.MAX_VALUE, -Number.MAX_VALUE)), true);
  const devRect = twipRectToViewportDeviceRect(
    { x: 1e308, y: 1e308, width: 1e308, height: 1e308 },
    -1e308,
    -1e308,
    2.0,
    3,
  );
  assert.equal(Number.isFinite(devRect.x), true);
  assert.equal(Number.isFinite(devRect.y), true);
  assert.equal(Number.isFinite(devRect.width), true);
  assert.equal(Number.isFinite(devRect.height), true);

  // 3. Detached ArrayBuffer MUST fail closed cleanly without throwing inside finally
  const detachedForTile = new ArrayBuffer(32);
  detachedForTile.transfer();
  assert.throws(
    () => normalizeLokBinaryTilePayload(detachedForTile),
    /Detached|Truncated/,
  );
  const detachedForRgba = new ArrayBuffer(16);
  detachedForRgba.transfer();
  assert.throws(
    () => normalizeLokRgbaBytes(detachedForRgba, 2, 2),
    /Detached|mismatch/,
  );

  // 4. maxDimensionPx = NaN / 0 / -1 / 1.5 MUST fail closed AND still scrub source payload
  for (const badMax of [NaN, 0, -1, 1.5, Infinity, 4096]) {
    const tileBuf = new Uint8Array(makeBinaryTileFrame(2, 2, 0xaa));
    assert.throws(
      () => normalizeLokBinaryTilePayload(tileBuf, badMax),
      /Invalid LOK maxDimensionPx/,
    );
    assert.equal(tileBuf.every((b) => b === 0), true, "tileBuf MUST be zeroed on bad maxDimensionPx");

    const rgbaArr = Array(16).fill(0xbb);
    assert.throws(
      () => normalizeLokRgbaBytes(rgbaArr, 2, 2, badMax),
      /Invalid LOK maxDimensionPx/,
    );
    assert.equal(rgbaArr.every((b) => b === 0), true, "rgbaArr MUST be zeroed on bad maxDimensionPx");
  }
});

// ---------------------------------------------------------------------------
// Area 18: Async Races in selectPart, partsChanged Previews, and handleSave
// ---------------------------------------------------------------------------

test("18. Async races: out-of-order selectPart, partsChanged mid-flight preview, and stale handleSave across doc switch", async () => {
  const restore = installMockDomGlobals();
  try {
    // --- Case A: Out-of-order selectPart(1) resolving AFTER selectPart(2) ---
    {
      let resolvePart1;
      let resolvePart2;
      const bus = createEventBusIpcMock({
        docType: "spreadsheet",
        parts: [
          { index: 0, name: "Sheet1" },
          { index: 1, name: "Sheet2" },
          { index: 2, name: "Sheet3" },
        ],
        ipc: {
          lokSetPart: (req) =>
            new Promise((resolve) => {
              const meta = {
                doc_type: "spreadsheet",
                parts: [
                  { index: 0, name: "Sheet1" },
                  { index: 1, name: "Sheet2" },
                  { index: 2, name: "Sheet3" },
                ],
                active_part: req.part,
                width_twips: 14400,
                height_twips: 14400,
              };
              if (req.part === 1) resolvePart1 = () => resolve(meta);
              else if (req.part === 2) resolvePart2 = () => resolve(meta);
              else resolve(meta);
            }),
        },
      });
      const ctrl = new LokEditorController({ ipc: bus.ipc });
      const openResp = makeSampleOpenResponse("spreadsheet", "xlsx");
      openResp.metadata.parts = [
        { index: 0, name: "Sheet1" },
        { index: 1, name: "Sheet2" },
        { index: 2, name: "Sheet3" },
      ];
      await ctrl.openOpenedDocument(openResp, "sess-1");

      const p1 = ctrl.selectPart(1);
      const p2 = ctrl.selectPart(2);
      resolvePart2();
      await p2;
      resolvePart1();
      await p1;

      const activeTab = ctrl
        .getRibbonController()
        .sheetTabsEl.querySelectorAll((n) =>
          n.classList.contains("lok-sheet-tab-active"),
        )[0];
      assert.equal(
        activeTab?.textContent,
        "Sheet3",
        "stale selectPart(1) resolving late MUST NOT revert active part from Sheet3 (part 2)",
      );
      ctrl.purgeLocalOnly("cleanup");
    }

    // --- Case B: partsChanged mid-flight preview fetches fresh preview & zeroes stale buffer ---
    {
      const previewCalls = [];
      let resolveFirstPreview;
      let firstPreviewRgba;
      const bus = createEventBusIpcMock({
        docType: "presentation",
        parts: [{ index: 0, name: "Slide 1" }],
        ipc: {
          lokRenderPartPreview: (req) => {
            const callIdx = previewCalls.length;
            const rgba = new Uint8ClampedArray(160 * 120 * 4).fill(
              callIdx === 0 ? 0xaa : 0x55,
            );
            previewCalls.push({ req, rgba });
            if (callIdx === 0) {
              firstPreviewRgba = rgba;
              return new Promise((resolve) => {
                resolveFirstPreview = () =>
                  resolve({ width: 160, height: 120, rgba });
              });
            }
            return Promise.resolve({ width: 160, height: 120, rgba });
          },
        },
      });
      const ctrl = new LokEditorController({ ipc: bus.ipc });
      const openResp = makeSampleOpenResponse("presentation", "pptx");
      openResp.metadata.parts = [{ index: 0, name: "Slide 1" }];

      const openPromise = ctrl.openOpenedDocument(openResp, "sess-1");
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(previewCalls.length, 1, "initial slide 0 preview should be in-flight");

      // Emit partsChanged while initial preview is still in-flight!
      bus.emit("partsChanged", {
        document_session_id: openResp.document.document_session_id,
        parts: [{ index: 0, name: "Slide 1 Edited" }],
        active_part: 0,
      });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(
        previewCalls.length,
        2,
        "partsChanged MUST trigger a fresh preview fetch instead of skipping on stale in-flight key",
      );

      // Now resolve the stale first preview -> MUST be zeroed and NOT cached!
      resolveFirstPreview();
      await openPromise;
      assert.equal(
        firstPreviewRgba.every((b) => b === 0),
        true,
        "stale pre-partsChanged preview RGBA buffer MUST be zeroed via fill(0)",
      );
      const cached = ctrl.getPreviewCache().get("preview:0");
      assert.ok(cached);
      assert.equal(
        cached.rgba[0],
        0x55,
        "previewCache MUST keep the fresh post-partsChanged preview, not the stale one",
      );
      ctrl.purgeLocalOnly("cleanup");
    }

    // --- Case C: Stale handleSave from Doc A resolving after switching to Doc B ---
    {
      let resolveSaveDocA;
      const bus = createEventBusIpcMock({
        docType: "text",
        ipc: {
          lokSaveDocument: (req) =>
            new Promise((resolve) => {
              resolveSaveDocA = () =>
                resolve({
                  document_session_id: req.document_session_id,
                  document_version: 2,
                  key_version: 1,
                  rotated: false,
                });
            }),
        },
      });
      const ctrl = new LokEditorController({ ipc: bus.ipc });
      const docA = makeSampleOpenResponse("text", "docx", { docId: "doc-A" });
      await ctrl.openOpenedDocument(docA, "sess-1");

      const card = ctrl.getElement();
      const saveBtn = card.querySelectorAll(
        (n) => n.getAttribute("data-lok-save-btn") === "true",
      )[0];
      const dirtyBadge = card.querySelectorAll((n) =>
        n.classList.contains("lok-dirty-pill"),
      )[0];
      const saveStatus = card.querySelectorAll((n) =>
        n.classList.contains("lok-save-status"),
      )[0];

      saveBtn.dispatchEvent({ type: "click" });
      await new Promise((r) => setTimeout(r, 5));
      assert.ok(resolveSaveDocA, "Doc A save should be in-flight");

      // Switch to Doc B and make Doc B dirty!
      const docB = makeSampleOpenResponse("text", "docx", { docId: "doc-B" });
      await ctrl.openOpenedDocument(docB, "sess-1");
      await ctrl.dispatchUnoCommand(".uno:Bold");
      assert.equal(dirtyBadge.textContent, "Unsaved Changes");

      // Resolve stale Doc A save -> MUST NOT reset Doc B's dirty badge or save status!
      resolveSaveDocA();
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(
        dirtyBadge.textContent,
        "Unsaved Changes",
        "stale save from Doc A MUST NOT clear Doc B's dirty badge",
      );
      assert.equal(
        saveStatus.textContent,
        "",
        "stale save from Doc A MUST NOT overwrite Doc B's save status",
      );
      ctrl.purgeLocalOnly("cleanup");
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 19 (N1): Superseded Doc A Listener Rejection Preserves Doc B DLP Guards
// ---------------------------------------------------------------------------

test("19. N1: Superseded Doc A attachLokEventListeners rejection after Doc B opens preserves Doc B window.print guard, 4 window DLP listeners, and emits 0 errors", async () => {
  const restore = installMockDomGlobals();
  try {
    let rejectDocAPartsListener;
    let partsCallCount = 0;
    const errors = [];

    const bus = createEventBusIpcMock({
      docType: "text",
      ipc: {
        listenPartsChanged: () => {
          partsCallCount += 1;
          if (partsCallCount === 1) {
            return new Promise((_resolve, reject) => {
              rejectDocAPartsListener = () =>
                reject(new Error("stale Doc A listener attach failure"));
            });
          }
          return Promise.resolve(() => {});
        },
      },
    });

    const ctrl = new LokEditorController({
      ipc: bus.ipc,
      onError: (msg) => errors.push(msg),
    });

    const docA = makeSampleOpenResponse("text", "docx", { docId: "doc-A" });
    const docB = makeSampleOpenResponse("text", "docx", { docId: "doc-B" });

    const openA = ctrl.openOpenedDocument(docA, "sess-1");
    await new Promise((r) => setTimeout(r, 5));
    assert.ok(rejectDocAPartsListener, "Doc A listener attach must be pending");

    // Supersede with Doc B cleanly before Doc A's listener registration rejects.
    const okB = await ctrl.openOpenedDocument(docB, "sess-1");
    assert.equal(okB, true, "Doc B MUST open cleanly");
    assert.equal(ctrl.getActiveDocument()?.document_session_id, "doc-B");
    assert.notEqual(
      globalThis.window.print,
      globalThis.window._originalPrint,
      "Doc B window.print MUST be guarded before stale rejection",
    );
    assert.equal(globalThis.window._countWindowListeners(), 4);

    // Reject Doc A's superseded listener promise.
    rejectDocAPartsListener();
    const okA = await openA;
    assert.equal(okA, false, "Superseded Doc A open MUST return false");

    // Verify Doc B remains active with ALL DLP guards intact and ZERO errors!
    assert.equal(
      ctrl.getActiveDocument()?.document_session_id,
      "doc-B",
      "Doc B MUST remain the active document",
    );
    assert.equal(
      ctrl.getElement().classList.contains("lok-card-hidden"),
      false,
      "Doc B card MUST remain visible",
    );
    assert.notEqual(
      globalThis.window.print,
      globalThis.window._originalPrint,
      "Doc B window.print override MUST remain intact after stale Doc A rejection",
    );
    assert.equal(
      globalThis.window._countWindowListeners(),
      4,
      "All 4 global window DLP listeners MUST remain intact on Doc B",
    );
    assert.equal(
      errors.length,
      0,
      "Superseded Doc A rejection MUST emit 0 errors while Doc B is active",
    );

    // Confirm calling window.print() while Doc B is open is still blocked fail-closed
    // and NEVER invokes native print!
    globalThis.window.print();
    assert.equal(
      globalThis.window._getNativePrintCalls(),
      0,
      "Native window.print MUST NOT be called while Doc B is guarded",
    );
    assert.equal(
      ctrl.getActiveDocument(),
      null,
      "Intact print guard MUST purge Doc B fail-closed on window.print()",
    );
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 20 (N2): Cross-Document IME Plaintext Injection & Stale Mutation Guards
// ---------------------------------------------------------------------------

test("20. N2: Cross-document IME compositionend leaks 0 keys to Doc B, and stale Doc A UNO/formula mutations & errors leave clean Doc B untouched", async () => {
  const restore = installMockDomGlobals();
  try {
    // --- Case N2a: postCommittedText mid-IME switch from Doc A to Doc B ---
    {
      const postedKeys = [];
      const errors = [];
      let resolveFirstKey;
      const bus = createEventBusIpcMock({
        docType: "text",
        ipc: {
          lokPostKey: (req) => {
            postedKeys.push({
              doc: req.document_session_id,
              type: req.event_type,
              char: String.fromCodePoint(req.char_code),
            });
            if (postedKeys.length === 1) {
              return new Promise((resolve) => {
                resolveFirstKey = () => resolve({ ok: true });
              });
            }
            return Promise.resolve({ ok: true });
          },
        },
      });

      const ctrl = new LokEditorController({
        ipc: bus.ipc,
        onError: (msg) => errors.push(msg),
      });
      const docA = makeSampleOpenResponse("text", "docx", {
        docId: "doc-SECRET-A",
      });
      const docB = makeSampleOpenResponse("text", "docx", {
        docId: "doc-OTHER-B",
      });
      assert.equal(await ctrl.openOpenedDocument(docA, "sess-1"), true);

      const viewport = ctrl
        .getWatermarkHostElement()
        .querySelectorAll((n) => n.classList.contains("lok-canvas-viewport"))[0];
      const dirtyBadge = ctrl
        .getElement()
        .querySelectorAll((n) => n.classList.contains("lok-dirty-pill"))[0];

      // Trigger IME compositionend with multi-character secret text on Doc A.
      viewport.dispatchEvent({ type: "compositionend", data: "XYZ" });
      await new Promise((r) => setTimeout(r, 5));
      assert.equal(postedKeys.length, 1);
      assert.equal(postedKeys[0].doc, "doc-SECRET-A");
      assert.ok(resolveFirstKey);

      // Switch to clean Doc B while Doc A's first key_input is still in flight.
      assert.equal(await ctrl.openOpenedDocument(docB, "sess-1"), true);
      assert.equal(dirtyBadge.textContent, "Saved");

      // Resolve Doc A's in-flight key_input -> MUST break loop and leak 0 keys to Doc B!
      resolveFirstKey();
      await new Promise((r) => setTimeout(r, 15));

      const leakedToDocB = postedKeys.filter((k) => k.doc === "doc-OTHER-B");
      assert.equal(
        leakedToDocB.length,
        0,
        `ZERO IME key_input/key_up events may leak into Doc B (got ${JSON.stringify(leakedToDocB)})`,
      );
      assert.equal(
        postedKeys.length,
        1,
        "Only the initial in-flight key_input on Doc A may have been sent",
      );
      assert.equal(
        dirtyBadge.textContent,
        "Saved",
        "Stale Doc A key_input resolution MUST NOT mark clean Doc B dirty",
      );
      assert.equal(errors.length, 0);
      ctrl.purgeLocalOnly("cleanup");
    }

    // --- Case N2b: Stale dispatchUnoCommand & commitCellFormula (resolve & reject) from Doc A ---
    {
      let resolveDocAUno;
      let rejectDocAUno;
      let resolveDocAFormula;
      let rejectDocAFormula;
      let unoCalls = 0;
      let formulaCalls = 0;
      let docBTileRenders = 0;
      const errors = [];

      const bus = createEventBusIpcMock({
        docType: "spreadsheet",
        ipc: {
          lokPostUnoCommand: () => {
            unoCalls += 1;
            if (unoCalls === 1) {
              return new Promise((resolve) => {
                resolveDocAUno = () => resolve({ ok: true });
              });
            }
            return new Promise((_resolve, reject) => {
              rejectDocAUno = () => reject(new Error("stale Doc A UNO error"));
            });
          },
          lokSetCellFormula: () => {
            formulaCalls += 1;
            if (formulaCalls === 1) {
              return new Promise((resolve) => {
                resolveDocAFormula = () => resolve({ ok: true });
              });
            }
            return new Promise((_resolve, reject) => {
              rejectDocAFormula = () =>
                reject(new Error("stale Doc A formula error"));
            });
          },
          lokRenderTile: async (req) => {
            if (req.document_session_id === "doc-B") {
              docBTileRenders += 1;
            }
            return {
              width: req.canvas_width_px,
              height: req.canvas_height_px,
              rgba: new Uint8ClampedArray(
                req.canvas_width_px * req.canvas_height_px * 4,
              ).fill(0x42),
            };
          },
        },
      });

      const ctrl = new LokEditorController({
        ipc: bus.ipc,
        onError: (msg) => errors.push(msg),
      });
      const docA = makeSampleOpenResponse("spreadsheet", "xlsx", {
        docId: "doc-A",
      });
      const docB = makeSampleOpenResponse("spreadsheet", "xlsx", {
        docId: "doc-B",
      });

      assert.equal(await ctrl.openOpenedDocument(docA, "sess-1"), true);

      // Fire 2 UNO commands (1 resolve, 1 reject) and 2 formula commits (1 resolve, 1 reject) on Doc A.
      const unoResolveP = ctrl.dispatchUnoCommand(".uno:Bold");
      const unoRejectP = ctrl.dispatchUnoCommand(".uno:Italic");
      const formulaResolveP = ctrl.commitCellFormula("A1", "=SUM(B1:B2)");
      const formulaRejectP = ctrl.commitCellFormula("A2", "=1/0");
      await new Promise((r) => setTimeout(r, 5));

      // Switch to clean Doc B and verify Doc B's tiles are cached.
      assert.equal(await ctrl.openOpenedDocument(docB, "sess-1"), true);
      const dirtyBadge = ctrl
        .getElement()
        .querySelectorAll((n) => n.classList.contains("lok-dirty-pill"))[0];
      assert.equal(dirtyBadge.textContent, "Saved");
      const cachedTilesBefore = ctrl.getTileCache().size;
      assert.ok(cachedTilesBefore > 0, "Doc B should have cached tiles");
      const docBRendersBefore = docBTileRenders;

      // Settle all 4 stale Doc A mutations while clean Doc B is active.
      resolveDocAUno();
      rejectDocAUno();
      resolveDocAFormula();
      rejectDocAFormula();
      await Promise.all([
        unoResolveP,
        unoRejectP,
        formulaResolveP,
        formulaRejectP,
      ]);

      assert.equal(
        dirtyBadge.textContent,
        "Saved",
        "Stale Doc A UNO & formula resolutions MUST NOT mark clean Doc B dirty",
      );
      assert.equal(
        ctrl.getTileCache().size,
        cachedTilesBefore,
        "Stale Doc A formula commit MUST NOT invalidate Doc B's tile cache",
      );
      assert.equal(
        docBTileRenders,
        docBRendersBefore,
        "Stale Doc A mutations MUST NOT trigger extra tile renders on Doc B",
      );
      assert.equal(
        errors.length,
        0,
        "Stale Doc A UNO & formula rejections MUST emit 0 errors on Doc B",
      );
      ctrl.purgeLocalOnly("cleanup");
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 21 (N3): invalidateTiles Mid-Flight Tile Render Refetches & Zeroes Stale
// ---------------------------------------------------------------------------

test("21. N3: invalidateTiles during in-flight lokRenderTile immediately refetches fresh tile, zeroes & discards stale pre-edit buffer, and caches/paints fresh tile", async () => {
  const restore = installMockDomGlobals();
  try {
    const tile00Calls = [];
    let resolveStaleTile;
    let staleTileRgba;
    let resolveFreshTile;

    const bus = createEventBusIpcMock({
      docType: "text",
      ipc: {
        lokRenderTile: (req) => {
          const isTile00 =
            req.tile_pos_x_twips === 0 && req.tile_pos_y_twips === 0;
          if (!isTile00) {
            return Promise.resolve({
              width: req.canvas_width_px,
              height: req.canvas_height_px,
              rgba: new Uint8ClampedArray(
                req.canvas_width_px * req.canvas_height_px * 4,
              ).fill(0x22),
            });
          }
          const callNum = tile00Calls.length;
          const rgba = new Uint8ClampedArray(
            req.canvas_width_px * req.canvas_height_px * 4,
          ).fill(callNum === 0 ? 0x11 : 0x99);
          tile00Calls.push({ req, rgba });
          if (callNum === 0) {
            staleTileRgba = rgba;
            return new Promise((resolve) => {
              resolveStaleTile = () =>
                resolve({
                  width: req.canvas_width_px,
                  height: req.canvas_height_px,
                  rgba,
                });
            });
          }
          return new Promise((resolve) => {
            resolveFreshTile = () =>
              resolve({
                width: req.canvas_width_px,
                height: req.canvas_height_px,
                rgba,
              });
          });
        },
      },
    });

    const ctrl = new LokEditorController({ ipc: bus.ipc });
    const openResp = makeSampleOpenResponse("text", "docx", {
      docId: "doc-edit-race",
    });
    // Single-tile small document so (0,0) is cleanly isolated and deterministic.
    openResp.metadata.width_twips = 2000;
    openResp.metadata.height_twips = 2000;
    const expectedTileKey = computeVisibleTileGrid({
      part: 0,
      docWidthTwips: 2000,
      docHeightTwips: 2000,
      scrollXCss: 0,
      scrollYCss: 0,
      viewportWidthCss: 960,
      viewportHeightCss: 640,
      zoom: 1.0,
      dpr: 2,
    })[0].key;

    const openP = ctrl.openOpenedDocument(openResp, "sess-1");
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      tile00Calls.length,
      1,
      "Initial pre-edit tile (0,0) must be in flight",
    );
    assert.ok(resolveStaleTile);

    // Emit invalidateTiles while the pre-edit tile render is STILL in flight!
    bus.emit("invalidateTiles", {
      document_session_id: "doc-edit-race",
      part: 0,
      rect_twips: null,
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      tile00Calls.length,
      2,
      "invalidateTiles MUST immediately refetch fresh post-edit tile even while pre-edit tile is in flight",
    );
    assert.ok(resolveFreshTile);

    // Resolve stale pre-edit tile FIRST (while fresh tile is still in flight) to also verify
    // stale finally does NOT interfere with fresh tile's generation-keyed inFlightTileKeys!
    resolveStaleTile();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      staleTileRgba.every((b) => b === 0),
      true,
      "Stale pre-edit tile RGBA buffer MUST be zeroed via fill(0)",
    );
    assert.equal(
      ctrl.getTileCache().get(expectedTileKey),
      undefined,
      "Stale pre-edit tile MUST NOT be inserted into tileCache",
    );

    // Now resolve the fresh post-edit tile.
    resolveFreshTile();
    await openP;
    await new Promise((r) => setTimeout(r, 10));

    const cached = ctrl.getTileCache().get(expectedTileKey);
    assert.ok(cached, "Fresh post-edit tile MUST be cached");
    assert.equal(
      cached.rgba[0],
      0x99,
      "tileCache MUST hold fresh post-edit pixels (0x99), not stale pre-edit pixels (0x11)",
    );
    const tileCtx = ctrl.getTileCanvas().getContext("2d");
    const lastPut = tileCtx.putImageDataCalls.at(-1);
    assert.ok(lastPut, "Fresh post-edit tile MUST be painted to canvas");
    assert.equal(
      lastPut.firstPixel[0],
      0x99,
      "Last painted tile pixel MUST be fresh post-edit 0x99",
    );
    ctrl.purgeLocalOnly("cleanup");
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 22 (N4): Mid-Render Fail-Closed Purge Makes openOpenedDocument Return false
// ---------------------------------------------------------------------------

test("22. N4: purgeLocalOnly firing during renderVisibleTiles or renderAllSlidePreviews causes openOpenedDocument to return false", async () => {
  const restore = installMockDomGlobals();
  try {
    // Case A: purgeLocalOnly during await renderVisibleTiles()
    {
      let ctrl;
      let purgedOnce = false;
      const bus = createEventBusIpcMock({
        docType: "text",
        ipc: {
          lokRenderTile: async (req) => {
            if (!purgedOnce) {
              purgedOnce = true;
              ctrl.purgeLocalOnly("display_protection_failed");
            }
            return {
              width: req.canvas_width_px,
              height: req.canvas_height_px,
              rgba: new Uint8ClampedArray(
                req.canvas_width_px * req.canvas_height_px * 4,
              ).fill(0x77),
            };
          },
        },
      });
      ctrl = new LokEditorController({ ipc: bus.ipc });
      const openResp = makeSampleOpenResponse("text", "docx", {
        docId: "doc-purge-tile",
      });
      const ok = await ctrl.openOpenedDocument(openResp, "sess-1");
      assert.equal(
        ok,
        false,
        "openOpenedDocument MUST return false when purged during renderVisibleTiles",
      );
      assert.equal(ctrl.getActiveDocument(), null);
      assert.equal(
        ctrl.getElement().classList.contains("lok-card-hidden"),
        true,
      );
    }

    // Case B: purgeLocalOnly during await renderAllSlidePreviews()
    {
      let ctrl;
      let purgedOnce = false;
      const bus = createEventBusIpcMock({
        docType: "presentation",
        parts: [{ index: 0, name: "Slide 1" }],
        ipc: {
          lokRenderPartPreview: async () => {
            if (!purgedOnce) {
              purgedOnce = true;
              ctrl.purgeLocalOnly("watermark_tamper_detected");
            }
            return {
              width: 160,
              height: 120,
              rgba: new Uint8ClampedArray(160 * 120 * 4).fill(0x88),
            };
          },
        },
      });
      ctrl = new LokEditorController({ ipc: bus.ipc });
      const openResp = makeSampleOpenResponse("presentation", "pptx", {
        docId: "doc-purge-preview",
      });
      openResp.metadata.parts = [{ index: 0, name: "Slide 1" }];
      const ok = await ctrl.openOpenedDocument(openResp, "sess-1");
      assert.equal(
        ok,
        false,
        "openOpenedDocument MUST return false when purged during renderAllSlidePreviews",
      );
      assert.equal(ctrl.getActiveDocument(), null);
      assert.equal(
        ctrl.getElement().classList.contains("lok-card-hidden"),
        true,
      );
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 23 (N5): Detached-Buffer TypedArray Views Throw Fail-Closed Error
// ---------------------------------------------------------------------------

test("23. N5: Detached-buffer Uint8Array and Uint8ClampedArray passed to normalizeLokRgbaBytes throw fail-closed Error (not raw TypeError)", () => {
  const ab1 = new ArrayBuffer(16);
  const detachedU8 = new Uint8Array(ab1);
  ab1.transfer();

  assert.throws(
    () => normalizeLokRgbaBytes(detachedU8, 2, 2),
    (err) => {
      assert.equal(
        err instanceof Error,
        true,
        "must throw an Error instance",
      );
      assert.equal(
        err instanceof TypeError,
        false,
        "must NOT leak raw TypeError on detached Uint8Array",
      );
      assert.match(
        err.message,
        /Detached or unreadable LOK RGBA view rejected fail-closed\./,
      );
      return true;
    },
  );

  const ab2 = new ArrayBuffer(16);
  const detachedU8Clamped = new Uint8ClampedArray(ab2);
  ab2.transfer();

  assert.throws(
    () => normalizeLokRgbaBytes(detachedU8Clamped, 2, 2),
    (err) => {
      assert.equal(
        err instanceof Error,
        true,
        "must throw an Error instance",
      );
      assert.equal(
        err instanceof TypeError,
        false,
        "must NOT leak raw TypeError on detached Uint8ClampedArray",
      );
      assert.match(
        err.message,
        /Detached or unreadable LOK RGBA view rejected fail-closed\./,
      );
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// Area 24 (PR2 Item 5): HiDPI >2048px Backing-Store Clamp Uniform Scaling
// ---------------------------------------------------------------------------

test("24. PR2 Item 5: HiDPI windows exceeding 2048 backing px (1400x900 @ DPR 2, portrait, ultrawide) scale uniformly across tiles, overlay, and pointer-to-twips", async () => {
  // 1. Pure math verification
  const landscape = computeEffectiveCanvasMetrics(1400, 900, 2);
  assert.equal(landscape.backingWidth, 2048);
  assert.equal(landscape.backingHeight, Math.round(900 * (2048 / 1400)));
  assert.ok(
    Math.abs(landscape.effectiveDpr - 2048 / 1400) < 1e-6,
    `effectiveDpr must be 2048/1400, got ${landscape.effectiveDpr}`,
  );
  assert.ok(
    Math.abs(
      landscape.backingWidth / landscape.backingHeight - 1400 / 900,
    ) < 0.002,
    "aspect ratio MUST be preserved uniformly when hitting 2048px width cap",
  );

  const portrait = computeEffectiveCanvasMetrics(900, 1400, 2);
  assert.equal(portrait.backingHeight, 2048);
  assert.equal(portrait.backingWidth, Math.round(900 * (2048 / 1400)));
  assert.ok(Math.abs(portrait.effectiveDpr - 2048 / 1400) < 1e-6);

  // Ultrawide CSS > 2048px at DPR 1 requires sub-1.0 effectiveDpr (must not clamp up to 1.0!)
  const ultrawide = computeEffectiveCanvasMetrics(2560, 1000, 1);
  assert.equal(ultrawide.backingWidth, 2048);
  assert.equal(ultrawide.backingHeight, 800);
  assert.ok(Math.abs(ultrawide.effectiveDpr - 0.8) < 1e-6);
  assert.equal(clampEffectiveDpr(0.8), 0.8);

  // 2. End-to-end LokEditorController verification at 1400x900 CSS px @ DPR 2
  const restore = installMockDomGlobals();
  try {
    globalThis.window.devicePixelRatio = 2;
    const bus = createEventBusIpcMock({ docType: "text" });
    const controller = new LokEditorController({ ipc: bus.ipc });
    const card = controller.getElement();

    const viewportEl = card.querySelectorAll((n) =>
      n.className.includes("lok-canvas-viewport"),
    )[0];
    const tileCanvas = card.querySelectorAll((n) =>
      n.className.includes("lok-tile-canvas"),
    )[0];
    const overlayCanvas = card.querySelectorAll((n) =>
      n.className.includes("lok-overlay-canvas"),
    )[0];
    assert.ok(viewportEl && tileCanvas && overlayCanvas);

    // Override viewport CSS size to 1400x900 and backing rect to match CSS 1400x900.
    viewportEl.clientWidth = 1400;
    viewportEl.clientHeight = 900;
    tileCanvas.getBoundingClientRect = () => ({
      left: 100,
      top: 50,
      width: 1400,
      height: 900,
    });

    const openResp = makeSampleOpenResponse("text", "docx", {
      docId: "doc-hidpi-1400",
    });
    openResp.metadata.width_twips = 1400 * 15; // 1400 CSS px wide at zoom 1.0
    openResp.metadata.height_twips = 900 * 15; // 900 CSS px tall at zoom 1.0

    const ok = await controller.openOpenedDocument(openResp, "sess-1");
    assert.equal(ok, true);

    // Canvas backing dimensions MUST be 2048 x 1317 (NOT distorted 2048 x 1800!)
    assert.equal(tileCanvas.width, 2048);
    assert.equal(tileCanvas.height, landscape.backingHeight);
    assert.equal(overlayCanvas.width, 2048);
    assert.equal(overlayCanvas.height, landscape.backingHeight);

    // Every painted tile MUST stay inside [0..2048, 0..backingHeight] without clipping off right edge!
    const tileCtx = tileCanvas.getContext("2d");
    assert.ok(tileCtx.putImageDataCalls.length > 0, "tiles must have been painted");
    for (const paint of tileCtx.putImageDataCalls) {
      assert.ok(
        paint.dx >= 0 && paint.dx + paint.width <= tileCanvas.width + 2,
        `painted tile X (${paint.dx} + ${paint.width}) must fit inside backingWidth=${tileCanvas.width}`,
      );
      assert.ok(
        paint.dy >= 0 && paint.dy + paint.height <= tileCanvas.height + 2,
        `painted tile Y (${paint.dy} + ${paint.height}) must fit inside backingHeight=${tileCanvas.height}`,
      );
    }

    // Cursor overlay at twips (1200*15, 600*15) -> CSS (1200, 600) MUST paint at effectiveDpr,
    // NOT raw DPR 2 (which would clip at X=2400 > 2048)!
    bus.emit("cursor", {
      document_session_id: "doc-hidpi-1400",
      rect_twips: { x: 1200 * 15, y: 600 * 15, width: 30, height: 240 },
    });
    const overlayCtx = overlayCanvas.getContext("2d");
    const lastCaret = overlayCtx.fillRectCalls.at(-1);
    assert.ok(lastCaret, "cursor caret must be drawn on overlay canvas");
    assert.equal(
      lastCaret.x,
      Math.round(1200 * landscape.effectiveDpr),
      "cursor X must use uniform effectiveDpr (inside 2048px canvas)",
    );
    assert.equal(
      lastCaret.y,
      Math.round(600 * landscape.effectiveDpr),
      "cursor Y must use uniform effectiveDpr",
    );

    // Clicking at CSS (1200, 600) inside canvas (clientX=1300, clientY=650) MUST map cleanly to twips (18000, 9000)!
    tileCanvas.dispatchEvent({
      type: "mousedown",
      clientX: 100 + 1200,
      clientY: 50 + 600,
      button: 0,
      buttons: 1,
      detail: 1,
      preventDefault: () => {},
    });
    await new Promise((r) => setTimeout(r, 10));
    const mouseCall = bus.calls.postMouse.at(-1);
    assert.ok(mouseCall, "mousedown must dispatch lokPostMouse");
    assert.ok(
      Math.abs(mouseCall.x_twips - 1200 * 15) <= 15,
      `click X twips (${mouseCall.x_twips}) must stay within 1 CSS px of ${1200 * 15}`,
    );
    assert.ok(
      Math.abs(mouseCall.y_twips - 600 * 15) <= 15,
      `click Y twips (${mouseCall.y_twips}) must stay within 1 CSS px of ${600 * 15}`,
    );
    controller.purgeLocalOnly("test_cleanup");
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 25 (PR2 Item 7a): Orphaned veil-lok-worker Cleanup on UI Open Failure
// ---------------------------------------------------------------------------

test("25. PR2 Item 7a: openOpenedDocument closes orphaned Rust veil-lok-worker via lokCloseDocument on every UI failure path (error-safe)", async () => {
  const restore = installMockDomGlobals();
  try {
    // Case A: Pre-open mandatory watermark gate fails -> closes worker + doc session when requested
    {
      const bus = createEventBusIpcMock();
      const ctrl = new LokEditorController({ ipc: bus.ipc });
      const badOpen = makeSampleOpenResponse("text", "docx", {
        docId: "doc-orphan-wm",
        watermarkRequired: true,
        serverVerified: false,
      });
      const ok = await ctrl.openOpenedDocument(badOpen, "sess-1", {
        closeDocumentSessionOnFailure: true,
      });
      assert.equal(ok, false);
      assert.equal(bus.calls.closeDocument.length, 1);
      assert.deepEqual(bus.calls.closeDocument[0], {
        document_session_id: "doc-orphan-wm",
        close_document_session: true,
      });
    }

    // Case B: Synchronous fail-closed purge inside onViewportOpen -> closes worker without closing pre-existing doc session when option is false
    {
      const bus = createEventBusIpcMock();
      let ctrl;
      ctrl = new LokEditorController({
        ipc: bus.ipc,
        onViewportOpen: () => {
          ctrl.purgeLocalOnly("watermark_mount_failed");
        },
      });
      const openResp = makeSampleOpenResponse("text", "docx", {
        docId: "doc-orphan-viewport",
      });
      const ok = await ctrl.openOpenedDocument(openResp, "sess-1", {
        closeDocumentSessionOnFailure: false,
      });
      assert.equal(ok, false);
      assert.equal(bus.calls.closeDocument.length, 1);
      assert.deepEqual(bus.calls.closeDocument[0], {
        document_session_id: "doc-orphan-viewport",
        close_document_session: false,
      });
    }

    // Case C: attachLokEventListeners rejects AND lokCloseDocument itself throws -> error-safe cleanup returns false without throwing
    {
      const errors = [];
      const closeAttempts = [];
      const bus = createEventBusIpcMock({
        ipc: {
          listenCursor: async () => {
            throw new Error("simulated listener attach failure");
          },
          lokCloseDocument: async (req) => {
            closeAttempts.push(req);
            throw new Error("simulated close IPC error");
          },
        },
      });
      const ctrl = new LokEditorController({
        ipc: bus.ipc,
        onError: (msg) => errors.push(msg),
      });
      const openResp = makeSampleOpenResponse("spreadsheet", "xlsx", {
        docId: "doc-orphan-listener",
      });
      const ok = await ctrl.openOpenedDocument(openResp, "sess-1", {
        closeDocumentSessionOnFailure: true,
      });
      assert.equal(ok, false);
      assert.equal(closeAttempts.length, 1);
      assert.deepEqual(closeAttempts[0], {
        document_session_id: "doc-orphan-listener",
        close_document_session: true,
      });
      assert.ok(errors.some((e) => e.includes("simulated listener attach failure")));
    }
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// Area 26 (PR2 Item 8a): Initial LOK Events Replay on Document Open
// ---------------------------------------------------------------------------

test("26. PR2 Item 8a: openOpenedDocument replays initial_events (cursor, Calc A1 formula/address, ribbon state) immediately without waiting for live events", async () => {
  const restore = installMockDomGlobals();
  let ctrl;
  try {
    const bus = createEventBusIpcMock({ docType: "spreadsheet" });
    ctrl = new LokEditorController({ ipc: bus.ipc });
    const openResp = makeSampleOpenResponse("spreadsheet", "xlsx", {
      docId: "doc-init-events",
    });
    openResp.initial_events = [
      {
        event: EVENT_LOK_CURSOR,
        payload: {
          document_session_id: "doc-init-events",
          rect_twips: { x: 300, y: 450, width: 30, height: 240 },
        },
      },
      {
        event: EVENT_LOK_CELL_ADDRESS,
        payload: {
          document_session_id: "doc-init-events",
          cell_address: "C3",
        },
      },
      {
        event: EVENT_LOK_CELL_FORMULA,
        payload: {
          document_session_id: "doc-init-events",
          formula: "=SUM(B1:B10)",
        },
      },
      {
        event: EVENT_LOK_STATE_CHANGED,
        payload: {
          document_session_id: "doc-init-events",
          command: ".uno:Bold",
          value: "true",
        },
      },
      // Foreign document event MUST be ignored fail-closed!
      {
        event: EVENT_LOK_CELL_FORMULA,
        payload: {
          document_session_id: "doc-other-session",
          formula: "=EXFIL()",
        },
      },
    ];

    const ok = await ctrl.openOpenedDocument(openResp, "sess-1");
    assert.equal(ok, true);

    const card = ctrl.getElement();
    const cellAddrEl = card.querySelectorAll(
      (n) => n.tagName === "INPUT" && n.className.includes("lok-cell-address-input"),
    )[0];
    const formulaInput = card.querySelectorAll(
      (n) => n.tagName === "INPUT" && n.className.includes("lok-formula-input"),
    )[0];
    const boldBtn = card.querySelectorAll(
      (n) => n.getAttribute("data-lok-cmd") === ".uno:Bold",
    )[0];
    const overlayCanvas = card.querySelectorAll((n) =>
      n.className.includes("lok-overlay-canvas"),
    )[0];

    assert.equal(cellAddrEl?.value, "C3");
    assert.equal(formulaInput?.value, "=SUM(B1:B10)");
    assert.equal(
      boldBtn?.classList.contains("lok-ribbon-btn-active"),
      true,
      "initial .uno:Bold=true state event must activate ribbon toggle immediately",
    );
    const overlayCtx = overlayCanvas.getContext("2d");
    assert.ok(
      overlayCtx.fillRectCalls.length > 0,
      "initial cursor event must draw caret immediately on open",
    );
  } finally {
    ctrl?.purgeLocalOnly("test_cleanup");
    restore();
  }
});

test("27. In-place tile invalidation avoids clearRect flash while zoom/purge clear and focusCanvas tracks focus", async () => {
  const restore = installMockDomGlobals();
  let ctrl = null;
  try {
    const bus = createEventBusIpcMock({ docType: "text" });
    ctrl = new LokEditorController({ ipc: bus.ipc });
    const openResp = makeSampleOpenResponse("text", "docx", {
      docId: "doc-no-flash",
    });
    const ok = await ctrl.openOpenedDocument(openResp, "sess-1");
    assert.equal(ok, true);

    const tileCanvas = ctrl.getTileCanvas();
    const tileCtx = tileCanvas.getContext("2d");
    const clearsAfterOpen = tileCtx.clearRectCalls.length;
    assert.ok(
      clearsAfterOpen >= 1,
      "initial open must clear the tile canvas before painting",
    );

    // Simulate an in-place keystroke tile invalidation with identical viewport geometry:
    // MUST NOT call clearRect (prevents dark background flash on every keystroke).
    bus.emit("invalidateTiles", {
      document_session_id: "doc-no-flash",
      part: 0,
      rect_twips: { x: 0, y: 0, width: 4000, height: 400 },
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      tileCtx.clearRectCalls.length,
      clearsAfterOpen,
      "in-place tile invalidation must NOT clearRect the canvas",
    );

    // Zoom change alters viewport geometry and MUST clearRect to avoid stale margin pixels.
    await ctrl.setZoom(1.25);
    assert.ok(
      tileCtx.clearRectCalls.length > clearsAfterOpen,
      "zoom change must clearRect the tile canvas",
    );

    // Canvas focus helper should reflect active focus and tolerate missing DOM activeElement.
    assert.equal(typeof ctrl.focusCanvas, "function");
    assert.equal(typeof ctrl.hasCanvasFocus, "function");
    ctrl.focusCanvas();
  } finally {
    ctrl?.purgeLocalOnly("test_cleanup");
    restore();
  }
});

test("28. LOK viewport resyncs canvas backing dimensions on ResizeObserver / window resize (prevents Split View horizontal squishing) and disconnects on purge", async () => {
  const restore = installMockDomGlobals();
  const prevRO = globalThis.ResizeObserver;
  const observers = [];
  class MockResizeObserver {
    constructor(cb) {
      this.cb = cb;
      this.observed = [];
      this.disconnected = false;
      observers.push(this);
    }
    observe(el) {
      this.observed.push(el);
    }
    disconnect() {
      this.disconnected = true;
    }
    trigger() {
      if (!this.disconnected) {
        this.cb([]);
      }
    }
  }
  globalThis.ResizeObserver = MockResizeObserver;

  let ctrl = null;
  try {
    const bus = createEventBusIpcMock({ docType: "text" });
    ctrl = new LokEditorController({ ipc: bus.ipc });
    const openResp = makeSampleOpenResponse("text", "docx", {
      docId: "doc-split-resize",
    });
    const ok = await ctrl.openOpenedDocument(openResp, "sess-1");
    assert.equal(ok, true);

    const viewport = ctrl
      .getWatermarkHostElement()
      .querySelectorAll((n) => n.classList.contains("lok-canvas-viewport"))[0];
    const tileCanvas = ctrl.getTileCanvas();
    const overlayCanvas = ctrl
      .getWatermarkHostElement()
      .querySelectorAll((n) => n.className.includes("lok-overlay-canvas"))[0];

    assert.equal(observers.length, 1, "openOpenedDocument must observe canvasViewportEl with ResizeObserver");
    assert.equal(observers[0].observed[0], viewport);
    const initialW = tileCanvas.width;
    assert.ok(initialW > 600, `expected wide initial canvas width, got ${initialW}`);

    // Simulate Split View toggling on: viewport narrows from wide pane to 540px CSS width.
    const dpr = globalThis.window?.devicePixelRatio || 1;
    const expectedNarrowBackingW = Math.round(540 * dpr);
    viewport.clientWidth = 540;
    viewport.clientHeight = 520;
    observers[0].trigger();
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(
      tileCanvas.width,
      expectedNarrowBackingW,
      "tileCanvas backing width must resync immediately when viewport narrows (Split View)",
    );
    assert.equal(
      overlayCanvas.width,
      expectedNarrowBackingW,
      "overlayCanvas backing width must stay matched to tileCanvas width",
    );

    // Background-tab zero dimensions MUST be ignored so hidden tabs never clobber canvas size.
    viewport.clientWidth = 0;
    viewport.clientHeight = 0;
    observers[0].trigger();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(tileCanvas.width, expectedNarrowBackingW, "hidden 0x0 viewport must be ignored");

    // Purge/close must disconnect ResizeObserver deterministically.
    ctrl.purgeLocalOnly("test_cleanup");
    assert.equal(observers[0].disconnected, true, "purgeLocalOnly must disconnect ResizeObserver");
  } finally {
    ctrl?.purgeLocalOnly("test_cleanup");
    globalThis.ResizeObserver = prevRO;
    restore();
  }
});



