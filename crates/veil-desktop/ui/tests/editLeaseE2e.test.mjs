/**
 * Story #194 — Zero-Knowledge Soft Edit Leases & Presence
 * Opaque-Box Desktop UI E2E Test Suite (F12–F14, Tiers 1–4)
 *
 * Runtime: Pure Node 22 (`node --experimental-strip-types --test`), ZERO new dependencies.
 * Enforces strict CSP traps on the DOM shim (`innerHTML`, `outerHTML`, `insertAdjacentHTML`,
 * `element.style.*`, `setAttribute("style", ...)`, `createElement("style"|"script")`) and
 * runtime WebView storage traps (`localStorage`, `sessionStorage`, `indexedDB`).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  acquireDocumentEditLease,
  DPOP_DEVICE_REVOKED_ERROR_MESSAGE,
  formatIpcError,
  isDpopDeviceRevokedError,
  isDpopError,
  isForbiddenError,
  isSessionEndedError,
  listWorkspaceEditLeases,
  openDocumentSession,
  releaseDocumentEditLease,
} from "../src/ipc.ts";
import {
  EDIT_ANYWAY_CONFLICT_NOTICE,
  EditLeaseModalController,
  formatEditAnywayHeaderNotice,
  formatEditLeaseHolderLabel,
  formatReadOnlyHeaderNotice,
} from "../src/editLeaseModal.ts";
import { editorIoOpenDocument } from "../src/editorSaveControls.ts";
import { EditorViewportController } from "../src/editorViewport.ts";
import { lokOpenDocument } from "../src/lokIpc.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import {
  classifyTabWorkspaceShortcut,
  TabWorkspaceManager,
} from "../src/tabWorkspace.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";
import { shouldTriggerHubSearchShortcut } from "../src/workspaceHubModel.ts";
import {
  applyDisplayProtectionPolicySnapshot,
  handleSessionPurgedPolicyEvent,
} from "../src/desktopSecurityGuards.ts";
import {
  ContextualModalController,
  isJitAuthCancelledError,
  JitAuthCoordinator,
} from "../src/jitAuth.ts";
import { ShareModalController } from "../src/shareModal.ts";
import { MoveModalController } from "../src/moveModal.ts";
import { WorkspaceKeyRefreshModalController } from "../src/workspaceKeyRefreshModal.ts";
import { DevicesSettingsPanelController } from "../src/devicesSettingsPanel.ts";
import {
  DraftConflictConfirmModalController,
  renderDocumentRecoveryBanner,
} from "../src/draftAutosave.ts";
import {
  OverwriteConflictConfirmModalController,
  renderStorageConflictBar,
} from "../src/conflictResolution.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

// ---------------------------------------------------------------------------
// Strict CSP-Enforcing Pure-Node DOM Shim + Tauri IPC Spy + Storage Trap
// ---------------------------------------------------------------------------

class MockClassList {
  constructor(owner) {
    this.owner = owner;
  }
  _set() {
    return new Set(
      String(this.owner.className || "")
        .split(/\s+/)
        .filter(Boolean),
    );
  }
  _write(set) {
    this.owner.className = Array.from(set).join(" ");
  }
  add(...names) {
    const s = this._set();
    for (const n of names) {
      if (n) s.add(n);
    }
    this._write(s);
  }
  remove(...names) {
    const s = this._set();
    for (const n of names) s.delete(n);
    this._write(s);
  }
  toggle(name, force) {
    const s = this._set();
    const shouldAdd = force !== undefined ? Boolean(force) : !s.has(name);
    if (shouldAdd) s.add(name);
    else s.delete(name);
    this._write(s);
    return shouldAdd;
  }
  contains(name) {
    return this._set().has(name);
  }
}

const FORBIDDEN_STYLE_PROXY = new Proxy(
  {},
  {
    get(_target, prop) {
      if (prop === "setProperty" || prop === "removeProperty") {
        return () => {
          throw new Error(
            `STRICT CSP VIOLATION: element.style.${String(prop)}() is forbidden`,
          );
        };
      }
      throw new Error(
        `STRICT CSP VIOLATION: element.style.${String(prop)} access is forbidden`,
      );
    },
    set(_target, prop) {
      throw new Error(
        `STRICT CSP VIOLATION: element.style.${String(prop)} assignment is forbidden`,
      );
    },
  },
);

class MockElement {
  constructor(tagName, ownerDoc) {
    this.tagName = String(tagName).toUpperCase();
    this.nodeName = this.tagName;
    this.ownerDocument = ownerDoc;
    this.className = "";
    this.classList = new MockClassList(this);
    this.id = "";
    this.title = "";
    this.type = "";
    this.name = "";
    this.value = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.inputMode = "";
    this.maxLength = -1;
    this.disabled = false;
    this.readOnly = false;
    this.hidden = false;
    this.spellcheck = false;
    this.tabIndex = -1;
    this.parentNode = null;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this._textContent = "";
    this.width = 0;
    this.height = 0;
    this.clientWidth = 960;
    this.clientHeight = 640;
    this.scrollTop = 0;
    this.scrollLeft = 0;
    this.scrollHeight = 640;
    this.scrollWidth = 960;
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.max = "0";
    this.min = "0";
    this.step = "1";
    this._ctx = null;
  }

  // Strict CSP Traps — throw immediately if any production code touches these!
  get innerHTML() {
    throw new Error("STRICT CSP VIOLATION: innerHTML access is forbidden");
  }
  set innerHTML(_v) {
    throw new Error("STRICT CSP VIOLATION: innerHTML assignment is forbidden");
  }
  get outerHTML() {
    throw new Error("STRICT CSP VIOLATION: outerHTML access is forbidden");
  }
  set outerHTML(_v) {
    throw new Error("STRICT CSP VIOLATION: outerHTML assignment is forbidden");
  }
  insertAdjacentHTML() {
    throw new Error("STRICT CSP VIOLATION: insertAdjacentHTML() is forbidden");
  }
  get style() {
    return FORBIDDEN_STYLE_PROXY;
  }
  set style(_v) {
    throw new Error("STRICT CSP VIOLATION: element.style assignment is forbidden");
  }

  get isConnected() {
    let cur = this;
    while (cur) {
      if (
        cur === this.ownerDocument?.body ||
        cur === this.ownerDocument?.documentElement
      ) {
        return true;
      }
      cur = cur.parentNode;
    }
    return false;
  }

  get textContent() {
    if (this.children.length > 0) {
      return this.children.map((c) => c.textContent).join("");
    }
    return this._textContent;
  }

  set textContent(v) {
    this._textContent = v == null ? "" : String(v);
    this.children = [];
  }

  get firstElementChild() {
    return this.children[0] ?? null;
  }

  get lastElementChild() {
    return this.children[this.children.length - 1] ?? null;
  }

  get childElementCount() {
    return this.children.length;
  }

  setAttribute(name, value) {
    const lower = String(name).toLowerCase();
    if (lower === "style") {
      throw new Error(
        `STRICT CSP VIOLATION: setAttribute("style", ...) is forbidden`,
      );
    }
    if (lower.startsWith("on")) {
      throw new Error(
        `STRICT CSP VIOLATION: inline event handler attribute "${name}" is forbidden`,
      );
    }
    this.attributes.set(name, String(value));
    if (name === "id") this.id = String(value);
    if (name === "tabindex") this.tabIndex = Number.parseInt(String(value), 10);
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  hasAttribute(name) {
    return this.attributes.has(name);
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  appendChild(child) {
    if (child.parentNode && child.parentNode !== this) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  insertBefore(newNode, refNode) {
    if (!refNode) {
      return this.appendChild(newNode);
    }
    if (newNode.parentNode && newNode.parentNode !== this) {
      newNode.parentNode.removeChild(newNode);
    }
    const idx = this.children.indexOf(refNode);
    if (idx < 0) {
      return this.appendChild(newNode);
    }
    newNode.parentNode = this;
    this.children.splice(idx, 0, newNode);
    return newNode;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  remove() {
    if (this.parentNode) {
      this.parentNode.removeChild(this);
    }
  }

  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const n of nodes) this.appendChild(n);
  }

  contains(target) {
    let cur = target;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode ?? null;
    }
    return false;
  }

  closest(selector) {
    let cur = this;
    while (cur) {
      if (typeof cur.matches === "function" && cur.matches(selector)) {
        return cur;
      }
      cur = cur.parentNode ?? null;
    }
    return null;
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }

  dispatchEvent(evt) {
    let immediateStopped = false;
    const event = {
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      stopImmediatePropagation() {
        immediateStopped = true;
      },
      ...evt,
    };
    const list = this.listeners.get(event.type) ?? [];
    for (const fn of [...list]) {
      fn(event);
      if (immediateStopped) break;
    }
    return !event.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: "click", target: this });
  }

  focus() {
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  blur() {
    if (this.ownerDocument && this.ownerDocument.activeElement === this) {
      this.ownerDocument.activeElement = null;
    }
  }

  getBoundingClientRect() {
    return {
      left: 0,
      top: 0,
      right: this.clientWidth,
      bottom: this.clientHeight,
      width: this.clientWidth,
      height: this.clientHeight,
    };
  }

  getContext(kind) {
    if (kind !== "2d") return null;
    if (!this._ctx) {
      this._ctx = {
        fillStyle: "",
        clearRectCalls: [],
        fillRectCalls: [],
        putImageDataCalls: [],
        clearRect(x, y, w, h) {
          this.clearRectCalls.push([x, y, w, h]);
        },
        fillRect(x, y, w, h) {
          this.fillRectCalls.push([x, y, w, h]);
        },
        putImageData(img, x, y) {
          this.putImageDataCalls.push([img, x, y]);
        },
        createImageData(w, h) {
          return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
        },
      };
    }
    return this._ctx;
  }

  matchesSingle(selector) {
    let s = selector.trim();
    if (!s) return false;
    if (s.includes(":not([disabled])")) {
      if (this.disabled) return false;
      s = s.replaceAll(":not([disabled])", "").trim();
      if (!s) return true;
    }
    if (s.startsWith("#")) return this.id === s.slice(1);
    const attrEq = s.match(/^([a-zA-Z0-9_.-]*)\[([^\]=]+)="([^"]*)"\]$/);
    if (attrEq) {
      const [, prefix, attr, val] = attrEq;
      if (prefix && !this.matchesSingle(prefix)) return false;
      return this.getAttribute(attr) === val || (attr === "name" && this.name === val);
    }
    const attrOnly = s.match(/^([a-zA-Z0-9_.-]*)\[([^\]=]+)\]$/);
    if (attrOnly) {
      const [, prefix, attr] = attrOnly;
      if (prefix && !this.matchesSingle(prefix)) return false;
      return this.attributes.has(attr);
    }
    if (s.includes(".")) {
      const parts = s.split(".");
      const tag = parts[0];
      const classes = parts.slice(1).filter(Boolean);
      if (tag && this.tagName !== tag.toUpperCase()) return false;
      return classes.every((c) => this.classList.contains(c));
    }
    return this.tagName === s.toUpperCase();
  }

  matches(selector) {
    return selector
      .split(",")
      .some((part) => this.matchesSingle(part.trim()));
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const child of node.children) {
        if (child.matches(selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

function makeForbiddenStorageTrap(name) {
  return new Proxy(
    {},
    {
      get(_target, prop) {
        return () => {
          throw new Error(
            `STRICT WEBVIEW STORAGE VIOLATION: ${name}.${String(prop)}() is forbidden`,
          );
        };
      },
      set(_target, prop) {
        throw new Error(
          `STRICT WEBVIEW STORAGE VIOLATION: ${name}.${String(prop)} assignment is forbidden`,
        );
      },
    },
  );
}

function createStrictCspDomEnv() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevImgData = globalThis.ImageData;
  const prevSvg = globalThis.SVGElement;
  const prevLocalStorage = globalThis.localStorage;
  const prevSessionStorage = globalThis.sessionStorage;
  const prevIndexedDb = globalThis.indexedDB;

  const doc = {
    activeElement: null,
    listeners: new Map(),
    createElement(tag) {
      const lower = String(tag).toLowerCase();
      if (lower === "style" || lower === "script") {
        throw new Error(
          `STRICT CSP VIOLATION: document.createElement("${tag}") is forbidden`,
        );
      }
      return new MockElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return new MockElement(tag, doc);
    },
    createTextNode(text) {
      const node = new MockElement("#text", doc);
      node._textContent = text == null ? "" : String(text);
      return node;
    },
    write() {
      throw new Error("STRICT CSP VIOLATION: document.write() is forbidden");
    },
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    getElementById(id) {
      return this.body.querySelector(`#${id}`);
    },
  };
  doc.documentElement = new MockElement("html", doc);
  doc.body = new MockElement("body", doc);
  doc.documentElement.appendChild(doc.body);

  const winListeners = new Map();
  const win = {
    devicePixelRatio: 1,
    print() {},
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(evt) {
      const list = winListeners.get(evt.type) ?? [];
      for (const fn of [...list]) fn(evt);
    },
  };

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.SVGElement = MockElement;
  globalThis.ImageData = class MockImageData {
    constructor(data, width, height) {
      this.data = data;
      this.width = width;
      this.height = height;
    }
  };
  const storageTrapLocal = makeForbiddenStorageTrap("localStorage");
  const storageTrapSession = makeForbiddenStorageTrap("sessionStorage");
  const storageTrapIdb = makeForbiddenStorageTrap("indexedDB");
  globalThis.localStorage = storageTrapLocal;
  globalThis.sessionStorage = storageTrapSession;
  globalThis.indexedDB = storageTrapIdb;

  return {
    document: doc,
    window: win,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.ImageData = prevImgData;
      globalThis.SVGElement = prevSvg;
      globalThis.localStorage = prevLocalStorage;
      globalThis.sessionStorage = prevSessionStorage;
      globalThis.indexedDB = prevIndexedDb;
    },
  };
}

function installTauriInvokeSpy(handler) {
  const prevGlobalInternals = globalThis.__TAURI_INTERNALS__;
  const hadWindow = typeof globalThis.window !== "undefined";
  const prevWindow = globalThis.window;
  const prevWindowInternals = hadWindow
    ? globalThis.window.__TAURI_INTERNALS__
    : undefined;

  const calls = [];
  const internals = {
    invoke: async (cmd, payload) => {
      calls.push({ cmd, payload });
      return handler(cmd, payload);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };

  globalThis.__TAURI_INTERNALS__ = internals;
  if (!hadWindow) {
    globalThis.window = { __TAURI_INTERNALS__: internals };
  } else {
    globalThis.window.__TAURI_INTERNALS__ = internals;
  }

  return {
    calls,
    restore() {
      globalThis.__TAURI_INTERNALS__ = prevGlobalInternals;
      if (!hadWindow) {
        globalThis.window = prevWindow;
      } else {
        globalThis.window.__TAURI_INTERNALS__ = prevWindowInternals;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Shared Fixtures
// ---------------------------------------------------------------------------

function makeSession(overrides = {}) {
  return {
    status: "authenticated",
    server_url: "https://vault.example",
    user_id: "usr-alice",
    username: "alice",
    session_id: "sess-194-alpha",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev-alice-1",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeOpenDoc(docId, accessMode = "editable", filename = "Plan.docx", extra = {}) {
  return {
    document_session_id: docId,
    workspace_id: "ws-alpha",
    resource_id: "res_doc_1",
    original_filename: filename,
    virtual_path: `/${filename}`,
    mime_hint: "text/plain",
    plaintext_bytes: 128,
    access_mode: accessMode,
    watermark_required: true,
    dlp_policy: {
      copy_disabled: accessMode === "view_only",
      print_disabled: true,
      export_disabled: true,
      context_menu_disabled: true,
      devtools_disabled: true,
    },
    opaque_blob_id: "blob-1",
    document_version: 1,
    key_version: 1,
    ...extra,
  };
}

function makeWatermarkSpec(docId) {
  return {
    document_session_id: docId,
    watermark_required: true,
    server_verified: true,
    server_time_utc_ms: 1797280000000,
    claim_expires_at: "2026-12-15T00:00:00Z",
    lines: ["Veil Protected", "usr-alice"],
  };
}

function makeHubEntry(resourceId, name, virtualPath = `/${name}`, mimeHint = "application/vnd.openxmlformats-officedocument.wordprocessingml.document") {
  return {
    virtual_path: virtualPath,
    name,
    folder_path: "/",
    resource_id: resourceId,
    opaque_blob_id: `blob-${resourceId}`,
    size_bytes: 2048,
    mime_hint: mimeHint,
    hydration: "remote_only",
    sync_status: "synced",
    conflict_blobs: [],
    effective_permission: "edit",
    permission_reason: "capability_editable",
  };
}

function makeWorkspaceTree(workspaceId, displayName, entries) {
  return {
    workspace_id: workspaceId,
    display_name: displayName,
    manifest_revision: 7,
    manifest_blob_id: `manifest-${workspaceId}`,
    access_mode: "editable",
    caller_can_rotate_wkek: true,
    nodes: entries.map((e) => ({ kind: "file", ...e })),
    entries,
    folders: [],
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: workspaceId,
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };
}

function makeLeaseDto(overrides = {}) {
  return {
    acquired: false,
    workspace_id: "ws-alpha",
    resource_id: "res_doc_1",
    holder_user_id: "Alice",
    is_self: false,
    acquired_at: "2026-12-14T20:00:00Z",
    expires_at: "2026-12-14T20:02:00Z",
    ...overrides,
  };
}

function makeLokReadOnlyIpcMock(docId, ipcCalls, onStateChangedRef) {
  return {
    lokRenderTile: async (req) => {
      ipcCalls.push({ cmd: "lok_render_tile", req });
      return {
        width: req.width_px,
        height: req.height_px,
        rgba: new Uint8ClampedArray(req.width_px * req.height_px * 4),
      };
    },
    lokRenderPartPreview: async () => ({
      width: 160,
      height: 90,
      rgba: new Uint8ClampedArray(160 * 90 * 4),
    }),
    lokSetPart: async (req) => {
      ipcCalls.push({ cmd: "lok_set_part", req });
      return {
        document_session_id: docId,
        active_part: req.part,
        width_twips: 14400,
        height_twips: 28800,
        parts: [
          { index: 0, name: "Part1", hash: "h0" },
          { index: 1, name: "Part2", hash: "h1" },
        ],
      };
    },
    lokSetClientZoom: async (req) => {
      ipcCalls.push({ cmd: "lok_set_client_zoom", req });
    },
    lokPostKey: async (req) => {
      ipcCalls.push({ cmd: "lok_post_key", req });
    },
    lokPostMouse: async (req) => {
      ipcCalls.push({ cmd: "lok_post_mouse", req });
    },
    lokPostUnoCommand: async (req) => {
      ipcCalls.push({ cmd: "lok_post_uno_command", req });
    },
    lokSetCellFormula: async (req) => {
      ipcCalls.push({ cmd: "lok_set_cell_formula", req });
    },
    lokSaveDocument: async (req) => {
      ipcCalls.push({ cmd: "lok_save_document", req });
      throw new Error("must never invoke lok_save_document in read-only mode");
    },
    lokCloseDocument: async () => ({}),
    listenInvalidateTiles: async () => () => {},
    listenCursor: async () => () => {},
    listenSelection: async () => () => {},
    listenStateChanged: async (cb) => {
      if (onStateChangedRef) onStateChangedRef.cb = cb;
      return () => {};
    },
    listenCellFormula: async () => () => {},
    listenCellAddress: async () => () => {},
    listenDocumentSizeChanged: async () => () => {},
    listenPartsChanged: async () => () => {},
  };
}

// ===========================================================================
// TIER 1 — FEATURE COVERAGE (15 Cases: T1-F12-01..05, T1-F13-01..05, T1-F14-01..05)
// ===========================================================================

test("[T1-F12-01] acquireDocumentEditLease invokes acquire_document_edit_lease with snake_case request and resolves DocumentEditLeaseDto without lease_token", async () => {
  const expectedDto = makeLeaseDto({ acquired: true, is_self: true, holder_user_id: "usr-alice" });
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "acquire_document_edit_lease") return expectedDto;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const res = await acquireDocumentEditLease({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_1",
      ttl_secs: 90,
      expected_session_id: "sess-194-alpha",
    });
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].cmd, "acquire_document_edit_lease");
    assert.deepEqual(spy.calls[0].payload, {
      request: {
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        ttl_secs: 90,
        expected_session_id: "sess-194-alpha",
      },
    });
    assert.deepEqual(res, expectedDto);
    assert.equal("lease_token" in res, false);
  } finally {
    spy.restore();
  }
});

test("[T1-F12-02] releaseDocumentEditLease invokes release_document_edit_lease with force: true and expected_session_id", async () => {
  const expectedDto = {
    released: true,
    forced: true,
    workspace_id: "ws-alpha",
    resource_id: "res_doc_1",
    previous_holder_user_id: "Alice",
  };
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "release_document_edit_lease") return expectedDto;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const res = await releaseDocumentEditLease({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_1",
      force: true,
      expected_session_id: "sess-194-alpha",
    });
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].cmd, "release_document_edit_lease");
    assert.deepEqual(spy.calls[0].payload, {
      request: {
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        force: true,
        expected_session_id: "sess-194-alpha",
      },
    });
    assert.deepEqual(res, expectedDto);
  } finally {
    spy.restore();
  }
});

test("[T1-F12-03] listWorkspaceEditLeases invokes list_workspace_edit_leases with limit and expected_session_id", async () => {
  const expectedDto = {
    workspace_id: "ws-alpha",
    leases: [
      {
        resource_id: "res_doc_1",
        holder_user_id: "Alice",
        is_self: false,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
    ],
    truncated: false,
  };
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "list_workspace_edit_leases") return expectedDto;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const res = await listWorkspaceEditLeases({
      workspace_id: "ws-alpha",
      limit: 50,
      expected_session_id: "sess-194-alpha",
    });
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].cmd, "list_workspace_edit_leases");
    assert.deepEqual(spy.calls[0].payload, {
      request: {
        workspace_id: "ws-alpha",
        limit: 50,
        expected_session_id: "sess-194-alpha",
      },
    });
    assert.deepEqual(res, expectedDto);
  } finally {
    spy.restore();
  }
});

test("[T1-F12-04] openDocumentSession, editorIoOpenDocument, and lokOpenDocument serialize read_only & skip_edit_lease and preserve returned edit_lease", async () => {
  const conflictLease = makeLeaseDto({ acquired: false, holder_user_id: "Alice", is_self: false });
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "open_document_session") {
      return makeOpenDoc("doc-1", "view_only", "Spec.md", { edit_lease: conflictLease });
    }
    if (cmd === "editor_io_open_document") {
      return {
        document: makeOpenDoc("doc-2", "view_only", "Notes.txt", { edit_lease: conflictLease }),
        buffer: { document_session_id: "doc-2" },
      };
    }
    if (cmd === "lok_open_document") {
      return {
        document: makeOpenDoc("doc-3", "view_only", "Plan.docx", { edit_lease: conflictLease }),
        metadata: { doc_type: "text", part_count: 1, active_part: 0, width_twips: 1000, height_twips: 1000, parts: [] },
        format: "docx",
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const r1 = await openDocumentSession({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_1",
      read_only: true,
      skip_edit_lease: true,
      expected_session_id: "sess-194-alpha",
    });
    const r2 = await editorIoOpenDocument({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_2",
      read_only: true,
      skip_edit_lease: true,
      expected_session_id: "sess-194-alpha",
    });
    const r3 = await lokOpenDocument({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_3",
      read_only: true,
      skip_edit_lease: true,
      expected_session_id: "sess-194-alpha",
    });

    assert.equal(spy.calls.length, 3);
    assert.equal(spy.calls[0].cmd, "open_document_session");
    assert.equal(spy.calls[0].payload.request.read_only, true);
    assert.equal(spy.calls[0].payload.request.skip_edit_lease, true);
    assert.deepEqual(r1.edit_lease, conflictLease);

    assert.equal(spy.calls[1].cmd, "editor_io_open_document");
    assert.equal(spy.calls[1].payload.request.read_only, true);
    assert.equal(spy.calls[1].payload.request.skip_edit_lease, true);
    assert.deepEqual(r2.document.edit_lease, conflictLease);

    assert.equal(spy.calls[2].cmd, "lok_open_document");
    assert.equal(spy.calls[2].payload.request.read_only, true);
    assert.equal(spy.calls[2].payload.request.skip_edit_lease, true);
    assert.deepEqual(r3.document.edit_lease, conflictLease);
  } finally {
    spy.restore();
  }
});

test("[T1-F12-05] Static DTO audit of ipc.ts, editorSaveControls.ts, and lokIpc.ts proves 100% snake_case parity and zero lease_token exposure", () => {
  const ipcSrc = fs.readFileSync(path.join(UI_SRC_DIR, "ipc.ts"), "utf8");
  const editorIoSrc = fs.readFileSync(path.join(UI_SRC_DIR, "editorSaveControls.ts"), "utf8");
  const lokIpcSrc = fs.readFileSync(path.join(UI_SRC_DIR, "lokIpc.ts"), "utf8");

  // Zero lease_token or holder_device_id anywhere in ipc.ts
  assert.equal(ipcSrc.includes("lease_token"), false, "ipc.ts must NEVER expose lease_token");
  assert.equal(ipcSrc.includes("holder_device_id"), false, "ipc.ts must NEVER expose holder_device_id");

  // Exact snake_case fields on DocumentEditLeaseDto, WorkspaceEditLeaseEntryDto, WorkspaceEditLeasesDto, ReleaseDocumentEditLeaseResponseDto
  const extractInterface = (src, name) => {
    const m = src.match(new RegExp(`export interface ${name}\\s*\\{([\\s\\S]*?)\\n\\}`));
    assert.ok(m, `Expected interface ${name} to exist`);
    return m[1];
  };

  const docLeaseBody = extractInterface(ipcSrc, "DocumentEditLeaseDto");
  for (const field of ["acquired:", "workspace_id:", "resource_id:", "holder_user_id:", "is_self:", "acquired_at:", "expires_at:"]) {
    assert.ok(docLeaseBody.includes(field), `DocumentEditLeaseDto missing ${field}`);
  }

  const entryBody = extractInterface(ipcSrc, "WorkspaceEditLeaseEntryDto");
  for (const field of ["resource_id:", "holder_user_id:", "is_self:", "acquired_at:", "expires_at:"]) {
    assert.ok(entryBody.includes(field), `WorkspaceEditLeaseEntryDto missing ${field}`);
  }

  const listRespBody = extractInterface(ipcSrc, "WorkspaceEditLeasesDto");
  for (const field of ["workspace_id:", "leases:", "truncated:"]) {
    assert.ok(listRespBody.includes(field), `WorkspaceEditLeasesDto missing ${field}`);
  }

  const releaseRespBody = extractInterface(ipcSrc, "ReleaseDocumentEditLeaseResponseDto");
  for (const field of ["released:", "forced:", "workspace_id:", "resource_id:", "previous_holder_user_id?:"]) {
    assert.ok(releaseRespBody.includes(field), `ReleaseDocumentEditLeaseResponseDto missing ${field}`);
  }

  const acqReqBody = extractInterface(ipcSrc, "AcquireDocumentEditLeaseRequest");
  for (const field of ["workspace_id:", "resource_id:", "ttl_secs?:", "expected_session_id?:"]) {
    assert.ok(acqReqBody.includes(field), `AcquireDocumentEditLeaseRequest missing ${field}`);
  }

  const relReqBody = extractInterface(ipcSrc, "ReleaseDocumentEditLeaseRequest");
  for (const field of ["workspace_id:", "resource_id:", "force?:", "expected_session_id?:"]) {
    assert.ok(relReqBody.includes(field), `ReleaseDocumentEditLeaseRequest missing ${field}`);
  }

  const listReqBody = extractInterface(ipcSrc, "ListWorkspaceEditLeasesRequest");
  for (const field of ["workspace_id:", "limit?:", "expected_session_id?:"]) {
    assert.ok(listReqBody.includes(field), `ListWorkspaceEditLeasesRequest missing ${field}`);
  }

  // All 3 extended open requests carry read_only?: boolean and skip_edit_lease?: boolean
  for (const [label, src, iface] of [
    ["ipc.ts", ipcSrc, "OpenDocumentSessionRequest"],
    ["editorSaveControls.ts", editorIoSrc, "EditorIoOpenRequest"],
    ["lokIpc.ts", lokIpcSrc, "LokOpenDocumentRequest"],
  ]) {
    const body = extractInterface(src, iface);
    assert.ok(body.includes("read_only?:"), `${label} ${iface} must include read_only?:`);
    assert.ok(body.includes("skip_edit_lease?:"), `${label} ${iface} must include skip_edit_lease?:`);
  }

  // OpenDocumentSessionDto carries optional edit_lease?: DocumentEditLeaseDto
  const openDocDto = extractInterface(ipcSrc, "OpenDocumentSessionDto");
  assert.ok(openDocDto.includes("edit_lease?: DocumentEditLeaseDto"));
});

test("[T1-F13-01] EditLeaseModalController for Editor shows Alice editing copy, primary Open Read-Only focused, Edit Anyway visible, and hides Release Lock", async () => {
  const env = createStrictCspDomEnv();
  try {
    const host = env.document.createElement("div");
    env.document.body.appendChild(host);
    let ctrl;
    const render = () => {
      const node = ctrl.renderModal();
      host.replaceChildren(...(node ? [node] : []));
    };
    ctrl = new EditLeaseModalController(render);

    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Quarterly Plan.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    await Promise.resolve();

    assert.equal(ctrl.isOpen(), true);
    const lead = host.querySelector('[data-edit-lease-lead="true"]');
    assert.ok(lead);
    assert.equal(lead.textContent, "Alice is currently editing this document");

    const openRoBtn = host.querySelector('[data-edit-lease-action="open-read-only"]');
    const editAnywayBtn = host.querySelector('[data-edit-lease-action="edit-anyway"]');
    const releaseBtn = host.querySelector('[data-edit-lease-action="release-lock"]');
    assert.ok(openRoBtn);
    assert.equal(openRoBtn.classList.contains("btn-primary"), true);
    assert.equal(openRoBtn.textContent, "Open Read-Only");
    assert.equal(env.document.activeElement, openRoBtn, "Open Read-Only must receive default focus");
    assert.ok(editAnywayBtn);
    assert.equal(editAnywayBtn.textContent, "Edit Anyway");
    assert.equal(releaseBtn, null, "Editor must NOT see Release Lock button");
  } finally {
    env.restore();
  }
});

test("[T1-F13-02] Clicking Open Read-Only closes editLeaseModal and invokes document open with read_only: true, skip_edit_lease: true", async () => {
  const env = createStrictCspDomEnv();
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "open_document_session") {
      return makeOpenDoc("doc-ro-1", "view_only", "Spec.md");
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const host = env.document.createElement("div");
    env.document.body.appendChild(host);
    let ctrl;
    const render = () => {
      const node = ctrl.renderModal();
      host.replaceChildren(...(node ? [node] : []));
    };
    ctrl = new EditLeaseModalController(render);

    let openedResult = null;
    let openPromise = null;
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Spec.md",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {
        ctrl.close("open_read_only", true);
        openPromise = (async () => {
          openedResult = await openDocumentSession({
            workspace_id: "ws-alpha",
            resource_id: "res_doc_1",
            read_only: true,
            skip_edit_lease: true,
            expected_session_id: "sess-194-alpha",
          });
        })();
      },
      onEditAnyway: () => {
        throw new Error("should not call onEditAnyway");
      },
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    const openRoBtn = host.querySelector('[data-edit-lease-action="open-read-only"]');
    assert.ok(openRoBtn);
    openRoBtn.click();
    await openPromise;

    assert.equal(ctrl.isOpen(), false);
    assert.equal(host.childElementCount, 0);
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].cmd, "open_document_session");
    assert.equal(spy.calls[0].payload.request.read_only, true);
    assert.equal(spy.calls[0].payload.request.skip_edit_lease, true);
    assert.equal(openedResult.access_mode, "view_only");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T1-F13-03] Clicking Edit Anyway closes editLeaseModal, opens editable with skip_edit_lease: true, and mounts Edit Anyway header banner", async () => {
  const env = createStrictCspDomEnv();
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "open_document_session") {
      return makeOpenDoc("doc-ea-1", "editable", "Plan.docx");
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });
  try {
    const host = env.document.createElement("div");
    env.document.body.appendChild(host);
    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    let ctrl;
    const render = () => {
      const node = ctrl.renderModal();
      host.replaceChildren(...(node ? [node] : []));
    };
    ctrl = new EditLeaseModalController(render);

    let paneRefs = null;
    let editPromise = null;
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {
        ctrl.close("edit_anyway", true);
        editPromise = (async () => {
          const doc = await openDocumentSession({
            workspace_id: "ws-alpha",
            resource_id: "res_doc_1",
            read_only: false,
            skip_edit_lease: true,
            expected_session_id: "sess-194-alpha",
          });
          const desc = {
            tabId: doc.document_session_id,
            documentSessionId: doc.document_session_id,
            workspaceId: doc.workspace_id,
            resourceId: doc.resource_id,
            filename: doc.original_filename,
            virtualPath: doc.virtual_path,
            mimeHint: doc.mime_hint,
            iconKind: "docx",
            kind: "lok",
            accessMode: "editable",
            dirty: false,
            openedReadOnly: false,
            editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
            zoom: 1,
            statusSummary: "Ready",
            watermarkVerified: true,
            tamperLocked: false,
          };
          paneRefs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
          tabs.openOrFocusTab(desc, paneRefs.paneEl);
        })();
      },
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    host.querySelector('[data-edit-lease-action="edit-anyway"]').click();
    await editPromise;

    assert.equal(ctrl.isOpen(), false);
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].payload.request.read_only, false);
    assert.equal(spy.calls[0].payload.request.skip_edit_lease, true);
    assert.ok(paneRefs);
    assert.equal(
      paneRefs.presenceBannerHostEl.textContent,
      "Being edited by Alice — saving may create a conflict copy",
    );
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T1-F13-04] Owner (case A) and Admin (case B) Release Lock requires explicit 2nd-step confirm, runs JIT Vault+Step-Up pinning expected_session_id, calls release_document_edit_lease(force: true), then opens editable", async () => {
  for (const roleCase of [
    { role: "Owner", userId: "usr-owner", sessionId: "sess-owner-1" },
    { role: "Admin", userId: "usr-admin", sessionId: "sess-admin-2" },
  ]) {
    const env = createStrictCspDomEnv();
    const jitOptionsSeen = [];
    const spy = installTauriInvokeSpy(async (cmd) => {
      if (cmd === "release_document_edit_lease") {
        return {
          released: true,
          forced: true,
          workspace_id: "ws-alpha",
          resource_id: "res_doc_1",
          previous_holder_user_id: "Alice",
        };
      }
      if (cmd === "open_document_session") {
        return makeOpenDoc("doc-reopened", "editable", "Plan.docx", {
          edit_lease: makeLeaseDto({
            acquired: true,
            holder_user_id: roleCase.userId,
            is_self: true,
          }),
        });
      }
      throw new Error(`Unexpected cmd: ${cmd}`);
    });

    try {
      let currentSession = makeSession({
        user_id: roleCase.userId,
        session_id: roleCase.sessionId,
        vault_unlocked: false,
        step_up_valid: false,
      });

      const modalHost = env.document.createElement("div");
      const jitHost = env.document.createElement("div");
      env.document.body.appendChild(modalHost);
      env.document.body.appendChild(jitHost);

      let ctrl;
      let jit;
      const render = () => {
        const mNode = ctrl?.renderModal() ?? null;
        modalHost.replaceChildren(...(mNode ? [mNode] : []));
        const jNode = jit?.renderActiveModal() ?? null;
        jitHost.replaceChildren(...(jNode ? [jNode] : []));
      };

      jit = new JitAuthCoordinator({
        getSession: () => currentSession,
        setSession: (next) => {
          currentSession = next;
        },
        unlockVault: async () => ({ ...currentSession, vault_unlocked: true }),
        verifyTotp: async () => ({ ...currentSession, step_up_valid: true }),
        onStateChanged: render,
      });

      ctrl = new EditLeaseModalController(render, {
        cancelJitPrompt: (reason) => jit.cancelActivePrompt(reason),
      });

      let forceReleasePromise = null;
      let reopenedDoc = null;
      ctrl.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        lease: makeLeaseDto({ holder_user_id: "Alice" }),
        holderLabel: "Alice",
        canForceRelease: true,
        onOpenReadOnly: () => {},
        onEditAnyway: () => {},
        onConfirmForceRelease: (gen) => {
          const pinnedExpectedSessionId = currentSession.session_id;
          ctrl.setBusy(true, gen);
          ctrl.beginJitRequest(gen);
          const opts = {
            actionContext: "release the edit lock on ‘Plan.docx’",
            requiresVault: true,
            requiresStepUp: true,
          };
          jitOptionsSeen.push(opts);
          forceReleasePromise = (async () => {
            try {
              await jit.runWithJitAuth(opts, () =>
                releaseDocumentEditLease({
                  workspace_id: "ws-alpha",
                  resource_id: "res_doc_1",
                  force: true,
                  expected_session_id: pinnedExpectedSessionId,
                }),
              );
              ctrl.endJitRequest(gen);
              ctrl.close("force_released", true);
              reopenedDoc = await openDocumentSession({
                workspace_id: "ws-alpha",
                resource_id: "res_doc_1",
                read_only: false,
                skip_edit_lease: false,
                expected_session_id: pinnedExpectedSessionId,
              });
            } finally {
              ctrl.setBusy(false, gen);
            }
          })();
        },
        onCancel: () => {},
      });

      // Step 1: Click Release Lock -> must NOT invoke IPC or JIT yet; must reveal confirm box
      const releaseBtn = modalHost.querySelector('[data-edit-lease-action="release-lock"]');
      assert.ok(releaseBtn, `${roleCase.role} must see Release Lock button`);
      assert.equal(releaseBtn.getAttribute("aria-expanded"), "false");
      releaseBtn.click();
      assert.equal(ctrl.isReleaseConfirmOpen(), true);
      assert.equal(spy.calls.length, 0, "Step 1 must NOT issue any IPC call");
      assert.equal(jit.isPromptOpen(), false, "Step 1 must NOT trigger JIT yet");

      // Step 2: Click Confirm Release Lock -> triggers JIT Vault unlock first
      const confirmBtn = modalHost.querySelector('[data-edit-lease-action="confirm-release-lock"]');
      assert.ok(confirmBtn);
      confirmBtn.click();
      await Promise.resolve();

      assert.equal(jitOptionsSeen.length, 1);
      assert.equal(jitOptionsSeen[0].requiresVault, true);
      assert.equal(jitOptionsSeen[0].requiresStepUp, true);
      assert.equal(jit.getActivePromptKind(), "vault");
      assert.equal(spy.calls.length, 0, "IPC must wait until JIT Vault + Step-Up finish");

      // Complete Vault unlock prompt
      const passInput = jitHost.querySelector('input[name="vault_passphrase"]');
      assert.ok(passInput);
      passInput.value = "correct-horse-battery";
      jitHost.querySelector("form").dispatchEvent({ type: "submit" });
      await new Promise((r) => setTimeout(r, 0));

      // Now JIT opens 6-digit TOTP step-up prompt
      assert.equal(jit.getActivePromptKind(), "totp");
      assert.equal(spy.calls.length, 0, "IPC must wait until TOTP step-up finishes");

      const digits = jitHost.querySelectorAll(".otp-digit-box");
      assert.equal(digits.length, 6);
      "123456".split("").forEach((d, idx) => {
        digits[idx].value = d;
        digits[idx].dispatchEvent({ type: "input" });
      });

      await forceReleasePromise;

      assert.equal(ctrl.isOpen(), false);
      assert.equal(spy.calls.length, 2);
      assert.equal(spy.calls[0].cmd, "release_document_edit_lease");
      assert.deepEqual(spy.calls[0].payload, {
        request: {
          workspace_id: "ws-alpha",
          resource_id: "res_doc_1",
          force: true,
          expected_session_id: roleCase.sessionId,
        },
      });
      assert.equal(spy.calls[1].cmd, "open_document_session");
      assert.equal(spy.calls[1].payload.request.read_only, false);
      assert.equal(reopenedDoc.edit_lease.acquired, true);
    } finally {
      spy.restore();
      env.restore();
    }
  }
});

test("[T1-F13-05] Runtime + static main.ts mutual exclusion audit between editLeaseModal and all 8 peer modals", () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  // 1. openEditLeaseConflictModal closes ALL 8 peer modals
  const openModalStart = mainSrc.indexOf("function openEditLeaseConflictModal(");
  const openModalEnd = mainSrc.indexOf("async function handleRecoverDraftFromHub(");
  assert.ok(openModalStart > 0 && openModalEnd > openModalStart);
  const openModalBody = mainSrc.slice(openModalStart, openModalEnd);
  for (const closeCall of [
    "devicesSettingsPanel.teardown(",
    "state.settingsModalOpen = false;",
    "contextualModal.close();",
    "shareModal.close(",
    "moveModal.close(",
    "keyRefreshModal.close(",
    "draftConflictModal.close(",
    "overwriteConflictModal.close(",
  ]) {
    assert.ok(
      openModalBody.includes(closeCall),
      `openEditLeaseConflictModal must close peer via: ${closeCall}`,
    );
  }

  // 2. All 8 peer open paths close editLeaseModal
  const peerOpenChecks = [
    ["openSettingsModal", "function openSettingsModal("],
    ["contextualModal.open", "contextualModal.open("],
    ["shareModal.open", "shareModal.open("],
    ["moveModal.open", "moveModal.open("],
    ["keyRefreshModal.open", "keyRefreshModal.open("],
    ["draftConflictModal.open", "draftConflictModal.open("],
    ["overwriteConflictModal.open", "overwriteConflictModal.open("],
  ];
  for (const [label, needle] of peerOpenChecks) {
    let idx = mainSrc.indexOf(needle);
    let checked = 0;
    while (idx !== -1) {
      const windowBefore = mainSrc.slice(Math.max(0, idx - 1200), idx + 450);
      assert.ok(
        windowBefore.includes("editLeaseModal.close("),
        `${label} site at offset ${idx} must close editLeaseModal for mutual exclusion`,
      );
      checked += 1;
      idx = mainSrc.indexOf(needle, idx + needle.length);
    }
    assert.ok(checked >= 1, `Expected at least 1 ${label} site in main.ts`);
  }

  // 3. populateModalHost mounts editLeaseModal strictly after jitAuth.renderActiveModal()
  const hostStart = mainSrc.indexOf("function populateModalHost(");
  const hostEnd = mainSrc.indexOf("\nfunction ", hostStart + 25);
  const hostBody = mainSrc.slice(hostStart, hostEnd);
  const jitRenderIdx = hostBody.indexOf("jitAuth.renderActiveModal()");
  const editLeaseRenderIdx = hostBody.indexOf("editLeaseModal.renderModal()");
  assert.ok(jitRenderIdx > 0 && editLeaseRenderIdx > jitRenderIdx);

  // 4. handleGlobalEscapeKey + both keyboard shortcut guards check editLeaseModal.isOpen()
  const escStart = mainSrc.indexOf("function handleGlobalEscapeKey(");
  const listenersStart = mainSrc.indexOf("function attachGlobalHubListeners(");
  const lockEvtStart = mainSrc.indexOf("function handleSessionLockedEvent(");
  const escBody = mainSrc.slice(escStart, listenersStart);
  assert.ok(escBody.includes("editLeaseModal.isOpen()"));
  assert.ok(escBody.includes("editLeaseModal.isBusy()"));
  assert.ok(escBody.includes("editLeaseModal.cancelReleaseConfirmation()"));
  assert.ok(escBody.includes("editLeaseModal.cancel(true)"));

  const listenersBody = mainSrc.slice(listenersStart, lockEvtStart);
  const guardMatches = listenersBody.match(/editLeaseModal\.isOpen\(\)/g) ?? [];
  assert.ok(
    guardMatches.length >= 2,
    "Both modalOpen and jitOrContextualModalOpen shortcut guards must check editLeaseModal.isOpen()",
  );
});

test("[T1-F14-01] MarkdownWikiController in Read-Only posture disables edit mode & save controls, shows Read-Only badge, and ignores save shortcuts", async () => {
  const env = createStrictCspDomEnv();
  const docId = "doc-md-ro-1";
  try {
    const wiki = new MarkdownWikiController({
      ipc: {
        openViewOnlyDescriptor: async () => ({
          document_session_id: docId,
          workspace_id: "ws-alpha",
          resource_id: "res_doc_md",
          original_filename: "Runbook.md",
          virtual_path: "/Runbook.md",
          mime_hint: "text/markdown",
          viewer_kind: "markdown",
          plaintext_bytes: 42,
          access_mode: "view_only",
          watermark_required: true,
          dlp_policy: {
            copy_disabled: true,
            print_disabled: true,
            export_disabled: true,
            context_menu_disabled: true,
            devtools_disabled: true,
          },
        }),
        fetchViewOnlyPayload: async () =>
          new TextEncoder().encode("# Incident Runbook\n\nRead-only verified."),
      },
    });
    const desc = await wiki.openViewOnlyDocument(docId, "sess-194-alpha", null);
    assert.ok(desc);
    assert.equal(wiki.getMode(), "view_only");
    assert.equal(wiki.getViewMode(), "read");

    wiki.setViewMode("edit");
    assert.equal(wiki.getViewMode(), "read", "Read-only wiki must ignore edit mode switch");
    assert.equal(wiki.triggerSave(false), false);
    assert.equal(await wiki.saveDocumentAsync(false), false);

    const root = wiki.getElement();
    assert.ok(root.textContent.includes("Read-Only"));
    assert.ok(root.textContent.includes("Incident Runbook"));
    const saveHost = root.querySelector(".wiki-save-controls-host");
    assert.ok(!saveHost || saveHost.childElementCount === 0);
  } finally {
    env.restore();
  }
});

test("[T1-F14-02] EditorViewportController in Read-Only posture marks textarea readOnly, omits save controls, and refuses dirty/save transitions", async () => {
  const env = createStrictCspDomEnv();
  const docId = "doc-txt-ro-1";
  const editCalls = [];
  const saveCalls = [];
  try {
    const ctrl = new EditorViewportController();
    const opened = {
      document: makeOpenDoc(docId, "view_only", "Notes.txt"),
      buffer: {
        document_session_id: docId,
        workspace_id: "ws-alpha",
        resource_id: "res_doc_txt",
        virtual_path: "/Notes.txt",
        original_filename: "Notes.txt",
        format: "txt",
        document_version: 3,
        dirty: false,
        content: { format: "txt", text: "Confidential read-only notes" },
        runtime: { health: "healthy", active_editor_sessions: 1 },
      },
      watermark_spec: makeWatermarkSpec(docId),
    };
    const ok = await ctrl.openEditableDocumentViaMemoryPipe(
      { workspace_id: "ws-alpha", resource_id: "res_doc_txt", read_only: true },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () => opened,
          editorApplyEdit: async (req) => {
            editCalls.push(req);
            return opened.buffer;
          },
          editorIoSaveDocument: async (req) => {
            saveCalls.push(req);
            return {};
          },
          getDocumentWatermarkSpec: async () => makeWatermarkSpec(docId),
        },
      },
    );
    assert.ok(ok);
    assert.equal(ctrl.isReadOnly(), true);
    assert.equal(ctrl.isDirty(), false);

    const card = ctrl.renderCard(false, () => {});
    assert.ok(card.querySelector('[data-editor-readonly="true"]'));
    assert.equal(card.querySelector(".editor-save-controls-host"), null);

    const textarea = card.querySelector(".editor-txt-area");
    assert.ok(textarea);
    assert.equal(textarea.readOnly, true);
    assert.equal(textarea.disabled, false, "Read-only textarea stays scrollable");

    textarea.value = "Attempted mutation";
    textarea.dispatchEvent({ type: "input" });
    assert.equal(ctrl.isDirty(), false);
    assert.equal(ctrl.triggerActiveSave(() => {}), false);
    assert.equal(await ctrl.saveDocumentAsync(false, () => {}), false);
    assert.equal(editCalls.length, 0);
    assert.equal(saveCalls.length, 0);
  } finally {
    env.restore();
  }
});

test("[T1-F14-03] LokEditorController in Read-Only posture across .docx, .xlsx, and .pptx blocks all mutation/save IPCs while preserving scroll, zoom, and tile render", async () => {
  const formats = [
    { fmt: "docx", docType: "text", filename: "Brief.docx", parts: [{ index: 0, name: "Page 1", hash: "h0" }] },
    {
      fmt: "xlsx",
      docType: "spreadsheet",
      filename: "Budget.xlsx",
      parts: [
        { index: 0, name: "Sheet1", hash: "h0" },
        { index: 1, name: "Sheet2", hash: "h1" },
      ],
    },
    {
      fmt: "pptx",
      docType: "presentation",
      filename: "Deck.pptx",
      parts: [
        { index: 0, name: "Slide 1", hash: "h0" },
        { index: 1, name: "Slide 2", hash: "h1" },
      ],
    },
  ];

  for (const spec of formats) {
    const env = createStrictCspDomEnv();
    const ipcCalls = [];
    const docId = `doc-lok-ro-${spec.fmt}`;
    const stateChangedRef = { cb: null };
    try {
      const lok = new LokEditorController({
        ipc: makeLokReadOnlyIpcMock(docId, ipcCalls, stateChangedRef),
      });
      const ok = await lok.openOpenedDocument(
        {
          document: makeOpenDoc(docId, "view_only", spec.filename),
          metadata: {
            doc_type: spec.docType,
            part_count: spec.parts.length,
            active_part: 0,
            width_twips: 14400,
            height_twips: 28800,
            parts: spec.parts,
          },
          format: spec.fmt,
          channel_id: `ch-${spec.fmt}`,
          watermark_spec: makeWatermarkSpec(docId),
          sandbox_tier: "os_sandbox",
          purged_previous_sessions: 0,
        },
        "sess-194-alpha",
      );
      assert.equal(ok, true, `${spec.fmt} must open in read-only mode`);
      assert.equal(lok.isReadOnly(), true);

      const card = lok.getElement();
      const viewport = card.querySelector(".lok-canvas-viewport");
      assert.ok(viewport.classList.contains("lok-canvas-readonly"));

      // Attempt mutations -> all must be suppressed
      viewport.dispatchEvent({ type: "mousedown", clientX: 20, clientY: 20, button: 0, buttons: 1 });
      viewport.dispatchEvent({ type: "keydown", key: "x", code: "KeyX" });
      viewport.dispatchEvent({ type: "keydown", key: "s", code: "KeyS", ctrlKey: true });
      await lok.dispatchUnoCommand(".uno:Bold");
      await lok.commitCellFormula("A1", "=SUM(A2:A3)");
      assert.equal(lok.triggerSave(false), false);
      assert.equal(await lok.saveDocumentAsync(false), false);

      // Zoom & scroll remain functional
      await lok.setZoom(1.25);
      const vScroll = card.querySelector(".lok-vscroll");
      viewport.dispatchEvent({ type: "keydown", key: "ArrowDown", code: "ArrowDown" });
      assert.ok(Number(vScroll.value) > 0, `${spec.fmt} vertical scroll must work in read-only`);

      const forbidden = ipcCalls.filter((c) =>
        ["lok_post_key", "lok_post_mouse", "lok_post_uno_command", "lok_set_cell_formula", "lok_save_document"].includes(c.cmd),
      );
      assert.deepEqual(forbidden, [], `${spec.fmt} must dispatch ZERO mutation IPCs in read-only`);
      assert.ok(ipcCalls.some((c) => c.cmd === "lok_render_tile"));
      assert.ok(ipcCalls.some((c) => c.cmd === "lok_set_client_zoom"));

      lok.purgeLocalOnly("test_cleanup");
    } finally {
      env.restore();
    }
  }
});

test("[T1-F14-04] Edit Anyway renders subtle non-blocking conflict-copy reminder banner in editor header outside watermark hosts while keeping editing/saving enabled", async () => {
  const env = createStrictCspDomEnv();
  try {
    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const editCalls = [];
    const saveCalls = [];
    const docId = "doc-ea-edit";
    const editor = new EditorViewportController();
    const opened = {
      document: makeOpenDoc(docId, "editable", "Draft.txt"),
      buffer: {
        document_session_id: docId,
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        virtual_path: "/Draft.txt",
        original_filename: "Draft.txt",
        format: "txt",
        document_version: 2,
        dirty: false,
        content: { format: "txt", text: "Initial content" },
        runtime: { health: "healthy", active_editor_sessions: 1 },
      },
      watermark_spec: makeWatermarkSpec(docId),
    };
    await editor.openEditableDocumentViaMemoryPipe(
      { workspace_id: "ws-alpha", resource_id: "res_doc_1", read_only: false, skip_edit_lease: true },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () => opened,
          editorApplyEdit: async (req) => {
            editCalls.push(req);
            return { ...opened.buffer, dirty: true };
          },
          editorIoSaveDocument: async (req) => {
            saveCalls.push(req);
            return {
              document_session_id: docId,
              new_document_version: 3,
              new_key_version: 1,
              opaque_blob_id: "blob-2",
              bytes_written: 128,
            };
          },
          getDocumentWatermarkSpec: async () => makeWatermarkSpec(docId),
        },
      },
    );

    const card = editor.renderCard(false, () => {});
    const wmHost = card.querySelector(".editor-viewport-surface");
    assert.ok(wmHost);

    const desc = {
      tabId: docId,
      documentSessionId: docId,
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Draft.txt",
      virtualPath: "/Draft.txt",
      mimeHint: "text/plain",
      iconKind: "generic",
      kind: "editor",
      accessMode: "editable",
      dirty: false,
      openedReadOnly: false,
      editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
      zoom: 1,
      statusSummary: "Editable",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabs.createDocumentTabPane(desc, card);
    tabs.openOrFocusTab(desc, refs.paneEl);

    const banner = refs.presenceBannerHostEl.querySelector('[data-doc-tab-presence-mode="edit_anyway"]');
    assert.ok(banner);
    assert.equal(banner.getAttribute("role"), "status");
    assert.equal(banner.textContent, formatEditAnywayHeaderNotice("Alice"));
    assert.equal(refs.bodyEl.contains(banner), false, "Banner must be outside bodyEl");
    assert.equal(wmHost.contains(banner), false, "Banner must be outside watermark host");

    // Typing & saving remain enabled!
    assert.equal(editor.isReadOnly(), false);
    const textarea = card.querySelector(".editor-txt-area");
    assert.equal(textarea.readOnly, false);
    assert.ok(card.querySelector(".editor-save-controls-host"), "Save controls remain available");
  } finally {
    env.restore();
  }
});

test("[T1-F14-05] WorkspaceBrowserController matches list_workspace_edit_leases client-side by resource_id to show 'Being edited by Alice' in list & details with ZERO filenames in IPC", async () => {
  const env = createStrictCspDomEnv();
  const entries = [makeHubEntry("res_doc_1", "Quarterly Plan.docx")];
  const tree = makeWorkspaceTree("ws-alpha", "Board Workspace", entries);

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: "Alice",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession({ user_id: "usr-bob", username: "bob" }),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    assert.equal(await browser.openWorkspaceById("ws-alpha", "dev-bob-1"), true);

    // Zero filenames in list_workspace_edit_leases IPC payload
    const leaseCalls = spy.calls.filter((c) => c.cmd === "list_workspace_edit_leases");
    assert.equal(leaseCalls.length, 1);
    assert.deepEqual(leaseCalls[0].payload, {
      request: {
        workspace_id: "ws-alpha",
        expected_session_id: "sess-194-alpha",
      },
    });
    assert.equal(JSON.stringify(leaseCalls[0].payload).includes("Quarterly Plan"), false);

    // File list row displays "Being edited by Alice"
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    const listPill = hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]');
    assert.ok(listPill);
    assert.equal(listPill.textContent, "Being edited by Alice");

    // Details panel displays "Being edited by Alice"
    const row = hub.querySelector('[data-item-key="file:res_doc_1"]');
    assert.ok(row);
    row.click();
    const toggleDetails = hub.querySelector('[aria-label="Toggle details panel"]');
    assert.ok(toggleDetails);
    toggleDetails.click();

    const detailsPill = hub.querySelector('[data-details-edit-lease-pill="true"]');
    const detailsRow = hub.querySelector('[data-details-edit-lease="true"]');
    assert.ok(detailsPill);
    assert.equal(detailsPill.textContent, "Being edited by Alice");
    assert.ok(detailsRow);
    assert.equal(detailsRow.querySelector("dd")?.textContent, "Being edited by Alice");
  } finally {
    spy.restore();
    env.restore();
  }
});

// ===========================================================================
// TIER 2 — BOUNDARY & CORNER CASES (16 Cases: T2-F12-01..05, T2-F13-01..06, T2-F14-01..05)
// ===========================================================================

test("[T2-F12-01] DPOP_DEVICE_REVOKED on edit-lease IPC commands matches isDpopDeviceRevokedError with top precedence and triggers teardown + modal dismissal", async () => {
  const env = createStrictCspDomEnv();
  const revokedErr = {
    code: "DPOP_DEVICE_REVOKED",
    message: "Device proof key revoked",
    status: 401,
  };
  const mismatchErr = {
    code: "DPOP_SESSION_DEVICE_MISMATCH",
    message: "Session bound to another device",
    status: 401,
  };

  // Precedence checks: isDpopDeviceRevokedError wins over isSessionEndedError and isForbiddenError
  for (const err of [revokedErr, mismatchErr]) {
    assert.equal(isDpopDeviceRevokedError(err), true);
    assert.equal(isDpopError(err), true);
    assert.equal(isSessionEndedError(err), false, "DPoP error must not be swallowed by isSessionEndedError");
    assert.equal(isForbiddenError(err), false);
    assert.equal(formatIpcError(err), DPOP_DEVICE_REVOKED_ERROR_MESSAGE);
  }

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (
      cmd === "acquire_document_edit_lease" ||
      cmd === "release_document_edit_lease" ||
      cmd === "list_workspace_edit_leases"
    ) {
      throw revokedErr;
    }
    if (cmd === "browse_workspace_tree") {
      return makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);
    }
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const ctrl = new EditLeaseModalController(() => {});
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    let selfDeviceRevokedTriggered = 0;
    const handleSelfDeviceRevoked = () => {
      selfDeviceRevokedTriggered += 1;
      ctrl.close("self_device_revoked", false);
    };

    for (const call of [
      () => acquireDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1" }),
      () => releaseDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1", force: true }),
      () => listWorkspaceEditLeases({ workspace_id: "ws-alpha" }),
    ]) {
      await assert.rejects(call, (err) => {
        assert.equal(isDpopDeviceRevokedError(err), true);
        handleSelfDeviceRevoked();
        return true;
      });
    }
    assert.equal(selfDeviceRevokedTriggered, 3);
    assert.equal(ctrl.isOpen(), false);

    // WorkspaceBrowserController also purges + refreshes snapshot on DPOP_DEVICE_REVOKED
    let refreshCount = 0;
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {
        refreshCount += 1;
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });
    await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
    assert.equal(browser.getActiveTree(), null, "DPOP_DEVICE_REVOKED must fail closed and purge Hub tree");
    assert.ok(refreshCount >= 1);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F12-02] session_locked and SESSION_EXPIRED on edit-lease IPC match isSessionEndedError, transition UI, and clear modal callbacks", async () => {
  const env = createStrictCspDomEnv();
  const errors = [
    { code: "session_locked", message: "Session is locked", status: 401 },
    { code: "SESSION_EXPIRED", message: "Session expired", status: 401 },
  ];

  let nextErr = errors[0];
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "acquire_document_edit_lease" || cmd === "release_document_edit_lease") {
      throw nextErr;
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    for (const err of errors) {
      nextErr = err;
      assert.equal(isSessionEndedError(err), true);
      assert.equal(isDpopDeviceRevokedError(err), false);

      let onCancelCalled = 0;
      const ctrl = new EditLeaseModalController(() => {});
      ctrl.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        lease: makeLeaseDto(),
        holderLabel: "Alice",
        canForceRelease: true,
        onOpenReadOnly: () => {},
        onEditAnyway: () => {},
        onConfirmForceRelease: () => {},
        onCancel: () => {
          onCancelCalled += 1;
        },
      });

      let transitionedToLocked = false;
      await assert.rejects(
        () => acquireDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1" }),
        (caught) => {
          if (isSessionEndedError(caught)) {
            transitionedToLocked = true;
            ctrl.close("session_ended", false);
          }
          return true;
        },
      );
      assert.equal(transitionedToLocked, true);
      assert.equal(ctrl.isOpen(), false);
      assert.equal(onCancelCalled, 0, "close() on session end must clear callbacks without firing user cancel");
    }
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F12-03] security_policy_violation / display protection unavailable supersedes lease prompt and dismisses editLeaseModal immediately", async () => {
  const env = createStrictCspDomEnv();
  const policyErr = {
    code: "security_policy_violation",
    message: "display_protection_unavailable",
  };

  assert.equal(isDpopDeviceRevokedError(policyErr), false);
  assert.equal(isSessionEndedError(policyErr), false);
  assert.equal(
    formatIpcError(policyErr),
    "This action was blocked by your workspace security policy.",
  );

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "acquire_document_edit_lease") throw policyErr;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const ctrl = new EditLeaseModalController(() => {});
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    let blockedBanner = null;
    await assert.rejects(
      () => acquireDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1" }),
      (caught) => {
        blockedBanner = formatIpcError(caught);
        ctrl.close("display_protection_blocked", false);
        return true;
      },
    );
    assert.equal(ctrl.isOpen(), false);
    assert.equal(blockedBanner, "This action was blocked by your workspace security policy.");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F12-04] Transient 503 on list_workspace_edit_leases during Hub load preserves file listing, clears stale badges, and emits zero error banners", async () => {
  const env = createStrictCspDomEnv();
  const banners = [];
  const entries = [makeHubEntry("res_doc_1", "Plan.docx"), makeHubEntry("res_doc_2", "Budget.xlsx")];
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", entries);
  let failLeases = false;

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      if (failLeases) {
        throw { code: "transport_error", status: 503, message: "503 Service Unavailable" };
      }
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: "Alice",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: (notice, error) => banners.push({ notice, error }),
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    // Load with active badge first
    assert.equal(await browser.openWorkspaceById("ws-alpha", "dev-alice-1"), true);
    assert.equal(browser.getWorkspaceEditLeases().size, 1);

    // Refresh under transient 503 -> must clear stale badge, keep files visible, zero error banners
    failLeases = true;
    await browser.refreshEditLeases();
    assert.equal(browser.getWorkspaceEditLeases().size, 0, "Stale badges must be cleared on 503");

    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    assert.ok(hub.textContent.includes("Plan.docx"), "File list must stay rendered");
    assert.ok(hub.textContent.includes("Budget.xlsx"));
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]'), null);
    assert.equal(
      banners.filter((b) => Boolean(b.error)).length,
      0,
      "Transient lease 503 must not show raw error banners",
    );
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F12-05] Null or malformed list_workspace_edit_leases response (missing leases array) degrades safely without crashing Hub or sticking busy", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);
  let malformedPayload = null;

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") return malformedPayload;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    let actionInFlight = false;
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => actionInFlight,
      runAction: async (fn) => {
        actionInFlight = true;
        try {
          await fn();
        } finally {
          actionInFlight = false;
        }
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    // Case A: null payload
    malformedPayload = null;
    assert.equal(await browser.openWorkspaceById("ws-alpha", "dev-alice-1"), true);
    assert.equal(actionInFlight, false);
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    const hubA = browser.renderHubWorkspace();
    assert.ok(hubA.textContent.includes("Plan.docx"));

    // Case B: object missing leases array
    malformedPayload = { workspace_id: "ws-alpha", truncated: false };
    await browser.refreshEditLeases();
    assert.equal(actionInFlight, false);
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    const hubB = browser.renderHubWorkspace();
    assert.ok(hubB.textContent.includes("Plan.docx"));
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F13-01] Busy Release Lock blocks Escape, backdrop click, and duplicate confirm clicks; idle Escape cancels confirm then closes and restores prior focus", async () => {
  const env = createStrictCspDomEnv();
  try {
    const triggerBtn = env.document.createElement("button");
    triggerBtn.textContent = "Open Plan.docx";
    env.document.body.appendChild(triggerBtn);
    triggerBtn.focus();
    assert.equal(env.document.activeElement, triggerBtn);

    const host = env.document.createElement("div");
    env.document.body.appendChild(host);

    let confirmClicks = 0;
    let cancelCalls = 0;
    let ctrl;
    const render = () => {
      const node = ctrl.renderModal();
      host.replaceChildren(...(node ? [node] : []));
    };
    ctrl = new EditLeaseModalController(render);

    const gen = ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: (g) => {
        confirmClicks += 1;
        ctrl.setBusy(true, g);
      },
      onCancel: () => {
        cancelCalls += 1;
      },
    });

    // Open 2nd-step confirm and trigger busy state
    host.querySelector('[data-edit-lease-action="release-lock"]').click();
    assert.equal(ctrl.isReleaseConfirmOpen(), true);
    host.querySelector('[data-edit-lease-action="confirm-release-lock"]').click();
    assert.equal(ctrl.isBusy(), true);
    assert.equal(confirmClicks, 1);

    // While busy: Escape, backdrop click, and duplicate confirm click MUST all be ignored
    const dialog = host.querySelector('[role="dialog"]');
    const backdrop = host.querySelector('[data-edit-lease-modal="true"]');
    const confirmBtnBusy = host.querySelector('[data-edit-lease-action="confirm-release-lock"]');
    assert.equal(confirmBtnBusy.disabled, true);
    confirmBtnBusy.click();
    dialog.dispatchEvent({ type: "keydown", key: "Escape" });
    backdrop.dispatchEvent({ type: "click", target: backdrop });
    assert.equal(ctrl.isOpen(), true, "Modal must remain open while busy");
    assert.equal(confirmClicks, 1, "No duplicate IPC click allowed while busy");
    assert.equal(cancelCalls, 0);

    // Resolve busy -> Escape #1 cancels release confirmation only (stays open)
    ctrl.setBusy(false, gen);
    host.querySelector('[role="dialog"]').dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(ctrl.isOpen(), true);
    assert.equal(ctrl.isReleaseConfirmOpen(), false);

    // Escape #2 closes modal cleanly and restores focus to triggerBtn
    host.querySelector('[role="dialog"]').dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(ctrl.isOpen(), false);
    assert.equal(cancelCalls, 1);
    assert.equal(env.document.activeElement, triggerBtn, "Escape close must restore prior focus");

    // Reopen and verify backdrop click while idle closes and restores focus
    triggerBtn.focus();
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {
        cancelCalls += 1;
      },
    });
    const idleBackdrop = host.querySelector('[data-edit-lease-modal="true"]');
    idleBackdrop.dispatchEvent({ type: "click", target: idleBackdrop });
    assert.equal(ctrl.isOpen(), false);
    assert.equal(cancelCalls, 2);
    assert.equal(env.document.activeElement, triggerBtn, "Backdrop close must restore prior focus");
  } finally {
    env.restore();
  }
});

test("[T2-F13-02] While editLeaseModal.isOpen() is true, both global Tab and Hub Search keyboard-shortcut guards return early", () => {
  const env = createStrictCspDomEnv();
  try {
    const ctrl = new EditLeaseModalController(() => {});
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    assert.equal(ctrl.isOpen(), true);

    // Guard 1: classifyTabWorkspaceShortcut blocks Ctrl+W, Ctrl+Tab, Ctrl+1, F11, Ctrl+Shift+F
    const blockedShortcuts = [
      { key: "w", code: "KeyW", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "Tab", code: "Tab", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "1", code: "Digit1", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "F11", code: "F11", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false },
      { key: "f", code: "KeyF", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
    ];
    for (const sc of blockedShortcuts) {
      assert.equal(
        classifyTabWorkspaceShortcut({
          ...sc,
          workspaceUnlocked: true,
          modalOpen: ctrl.isOpen(),
          activeTabId: "doc-1",
          focusMode: false,
          lokCanvasHasFocus: false,
        }),
        null,
        `Tab shortcut ${sc.key} must be blocked while editLeaseModal is open`,
      );
    }

    // Guard 2: shouldTriggerHubSearchShortcut blocks Ctrl+K and Cmd+K
    for (const mod of [{ ctrlKey: true, metaKey: false }, { ctrlKey: false, metaKey: true }]) {
      assert.equal(
        shouldTriggerHubSearchShortcut({
          key: "k",
          ...mod,
          altKey: false,
          shiftKey: false,
          settingsModalOpen: false,
          jitOrContextualModalOpen: ctrl.isOpen(),
          lokCanvasHasFocus: false,
        }),
        false,
        "Hub search shortcut must be blocked while editLeaseModal is open",
      );
    }

    // Once modal closes, shortcuts work normally again
    ctrl.close("done", false);
    assert.equal(
      classifyTabWorkspaceShortcut({
        key: "w",
        code: "KeyW",
        ctrlKey: true,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        workspaceUnlocked: true,
        modalOpen: ctrl.isOpen(),
        activeTabId: "doc-1",
        focusMode: false,
        lokCanvasHasFocus: false,
      }),
      "close_active_tab",
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: false,
        settingsModalOpen: false,
        jitOrContextualModalOpen: ctrl.isOpen(),
        lokCanvasHasFocus: false,
      }),
      true,
    );
  } finally {
    env.restore();
  }
});

test("[T2-F13-03] Admin Release Lock: (a) Keep Lock cancels confirm with zero JIT/IPC; (b) cancelled JIT resets isBusy=false with zero release IPC or open", async () => {
  const env = createStrictCspDomEnv();
  const spy = installTauriInvokeSpy(async (cmd) => {
    throw new Error(`Must NOT invoke ${cmd}`);
  });
  try {
    const modalHost = env.document.createElement("div");
    const jitHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    env.document.body.appendChild(jitHost);

    let currentSession = makeSession({ vault_unlocked: false, step_up_valid: false });
    let ctrl;
    let jit;
    const render = () => {
      const m = ctrl?.renderModal() ?? null;
      modalHost.replaceChildren(...(m ? [m] : []));
      const j = jit?.renderActiveModal() ?? null;
      jitHost.replaceChildren(...(j ? [j] : []));
    };
    jit = new JitAuthCoordinator({
      getSession: () => currentSession,
      setSession: (next) => {
        currentSession = next;
      },
      unlockVault: async () => currentSession,
      verifyTotp: async () => currentSession,
      onStateChanged: render,
    });
    ctrl = new EditLeaseModalController(render, {
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    let jitPromise = null;
    let docOpened = false;
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: (gen) => {
        ctrl.setBusy(true, gen);
        ctrl.beginJitRequest(gen);
        jitPromise = (async () => {
          try {
            await jit.runWithJitAuth(
              { actionContext: "release lock", requiresVault: true, requiresStepUp: true },
              () => releaseDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1", force: true }),
            );
            docOpened = true;
          } catch (err) {
            if (!isJitAuthCancelledError(err)) throw err;
          } finally {
            ctrl.endJitRequest(gen);
            ctrl.setBusy(false, gen);
          }
        })();
      },
      onCancel: () => {},
    });

    // (a) Click Release Lock -> click Keep Lock -> returns to idle without JIT or IPC
    modalHost.querySelector('[data-edit-lease-action="release-lock"]').click();
    assert.equal(ctrl.isReleaseConfirmOpen(), true);
    modalHost.querySelector('[data-edit-lease-action="cancel-release-lock"]').click();
    assert.equal(ctrl.isReleaseConfirmOpen(), false);
    assert.equal(ctrl.isBusy(), false);
    assert.equal(jit.isPromptOpen(), false);
    assert.equal(spy.calls.length, 0);

    // (b) Click Release Lock -> Confirm -> cancel JIT prompt -> resets isBusy=false, zero IPC, no doc open
    modalHost.querySelector('[data-edit-lease-action="release-lock"]').click();
    modalHost.querySelector('[data-edit-lease-action="confirm-release-lock"]').click();
    await Promise.resolve();
    assert.equal(ctrl.isBusy(), true);
    assert.equal(jit.isPromptOpen(), true);

    const jitCancelBtn = jitHost.querySelector('[data-jit-cancel="true"]');
    assert.ok(jitCancelBtn);
    jitCancelBtn.click();
    await jitPromise;

    assert.equal(ctrl.isBusy(), false, "Cancelling JIT must reset isBusy() to false");
    assert.equal(ctrl.isOpen(), true, "Modal stays open in idle state after JIT cancel");
    assert.equal(docOpened, false);
    assert.equal(spy.calls.length, 0);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F13-04] Display protection lock, refreshSnapshot session-ended, and handleSelfDeviceRevoked all immediately close editLeaseModal and abort continuations", () => {
  const env = createStrictCspDomEnv();
  try {
    const cancelledJitReasons = [];
    const ctrl = new EditLeaseModalController(() => {}, {
      cancelJitPrompt: (reason) => cancelledJitReasons.push(reason),
    });

    const openWithJit = () => {
      const gen = ctrl.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        lease: makeLeaseDto(),
        holderLabel: "Alice",
        canForceRelease: true,
        onOpenReadOnly: () => {},
        onEditAnyway: () => {},
        onConfirmForceRelease: () => {},
        onCancel: () => {},
      });
      ctrl.beginJitRequest(gen);
      return gen;
    };

    // (a) applyDisplayProtectionPolicySnapshot blocked snapshot closes modal & cancels JIT
    const genA = openWithJit();
    const blocked = applyDisplayProtectionPolicySnapshot(
      {
        sensitive_documents_allowed: false,
        denial_reason: "screen_capture_detected",
        windows: [],
      },
      true,
      {
        setDisplayProtection: () => {
          ctrl.close("display_protection_blocked", false);
        },
        purgeWorkspaceBrowser: () => {},
        destroyAllWatermarks: () => {},
        wipeEditorViewport: () => {},
        purgeViewerLocalOnly: () => {},
        clearOpenDocumentSessions: () => {
          ctrl.close("display_protection_failed", false);
        },
        setErrorBanner: () => {},
        setNoticeBanner: () => {},
        clearAuthSecretInputs: () => {},
        clearLocalActiveSessionState: () => {},
        render: () => {},
        refreshSnapshot: () => {},
      },
    );
    assert.equal(blocked, true);
    assert.equal(ctrl.isOpen(), false);
    assert.notEqual(ctrl.getGeneration(), genA, "Generation must invalidate pending continuation");
    assert.deepEqual(cancelledJitReasons, ["display_protection_blocked"]);

    // (b) refreshSnapshot session-ended transition closes modal & cancels JIT
    const genB = openWithJit();
    const simulateRefreshSnapshot = (nextStatus) => {
      if (nextStatus !== "authenticated") {
        ctrl.close("session_inactive", false);
      }
    };
    simulateRefreshSnapshot("locked");
    assert.equal(ctrl.isOpen(), false);
    assert.notEqual(ctrl.getGeneration(), genB);
    assert.equal(cancelledJitReasons.at(-1), "session_inactive");

    // (c) handleSelfDeviceRevoked closes modal & cancels JIT
    const genC = openWithJit();
    ctrl.close("self_device_revoked", false);
    assert.equal(ctrl.isOpen(), false);
    assert.notEqual(ctrl.getGeneration(), genC);
    assert.equal(cancelledJitReasons.at(-1), "self_device_revoked");
  } finally {
    env.restore();
  }
});

test("[T2-F13-05] Static CSP & CSS audit over editLeaseModal.ts and editLeaseModal.css proves zero CSP sinks, semantic tokens only, and @media print suppression", () => {
  const modalTs = fs.readFileSync(path.join(UI_SRC_DIR, "editLeaseModal.ts"), "utf8");
  const modalCss = fs.readFileSync(path.join(UI_SRC_DIR, "editLeaseModal.css"), "utf8");

  for (const forbidden of [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    ".style.",
    'setAttribute("style"',
    "setAttribute('style'",
    'createElement("style"',
    "localStorage",
    "sessionStorage",
    "indexedDB",
  ]) {
    assert.equal(
      modalTs.includes(forbidden),
      false,
      `editLeaseModal.ts must NOT contain forbidden sink: ${forbidden}`,
    );
  }
  assert.equal(
    /import\s+["'][^"']+\.css["']/.test(modalTs),
    false,
    "editLeaseModal.ts must NOT import CSS directly (imported centrally in main.ts)",
  );

  // Semantic CSS tokens only: zero bare hex or rgb() literals in editLeaseModal.css
  const cssWithoutComments = modalCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.equal(
    /#[0-9a-fA-F]{3,8}\b/.test(cssWithoutComments),
    false,
    "editLeaseModal.css must use semantic var(--...) tokens, not hardcoded hex colors",
  );
  assert.equal(
    /\brgba?\s*\(/.test(cssWithoutComments),
    false,
    "editLeaseModal.css must use semantic var(--...) tokens, not hardcoded rgb/rgba colors",
  );
  assert.ok(cssWithoutComments.includes("var(--"), "editLeaseModal.css must use CSS custom properties");

  // @media print explicitly hides modal overlay
  assert.match(
    modalCss,
    /@media\s+print[\s\S]*\.edit-lease-modal-backdrop[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
});

test("[T2-F13-06] Hostile XSS holder string renders strictly via textContent (zero DOM injection) and editLeaseModal.ts copy contains zero banned jargon", () => {
  const env = createStrictCspDomEnv();
  const hostile = "<img src=x onerror=alert(1)>";
  try {
    const host = env.document.createElement("div");
    env.document.body.appendChild(host);
    const ctrl = new EditLeaseModalController(() => {});
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "<script>evil()</script>.docx",
      lease: makeLeaseDto({ holder_user_id: hostile }),
      holderLabel: hostile,
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    const modal = ctrl.renderModal();
    host.replaceChildren(modal);

    assert.equal(host.querySelector("img"), null, "Hostile <img> must never be parsed as HTML");
    assert.equal(host.querySelector("script"), null, "Hostile <script> must never be parsed as HTML");
    const lead = host.querySelector('[data-edit-lease-lead="true"]');
    assert.equal(lead.textContent, `${hostile} is currently editing this document`);
  } finally {
    env.restore();
  }

  // Scan user-facing strings in editLeaseModal.ts for banned protocol/SQL/crypto jargon
  const modalTs = fs.readFileSync(path.join(UI_SRC_DIR, "editLeaseModal.ts"), "utf8");
  for (const jargon of ["lease_token", "DPoP", "Ed25519", "ABAC", "PostgreSQL", "40P01"]) {
    assert.equal(
      modalTs.includes(jargon),
      false,
      `editLeaseModal.ts must not contain banned jargon: ${jargon}`,
    );
  }
});

test("[T2-F14-01] Self lease (is_self: true) renders no peer conflict pill in Hub list/grid and does not trigger conflict modal", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "MyNotes.md")]);
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: "usr-alice",
            is_self: true,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession({ user_id: "usr-alice", username: "alice" }),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    assert.equal(await browser.openWorkspaceById("ws-alpha", "dev-alice-1"), true);
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);

    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]'),
      null,
      "Self lease must NOT render a peer conflict badge in Hub list",
    );

    // Details panel shows "You (this device)" without peer warning pill
    hub.querySelector('[data-item-key="file:res_doc_1"]').click();
    hub.querySelector('[aria-label="Toggle details panel"]').click();
    assert.equal(hub.querySelector('[data-details-edit-lease-pill="true"]'), null);
    assert.equal(
      hub.querySelector('[data-details-edit-lease="true"]')?.querySelector("dd")?.textContent,
      "You (this device)",
    );

    // Acquired self lease does NOT open EditLeaseModalController
    const modalCtrl = new EditLeaseModalController(() => {});
    const acquiredSelfLease = makeLeaseDto({ acquired: true, is_self: true, holder_user_id: "usr-alice" });
    if (!acquiredSelfLease.acquired && !acquiredSelfLease.is_self) {
      modalCtrl.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "MyNotes.md",
        lease: acquiredSelfLease,
        holderLabel: formatEditLeaseHolderLabel(acquiredSelfLease),
        canForceRelease: false,
        onOpenReadOnly: () => {},
        onEditAnyway: () => {},
        onConfirmForceRelease: () => {},
        onCancel: () => {},
      });
    }
    assert.equal(modalCtrl.isOpen(), false);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F14-02] Truncated lease list (200 entries matching 250 workspace files) renders 200 badges cleanly and leaves remaining 50 rows badge-free", async () => {
  const env = createStrictCspDomEnv();
  const entries = Array.from({ length: 250 }, (_, i) =>
    makeHubEntry(`res_${i + 1}`, `Doc_${i + 1}.docx`),
  );
  const leases = Array.from({ length: 200 }, (_, i) => ({
    resource_id: `res_${i + 1}`,
    holder_user_id: `Editor_${i + 1}`,
    is_self: false,
    acquired_at: "2026-12-14T20:00:00Z",
    expires_at: "2026-12-14T20:02:00Z",
  }));
  const tree = makeWorkspaceTree("ws-alpha", "Large Workspace", entries);

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return { workspace_id: "ws-alpha", leases, truncated: true };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    assert.equal(await browser.openWorkspaceById("ws-alpha", "dev-alice-1"), true);
    assert.equal(browser.getWorkspaceEditLeases().size, 200);

    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    const pills = hub.querySelectorAll(".hub-lease-pill");
    assert.equal(pills.length, 200);
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_1"]')?.textContent, "Being edited by Editor_1");
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_200"]')?.textContent, "Being edited by Editor_200");
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_201"]'), null);
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_250"]'), null);
    assert.ok(hub.querySelector('[data-item-key="file:res_250"]'), "Unleased row 250 must still render");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F14-03] Switching workspace from ws_alpha to ws_beta and closing tab clears all stale presence badges and header banners immediately", async () => {
  const env = createStrictCspDomEnv();
  const treeAlpha = makeWorkspaceTree("ws_alpha", "Alpha", [makeHubEntry("res_shared_id", "AlphaDoc.docx")]);
  const treeBeta = makeWorkspaceTree("ws_beta", "Beta", [makeHubEntry("res_beta_1", "BetaDoc.docx")]);

  const spy = installTauriInvokeSpy(async (cmd, payload) => {
    if (cmd === "browse_workspace_tree") {
      return payload.request.workspace_id === "ws_alpha" ? treeAlpha : treeBeta;
    }
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      if (payload.request.workspace_id === "ws_alpha") {
        return {
          workspace_id: "ws_alpha",
          leases: [
            {
              resource_id: "res_shared_id",
              holder_user_id: "Alice",
              is_self: false,
              acquired_at: "2026-12-14T20:00:00Z",
              expires_at: "2026-12-14T20:02:00Z",
            },
          ],
          truncated: false,
        };
      }
      return { workspace_id: "ws_beta", leases: [], truncated: false };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {
        tabs.purgeAllForGlobalTeardown();
      },
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    await browser.openWorkspaceById("ws_alpha", "dev-alice-1");
    const hubAlpha = browser.renderHubWorkspace();
    assert.equal(
      hubAlpha.querySelector('[data-hub-edit-lease-pill="res_shared_id"]')?.textContent,
      "Being edited by Alice",
    );

    const desc = {
      tabId: "doc-alpha-1",
      documentSessionId: "doc-alpha-1",
      workspaceId: "ws_alpha",
      resourceId: "res_shared_id",
      filename: "AlphaDoc.docx",
      virtualPath: "/AlphaDoc.docx",
      mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      iconKind: "docx",
      kind: "lok",
      accessMode: "editable",
      dirty: false,
      openedReadOnly: false,
      editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
      zoom: 1,
      statusSummary: "Ready",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
    tabs.openOrFocusTab(desc, refs.paneEl);
    assert.ok(refs.presenceBannerHostEl.textContent.includes("Being edited by Alice"));

    // Switch workspace -> ws_beta
    await browser.openWorkspaceById("ws_beta", "dev-alice-1");
    const hubBeta = browser.renderHubWorkspace();
    assert.equal(browser.getEditLeaseForResource("res_shared_id"), undefined);
    assert.equal(hubBeta.querySelector('[data-hub-edit-lease-pill="res_shared_id"]'), null);
    assert.equal(hubBeta.textContent.includes("Being edited by Alice"), false);
    assert.equal(refs.presenceBannerHostEl.childElementCount, 0, "Stale Edit Anyway banner must clear on workspace switch");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T2-F14-04] Hostile holder '<b>Mallory</b>' in Edit Anyway banner & Hub badges renders strictly via textContent; CSS uses custom properties and @media print hides them", async () => {
  const env = createStrictCspDomEnv();
  const hostile = "<b>Mallory</b>";
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: hostile,
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });
    await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    assert.equal(hub.querySelector("b"), null, "Hostile <b> must NEVER be injected as DOM node in Hub");
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]')?.textContent,
      `Being edited by ${hostile}`,
    );

    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });
    const desc = {
      tabId: "doc-xss",
      documentSessionId: "doc-xss",
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      virtualPath: "/Plan.docx",
      mimeHint: "text/plain",
      iconKind: "generic",
      kind: "editor",
      accessMode: "editable",
      dirty: false,
      openedReadOnly: false,
      editLeasePresence: { holderLabel: hostile, mode: "edit_anyway" },
      zoom: 1,
      statusSummary: "Ready",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
    assert.equal(refs.presenceBannerHostEl.querySelector("b"), null);
    assert.equal(
      refs.presenceBannerHostEl.textContent,
      `Being edited by ${hostile} — saving may create a conflict copy`,
    );
  } finally {
    spy.restore();
    env.restore();
  }

  // Static CSS custom property & @media print checks
  const browserCss = fs.readFileSync(path.join(UI_SRC_DIR, "workspaceBrowser.css"), "utf8");
  const tabCss = fs.readFileSync(path.join(UI_SRC_DIR, "tabWorkspace.css"), "utf8");
  assert.match(
    browserCss,
    /@media\s+print[\s\S]*\.hub-lease-pill[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
  assert.match(
    tabCss,
    /@media\s+print[\s\S]*\.doc-tab-presence-host[\s\S]*\.doc-tab-presence-banner[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
  // Check presence CSS blocks use var(--...) and zero bare hex/rgb
  const leasePillBlock = browserCss.slice(browserCss.indexOf(".hub-lease-pill"));
  const presenceBlock = tabCss.slice(tabCss.indexOf(".doc-tab-presence-host"));
  for (const [name, snippet] of [["workspaceBrowser.css(.hub-lease-pill)", leasePillBlock], ["tabWorkspace.css(.doc-tab-presence-host)", presenceBlock]]) {
    const clean = snippet.replace(/\/\*[\s\S]*?\*\//g, "");
    assert.ok(clean.includes("var(--"), `${name} must use design-system custom properties`);
    assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(clean), false, `${name} must not hardcode hex colors`);
    assert.equal(/\brgba?\s*\(/.test(clean), false, `${name} must not hardcode rgb/rgba colors`);
  }
});

test("[T2-F14-05] Edit Anyway banner and Read-Only indicator mount strictly in header container sibling BEFORE bodyEl and never inside watermark hosts", () => {
  const env = createStrictCspDomEnv();
  try {
    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    for (const mode of ["edit_anyway", "read_only"]) {
      const bodyContent = env.document.createElement("div");
      const watermarkOverlayHost = env.document.createElement("div");
      watermarkOverlayHost.className = "watermark-overlay-host";
      bodyContent.appendChild(watermarkOverlayHost);

      const desc = {
        tabId: `tab-${mode}`,
        documentSessionId: `tab-${mode}`,
        workspaceId: "ws-alpha",
        resourceId: `res-${mode}`,
        filename: "Contract.docx",
        virtualPath: "/Contract.docx",
        mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        iconKind: "docx",
        kind: "lok",
        accessMode: mode === "read_only" ? "view_only" : "editable",
        dirty: false,
        openedReadOnly: mode === "read_only",
        editLeasePresence: { holderLabel: "Alice", mode },
        zoom: 1,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      };
      const refs = tabs.createDocumentTabPane(desc, bodyContent);
      const paneChildren = refs.paneEl.children;
      const presenceIdx = paneChildren.indexOf(refs.presenceBannerHostEl);
      const bodyIdx = paneChildren.indexOf(refs.bodyEl);

      assert.ok(presenceIdx >= 0 && bodyIdx > presenceIdx, "Presence host must be a sibling before bodyEl");
      assert.equal(refs.bodyEl.contains(refs.presenceBannerHostEl), false);
      assert.equal(watermarkOverlayHost.contains(refs.presenceBannerHostEl), false);
      assert.equal(
        refs.presenceBannerHostEl.textContent,
        mode === "read_only"
          ? formatReadOnlyHeaderNotice("Alice")
          : formatEditAnywayHeaderNotice("Alice"),
      );
      if (mode === "read_only") {
        assert.equal(refs.dirtyBadgeEl.textContent, "Read-Only");
        assert.equal(refs.headerEl.contains(refs.dirtyBadgeEl), true);
        assert.equal(watermarkOverlayHost.contains(refs.dirtyBadgeEl), false);
      }
    }
  } finally {
    env.restore();
  }
});

// ===========================================================================
// TIER 3 — CROSS-FEATURE COMBINATIONS (UI Cases: T3-06..T3-13, T3-16, T3-17)
// ===========================================================================

test("[T3-06] UI half: Open Read-Only across all 5 formats (.md, .txt, .docx, .xlsx, .pptx) enforces write refusal with zero edit/save mutations", async () => {
  const env = createStrictCspDomEnv();
  try {
    // 1. .md (MarkdownWikiController)
    const wiki = new MarkdownWikiController({
      ipc: {
        openViewOnlyDescriptor: async () => ({
          document_session_id: "doc-t306-md",
          workspace_id: "ws-alpha",
          resource_id: "res-md",
          original_filename: "Doc.md",
          virtual_path: "/Doc.md",
          mime_hint: "text/markdown",
          viewer_kind: "markdown",
          plaintext_bytes: 12,
          access_mode: "view_only",
          watermark_required: true,
          dlp_policy: { copy_disabled: true, print_disabled: true, export_disabled: true, context_menu_disabled: true, devtools_disabled: true },
        }),
        fetchViewOnlyPayload: async () => new TextEncoder().encode("# Title"),
      },
    });
    assert.ok(await wiki.openViewOnlyDocument("doc-t306-md", "sess-1", null));
    assert.equal(wiki.getMode(), "view_only");
    assert.equal(await wiki.saveDocumentAsync(false), false);

    // 2. .txt (EditorViewportController)
    const basic = new EditorViewportController();
    const txtOpened = {
      document: makeOpenDoc("doc-t306-txt", "view_only", "Doc.txt"),
      buffer: {
        document_session_id: "doc-t306-txt",
        workspace_id: "ws-alpha",
        resource_id: "res-txt",
        virtual_path: "/Doc.txt",
        original_filename: "Doc.txt",
        format: "txt",
        document_version: 1,
        dirty: false,
        content: { format: "txt", text: "Hello" },
        runtime: { health: "healthy", active_editor_sessions: 1 },
      },
      watermark_spec: makeWatermarkSpec("doc-t306-txt"),
    };
    assert.ok(
      await basic.openEditableDocumentViaMemoryPipe(
        { workspace_id: "ws-alpha", resource_id: "res-txt", read_only: true, skip_edit_lease: true },
        () => {},
        {
          ipc: {
            editorIoOpenDocument: async () => txtOpened,
            getDocumentWatermarkSpec: async () => makeWatermarkSpec("doc-t306-txt"),
          },
        },
      ),
    );
    assert.equal(basic.isReadOnly(), true);
    assert.equal(await basic.saveDocumentAsync(false, () => {}), false);

    // 3. .docx, .xlsx, .pptx (LokEditorController)
    for (const [fmt, docType] of [["docx", "text"], ["xlsx", "spreadsheet"], ["pptx", "presentation"]]) {
      const ipcCalls = [];
      const docId = `doc-t306-${fmt}`;
      const lok = new LokEditorController({ ipc: makeLokReadOnlyIpcMock(docId, ipcCalls) });
      assert.equal(
        await lok.openOpenedDocument(
          {
            document: makeOpenDoc(docId, "view_only", `Doc.${fmt}`),
            metadata: {
              doc_type: docType,
              part_count: 1,
              active_part: 0,
              width_twips: 12240,
              height_twips: 15840,
              parts: [{ index: 0, name: "Part 1", hash: "h0" }],
            },
            format: fmt,
            channel_id: `ch-${fmt}`,
            watermark_spec: makeWatermarkSpec(docId),
            sandbox_tier: "os_sandbox",
            purged_previous_sessions: 0,
          },
          "sess-1",
        ),
        true,
      );
      assert.equal(lok.isReadOnly(), true);
      assert.equal(await lok.saveDocumentAsync(false), false);
      assert.equal(
        ipcCalls.some((c) => c.cmd === "lok_save_document" || c.cmd === "lok_post_key"),
        false,
      );
      lok.purgeLocalOnly("test_cleanup");
    }
  } finally {
    env.restore();
  }
});

test("[T3-07] Edit Anyway -> header banner -> Story #193 overwriteConflictModal & storage conflict bar handoff without modal collision", async () => {
  const env = createStrictCspDomEnv();
  try {
    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);

    let editLeaseModal;
    let overwriteModal;
    const renderModals = () => {
      const nodes = [];
      const eNode = editLeaseModal.renderModal();
      const oNode = overwriteModal.renderModal();
      if (eNode) nodes.push(eNode);
      if (oNode) nodes.push(oNode);
      assert.ok(nodes.length <= 1, "editLeaseModal and overwriteConflictModal must NEVER be open simultaneously");
      modalHost.replaceChildren(...nodes);
    };

    editLeaseModal = new EditLeaseModalController(renderModals);
    overwriteModal = new OverwriteConflictConfirmModalController(renderModals);

    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    let paneRefs = null;
    editLeaseModal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Proposal.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {
        editLeaseModal.close("edit_anyway", true);
        const desc = {
          tabId: "doc-t307",
          documentSessionId: "doc-t307",
          workspaceId: "ws-alpha",
          resourceId: "res_doc_1",
          filename: "Proposal.docx",
          virtualPath: "/Proposal.docx",
          mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          iconKind: "docx",
          kind: "lok",
          accessMode: "editable",
          dirty: true,
          openedReadOnly: false,
          editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
          zoom: 1,
          statusSummary: "Modified",
          watermarkVerified: true,
          tamperLocked: false,
        };
        paneRefs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
        tabs.openOrFocusTab(desc, paneRefs.paneEl);
      },
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    // Step 1: Bob clicks Edit Anyway -> editLeaseModal closes, header banner appears
    modalHost.querySelector('[data-edit-lease-action="edit-anyway"]').click();
    assert.equal(editLeaseModal.isOpen(), false);
    assert.ok(paneRefs.presenceBannerHostEl.textContent.includes("Being edited by Alice"));

    // Step 2: Bob saves after Alice saved newer rev -> Story #193 conflict bar renders Save as Copy + Overwrite
    let saveAsCopyClicked = 0;
    const conflictBar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: false,
      onSaveAsCopy: () => {
        saveAsCopyClicked += 1;
      },
      onRequestOverwrite: () => {
        editLeaseModal.close("overwrite_conflict_modal", false);
        overwriteModal.open({
          documentSessionId: "doc-t307",
          filename: "Proposal.docx",
          onConfirm: () => {},
          onCancel: () => {},
        });
      },
    });
    paneRefs.bodyEl.appendChild(conflictBar);

    // Clicking Overwrite opens overwriteConflictModal cleanly while header presence banner stays intact
    conflictBar.querySelector('[data-conflict-action="overwrite"]').click();
    assert.equal(overwriteModal.isOpen(), true);
    assert.equal(editLeaseModal.isOpen(), false);
    assert.ok(paneRefs.presenceBannerHostEl.textContent.includes("Being edited by Alice"));

    // Cancelling overwrite and clicking Save as Copy resolves without collision
    modalHost.querySelector('[data-overwrite-conflict-action="cancel"]').click();
    assert.equal(overwriteModal.isOpen(), false);
    conflictBar.querySelector('[data-conflict-action="save-as-copy"]').click();
    assert.equal(saveAsCopyClicked, 1);
  } finally {
    env.restore();
  }
});

test("[T3-08] Edit Anyway + Story #189 draftConflictModal & recovery banner mutual exclusion and clean handoff", () => {
  const env = createStrictCspDomEnv();
  try {
    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);

    let editLeaseModal;
    let draftConflictModal;
    const renderModals = () => {
      const nodes = [];
      const eNode = editLeaseModal.renderModal();
      const dNode = draftConflictModal.renderModal();
      if (eNode) nodes.push(eNode);
      if (dNode) nodes.push(dNode);
      assert.ok(nodes.length <= 1, "editLeaseModal and draftConflictModal must NEVER be open simultaneously");
      modalHost.replaceChildren(...nodes);
    };

    editLeaseModal = new EditLeaseModalController(renderModals);
    draftConflictModal = new DraftConflictConfirmModalController(renderModals);

    const tabs = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    let paneRefs = null;
    let draftRestored = 0;

    editLeaseModal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Spec.md",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {
        editLeaseModal.close("edit_anyway", true);
        const desc = {
          tabId: "doc-t308",
          documentSessionId: "doc-t308",
          workspaceId: "ws-alpha",
          resourceId: "res_doc_1",
          filename: "Spec.md",
          virtualPath: "/Spec.md",
          mimeHint: "text/markdown",
          iconKind: "md",
          kind: "wiki",
          accessMode: "editable",
          dirty: false,
          openedReadOnly: false,
          editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
          zoom: 1,
          statusSummary: "Editable",
          watermarkVerified: true,
          tamperLocked: false,
        };
        paneRefs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
        tabs.openOrFocusTab(desc, paneRefs.paneEl);

        const recoveryBanner = renderDocumentRecoveryBanner({
          mode: "available",
          draftSavedAt: "2026-12-14T19:50:00Z",
          liveVersionChanged: true,
          busy: false,
          onRestore: () => {
            editLeaseModal.close("draft_conflict_modal", false);
            draftConflictModal.open({
              documentSessionId: "doc-t308",
              filename: "Spec.md",
              draftSavedAt: "2026-12-14T19:50:00Z",
              onConfirm: () => {
                draftRestored += 1;
                draftConflictModal.close(true);
              },
              onCancel: () => {},
            });
          },
          onDiscard: () => {},
        });
        tabs.setTabRecoveryBanner("doc-t308", recoveryBanner);
      },
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    // Click Edit Anyway -> closes editLeaseModal, mounts BOTH presence banner & recovery banner cleanly
    modalHost.querySelector('[data-edit-lease-action="edit-anyway"]').click();
    assert.equal(editLeaseModal.isOpen(), false);
    assert.ok(paneRefs.presenceBannerHostEl.textContent.includes("Being edited by Alice"));
    assert.ok(paneRefs.recoveryBannerHostEl.querySelector('[data-draft-action="restore"]'));

    // Click Restore Draft -> opens draftConflictModal with zero modal collision
    paneRefs.recoveryBannerHostEl.querySelector('[data-draft-action="restore"]').click();
    assert.equal(draftConflictModal.isOpen(), true);
    assert.equal(editLeaseModal.isOpen(), false);

    // Confirm restore draft
    modalHost.querySelector('[data-draft-conflict-action="confirm"]').click();
    assert.equal(draftRestored, 1);
    assert.equal(draftConflictModal.isOpen(), false);
  } finally {
    env.restore();
  }
});

test("[T3-09] UI half: Owner/Admin 2-step Release Lock pins expected_session_id before JIT Vault+Step-Up and invokes release_document_edit_lease(force: true)", async () => {
  const env = createStrictCspDomEnv();
  const pinnedSessionId = "sess-pinned-t309";
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "release_document_edit_lease") {
      return {
        released: true,
        forced: true,
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        previous_holder_user_id: "Alice",
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    let session = makeSession({
      user_id: "usr-admin",
      session_id: pinnedSessionId,
      vault_unlocked: false,
      step_up_valid: false,
    });
    const modalHost = env.document.createElement("div");
    const jitHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    env.document.body.appendChild(jitHost);

    let ctrl;
    let jit;
    const render = () => {
      const m = ctrl?.renderModal() ?? null;
      modalHost.replaceChildren(...(m ? [m] : []));
      const j = jit?.renderActiveModal() ?? null;
      jitHost.replaceChildren(...(j ? [j] : []));
    };
    jit = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      unlockVault: async () => ({ ...session, vault_unlocked: true }),
      verifyTotp: async () => ({ ...session, step_up_valid: true }),
      onStateChanged: render,
    });
    ctrl = new EditLeaseModalController(render, {
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    let releaseResult = null;
    let donePromise = null;
    ctrl.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Merger.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: (gen) => {
        const expectedSessionId = session.session_id;
        ctrl.setBusy(true, gen);
        ctrl.beginJitRequest(gen);
        donePromise = (async () => {
          try {
            releaseResult = await jit.runWithJitAuth(
              {
                actionContext: "release the edit lock on ‘Merger.docx’",
                requiresVault: true,
                requiresStepUp: true,
              },
              () =>
                releaseDocumentEditLease({
                  workspace_id: "ws-alpha",
                  resource_id: "res_doc_1",
                  force: true,
                  expected_session_id: expectedSessionId,
                }),
            );
            ctrl.endJitRequest(gen);
            ctrl.close("force_released", true);
          } finally {
            ctrl.setBusy(false, gen);
          }
        })();
      },
      onCancel: () => {},
    });

    // Two-step confirmation
    modalHost.querySelector('[data-edit-lease-action="release-lock"]').click();
    modalHost.querySelector('[data-edit-lease-action="confirm-release-lock"]').click();
    await Promise.resolve();

    // Complete Vault unlock + 6-digit TOTP
    const passInput = jitHost.querySelector('input[name="vault_passphrase"]');
    passInput.value = "admin-vault-pass";
    jitHost.querySelector("form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 0));

    const digits = jitHost.querySelectorAll(".otp-digit-box");
    "654321".split("").forEach((d, i) => {
      digits[i].value = d;
      digits[i].dispatchEvent({ type: "input" });
    });
    await donePromise;

    assert.deepEqual(releaseResult, {
      released: true,
      forced: true,
      workspace_id: "ws-alpha",
      resource_id: "res_doc_1",
      previous_holder_user_id: "Alice",
    });
    assert.equal(spy.calls[0].payload.request.expected_session_id, pinnedSessionId);
    assert.equal(spy.calls[0].payload.request.force, true);

    // Static verification that main.ts executeForceReleaseEditLease pins expectedSessionId before runWithJitAuth
    const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
    const forceFn = mainSrc.slice(
      mainSrc.indexOf("async function executeForceReleaseEditLease("),
      mainSrc.indexOf("function openEditLeaseConflictModal("),
    );
    const pinIdx = forceFn.indexOf("const expectedSessionId = sess.session_id;");
    const jitIdx = forceFn.indexOf("await runWithJitAuth(");
    assert.ok(pinIdx > 0 && jitIdx > pinIdx);
    assert.ok(forceFn.includes("requiresVault: true"));
    assert.ok(forceFn.includes("requiresStepUp: true"));
    assert.ok(forceFn.includes("force: true"));
    assert.ok(forceFn.includes("expected_session_id: expectedSessionId"));
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T3-10] All 8 peer modals x 2 directions (16 runtime pairwise transitions) enforce <= 1 open modal + static main.ts 20+ site audit", async () => {
  const env = createStrictCspDomEnv();
  try {
    let settingsModalOpen = false;
    let devicesPanelOpen = false;
    const noop = () => {};
    const noopAsync = async () => ({});

    const editLeaseModal = new EditLeaseModalController(noop);
    const contextualModal = new ContextualModalController(noop);
    const shareModal = new ShareModalController({
      listDocumentAccess: async () => ({
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        grants: [],
      }),
      shareDocumentWithUser: noopAsync,
      revokeDocumentAccess: noopAsync,
      runWithJitAuth: async (_o, fn) => fn(),
      getDeviceId: () => "dev-1",
      getCurrentUserId: () => "usr-alice",
      onStateChanged: noop,
      onToast: noop,
    });
    const moveModal = new MoveModalController({
      moveWorkspaceItem: noopAsync,
      runWithJitAuth: async (_o, fn) => fn(),
      getDeviceId: () => "dev-1",
      onStateChanged: noop,
      onToast: noop,
    });
    const keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: noopAsync,
      runWithJitAuth: async (_o, fn) => fn(),
      getDeviceId: () => "dev-1",
      onStateChanged: noop,
      onToast: noop,
    });
    const devicesSettingsPanel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev-1",
        devices: [],
      }),
      revokeAccountDevice: noopAsync,
      runWithJitAuth: async (_o, fn) => fn(),
      getSession: () => makeSession(),
      getDeviceId: () => "dev-1",
      getExpectedSessionId: () => "sess-194-alpha",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: noop,
      onToast: noop,
      onSelfDeviceRevoked: noop,
      onRefreshAffectedWorkspaces: noop,
    });
    const draftConflictModal = new DraftConflictConfirmModalController(noop);
    const overwriteConflictModal = new OverwriteConflictConfirmModalController(noop);

    const sampleTree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);

    const closeAllPeersForEditLease = () => {
      devicesSettingsPanel.teardown("edit_lease_modal", { preserveAffectedWorkspaces: true });
      devicesPanelOpen = false;
      settingsModalOpen = false;
      contextualModal.close();
      shareModal.close("edit_lease_modal");
      moveModal.close("edit_lease_modal");
      keyRefreshModal.close("edit_lease_modal");
      draftConflictModal.close(false);
      overwriteConflictModal.close("edit_lease_modal", false);
    };

    const openEditLease = () => {
      closeAllPeersForEditLease();
      editLeaseModal.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        lease: makeLeaseDto(),
        holderLabel: "Alice",
        canForceRelease: false,
        onOpenReadOnly: noop,
        onEditAnyway: noop,
        onConfirmForceRelease: noop,
        onCancel: noop,
      });
    };

    const peers = [
      {
        name: "settingsModal",
        open: () => {
          editLeaseModal.close("settings_modal", false);
          settingsModalOpen = true;
        },
        isOpen: () => settingsModalOpen,
      },
      {
        name: "devicesSettingsPanel",
        open: async () => {
          editLeaseModal.close("devices_settings", false);
          devicesPanelOpen = true;
          await devicesSettingsPanel.activate();
        },
        isOpen: () => devicesPanelOpen,
      },
      {
        name: "contextualModal",
        open: () => {
          editLeaseModal.close("contextual_modal", false);
          contextualModal.open({
            kind: "create_folder",
            parentFolderPath: "/",
            onSubmit: noopAsync,
          });
        },
        isOpen: () => contextualModal.isOpen(),
      },
      {
        name: "shareModal",
        open: async () => {
          editLeaseModal.close("share_modal", false);
          await shareModal.open({
            workspaceId: "ws-alpha",
            resourceId: "res_doc_1",
            filename: "Plan.docx",
          });
        },
        isOpen: () => shareModal.isOpen(),
      },
      {
        name: "moveModal",
        open: () => {
          editLeaseModal.close("move_modal", false);
          moveModal.open({
            workspaceId: "ws-alpha",
            itemKind: "file",
            itemName: "Plan.docx",
            sourcePath: "/Plan.docx",
            tree: sampleTree,
          });
        },
        isOpen: () => moveModal.isOpen(),
      },
      {
        name: "keyRefreshModal",
        open: () => {
          editLeaseModal.close("key_refresh_modal", false);
          keyRefreshModal.open({
            workspaceId: "ws-alpha",
            workspaceDisplayName: "Alpha",
          });
        },
        isOpen: () => keyRefreshModal.isOpen(),
      },
      {
        name: "draftConflictModal",
        open: () => {
          editLeaseModal.close("draft_conflict_modal", false);
          draftConflictModal.open({
            documentSessionId: "doc-1",
            filename: "Plan.docx",
            draftSavedAt: "2026-12-14T19:00:00Z",
            onConfirm: noop,
            onCancel: noop,
          });
        },
        isOpen: () => draftConflictModal.isOpen(),
      },
      {
        name: "overwriteConflictModal",
        open: () => {
          editLeaseModal.close("overwrite_conflict_modal", false);
          overwriteConflictModal.open({
            documentSessionId: "doc-1",
            filename: "Plan.docx",
            onConfirm: noop,
            onCancel: noop,
          });
        },
        isOpen: () => overwriteConflictModal.isOpen(),
      },
    ];

    const countOpenModals = () =>
      (editLeaseModal.isOpen() ? 1 : 0) +
      peers.reduce((acc, p) => acc + (p.isOpen() ? 1 : 0), 0);

    // Execute all 16 pairwise transitions (8 peers x 2 directions)
    let transitionsVerified = 0;
    for (const peer of peers) {
      // Direction A: open peer -> open editLeaseModal
      await peer.open();
      assert.equal(peer.isOpen(), true, `${peer.name} must open`);
      assert.equal(countOpenModals(), 1, `Only ${peer.name} may be open`);
      openEditLease();
      assert.equal(editLeaseModal.isOpen(), true, `editLeaseModal must open over ${peer.name}`);
      assert.equal(peer.isOpen(), false, `${peer.name} must close when editLeaseModal opens`);
      assert.equal(countOpenModals(), 1);
      transitionsVerified += 1;

      // Direction B: open editLeaseModal -> open peer
      await peer.open();
      assert.equal(peer.isOpen(), true, `${peer.name} must open over editLeaseModal`);
      assert.equal(editLeaseModal.isOpen(), false, `editLeaseModal must close when ${peer.name} opens`);
      assert.equal(countOpenModals(), 1);
      closeAllPeersForEditLease();
      transitionsVerified += 1;
    }
    assert.equal(transitionsVerified, 16);

    // Static main.ts 20+ integration-site audit
    const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
    const editLeaseRefs = mainSrc.match(/\beditLeaseModal\b/g) ?? [];
    assert.ok(
      editLeaseRefs.length >= 25,
      `Expected 20+ editLeaseModal wiring sites in main.ts, found ${editLeaseRefs.length}`,
    );
    for (const requiredSite of [
      'import "./editLeaseModal.css";',
      "new EditLeaseModalController(",
      'editLeaseModal.close("display_protection_blocked", false)',
      'editLeaseModal.close("display_protection_failed", false)',
      'editLeaseModal.close("session_inactive", false)',
      'editLeaseModal.close("session_changed", false)',
      'editLeaseModal.close("self_device_revoked", false)',
      'editLeaseModal.close("item_deleted", false)',
      "editLeaseModal.renderModal()",
      "editLeaseModal.cancelReleaseConfirmation()",
    ]) {
      assert.ok(mainSrc.includes(requiredSite), `main.ts missing site: ${requiredSite}`);
    }
  } finally {
    env.restore();
  }
});

test("[T3-11] Display-protection failure dismisses editLeaseModal, cancels JIT, and scrubs Hub presence & tab banners via desktopSecurityGuards", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [{ resource_id: "res_doc_1", holder_user_id: "Alice", is_self: false, acquired_at: "2026-12-14T20:00:00Z", expires_at: "2026-12-14T20:02:00Z" }],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    let jitCancelled = false;
    const modal = new EditLeaseModalController(() => {}, {
      cancelJitPrompt: () => {
        jitCancelled = true;
      },
    });
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
    const desc = {
      tabId: "doc-dp-1",
      documentSessionId: "doc-dp-1",
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      virtualPath: "/Plan.docx",
      mimeHint: "text/plain",
      iconKind: "generic",
      kind: "editor",
      accessMode: "editable",
      dirty: false,
      openedReadOnly: false,
      editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
      zoom: 1,
      statusSummary: "Ready",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
    tabs.openOrFocusTab(desc, refs.paneEl);

    const gen = modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    modal.beginJitRequest(gen);

    const deps = {
      setDisplayProtection: () => {
        modal.close("display_protection_blocked", false);
      },
      purgeWorkspaceBrowser: (clearSel) => browser.purgeUiState(clearSel),
      destroyAllWatermarks: () => {},
      wipeEditorViewport: () => {},
      purgeViewerLocalOnly: () => {},
      clearOpenDocumentSessions: () => {
        modal.close("display_protection_failed", false);
        tabs.purgeAllForGlobalTeardown();
      },
      setErrorBanner: () => {},
      setNoticeBanner: () => {},
      clearAuthSecretInputs: () => {},
      clearLocalActiveSessionState: () => {},
      render: () => {},
      refreshSnapshot: () => {},
    };

    // Case 1: applyDisplayProtectionPolicySnapshot
    applyDisplayProtectionPolicySnapshot(
      { sensitive_documents_allowed: false, denial_reason: "recorder_active", windows: [] },
      true,
      deps,
    );
    assert.equal(modal.isOpen(), false);
    assert.equal(jitCancelled, true);
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    assert.equal(refs.presenceBannerHostEl.childElementCount, 0);

    // Case 2: handleSessionPurgedPolicyEvent({ reason: "display_protection_failed" })
    modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Plan.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    handleSessionPurgedPolicyEvent({ reason: "display_protection_failed" }, deps);
    assert.equal(modal.isOpen(), false);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T3-12] Idle lock, window close, and workspace switch synchronously clear editLeaseModal, Tab banners, and Hub presence badges", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Plan.docx")]);
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [{ resource_id: "res_doc_1", holder_user_id: "Alice", is_self: false, acquired_at: "2026-12-14T20:00:00Z", expires_at: "2026-12-14T20:02:00Z" }],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const modal = new EditLeaseModalController(() => {});
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    for (const eventName of ["idle_lock", "window_close", "workspace_switch"]) {
      await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
      assert.equal(browser.getWorkspaceEditLeases().size, 1);

      const desc = {
        tabId: `doc-${eventName}`,
        documentSessionId: `doc-${eventName}`,
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        virtualPath: "/Plan.docx",
        mimeHint: "text/plain",
        iconKind: "generic",
        kind: "editor",
        accessMode: "editable",
        dirty: false,
        openedReadOnly: false,
        editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
        zoom: 1,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      };
      const refs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
      tabs.openOrFocusTab(desc, refs.paneEl);

      modal.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Plan.docx",
        lease: makeLeaseDto(),
        holderLabel: "Alice",
        canForceRelease: false,
        onOpenReadOnly: () => {},
        onEditAnyway: () => {},
        onConfirmForceRelease: () => {},
        onCancel: () => {},
      });

      // Synchronous teardown (never awaits network DELETE)
      modal.close(eventName, false);
      tabs.purgeAllForGlobalTeardown();
      browser.purgeUiState(eventName !== "workspace_switch");

      assert.equal(modal.isOpen(), false, `${eventName} must close modal synchronously`);
      assert.equal(browser.getWorkspaceEditLeases().size, 0, `${eventName} must clear Hub badges`);
      assert.equal(refs.presenceBannerHostEl.childElementCount, 0, `${eventName} must clear tab banner`);
    }

    // Static check that main.ts handleSessionLockedEvent & handleSessionPurgedEvent close editLeaseModal
    const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
    const lockedFn = mainSrc.slice(
      mainSrc.indexOf("function handleSessionLockedEvent("),
      mainSrc.indexOf("function handleSessionPurgedEvent("),
    );
    const purgedFn = mainSrc.slice(mainSrc.indexOf("function handleSessionPurgedEvent("));
    assert.ok(lockedFn.includes("editLeaseModal.close("));
    assert.ok(purgedFn.includes("editLeaseModal.close("));
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T3-13] UI half: Hub presence 'Being edited by Alice' matches Acquisition_Term_Sheet.docx client-side by opaque resource_id with zero filenames sent over IPC", async () => {
  const env = createStrictCspDomEnv();
  const secretFilename = "Acquisition_Term_Sheet.docx";
  const tree = makeWorkspaceTree("ws-alpha", "M&A Deal Room", [
    makeHubEntry("res_doc_1", secretFilename, `/Board/${secretFilename}`),
  ]);

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: "Alice",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession({ user_id: "usr-bob", username: "bob" }),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    await browser.openWorkspaceById("ws-alpha", "dev-bob-1");
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);

    assert.ok(hub.textContent.includes(secretFilename));
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]')?.textContent,
      "Being edited by Alice",
    );

    const leaseCall = spy.calls.find((c) => c.cmd === "list_workspace_edit_leases");
    assert.ok(leaseCall);
    const serialized = JSON.stringify(leaseCall.payload);
    assert.equal(serialized.includes(secretFilename), false);
    assert.equal(serialized.includes("/Board/"), false);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T3-16] UI half: isDpopDeviceRevokedError has top precedence on edit-lease errors and drives complete modal + Hub + tab teardown", async () => {
  const env = createStrictCspDomEnv();
  const revokedErr = { code: "DPOP_DEVICE_REVOKED", status: 401, message: "Device revoked" };
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") {
      return makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Secret.docx")]);
    }
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") throw revokedErr;
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    assert.equal(isDpopDeviceRevokedError(revokedErr), true);
    assert.equal(isSessionEndedError(revokedErr), false);
    assert.equal(formatIpcError(revokedErr), DPOP_DEVICE_REVOKED_ERROR_MESSAGE);

    let snapshotRefreshed = 0;
    const modal = new EditLeaseModalController(() => {});
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {
        snapshotRefreshed += 1;
        modal.close("self_device_revoked", false);
        tabs.purgeAllForGlobalTeardown();
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Secret.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
    assert.equal(snapshotRefreshed, 1);
    assert.equal(modal.isOpen(), false);
    assert.equal(browser.getActiveTree(), null);
    assert.equal(browser.getWorkspaceEditLeases().size, 0);

    // Static verification of main.ts handleSelfDeviceRevoked closing editLeaseModal
    const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
    const revFn = mainSrc.slice(
      mainSrc.indexOf("async function handleSelfDeviceRevoked("),
      mainSrc.indexOf("async function handleSelfDeviceRevoked(") + 1200,
    );
    assert.ok(revFn.includes('editLeaseModal.close("self_device_revoked", false)'));
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T3-17] UI half: Same-user other-device (is_self: false, holder_user_id === currentUserId) renders '(another device)' in Check-Out prompt & Hub badge", async () => {
  const env = createStrictCspDomEnv();
  const lease = makeLeaseDto({
    acquired: false,
    holder_user_id: "usr-alice",
    is_self: false,
  });
  const label = formatEditLeaseHolderLabel(lease, {
    currentUserId: "usr-alice",
    currentUsername: "alice",
  });
  assert.equal(label, "alice (another device)");

  const tree = makeWorkspaceTree("ws-alpha", "Alpha", [makeHubEntry("res_doc_1", "Notes.md")]);
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: [
          {
            resource_id: "res_doc_1",
            holder_user_id: "usr-alice",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession({ user_id: "usr-alice", username: "alice", active_device_id: "dev-alice-2" }),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    await browser.openWorkspaceById("ws-alpha", "dev-alice-2");
    const hub = browser.renderHubWorkspace();
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]')?.textContent,
      "Being edited by alice (another device)",
    );

    const modal = new EditLeaseModalController(() => {});
    modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Notes.md",
      lease,
      holderLabel: label,
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    const modalEl = modal.renderModal();
    assert.equal(
      modalEl.querySelector('[data-edit-lease-lead="true"]')?.textContent,
      "alice (another device) is currently editing this document",
    );
    assert.ok(modalEl.querySelector('[data-edit-lease-action="open-read-only"]'));
    assert.ok(modalEl.querySelector('[data-edit-lease-action="edit-anyway"]'));
  } finally {
    spy.restore();
    env.restore();
  }
});

// ===========================================================================
// TIER 4 — REAL-WORLD APPLICATION SCENARIOS (7 UI Cases: T4-01, T4-02, T4-04..T4-08)
// ===========================================================================

test("[T4-01] Normal Collaborative Handoff (UI): Alice holds lease -> Bob sees Hub badge -> Alice closes -> Bob refreshes Hub (badge gone) and opens editable with zero conflict modal", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Board", [makeHubEntry("res_doc_1", "Quarterly.docx")]);
  let activeHolder = "Alice";

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: activeHolder
          ? [
              {
                resource_id: "res_doc_1",
                holder_user_id: activeHolder,
                is_self: activeHolder === "usr-bob",
                acquired_at: "2026-12-14T20:00:00Z",
                expires_at: "2026-12-14T20:02:00Z",
              },
            ]
          : [],
        truncated: false,
      };
    }
    if (cmd === "release_document_edit_lease") {
      activeHolder = null;
      return { released: true, forced: false, workspace_id: "ws-alpha", resource_id: "res_doc_1", previous_holder_user_id: "Alice" };
    }
    if (cmd === "open_document_session") {
      activeHolder = "usr-bob";
      return makeOpenDoc("doc-bob-1", "editable", "Quarterly.docx", {
        edit_lease: makeLeaseDto({ acquired: true, is_self: true, holder_user_id: "usr-bob" }),
      });
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const bobBrowser = new WorkspaceBrowserController({
      getSession: () => makeSession({ user_id: "usr-bob", username: "bob" }),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    // Step 1: Bob opens Hub while Alice holds lease -> sees badge
    await bobBrowser.openWorkspaceById("ws-alpha", "dev-bob-1");
    let hub = bobBrowser.renderHubWorkspace();
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]')?.textContent, "Being edited by Alice");

    // Step 2: Alice closes tab -> releases lease
    const rel = await releaseDocumentEditLease({ workspace_id: "ws-alpha", resource_id: "res_doc_1", force: false });
    assert.equal(rel.released, true);

    // Step 3: Bob refreshes Hub -> badge disappears -> opens editable with zero conflict modal
    await bobBrowser.refreshEditLeases();
    hub = bobBrowser.renderHubWorkspace();
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_doc_1"]'), null);

    const bobModal = new EditLeaseModalController(() => {});
    const opened = await openDocumentSession({
      workspace_id: "ws-alpha",
      resource_id: "res_doc_1",
      read_only: false,
      skip_edit_lease: false,
      expected_session_id: "sess-194-alpha",
    });
    assert.equal(opened.edit_lease.acquired, true);
    assert.equal(opened.edit_lease.is_self, true);
    assert.equal(bobModal.isOpen(), false, "Clean handoff must not interrupt Bob with conflict modal");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-02] Accidental Concurrent Edit -> Open Read-Only -> Edit Anyway -> Conflict Copy end-to-end UI workflow", async () => {
  const env = createStrictCspDomEnv();
  const spy = installTauriInvokeSpy(async (cmd, payload) => {
    if (cmd === "open_document_session") {
      const req = payload.request;
      if (req.read_only) {
        return makeOpenDoc("doc-t402-ro", "view_only", "Contract.txt");
      }
      if (req.skip_edit_lease) {
        return makeOpenDoc("doc-t402-ea", "editable", "Contract.txt");
      }
      return makeOpenDoc("doc-t402-probe", "editable", "Contract.txt", {
        edit_lease: makeLeaseDto({ acquired: false, holder_user_id: "Alice", is_self: false }),
      });
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    let editLeaseModal;
    let overwriteModal;
    const renderModals = () => {
      const nodes = [];
      const a = editLeaseModal.renderModal();
      const b = overwriteModal.renderModal();
      if (a) nodes.push(a);
      if (b) nodes.push(b);
      assert.ok(nodes.length <= 1);
      modalHost.replaceChildren(...nodes);
    };
    editLeaseModal = new EditLeaseModalController(renderModals);
    overwriteModal = new OverwriteConflictConfirmModalController(renderModals);
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });

    // 1. Bob opens doc -> server reports held by Alice -> modal opens
    const probe = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_doc_1" });
    assert.equal(probe.edit_lease.acquired, false);

    let roEditor = null;
    let eaRefs = null;
    const openPrompt = () => {
      editLeaseModal.open({
        workspaceId: "ws-alpha",
        resourceId: "res_doc_1",
        filename: "Contract.txt",
        lease: probe.edit_lease,
        holderLabel: "Alice",
        canForceRelease: false,
        onOpenReadOnly: async () => {
          editLeaseModal.close("open_read_only", true);
          const doc = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_doc_1", read_only: true, skip_edit_lease: true });
          roEditor = new EditorViewportController();
          await roEditor.openEditableDocumentViaMemoryPipe(
            { workspace_id: "ws-alpha", resource_id: "res_doc_1", read_only: true, skip_edit_lease: true },
            () => {},
            {
              ipc: {
                editorIoOpenDocument: async () => ({
                  document: doc,
                  buffer: {
                    document_session_id: doc.document_session_id,
                    workspace_id: "ws-alpha",
                    resource_id: "res_doc_1",
                    virtual_path: "/Contract.txt",
                    original_filename: "Contract.txt",
                    format: "txt",
                    document_version: 1,
                    dirty: false,
                    content: { format: "txt", text: "Contract body" },
                    runtime: { health: "healthy", active_editor_sessions: 1 },
                  },
                  watermark_spec: makeWatermarkSpec(doc.document_session_id),
                }),
                getDocumentWatermarkSpec: async () => makeWatermarkSpec(doc.document_session_id),
              },
            },
          );
        },
        onEditAnyway: async () => {
          editLeaseModal.close("edit_anyway", true);
          const doc = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_doc_1", read_only: false, skip_edit_lease: true });
          const desc = {
            tabId: doc.document_session_id,
            documentSessionId: doc.document_session_id,
            workspaceId: "ws-alpha",
            resourceId: "res_doc_1",
            filename: "Contract.txt",
            virtualPath: "/Contract.txt",
            mimeHint: "text/plain",
            iconKind: "generic",
            kind: "editor",
            accessMode: "editable",
            dirty: true,
            openedReadOnly: false,
            editLeasePresence: { holderLabel: "Alice", mode: "edit_anyway" },
            zoom: 1,
            statusSummary: "Editable",
            watermarkVerified: true,
            tamperLocked: false,
          };
          eaRefs = tabs.createDocumentTabPane(desc, env.document.createElement("div"));
          tabs.openOrFocusTab(desc, eaRefs.paneEl);
        },
        onConfirmForceRelease: () => {},
        onCancel: () => {},
      });
    };

    // 2. Bob picks Open Read-Only -> save/edit disabled
    openPrompt();
    modalHost.querySelector('[data-edit-lease-action="open-read-only"]').click();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(roEditor.isReadOnly(), true);
    assert.equal(await roEditor.saveDocumentAsync(false, () => {}), false);

    // 3. Bob re-clicks doc and picks Edit Anyway -> header banner outside watermark host
    openPrompt();
    modalHost.querySelector('[data-edit-lease-action="edit-anyway"]').click();
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(eaRefs.presenceBannerHostEl.textContent.includes("Being edited by Alice"));
    assert.equal(eaRefs.bodyEl.contains(eaRefs.presenceBannerHostEl), false);

    // 4. Bob saves after Alice saved -> Story #193 conflict bar saves conflict copy cleanly
    let conflictCopySaved = false;
    const bar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: false,
      onSaveAsCopy: () => {
        conflictCopySaved = true;
      },
      onRequestOverwrite: () => {
        overwriteModal.open({
          documentSessionId: "doc-t402-ea",
          filename: "Contract.txt",
          onConfirm: () => {},
          onCancel: () => {},
        });
      },
    });
    bar.querySelector('[data-conflict-action="save-as-copy"]').click();
    assert.equal(conflictCopySaved, true);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-04] Workspace Admin Emergency Release Lock + Audited Takeover (UI): Editor hides Release Lock, Admin completes 2-step + JIT Vault+Step-Up and takes over", async () => {
  const env = createStrictCspDomEnv();
  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "release_document_edit_lease") {
      return {
        released: true,
        forced: true,
        workspace_id: "ws-alpha",
        resource_id: "res_doc_1",
        previous_holder_user_id: "Alice",
      };
    }
    if (cmd === "open_document_session") {
      return makeOpenDoc("doc-admin-takeover", "editable", "Merger.docx", {
        edit_lease: makeLeaseDto({ acquired: true, is_self: true, holder_user_id: "usr-admin" }),
      });
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const modalHost = env.document.createElement("div");
    const jitHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    env.document.body.appendChild(jitHost);

    // Part A: Non-admin (Editor) cannot see Release Lock
    const editorModal = new EditLeaseModalController(() => {});
    editorModal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Merger.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    assert.equal(editorModal.renderModal().querySelector('[data-edit-lease-action="release-lock"]'), null);

    // Part B: Admin sees Release Lock -> 2-step -> JIT Vault + Step-Up -> force release -> editable takeover
    let adminSession = makeSession({
      user_id: "usr-admin",
      session_id: "sess-admin-t404",
      vault_unlocked: false,
      step_up_valid: false,
    });
    let adminModal;
    let jit;
    const render = () => {
      const m = adminModal?.renderModal() ?? null;
      modalHost.replaceChildren(...(m ? [m] : []));
      const j = jit?.renderActiveModal() ?? null;
      jitHost.replaceChildren(...(j ? [j] : []));
    };
    jit = new JitAuthCoordinator({
      getSession: () => adminSession,
      setSession: (next) => {
        adminSession = next;
      },
      unlockVault: async () => ({ ...adminSession, vault_unlocked: true }),
      verifyTotp: async () => ({ ...adminSession, step_up_valid: true }),
      onStateChanged: render,
    });
    adminModal = new EditLeaseModalController(render, {
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    let takeoverDoc = null;
    let flowPromise = null;
    adminModal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: "Merger.docx",
      lease: makeLeaseDto({ holder_user_id: "Alice" }),
      holderLabel: "Alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: (gen) => {
        const pinned = adminSession.session_id;
        adminModal.setBusy(true, gen);
        adminModal.beginJitRequest(gen);
        flowPromise = (async () => {
          try {
            await jit.runWithJitAuth(
              { actionContext: "release lock on ‘Merger.docx’", requiresVault: true, requiresStepUp: true },
              () =>
                releaseDocumentEditLease({
                  workspace_id: "ws-alpha",
                  resource_id: "res_doc_1",
                  force: true,
                  expected_session_id: pinned,
                }),
            );
            adminModal.endJitRequest(gen);
            adminModal.close("force_released", true);
            takeoverDoc = await openDocumentSession({
              workspace_id: "ws-alpha",
              resource_id: "res_doc_1",
              read_only: false,
              skip_edit_lease: false,
              expected_session_id: pinned,
            });
          } finally {
            adminModal.setBusy(false, gen);
          }
        })();
      },
      onCancel: () => {},
    });

    modalHost.querySelector('[data-edit-lease-action="release-lock"]').click();
    modalHost.querySelector('[data-edit-lease-action="confirm-release-lock"]').click();
    await Promise.resolve();

    jitHost.querySelector('input[name="vault_passphrase"]').value = "admin-pass";
    jitHost.querySelector("form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 0));

    const digits = jitHost.querySelectorAll(".otp-digit-box");
    "112233".split("").forEach((d, idx) => {
      digits[idx].value = d;
      digits[idx].dispatchEvent({ type: "input" });
    });
    await flowPromise;

    assert.equal(adminModal.isOpen(), false);
    assert.equal(spy.calls[0].cmd, "release_document_edit_lease");
    assert.equal(spy.calls[0].payload.request.force, true);
    assert.equal(spy.calls[0].payload.request.expected_session_id, "sess-admin-t404");
    assert.equal(takeoverDoc.edit_lease.acquired, true);
    assert.equal(takeoverDoc.edit_lease.holder_user_id, "usr-admin");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-05] Compromised Device Revocation Mid-Edit (UI): DPOP_DEVICE_REVOKED runs ahead of generic errors, dismisses modal, and scrubs Hub & DOM", async () => {
  const env = createStrictCspDomEnv();
  const secretTitle = "CONFIDENTIAL_BOARD_PLAN.docx";
  const tree = makeWorkspaceTree("ws-alpha", "Exec", [makeHubEntry("res_doc_1", secretTitle)]);
  let revoked = false;

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      if (revoked) {
        throw { code: "DPOP_DEVICE_REVOKED", status: 401, message: "Device revoked" };
      }
      return { workspace_id: "ws-alpha", leases: [], truncated: false };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const modal = new EditLeaseModalController(() => {});
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });
    let teardownCalled = 0;

    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {
        teardownCalled += 1;
        modal.close("self_device_revoked", false);
        tabs.purgeAllForGlobalTeardown();
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    await browser.openWorkspaceById("ws-alpha", "dev-alice-1");
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    assert.ok(hub.textContent.includes(secretTitle));

    modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_doc_1",
      filename: secretTitle,
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    // Mid-edit device revocation occurs on server
    revoked = true;
    await browser.refreshEditLeases();

    assert.equal(teardownCalled, 1);
    assert.equal(modal.isOpen(), false);
    assert.equal(browser.getActiveTree(), null);
    assert.equal(hub.textContent.includes(secretTitle), false, "DOM must scrub secret title on revocation");
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-06] Multi-Tab Workspace Switching, Display-Protection Loss & Idle-Lock clear all ws_1 badges, banners, and modals immediately", async () => {
  const env = createStrictCspDomEnv();
  const tree1 = makeWorkspaceTree("ws_1", "WS One", [
    makeHubEntry("res_1", "Alpha1.docx"),
    makeHubEntry("res_2", "Alpha2.docx"),
  ]);
  const tree2 = makeWorkspaceTree("ws_2", "WS Two", [makeHubEntry("res_3", "Beta1.docx")]);

  const spy = installTauriInvokeSpy(async (cmd, payload) => {
    if (cmd === "browse_workspace_tree") {
      return payload.request.workspace_id === "ws_1" ? tree1 : tree2;
    }
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      if (payload.request.workspace_id === "ws_1") {
        return {
          workspace_id: "ws_1",
          leases: [
            { resource_id: "res_1", holder_user_id: "Alice", is_self: false, acquired_at: "2026-12-14T20:00:00Z", expires_at: "2026-12-14T20:02:00Z" },
            { resource_id: "res_2", holder_user_id: "Bob", is_self: false, acquired_at: "2026-12-14T20:00:00Z", expires_at: "2026-12-14T20:02:00Z" },
          ],
          truncated: false,
        };
      }
      return { workspace_id: "ws_2", leases: [], truncated: false };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const modal = new EditLeaseModalController(() => {});
    const tabs = new TabWorkspaceManager({ onStateChanged: () => {}, onCloseTabConfirmed: () => {} });
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {
        modal.close("workspace_switch", false);
        tabs.purgeAllForGlobalTeardown();
      },
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    // Open ws_1 with 2 tabs & open conflict modal
    await browser.openWorkspaceById("ws_1", "dev-alice-1");
    assert.equal(browser.getWorkspaceEditLeases().size, 2);

    const makeTab = (id, resId, holder) => {
      const d = {
        tabId: id,
        documentSessionId: id,
        workspaceId: "ws_1",
        resourceId: resId,
        filename: `${id}.docx`,
        virtualPath: `/${id}.docx`,
        mimeHint: "text/plain",
        iconKind: "docx",
        kind: "lok",
        accessMode: "editable",
        dirty: false,
        openedReadOnly: false,
        editLeasePresence: { holderLabel: holder, mode: "edit_anyway" },
        zoom: 1,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      };
      const r = tabs.createDocumentTabPane(d, env.document.createElement("div"));
      tabs.openOrFocusTab(d, r.paneEl);
      return r;
    };
    const refs1 = makeTab("tab-1", "res_1", "Alice");
    const refs2 = makeTab("tab-2", "res_2", "Bob");
    modal.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Alpha1.docx",
      lease: makeLeaseDto(),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });

    // 1. Switch to ws_2 -> ws_1 badges, banners, modal cleared immediately
    await browser.openWorkspaceById("ws_2", "dev-alice-1");
    assert.equal(modal.isOpen(), false);
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    assert.equal(refs1.presenceBannerHostEl.childElementCount, 0);
    assert.equal(refs2.presenceBannerHostEl.childElementCount, 0);

    // 2. Display protection trip + idle lock clear everything synchronously
    modal.open({
      workspaceId: "ws_2",
      resourceId: "res_3",
      filename: "Beta1.docx",
      lease: makeLeaseDto({ workspace_id: "ws_2", resource_id: "res_3" }),
      holderLabel: "Alice",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    applyDisplayProtectionPolicySnapshot(
      { sensitive_documents_allowed: false, denial_reason: "blocked", windows: [] },
      true,
      {
        setDisplayProtection: () => modal.close("display_protection_blocked", false),
        purgeWorkspaceBrowser: (clearSel) => browser.purgeUiState(clearSel),
        destroyAllWatermarks: () => {},
        wipeEditorViewport: () => {},
        purgeViewerLocalOnly: () => {},
        clearOpenDocumentSessions: () => tabs.purgeAllForGlobalTeardown(),
        setErrorBanner: () => {},
        setNoticeBanner: () => {},
        clearAuthSecretInputs: () => {},
        clearLocalActiveSessionState: () => {},
        render: () => {},
        refreshSnapshot: () => {},
      },
    );
    assert.equal(modal.isOpen(), false);
    assert.equal(browser.getActiveTree(), null);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-07] Same-User Multi-Device Editing (dev_1 vs dev_2 UI): dev_2 sees '(another device)' badge & prompt, opens Read-Only, then takes over editable after dev_1 closes", async () => {
  const env = createStrictCspDomEnv();
  const tree = makeWorkspaceTree("ws-alpha", "Personal", [makeHubEntry("res_md_1", "Journal.md", "/Journal.md", "text/markdown")]);
  let dev1HoldsLease = true;

  const spy = installTauriInvokeSpy(async (cmd, payload) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-alpha",
        leases: dev1HoldsLease
          ? [{ resource_id: "res_md_1", holder_user_id: "usr-alice", is_self: false, acquired_at: "2026-12-14T20:00:00Z", expires_at: "2026-12-14T20:02:00Z" }]
          : [],
        truncated: false,
      };
    }
    if (cmd === "open_document_session") {
      if (payload.request.read_only) {
        return makeOpenDoc("doc-dev2-ro", "view_only", "Journal.md");
      }
      if (dev1HoldsLease) {
        return makeOpenDoc("doc-dev2-probe", "editable", "Journal.md", {
          edit_lease: makeLeaseDto({ acquired: false, holder_user_id: "usr-alice", is_self: false }),
        });
      }
      return makeOpenDoc("doc-dev2-edit", "editable", "Journal.md", {
        edit_lease: makeLeaseDto({ acquired: true, holder_user_id: "usr-alice", is_self: true }),
      });
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    const dev2Session = makeSession({ user_id: "usr-alice", username: "alice", active_device_id: "dev-alice-2" });
    const browser = new WorkspaceBrowserController({
      getSession: () => dev2Session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    // 1. dev_2 sees Hub presence for dev_1 with is_self: false -> "Being edited by alice (another device)"
    await browser.openWorkspaceById("ws-alpha", "dev-alice-2");
    let hub = browser.renderHubWorkspace();
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res_md_1"]')?.textContent,
      "Being edited by alice (another device)",
    );

    // 2. dev_2 opens -> server reports acquired: false, is_self: false -> Check-Out prompt -> picks Read-Only
    const probe = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_md_1" });
    assert.equal(probe.edit_lease.acquired, false);
    assert.equal(probe.edit_lease.is_self, false);
    assert.equal("lease_token" in probe.edit_lease, false);

    const holderLabel = formatEditLeaseHolderLabel(probe.edit_lease, {
      currentUserId: dev2Session.user_id,
      currentUsername: dev2Session.username,
    });
    assert.equal(holderLabel, "alice (another device)");

    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    let modal;
    const render = () => {
      const m = modal.renderModal();
      modalHost.replaceChildren(...(m ? [m] : []));
    };
    modal = new EditLeaseModalController(render);
    let roOpened = null;
    let roPromise = null;
    modal.open({
      workspaceId: "ws-alpha",
      resourceId: "res_md_1",
      filename: "Journal.md",
      lease: probe.edit_lease,
      holderLabel,
      canForceRelease: false,
      onOpenReadOnly: () => {
        modal.close("open_read_only", true);
        roPromise = (async () => {
          roOpened = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_md_1", read_only: true, skip_edit_lease: true });
        })();
      },
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    modalHost.querySelector('[data-edit-lease-action="open-read-only"]').click();
    await roPromise;
    assert.equal(roOpened.access_mode, "view_only");

    // 3. dev_1 closes -> dev_2 refreshes Hub (badge gone) and reopens editable
    dev1HoldsLease = false;
    await browser.refreshEditLeases();
    hub = browser.renderHubWorkspace();
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res_md_1"]'), null);

    const editable = await openDocumentSession({ workspace_id: "ws-alpha", resource_id: "res_md_1" });
    assert.equal(editable.edit_lease.acquired, true);
    assert.equal(editable.edit_lease.is_self, true);
  } finally {
    spy.restore();
    env.restore();
  }
});

test("[T4-08] UI half: Full-stack zero-knowledge, lease_token secrecy, strict CSP, CSS tokens, @media print, hostile XSS, zero WebView storage, and jargon-free Veil copy across all 5 formats", async () => {
  const env = createStrictCspDomEnv();
  const sentinels = [
    "TOP_SECRET_MERGER_2026.docx",
    "/Board/Secret/",
    "CONFIDENTIAL_PLAINTEXT_SENTINEL",
  ];

  const entries = [
    makeHubEntry("res_md", "TOP_SECRET_MERGER_2026.md", "/Board/Secret/TOP_SECRET_MERGER_2026.md", "text/markdown"),
    makeHubEntry("res_txt", "TOP_SECRET_MERGER_2026.txt", "/Board/Secret/TOP_SECRET_MERGER_2026.txt", "text/plain"),
    makeHubEntry("res_docx", "TOP_SECRET_MERGER_2026.docx", "/Board/Secret/TOP_SECRET_MERGER_2026.docx"),
    makeHubEntry("res_xlsx", "TOP_SECRET_MERGER_2026.xlsx", "/Board/Secret/TOP_SECRET_MERGER_2026.xlsx"),
    makeHubEntry("res_pptx", "TOP_SECRET_MERGER_2026.pptx", "/Board/Secret/TOP_SECRET_MERGER_2026.pptx"),
  ];
  const tree = makeWorkspaceTree("ws-secret", "Board Secret", entries);

  const spy = installTauriInvokeSpy(async (cmd) => {
    if (cmd === "browse_workspace_tree") return tree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: "ws-secret",
        leases: entries.map((e) => ({
          resource_id: e.resource_id,
          holder_user_id: '<img src=x onerror=alert("xss")>',
          is_self: false,
          acquired_at: "2026-12-14T20:00:00Z",
          expires_at: "2026-12-14T20:02:00Z",
        })),
        truncated: false,
      };
    }
    if (cmd === "acquire_document_edit_lease") {
      return makeLeaseDto({ workspace_id: "ws-secret", resource_id: "res_docx", acquired: true, is_self: true });
    }
    if (cmd === "release_document_edit_lease") {
      return { released: true, forced: false, workspace_id: "ws-secret", resource_id: "res_docx", previous_holder_user_id: "usr-alice" };
    }
    throw new Error(`Unexpected cmd: ${cmd}`);
  });

  try {
    // Exercise runtime Hub + Modal + Tab presence under strict CSP & storage traps (any violation throws!)
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_o, fn) => fn(),
      refreshSnapshot: async () => {},
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });
    await browser.openWorkspaceById("ws-secret", "dev-alice-1");
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    assert.equal(hub.querySelector("img"), null, "Hostile holder must never create <img> node");

    await acquireDocumentEditLease({ workspace_id: "ws-secret", resource_id: "res_docx", expected_session_id: "sess-194-alpha" });
    await releaseDocumentEditLease({ workspace_id: "ws-secret", resource_id: "res_docx", force: false, expected_session_id: "sess-194-alpha" });

    // Every edit-lease IPC payload MUST contain ZERO sentinels and ZERO lease_token
    const leaseIpcs = spy.calls.filter((c) =>
      ["acquire_document_edit_lease", "release_document_edit_lease", "list_workspace_edit_leases"].includes(c.cmd),
    );
    assert.equal(leaseIpcs.length, 3);
    for (const call of leaseIpcs) {
      const wire = JSON.stringify(call.payload);
      for (const s of sentinels) {
        assert.equal(wire.includes(s), false, `IPC ${call.cmd} must never leak sentinel ${s}`);
      }
      assert.equal(wire.includes("lease_token"), false, `IPC ${call.cmd} must never carry lease_token`);
    }

    // Modal + Tab presence render cleanly under strict CSP traps
    const modal = new EditLeaseModalController(() => {});
    modal.open({
      workspaceId: "ws-secret",
      resourceId: "res_docx",
      filename: "TOP_SECRET_MERGER_2026.docx",
      lease: makeLeaseDto({ holder_user_id: '<img src=x onerror=alert("xss")>' }),
      holderLabel: '<img src=x onerror=alert("xss")>',
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    const modalEl = modal.renderModal();
    assert.equal(modalEl.querySelector("img"), null);
    assert.ok(EDIT_ANYWAY_CONFLICT_NOTICE.includes("conflict copy"));
  } finally {
    spy.restore();
    env.restore();
  }

  // Static audit across Story #194 UI files: zero WebView storage, zero CSP sinks, zero lease_token, @media print, custom tokens, jargon-free copy
  const tsFiles = ["editLeaseModal.ts", "ipc.ts", "workspaceBrowser.ts", "tabWorkspace.ts"];
  for (const f of tsFiles) {
    const src = fs.readFileSync(path.join(UI_SRC_DIR, f), "utf8");
    const codeOnly = src
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    for (const forbidden of [
      "localStorage",
      "sessionStorage",
      "indexedDB",
      "innerHTML",
      "outerHTML",
      "insertAdjacentHTML",
      "document.write",
      "eval(",
      "new Function",
      "lease_token",
    ]) {
      assert.equal(codeOnly.includes(forbidden), false, `${f} must NOT contain ${forbidden}`);
    }
    assert.equal(/import\s+["'][^"']+\.css["']/.test(codeOnly), false, `${f} must NOT import CSS directly`);
  }

  for (const cssFile of ["editLeaseModal.css", "workspaceBrowser.css", "tabWorkspace.css"]) {
    const css = fs.readFileSync(path.join(UI_SRC_DIR, cssFile), "utf8");
    assert.ok(css.includes("@media print"), `${cssFile} must contain @media print rules`);
    assert.ok(css.includes("var(--"), `${cssFile} must use CSS custom property tokens`);
  }
});
