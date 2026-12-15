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
  isForbiddenError,
  isSessionEndedError,
  isWorkspaceKeysStaleError,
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
import { isEditableDocumentFilename } from "../src/editorIpc.ts";
import { editorIoOpenDocument } from "../src/editorSaveControls.ts";
import { EditorViewportController } from "../src/editorViewport.ts";
import { isOfficeLokFilename, lokOpenDocument } from "../src/lokIpc.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import { isMarkdownFilename } from "../src/markdownWikiTree.ts";
import { TabWorkspaceManager } from "../src/tabWorkspace.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

// ---------------------------------------------------------------------------
// Minimal Pure-Node DOM & Tauri IPC Mock Harness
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
    this.value = "";
    this.placeholder = "";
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
    const s = selector.trim();
    if (!s) return false;
    if (s.startsWith("#")) return this.id === s.slice(1);
    const attrEq = s.match(/^([a-zA-Z0-9_-]*)\[([^\]=]+)="([^"]*)"\]$/);
    if (attrEq) {
      const [, tag, attr, val] = attrEq;
      if (tag && this.tagName !== tag.toUpperCase()) return false;
      return this.getAttribute(attr) === val;
    }
    const attrOnly = s.match(/^([a-zA-Z0-9_-]*)\[([^\]=]+)\]$/);
    if (attrOnly) {
      const [, tag, attr] = attrOnly;
      if (tag && this.tagName !== tag.toUpperCase()) return false;
      return this.attributes.has(attr);
    }
    if (s.includes(":not([disabled])")) {
      const base = s.replace(":not([disabled])", "").trim();
      if (this.disabled) return false;
      return base ? this.matchesSingle(base) : true;
    }
    if (s.startsWith(".")) {
      const classes = s.split(".").filter(Boolean);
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

function createMockDomEnv() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevImgData = globalThis.ImageData;
  const prevSvg = globalThis.SVGElement;

  const doc = {
    activeElement: null,
    listeners: new Map(),
    createElement(tag) {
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
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
  };

  class MockImageData {
    constructor(dataOrW, w, h) {
      if (dataOrW instanceof Uint8ClampedArray) {
        this.data = dataOrW;
        this.width = w;
        this.height = h;
      } else {
        this.width = dataOrW;
        this.height = w;
        this.data = new Uint8ClampedArray(dataOrW * w * 4);
      }
    }
  }

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.ImageData = MockImageData;
  globalThis.SVGElement = MockElement;

  return {
    document: doc,
    window: win,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.ImageData = prevImgData;
      globalThis.SVGElement = prevSvg;
    },
  };
}

function installTauriInvokeMock(handler) {
  const prevGlobal = globalThis.__TAURI_INTERNALS__;
  const prevWin = globalThis.window?.__TAURI_INTERNALS__;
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
  if (globalThis.window) {
    globalThis.window.__TAURI_INTERNALS__ = internals;
  }
  return {
    calls,
    restore() {
      if (prevGlobal === undefined) {
        delete globalThis.__TAURI_INTERNALS__;
      } else {
        globalThis.__TAURI_INTERNALS__ = prevGlobal;
      }
      if (globalThis.window) {
        if (prevWin === undefined) {
          delete globalThis.window.__TAURI_INTERNALS__;
        } else {
          globalThis.window.__TAURI_INTERNALS__ = prevWin;
        }
      }
    },
  };
}

function stripJsComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

function sampleWatermarkSpec(docId, accessMode = "view_only") {
  return {
    document_session_id: docId,
    workspace_id: "ws-1",
    resource_id: "res-1",
    claim_id: "claim-1",
    access_mode: accessMode,
    watermark_required: true,
    watermark_label: "alice@example.com · ws-1",
    user_id: "usr-alice",
    username: "alice",
    session_id: "sess-1",
    client_ip: "127.0.0.1",
    server_time_utc: "2026-12-14T20:00:00Z",
    server_time_utc_ms: Date.parse("2026-12-14T20:00:00Z"),
    opened_at: "2026-12-14T20:00:00Z",
    claim_expires_at: "2026-12-14T22:00:00Z",
    server_verified: true,
  };
}

function sampleOpenDoc(docId, accessMode = "editable", filename = "notes.txt") {
  return {
    document_session_id: docId,
    workspace_id: "ws-1",
    resource_id: "res-1",
    opaque_blob_id: "blob-1",
    key_version: 1,
    cipher_suite: "xchacha20poly1305",
    claim_id: "claim-1",
    server_key_id: "sk-1",
    access_mode: accessMode,
    watermark_required: true,
    original_filename: filename,
    virtual_path: `/${filename}`,
    mime_hint: filename.endsWith(".docx")
      ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
      : filename.endsWith(".xlsx")
        ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        : filename.endsWith(".pptx")
          ? "application/vnd.openxmlformats-officedocument.presentationml.presentation"
          : filename.endsWith(".md")
            ? "text/markdown"
            : "text/plain",
    document_version: 3,
    plaintext_bytes: 64,
    plaintext_sha256: "abc123",
    created_at: "2026-12-14T19:00:00Z",
    modified_at: "2026-12-14T19:30:00Z",
    opened_at: "2026-12-14T20:00:00Z",
    claim_expires_at: "2026-12-14T22:00:00Z",
  };
}

function sampleLeaseDto(overrides = {}) {
  return {
    acquired: false,
    workspace_id: "ws-1",
    resource_id: "res-1",
    holder_user_id: "usr-bob",
    is_self: false,
    acquired_at: "2026-12-14T20:00:00Z",
    expires_at: "2026-12-14T20:02:00Z",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Group 1: ipc.ts Edit-Lease DTO Parity, Wrappers & Error Precedence (F12)
// ---------------------------------------------------------------------------

test("[#194 G1] Edit-lease IPC wrappers send exact snake_case { request } payloads with zero lease_token/holder_device_id", async () => {
  const env = createMockDomEnv();
  const mock = installTauriInvokeMock(async (cmd, payload) => {
    if (cmd === "acquire_document_edit_lease") {
      return sampleLeaseDto({ acquired: true, is_self: true, holder_user_id: "usr-alice" });
    }
    if (cmd === "release_document_edit_lease") {
      return {
        released: true,
        forced: Boolean(payload.request.force),
        workspace_id: payload.request.workspace_id,
        resource_id: payload.request.resource_id,
        previous_holder_user_id: "usr-bob",
      };
    }
    if (cmd === "list_workspace_edit_leases") {
      return {
        workspace_id: payload.request.workspace_id,
        leases: [
          {
            resource_id: "res-1",
            holder_user_id: "usr-bob",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    }
    if (
      cmd === "open_document_session" ||
      cmd === "editor_io_open_document" ||
      cmd === "lok_open_document"
    ) {
      return { ok: true };
    }
    throw new Error(`Unexpected IPC command: ${cmd}`);
  });

  try {
    const acquired = await acquireDocumentEditLease({
      workspace_id: "ws-1",
      resource_id: "res-1",
      ttl_secs: 120,
      expected_session_id: "sess-1",
    });
    assert.equal(acquired.acquired, true);
    assert.equal(acquired.is_self, true);
    assert.equal("lease_token" in acquired, false);
    assert.equal("holder_device_id" in acquired, false);

    const releasedSelf = await releaseDocumentEditLease({
      workspace_id: "ws-1",
      resource_id: "res-1",
      force: false,
      expected_session_id: "sess-1",
    });
    assert.equal(releasedSelf.released, true);
    assert.equal(releasedSelf.forced, false);

    const releasedForce = await releaseDocumentEditLease({
      workspace_id: "ws-1",
      resource_id: "res-1",
      force: true,
      expected_session_id: "sess-1",
    });
    assert.equal(releasedForce.forced, true);
    assert.equal(releasedForce.previous_holder_user_id, "usr-bob");

    const listed = await listWorkspaceEditLeases({
      workspace_id: "ws-1",
      limit: 200,
      expected_session_id: "sess-1",
    });
    assert.equal(listed.leases.length, 1);
    assert.equal(listed.truncated, false);
    assert.equal("lease_token" in listed.leases[0], false);

    await openDocumentSession({
      workspace_id: "ws-1",
      resource_id: "res-1",
      read_only: true,
      skip_edit_lease: true,
    });
    await editorIoOpenDocument({
      workspace_id: "ws-1",
      resource_id: "res-1",
      read_only: true,
      skip_edit_lease: true,
    });
    await lokOpenDocument({
      workspace_id: "ws-1",
      resource_id: "res-1",
      read_only: false,
      skip_edit_lease: true,
    });

    assert.deepEqual(
      mock.calls.map((c) => c.cmd),
      [
        "acquire_document_edit_lease",
        "release_document_edit_lease",
        "release_document_edit_lease",
        "list_workspace_edit_leases",
        "open_document_session",
        "editor_io_open_document",
        "lok_open_document",
      ],
    );
    assert.deepEqual(mock.calls[0].payload, {
      request: {
        workspace_id: "ws-1",
        resource_id: "res-1",
        ttl_secs: 120,
        expected_session_id: "sess-1",
      },
    });
    assert.deepEqual(mock.calls[2].payload, {
      request: {
        workspace_id: "ws-1",
        resource_id: "res-1",
        force: true,
        expected_session_id: "sess-1",
      },
    });
    assert.deepEqual(mock.calls[3].payload, {
      request: {
        workspace_id: "ws-1",
        limit: 200,
        expected_session_id: "sess-1",
      },
    });
    assert.equal(mock.calls[4].payload.request.read_only, true);
    assert.equal(mock.calls[4].payload.request.skip_edit_lease, true);
    assert.equal(mock.calls[5].payload.request.read_only, true);
    assert.equal(mock.calls[6].payload.request.read_only, false);
    assert.equal(mock.calls[6].payload.request.skip_edit_lease, true);

    // Error precedence preserved
    assert.equal(isDpopDeviceRevokedError({ code: "DPOP_DEVICE_REVOKED", message: "revoked" }), true);
    assert.equal(isSessionEndedError({ code: "DPOP_DEVICE_REVOKED", message: "revoked" }), false);
    assert.equal(isSessionEndedError({ code: "session_locked", message: "locked" }), true);
    assert.equal(isWorkspaceKeysStaleError({ code: "WKEK_EPOCH_STALE", message: "stale" }), true);
    assert.equal(isForbiddenError({ code: "FORBIDDEN", status: 403, message: "denied" }), true);
    assert.equal(
      formatIpcError({ code: "DPOP_DEVICE_REVOKED", message: "raw" }),
      DPOP_DEVICE_REVOKED_ERROR_MESSAGE,
    );
  } finally {
    mock.restore();
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Group 2: EditLeaseModalController UX, Copy, Focus Trap, Admin Gating, Busy & Escape (F13)
// ---------------------------------------------------------------------------

test("[#194 G2] EditLeaseModalController renders plain-language copy, focuses Open Read-Only, gates Release Lock to Owners/Admins, enforces 2-step confirm, busy/Escape/generation/JIT guards", async () => {
  const env = createMockDomEnv();
  try {
    // Holder label formatting helper
    assert.equal(
      formatEditLeaseHolderLabel({ holder_user_id: "usr-bob", is_self: false }),
      "usr-bob",
    );
    assert.equal(
      formatEditLeaseHolderLabel(
        { holder_user_id: "usr-alice", is_self: true },
        { currentUserId: "usr-alice", currentUsername: "alice" },
      ),
      "You",
    );
    assert.equal(
      formatEditLeaseHolderLabel(
        { holder_user_id: "usr-alice", is_self: false },
        { currentUserId: "usr-alice", currentUsername: "alice" },
      ),
      "alice (another device)",
    );
    assert.equal(
      formatEditLeaseHolderLabel({ holder_user_id: "   ", is_self: false }),
      "Another team member",
    );
    assert.match(EDIT_ANYWAY_CONFLICT_NOTICE, /conflict copy/i);
    assert.equal(
      formatEditAnywayHeaderNotice("usr-bob"),
      "Being edited by usr-bob — saving may create a conflict copy",
    );
    assert.equal(
      formatReadOnlyHeaderNotice("usr-bob"),
      "Being edited by usr-bob — opened read-only",
    );

    const triggerBtn = env.document.createElement("button");
    env.document.body.appendChild(triggerBtn);
    triggerBtn.focus();

    let renderCount = 0;
    const cancelledJitReasons = [];
    const modal = new EditLeaseModalController(
      () => {
        renderCount += 1;
      },
      {
        cancelJitPrompt: (reason) => cancelledJitReasons.push(reason),
      },
    );

    // 1. Non-admin (canForceRelease: false) MUST omit Release Lock from DOM completely
    const readOnlyCalls = [];
    const editAnywayCalls = [];
    const forceReleaseCalls = [];
    let cancelCalls = 0;

    const gen1 = modal.open({
      workspaceId: "ws-1",
      resourceId: "res-1",
      virtualPath: "/Quarterly Report.docx",
      filename: "Quarterly Report.docx",
      lease: sampleLeaseDto({ holder_user_id: "usr-bob" }),
      holderLabel: "usr-bob",
      canForceRelease: false,
      onOpenReadOnly: (g) => readOnlyCalls.push(g),
      onEditAnyway: (g) => editAnywayCalls.push(g),
      onConfirmForceRelease: (g) => forceReleaseCalls.push(g),
      onCancel: () => {
        cancelCalls += 1;
      },
    });
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.getActiveWorkspaceId(), "ws-1");
    assert.equal(modal.getActiveResourceId(), "res-1");
    assert.equal(modal.getActiveVirtualPath(), "/Quarterly Report.docx");

    const renderedNonAdmin = modal.renderModal();
    assert.ok(renderedNonAdmin);
    env.document.body.replaceChildren(triggerBtn, renderedNonAdmin);

    const leadText = renderedNonAdmin.querySelector('[data-edit-lease-lead="true"]').textContent;
    assert.equal(leadText, "usr-bob is currently editing this document");
    assert.doesNotMatch(
      renderedNonAdmin.textContent,
      /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|DPoP|lease_token|holder_device_id|manifest)\b/i,
    );

    // Release Lock MUST be absent for non-admin
    assert.equal(
      renderedNonAdmin.querySelector('[data-edit-lease-action="release-lock"]'),
      null,
    );

    // Initial focus moves to Open Read-Only primary safe default via microtask
    await Promise.resolve();
    const openReadOnlyBtn = renderedNonAdmin.querySelector(
      '[data-edit-lease-action="open-read-only"]',
    );
    assert.equal(env.document.activeElement, openReadOnlyBtn);

    // Focus trap Tab wrap on last button -> first button
    const cancelBtn = renderedNonAdmin.querySelector(
      '[data-edit-lease-action="cancel"]',
    );
    cancelBtn.focus();
    const dialog = renderedNonAdmin.querySelector('[role="dialog"]');
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: false });
    assert.equal(env.document.activeElement, openReadOnlyBtn);

    openReadOnlyBtn.click();
    assert.deepEqual(readOnlyCalls, [gen1]);

    const editAnywayBtn = renderedNonAdmin.querySelector(
      '[data-edit-lease-action="edit-anyway"]',
    );
    editAnywayBtn.click();
    assert.deepEqual(editAnywayCalls, [gen1]);

    // Backdrop click cancels and restores focus to triggerBtn
    renderedNonAdmin.dispatchEvent({ type: "click", target: renderedNonAdmin });
    assert.equal(modal.isOpen(), false);
    assert.equal(cancelCalls, 1);
    assert.equal(env.document.activeElement, triggerBtn);

    // 2. Owner/Admin (canForceRelease: true) -> Step 2 explicit confirmation, busy/Escape/generation/JIT guards
    const gen2 = modal.open({
      workspaceId: "ws-1",
      resourceId: "res-1",
      virtualPath: "/Budget.xlsx",
      filename: "Budget.xlsx",
      lease: sampleLeaseDto({ holder_user_id: "usr-bob" }),
      holderLabel: "usr-bob",
      canForceRelease: true,
      onOpenReadOnly: (g) => readOnlyCalls.push(g),
      onEditAnyway: (g) => editAnywayCalls.push(g),
      onConfirmForceRelease: (g) => forceReleaseCalls.push(g),
      onCancel: () => {
        cancelCalls += 1;
      },
    });
    assert.ok(gen2 > gen1);

    let dom = modal.renderModal();
    env.document.body.replaceChildren(triggerBtn, dom);
    const releaseBtn = dom.querySelector('[data-edit-lease-action="release-lock"]');
    assert.ok(releaseBtn, "Owner/Admin must see Release Lock button");
    assert.equal(dom.querySelector('[data-edit-lease-release-confirm="true"]'), null);

    // Step 1 click reveals confirmation WITHOUT calling onConfirmForceRelease
    releaseBtn.click();
    assert.equal(forceReleaseCalls.length, 0);
    assert.equal(modal.isReleaseConfirmOpen(), true);

    dom = modal.renderModal();
    env.document.body.replaceChildren(triggerBtn, dom);
    assert.ok(dom.querySelector('[data-edit-lease-release-confirm="true"]'));

    // First Escape cancels Step 2 confirmation and keeps modal open
    const dlg2 = dom.querySelector('[role="dialog"]');
    dlg2.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.isReleaseConfirmOpen(), false);

    // Re-open Step 2 and confirm
    dom = modal.renderModal();
    dom.querySelector('[data-edit-lease-action="release-lock"]').click();
    dom = modal.renderModal();
    const confirmReleaseBtn = dom.querySelector(
      '[data-edit-lease-action="confirm-release-lock"]',
    );
    confirmReleaseBtn.click();
    assert.deepEqual(forceReleaseCalls, [gen2]);

    // Stale generation writes are ignored
    modal.setBusy(true, gen1);
    assert.equal(modal.isBusy(), false);
    modal.setError("stale error", gen1);
    dom = modal.renderModal();
    assert.equal(dom.querySelector('[data-edit-lease-error="true"]'), null);

    // Active generation busy blocks Escape, backdrop click, and button clicks
    assert.equal(modal.beginJitRequest(gen1), false);
    assert.equal(modal.beginJitRequest(gen2), true);
    modal.setBusy(true, gen2);
    dom = modal.renderModal();
    assert.equal(
      dom.querySelector('[data-edit-lease-action="confirm-release-lock"]').textContent,
      "Releasing Lock…",
    );
    assert.equal(
      dom.querySelector('[data-edit-lease-action="open-read-only"]').disabled,
      true,
    );
    dom.querySelector('[role="dialog"]').dispatchEvent({ type: "keydown", key: "Escape" });
    dom.dispatchEvent({ type: "click", target: dom });
    assert.equal(modal.isOpen(), true);

    // Forced teardown cancels owned JIT prompt and closes cleanly
    modal.close("session_ended", false);
    assert.equal(modal.isOpen(), false);
    assert.deepEqual(cancelledJitReasons, ["session_ended"]);
    assert.ok(renderCount > 0);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Group 3: Genuine Read-Only Mode & Edit Anyway Header Banner Across All 3 Editors + TabWorkspaceManager (F14)
// ---------------------------------------------------------------------------

test("[#194 G3a] EditorViewportController genuine Read-Only mode omits save/mutation controls across TXT/DOCX/XLSX/PPTX while preserving scroll and sheet/slide navigation", async () => {
  const env = createMockDomEnv();
  try {
    const editCalls = [];
    const saveCalls = [];

    // 1. TXT read-only
    const txtCtrl = new EditorViewportController();
    const txtDocId = "doc-txt-ro";
    const txtOpened = {
      document: sampleOpenDoc(txtDocId, "view_only", "notes.txt"),
      buffer: {
        document_session_id: txtDocId,
        workspace_id: "ws-1",
        resource_id: "res-1",
        original_filename: "notes.txt",
        virtual_path: "/notes.txt",
        format: "txt",
        revision: 2,
        dirty: false,
        plaintext_bytes: 11,
        content: { format: "txt", text: "Hello world" },
        runtime: { health: "healthy", active_editor_sessions: 1 },
      },
      channel_id: "ch-1",
      transport_kind: "os_memory_pipe",
      persistence_hardening: {
        disable_autosave: true,
        disable_backups: true,
        disable_lockfiles: true,
        disable_crash_recovery_dumps: true,
        disable_recent_files: true,
      },
      bytes_streamed: 11,
      purged_previous_sessions: 0,
      watermark_spec: sampleWatermarkSpec(txtDocId),
    };

    await txtCtrl.openEditableDocumentViaMemoryPipe(
      { workspace_id: "ws-1", resource_id: "res-1", read_only: true, skip_edit_lease: true },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () => txtOpened,
          editorApplyEdit: async (req) => {
            editCalls.push(req);
            return txtOpened.buffer;
          },
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec(txtDocId),
        },
      },
    );

    assert.equal(txtCtrl.isReadOnly(), true);
    const txtCard = txtCtrl.renderCard(false, () => {});
    assert.ok(txtCard.querySelector('[data-editor-readonly="true"]'));
    assert.equal(txtCard.querySelector(".editor-save-controls-host"), null);
    const textarea = txtCard.querySelector(".editor-txt-area");
    assert.ok(textarea);
    assert.equal(textarea.readOnly, true);
    assert.equal(textarea.disabled, false, "textarea must remain scrollable");
    assert.equal(
      txtCard.querySelectorAll("button").some((b) => b.textContent.includes("Apply")),
      false,
    );
    // Surface clipboard suppression in read-only mode
    const surface = txtCard.querySelector('[data-editor-readonly-surface="true"]');
    assert.ok(surface);
    const copyAllowed = surface.dispatchEvent({ type: "copy" });
    assert.equal(copyAllowed, false);
    assert.equal(await txtCtrl.saveDocumentAsync(() => {}), false);
    assert.equal(txtCtrl.triggerActiveSave(() => {}), false);
    assert.equal(editCalls.length, 0);
    assert.equal(saveCalls.length, 0);

    // 2. XLSX read-only: sheet tabs stay enabled, + Add Sheet omitted, cells readOnly
    const xlsxCtrl = new EditorViewportController();
    const xlsxDocId = "doc-xlsx-ro";
    const xlsxOpened = {
      ...txtOpened,
      document: sampleOpenDoc(xlsxDocId, "view_only", "budget.xlsx"),
      buffer: {
        ...txtOpened.buffer,
        document_session_id: xlsxDocId,
        original_filename: "budget.xlsx",
        virtual_path: "/budget.xlsx",
        format: "xlsx",
        content: {
          format: "xlsx",
          sheets: [
            { name: "Q1", rows: [["Rev", "100"]] },
            { name: "Q2", rows: [["Rev", "200"]] },
          ],
        },
      },
      watermark_spec: sampleWatermarkSpec(xlsxDocId),
    };
    await xlsxCtrl.openEditableDocumentViaMemoryPipe(
      { workspace_id: "ws-1", resource_id: "res-1", read_only: true },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () => xlsxOpened,
          editorApplyEdit: async (req) => {
            editCalls.push(req);
            return xlsxOpened.buffer;
          },
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec(xlsxDocId),
        },
      },
    );
    let xlsxCard = xlsxCtrl.renderCard(false, () => {});
    assert.equal(xlsxCard.querySelector(".editor-xlsx-add-form"), null);
    const sheetBtns = xlsxCard.querySelectorAll(".editor-tab-btn");
    assert.equal(sheetBtns.length, 2);
    assert.equal(sheetBtns[1].disabled, false);
    sheetBtns[1].click();
    xlsxCard = xlsxCtrl.renderCard(false, () => {});
    const cells = xlsxCard.querySelectorAll(".editor-xlsx-cell");
    assert.ok(cells.length > 0);
    assert.equal(cells[0].readOnly, true);
    assert.equal(cells[0].disabled, false);
    cells[0].value = "Tampered";
    cells[0].dispatchEvent({ type: "change" });
    assert.equal(editCalls.length, 0, "change event on read-only cell must not dispatch edit");

    // 3. PPTX read-only: slide navigation enabled, + Add Slide / Delete Slide / Apply omitted
    const pptxCtrl = new EditorViewportController();
    const pptxDocId = "doc-pptx-ro";
    const pptxOpened = {
      ...txtOpened,
      document: sampleOpenDoc(pptxDocId, "view_only", "deck.pptx"),
      buffer: {
        ...txtOpened.buffer,
        document_session_id: pptxDocId,
        original_filename: "deck.pptx",
        virtual_path: "/deck.pptx",
        format: "pptx",
        content: {
          format: "pptx",
          slides: [
            { title: "Intro", body: "Slide 1" },
            { title: "Roadmap", body: "Slide 2" },
          ],
        },
      },
      watermark_spec: sampleWatermarkSpec(pptxDocId),
    };
    await pptxCtrl.openEditableDocumentViaMemoryPipe(
      { workspace_id: "ws-1", resource_id: "res-1", read_only: true },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () => pptxOpened,
          editorApplyEdit: async (req) => {
            editCalls.push(req);
            return pptxOpened.buffer;
          },
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec(pptxDocId),
        },
      },
    );
    const pptxCard = pptxCtrl.renderCard(false, () => {});
    const slideBtns = pptxCard.querySelectorAll(".editor-pptx-slide-btn");
    assert.equal(slideBtns.length, 2);
    assert.equal(slideBtns[1].disabled, false);
    assert.equal(pptxCard.querySelector(".editor-pptx-input").readOnly, true);
    assert.equal(pptxCard.querySelector(".editor-pptx-body").readOnly, true);
    assert.equal(
      pptxCard.querySelectorAll("button").some((b) => /Add Slide|Delete Slide|Apply Slide/.test(b.textContent)),
      false,
    );
  } finally {
    env.restore();
  }
});

test("[#194 G3b] MarkdownWikiController genuine Read-Only mode keeps preview readable and blocks all edit/save mutations", async () => {
  const env = createMockDomEnv();
  const docId = "doc-md-ro";
  try {
    const wiki = new MarkdownWikiController({
      ipc: {
        openViewOnlyDescriptor: async () => ({
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-1",
          original_filename: "Spec.md",
          virtual_path: "/Spec.md",
          mime_hint: "text/markdown",
          viewer_kind: "markdown",
          plaintext_bytes: 34,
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
          new TextEncoder().encode("# Specification\n\n- [ ] Review item"),
      },
    });
    const desc = await wiki.openViewOnlyDocument(docId, "sess-1", null);
    assert.ok(desc);
    assert.equal(wiki.getMode(), "view_only");
    wiki.setViewMode("edit");
    assert.equal(wiki.getViewMode(), "read");
    assert.equal(wiki.triggerSave(false), false);
    assert.equal(await wiki.saveDocumentAsync(false), false);
    const root = wiki.getElement();
    assert.ok(root.textContent.includes("Read-Only"));
    assert.ok(root.textContent.includes("Specification"));
  } finally {
    env.restore();
  }
});

test("[#194 G3c] LokEditorController genuine Read-Only mode suppresses ALL Rust-rejected mutation IPCs while preserving tile rendering, scrolling, zoom, and part navigation", async () => {
  const env = createMockDomEnv();
  try {
    const ipcCalls = [];
    const docId = "doc-lok-ro";
    let stateChangedListener = null;
    const lok = new LokEditorController({
      ipc: {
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
              { index: 0, name: "Sheet1", hash: "h0" },
              { index: 1, name: "Sheet2", hash: "h1" },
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
          throw new Error("must not save in read-only mode");
        },
        lokCloseDocument: async () => ({}),
        listenInvalidateTiles: async () => () => {},
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async (cb) => {
          stateChangedListener = cb;
          return () => {};
        },
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
      },
    });

    const ok = await lok.openOpenedDocument(
      {
        document: sampleOpenDoc(docId, "view_only", "Financials.xlsx"),
        metadata: {
          doc_type: "spreadsheet",
          part_count: 2,
          active_part: 0,
          width_twips: 14400,
          height_twips: 28800,
          parts: [
            { index: 0, name: "Sheet1", hash: "h0" },
            { index: 1, name: "Sheet2", hash: "h1" },
          ],
        },
        format: "xlsx",
        channel_id: "ch-lok-1",
        watermark_spec: sampleWatermarkSpec(docId),
        sandbox_tier: "os_sandbox",
        purged_previous_sessions: 0,
      },
      "sess-1",
    );
    assert.equal(ok, true);
    assert.equal(lok.isReadOnly(), true);
    assert.equal(lok.isDocumentDirty(), false);

    const card = lok.getElement();
    assert.ok(card.querySelector('[data-lok-readonly="true"]'));
    assert.equal(
      card.querySelector(".lok-save-controls-host").classList.contains("lok-hidden"),
      true,
    );

    // Formatting/mutation ribbon controls disabled, even after incoming STATE_CHANGED
    const boldBtn = card.querySelector('[data-lok-cmd=".uno:Bold"]');
    const undoBtn = card.querySelector('[data-lok-cmd=".uno:Undo"]');
    assert.equal(boldBtn.disabled, true);
    assert.equal(undoBtn.disabled, true);
    stateChangedListener?.({
      document_session_id: docId,
      command: ".uno:Undo",
      value: "enabled",
    });
    assert.equal(
      undoBtn.disabled,
      true,
      "LOK STATE_CHANGED must never re-enable Undo in read-only mode",
    );

    // Sheet tab navigation and zoom remain enabled & call permitted IPCs
    const sheet2Btn = card.querySelector('[data-lok-sheet-index="1"]');
    assert.ok(sheet2Btn);
    assert.equal(sheet2Btn.disabled, false);
    sheet2Btn.click();
    await lok.setZoom(1.25);

    // Click, type, IME, copy, paste, Ctrl+S, formula commit, UNO dispatch -> ZERO rejected IPCs
    const viewport = card.querySelector(".lok-canvas-viewport");
    assert.equal(viewport.classList.contains("lok-canvas-readonly"), true);
    viewport.dispatchEvent({ type: "mousedown", clientX: 50, clientY: 50, button: 0, buttons: 1 });
    viewport.dispatchEvent({ type: "mousemove", clientX: 80, clientY: 80, button: 0, buttons: 1 });
    viewport.dispatchEvent({ type: "mouseup", clientX: 80, clientY: 80, button: 0, buttons: 0 });
    viewport.dispatchEvent({ type: "keydown", key: "a", code: "KeyA" });
    viewport.dispatchEvent({ type: "keydown", key: "b", code: "KeyB", ctrlKey: true });
    viewport.dispatchEvent({ type: "keydown", key: "c", code: "KeyC", ctrlKey: true });
    viewport.dispatchEvent({ type: "keydown", key: "s", code: "KeyS", ctrlKey: true });
    viewport.dispatchEvent({ type: "compositionend", data: "hello" });
    card.dispatchEvent({ type: "copy", target: viewport });
    card.dispatchEvent({ type: "paste", target: viewport });
    await lok.dispatchUnoCommand(".uno:Bold");
    await lok.commitCellFormula("A1", "=1+1");
    assert.equal(lok.triggerSave(false), false);
    assert.equal(await lok.saveDocumentAsync(false), false);

    // Local keyboard scrolling works in read-only mode
    const vScroll = card.querySelector(".lok-vscroll");
    assert.equal(vScroll.value, "0");
    viewport.dispatchEvent({ type: "keydown", key: "ArrowDown", code: "ArrowDown" });
    assert.equal(Number(vScroll.value) > 0, true);

    const rejectedCmds = ipcCalls.filter((c) =>
      [
        "lok_post_key",
        "lok_post_mouse",
        "lok_post_uno_command",
        "lok_set_cell_formula",
        "lok_save_document",
      ].includes(c.cmd),
    );
    assert.deepEqual(rejectedCmds, []);
    assert.equal(
      ipcCalls.some((c) => c.cmd === "lok_render_tile"),
      true,
    );
    assert.equal(
      ipcCalls.some((c) => c.cmd === "lok_set_part"),
      true,
    );
    assert.equal(
      ipcCalls.some((c) => c.cmd === "lok_set_client_zoom"),
      true,
    );
    assert.equal(lok.isDocumentDirty(), false);
    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("[#194 G3d] TabWorkspaceManager renders Read-Only pill and dedicated .doc-tab-presence-host outside watermark hosts coexisting with .doc-tab-recovery-host", () => {
  const env = createMockDomEnv();
  try {
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    // 1. Edit Anyway tab with coexistence recovery banner
    const bodyEdit = env.document.createElement("div");
    const watermarkHost = env.document.createElement("div");
    watermarkHost.className = "editor-viewport-surface";
    bodyEdit.appendChild(watermarkHost);

    const descEdit = {
      tabId: "doc-edit-anyway",
      documentSessionId: "doc-edit-anyway",
      workspaceId: "ws-1",
      resourceId: "res-1",
      filename: "Plan.docx",
      virtualPath: "/Plan.docx",
      mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      iconKind: "docx",
      kind: "lok",
      accessMode: "editable",
      dirty: false,
      openedReadOnly: false,
      editLeasePresence: { holderLabel: "usr-bob", mode: "edit_anyway" },
      zoom: 1.0,
      statusSummary: "Page 1 / 1",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refsEdit = mgr.createDocumentTabPane(descEdit, bodyEdit);
    mgr.openOrFocusTab(descEdit, refsEdit.paneEl);

    const recoveryBanner = env.document.createElement("div");
    recoveryBanner.textContent = "Local draft available";
    mgr.setTabRecoveryBanner("doc-edit-anyway", recoveryBanner);

    assert.ok(refsEdit.presenceBannerHostEl);
    assert.equal(refsEdit.bodyEl.contains(refsEdit.presenceBannerHostEl), false);
    assert.equal(watermarkHost.contains(refsEdit.presenceBannerHostEl), false);
    assert.equal(
      refsEdit.presenceBannerHostEl.textContent,
      "Being edited by usr-bob — saving may create a conflict copy",
    );
    assert.equal(
      refsEdit.presenceBannerHostEl
        .querySelector('[data-doc-tab-presence-mode="edit_anyway"]') !== null,
      true,
    );
    // Recovery banner coexists untouched
    assert.equal(refsEdit.recoveryBannerHostEl.textContent, "Local draft available");

    // Rekey preserves both hosts and updates attributes
    assert.equal(mgr.rekeyTab("doc-edit-anyway", "doc-edit-anyway-v2"), true);
    assert.equal(
      refsEdit.presenceBannerHostEl.getAttribute("data-doc-tab-presence-host"),
      "doc-edit-anyway-v2",
    );
    assert.equal(refsEdit.recoveryBannerHostEl.textContent, "Local draft available");

    // 2. Read-Only tab renders "Read-Only" pill + read-only presence banner
    const bodyRo = env.document.createElement("div");
    const descRo = {
      ...descEdit,
      tabId: "doc-ro",
      documentSessionId: "doc-ro",
      resourceId: "res-2",
      accessMode: "view_only",
      openedReadOnly: true,
      editLeasePresence: { holderLabel: "usr-carol", mode: "read_only" },
    };
    const refsRo = mgr.createDocumentTabPane(descRo, bodyRo);
    mgr.openOrFocusTab(descRo, refsRo.paneEl);

    assert.equal(refsRo.dirtyBadgeEl.textContent, "Read-Only");
    assert.equal(refsRo.dirtyBadgeEl.getAttribute("data-tab-dirty-state"), "read_only");
    assert.equal(refsRo.paneEl.getAttribute("data-tab-read-only"), "true");
    assert.equal(
      refsRo.presenceBannerHostEl.textContent,
      "Being edited by usr-carol — opened read-only",
    );

    // Global teardown clears all presence hosts
    mgr.purgeAllForGlobalTeardown();
    assert.equal(refsEdit.presenceBannerHostEl.childElementCount, 0);
    assert.equal(refsRo.presenceBannerHostEl.childElementCount, 0);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Group 4: Workspace Hub Presence Badges (WorkspaceBrowserController) (F14)
// ---------------------------------------------------------------------------

test("[#194 G4] WorkspaceBrowserController fetches workspace edit leases client-side by resource_id, renders badges in list/grid/details, handles races, teardown, and graceful degradation", async () => {
  const env = createMockDomEnv();

  let currentSession = {
    status: "authenticated",
    server_url: "https://vault.example",
    user_id: "usr-alice",
    username: "alice",
    session_id: "sess-1",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev-1",
    open_document_sessions: [],
  };
  let displayProtectionBlocked = false;
  let refreshSnapshotCount = 0;
  const banners = [];
  const sampleEntries = [
    {
      virtual_path: "/Q4-Report.docx",
      name: "Q4-Report.docx",
      folder_path: "/",
      resource_id: "res-other",
      opaque_blob_id: "blob-1",
      size_bytes: 2048,
      mime_hint:
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      hydration: "remote_only",
      sync_status: "synced",
      conflict_blobs: [],
      effective_permission: "edit",
      permission_reason: "capability_editable",
    },
    {
      virtual_path: "/My-Notes.md",
      name: "My-Notes.md",
      folder_path: "/",
      resource_id: "res-self",
      opaque_blob_id: "blob-2",
      size_bytes: 512,
      mime_hint: "text/markdown",
      hydration: "remote_only",
      sync_status: "synced",
      conflict_blobs: [],
      effective_permission: "edit",
      permission_reason: "capability_editable",
    },
    {
      virtual_path: "/Other-Device.txt",
      name: "Other-Device.txt",
      folder_path: "/",
      resource_id: "res-same-user-other-dev",
      opaque_blob_id: "blob-3",
      size_bytes: 128,
      mime_hint: "text/plain",
      hydration: "remote_only",
      sync_status: "synced",
      conflict_blobs: [],
      effective_permission: "edit",
      permission_reason: "capability_editable",
    },
  ];
  const sampleTree = {
    workspace_id: "ws-1",
    display_name: "Finance Team",
    manifest_revision: 5,
    manifest_blob_id: "m-1",
    access_mode: "editable",
    caller_can_rotate_wkek: true,
    nodes: sampleEntries.map((e) => ({ kind: "file", ...e })),
    entries: sampleEntries,
    folders: [],
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: "ws-1",
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };

  let leaseHandler = async () => ({
    workspace_id: "ws-1",
    leases: [
      {
        resource_id: "res-other",
        holder_user_id: "usr-bob",
        is_self: false,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
      {
        resource_id: "res-self",
        holder_user_id: "usr-alice",
        is_self: true,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
      {
        resource_id: "res-same-user-other-dev",
        holder_user_id: "usr-alice",
        is_self: false,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
    ],
    truncated: false,
  });

  const mock = installTauriInvokeMock(async (cmd, payload) => {
    if (cmd === "browse_workspace_tree") {
      return sampleTree;
    }
    if (cmd === "list_recoverable_drafts") {
      return { drafts: [] };
    }
    if (cmd === "list_workspace_edit_leases") {
      return leaseHandler(payload);
    }
    throw new Error(`Unexpected IPC command: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => currentSession,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => displayProtectionBlocked,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: (notice, error) => banners.push({ notice, error }),
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {
        refreshSnapshotCount += 1;
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    const loaded = await browser.openWorkspaceById("ws-1", "dev-1");
    assert.equal(loaded, true);

    // Zero filenames ever sent to list_workspace_edit_leases
    const leaseCalls = mock.calls.filter((c) => c.cmd === "list_workspace_edit_leases");
    assert.equal(leaseCalls.length, 1);
    assert.deepEqual(leaseCalls[0].payload, {
      request: {
        workspace_id: "ws-1",
        expected_session_id: "sess-1",
      },
    });
    assert.equal(JSON.stringify(leaseCalls[0].payload).includes("Q4-Report"), false);

    // Mount hub DOM and verify List View pills
    const hub = browser.renderHubWorkspace();
    env.document.body.replaceChildren(hub);
    const otherPill = hub.querySelector('[data-hub-edit-lease-pill="res-other"]');
    assert.ok(otherPill);
    assert.equal(otherPill.textContent, "Being edited by usr-bob");

    const sameUserOtherDevPill = hub.querySelector(
      '[data-hub-edit-lease-pill="res-same-user-other-dev"]',
    );
    assert.ok(sameUserOtherDevPill);
    assert.equal(
      sameUserOtherDevPill.textContent,
      "Being edited by alice (another device)",
    );

    // Self lease is not shown as peer pill on list row (shown in details drawer as "You (this device)")
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res-self"]'), null);

    // Open details drawer & select Q4-Report.docx -> shows hero pill + Editing row
    const infoBtn = hub.querySelector('[aria-label="Toggle details panel"]');
    assert.ok(infoBtn);
    infoBtn.click();
    const reportRow = hub.querySelector('[data-item-key="file:res-other"]');
    assert.ok(reportRow);
    reportRow.click();
    assert.equal(
      hub.querySelector('[data-details-edit-lease-pill="true"]').textContent,
      "Being edited by usr-bob",
    );
    assert.ok(
      hub
        .querySelector('[data-details-edit-lease="true"]')
        .textContent.includes("Being edited by usr-bob"),
    );

    // Select My-Notes.md (self lease) -> Details drawer shows "You (this device)"
    const selfRow = hub.querySelector('[data-item-key="file:res-self"]');
    selfRow.click();
    assert.equal(hub.querySelector('[data-details-edit-lease-pill="true"]'), null);
    assert.ok(
      hub
        .querySelector('[data-details-edit-lease="true"]')
        .textContent.includes("You (this device)"),
    );

    // Switch to Grid View -> badge also renders on grid card
    const gridBtn = hub.querySelector('[aria-label="Grid view"]');
    gridBtn.click();
    const gridPill = hub.querySelector('[data-hub-edit-lease-pill="res-other"]');
    assert.ok(gridPill);
    assert.equal(gridPill.textContent, "Being edited by usr-bob");

    // Stale async response race test: earlier generation resolves after newer generation
    let resolveSlow;
    const slowPromise = new Promise((r) => {
      resolveSlow = r;
    });
    leaseHandler = () => slowPromise;
    const req1 = browser.refreshEditLeases();

    leaseHandler = async () => ({
      workspace_id: "ws-1",
      leases: [
        {
          resource_id: "res-other",
          holder_user_id: "usr-fresh",
          is_self: false,
          acquired_at: "2026-12-14T20:01:00Z",
          expires_at: "2026-12-14T20:03:00Z",
        },
      ],
      truncated: false,
    });
    await browser.refreshEditLeases();
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res-other"]').textContent,
      "Being edited by usr-fresh",
    );

    resolveSlow({
      workspace_id: "ws-1",
      leases: [
        {
          resource_id: "res-other",
          holder_user_id: "usr-stale",
          is_self: false,
          acquired_at: "2026-12-14T19:59:00Z",
          expires_at: "2026-12-14T20:01:00Z",
        },
      ],
      truncated: false,
    });
    await req1;
    assert.equal(
      hub.querySelector('[data-hub-edit-lease-pill="res-other"]').textContent,
      "Being edited by usr-fresh",
      "stale out-of-order lease response must be dropped",
    );

    // Non-terminal error quietly degrades without banners
    const bannersBefore = banners.length;
    leaseHandler = async () => {
      throw { code: "transport_error", message: "offline" };
    };
    await browser.refreshEditLeases();
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    assert.equal(hub.querySelector('[data-hub-edit-lease-pill="res-other"]'), null);
    assert.equal(banners.length, bannersBefore);

    // Terminal DPoP revoked error synchronously purges UI state and triggers refreshSnapshot
    const snapBefore = refreshSnapshotCount;
    leaseHandler = async () => {
      throw { code: "DPOP_DEVICE_REVOKED", message: "revoked" };
    };
    await browser.refreshEditLeases();
    assert.equal(refreshSnapshotCount, snapBefore + 1);
    assert.equal(
      browser.getActiveTree(),
      null,
      "terminal DPOP_DEVICE_REVOKED must synchronously purge UI state",
    );
    assert.equal(browser.getWorkspaceEditLeases().size, 0);

    // Re-open workspace and verify post-await display protection block on resolve triggers purgeUiState
    leaseHandler = async () => ({
      workspace_id: "ws-1",
      leases: [],
      truncated: false,
    });
    assert.equal(await browser.openWorkspaceById("ws-1", "dev-1"), true);
    assert.ok(browser.getActiveTree());

    leaseHandler = async () => {
      displayProtectionBlocked = true;
      return {
        workspace_id: "ws-1",
        leases: [
          {
            resource_id: "res-other",
            holder_user_id: "usr-bob",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      };
    };
    displayProtectionBlocked = false;
    await browser.refreshEditLeases();
    assert.equal(browser.getActiveTree(), null, "display protection block post-await must purge UI state");
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
  } finally {
    mock.restore();
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Group 5: Static Wiring, Mutual Exclusion (All 8 Peer Modals / 24 Sites), CSP, CSS Token, @media print & package.json Audit
// ---------------------------------------------------------------------------

test("[#194 G5] Static security, CSP, CSS token, @media print, jargon-free copy, 24-site main.ts mutual-exclusion, and package.json audit", () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  const modalTs = fs.readFileSync(path.join(UI_SRC_DIR, "editLeaseModal.ts"), "utf8");
  const modalCss = fs.readFileSync(path.join(UI_SRC_DIR, "editLeaseModal.css"), "utf8");
  const tabCss = fs.readFileSync(path.join(UI_SRC_DIR, "tabWorkspace.css"), "utf8");
  const browserCss = fs.readFileSync(path.join(UI_SRC_DIR, "workspaceBrowser.css"), "utf8");
  const editorCss = fs.readFileSync(path.join(UI_SRC_DIR, "editorViewport.css"), "utf8");
  const lokCss = fs.readFileSync(path.join(UI_SRC_DIR, "lokEditor.css"), "utf8");

  // 1. editLeaseModal.ts CSP, no-.css-import, no-Date.now, jargon-free audit
  const modalCode = stripJsComments(modalTs);
  assert.equal(/\.css["']/.test(modalCode), false, "zero .css imports in editLeaseModal.ts");
  assert.equal(
    /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|localStorage|sessionStorage|indexedDB)\b/.test(
      modalCode,
    ),
    false,
  );
  assert.equal(
    /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/.test(
      modalCode,
    ),
    false,
  );
  assert.equal(
    /\b(eval|Function)\s*\(|\bfetch\s*\(|Date\.now\s*\(|window\.(prompt|confirm)\s*\(|type\s*=\s*["']password["']/.test(
      modalCode,
    ),
    false,
  );
  assert.doesNotMatch(
    modalCode,
    /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob|lease_token|holder_device_id)\b/i,
  );
  assert.doesNotMatch(modalTs, /Veil Office Suite|not yet enabled|coming soon/i);

  // 2. CSS semantic tokens only (zero bare hex/rgb/rgba) + @media print suppression
  for (const [name, css] of [
    ["editLeaseModal.css", modalCss],
    ["tabWorkspace.css", tabCss],
    ["workspaceBrowser.css", browserCss],
    ["editorViewport.css", editorCss],
    ["lokEditor.css", lokCss],
  ]) {
    const clean = css.replace(/\/\*[\s\S]*?\*\//g, "");
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(/.test(clean),
      false,
      `${name} must use semantic var(--...) tokens only`,
    );
  }
  assert.match(
    modalCss,
    /@media\s+print[\s\S]*\.edit-lease-modal-backdrop[\s\S]*\.edit-lease-modal[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
  assert.match(
    tabCss,
    /@media\s+print[\s\S]*\.doc-tab-presence-host[\s\S]*\.doc-tab-presence-banner[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
  assert.match(
    browserCss,
    /@media\s+print[\s\S]*\.hub-lease-pill[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );

  // 3. Exhaustive main.ts wiring (imports, controller, all 24 mutual-exclusion & lifecycle sites)
  assert.ok(mainSrc.includes('import "./editLeaseModal.css";'));
  assert.ok(mainSrc.includes("new EditLeaseModalController("));

  const requiredMainSites = [
    ["Site 1: handleRestoreTabDraftClick", 'editLeaseModal.close("draft_conflict_modal", false);'],
    ["Site 2: handleConflictActionSessionTeardown", "editLeaseModal.close(reason, false);"],
    ["Site 3: handleConflictRequestOverwrite", 'editLeaseModal.close("overwrite_conflict_modal", false);'],
    ["Site 4: finalizeApprovedWindowClose", 'editLeaseModal.close("window_close", false);'],
    ["Site 5: openShareDocumentModal", 'editLeaseModal.close("share_modal", false);'],
    ["Site 6: openMoveItemModal", 'editLeaseModal.close("move_modal", false);'],
    ["Site 7: openWorkspaceKeyRefreshModal", 'editLeaseModal.close("key_refresh_modal", false);'],
    ["Site 8: openContextualModal", 'editLeaseModal.close("contextual_modal", false);'],
    ["Site 9: purgeAllTabsAndExitFocusMode", "editLeaseModal.close(reason, false);"],
    ["Site 10: displayProtectionUiDeps.setDisplayProtection", 'editLeaseModal.close("display_protection_blocked", false);'],
    ["Site 11: displayProtectionUiDeps.clearOpenDocumentSessions", 'editLeaseModal.close("display_protection_failed", false);'],
    ["Site 12: handleWorkspacePurge", "editLeaseModal.close(`workspace_purge:${reason}`, false);"],
    ["Site 13a: refreshSnapshot inactive", 'editLeaseModal.close("session_inactive", false);'],
    ["Site 13b: refreshSnapshot changed", 'editLeaseModal.close("session_changed", false);'],
    ["Site 13c: refreshSnapshot resetEditLeases", "workspaceBrowser.resetEditLeases();"],
    ["Site 14: openSettingsModal", 'editLeaseModal.close("settings_modal", false);'],
    ["Site 15: handleReauthenticate", 'editLeaseModal.close("reauthenticate", false);'],
    ["Site 16: handleSelfDeviceRevoked", 'editLeaseModal.close("self_device_revoked", false);'],
    ["Site 17: populateModalHost", "editLeaseModal.renderModal()"],
    ["Site 18a: handleLogin", 'editLeaseModal.close("login", false);'],
    ["Site 18b: handleLock", 'editLeaseModal.close("lock_session", false);'],
    ["Site 18c: handleLogout", 'editLeaseModal.close("logout", false);'],
    ["Site 19: closeDocumentTabsForDeletedPaths", 'editLeaseModal.close("item_deleted", false);'],
    ["Site 22a: handleSessionLockedEvent", "editLeaseModal.close(`session_locked:${evt.reason}`, false);"],
    ["Site 22b: handleSessionPurgedEvent", "editLeaseModal.close(`session_purged:${evt.reason}`, false);"],
    ["Site 24: Hub lease refresh", "workspaceBrowser.refreshEditLeases()"],
  ];
  for (const [label, token] of requiredMainSites) {
    assert.ok(mainSrc.includes(token), `Missing ${label}: ${token}`);
  }

  // Site 23: openEditLeaseConflictModal closes ALL 8 peer modals
  const openModalStart = mainSrc.indexOf("function openEditLeaseConflictModal(");
  const openModalEnd = mainSrc.indexOf("async function handleRecoverDraftFromHub(");
  const openModalBody = mainSrc.slice(openModalStart, openModalEnd);
  for (const peerClose of [
    'devicesSettingsPanel.teardown("edit_lease_modal"',
    "state.settingsModalOpen = false;",
    "contextualModal.close();",
    'shareModal.close("edit_lease_modal");',
    'moveModal.close("edit_lease_modal");',
    'keyRefreshModal.close("edit_lease_modal");',
    "draftConflictModal.close(false);",
    'overwriteConflictModal.close("edit_lease_modal", false);',
  ]) {
    assert.ok(
      openModalBody.includes(peerClose),
      `openEditLeaseConflictModal must close peer modal: ${peerClose}`,
    );
  }

  // Admin force-release pins expectedSessionId BEFORE runWithJitAuth({ requiresVault: true, requiresStepUp: true })
  const forceFnStart = mainSrc.indexOf("async function executeForceReleaseEditLease(");
  const forceFnBody = mainSrc.slice(forceFnStart, openModalStart);
  const pinIdx = forceFnBody.indexOf("const expectedSessionId = sess.session_id;");
  const jitIdx = forceFnBody.indexOf("await runWithJitAuth(");
  assert.ok(pinIdx > 0 && jitIdx > pinIdx, "expectedSessionId must be pinned BEFORE runWithJitAuth");
  assert.ok(forceFnBody.includes("requiresVault: true"));
  assert.ok(forceFnBody.includes("requiresStepUp: true"));
  assert.ok(forceFnBody.includes("force: true"));
  assert.ok(forceFnBody.includes("expected_session_id: expectedSessionId"));
  assert.ok(
    forceFnBody.includes("isSessionEndedError(err) || isDpopDeviceRevokedError(err)"),
  );

  // Site 17: populateModalHost mounts editLeaseModal STRICTLY AFTER jitAuth.renderActiveModal()
  const popBody = mainSrc.slice(
    mainSrc.indexOf("function populateModalHost("),
    mainSrc.indexOf("function render(): void"),
  );
  assert.ok(
    popBody.indexOf("jitAuth.renderActiveModal()") <
      popBody.indexOf("editLeaseModal.renderModal()"),
  );

  // Site 19: closeDocumentTabsForDeletedPaths closes editLeaseModal BEFORE affectedIds.size === 0 early return
  const delBody = mainSrc.slice(
    mainSrc.indexOf("async function closeDocumentTabsForDeletedPaths("),
    mainSrc.indexOf("async function syncOpenTabsAfterRenameOrMove("),
  );
  assert.ok(
    delBody.indexOf('editLeaseModal.close("item_deleted", false);') <
      delBody.indexOf("if (affectedIds.size === 0)"),
    "editLeaseModal must close before affectedIds.size === 0 early return",
  );

  // Site 20 & 21: Escape & both keyboard shortcut guards check editLeaseModal.isOpen()
  const escBody = mainSrc.slice(
    mainSrc.indexOf("function handleGlobalEscapeKey("),
    mainSrc.indexOf("function attachGlobalHubListeners("),
  );
  assert.ok(escBody.includes("editLeaseModal.isOpen()"));
  assert.ok(escBody.includes("editLeaseModal.isBusy()"));
  assert.ok(escBody.includes("editLeaseModal.cancelReleaseConfirmation()"));
  assert.ok(escBody.includes("editLeaseModal.cancel(true)"));

  const listenersBody = mainSrc.slice(
    mainSrc.indexOf("function attachGlobalHubListeners("),
    mainSrc.indexOf("function handleSessionLockedEvent("),
  );
  const editLeaseIsOpenMatches =
    listenersBody.match(/editLeaseModal\.isOpen\(\)/g) ?? [];
  assert.ok(
    editLeaseIsOpenMatches.length >= 2,
    "Both modalOpen and shouldTriggerHubSearchShortcut must check editLeaseModal.isOpen()",
  );

  // 4. package.json test script retains all 22 prior tests + tests/editLease.test.mjs
  const pkg = JSON.parse(
    fs.readFileSync(path.join(UI_ROOT, "package.json"), "utf8"),
  );
  const testScript = pkg.scripts.test;
  for (const requiredTest of [
    "tests/viewerDlp.test.mjs",
    "tests/editorSaveControls.test.mjs",
    "tests/phase4DlpHardening.test.mjs",
    "tests/markdownWiki.test.mjs",
    "tests/lokEditor.test.mjs",
    "tests/pqCryptoPosture.test.mjs",
    "tests/desktopLayout.test.mjs",
    "tests/storageStatus.test.mjs",
    "tests/workspaceHub.test.mjs",
    "tests/jitAuth.test.mjs",
    "tests/tabWorkspace.test.mjs",
    "tests/daybreakHardening.test.mjs",
    "tests/shareModal.test.mjs",
    "tests/fileUploadAndOfficeCreate.test.mjs",
    "tests/folderCrudAndMoveModal.test.mjs",
    "tests/story181E2e.test.mjs",
    "tests/draftAutosaveAndRecovery.test.mjs",
    "tests/story183DesktopUi.test.mjs",
    "tests/story183E2eSuite.test.mjs",
    "tests/conflictResolution.test.mjs",
    "tests/story184DesktopUi.test.mjs",
    "tests/story184E2e.test.mjs",
    "tests/editLease.test.mjs",
  ]) {
    assert.ok(
      testScript.includes(requiredTest),
      `package.json test script must include ${requiredTest}`,
    );
  }
});

// ---------------------------------------------------------------------------
// Group 6: Iteration 2 Hardening Regressions (C1-1..C1-3, C2-1..C2-3 & Defense-in-Depth)
// ---------------------------------------------------------------------------

test("[#194 G6-1 & G6-2] main.ts defers openEditLeaseConflictModal strictly after runAction + inFlightDocumentOpens cleanup and guards mid-flight workspace switches via workspaceSwitchGeneration", async () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  // C1-1: openEditLeaseConflictModal must be invoked AFTER runAction and inFlightDocumentOpens.delete
  const openDocStart = mainSrc.indexOf("async function handleOpenDocument(");
  const openDocEnd = mainSrc.indexOf("async function handleOpenInMarkdownWiki(");
  assert.ok(openDocStart > 0 && openDocEnd > openDocStart);
  const openDocBody = mainSrc.slice(openDocStart, openDocEnd);

  const runActionIdx = openDocBody.indexOf("await runAction(async () => {");
  const deleteInFlightIdx = openDocBody.indexOf(
    "inFlightDocumentOpens.delete(inFlightKey);",
  );
  const modalCallIdx = openDocBody.indexOf("openEditLeaseConflictModal(");
  assert.ok(runActionIdx > 0, "runAction call present");
  assert.ok(deleteInFlightIdx > runActionIdx, "inFlightDocumentOpens cleanup present");
  assert.ok(
    modalCallIdx > deleteInFlightIdx,
    "openEditLeaseConflictModal must be deferred strictly AFTER runAction and inFlightDocumentOpens cleanup",
  );
  // Ensure openEditLeaseConflictModal is NOT called earlier inside runAction
  assert.equal(
    openDocBody.slice(runActionIdx, deleteInFlightIdx).includes("openEditLeaseConflictModal("),
    false,
    "openEditLeaseConflictModal must not be invoked inside runAction",
  );

  // Behavioral check: deferred open preserves live focus on Open Read-Only
  const env = createMockDomEnv();
  try {
    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    let ctrl;
    const render = () => {
      const node = ctrl.renderModal();
      modalHost.replaceChildren(...(node ? [node] : []));
    };
    ctrl = new EditLeaseModalController(render);

    // Simulate runAction finally calling render() BEFORE deferred ctrl.open()
    render();
    ctrl.open({
      workspaceId: "ws-1",
      resourceId: "res-1",
      filename: "Budget.xlsx",
      lease: {
        acquired: false,
        workspace_id: "ws-1",
        resource_id: "res-1",
        holder_user_id: "usr-bob",
        is_self: false,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
      holderLabel: "usr-bob",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    await Promise.resolve();

    const liveOpenReadOnlyBtn = modalHost.querySelector(
      '[data-edit-lease-action="open-read-only"]',
    );
    assert.ok(liveOpenReadOnlyBtn, "live Open Read-Only button must be mounted");
    assert.equal(
      env.document.activeElement,
      liveOpenReadOnlyBtn,
      "Open Read-Only must hold live keyboard focus after deferred modal open",
    );
    assert.equal(liveOpenReadOnlyBtn.isConnected, true);
  } finally {
    env.restore();
  }

  // C1-2: workspaceSwitchGeneration bumped in handleWorkspacePurge (both branches) and checked in handleOpenDocument + executeForceReleaseEditLease
  assert.ok(
    mainSrc.includes("let workspaceSwitchGeneration = 0;"),
    "workspaceSwitchGeneration must be declared",
  );
  const purgeStart = mainSrc.indexOf("async function handleWorkspacePurge(");
  const purgeGlobalBranchIdx = mainSrc.indexOf(
    "if (preserveWorkspaceId === undefined)",
    purgeStart,
  );
  const purgeIncrementIdx = mainSrc.indexOf(
    "workspaceSwitchGeneration += 1;",
    purgeStart,
  );
  assert.ok(
    purgeIncrementIdx > purgeStart && purgeIncrementIdx < purgeGlobalBranchIdx,
    "handleWorkspacePurge must increment workspaceSwitchGeneration before branching on preserveWorkspaceId",
  );

  assert.ok(
    openDocBody.includes("const openWorkspaceSwitchGen = workspaceSwitchGeneration;"),
    "handleOpenDocument must pin openWorkspaceSwitchGen",
  );
  const wsSwitchChecks =
    openDocBody.match(/openWorkspaceSwitchGen === workspaceSwitchGeneration/g) ?? [];
  assert.ok(
    wsSwitchChecks.length >= 3,
    "handleOpenDocument must verify openWorkspaceSwitchGen on in-flight dedup, postCheckValid, and deferred conflict modal",
  );
  const activeWsChecks =
    openDocBody.match(/workspaceBrowser\.getActiveWorkspaceId\(\)/g) ?? [];
  assert.ok(
    activeWsChecks.length >= 2,
    "handleOpenDocument must verify active workspace match in postCheckValid and deferred conflict modal",
  );

  const forceStart = mainSrc.indexOf("async function executeForceReleaseEditLease(");
  const forceEnd = mainSrc.indexOf("function openEditLeaseConflictModal(");
  const forceBody = mainSrc.slice(forceStart, forceEnd);
  assert.ok(
    forceBody.includes("const actionWorkspaceSwitchGen = workspaceSwitchGeneration;"),
    "executeForceReleaseEditLease must pin actionWorkspaceSwitchGen",
  );
  assert.ok(
    forceBody.includes("actionWorkspaceSwitchGen === workspaceSwitchGeneration"),
    "executeForceReleaseEditLease isContinuityValid must verify workspaceSwitchGeneration",
  );
  assert.ok(
    forceBody.includes("workspaceBrowser.getActiveWorkspaceId()"),
    "executeForceReleaseEditLease isContinuityValid must verify active workspace match",
  );
});

test("[#194 G6-3] EditLeaseModalController.open() superseding Gen 1 with active JIT never flashes Gen 1 during cancelJitPrompt and focuses live Gen 2 Open Read-Only button", async () => {
  const env = createMockDomEnv();
  try {
    const modalHost = env.document.createElement("div");
    env.document.body.appendChild(modalHost);
    const renderedSnapshots = [];
    const cancelReasons = [];
    let ctrl;

    const render = () => {
      const node = ctrl.renderModal();
      modalHost.replaceChildren(...(node ? [node] : []));
      if (node) {
        renderedSnapshots.push(node.textContent);
      }
    };

    ctrl = new EditLeaseModalController(render, {
      cancelJitPrompt: (reason) => {
        cancelReasons.push(reason);
        // Simulate real JitAuthCoordinator.cancelActivePrompt() synchronously triggering render()
        render();
      },
    });

    const gen1 = ctrl.open({
      workspaceId: "ws-1",
      resourceId: "res-1",
      filename: "FIRST_SECRET.docx",
      lease: {
        acquired: false,
        workspace_id: "ws-1",
        resource_id: "res-1",
        holder_user_id: "alice",
        is_self: false,
        acquired_at: "2026-12-14T20:00:00Z",
        expires_at: "2026-12-14T20:02:00Z",
      },
      holderLabel: "alice",
      canForceRelease: true,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    assert.equal(ctrl.beginJitRequest(gen1), true);
    renderedSnapshots.length = 0;

    // Supersede Gen 1 with Gen 2 while Gen 1 has an active JIT prompt
    const gen2 = ctrl.open({
      workspaceId: "ws-2",
      resourceId: "res-2",
      filename: "SECOND_REPORT.docx",
      lease: {
        acquired: false,
        workspace_id: "ws-2",
        resource_id: "res-2",
        holder_user_id: "bob",
        is_self: false,
        acquired_at: "2026-12-14T20:01:00Z",
        expires_at: "2026-12-14T20:03:00Z",
      },
      holderLabel: "bob",
      canForceRelease: false,
      onOpenReadOnly: () => {},
      onEditAnyway: () => {},
      onConfirmForceRelease: () => {},
      onCancel: () => {},
    });
    assert.ok(gen2 > gen1);
    assert.deepEqual(cancelReasons, ["modal_reopened"]);

    // Every render triggered during open(gen2) — including re-entrant cancelJitPrompt render — MUST show Gen 2 only
    assert.ok(renderedSnapshots.length >= 2);
    for (const text of renderedSnapshots) {
      assert.equal(
        text.includes("FIRST_SECRET.docx"),
        false,
        "stale Gen 1 filename must never flash during cancelJitPrompt re-entrant render",
      );
      assert.equal(
        text.includes("alice"),
        false,
        "stale Gen 1 holder must never flash during cancelJitPrompt re-entrant render",
      );
      assert.ok(text.includes("SECOND_REPORT.docx"));
      assert.ok(text.includes("bob"));
    }

    await Promise.resolve();
    const liveOpenReadOnlyBtn = modalHost.querySelector(
      '[data-edit-lease-action="open-read-only"]',
    );
    assert.ok(liveOpenReadOnlyBtn);
    assert.equal(
      env.document.activeElement,
      liveOpenReadOnlyBtn,
      "live Gen 2 Open Read-Only button must retain focus after re-entrant cancelJitPrompt render",
    );
    assert.equal(liveOpenReadOnlyBtn.isConnected, true);
  } finally {
    env.restore();
  }
});

test("[#194 G6-4] WorkspaceBrowserController fetchWorkspaceEditLeasesForWorkspace catch path fails closed on display-protection block, session swap, and terminal session_locked/DPOP_DEVICE_REVOKED errors", async () => {
  const env = createMockDomEnv();

  const makeSession = (sessionId, status = "authenticated") => ({
    status,
    server_url: "https://vault.example",
    user_id: "usr-alice",
    username: "alice",
    session_id: sessionId,
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev-1",
    open_document_sessions: [],
  });

  let currentSession = makeSession("sess-A");
  let displayProtectionBlocked = false;
  let refreshSnapshotCount = 0;
  let leaseHandler = async () => ({ workspace_id: "ws-1", leases: [], truncated: false });

  const sampleEntry = {
    virtual_path: "/Board-Minutes.docx",
    name: "Board-Minutes.docx",
    folder_path: "/",
    resource_id: "res-1",
    opaque_blob_id: "blob-1",
    size_bytes: 2048,
    mime_hint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    hydration: "remote_only",
    sync_status: "synced",
    conflict_blobs: [],
    effective_permission: "edit",
    permission_reason: "capability_editable",
  };
  const sampleTree = {
    workspace_id: "ws-1",
    display_name: "Exec Team",
    manifest_revision: 3,
    manifest_blob_id: "m-1",
    access_mode: "editable",
    caller_can_rotate_wkek: true,
    nodes: [{ kind: "file", ...sampleEntry }],
    entries: [sampleEntry],
    folders: [],
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: "ws-1",
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };

  const mock = installTauriInvokeMock(async (cmd, payload) => {
    if (cmd === "browse_workspace_tree") return sampleTree;
    if (cmd === "list_recoverable_drafts") return { drafts: [] };
    if (cmd === "list_workspace_edit_leases") return leaseHandler(payload);
    throw new Error(`Unexpected IPC command: ${cmd}`);
  });

  try {
    const browser = new WorkspaceBrowserController({
      getSession: () => currentSession,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => displayProtectionBlocked,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {
        refreshSnapshotCount += 1;
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });

    const mountWorkspace = async () => {
      displayProtectionBlocked = false;
      leaseHandler = async () => ({
        workspace_id: "ws-1",
        leases: [
          {
            resource_id: "res-1",
            holder_user_id: "usr-bob",
            is_self: false,
            acquired_at: "2026-12-14T20:00:00Z",
            expires_at: "2026-12-14T20:02:00Z",
          },
        ],
        truncated: false,
      });
      assert.equal(await browser.openWorkspaceById("ws-1", "dev-1"), true);
      const hub = browser.renderHubWorkspace();
      env.document.body.replaceChildren(hub);
      assert.ok(hub.textContent.includes("Board-Minutes.docx"));
      return hub;
    };

    // (a) Mid-flight display-protection block + non-terminal 503 reject must fail CLOSED
    let hub = await mountWorkspace();
    leaseHandler = async () => {
      displayProtectionBlocked = true;
      throw { code: "service_unavailable", message: "503 Service Unavailable" };
    };
    await browser.refreshEditLeases();
    assert.equal(
      browser.getActiveTree(),
      null,
      "display protection block on catch path must purge workspace tree",
    );
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    assert.equal(
      hub.textContent.includes("Board-Minutes.docx"),
      false,
      "decrypted filename must be scrubbed from DOM when display protection blocks on catch path",
    );

    // (b) Mid-flight session swap (sess-A -> sess-B) + non-terminal 503 reject must fail CLOSED
    currentSession = makeSession("sess-A");
    hub = await mountWorkspace();
    leaseHandler = async () => {
      currentSession = makeSession("sess-B");
      throw { code: "service_unavailable", message: "503 Service Unavailable" };
    };
    await browser.refreshEditLeases();
    assert.equal(
      browser.getActiveTree(),
      null,
      "session swap on catch path must purge old workspace tree",
    );
    assert.equal(browser.getWorkspaceEditLeases().size, 0);
    assert.equal(hub.textContent.includes("Board-Minutes.docx"), false);

    // (c) Terminal session_locked error synchronously purges UI state BEFORE async refreshSnapshot
    currentSession = makeSession("sess-B");
    hub = await mountWorkspace();
    const snapBefore = refreshSnapshotCount;
    let treeDuringRefreshSnapshot = "not-called";
    const browserForLock = new WorkspaceBrowserController({
      getSession: () => currentSession,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {
        treeDuringRefreshSnapshot = browserForLock.getActiveTree();
        refreshSnapshotCount += 1;
      },
      onWorkspacePurge: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
    });
    leaseHandler = async () => ({ workspace_id: "ws-1", leases: [], truncated: false });
    assert.equal(await browserForLock.openWorkspaceById("ws-1", "dev-1"), true);
    const lockHub = browserForLock.renderHubWorkspace();
    env.document.body.replaceChildren(lockHub);
    assert.ok(lockHub.textContent.includes("Board-Minutes.docx"));

    leaseHandler = async () => {
      throw { code: "session_locked", message: "Session locked" };
    };
    await browserForLock.refreshEditLeases();
    assert.equal(refreshSnapshotCount, snapBefore + 1);
    assert.equal(
      treeDuringRefreshSnapshot,
      null,
      "purgeUiState(true) must execute synchronously BEFORE refreshSnapshot()",
    );
    assert.equal(browserForLock.getActiveTree(), null);
    assert.equal(lockHub.textContent.includes("Board-Minutes.docx"), false);
  } finally {
    mock.restore();
    env.restore();
  }
});

test("[#194 G6-5] EditorViewportController.openRecoveredBuffer with view_only access_mode reports onDirtyChanged(docId, false) and read-only notice", async () => {
  const env = createMockDomEnv();
  const dirtyEvents = [];
  const docId = "doc-rec-ro";
  const wmSpec = sampleWatermarkSpec(docId);

  try {
    const ctrl = new EditorViewportController();
    const ok = await ctrl.openRecoveredBuffer(
      {
        document: sampleOpenDoc(docId, "view_only", "Notes.txt"),
        buffer: {
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-1",
          virtual_path: "/Notes.txt",
          original_filename: "Notes.txt",
          format: "txt",
          document_version: 2,
          dirty: true,
          content: { format: "txt", text: "Read-only restored text" },
          runtime: { health: "healthy", active_editor_sessions: 1 },
        },
        watermark_spec: wmSpec,
      },
      () => {},
      {
        watermarkRequired: true,
        ipc: {
          getDocumentWatermarkSpec: async () => wmSpec,
        },
        onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
      },
    );

    assert.equal(ok, true);
    assert.equal(ctrl.isReadOnly(), true);
    assert.equal(ctrl.isDirty(), false);
    assert.deepEqual(dirtyEvents, [{ id: docId, dirty: false }]);
    const card = ctrl.renderCard(false, () => {});
    assert.ok(card.textContent.includes("read-only mode"));
  } finally {
    env.restore();
  }
});

test("[#194 G6-6] @media print suppresses Hub grid card & details drawer lease rows plus basic editor viewport, and LokEditorController.setSaveControlsDisabled enforces readOnly invariant", async () => {
  const browserCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "workspaceBrowser.css"),
    "utf8",
  );
  const editorCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "editorViewport.css"),
    "utf8",
  );
  const lokSrc = fs.readFileSync(path.join(UI_SRC_DIR, "lokCanvas.ts"), "utf8");

  assert.match(
    browserCss,
    /@media\s+print[\s\S]*\.hub-lease-pill[\s\S]*\.hub-grid-card-lease[\s\S]*\[data-details-edit-lease="true"\][\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
    "workspaceBrowser.css @media print must hide .hub-lease-pill, .hub-grid-card-lease, and [data-details-edit-lease=\"true\"]",
  );
  assert.match(
    editorCss,
    /@media\s+print[\s\S]*\.editor-card[\s\S]*\.editor-viewport-surface[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
    "editorViewport.css @media print must defensively hide .editor-card and .editor-viewport-surface",
  );
  assert.match(
    lokSrc,
    /private\s+setSaveControlsDisabled\s*\(\s*disabled:\s*boolean\s*\)\s*:\s*void\s*\{[\s\S]*disabled\s*\|\|\s*this\.readOnly/,
    "LokEditorController.setSaveControlsDisabled must enforce disabled || this.readOnly",
  );

  // Behavioral check on LokEditorController in read-only mode across setConflictActionBusy / clearConflict
  const env = createMockDomEnv();
  const docId = "doc-lok-ro-def";
  try {
    const lok = new LokEditorController({
      ipc: {
        lokRenderTile: async (req) => ({
          width: req.width_px,
          height: req.height_px,
          rgba: new Uint8ClampedArray(req.width_px * req.height_px * 4),
        }),
        lokRenderPartPreview: async () => ({
          width: 160,
          height: 90,
          rgba: new Uint8ClampedArray(160 * 90 * 4),
        }),
        lokSetPart: async () => ({
          document_session_id: docId,
          active_part: 0,
          width_twips: 12240,
          height_twips: 15840,
          parts: [{ index: 0, name: "Document", hash: "h0" }],
        }),
        lokSetClientZoom: async () => {},
        lokPostKey: async () => {},
        lokPostMouse: async () => {},
        lokPostUnoCommand: async () => {},
        lokSetCellFormula: async () => {},
        lokSaveDocument: async () => {
          throw new Error("must not save in read-only mode");
        },
        lokCloseDocument: async () => ({}),
        listenInvalidateTiles: async () => () => {},
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async () => () => {},
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
      },
    });
    const host = env.document.createElement("div");
    host.appendChild(lok.getElement());
    env.document.body.appendChild(host);

    const opened = await lok.openOpenedDocument(
      {
        document: sampleOpenDoc(docId, "view_only", "Deck.docx"),
        metadata: {
          doc_type: "text",
          part_count: 1,
          active_part: 0,
          width_twips: 12240,
          height_twips: 15840,
          parts: [{ index: 0, name: "Document", hash: "h0" }],
        },
        format: "docx",
        channel_id: "ch-lok-ro-def",
        watermark_spec: sampleWatermarkSpec(docId),
        sandbox_tier: "os_sandbox",
        purged_previous_sessions: 0,
      },
      "sess-1",
    );
    assert.equal(opened, true);
    assert.equal(lok.isReadOnly(), true);

    // Even if conflict action state is toggled/cleared, save buttons MUST remain disabled in read-only mode
    lok.setConflictActionBusy(false);
    lok.clearConflict();
    const saveBtns = lok
      .getElement()
      .querySelectorAll("button")
      .filter(
        (b) =>
          b.textContent === "Save" || b.textContent === "Save & Rotate Key",
      );
    assert.ok(saveBtns.length >= 2);
    for (const btn of saveBtns) {
      assert.equal(
        btn.disabled,
        true,
        `read-only LOK save button '${btn.textContent}' must stay disabled after clearConflict`,
      );
    }
    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("[#194 G6-7] registerDocumentTab falls back to resolveEditLeasePresenceForOpenedDoc(doc) while honoring explicit overrides, and handleRecoverDraftFromHub refreshes Hub edit leases", () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  // 1. Extract registerDocumentTab body (CRLF-safe) and verify explicit-override-preserving fallback
  const regIdx = mainSrc.indexOf("function registerDocumentTab(");
  assert.ok(regIdx >= 0, "main.ts must define registerDocumentTab");
  const regNextFnIdx = mainSrc.indexOf("function getFocusedOrActiveLokController(", regIdx);
  assert.ok(regNextFnIdx > regIdx, "could not bound registerDocumentTab body");
  const regBody = mainSrc.slice(regIdx, regNextFnIdx);

  assert.doesNotMatch(
    regBody,
    /editLeasePresence:\s*options\?\.editLeasePresence\s*\?\?\s*null/,
    "registerDocumentTab must not silently drop doc.edit_lease via `options?.editLeasePresence ?? null`",
  );
  assert.match(
    regBody,
    /editLeasePresence:\s*options\?\.editLeasePresence\s*!==\s*undefined\s*\?\s*options\.editLeasePresence\s*:\s*entry\.kind\s*===\s*"viewer"\s*\|\|\s*options\?\.openedReadOnly\s*\|\|\s*doc\.access_mode\s*!==\s*"editable"\s*\?\s*null\s*:\s*resolveEditLeasePresenceForOpenedDoc\(\s*doc\s*\)/,
    "registerDocumentTab must fall back to resolveEditLeasePresenceForOpenedDoc(doc) for editable non-viewer tabs when options?.editLeasePresence is undefined while preserving explicit overrides (including null) and excluding viewer/read-only tabs",
  );

  // 2. Verify resolveEditLeasePresenceForOpenedDoc handles conflict lease and absent/read-only lease cleanly
  const resolveIdx = mainSrc.indexOf("function resolveEditLeasePresenceForOpenedDoc(");
  assert.ok(resolveIdx >= 0, "main.ts must define resolveEditLeasePresenceForOpenedDoc");
  const resolveEndIdx = mainSrc.indexOf("async function executeForceReleaseEditLease(", resolveIdx);
  assert.ok(resolveEndIdx > resolveIdx);
  const resolveBody = mainSrc.slice(resolveIdx, resolveEndIdx);
  assert.match(
    resolveBody,
    /if\s*\(\s*doc\.edit_lease\s*&&\s*!doc\.edit_lease\.acquired\s*&&\s*!doc\.edit_lease\.is_self\s*\)\s*\{[\s\S]*mode:\s*"edit_anyway"/,
    "resolveEditLeasePresenceForOpenedDoc must surface edit_anyway presence when another user holds doc.edit_lease",
  );

  // 3. Verify handleRecoverDraftFromHub calls workspaceBrowser.refreshEditLeases() right after refreshRecoverableDrafts()
  const recoverIdx = mainSrc.indexOf("async function handleRecoverDraftFromHub(");
  assert.ok(recoverIdx >= 0, "main.ts must define handleRecoverDraftFromHub");
  const recoverEndIdx = mainSrc.indexOf("let windowCloseApproved =", recoverIdx);
  assert.ok(recoverEndIdx > recoverIdx, "could not bound handleRecoverDraftFromHub body");
  const recoverBody = mainSrc.slice(recoverIdx, recoverEndIdx);

  assert.match(
    recoverBody,
    /void\s+workspaceBrowser\.refreshRecoverableDrafts\(\)\s*;\s*void\s+workspaceBrowser\.refreshEditLeases\(\)\s*;/,
    "handleRecoverDraftFromHub must invoke workspaceBrowser.refreshEditLeases() immediately after refreshRecoverableDrafts()",
  );

  // 4. Behavioral check: TabWorkspaceManager renders conflict header banner when fallback presence is resolved,
  //    and renders no banner when an explicit null override is passed.
  const env = createMockDomEnv();
  try {
    const tabWorkspace = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const conflictLease = sampleLeaseDto({
      acquired: false,
      is_self: false,
      holder_user_id: "usr-bob",
    });
    const fallbackPresence =
      !conflictLease.acquired && !conflictLease.is_self
        ? {
            holderLabel: formatEditLeaseHolderLabel(conflictLease),
            mode: "edit_anyway",
          }
        : null;

    const bodyRecovered = env.document.createElement("div");
    const refsRecovered = tabWorkspace.createDocumentTabPane(
      {
        tabId: "doc-recovered-conflict",
        documentSessionId: "doc-recovered-conflict",
        workspaceId: "ws-1",
        resourceId: "res-1",
        filename: "Plan.docx",
        virtualPath: "/Plan.docx",
        mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        iconKind: "doc",
        kind: "lok",
        accessMode: "editable",
        dirty: true,
        hasLocalDraft: true,
        openedReadOnly: false,
        editLeasePresence: fallbackPresence,
        zoom: 1.0,
        statusSummary: "Draft restored",
        watermarkVerified: true,
        tamperLocked: false,
      },
      bodyRecovered,
    );
    assert.ok(
      refsRecovered.presenceBannerHostEl.textContent.includes(
        formatEditAnywayHeaderNotice("usr-bob"),
      ),
      "recovered editable tab with non-self edit_lease must render Edit Anyway presence notice",
    );

    const bodyOverrideNull = env.document.createElement("div");
    const refsOverrideNull = tabWorkspace.createDocumentTabPane(
      {
        tabId: "doc-explicit-null-override",
        documentSessionId: "doc-explicit-null-override",
        workspaceId: "ws-1",
        resourceId: "res-2",
        filename: "Specs.md",
        virtualPath: "/Specs.md",
        mimeHint: "text/markdown",
        iconKind: "md",
        kind: "wiki",
        accessMode: "editable",
        dirty: false,
        hasLocalDraft: false,
        openedReadOnly: false,
        editLeasePresence: null,
        zoom: 1.0,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      },
      bodyOverrideNull,
    );
    assert.equal(
      refsOverrideNull.presenceBannerHostEl.textContent.trim(),
      "",
      "explicit null editLeasePresence override must render no conflict banner",
    );
  } finally {
    env.restore();
  }
});

test("[#194 G6-8] non-editable view-only opens skip edit-lease acquisition and registerDocumentTab guards viewer/read-only tabs from edit_anyway fallback", async () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  // 1. Extract handleOpenDocument fallback openDocumentSession call (CRLF-safe)
  const openDocFnIdx = mainSrc.indexOf("async function handleOpenDocument(");
  assert.ok(openDocFnIdx >= 0, "main.ts must define handleOpenDocument");
  const openDocNextFnIdx = mainSrc.indexOf(
    "async function handleOpenInMarkdownWiki(",
    openDocFnIdx,
  );
  assert.ok(
    openDocNextFnIdx > openDocFnIdx,
    "could not bound handleOpenDocument body",
  );
  const openDocBody = mainSrc.slice(openDocFnIdx, openDocNextFnIdx);

  assert.match(
    openDocBody,
    /const\s+isKnownNonEditableHintFilename\s*=\s*hint\?\.filename\s*!==\s*undefined\s*&&\s*hint\.filename\s*!==\s*"Document"\s*&&\s*!isMarkdownFilename\(\s*hint\.filename\s*\)\s*&&\s*!isOfficeLokFilename\(\s*hint\.filename\s*\)\s*&&\s*!isEditableDocumentFilename\(\s*hint\.filename\s*\)\s*;/,
    "handleOpenDocument must classify known non-editable hint filenames using production editable filename predicates while excluding undefined and untyped 'Document' fallback",
  );
  assert.match(
    openDocBody,
    /const\s+skipOpenSessionLease\s*=\s*skipEditLease\s*\|\|\s*isKnownNonEditableHintFilename\s*;/,
    "handleOpenDocument must combine skipEditLease with isKnownNonEditableHintFilename into skipOpenSessionLease",
  );
  assert.match(
    openDocBody,
    /await\s+openDocumentSession\(\s*\{[\s\S]*?\.\.\.\(\s*skipOpenSessionLease\s*\?\s*\{\s*skip_edit_lease:\s*true\s*\}\s*:\s*\{\s*\}\s*\)/,
    "handleOpenDocument fallback openDocumentSession must forward skip_edit_lease: true whenever skipOpenSessionLease is true",
  );

  // 2. Verify production filename predicates classify view-only vs editable/untyped filenames accurately
  const computeSkipOpenSessionLease = (hintFilename, skipEditLease = false) => {
    const isKnownNonEditableHintFilename =
      hintFilename !== undefined &&
      hintFilename !== "Document" &&
      !isMarkdownFilename(hintFilename) &&
      !isOfficeLokFilename(hintFilename) &&
      !isEditableDocumentFilename(hintFilename);
    return skipEditLease || isKnownNonEditableHintFilename;
  };

  for (const viewOnlyName of [
    "Contract.pdf",
    "Architecture.png",
    "Photo.jpg",
    "Scan.jpeg",
    "Diagram.webp",
  ]) {
    assert.equal(
      computeSkipOpenSessionLease(viewOnlyName, false),
      true,
      `known non-editable view-only format '${viewOnlyName}' must skip edit-lease acquisition`,
    );
  }

  for (const editableOrUntypedName of [
    undefined,
    "Document",
    "Notes.md",
    "Runbook.markdown",
    "Proposal.docx",
    "Budget.xlsx",
    "Roadmap.pptx",
    "Readme.txt",
  ]) {
    assert.equal(
      computeSkipOpenSessionLease(editableOrUntypedName, false),
      false,
      `editable or untyped fallback '${String(editableOrUntypedName)}' must not be falsely skipped`,
    );
    assert.equal(
      computeSkipOpenSessionLease(editableOrUntypedName, true),
      true,
      `explicit skipEditLease=true must still skip lease acquisition for '${String(editableOrUntypedName)}'`,
    );
  }

  // 3. Verify registerDocumentTab fallback guard (CRLF-safe)
  const regIdx = mainSrc.indexOf("function registerDocumentTab(");
  assert.ok(regIdx >= 0, "main.ts must define registerDocumentTab");
  const regNextFnIdx = mainSrc.indexOf(
    "function getFocusedOrActiveLokController(",
    regIdx,
  );
  assert.ok(regNextFnIdx > regIdx, "could not bound registerDocumentTab body");
  const regBody = mainSrc.slice(regIdx, regNextFnIdx);

  assert.match(
    regBody,
    /editLeasePresence:\s*options\?\.editLeasePresence\s*!==\s*undefined\s*\?\s*options\.editLeasePresence\s*:\s*entry\.kind\s*===\s*"viewer"\s*\|\|\s*options\?\.openedReadOnly\s*\|\|\s*doc\.access_mode\s*!==\s*"editable"\s*\?\s*null\s*:\s*resolveEditLeasePresenceForOpenedDoc\(\s*doc\s*\)/,
    "registerDocumentTab must guard fallback resolveEditLeasePresenceForOpenedDoc(doc) against viewer, openedReadOnly, and non-editable tabs while preserving explicit overrides",
  );

  // 4. Verify openDocumentSession IPC forwards skip_edit_lease: true for non-editable formats
  //    and TabWorkspaceManager renders zero conflict banner for viewer/read-only tabs while
  //    preserving explicit read_only overrides and editable edit_anyway fallbacks.
  const env = createMockDomEnv();
  const tauriMock = installTauriInvokeMock(async (cmd, payload) => {
    if (cmd === "open_document_session") {
      return {
        document_session_id: "doc-pdf-1",
        workspace_id: payload.request.workspace_id,
        resource_id: payload.request.resource_id,
        original_filename: "Contract.pdf",
        virtual_path: "/Contract.pdf",
        mime_hint: "application/pdf",
        access_mode: "editable",
        watermark_required: true,
        edit_lease: null,
      };
    }
    throw new Error(`unexpected IPC command: ${cmd}`);
  });
  try {
    const skipForPdf = computeSkipOpenSessionLease("Contract.pdf", false);
    assert.equal(skipForPdf, true);
    await openDocumentSession({
      workspace_id: "ws-1",
      resource_id: "res-pdf-1",
      device_id: "dev-1",
      ...(skipForPdf ? { skip_edit_lease: true } : {}),
    });
    assert.equal(tauriMock.calls.length, 1);
    assert.equal(tauriMock.calls[0].cmd, "open_document_session");
    assert.equal(
      tauriMock.calls[0].payload.request.skip_edit_lease,
      true,
      "openDocumentSession IPC payload must include skip_edit_lease: true for PDF/image opens",
    );

    const conflictLease = sampleLeaseDto({
      acquired: false,
      is_self: false,
      holder_user_id: "usr-alice",
    });
    const fallbackPresenceFor = (entryKind, accessMode, options = {}) => {
      if (options.editLeasePresence !== undefined) {
        return options.editLeasePresence;
      }
      if (
        entryKind === "viewer" ||
        options.openedReadOnly ||
        accessMode !== "editable"
      ) {
        return null;
      }
      return !conflictLease.acquired && !conflictLease.is_self
        ? {
            holderLabel: formatEditLeaseHolderLabel(conflictLease),
            mode: "edit_anyway",
          }
        : null;
    };

    // Viewer & unannotated read-only / non-editable tabs must NEVER fall back to edit_anyway
    assert.equal(fallbackPresenceFor("viewer", "editable"), null);
    assert.equal(
      fallbackPresenceFor("editor", "editable", { openedReadOnly: true }),
      null,
    );
    assert.equal(fallbackPresenceFor("wiki", "view_only"), null);

    // Explicit overrides (read_only from Check-Out modal & explicit null) must be honored
    const explicitReadOnly = fallbackPresenceFor("editor", "editable", {
      openedReadOnly: true,
      editLeasePresence: { holderLabel: "usr-alice", mode: "read_only" },
    });
    assert.deepEqual(explicitReadOnly, {
      holderLabel: "usr-alice",
      mode: "read_only",
    });
    assert.equal(
      fallbackPresenceFor("lok", "editable", { editLeasePresence: null }),
      null,
    );

    // Editable non-viewer tabs still fall back to edit_anyway (GAP-UI-1 preserved)
    for (const editableKind of ["lok", "wiki", "editor"]) {
      assert.deepEqual(fallbackPresenceFor(editableKind, "editable"), {
        holderLabel: "usr-alice",
        mode: "edit_anyway",
      });
    }

    const tabWorkspace = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const viewerRefs = tabWorkspace.createDocumentTabPane(
      {
        tabId: "doc-viewer-pdf",
        documentSessionId: "doc-viewer-pdf",
        workspaceId: "ws-1",
        resourceId: "res-pdf-1",
        filename: "Contract.pdf",
        virtualPath: "/Contract.pdf",
        mimeHint: "application/pdf",
        iconKind: "pdf",
        kind: "viewer",
        accessMode: "editable",
        dirty: false,
        hasLocalDraft: false,
        openedReadOnly: false,
        editLeasePresence: fallbackPresenceFor("viewer", "editable"),
        zoom: 1.0,
        statusSummary: "Page 1 of 4",
        watermarkVerified: true,
        tamperLocked: false,
      },
      env.document.createElement("div"),
    );
    assert.equal(
      viewerRefs.presenceBannerHostEl.textContent.trim(),
      "",
      "Secure Viewer PDF tab must never render an edit_anyway conflict banner",
    );

    const readOnlyExplicitRefs = tabWorkspace.createDocumentTabPane(
      {
        tabId: "doc-ro-explicit",
        documentSessionId: "doc-ro-explicit",
        workspaceId: "ws-1",
        resourceId: "res-md-1",
        filename: "Notes.md",
        virtualPath: "/Notes.md",
        mimeHint: "text/markdown",
        iconKind: "md",
        kind: "wiki",
        accessMode: "view_only",
        dirty: false,
        hasLocalDraft: false,
        openedReadOnly: true,
        editLeasePresence: explicitReadOnly,
        zoom: 1.0,
        statusSummary: "Read-only",
        watermarkVerified: true,
        tamperLocked: false,
      },
      env.document.createElement("div"),
    );
    assert.ok(
      readOnlyExplicitRefs.presenceBannerHostEl.textContent.includes(
        formatReadOnlyHeaderNotice("usr-alice"),
      ),
      "explicit read_only editLeasePresence from Check-Out modal must still render read-only presence banner",
    );
    assert.ok(
      !readOnlyExplicitRefs.presenceBannerHostEl.textContent.includes(
        EDIT_ANYWAY_CONFLICT_NOTICE,
      ),
      "read_only tab must not render Edit Anyway conflict copy",
    );
  } finally {
    tauriMock.restore();
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// Group 7: Round-1 Review Regressions (M-8, M-9, M-10 & Low Polish)
// ---------------------------------------------------------------------------

test("[#194 R1 M-8] Read-only basic editor surface blocks dragstart/dragover in capture phase and sets user-select: none in CSS", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-r1-m8-ro";
    const editor = new EditorViewportController();
    await editor.openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws-1",
        resource_id: "res-txt-m8",
        close_previous_editor_sessions: false,
        read_only: true,
        skip_edit_lease: true,
      },
      () => {},
      {
        readOnly: true,
        watermarkRequired: true,
        ipc: {
          editorIoOpenDocument: async () => ({
            document: sampleOpenDoc(docId, "view_only", "SecretMemo.txt"),
            buffer: {
              document_session_id: docId,
              workspace_id: "ws-1",
              resource_id: "res-txt-m8",
              original_filename: "SecretMemo.txt",
              virtual_path: "/SecretMemo.txt",
              format: "txt",
              read_only: true,
              revision: 1,
              dirty: false,
              plaintext_bytes: 21,
              plaintext_sha256: "b".repeat(64),
              opened_at: "2026-12-14T18:00:00Z",
              modified_at: "2026-12-14T18:00:00Z",
              content: { format: "txt", text: "Confidential read-only" },
              runtime: {
                health: "healthy",
                transport: "in_process_memory_pipe",
                active_editor_sessions: 1,
                recovery_attempts: 0,
                max_recovery_attempts: 3,
                last_error: null,
              },
            },
            watermark_spec: sampleWatermarkSpec(docId),
            purged_previous_sessions: 0,
          }),
          editorIoCloseDocument: async () => ({}),
          editorHealth: async () => ({
            health: "healthy",
            transport: "in_process_memory_pipe",
            active_editor_sessions: 1,
            recovery_attempts: 0,
            max_recovery_attempts: 3,
            last_error: null,
          }),
        },
      },
    );

    const card = editor.renderCard(false, () => {});
    const surface = card.querySelector('[data-editor-readonly-surface="true"]');
    assert.ok(surface, "read-only editor surface must be rendered");

    for (const evtType of [
      "copy",
      "cut",
      "paste",
      "dragstart",
      "dragover",
      "drop",
      "contextmenu",
    ]) {
      let prevented = false;
      let stopped = false;
      surface.dispatchEvent({
        type: evtType,
        preventDefault() {
          prevented = true;
        },
        stopImmediatePropagation() {
          stopped = true;
        },
      });
      assert.equal(
        prevented,
        true,
        `M-8: read-only editor surface must preventDefault() on ${evtType}`,
      );
      assert.equal(
        stopped,
        true,
        `M-8: read-only editor surface must stopImmediatePropagation() on ${evtType}`,
      );
    }

    const cssSrc = fs.readFileSync(
      path.join(UI_SRC_DIR, "editorViewport.css"),
      "utf8",
    );
    assert.ok(
      cssSrc.includes(".editor-txt-area:read-only") &&
        cssSrc.includes("user-select: none;") &&
        cssSrc.includes('[data-editor-readonly-surface="true"]'),
      "M-8: editorViewport.css must enforce user-select: none on :read-only inputs and read-only surface",
    );
  } finally {
    env.restore();
  }
});

test("[#194 R1 M-9] Read-only LOK canvas does not focus-trap Tab, Shift+Tab, or Escape while preserving scroll & DLP shortcut blocks", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-r1-m9-lok";
    const lok = new LokEditorController({
      ipc: {
        lokRenderTile: async (req) => ({
          width: req.width_px,
          height: req.height_px,
          rgba: new Uint8ClampedArray(req.width_px * req.height_px * 4),
        }),
        lokRenderPartPreview: async () => ({
          width: 160,
          height: 90,
          rgba: new Uint8ClampedArray(160 * 90 * 4),
        }),
        lokSetPart: async () => ({
          document_session_id: docId,
          active_part: 0,
          width_twips: 14400,
          height_twips: 28800,
          parts: [{ index: 0, name: "Page 1", hash: "h0" }],
        }),
        lokSetClientZoom: async () => {},
        lokPostKey: async () => {},
        lokPostMouse: async () => {},
        lokPostUnoCommand: async () => {},
        lokSetCellFormula: async () => {},
        lokSaveDocument: async () => {
          throw new Error("must not save");
        },
        lokCloseDocument: async () => ({}),
        listenInvalidateTiles: async () => () => {},
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async () => () => {},
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
      },
    });

    const ok = await lok.openOpenedDocument(
      {
        document: sampleOpenDoc(docId, "view_only", "Contract.docx"),
        metadata: {
          doc_type: "text",
          part_count: 1,
          active_part: 0,
          width_twips: 14400,
          height_twips: 28800,
          parts: [{ index: 0, name: "Page 1", hash: "h0" }],
        },
        format: "docx",
        channel_id: "ch-lok-m9",
        watermark_spec: sampleWatermarkSpec(docId),
        sandbox_tier: "os_sandbox",
        purged_previous_sessions: 0,
      },
      "sess-1",
    );
    assert.equal(ok, true);
    assert.equal(lok.isReadOnly(), true);

    const viewport = lok.getElement().querySelector(".lok-canvas-viewport");
    assert.ok(viewport);

    // Tab, Shift+Tab, and Escape MUST NOT call preventDefault() in read-only mode
    for (const evtInit of [
      { key: "Tab", code: "Tab", shiftKey: false },
      { key: "Tab", code: "Tab", shiftKey: true },
      { key: "Escape", code: "Escape", shiftKey: false },
    ]) {
      let prevented = false;
      viewport.dispatchEvent({
        type: "keydown",
        ...evtInit,
        preventDefault() {
          prevented = true;
        },
      });
      assert.equal(
        prevented,
        false,
        `M-9: read-only LOK canvas must NOT call preventDefault() on ${evtInit.shiftKey ? "Shift+" : ""}${evtInit.key}`,
      );
    }

    // Scroll keys (ArrowDown) and blocked DLP shortcuts (Ctrl+C) MUST still call preventDefault()
    let arrowPrevented = false;
    viewport.dispatchEvent({
      type: "keydown",
      key: "ArrowDown",
      code: "ArrowDown",
      preventDefault() {
        arrowPrevented = true;
      },
    });
    assert.equal(arrowPrevented, true, "M-9: ArrowDown scroll key must still preventDefault()");

    let copyPrevented = false;
    viewport.dispatchEvent({
      type: "keydown",
      key: "c",
      code: "KeyC",
      ctrlKey: true,
      preventDefault() {
        copyPrevented = true;
      },
    });
    assert.equal(copyPrevented, true, "M-9: Ctrl+C DLP shortcut must still preventDefault()");
  } finally {
    env.restore();
  }
});

test("[#194 R1 M-10 & Low Polish] openInEmbeddedEditor forwards read_only=true, openDocumentInEditor/focusOrMountExistingSession support view_only, Reload Latest refreshes leases, and preAcquiredSelfLease rebinds/releases", async () => {
  const env = createMockDomEnv();
  try {
    const capturedOpenReqs = [];
    const docId = "doc-r1-m10-ro";
    const editor = new EditorViewportController();
    await editor.openInEmbeddedEditor(docId, "sess-m10", () => {}, {
      readOnly: true,
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => sampleWatermarkSpec(docId),
        editorOpenSession: async (req) => {
          capturedOpenReqs.push(req);
          return {
            document_session_id: docId,
            workspace_id: "ws-1",
            resource_id: "res-docx-m10",
            original_filename: "Memo.docx",
            virtual_path: "/Memo.docx",
            format: "docx",
            read_only: true,
            revision: 1,
            dirty: false,
            plaintext_bytes: 16,
            plaintext_sha256: "c".repeat(64),
            opened_at: "2026-12-14T18:00:00Z",
            modified_at: "2026-12-14T18:00:00Z",
            content: { format: "docx", paragraphs: ["Read-only fallback paragraph"] },
            runtime: {
              health: "healthy",
              transport: "in_process_memory_pipe",
              active_editor_sessions: 1,
              recovery_attempts: 0,
              max_recovery_attempts: 3,
              last_error: null,
            },
          };
        },
      },
    });
    assert.equal(capturedOpenReqs.length, 1);
    assert.equal(
      capturedOpenReqs[0].read_only,
      true,
      "M-10: openInEmbeddedEditor(readOnly: true) must forward read_only: true to editorOpenSession",
    );
    assert.equal(editor.isReadOnly(), true);
  } finally {
    env.restore();
  }

  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  const openInEdStart = mainSrc.indexOf("async function openDocumentInEditor(");
  assert.ok(openInEdStart > 0);
  const openInEdBlock = mainSrc.slice(openInEdStart, openInEdStart + 2800);
  assert.ok(
    openInEdBlock.includes('const isReadOnly = doc.access_mode !== "editable";') &&
      openInEdBlock.includes("readOnly: isReadOnly") &&
      openInEdBlock.includes("openedReadOnly: isReadOnly"),
    "M-10: openDocumentInEditor must forward readOnly and openedReadOnly from doc.access_mode !== 'editable'",
  );

  const focusStart = mainSrc.indexOf("async function focusOrMountExistingSession(");
  assert.ok(focusStart > 0);
  const focusBlock = mainSrc.slice(focusStart, focusStart + 1000);
  assert.ok(
    !focusBlock.includes('doc.access_mode === "editable"') &&
      focusBlock.includes("isOfficeLokFilename(doc.original_filename)") &&
      focusBlock.includes("handleOpenExistingInLok(doc)") &&
      focusBlock.includes("isEditableDocumentFilename(doc.original_filename)"),
    "M-10: focusOrMountExistingSession must allow view_only Office/editable sessions to remount in LOK and Basic Editor",
  );

  const reloadToastIdx = mainSrc.indexOf('showToast("Reloaded latest saved version", "success")');
  assert.ok(reloadToastIdx > 0);
  const reloadWindow = mainSrc.slice(reloadToastIdx - 220, reloadToastIdx);
  assert.ok(
    reloadWindow.includes("void workspaceBrowser.refreshEditLeases();"),
    "Low polish: conflict Reload Latest must refresh Hub edit-lease presence badges",
  );

  const finallyIdx = mainSrc.indexOf("const hasRustBoundSelfLease = openDocsForResource.some(");
  assert.ok(finallyIdx > 0, "Low polish: handleOpenDocument must reconcile preAcquiredSelfLease when open completes without Rust-bound self-lease");
  const finallyBlock = mainSrc.slice(finallyIdx, finallyIdx + 1700);
  assert.ok(
    finallyBlock.includes("acquireDocumentEditLease(") &&
      finallyBlock.includes("releaseDocumentEditLease("),
    "Low polish: preAcquiredSelfLease must rebind editable docs missing edit_lease or release stranded leases",
  );
});
