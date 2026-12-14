import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DPOP_DEVICE_REVOKED_ERROR_MESSAGE,
  forceOverwriteDocumentSession,
  formatIpcError,
  isDpopDeviceRevokedError,
  isDraftAccessRevokedError,
  isSessionEndedError,
  isStorageConflictError,
  isWorkspaceKeysStaleError,
  reloadDocumentSession,
  saveDocumentAsCopy,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
} from "../src/ipc.ts";
import {
  classifyReloadSessionResponse,
  OVERWRITE_CONFLICT_MODAL_WARNING,
  OVERWRITE_CONFLICT_RACED_MESSAGE,
  OverwriteConflictConfirmModalController,
  RELOAD_LATEST_CONFIRM_WARNING,
  RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE,
  renderStorageConflictBar,
  resolveAutosaveEditorKind,
  shouldAttachMarkdownContent,
  STORAGE_CONFLICT_BANNER_MESSAGE,
} from "../src/conflictResolution.ts";
import {
  EditorSaveControlsController,
  isStorageConflictError as reexportedIsStorageConflictError,
} from "../src/editorSaveControls.ts";
import { EditorViewportController } from "../src/editorViewport.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { DraftAutosaveManager } from "../src/draftAutosave.ts";
import { TabWorkspaceManager } from "../src/tabWorkspace.ts";
import { JitAuthCancelledError } from "../src/jitAuth.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

// ---------------------------------------------------------------------------
// Minimal Pure-Node DOM, Canvas & Virtual Timer Harness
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
    this.tabIndex = -1;
    this.parentNode = null;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this._textContent = "";
    this.width = 0;
    this.height = 0;
    this.clientWidth = 800;
    this.clientHeight = 600;
    this.scrollTop = 0;
    this.scrollLeft = 0;
    this.scrollHeight = 600;
    this.scrollWidth = 800;
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.max = "0";
    this.min = "0";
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

  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const n of nodes) this.appendChild(n);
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
    const event = {
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      stopImmediatePropagation() {},
      ...evt,
    };
    const list = this.listeners.get(event.type) ?? [];
    for (const fn of [...list]) {
      fn(event);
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

  getContext() {
    return {
      clearRect() {},
      fillRect() {},
      putImageData() {},
      save() {},
      restore() {},
      scale() {},
      strokeRect() {},
      fillStyle: "",
      strokeStyle: "",
      lineWidth: 1,
    };
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  querySelectorAll(selector) {
    const results = [];
    const attrMatch = selector.match(/^\[([^=\]]+)="([^"]*)"\]$/);
    const matches = (node) => {
      if (attrMatch) {
        return node.getAttribute(attrMatch[1]) === attrMatch[2];
      }
      if (selector.startsWith(".")) {
        return node.classList.contains(selector.slice(1));
      }
      return node.tagName.toLowerCase() === selector.toLowerCase();
    };
    const walk = (parent) => {
      for (const child of parent.children) {
        if (matches(child)) results.push(child);
        walk(child);
      }
    };
    walk(this);
    return results;
  }
}

function createMockDomEnv() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevImageData = globalThis.ImageData;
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
      node.textContent = text;
      return node;
    },
    createDocumentFragment() {
      return new MockElement("#fragment", doc);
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
  };
  doc.documentElement = new MockElement("html", doc);
  doc.body = new MockElement("body", doc);
  doc.documentElement.appendChild(doc.body);

  const win = {
    devicePixelRatio: 1,
    listeners: new Map(),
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
    print() {},
  };

  globalThis.document = doc;
  globalThis.window = win;
  if (typeof globalThis.ImageData === "undefined") {
    globalThis.ImageData = class MockImageData {
      constructor(data, width, height) {
        this.data = data;
        this.width = width;
        this.height = height;
      }
    };
  }

  return {
    doc,
    win,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.ImageData = prevImageData;
    },
  };
}

function createVirtualTimers() {
  let now = 0;
  let nextId = 1;
  const tasks = new Map();
  return {
    setTimeoutFn(fn, ms) {
      const id = nextId++;
      tasks.set(id, { id, fn, runAt: now + Math.max(0, ms) });
      return id;
    },
    clearTimeoutFn(id) {
      tasks.delete(id);
    },
    async advanceBy(ms) {
      const target = now + ms;
      while (true) {
        let earliest = null;
        for (const t of tasks.values()) {
          if (t.runAt <= target && (!earliest || t.runAt < earliest.runAt)) {
            earliest = t;
          }
        }
        if (!earliest) break;
        now = earliest.runAt;
        tasks.delete(earliest.id);
        earliest.fn();
        await Promise.resolve();
        await Promise.resolve();
      }
      now = target;
    },
    pendingCount() {
      return tasks.size;
    },
  };
}

function sampleWatermarkSpec(docId) {
  return {
    document_session_id: docId,
    watermark_required: true,
    server_verified: true,
    server_time_utc_ms: Date.parse("2026-12-14T00:00:00Z"),
    claim_expires_at: "2026-12-14T12:00:00Z",
    user_display: "Alice",
    user_id: "user-alice",
    workspace_id: "ws-1",
    resource_id: `res-${docId}`,
    device_id: "dev-1",
    rendered_text: "Alice · 2026-12-14",
  };
}

function sampleTxtBuffer(docId, text = "Hello world", dirty = true) {
  return {
    document_session_id: docId,
    workspace_id: "ws-1",
    resource_id: `res-${docId}`,
    original_filename: "Notes.txt",
    virtual_path: "/Notes.txt",
    mime_hint: "text/plain",
    format: "txt",
    dirty,
    plaintext_bytes: text.length,
    plaintext_sha256: "a".repeat(64),
    modified_at: "2026-12-14T00:00:00Z",
    content: { format: "txt", text },
    runtime: {
      active_editor_sessions: 1,
      zero_temp_files: true,
      memory_only: true,
      supported_formats: ["txt", "markdown", "docx", "xlsx", "pptx"],
    },
  };
}

function sampleWikiBuffer(docId, text = "# Roadmap\n\nInitial text", dirty = false) {
  return {
    document_session_id: docId,
    workspace_id: "ws-1",
    resource_id: `res-${docId}`,
    original_filename: "Roadmap.md",
    virtual_path: "/Roadmap.md",
    mime_hint: "text/markdown",
    format: "markdown",
    dirty,
    plaintext_bytes: text.length,
    plaintext_sha256: "b".repeat(64),
    modified_at: "2026-12-14T00:00:00Z",
    content: { format: "markdown", text },
    runtime: {
      active_editor_sessions: 1,
      zero_temp_files: true,
      memory_only: true,
      supported_formats: ["txt", "markdown", "docx", "xlsx", "pptx"],
    },
  };
}

function sampleSaveResponse(docId, overrides = {}) {
  return {
    document_session_id: docId,
    workspace_id: "ws-1",
    resource_id: `res-${docId}`,
    previous_opaque_blob_id: "blob-old",
    opaque_blob_id: "blob-new",
    blob_version: "etag-2",
    previous_key_version: 1,
    key_version: 2,
    rotated: true,
    nonce_refreshed: true,
    cipher_suite: "aes-256-gcm",
    document_version: 3,
    plaintext_bytes: 24,
    ciphertext_bytes: 64,
    plaintext_sha256: "c".repeat(64),
    modified_at: "2026-12-14T01:00:00Z",
    revoked_previous_envelopes: 1,
    stored_new_envelopes: 1,
    manifest_revision: 5,
    closed_after_save: false,
    purged_targets: 2,
    key_wrapping_mode: "workspace_wrapped",
    wk_version: 2,
    draft_deleted: true,
    overwrite_branch: "key_rotation",
    ...overrides,
  };
}

function sampleLokOpenResponse(docId, filename = "Budget.xlsx") {
  return {
    document: {
      document_session_id: docId,
      workspace_id: "ws-1",
      resource_id: `res-${docId}`,
      opaque_blob_id: "blob-lok-1",
      key_version: 1,
      document_version: 2,
      original_filename: filename,
      virtual_path: `/${filename}`,
      mime_hint:
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      access_mode: "editable",
      watermark_required: true,
      wk_version: 1,
    },
    format: "xlsx",
    metadata: {
      doc_type: "spreadsheet",
      width_twips: 12000,
      height_twips: 16000,
      parts: [{ index: 0, name: "Sheet1" }],
      active_part: 0,
    },
    initial_events: [],
    watermark_spec: sampleWatermarkSpec(docId),
    runtime_status: {
      available: true,
      mode: "mock",
      sandbox_enforced: true,
    },
  };
}

const CORE_CRYPTO_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i;
const EXTENDED_USER_COPY_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|FIPS 203|KEM|keystore|DPoP|manifest|epoch|envelope|opaque blob|\.vblob|LibreOfficeKit|LOK|IfMatch)\b/i;

function stripJsComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}

// ---------------------------------------------------------------------------
// 1. IPC Wrappers, DTO Parity & Error Classification
// ---------------------------------------------------------------------------

test("[#193] ipc.ts wrappers invoke exact Tauri commands with { request } and isStorageConflictError handles object, JSON string, and wrapped Error", async () => {
  const prevWin = globalThis.window;
  const calls = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (cmd, payload) => {
        calls.push({ cmd, payload });
        return { ok: true };
      },
    },
  };
  try {
    await saveDocumentAsCopy({
      document_session_id: "doc-1",
      expected_session_id: "sess-1",
      device_id: "dev-1",
      markdown_content: "# Copy",
    });
    await reloadDocumentSession({
      document_session_id: "doc-1",
      expected_session_id: "sess-1",
      device_id: "dev-1",
    });
    await forceOverwriteDocumentSession({
      document_session_id: "doc-1",
      confirm_overwrite: true,
      expected_session_id: "sess-1",
      device_id: "dev-1",
      markdown_content: "# Overwrite",
    });

    assert.equal(calls.length, 3);
    assert.equal(calls[0].cmd, "save_document_as_copy");
    assert.deepEqual(calls[0].payload, {
      request: {
        document_session_id: "doc-1",
        expected_session_id: "sess-1",
        device_id: "dev-1",
        markdown_content: "# Copy",
      },
    });
    assert.equal(calls[1].cmd, "reload_document_session");
    assert.deepEqual(calls[1].payload, {
      request: {
        document_session_id: "doc-1",
        expected_session_id: "sess-1",
        device_id: "dev-1",
      },
    });
    assert.equal(calls[2].cmd, "force_overwrite_document_session");
    assert.deepEqual(calls[2].payload, {
      request: {
        document_session_id: "doc-1",
        confirm_overwrite: true,
        expected_session_id: "sess-1",
        device_id: "dev-1",
        markdown_content: "# Overwrite",
      },
    });
  } finally {
    globalThis.window = prevWin;
  }

  // Unified isStorageConflictError across ipc.ts & re-export from editorSaveControls.ts
  assert.equal(isStorageConflictError, reexportedIsStorageConflictError);
  assert.equal(
    isStorageConflictError({ code: "storage_conflict", message: "etag mismatch" }),
    true,
  );
  assert.equal(
    isStorageConflictError(
      JSON.stringify({ code: "storage_conflict", message: "etag mismatch" }),
    ),
    true,
  );
  assert.equal(
    isStorageConflictError(
      new Error(JSON.stringify({ code: "storage_conflict", message: "raced" })),
    ),
    true,
  );
  assert.equal(
    isStorageConflictError({ code: "WKEK_EPOCH_STALE", message: "stale" }),
    false,
  );
  assert.equal(isStorageConflictError("network conflict"), false);
  assert.equal(isStorageConflictError(null), false);

  // Preserved error predicates & friendly jargon-free copy
  const staleErr = { code: "WKEK_EPOCH_STALE", message: "stale epoch", status: 409 };
  const dpopRevokedErr = { code: "DPOP_DEVICE_REVOKED", message: "revoked", status: 401 };
  const draftRevokedErr = { code: "draft_access_revoked", message: "revoked" };
  const conflictErr = { code: "storage_conflict", message: "conflict" };
  assert.equal(isWorkspaceKeysStaleError(staleErr), true);
  assert.equal(isDpopDeviceRevokedError(dpopRevokedErr), true);
  assert.equal(isSessionEndedError(dpopRevokedErr), false);
  assert.equal(isSessionEndedError({ code: "session_locked", message: "locked" }), true);
  assert.equal(isDraftAccessRevokedError(draftRevokedErr), true);

  for (const err of [staleErr, dpopRevokedErr, draftRevokedErr, conflictErr]) {
    const formatted = formatIpcError(err);
    assert.ok(formatted.length > 0);
    assert.doesNotMatch(formatted, EXTENDED_USER_COPY_JARGON_RE);
    assert.equal(formatted.includes("[storage_conflict]"), false);
  }
  assert.equal(formatIpcError(staleErr), WORKSPACE_KEYS_STALE_ERROR_MESSAGE);
  assert.equal(formatIpcError(dpopRevokedErr), DPOP_DEVICE_REVOKED_ERROR_MESSAGE);
});

// ---------------------------------------------------------------------------
// 2. Shared Conflict Resolution Bar & Overwrite Confirmation Modal
// ---------------------------------------------------------------------------

test("[#193] renderStorageConflictBar renders 3 actions, inline Reload Latest confirm/cancel, busy disabling, and admin-only Refresh Workspace Keys CTA", () => {
  const env = createMockDomEnv();
  try {
    const events = [];
    const bar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: false,
      onSaveAsCopy: () => events.push("copy"),
      onToggleReloadConfirm: (open) => events.push(`reload-toggle:${open}`),
      onConfirmReloadLatest: () => events.push("reload-confirm"),
      onRequestOverwrite: () => events.push("overwrite"),
    });

    assert.equal(bar.getAttribute("role"), "alert");
    assert.equal(bar.getAttribute("data-editor-save-conflict"), "true");
    assert.ok(bar.textContent.includes(STORAGE_CONFLICT_BANNER_MESSAGE));
    assert.doesNotMatch(bar.textContent, EXTENDED_USER_COPY_JARGON_RE);

    const copyBtn = bar.querySelector('[data-conflict-action="save-as-copy"]');
    const reloadBtn = bar.querySelector('[data-conflict-action="reload-latest"]');
    const overwriteBtn = bar.querySelector('[data-conflict-action="overwrite"]');
    assert.ok(copyBtn && copyBtn.classList.contains("btn-primary"));
    assert.equal(copyBtn.type, "button");
    assert.equal(copyBtn.textContent, "Save as Copy");
    assert.ok(reloadBtn && reloadBtn.classList.contains("btn-secondary"));
    assert.equal(reloadBtn.getAttribute("aria-expanded"), "false");
    assert.ok(overwriteBtn && overwriteBtn.classList.contains("btn-danger"));
    assert.equal(bar.querySelector('[data-conflict-reload-confirm="true"]'), null);

    copyBtn.click();
    reloadBtn.click();
    overwriteBtn.click();
    assert.deepEqual(events, ["copy", "reload-toggle:true", "overwrite"]);

    // Inline Reload Latest confirmation strip
    const confirmBar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: true,
      onToggleReloadConfirm: (open) => events.push(`reload-toggle:${open}`),
      onConfirmReloadLatest: () => events.push("reload-confirm"),
    });
    const confirmStrip = confirmBar.querySelector(
      '[data-conflict-reload-confirm="true"]',
    );
    assert.ok(confirmStrip, "inline reload confirmation strip must render");
    assert.ok(confirmStrip.textContent.includes(RELOAD_LATEST_CONFIRM_WARNING));
    confirmBar.querySelector('[data-conflict-action="cancel-reload-latest"]').click();
    confirmBar.querySelector('[data-conflict-action="confirm-reload-latest"]').click();
    assert.deepEqual(events.slice(-2), ["reload-toggle:false", "reload-confirm"]);

    // Busy disables all buttons and ignores clicks
    const busyEvents = [];
    const busyBar = renderStorageConflictBar({
      busy: true,
      reloadConfirmOpen: true,
      actionError: WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
      actionErrorRequiresKeyRefresh: true,
      canRefreshWorkspaceKeys: true,
      onSaveAsCopy: () => busyEvents.push("copy"),
      onToggleReloadConfirm: () => busyEvents.push("toggle"),
      onConfirmReloadLatest: () => busyEvents.push("confirm-reload"),
      onRequestOverwrite: () => busyEvents.push("overwrite"),
      onRefreshWorkspaceKeys: () => busyEvents.push("refresh-keys"),
    });
    for (const btn of busyBar.querySelectorAll("button")) {
      assert.equal(btn.disabled, true, `button ${btn.textContent} must be disabled while busy`);
      btn.click();
    }
    assert.deepEqual(busyEvents, []);

    // WKEK_EPOCH_STALE CTA shown for admin, hidden for non-admin
    let refreshed = 0;
    const adminErrBar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: false,
      actionError: WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
      actionErrorRequiresKeyRefresh: true,
      canRefreshWorkspaceKeys: true,
      onRefreshWorkspaceKeys: () => {
        refreshed += 1;
      },
    });
    const refreshBtn = adminErrBar.querySelector(
      '[data-editor-action="refresh-workspace-keys"]',
    );
    assert.ok(refreshBtn, "admin must see Refresh Workspace Keys CTA");
    assert.equal(refreshBtn.textContent, "Refresh Workspace Keys");
    refreshBtn.click();
    assert.equal(refreshed, 1);

    const nonAdminErrBar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: false,
      actionError: WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
      actionErrorRequiresKeyRefresh: true,
      canRefreshWorkspaceKeys: false,
      onRefreshWorkspaceKeys: () => {
        refreshed += 1;
      },
    });
    assert.equal(
      nonAdminErrBar.querySelector('[data-editor-action="refresh-workspace-keys"]'),
      null,
      "non-admin must not see Refresh Workspace Keys CTA",
    );
  } finally {
    env.restore();
  }
});

test("[#193] OverwriteConflictConfirmModalController enforces warning copy, focus trap/restore, Escape/busy guards, WKEK_EPOCH_STALE CTA, and JIT cancel on teardown", async () => {
  const env = createMockDomEnv();
  try {
    const triggerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(triggerBtn);
    triggerBtn.focus();

    let renders = 0;
    const cancelledJitReasons = [];
    const modal = new OverwriteConflictConfirmModalController(
      () => {
        renders += 1;
      },
      {
        cancelJitPrompt: (reason) => cancelledJitReasons.push(reason),
      },
    );

    let confirmedGen = null;
    let cancelled = 0;
    let keyRefreshClicked = 0;
    const gen = modal.open({
      documentSessionId: "doc-ov-1",
      workspaceId: "ws-1",
      filename: "Budget.xlsx",
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        keyRefreshClicked += 1;
      },
      onConfirm: (g) => {
        confirmedGen = g;
      },
      onCancel: () => {
        cancelled += 1;
      },
    });
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.getActiveDocumentSessionId(), "doc-ov-1");
    assert.equal(modal.getActiveWorkspaceId(), "ws-1");

    const backdrop = modal.renderModal();
    env.doc.body.appendChild(backdrop);
    await Promise.resolve();

    const dialog = backdrop.querySelector(".overwrite-conflict-modal");
    assert.equal(dialog.getAttribute("role"), "dialog");
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.ok(backdrop.textContent.includes("Budget.xlsx"));
    assert.ok(backdrop.textContent.includes(OVERWRITE_CONFLICT_MODAL_WARNING));
    assert.doesNotMatch(backdrop.textContent, EXTENDED_USER_COPY_JARGON_RE);

    const cancelBtn = backdrop.querySelector(
      '[data-overwrite-conflict-action="cancel"]',
    );
    const confirmBtn = backdrop.querySelector(
      '[data-overwrite-conflict-action="confirm"]',
    );
    assert.equal(env.doc.activeElement, cancelBtn, "Cancel should receive initial safe focus");

    // Tab focus trap wraps cleanly
    confirmBtn.focus();
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: false });
    assert.equal(env.doc.activeElement, cancelBtn);
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: true });
    assert.equal(env.doc.activeElement, confirmBtn);

    // Busy disables buttons and blocks Escape/backdrop cancel
    modal.setBusy(true, gen);
    const busyBackdrop = modal.renderModal();
    assert.equal(
      busyBackdrop.querySelector('[data-overwrite-conflict-action="confirm"]').disabled,
      true,
    );
    assert.equal(
      busyBackdrop.querySelector('[data-overwrite-conflict-action="confirm"]').textContent,
      "Overwriting…",
    );
    busyBackdrop
      .querySelector(".overwrite-conflict-modal")
      .dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(modal.isOpen(), true, "Escape must not close modal while busy");
    busyBackdrop.dispatchEvent({ type: "click", target: busyBackdrop });
    assert.equal(modal.isOpen(), true, "Backdrop click must not close modal while busy");

    // Stale generation error update is ignored; current generation renders Refresh Workspace Keys CTA
    modal.setBusy(false, gen);
    modal.setError("stale", false, gen - 1);
    assert.equal(
      modal.renderModal().querySelector('[data-overwrite-conflict-error="true"]'),
      null,
    );
    modal.setError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true, gen);
    const errModal = modal.renderModal();
    const refreshCta = errModal.querySelector(
      '[data-editor-action="refresh-workspace-keys"]',
    );
    assert.ok(refreshCta);
    refreshCta.click();
    assert.equal(keyRefreshClicked, 1);

    // Confirm triggers callback with generation
    errModal.querySelector('[data-overwrite-conflict-action="confirm"]').click();
    assert.equal(confirmedGen, gen);

    // Owned JIT prompt is cancelled on forced teardown and focus restores to triggerBtn
    assert.equal(modal.beginJitRequest(gen), true);
    modal.close("lock_session", true);
    assert.equal(modal.isOpen(), false);
    assert.deepEqual(cancelledJitReasons, ["lock_session"]);
    assert.equal(env.doc.activeElement, triggerBtn);
    assert.equal(cancelled, 0);
    assert.ok(renders > 0);

    // Re-open & Escape cancels when idle
    modal.open({
      documentSessionId: "doc-ov-2",
      workspaceId: "ws-1",
      filename: "Plan.md",
      onConfirm: () => {},
      onCancel: () => {
        cancelled += 1;
      },
    });
    const m2 = modal.renderModal();
    m2.querySelector(".overwrite-conflict-modal").dispatchEvent({
      type: "keydown",
      key: "Escape",
    });
    assert.equal(modal.isOpen(), false);
    assert.equal(cancelled, 1);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 3. All 3 Editors: Basic, Markdown Wiki, and Rich Office (LOK)
// ---------------------------------------------------------------------------

test("[#193] Basic Editor (EditorViewportController) wires conflict actions, busy guards, reload (dirty=false), overwrite (dirty=false), and preserves key refresh CTA", async () => {
  const env = createMockDomEnv();
  try {
    const ctrl = new EditorViewportController(new EditorSaveControlsController());
    const docId = "doc-basic-1";
    const dirtyEvents = [];
    const conflictStateEvents = [];
    const actionCalls = [];
    let sessionEndedErr = null;
    let refreshKeysClicks = 0;

    ctrl.setOnDirtyChanged((id, dirty) => dirtyEvents.push({ id, dirty }));
    const openedOk = await ctrl.openRecoveredBuffer(
      {
        document: {
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: `res-${docId}`,
          opaque_blob_id: "blob-1",
          key_version: 1,
          document_version: 1,
          original_filename: "Notes.txt",
          virtual_path: "/Notes.txt",
          mime_hint: "text/plain",
          access_mode: "editable",
          watermark_required: true,
        },
        buffer: sampleTxtBuffer(docId, "Local edit", true),
        watermark_spec: sampleWatermarkSpec(docId),
      },
      () => {},
      { watermarkRequired: true },
    );
    assert.equal(openedOk, true);

    let saveMode = "conflict";
    let card = null;
    const renderBasic = () => {
      card = ctrl.renderCard(false, renderBasic, {
        expectedSessionId: "sess-1",
        canRefreshWorkspaceKeys: () => true,
        onRefreshWorkspaceKeys: () => {
          refreshKeysClicks += 1;
        },
        onConflictStateChanged: (id, inConflict) => {
          conflictStateEvents.push({ id, inConflict });
        },
        onConflictSaveAsCopy: (id) => {
          actionCalls.push(`copy:${id}`);
        },
        onConflictReloadLatest: (id) => {
          actionCalls.push(`reload:${id}`);
        },
        onConflictRequestOverwrite: (id) => {
          actionCalls.push(`overwrite:${id}`);
        },
        onSessionEnded: (err) => {
          sessionEndedErr = err;
        },
        saveIpc: {
          editorIoSaveDocument: async () => {
            if (saveMode === "conflict") {
              throw new Error(
                JSON.stringify({
                  code: "storage_conflict",
                  message: "remote etag changed",
                }),
              );
            }
            if (saveMode === "session_ended") {
              throw { code: "DPOP_DEVICE_REVOKED", message: "revoked" };
            }
            return sampleSaveResponse(docId);
          },
        },
      });
    };

    renderBasic();
    // Trigger conflict via saveDocumentAsync
    const saved = await ctrl.saveDocumentAsync(renderBasic, {
      expectedSessionId: "sess-1",
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        refreshKeysClicks += 1;
      },
      onConflictStateChanged: (id, inConflict) => {
        conflictStateEvents.push({ id, inConflict });
      },
      onConflictSaveAsCopy: (id) => actionCalls.push(`copy:${id}`),
      onConflictReloadLatest: (id) => actionCalls.push(`reload:${id}`),
      onConflictRequestOverwrite: (id) => actionCalls.push(`overwrite:${id}`),
      onSessionEnded: (err) => {
        sessionEndedErr = err;
      },
      saveIpc: {
        editorIoSaveDocument: async () => {
          throw new Error(
            JSON.stringify({ code: "storage_conflict", message: "etag mismatch" }),
          );
        },
      },
    });
    assert.equal(saved, false);
    assert.equal(ctrl.hasConflict(), true);
    assert.deepEqual(conflictStateEvents, [{ id: docId, inConflict: true }]);

    // Conflict bar rendered with all 3 actions
    assert.ok(card.querySelector('[data-editor-save-conflict="true"]'));
    card.querySelector('[data-conflict-action="save-as-copy"]').click();
    card.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(card.querySelector('[data-conflict-reload-confirm="true"]'));
    card.querySelector('[data-conflict-action="confirm-reload-latest"]').click();
    card.querySelector('[data-conflict-action="overwrite"]').click();
    assert.deepEqual(actionCalls, [
      `copy:${docId}`,
      `reload:${docId}`,
      `overwrite:${docId}`,
    ]);

    // WKEK_EPOCH_STALE error inside conflict bar preserves Refresh Workspace Keys CTA via renderSaveControlsIntoHost()
    ctrl.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
    const refreshBtn = card.querySelector(
      '[data-editor-action="refresh-workspace-keys"]',
    );
    assert.ok(refreshBtn, "renderSaveControlsIntoHost must preserve key refresh CTA");
    refreshBtn.click();
    assert.equal(refreshKeysClicks, 1);

    // Busy disables save & conflict buttons
    ctrl.setConflictActionBusy(true);
    assert.equal(ctrl.isBusy(), true);
    assert.equal(card.querySelector('[data-editor-action="save"]').disabled, true);
    assert.equal(
      card.querySelector('[data-conflict-action="save-as-copy"]').disabled,
      true,
    );
    ctrl.setConflictActionBusy(false);
    assert.equal(ctrl.isBusy(), false);

    // Reload Latest resets dirty=false and clears conflict
    const reloaded = ctrl.applyReloadedBuffer(
      sampleTxtBuffer(docId, "Latest server content", false),
      renderBasic,
      { watermarkSpec: sampleWatermarkSpec(docId) },
    );
    assert.equal(reloaded, true);
    assert.equal(ctrl.isDirty(), false);
    assert.equal(ctrl.hasConflict(), false);
    assert.equal(ctrl.getActiveBuffer().content.text, "Latest server content");
    assert.equal(dirtyEvents[dirtyEvents.length - 1].dirty, false);

    // Overwrite success resets dirty=false & clears conflict
    ctrl.setConflictState(OVERWRITE_CONFLICT_RACED_MESSAGE);
    assert.equal(ctrl.hasConflict(), true);
    ctrl.applyOverwriteSuccess(sampleSaveResponse(docId), renderBasic);
    assert.equal(ctrl.isDirty(), false);
    assert.equal(ctrl.hasConflict(), false);

    // DPoP revoked error triggers onSessionEnded
    saveMode = "session_ended";
    card.querySelector('[data-editor-action="save"]').click();
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(isDpopDeviceRevokedError(sessionEndedErr), true);
  } finally {
    env.restore();
  }
});

test("[#193] Markdown Wiki (MarkdownWikiController) flushes pending edit debounce, renders conflict actions, reloads cleanly (dirty=false), and applies overwrite", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-wiki-1";
    const appliedEdits = [];
    const conflictStates = [];
    const conflictClicks = [];
    const dirtyEvents = [];
    let refreshKeysClicks = 0;

    const wiki = new MarkdownWikiController({
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        refreshKeysClicks += 1;
      },
      onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
      onConflictStateChanged: (id, inConflict) =>
        conflictStates.push({ id, inConflict }),
      onConflictSaveAsCopy: (id) => conflictClicks.push(`copy:${id}`),
      onConflictReloadLatest: (id) => conflictClicks.push(`reload:${id}`),
      onConflictRequestOverwrite: (id) => conflictClicks.push(`overwrite:${id}`),
      ipc: {
        editorApplyEdit: async (req) => {
          appliedEdits.push(req);
          return sampleWikiBuffer(docId, req.operation.text, true);
        },
        editorIoSaveDocument: async () => {
          throw { code: "storage_conflict", message: "wiki conflict" };
        },
      },
    });

    const loaded = wiki.applyReloadedBuffer(sampleWikiBuffer(docId, "# v1", false), {
      watermarkSpec: sampleWatermarkSpec(docId),
      expectedSessionId: "sess-1",
    });
    assert.equal(loaded, true);
    assert.equal(wiki.isDocumentDirty(), false);

    // Simulate user edit inside 180ms debounce window
    const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");
    textarea.value = "# v1\n\nUnsaved local paragraph";
    textarea.dispatchEvent({ type: "input" });
    assert.equal(wiki.isDocumentDirty(), true);
    assert.equal(wiki.getDraftText(), "# v1\n\nUnsaved local paragraph");

    // Explicit flushPendingEdit syncs debounced edits to Rust immediately
    await wiki.flushPendingEdit();
    assert.equal(appliedEdits.length, 1);
    assert.equal(appliedEdits[0].operation.text, "# v1\n\nUnsaved local paragraph");

    // Save hits storage_conflict -> shared conflict bar renders
    const ok = await wiki.saveDocumentAsync(false);
    assert.equal(ok, false);
    assert.equal(wiki.hasConflict(), true);
    assert.deepEqual(conflictStates, [{ id: docId, inConflict: true }]);

    const root = wiki.getElement();
    root.querySelector('[data-conflict-action="save-as-copy"]').click();
    root.querySelector('[data-conflict-action="reload-latest"]').click();
    root.querySelector('[data-conflict-action="confirm-reload-latest"]').click();
    root.querySelector('[data-conflict-action="overwrite"]').click();
    assert.deepEqual(conflictClicks, [
      `copy:${docId}`,
      `reload:${docId}`,
      `overwrite:${docId}`,
    ]);

    // WKEK_EPOCH_STALE CTA works in Wiki conflict bar
    wiki.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
    root.querySelector('[data-editor-action="refresh-workspace-keys"]').click();
    assert.equal(refreshKeysClicks, 1);

    // Busy guard disables buttons
    wiki.setConflictActionBusy(true);
    assert.equal(wiki.isBusy(), true);
    assert.equal(
      root.querySelector('[data-conflict-action="overwrite"]').disabled,
      true,
    );
    wiki.setConflictActionBusy(false);

    // Reload Latest clears dirty + conflict + updates draftText
    const reloaded = wiki.applyReloadedBuffer(
      sampleWikiBuffer(docId, "# v2 from Bob", false),
      { watermarkSpec: sampleWatermarkSpec(docId), expectedSessionId: "sess-1" },
    );
    assert.equal(reloaded, true);
    assert.equal(wiki.isDocumentDirty(), false);
    assert.equal(wiki.hasConflict(), false);
    assert.equal(wiki.getDraftText(), "# v2 from Bob");
    assert.equal(textarea.value, "# v2 from Bob");

    // Overwrite success clears dirty + conflict
    textarea.value = "# v3 overwrite";
    textarea.dispatchEvent({ type: "input" });
    wiki.setConflictState(OVERWRITE_CONFLICT_RACED_MESSAGE);
    wiki.applyOverwriteSuccess(sampleSaveResponse(docId));
    assert.equal(wiki.isDocumentDirty(), false);
    assert.equal(wiki.hasConflict(), false);
    assert.equal(dirtyEvents[dirtyEvents.length - 1].dirty, false);
  } finally {
    env.restore();
  }
});

test("[#193] Rich Office LOK (LokEditorController) uses isStorageConflictError, renders shared conflict bar, guards busy, reloads (dirty=false), and applies overwrite", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-lok-1";
    const conflictStates = [];
    const actions = [];
    const errors = [];
    const dirtyEvents = [];
    let sessionEndedErr = null;
    let keyRefreshWorkspace = null;
    let saveErrorMode = "false_conflict_string";

    const lok = new LokEditorController({
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: (wsId) => {
        keyRefreshWorkspace = wsId;
      },
      onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
      onConflictStateChanged: (id, inConflict) =>
        conflictStates.push({ id, inConflict }),
      onConflictSaveAsCopy: (id) => actions.push(`copy:${id}`),
      onConflictReloadLatest: (id) => actions.push(`reload:${id}`),
      onConflictRequestOverwrite: (id) => actions.push(`overwrite:${id}`),
      onError: (msg) => errors.push(msg),
      onSessionEnded: (err) => {
        sessionEndedErr = err;
      },
      ipc: {
        lokRenderTile: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        lokRenderPartPreview: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        listenInvalidateTiles: async () => () => {},
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async () => () => {},
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
        lokSaveDocument: async () => {
          if (saveErrorMode === "false_conflict_string") {
            throw { code: "transport_error", message: "transient conflict retry" };
          }
          if (saveErrorMode === "real_storage_conflict") {
            throw new Error(
              JSON.stringify({ code: "storage_conflict", message: "etag mismatch" }),
            );
          }
          if (saveErrorMode === "session_ended") {
            throw { code: "session_locked", message: "locked" };
          }
          return sampleSaveResponse(docId);
        },
        lokCloseDocument: async () => ({
          document_session_id: docId,
          editor_session_closed: true,
          io_channel_closed: true,
          document_session_closed: true,
          purged_targets: 1,
          remaining_io_channels: 0,
        }),
      },
    });

    const opened = await lok.openOpenedDocument(
      sampleLokOpenResponse(docId),
      "sess-1",
      { initialDirty: true },
    );
    assert.equal(opened, true);
    assert.equal(lok.isDocumentDirty(), true);

    // Non-conflict error containing the word "conflict" must NOT falsely trigger conflict bar
    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(lok.hasConflict(), false);
    assert.equal(errors.length, 1);

    // Real storage_conflict (JSON-stringified Error) triggers shared conflict bar
    saveErrorMode = "real_storage_conflict";
    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(lok.hasConflict(), true);
    assert.deepEqual(conflictStates, [{ id: docId, inConflict: true }]);

    const card = lok.getElement();
    assert.ok(card.querySelector('[data-editor-save-conflict="true"]'));
    card.querySelector('[data-conflict-action="save-as-copy"]').click();
    card.querySelector('[data-conflict-action="reload-latest"]').click();
    card.querySelector('[data-conflict-action="confirm-reload-latest"]').click();
    card.querySelector('[data-conflict-action="overwrite"]').click();
    assert.deepEqual(actions, [
      `copy:${docId}`,
      `reload:${docId}`,
      `overwrite:${docId}`,
    ]);

    // WKEK_EPOCH_STALE CTA in LOK conflict bar
    lok.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
    card.querySelector('[data-editor-action="refresh-workspace-keys"]').click();
    assert.equal(keyRefreshWorkspace, "ws-1");

    // Busy disables save & conflict buttons and blocks triggerSave/saveDocumentAsync
    lok.setConflictActionBusy(true);
    assert.equal(lok.isBusy(), true);
    assert.equal(lok.triggerSave(false), false);
    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(card.querySelector('[data-lok-save-btn="true"]').disabled, true);
    assert.equal(
      card.querySelector('[data-conflict-action="overwrite"]').disabled,
      true,
    );
    lok.setConflictActionBusy(false);
    assert.equal(lok.isBusy(), false);

    // Reload Latest resets dirty=false and clears conflict banner
    const reloaded = await lok.applyReloadedDocument(
      sampleLokOpenResponse(docId, "Budget.xlsx"),
      "sess-1",
    );
    assert.equal(reloaded, true);
    assert.equal(lok.isDocumentDirty(), false);
    assert.equal(lok.hasConflict(), false);
    assert.equal(dirtyEvents[dirtyEvents.length - 1].dirty, false);

    // Overwrite success resets dirty=false & clears conflict
    lok.setConflictState(OVERWRITE_CONFLICT_RACED_MESSAGE);
    lok.applyOverwriteSuccess(sampleSaveResponse(docId));
    assert.equal(lok.isDocumentDirty(), false);
    assert.equal(lok.hasConflict(), false);

    // Session ended error triggers onSessionEnded
    saveErrorMode = "session_ended";
    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(isSessionEndedError(sessionEndedErr), true);

    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 4. DraftAutosaveManager Conflict Pause / Suppress / Resume Coordination
// ---------------------------------------------------------------------------

test("[#193] DraftAutosaveManager pauses and suppresses autosave during conflict while preserving hasLocalDraft, resumes if still dirty, and clears on reload/overwrite", async () => {
  const timers = createVirtualTimers();
  const savedDraftCalls = [];
  const statusUpdates = [];
  let sessionEndedCount = 0;
  let dirty = true;
  let draftError = null;

  const manager = new DraftAutosaveManager({
    saveDocumentDraft: async (req) => {
      savedDraftCalls.push(req);
      if (draftError) throw draftError;
      return {
        draft_id: "draft-1",
        workspace_id: "ws-1",
        resource_id: "res-1",
        editor_kind: req.editor_kind ?? "Basic",
        updated_at: "2026-12-14T01:00:00Z",
        ciphertext_bytes: 128,
        kem_algorithm: "ML-KEM-768+X25519",
        saved: true,
        skipped_unchanged: false,
      };
    },
    getSession: () => ({
      status: "authenticated",
      session_id: "sess-1",
      vault_unlocked: true,
      totp_verified: true,
      step_up_valid: true,
      open_document_sessions: [],
    }),
    isDisplayProtectionBlocked: () => false,
    isTabOpen: () => true,
    onStatusChanged: (docId, snap) => statusUpdates.push({ docId, ...snap }),
    onSessionEnded: () => {
      sessionEndedCount += 1;
    },
    debounceMs: 100,
    maxIntervalMs: 300,
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  manager.registerDocument(
    {
      documentSessionId: "doc-1",
      workspaceId: "ws-1",
      resourceId: "res-1",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => dirty,
      isBusy: () => false,
    },
    { initialHasLocalDraft: true },
  );

  // Schedule edit -> pause for conflict BEFORE debounce fires
  manager.notifyContentEdited("doc-1");
  assert.ok(timers.pendingCount() > 0);
  manager.setConflictPaused("doc-1", true);
  assert.equal(manager.isConflictPaused("doc-1"), true);
  assert.equal(timers.pendingCount(), 0, "conflict pause must cancel pending timers");
  assert.equal(
    manager.hasLocalDraft("doc-1"),
    true,
    "conflict pause must preserve hasLocalDraft for crash recovery",
  );

  // Further edits & manual flushes are suppressed while conflict-paused
  manager.notifyContentEdited("doc-1");
  assert.equal(timers.pendingCount(), 0);
  assert.equal(await manager.flushDocumentNow("doc-1"), false);
  await timers.advanceBy(1000);
  assert.equal(savedDraftCalls.length, 0);

  // Unpausing while still dirty (e.g., after Save as Copy on original tab) quietly re-arms
  manager.setConflictPaused("doc-1", false);
  assert.equal(manager.isConflictPaused("doc-1"), false);
  assert.ok(timers.pendingCount() > 0);
  await timers.advanceBy(150);
  assert.equal(savedDraftCalls.length, 1);

  // Reload Latest / Overwrite calls markCleanAndClear({ clearLocalDraftFlag: true })
  dirty = false;
  manager.setConflictPaused("doc-1", true);
  manager.markCleanAndClear("doc-1", { clearLocalDraftFlag: true });
  assert.equal(manager.isConflictPaused("doc-1"), false);
  assert.equal(manager.hasLocalDraft("doc-1"), false);
  assert.equal(statusUpdates[statusUpdates.length - 1].status, "idle");

  // DPoP revocation tears down autosave cleanly
  dirty = true;
  draftError = { code: "DPOP_DEVICE_REVOKED", message: "revoked" };
  assert.equal(await manager.flushDocumentNow("doc-1"), false);
  assert.equal(sessionEndedCount, 1);
  assert.equal(timers.pendingCount(), 0);
});

// ---------------------------------------------------------------------------
// 5. Static Audit: main.ts Wiring, 19 Modal Sites, Pinned Session ID, CSP, CSS & Copy
// ---------------------------------------------------------------------------

test("[#193] Static audit: main.ts pins expectedSessionId, wires all 19 modal/teardown sites, enforces strict CSP/CSS/print/copy invariants, and retains all 20 tests in package.json", () => {
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  const conflictTs = fs.readFileSync(
    path.join(UI_SRC_DIR, "conflictResolution.ts"),
    "utf8",
  );
  const conflictCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "conflictResolution.css"),
    "utf8",
  );
  const lokCss = fs.readFileSync(path.join(UI_SRC_DIR, "lokEditor.css"), "utf8");

  // 1. Pinned expectedSessionId (never live state.session?.session_id) & correct JIT auth policies
  const copyFn = mainSrc.slice(
    mainSrc.indexOf("async function handleConflictSaveAsCopy("),
    mainSrc.indexOf("async function handleConflictReloadLatest("),
  );
  const reloadFn = mainSrc.slice(
    mainSrc.indexOf("async function handleConflictReloadLatest("),
    mainSrc.indexOf("function handleConflictRequestOverwrite("),
  );
  const overwriteFn = mainSrc.slice(
    mainSrc.indexOf("async function executeForceOverwrite("),
    mainSrc.indexOf("async function handleRecoverDraftFromHub("),
  );

  for (const [name, body] of [
    ["handleConflictSaveAsCopy", copyFn],
    ["handleConflictReloadLatest", reloadFn],
    ["executeForceOverwrite", overwriteFn],
  ]) {
    assert.ok(
      body.includes("const expectedSessionId = sess.session_id;"),
      `${name} must snapshot expectedSessionId before runWithJitAuth`,
    );
    assert.ok(
      body.includes("expected_session_id: expectedSessionId"),
      `${name} must pass pinned expected_session_id`,
    );
    assert.equal(
      body.includes("expected_session_id: state.session?.session_id"),
      false,
      `${name} must NOT pass live state.session?.session_id`,
    );
    assert.ok(
      body.includes("isSessionEndedError(err) || isDpopDeviceRevokedError(err)"),
      `${name} must handle session-ended & DPoP device revocation teardown`,
    );
  }
  assert.ok(copyFn.includes("requiresVault: true"));
  assert.ok(copyFn.includes("requiresStepUp: true"));
  assert.ok(copyFn.includes("inFlightDraftRestores.has(docId)"));
  assert.ok(copyFn.includes("inFlightDraftDiscards.has(docId)"));
  assert.ok(copyFn.includes("shouldAttachMarkdownContent("));
  assert.ok(copyFn.includes("catch (postCopyErr)"));
  assert.ok(reloadFn.includes("requiresVault: true"));
  assert.ok(reloadFn.includes("inFlightDraftRestores.has(docId)"));
  assert.ok(reloadFn.includes("inFlightDraftDiscards.has(docId)"));
  assert.ok(reloadFn.includes("classifyReloadSessionResponse(entry.kind, resp)"));
  assert.ok(reloadFn.includes("registerAutosaveForTab(reloadedDoc, entry, false, resp.editor_kind)"));
  assert.ok(reloadFn.includes("if (resp.draft_deleted)"));
  assert.ok(reloadFn.includes('showToast(reloadErrMsg, "error")'));
  assert.ok(overwriteFn.includes("requiresVault: true"));
  assert.ok(overwriteFn.includes("requiresStepUp: true"));
  assert.ok(overwriteFn.includes("confirm_overwrite: true"));
  assert.ok(overwriteFn.includes("isStorageConflictError(err)"));
  assert.ok(overwriteFn.includes("inFlightDraftRestores.has(docId)"));
  assert.ok(overwriteFn.includes("inFlightDraftDiscards.has(docId)"));
  assert.ok(overwriteFn.includes("if (!jitTracked)"));
  assert.ok(overwriteFn.includes("overwriteConflictModal.endJitRequest(modalGen)"));
  assert.ok(overwriteFn.includes("shouldAttachMarkdownContent("));
  assert.equal(
    overwriteFn.includes("draftAutosave.setConflictPaused(docId, false);"),
    false,
    "executeForceOverwrite must not redundantly unpause draftAutosave before applyOverwriteSuccess",
  );
  const reqOverwriteFn = mainSrc.slice(
    mainSrc.indexOf("function handleConflictRequestOverwrite("),
    mainSrc.indexOf("async function executeForceOverwrite("),
  );
  assert.ok(reqOverwriteFn.includes("inFlightDraftRestores.has(docId)"));
  assert.ok(reqOverwriteFn.includes("inFlightDraftDiscards.has(docId)"));
  assert.ok(reqOverwriteFn.includes("entry.controller.isBusy()"));

  // 2. All 19 overwriteConflictModal mutual-exclusion, render, Escape, shortcut, and teardown sites
  assert.ok(mainSrc.includes('import "./conflictResolution.css";'));
  assert.ok(mainSrc.includes("new OverwriteConflictConfirmModalController("));

  const requiredMainSites = [
    ["Site 1: handleRestoreTabDraftClick", 'overwriteConflictModal.close("draft_conflict_modal", false);'],
    ["Site 2: finalizeApprovedWindowClose", 'overwriteConflictModal.close("window_close", false);'],
    ["Site 3: openShareDocumentModal", 'overwriteConflictModal.close("share_modal", false);'],
    ["Site 4: openMoveItemModal", 'overwriteConflictModal.close("move_modal", false);'],
    ["Site 5: openWorkspaceKeyRefreshModal", 'overwriteConflictModal.close("key_refresh_modal", false);'],
    ["Site 6: openContextualModal", 'overwriteConflictModal.close("contextual_modal", false);'],
    ["Site 7: purgeAllTabsAndExitFocusMode", "overwriteConflictModal.close(reason, false);"],
    ["Site 8: displayProtectionUiDeps.setDisplayProtection", 'overwriteConflictModal.close("display_protection_blocked", false);'],
    ["Site 9: displayProtectionUiDeps.clearOpenDocumentSessions", 'overwriteConflictModal.close("display_protection_failed", false);'],
    ["Site 10: cleanupClosedTabLocally", 'overwriteConflictModal.close("tab_closed", false);'],
    ["Site 11: handleWorkspacePurge", "overwriteConflictModal.close(`workspace_purge:${reason}`, false);"],
    ["Site 12a: refreshSnapshot inactive", 'overwriteConflictModal.close("session_inactive", false);'],
    ["Site 12b: refreshSnapshot changed", 'overwriteConflictModal.close("session_changed", false);'],
    ["Site 13: openSettingsModal", 'overwriteConflictModal.close("settings_modal", false);'],
    ["Site 14: handleReauthenticate", 'overwriteConflictModal.close("reauthenticate", false);'],
    ["Site 15: handleSelfDeviceRevoked", 'overwriteConflictModal.close("self_device_revoked", false);'],
    ["Site 16: populateModalHost", "overwriteConflictModal.renderModal()"],
    ["Site 17a: handleLogin", 'overwriteConflictModal.close("login", false);'],
    ["Site 17b: handleLock", 'overwriteConflictModal.close("lock_session", false);'],
    ["Site 17c: handleLogout", 'overwriteConflictModal.close("logout", false);'],
    ["Site 18: closeDocumentTabsForDeletedPaths", 'overwriteConflictModal.close("item_deleted", false);'],
    ["Site 19a: handleSessionLockedEvent", "overwriteConflictModal.close(`session_locked:${evt.reason}`, false);"],
    ["Site 19b: handleSessionPurgedEvent", "overwriteConflictModal.close(`session_purged:${evt.reason}`, false);"],
  ];
  for (const [label, token] of requiredMainSites) {
    assert.ok(mainSrc.includes(token), `Missing ${label}: ${token}`);
  }

  // populateModalHost mounts overwriteConflictModal STRICTLY AFTER jitAuth.renderActiveModal()
  const popStart = mainSrc.indexOf("function populateModalHost(");
  const popEnd = mainSrc.indexOf("function render(): void");
  const popBody = mainSrc.slice(popStart, popEnd);
  assert.ok(
    popBody.indexOf("jitAuth.renderActiveModal()") <
      popBody.indexOf("overwriteConflictModal.renderModal()"),
    "overwriteConflictModal must render strictly AFTER jitAuth.renderActiveModal()",
  );

  // Escape & shortcut guards include overwriteConflictModal.isOpen()
  const escBody = mainSrc.slice(
    mainSrc.indexOf("function handleGlobalEscapeKey("),
    mainSrc.indexOf("function attachGlobalHubListeners("),
  );
  assert.ok(escBody.includes("overwriteConflictModal.isOpen()"));
  assert.ok(escBody.includes("overwriteConflictModal.isBusy()"));
  assert.ok(escBody.includes("overwriteConflictModal.cancel(true)"));

  const listenersBody = mainSrc.slice(
    mainSrc.indexOf("function attachGlobalHubListeners("),
    mainSrc.indexOf("function handleSessionLockedEvent("),
  );
  const isOpenMatches =
    listenersBody.match(/overwriteConflictModal\.isOpen\(\)/g) ?? [];
  assert.ok(
    isOpenMatches.length >= 2,
    "Both modalOpen and shouldTriggerHubSearchShortcut must check overwriteConflictModal.isOpen()",
  );

  // 3. CSP, no-.css-import, no-Date.now, and jargon-free audit on conflictResolution.ts
  const conflictCode = stripJsComments(conflictTs);
  assert.equal(/\.css["']/.test(conflictCode), false, "zero .css imports in conflictResolution.ts");
  assert.equal(
    /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|localStorage|sessionStorage|indexedDB)\b/.test(
      conflictCode,
    ),
    false,
  );
  assert.equal(
    /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/.test(
      conflictCode,
    ),
    false,
  );
  assert.equal(/\b(eval|Function)\s*\(|\bfetch\s*\(|Date\.now\s*\(/.test(conflictCode), false);
  assert.doesNotMatch(conflictCode, CORE_CRYPTO_JARGON_RE);
  assert.doesNotMatch(conflictTs, /Veil Office Suite|not yet enabled|coming soon/i);

  // 4. CSS semantic tokens only + @media print suppression
  const conflictCssClean = conflictCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.equal(/#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(/.test(conflictCssClean), false);
  assert.match(
    conflictCssClean,
    /@media\s+print[\s\S]*\.conflict-resolution-bar[\s\S]*\.overwrite-conflict-modal[\s\S]*display:\s*none\s*!important[\s\S]*visibility:\s*hidden\s*!important/,
  );
  const lokCssClean = lokCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.match(
    lokCssClean,
    /@media\s+print[\s\S]*\.lok-conflict-banner[\s\S]*display:\s*none\s*!important/,
  );

  // 5. package.json test script retains all 19 prior tests + tests/conflictResolution.test.mjs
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
  ]) {
    assert.ok(
      testScript.includes(requiredTest),
      `package.json test script must retain ${requiredTest}`,
    );
  }
});

// ---------------------------------------------------------------------------
// 6. Iteration 2 Regression Tests (All 8 Consolidated Findings)
// ---------------------------------------------------------------------------

test("[#193] Regression 1: .txt <-> .md reload editor_kind alignment, getActiveBufferFormat(), markdown_content gating, autosave re-registration, and RichOffice mismatch rejection", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-fmt-1";
    const txtBuf = sampleTxtBuffer(docId, "Plain text", false);
    const mdBuf = sampleWikiBuffer(docId, "# Renamed Markdown", false);
    const lokResp = sampleLokOpenResponse(docId, "Budget.xlsx");

    // Reload classification across all 3 tab kinds & editor_kind combinations
    assert.deepEqual(
      classifyReloadSessionResponse("editor", {
        editor_kind: "MarkdownWiki",
        editor_buffer: mdBuf,
        lok_session: undefined,
      }),
      { kind: "apply_buffer", effectiveEditorKind: "MarkdownWiki" },
    );
    assert.deepEqual(
      classifyReloadSessionResponse("wiki", {
        editor_kind: "Basic",
        editor_buffer: txtBuf,
        lok_session: undefined,
      }),
      { kind: "apply_buffer", effectiveEditorKind: "Basic" },
    );
    assert.deepEqual(
      classifyReloadSessionResponse("lok", {
        editor_kind: "RichOffice",
        editor_buffer: undefined,
        lok_session: lokResp,
      }),
      { kind: "apply_lok" },
    );
    // RichOffice <-> text mismatches fail safely even if unexpected payload fields are present
    assert.deepEqual(
      classifyReloadSessionResponse("lok", {
        editor_kind: "Basic",
        editor_buffer: txtBuf,
        lok_session: lokResp,
      }),
      { kind: "format_mismatch" },
    );
    assert.deepEqual(
      classifyReloadSessionResponse("editor", {
        editor_kind: "RichOffice",
        editor_buffer: txtBuf,
        lok_session: lokResp,
      }),
      { kind: "format_mismatch" },
    );
    assert.deepEqual(
      classifyReloadSessionResponse("wiki", {
        editor_kind: "RichOffice",
        editor_buffer: mdBuf,
        lok_session: lokResp,
      }),
      { kind: "format_mismatch" },
    );

    // Autosave editorKind & markdown_content gating for .txt -> .md and .md -> .txt
    assert.deepEqual(resolveAutosaveEditorKind("editor", "MarkdownWiki"), {
      editorKind: "MarkdownWiki",
      includeMarkdownContent: false,
    });
    assert.deepEqual(resolveAutosaveEditorKind("wiki", "Basic"), {
      editorKind: "Basic",
      includeMarkdownContent: false,
    });
    assert.deepEqual(resolveAutosaveEditorKind("wiki", "MarkdownWiki"), {
      editorKind: "MarkdownWiki",
      includeMarkdownContent: true,
    });

    // MarkdownWikiController.getActiveBufferFormat() updates across .md -> .txt reload
    const wiki = new MarkdownWikiController({});
    assert.equal(wiki.getActiveBufferFormat(), null);
    assert.equal(
      shouldAttachMarkdownContent("wiki", wiki.getActiveBufferFormat()),
      false,
    );

    assert.equal(
      wiki.applyReloadedBuffer(mdBuf, {
        watermarkSpec: sampleWatermarkSpec(docId),
        expectedSessionId: "sess-1",
      }),
      true,
    );
    assert.equal(wiki.getActiveBufferFormat(), "markdown");
    assert.equal(
      shouldAttachMarkdownContent("wiki", wiki.getActiveBufferFormat()),
      true,
    );

    assert.equal(
      wiki.applyReloadedBuffer(txtBuf, {
        watermarkSpec: sampleWatermarkSpec(docId),
        expectedSessionId: "sess-1",
      }),
      true,
    );
    assert.equal(wiki.getActiveBufferFormat(), "txt");
    assert.equal(
      shouldAttachMarkdownContent("wiki", wiki.getActiveBufferFormat()),
      false,
    );
    assert.equal(shouldAttachMarkdownContent("editor", "markdown"), false);
    assert.equal(shouldAttachMarkdownContent("lok", "markdown"), false);

    // DraftAutosaveManager re-registration sends the updated editor_kind and omits markdown_content after .md -> .txt or .txt -> .md
    const draftCalls = [];
    const timers = createVirtualTimers();
    const manager = new DraftAutosaveManager({
      saveDocumentDraft: async (req) => {
        draftCalls.push(req);
        return {
          draft_id: "draft-fmt",
          workspace_id: "ws-1",
          resource_id: `res-${docId}`,
          editor_kind: req.editor_kind ?? "Basic",
          updated_at: "2026-12-14T02:00:00Z",
          ciphertext_bytes: 64,
          kem_algorithm: "ML-KEM-768+X25519",
          saved: true,
          skipped_unchanged: false,
        };
      },
      getSession: () => ({
        status: "authenticated",
        session_id: "sess-1",
        vault_unlocked: true,
        totp_verified: true,
        step_up_valid: true,
        open_document_sessions: [],
      }),
      isDisplayProtectionBlocked: () => false,
      isTabOpen: () => true,
      onStatusChanged: () => {},
      onSessionEnded: () => {},
      debounceMs: 50,
      maxIntervalMs: 150,
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });

    // Simulate .md -> .txt reload on a wiki tab
    const mdToTxtCfg = resolveAutosaveEditorKind("wiki", "Basic");
    manager.registerDocument({
      documentSessionId: docId,
      workspaceId: "ws-1",
      resourceId: `res-${docId}`,
      editorKind: mdToTxtCfg.editorKind,
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
      ...(mdToTxtCfg.includeMarkdownContent
        ? { getMarkdownContent: () => wiki.getDraftText() }
        : {}),
    });
    assert.equal(await manager.flushDocumentNow(docId), true);
    assert.equal(draftCalls[0].editor_kind, "Basic");
    assert.equal("markdown_content" in draftCalls[0], false);

    // Simulate .txt -> .md reload on a basic editor tab
    const txtToMdCfg = resolveAutosaveEditorKind("editor", "MarkdownWiki");
    manager.registerDocument({
      documentSessionId: docId,
      workspaceId: "ws-1",
      resourceId: `res-${docId}`,
      editorKind: txtToMdCfg.editorKind,
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
      ...(txtToMdCfg.includeMarkdownContent
        ? { getMarkdownContent: () => "# never attached for basic" }
        : {}),
    });
    assert.equal(await manager.flushDocumentNow(docId), true);
    assert.equal(draftCalls[1].editor_kind, "MarkdownWiki");
    assert.equal("markdown_content" in draftCalls[1], false);
  } finally {
    env.restore();
  }
});

test("[#193] Regression 2: OverwriteConflictConfirmModalController guards endJitRequest(gen) against stale generations and cancels prior JIT on reopen", () => {
  const env = createMockDomEnv();
  try {
    const cancelledReasons = [];
    const modal = new OverwriteConflictConfirmModalController(() => {}, {
      cancelJitPrompt: (reason) => cancelledReasons.push(reason),
    });

    // gen1 opens, begins JIT, closes due to key_refresh_modal
    const gen1 = modal.open({
      documentSessionId: "doc-1",
      workspaceId: "ws-1",
      filename: "A.docx",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.equal(modal.beginJitRequest(gen1), true);
    modal.close("key_refresh_modal", false);
    assert.deepEqual(cancelledReasons, ["key_refresh_modal"]);

    // gen2 opens and begins JIT; stale gen1 endJitRequest(gen1) MUST NOT decrement gen2's counter
    const gen2 = modal.open({
      documentSessionId: "doc-2",
      workspaceId: "ws-1",
      filename: "B.docx",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.equal(modal.beginJitRequest(gen2), true);
    modal.endJitRequest(gen1);
    modal.close("lock_session", false);
    assert.deepEqual(
      cancelledReasons,
      ["key_refresh_modal", "lock_session"],
      "stale gen1 endJitRequest must not prevent gen2 JIT cancellation on lock_session",
    );

    // Calling open() while already open with an owned JIT prompt cancels the prior prompt
    const gen3 = modal.open({
      documentSessionId: "doc-3",
      workspaceId: "ws-1",
      filename: "C.docx",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.equal(modal.beginJitRequest(gen3), true);
    const gen4 = modal.open({
      documentSessionId: "doc-4",
      workspaceId: "ws-1",
      filename: "D.docx",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.notEqual(gen4, gen3);
    assert.deepEqual(cancelledReasons, [
      "key_refresh_modal",
      "lock_session",
      "modal_reopened",
    ]);

    // Ending JIT with matching gen4 before close("overwrite_completed") must NOT fire cancelJitPrompt
    assert.equal(modal.beginJitRequest(gen4), true);
    modal.endJitRequest(gen4);
    modal.close("overwrite_completed", false);
    assert.deepEqual(cancelledReasons, [
      "key_refresh_modal",
      "lock_session",
      "modal_reopened",
    ]);
  } finally {
    env.restore();
  }
});

test("[#193] Regression 3: DraftAutosaveManager.setConflictPaused(docId, true) clears in-flight saving status pill", async () => {
  const timers = createVirtualTimers();
  const statusEvents = [];
  let resolveDraftSave = null;

  const manager = new DraftAutosaveManager({
    saveDocumentDraft: () =>
      new Promise((resolve) => {
        resolveDraftSave = resolve;
      }),
    getSession: () => ({
      status: "authenticated",
      session_id: "sess-1",
      vault_unlocked: true,
      totp_verified: true,
      step_up_valid: true,
      open_document_sessions: [],
    }),
    isDisplayProtectionBlocked: () => false,
    isTabOpen: () => true,
    onStatusChanged: (docId, snap) => statusEvents.push({ docId, ...snap }),
    onSessionEnded: () => {},
    debounceMs: 100,
    maxIntervalMs: 300,
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  // Case A: hasLocalDraft = true -> clears "saving" to "saved"
  manager.registerDocument(
    {
      documentSessionId: "doc-in-flight-a",
      workspaceId: "ws-1",
      resourceId: "res-a",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
    },
    { initialHasLocalDraft: true },
  );

  const flushA = manager.flushDocumentNow("doc-in-flight-a");
  assert.equal(manager.getStatus("doc-in-flight-a")?.status, "saving");

  manager.setConflictPaused("doc-in-flight-a", true);
  assert.equal(manager.getStatus("doc-in-flight-a")?.status, "saved");
  assert.equal(statusEvents[statusEvents.length - 1].status, "saved");

  resolveDraftSave({
    draft_id: "d-a",
    workspace_id: "ws-1",
    resource_id: "res-a",
    editor_kind: "Basic",
    updated_at: "2026-12-14T02:00:00Z",
    ciphertext_bytes: 64,
    kem_algorithm: "ML-KEM-768+X25519",
    saved: true,
    skipped_unchanged: false,
  });
  await flushA;
  assert.equal(manager.getStatus("doc-in-flight-a")?.status, "saved");
  assert.equal(timers.pendingCount(), 0);

  // Case B: hasLocalDraft = false -> clears "saving" to "idle"
  manager.registerDocument(
    {
      documentSessionId: "doc-in-flight-b",
      workspaceId: "ws-1",
      resourceId: "res-b",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
    },
    { initialHasLocalDraft: false },
  );

  const flushB = manager.flushDocumentNow("doc-in-flight-b");
  assert.equal(manager.getStatus("doc-in-flight-b")?.status, "saving");
  manager.setConflictPaused("doc-in-flight-b", true);
  assert.equal(manager.getStatus("doc-in-flight-b")?.status, "idle");
  assert.equal(statusEvents[statusEvents.length - 1].status, "idle");

  resolveDraftSave({
    draft_id: "d-b",
    workspace_id: "ws-1",
    resource_id: "res-b",
    editor_kind: "Basic",
    updated_at: "2026-12-14T02:00:00Z",
    ciphertext_bytes: 64,
    kem_algorithm: "ML-KEM-768+X25519",
    saved: true,
    skipped_unchanged: false,
  });
  await flushB;
  assert.equal(manager.getStatus("doc-in-flight-b")?.status, "idle");
});

test("[#193] Regression 4: LokEditorController real applyReloadedDocument() failure recovery vs strict fail-closed watermark gate, and Save guard while openingBusy", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-lok-reg4";
    let saveCalls = 0;
    let reloadConfirmClicks = 0;
    const purgedReasons = [];
    const tileResolvers = [];
    let deferTile = false;
    let failListenInvalidateTiles = false;

    const lok = new LokEditorController({
      onViewportPurged: (reason) => {
        purgedReasons.push(reason);
      },
      onConflictReloadLatest: () => {
        reloadConfirmClicks += 1;
      },
      ipc: {
        lokRenderTile: async (req) => {
          if (deferTile) {
            await new Promise((resolve) => {
              tileResolvers.push(resolve);
            });
          }
          return {
            width_px: req.pixel_width || 64,
            height_px: req.pixel_height || 64,
            rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
            part: req.part ?? 0,
          };
        },
        lokRenderPartPreview: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        listenInvalidateTiles: async () => {
          if (failListenInvalidateTiles) {
            throw new Error("simulated listener attach failure");
          }
          return () => {};
        },
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async () => () => {},
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
        lokSaveDocument: async () => {
          saveCalls += 1;
          return sampleSaveResponse(docId);
        },
        lokCloseDocument: async () => ({
          document_session_id: docId,
          editor_session_closed: true,
          io_channel_closed: true,
          document_session_closed: true,
          purged_targets: 1,
          remaining_io_channels: 0,
        }),
      },
    });

    assert.equal(
      await lok.openOpenedDocument(sampleLokOpenResponse(docId), "sess-1", {
        initialDirty: true,
      }),
      true,
    );

    // 1. REAL non-watermark mid-open failure (listenInvalidateTiles rejects):
    //    applyReloadedDocument returns false, keeps card visible + hasConflict() === true,
    //    renders setConflictError visibly, disables Save even after setConflictActionBusy(false),
    //    and keeps retryable Reload Latest controls working.
    lok.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    lok.setConflictActionBusy(true);
    failListenInvalidateTiles = true;
    assert.equal(
      await lok.applyReloadedDocument(sampleLokOpenResponse(docId), "sess-1"),
      false,
    );
    assert.equal(
      lok.getElement().classList.contains("lok-card-hidden"),
      false,
      "LOK card must stay visible on non-watermark mid-open reload failure",
    );
    assert.equal(
      lok.hasConflict(),
      true,
      "conflict state must remain intact on non-watermark mid-open reload failure",
    );
    assert.equal(
      lok.isSessionMountFailed(),
      true,
      "sessionMountFailed must be exposed when listener attachment fails",
    );
    assert.equal(
      lok.isDocumentDirty(),
      false,
      "dirty must be false because Rust already replaced the worker buffer",
    );
    assert.ok(
      lok.getActiveDocument(),
      "activeDocument metadata must stay present for retryable conflict bar",
    );

    lok.setConflictError("Unable to load the latest saved version.", false);
    lok.setConflictActionBusy(false);
    const errEl = lok.getElement().querySelector('[data-conflict-action-error="true"]');
    assert.ok(errEl && errEl.textContent.includes("Unable to load the latest saved version."));

    const saveBtnAfterFail = lok.getElement().querySelector('[data-lok-save-btn="true"]');
    assert.equal(
      saveBtnAfterFail.disabled,
      true,
      "Save button must stay disabled after torn-down reload mount failure",
    );
    assert.equal(lok.triggerSave(false), false);
    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(saveCalls, 0);

    // H-4: Save as Copy and Overwrite MUST be hidden on sessionMountFailed, copy must NOT
    // claim local changes were preserved, and Reload Latest directly retries reload.
    assert.equal(
      lok.getElement().querySelector('[data-conflict-action="save-as-copy"]'),
      null,
      "Save as Copy must be hidden on sessionMountFailed",
    );
    assert.equal(
      lok.getElement().querySelector('[data-conflict-action="overwrite"]'),
      null,
      "Overwrite must be hidden on sessionMountFailed",
    );
    const msgEl = lok.getElement().querySelector(".conflict-resolution-message");
    assert.ok(msgEl && msgEl.textContent.includes(RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE));
    assert.equal(
      msgEl.textContent.includes("Your local changes have been preserved"),
      false,
      "sessionMountFailed must not falsely claim local changes were preserved",
    );
    const reloadBtn = lok.getElement().querySelector('[data-conflict-action="reload-latest"]');
    assert.equal(reloadBtn.disabled, false);
    reloadBtn.click();
    assert.equal(reloadConfirmClicks, 1);

    // 2. While openingBusy === true during retry applyReloadedDocument, Save controls stay disabled
    //    and triggerSave/saveDocumentAsync are blocked until open succeeds.
    failListenInvalidateTiles = false;
    deferTile = true;
    const reloadPromise = lok.applyReloadedDocument(
      sampleLokOpenResponse(docId, "Budget.xlsx"),
      "sess-1",
    );
    for (let i = 0; i < 10 && tileResolvers.length === 0; i += 1) {
      await Promise.resolve();
    }

    assert.equal(lok.isBusy(), true);
    const saveBtn = lok.getElement().querySelector('[data-lok-save-btn="true"]');
    assert.equal(saveBtn.disabled, true, "Save button must remain disabled while openingBusy");
    assert.equal(lok.triggerSave(false), false, "triggerSave must return false while openingBusy");
    assert.equal(
      await lok.saveDocumentAsync(false),
      false,
      "saveDocumentAsync must return false while openingBusy",
    );
    assert.equal(saveCalls, 0);

    deferTile = false;
    while (tileResolvers.length > 0) {
      tileResolvers.shift()();
      await Promise.resolve();
    }
    assert.equal(await reloadPromise, true);
    assert.equal(lok.isBusy(), false);
    assert.equal(lok.hasConflict(), false);
    assert.equal(saveBtn.disabled, false, "Save button must re-enable once retry reload succeeds");

    // 3. REAL invalid watermark_spec during applyReloadedDocument MUST fail closed (#44):
    //    returns false, purges local state, hides card, clears conflict, fails watermark gate.
    lok.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    const invalidWmResp = sampleLokOpenResponse(docId, "Budget.xlsx");
    invalidWmResp.watermark_spec = {
      ...invalidWmResp.watermark_spec,
      server_verified: false,
    };
    assert.equal(await lok.applyReloadedDocument(invalidWmResp, "sess-1"), false);
    assert.equal(lok.isWatermarkGatePassing(), false);
    assert.equal(lok.getActiveDocument(), null);
    assert.equal(lok.hasConflict(), false);
    assert.equal(
      lok.getElement().classList.contains("lok-card-hidden"),
      true,
      "invalid watermark_spec must fail closed and hide the LOK card",
    );
    assert.ok(
      purgedReasons.includes("watermark_gate_failed"),
      "invalid watermark_spec must trigger watermark_gate_failed purge",
    );

    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("[#193] Regression 5: Inline Reload Latest confirm strip immediately closes on Overwrite & Save as Copy across all 3 editors, and stale buttons respect live isBusy()", async () => {
  const env = createMockDomEnv();
  try {
    // --- Basic Editor ---
    const basicDocId = "doc-basic-reg5";
    const basicCtrl = new EditorViewportController(new EditorSaveControlsController());
    let basicCopyClicks = 0;
    let basicOverwriteClicks = 0;
    let basicRefreshClicks = 0;
    await basicCtrl.openRecoveredBuffer(
      {
        document: {
          document_session_id: basicDocId,
          workspace_id: "ws-1",
          resource_id: `res-${basicDocId}`,
          opaque_blob_id: "blob-1",
          key_version: 1,
          document_version: 1,
          original_filename: "Notes.txt",
          virtual_path: "/Notes.txt",
          mime_hint: "text/plain",
          access_mode: "editable",
          watermark_required: true,
        },
        buffer: sampleTxtBuffer(basicDocId, "Edited", true),
        watermark_spec: sampleWatermarkSpec(basicDocId),
      },
      () => {},
      { watermarkRequired: true },
    );
    let basicCard = null;
    const renderBasic = () => {
      basicCard = basicCtrl.renderCard(false, renderBasic, {
        expectedSessionId: "sess-1",
        canRefreshWorkspaceKeys: () => true,
        onRefreshWorkspaceKeys: () => {
          basicRefreshClicks += 1;
        },
        onConflictSaveAsCopy: () => {
          basicCopyClicks += 1;
        },
        onConflictReloadLatest: () => {},
        onConflictRequestOverwrite: () => {
          basicOverwriteClicks += 1;
        },
      });
    };
    renderBasic();
    basicCtrl.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE, renderBasic);
    basicCtrl.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true, renderBasic);

    // Open inline reload confirm, then click Overwrite -> confirm strip must vanish immediately
    basicCard.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(basicCard.querySelector('[data-conflict-reload-confirm="true"]'));
    basicCard.querySelector('[data-conflict-action="overwrite"]').click();
    assert.equal(basicCard.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(basicOverwriteClicks, 1);

    // Re-open inline reload confirm, then click early-returning Save as Copy -> strip must vanish immediately
    basicCard.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(basicCard.querySelector('[data-conflict-reload-confirm="true"]'));
    basicCard.querySelector('[data-conflict-action="save-as-copy"]').click();
    assert.equal(basicCard.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(basicCopyClicks, 1);

    // Capture stale buttons before setConflictActionBusy(true), then dispatch raw click events
    basicCtrl.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true, renderBasic);
    const staleBasicCopy = basicCard.querySelector('[data-conflict-action="save-as-copy"]');
    const staleBasicOverwrite = basicCard.querySelector('[data-conflict-action="overwrite"]');
    const staleBasicRefresh = basicCard.querySelector('[data-editor-action="refresh-workspace-keys"]');
    basicCtrl.setConflictActionBusy(true, renderBasic);
    staleBasicCopy.dispatchEvent({ type: "click" });
    staleBasicOverwrite.dispatchEvent({ type: "click" });
    staleBasicRefresh.dispatchEvent({ type: "click" });
    assert.equal(basicCopyClicks, 1);
    assert.equal(basicOverwriteClicks, 1);
    assert.equal(basicRefreshClicks, 0);

    // --- Markdown Wiki ---
    const wikiDocId = "doc-wiki-reg5";
    let wikiCopyClicks = 0;
    let wikiOverwriteClicks = 0;
    const wiki = new MarkdownWikiController({
      onConflictSaveAsCopy: () => {
        wikiCopyClicks += 1;
      },
      onConflictRequestOverwrite: () => {
        wikiOverwriteClicks += 1;
      },
    });
    wiki.applyReloadedBuffer(sampleWikiBuffer(wikiDocId, "# Page", false), {
      watermarkSpec: sampleWatermarkSpec(wikiDocId),
      expectedSessionId: "sess-1",
    });
    wiki.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    const wikiEl = wiki.getElement();
    wikiEl.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(wikiEl.querySelector('[data-conflict-reload-confirm="true"]'));
    wikiEl.querySelector('[data-conflict-action="overwrite"]').click();
    assert.equal(wikiEl.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(wikiOverwriteClicks, 1);

    wikiEl.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(wikiEl.querySelector('[data-conflict-reload-confirm="true"]'));
    wikiEl.querySelector('[data-conflict-action="save-as-copy"]').click();
    assert.equal(wikiEl.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(wikiCopyClicks, 1);

    // --- Rich Office LOK ---
    const lokDocId = "doc-lok-reg5";
    let lokCopyClicks = 0;
    let lokOverwriteClicks = 0;
    let lokRefreshClicks = 0;
    const lok = new LokEditorController({
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        lokRefreshClicks += 1;
      },
      onConflictSaveAsCopy: () => {
        lokCopyClicks += 1;
      },
      onConflictRequestOverwrite: () => {
        lokOverwriteClicks += 1;
      },
      ipc: {
        lokRenderTile: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        lokRenderPartPreview: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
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
    assert.equal(
      await lok.openOpenedDocument(sampleLokOpenResponse(lokDocId), "sess-1"),
      true,
    );
    lok.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    const lokEl = lok.getElement();

    lokEl.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(lokEl.querySelector('[data-conflict-reload-confirm="true"]'));
    lokEl.querySelector('[data-conflict-action="overwrite"]').click();
    assert.equal(lokEl.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(lokOverwriteClicks, 1);

    lokEl.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.ok(lokEl.querySelector('[data-conflict-reload-confirm="true"]'));
    lokEl.querySelector('[data-conflict-action="save-as-copy"]').click();
    assert.equal(lokEl.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.equal(lokCopyClicks, 1);

    // Stale LOK conflict buttons blocked by live isBusy()
    lok.setConflictError(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
    const staleLokCopy = lokEl.querySelector('[data-conflict-action="save-as-copy"]');
    const staleLokOverwrite = lokEl.querySelector('[data-conflict-action="overwrite"]');
    const staleLokRefresh = lokEl.querySelector('[data-editor-action="refresh-workspace-keys"]');
    lok.setConflictActionBusy(true);
    staleLokCopy.dispatchEvent({ type: "click" });
    staleLokOverwrite.dispatchEvent({ type: "click" });
    staleLokRefresh.dispatchEvent({ type: "click" });
    assert.equal(lokCopyClicks, 1);
    assert.equal(lokOverwriteClicks, 1);
    assert.equal(lokRefreshClicks, 0);

    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("[#193] Regression 6: MarkdownWikiController.flushPendingEdit() awaits in-flight flush and applyOverwriteSuccess() increments editSequence", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-wiki-reg6";
    const resolvers = [];
    const wiki = new MarkdownWikiController({
      ipc: {
        editorApplyEdit: (req) =>
          new Promise((resolve) => {
            resolvers.push(() =>
              resolve(sampleWikiBuffer(docId, req.operation.text, true)),
            );
          }),
      },
    });

    wiki.applyReloadedBuffer(sampleWikiBuffer(docId, "# Initial", false), {
      watermarkSpec: sampleWatermarkSpec(docId),
      expectedSessionId: "sess-1",
    });

    const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");
    textarea.value = "# First edit";
    textarea.dispatchEvent({ type: "input" });

    // Start flush #1 (in flight) and immediately await flush #2 concurrently
    const flush1 = wiki.flushPendingEdit();
    let flush2Settled = false;
    const flush2 = wiki.flushPendingEdit().then(() => {
      flush2Settled = true;
    });
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(
      flush2Settled,
      false,
      "flushPendingEdit() #2 must await in-flight flush #1 before resolving",
    );
    assert.equal(resolvers.length, 1);

    resolvers.shift()();
    await Promise.all([flush1, flush2]);
    assert.equal(flush2Settled, true);

    // Now test stale in-flight edit resolving AFTER applyOverwriteSuccess()
    textarea.value = "# Second edit";
    textarea.dispatchEvent({ type: "input" });
    const staleFlush = wiki.flushPendingEdit();
    assert.equal(resolvers.length, 1);

    wiki.applyOverwriteSuccess(sampleSaveResponse(docId));
    assert.equal(wiki.isDocumentDirty(), false);

    // Resolve stale in-flight editorApplyEdit -> editSequence guard MUST keep isDocumentDirty() === false
    resolvers.shift()();
    await staleFlush;
    assert.equal(
      wiki.isDocumentDirty(),
      false,
      "stale in-flight flush resolving after applyOverwriteSuccess must not reset isDirty to true",
    );
  } finally {
    env.restore();
  }
});

test("[#193] Regression 7: Cancelling JIT Auth on retry Save preserves unresolved conflict state and does not unpause autosave", async () => {
  const env = createMockDomEnv();
  try {
    // --- Basic / Wiki SaveControlsController ---
    const basicDocId = "doc-jit-cancel-basic";
    const basicConflictChanges = [];
    const saveCtrl = new EditorSaveControlsController();
    saveCtrl.syncDocument(basicDocId);
    saveCtrl.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    assert.equal(saveCtrl.hasConflict(), true);

    const basicResult = await saveCtrl.executeSave(basicDocId, undefined, false, {
      onRender: () => {},
      onConflictStateChanged: (id, inConflict) =>
        basicConflictChanges.push({ id, inConflict }),
      runWithJitAuth: async () => {
        throw new JitAuthCancelledError("user_cancel");
      },
      ipc: {
        editorIoSaveDocument: async () => sampleSaveResponse(basicDocId),
      },
    });
    assert.equal(basicResult, null);
    assert.equal(
      saveCtrl.hasConflict(),
      true,
      "EditorSaveControlsController must preserve conflict banner on JIT auth cancel",
    );
    assert.deepEqual(
      basicConflictChanges,
      [],
      "EditorSaveControlsController must not emit onConflictStateChanged(docId, false) on JIT cancel",
    );

    // --- Rich Office LokEditorController ---
    const lokDocId = "doc-jit-cancel-lok";
    const lokConflictChanges = [];
    const lok = new LokEditorController({
      onConflictStateChanged: (id, inConflict) =>
        lokConflictChanges.push({ id, inConflict }),
      runWithJitAuth: async () => {
        throw new JitAuthCancelledError("user_cancel");
      },
      ipc: {
        lokRenderTile: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        lokRenderPartPreview: async (req) => ({
          width_px: req.pixel_width || 64,
          height_px: req.pixel_height || 64,
          rgba: new Uint8Array((req.pixel_width || 64) * (req.pixel_height || 64) * 4),
          part: req.part ?? 0,
        }),
        listenInvalidateTiles: async () => () => {},
        listenCursor: async () => () => {},
        listenSelection: async () => () => {},
        listenStateChanged: async () => () => {},
        listenCellFormula: async () => () => {},
        listenCellAddress: async () => () => {},
        listenDocumentSizeChanged: async () => () => {},
        listenPartsChanged: async () => () => {},
        lokSaveDocument: async () => sampleSaveResponse(lokDocId),
      },
    });
    assert.equal(
      await lok.openOpenedDocument(sampleLokOpenResponse(lokDocId), "sess-1", {
        initialDirty: true,
      }),
      true,
    );
    lok.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    assert.equal(lok.hasConflict(), true);

    assert.equal(await lok.saveDocumentAsync(false), false);
    assert.equal(
      lok.hasConflict(),
      true,
      "LokEditorController must preserve conflict banner on JIT auth cancel",
    );
    assert.ok(
      lok.getElement().querySelector('[data-editor-save-conflict="true"]'),
      "LOK conflict banner must stay rendered after JIT auth cancel",
    );
    assert.deepEqual(
      lokConflictChanges,
      [],
      "LokEditorController must not emit onConflictStateChanged(docId, false) on JIT cancel",
    );

    lok.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("[#193] Regression 8: MarkdownWikiController.flushPendingEdit() drains concurrent edits (E2/E3), saves latest text without data loss, and clears inFlightEditFlushPromise across openEditableBuffer() / applyRecoveredBuffer()", async () => {
  const env = createMockDomEnv();
  try {
    const docA = "doc-wiki-drain-a";
    const docB = "doc-wiki-drain-b";
    let rustServerText = "# Initial";
    let savedText = null;
    const appliedLog = [];
    const pendingEdits = [];
    let failNextApply = false;

    const wiki = new MarkdownWikiController({
      ipc: {
        editorApplyEdit: (req) =>
          new Promise((resolve, reject) => {
            appliedLog.push({
              docId: req.document_session_id,
              text: req.operation.text,
            });
            pendingEdits.push({
              req,
              resolve: () => {
                if (failNextApply) {
                  failNextApply = false;
                  reject(new Error("simulated edit apply failure"));
                  return;
                }
                rustServerText = req.operation.text;
                resolve(
                  sampleWikiBuffer(
                    req.document_session_id,
                    req.operation.text,
                    true,
                  ),
                );
              },
            });
          }),
        editorIoSaveDocument: async (req) => {
          savedText = rustServerText;
          return sampleSaveResponse(req.document_session_id);
        },
      },
    });

    wiki.openEditableBuffer(
      {
        document: {
          document_session_id: docA,
          workspace_id: "ws-1",
          resource_id: "res-a",
          opaque_blob_id: "blob-a",
          key_version: 1,
          document_version: 1,
          original_filename: "Guide.md",
          virtual_path: "/Guide.md",
          mime_hint: "text/markdown",
          access_mode: "editable",
          watermark_required: true,
        },
        buffer: sampleWikiBuffer(docA, "# Initial", false),
        watermark_spec: sampleWatermarkSpec(docA),
      },
      null,
      "sess-1",
    );

    const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");

    // 1. Edit 2 typed while Flush #1 is in flight -> await flushPendingEdit() drains BOTH
    textarea.value = "# Edit 1";
    textarea.dispatchEvent({ type: "input" });
    const flush1 = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1);

    textarea.value = "# Edit 1 + Edit 2";
    textarea.dispatchEvent({ type: "input" });

    // Resolve Flush #1 -> drain loop must automatically dispatch Flush #2
    pendingEdits.shift().resolve();
    for (let i = 0; i < 6 && pendingEdits.length === 0; i += 1) {
      await Promise.resolve();
    }
    assert.equal(pendingEdits.length, 1, "Flush #2 must be dispatched automatically");
    assert.equal(pendingEdits[0].req.operation.text, "# Edit 1 + Edit 2");
    pendingEdits.shift().resolve();
    await flush1;
    assert.equal(rustServerText, "# Edit 1 + Edit 2");

    // 2. Caller B awaits during Flush #1, and Edit 3 arrives while Flush #2 is in flight
    textarea.value = "# E1";
    textarea.dispatchEvent({ type: "input" });
    const callerA = wiki.flushPendingEdit();
    textarea.value = "# E2";
    textarea.dispatchEvent({ type: "input" });
    const callerB = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1);

    // Resolve E1 -> E2 launches
    pendingEdits.shift().resolve();
    for (let i = 0; i < 6 && pendingEdits.length === 0; i += 1) {
      await Promise.resolve();
    }
    assert.equal(pendingEdits.length, 1);
    assert.equal(pendingEdits[0].req.operation.text, "# E2");

    // Type E3 while E2 is in flight
    textarea.value = "# E3";
    textarea.dispatchEvent({ type: "input" });
    pendingEdits.shift().resolve();
    for (let i = 0; i < 6 && pendingEdits.length === 0; i += 1) {
      await Promise.resolve();
    }
    assert.equal(pendingEdits.length, 1);
    assert.equal(pendingEdits[0].req.operation.text, "# E3");
    pendingEdits.shift().resolve();
    await Promise.all([callerA, callerB]);
    assert.equal(rustServerText, "# E3");

    // 3. saveDocumentAsync() while Edit 2 is typed during an in-flight flush saves Edit 2 cleanly
    textarea.value = "# Save Edit 1";
    textarea.dispatchEvent({ type: "input" });
    const bgFlush = wiki.flushPendingEdit();
    textarea.value = "# Save Edit 1 + IMPORTANT EDIT 2";
    textarea.dispatchEvent({ type: "input" });
    const savePromise = wiki.saveDocumentAsync(false);

    // Resolve Edit 1, then Edit 2
    pendingEdits.shift().resolve();
    for (let i = 0; i < 10 && pendingEdits.length === 0; i += 1) {
      await Promise.resolve();
    }
    assert.equal(pendingEdits.length, 1);
    assert.equal(pendingEdits[0].req.operation.text, "# Save Edit 1 + IMPORTANT EDIT 2");
    pendingEdits.shift().resolve();

    const [saveOk] = await Promise.all([savePromise, bgFlush]);
    assert.equal(saveOk, true);
    assert.equal(savedText, "# Save Edit 1 + IMPORTANT EDIT 2");
    assert.equal(wiki.isDocumentDirty(), false);

    // 4. Hard IPC failure breaks cleanly without infinite loop
    textarea.value = "# Failing Edit";
    textarea.dispatchEvent({ type: "input" });
    failNextApply = true;
    const failFlush = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1);
    pendingEdits.shift().resolve();
    await assert.rejects(failFlush, /simulated edit apply failure/);
    assert.equal(pendingEdits.length, 0);

    // 5. openEditableBuffer(docB) clears inFlightEditFlushPromise so docB never stalls on docA
    textarea.value = "# Stalled Doc A";
    textarea.dispatchEvent({ type: "input" });
    const stalledDocAFlush = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1);
    const docAEdit = pendingEdits.shift();
    assert.equal(docAEdit.req.document_session_id, docA);

    wiki.openEditableBuffer(
      {
        document: {
          document_session_id: docB,
          workspace_id: "ws-1",
          resource_id: "res-b",
          opaque_blob_id: "blob-b",
          key_version: 1,
          document_version: 1,
          original_filename: "Other.md",
          virtual_path: "/Other.md",
          mime_hint: "text/markdown",
          access_mode: "editable",
          watermark_required: true,
        },
        buffer: sampleWikiBuffer(docB, "# Doc B", false),
        watermark_spec: sampleWatermarkSpec(docB),
      },
      null,
      "sess-1",
    );

    textarea.value = "# Doc B Fast Edit";
    textarea.dispatchEvent({ type: "input" });
    const docBFlush = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1, "docB must dispatch immediately without waiting on docA");
    assert.equal(pendingEdits[0].req.document_session_id, docB);
    pendingEdits.shift().resolve();
    await docBFlush;
    assert.equal(rustServerText, "# Doc B Fast Edit");

    // 6. applyRecoveredBuffer() also clears inFlightEditFlushPromise cleanly
    textarea.value = "# Stalled Doc B Before Recover";
    textarea.dispatchEvent({ type: "input" });
    const stalledDocBFlush = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1);
    const stalledDocBEdit = pendingEdits.shift();

    assert.equal(
      wiki.applyRecoveredBuffer(sampleWikiBuffer(docB, "# Recovered", true), {
        watermarkSpec: sampleWatermarkSpec(docB),
        expectedSessionId: "sess-1",
      }),
      true,
    );
    textarea.value = "# Post-Recovery Edit";
    textarea.dispatchEvent({ type: "input" });
    const postRecoverFlush = wiki.flushPendingEdit();
    assert.equal(pendingEdits.length, 1, "post-recovery flush must not stall on pre-recovery IPC");
    pendingEdits.shift().resolve();
    await postRecoverFlush;

    // Settle orphaned promises cleanly
    docAEdit.resolve();
    stalledDocBEdit.resolve();
    await Promise.all([stalledDocAFlush, stalledDocBFlush]);
  } finally {
    env.restore();
  }
});

test("[#193] Regression 9: 2-step Wiki Office format_mismatch, DraftAutosaveManager.setHasLocalDraft(false) status reset, and modal re-entrant open focus preservation", async () => {
  // 1. 2-step .md -> .txt -> .docx/.xlsx/.pptx reload on Wiki tab returns format_mismatch
  for (const officeFormat of ["docx", "xlsx", "pptx"]) {
    const plan = classifyReloadSessionResponse("wiki", {
      editor_kind: "Basic",
      editor_buffer: {
        document_session_id: "doc-wiki-2step",
        workspace_id: "ws-1",
        resource_id: "res-1",
        virtual_path: `/Report.${officeFormat}`,
        original_filename: `Report.${officeFormat}`,
        mime_hint: "application/octet-stream",
        dirty: false,
        plaintext_bytes: 12,
        plaintext_sha256: "abc",
        modified_at: "2026-12-14T00:00:00Z",
        content:
          officeFormat === "docx"
            ? { format: "docx", paragraphs: ["Hello"] }
            : officeFormat === "xlsx"
              ? { format: "xlsx", sheets: [{ name: "Sheet1", rows: [["A1"]] }] }
              : { format: "pptx", slides: [{ title: "Slide 1", bullets: [] }] },
      },
      lok_session: null,
    });
    assert.deepEqual(
      plan,
      { kind: "format_mismatch" },
      `wiki tab receiving Basic/${officeFormat} must return format_mismatch`,
    );
  }

  // 2. DraftAutosaveManager.setHasLocalDraft(docId, false) clears "saved" -> "idle" and emits status
  const statusUpdates = [];
  const timers = createVirtualTimers();
  const manager = new DraftAutosaveManager({
    saveDocumentDraft: async () => ({
      draft_id: "d-1",
      workspace_id: "ws-1",
      resource_id: "res-1",
      editor_kind: "Basic",
      updated_at: "2026-12-14T01:00:00Z",
      ciphertext_bytes: 64,
      kem_algorithm: "ML-KEM-768+X25519",
      saved: true,
      skipped_unchanged: false,
    }),
    getSession: () => ({
      status: "authenticated",
      session_id: "sess-1",
      vault_unlocked: true,
      totp_verified: true,
      step_up_valid: true,
      open_document_sessions: [],
    }),
    isDisplayProtectionBlocked: () => false,
    isTabOpen: () => true,
    onStatusChanged: (docId, snap) => statusUpdates.push({ docId, ...snap }),
    onSessionEnded: () => {},
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  manager.registerDocument({
    documentSessionId: "doc-draft-reset",
    workspaceId: "ws-1",
    resourceId: "res-1",
    editorKind: "Basic",
    isEditable: () => true,
    isDirty: () => true,
    isBusy: () => false,
  });
  await manager.flushDocumentNow("doc-draft-reset");
  assert.equal(manager.getStatus("doc-draft-reset")?.status, "saved");
  assert.equal(manager.getStatus("doc-draft-reset")?.hasLocalDraft, true);

  manager.setHasLocalDraft("doc-draft-reset", false);
  const afterClear = manager.getStatus("doc-draft-reset");
  assert.equal(afterClear?.status, "idle");
  assert.equal(afterClear?.updatedAt, undefined);
  assert.equal(afterClear?.hasLocalDraft, false);
  const lastEvent = statusUpdates[statusUpdates.length - 1];
  assert.equal(lastEvent.docId, "doc-draft-reset");
  assert.equal(lastEvent.status, "idle");
  assert.equal(lastEvent.hasLocalDraft, false);

  // 3. OverwriteConflictConfirmModalController.open() with re-entrant close() inside cancelJitPrompt preserves focus restore
  const env = createMockDomEnv();
  try {
    let focusRestoredCount = 0;
    const triggerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(triggerBtn);
    triggerBtn.focus = () => {
      focusRestoredCount += 1;
      env.doc.activeElement = triggerBtn;
    };
    env.doc.activeElement = triggerBtn;

    let modal;
    let reentrantClosed = false;
    modal = new OverwriteConflictConfirmModalController(() => {}, {
      cancelJitPrompt: (reason) => {
        if (reason === "modal_reopened" && !reentrantClosed) {
          reentrantClosed = true;
          modal.close("reentrant_cancel", true);
        }
      },
    });

    const gen1 = modal.open({
      documentSessionId: "doc-reentrant",
      workspaceId: "ws-1",
      filename: "Plan.md",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.equal(modal.beginJitRequest(gen1), true);

    const gen2 = modal.open({
      documentSessionId: "doc-reentrant",
      workspaceId: "ws-1",
      filename: "Plan.md",
      onConfirm: () => {},
      onCancel: () => {},
    });
    assert.equal(reentrantClosed, true);
    assert.equal(modal.isOpen(), true);
    assert.equal(gen2, modal.getGeneration());

    const focusBeforeFinalClose = focusRestoredCount;
    modal.close("done", true);
    assert.equal(
      focusRestoredCount,
      focusBeforeFinalClose + 1,
      "previouslyFocusedElement must still be restored after re-entrant close during open()",
    );
  } finally {
    env.restore();
  }
});

test("[#193] Regression 10: MarkdownWikiController.onSaved keeps document dirty when concurrent edits flush locally during in-flight save (explicit flush, live checkbox toggle, and real 180ms debounce)", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-wiki-concurrent-save";

    const makeOpenedPayload = (text, dirty = true) => ({
      document: {
        document_session_id: docId,
        workspace_id: "ws-1",
        resource_id: "res-concurrent",
        opaque_blob_id: "blob-concurrent",
        key_version: 1,
        document_version: 1,
        original_filename: "Tasks.md",
        virtual_path: "/Tasks.md",
        mime_hint: "text/markdown",
        access_mode: "editable",
        watermark_required: true,
      },
      buffer: sampleWikiBuffer(docId, text, dirty),
      watermark_spec: sampleWatermarkSpec(docId),
    });

    // -----------------------------------------------------------------------
    // (a) Concurrent edit typed AND flushed locally via flushPendingEdit()
    //     while editorIoSaveDocument is in flight, followed by a second save.
    // -----------------------------------------------------------------------
    {
      let rustServerText = "- [ ] task 1\nEdit 1";
      let savedText = null;
      let releaseSave = null;
      let holdNextSave = true;
      const dirtyEvents = [];

      const wiki = new MarkdownWikiController({
        onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
        ipc: {
          editorApplyEdit: async (req) => {
            rustServerText = req.operation.text;
            return sampleWikiBuffer(docId, req.operation.text, true);
          },
          editorIoSaveDocument: async (req) => {
            const snapshot = rustServerText;
            if (holdNextSave) {
              await new Promise((resolve) => {
                releaseSave = resolve;
              });
            }
            savedText = snapshot;
            return sampleSaveResponse(req.document_session_id);
          },
        },
      });

      try {
        wiki.openEditableBuffer(
          makeOpenedPayload(rustServerText, true),
          null,
          "sess-1",
        );

        const savePromise1 = wiki.saveDocumentAsync(false);
        for (let i = 0; i < 6 && !releaseSave; i += 1) {
          await Promise.resolve();
        }
        assert.ok(releaseSave, "first save must be in flight");

        const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");
        textarea.value = "- [ ] task 1\nEdit 1\nCRITICAL UNSAVED EDIT 2";
        textarea.dispatchEvent({ type: "input" });
        await wiki.flushPendingEdit();
        assert.equal(
          rustServerText,
          "- [ ] task 1\nEdit 1\nCRITICAL UNSAVED EDIT 2",
          "concurrent edit must be flushed to Rust before save resolves",
        );

        releaseSave();
        assert.equal(await savePromise1, true);
        assert.equal(savedText, "- [ ] task 1\nEdit 1");
        assert.equal(
          wiki.isDocumentDirty(),
          true,
          "scenario (a): isDocumentDirty() must stay true after flushed concurrent edit",
        );
        assert.equal(
          wiki.activeBuffer?.dirty,
          true,
          "scenario (a): activeBuffer.dirty must stay true",
        );
        assert.equal(
          dirtyEvents.some((e) => e.id === docId && e.dirty === false),
          false,
          "scenario (a): must NOT emit onDirtyChanged(docId, false)",
        );

        // Subsequent second save with no further edits cleanly marks document clean
        holdNextSave = false;
        assert.equal(await wiki.saveDocumentAsync(false), true);
        assert.equal(savedText, "- [ ] task 1\nEdit 1\nCRITICAL UNSAVED EDIT 2");
        assert.equal(wiki.isDocumentDirty(), false);
        assert.equal(wiki.activeBuffer?.dirty, false);
        assert.deepEqual(dirtyEvents[dirtyEvents.length - 1], {
          id: docId,
          dirty: false,
        });
      } finally {
        wiki.purgeLocalOnly("test_cleanup");
      }
    }

    // -----------------------------------------------------------------------
    // (b) Live preview task checkbox click (0ms flush) during in-flight save.
    // -----------------------------------------------------------------------
    {
      let rustServerText = "- [ ] ship release\nnotes";
      let savedText = null;
      let releaseSave = null;
      let holdNextSave = true;
      const dirtyEvents = [];

      const wiki = new MarkdownWikiController({
        onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
        ipc: {
          editorApplyEdit: async (req) => {
            rustServerText = req.operation.text;
            return sampleWikiBuffer(docId, req.operation.text, true);
          },
          editorIoSaveDocument: async (req) => {
            const snapshot = rustServerText;
            if (holdNextSave) {
              await new Promise((resolve) => {
                releaseSave = resolve;
              });
            }
            savedText = snapshot;
            return sampleSaveResponse(req.document_session_id);
          },
        },
      });

      try {
        wiki.openEditableBuffer(
          makeOpenedPayload(rustServerText, true),
          null,
          "sess-1",
        );

        const savePromise = wiki.saveDocumentAsync(false);
        for (let i = 0; i < 6 && !releaseSave; i += 1) {
          await Promise.resolve();
        }
        assert.ok(releaseSave, "save must be in flight before checkbox toggle");

        const cb = wiki.getElement().querySelector(".wiki-task-checkbox");
        assert.ok(cb, "live preview task checkbox must exist");
        cb.checked = true;
        cb.dispatchEvent({ type: "change" });
        for (let i = 0; i < 8; i += 1) {
          await Promise.resolve();
        }
        assert.equal(
          rustServerText,
          "- [x] ship release\nnotes",
          "0ms task checkbox flush must complete before save resolves",
        );

        releaseSave();
        assert.equal(await savePromise, true);
        assert.equal(savedText, "- [ ] ship release\nnotes");
        assert.equal(
          wiki.isDocumentDirty(),
          true,
          "scenario (b): isDocumentDirty() must stay true after checkbox toggle during save",
        );
        assert.equal(
          wiki.activeBuffer?.dirty,
          true,
          "scenario (b): activeBuffer.dirty must stay true",
        );
        assert.equal(
          dirtyEvents.some((e) => e.id === docId && e.dirty === false),
          false,
          "scenario (b): must NOT emit onDirtyChanged(docId, false)",
        );

        holdNextSave = false;
        assert.equal(await wiki.saveDocumentAsync(false), true);
        assert.equal(savedText, "- [x] ship release\nnotes");
        assert.equal(wiki.isDocumentDirty(), false);
        assert.equal(wiki.activeBuffer?.dirty, false);
      } finally {
        wiki.purgeLocalOnly("test_cleanup");
      }
    }

    // -----------------------------------------------------------------------
    // (c) Typing in <textarea> during an in-flight HTTPS save so the real
    //     unmodified 180ms debounce fires and flushes locally before the held
    //     save resolves (deterministic deferred gate, zero wall-clock race).
    // -----------------------------------------------------------------------
    {
      let rustServerText = "# Draft v1";
      let savedText = null;
      let holdNextSave = true;
      let applyEditCount = 0;
      const dirtyEvents = [];

      let signalSaveEntered = null;
      const saveEnteredPromise = new Promise((resolve) => {
        signalSaveEntered = resolve;
      });
      let releaseSave = null;
      const saveGate = new Promise((resolve) => {
        releaseSave = resolve;
      });
      let signalDebouncedFlush = null;
      const debouncedFlushPromise = new Promise((resolve) => {
        signalDebouncedFlush = resolve;
      });

      const wiki = new MarkdownWikiController({
        onDirtyChanged: (id, dirty) => dirtyEvents.push({ id, dirty }),
        ipc: {
          editorApplyEdit: async (req) => {
            applyEditCount += 1;
            rustServerText = req.operation.text;
            signalDebouncedFlush?.();
            return sampleWikiBuffer(docId, req.operation.text, true);
          },
          editorIoSaveDocument: async (req) => {
            const snapshot = rustServerText;
            if (holdNextSave) {
              signalSaveEntered?.();
              await saveGate;
            }
            savedText = snapshot;
            return sampleSaveResponse(req.document_session_id);
          },
        },
      });

      try {
        wiki.openEditableBuffer(
          makeOpenedPayload(rustServerText, true),
          null,
          "sess-1",
        );

        const savePromise = wiki.saveDocumentAsync(false);
        await saveEnteredPromise;

        const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");
        textarea.value = "# Draft v1 + paragraph typed during in-flight upload";
        textarea.dispatchEvent({ type: "input" });

        let debounceTimeoutId = null;
        try {
          await Promise.race([
            debouncedFlushPromise,
            new Promise((_, reject) => {
              debounceTimeoutId = setTimeout(
                () =>
                  reject(
                    new Error(
                      "real 180ms debounce did not invoke editorApplyEdit within 2000ms",
                    ),
                  ),
                2000,
              );
            }),
          ]);
        } finally {
          if (debounceTimeoutId !== null) {
            clearTimeout(debounceTimeoutId);
          }
        }

        // Drain microtasks so flushPendingEdit()'s finally clears
        // inFlightEditFlushPromise = null and pendingEditFlush = false before
        // the held save resolves.
        for (let i = 0; i < 8; i += 1) {
          await Promise.resolve();
        }

        releaseSave();
        assert.equal(await savePromise, true);
        assert.equal(savedText, "# Draft v1");
        assert.equal(
          applyEditCount,
          1,
          "real 180ms debounce must have fired and flushed before held save resolved",
        );
        assert.equal(
          rustServerText,
          "# Draft v1 + paragraph typed during in-flight upload",
        );
        assert.equal(
          wiki.isDocumentDirty(),
          true,
          "scenario (c): isDocumentDirty() must stay true after debounced edit flushed during in-flight save",
        );
        assert.equal(
          wiki.activeBuffer?.dirty,
          true,
          "scenario (c): activeBuffer.dirty must stay true",
        );
        assert.equal(
          dirtyEvents.some((e) => e.id === docId && e.dirty === false),
          false,
          "scenario (c): must NOT emit onDirtyChanged(docId, false)",
        );

        // Second save commits the concurrent debounced edit cleanly
        holdNextSave = false;
        assert.equal(await wiki.saveDocumentAsync(false), true);
        assert.equal(
          savedText,
          "# Draft v1 + paragraph typed during in-flight upload",
        );
        assert.equal(wiki.isDocumentDirty(), false);
        assert.equal(wiki.activeBuffer?.dirty, false);
        assert.deepEqual(dirtyEvents[dirtyEvents.length - 1], {
          id: docId,
          dirty: false,
        });
      } finally {
        wiki.purgeLocalOnly("test_cleanup");
      }
    }
  } finally {
    env.restore();
  }
});

test("[#193] Regression 11: main.ts handleDocumentFullSaveCompleted preserves still-dirty tab state, dirty-close prompt, and re-arms DraftAutosaveManager on concurrent edit during save", async () => {
  // -------------------------------------------------------------------------
  // (a) Static source check against crates/veil-desktop/ui/src/main.ts
  // -------------------------------------------------------------------------
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  const fnMatch = mainSource.match(
    /function handleDocumentFullSaveCompleted\(docId: string\): void \{([\s\S]*?)\n\}/,
  );
  assert.ok(
    fnMatch,
    "main.ts must define handleDocumentFullSaveCompleted(docId: string): void",
  );
  const fnBody = fnMatch[1];
  assert.match(
    fnBody,
    /openTabEntries\.get\(docId\)/,
    "handleDocumentFullSaveCompleted must look up live tab entry in openTabEntries",
  );
  assert.match(
    fnBody,
    /isDocumentDirty\(\)/,
    "handleDocumentFullSaveCompleted must inspect isDocumentDirty() for wiki/lok controllers",
  );
  assert.match(
    fnBody,
    /isDirty\(\)/,
    "handleDocumentFullSaveCompleted must inspect isDirty() for basic editor controller",
  );

  const stillDirtyBranchMatch = fnBody.match(/if \(stillDirty\) \{([\s\S]*?)\n  \}/);
  assert.ok(
    stillDirtyBranchMatch,
    "handleDocumentFullSaveCompleted must guard with an explicit if (stillDirty) branch",
  );
  const stillDirtyBody = stillDirtyBranchMatch[1];
  assert.doesNotMatch(
    stillDirtyBody,
    /markCleanAndClear/,
    "stillDirty branch must NOT call draftAutosave.markCleanAndClear",
  );
  assert.doesNotMatch(
    stillDirtyBody,
    /dirty:\s*false/,
    "stillDirty branch must NOT overwrite tabWorkspace dirty to false",
  );
  assert.match(
    stillDirtyBody,
    /draftAutosave\.setConflictPaused\(docId,\s*false\)/,
    "stillDirty branch must clear conflictPaused on draftAutosave",
  );
  assert.match(
    stillDirtyBody,
    /draftAutosave\.setHasLocalDraft\(docId,\s*false\)/,
    "stillDirty branch must clear obsolete pre-save hasLocalDraft flag",
  );
  assert.match(
    stillDirtyBody,
    /draftAutosave\.notifyContentEdited\(docId\)/,
    "stillDirty branch must re-arm draftAutosave timers for the concurrent edit",
  );
  assert.match(
    stillDirtyBody,
    /tabWorkspace\.updateTabMeta\(docId,\s*\{\s*dirty:\s*true,\s*hasLocalDraft:\s*false\s*\}\)/,
    "stillDirty branch must preserve dirty: true and clear hasLocalDraft in tabWorkspace",
  );
  assert.match(
    stillDirtyBody,
    /\breturn;/,
    "stillDirty branch must return before the clean markCleanAndClear path",
  );
  const afterStillDirtyBody = fnBody.slice(
    stillDirtyBranchMatch.index + stillDirtyBranchMatch[0].length,
  );
  assert.match(
    afterStillDirtyBody,
    /draftAutosave\.markCleanAndClear\(docId,\s*\{\s*clearLocalDraftFlag:\s*true\s*\}\)/,
    "clean branch must still call draftAutosave.markCleanAndClear",
  );
  assert.match(
    afterStillDirtyBody,
    /tabWorkspace\.updateTabMeta\(docId,\s*\{\s*dirty:\s*false,\s*hasLocalDraft:\s*false\s*\}\)/,
    "clean branch must still clear dirty and hasLocalDraft in tabWorkspace",
  );

  // -------------------------------------------------------------------------
  // (b) Live MarkdownWikiController + DraftAutosaveManager + TabWorkspaceManager
  //     integration test mirroring main.ts onDocumentSaved wiring
  // -------------------------------------------------------------------------
  const env = createMockDomEnv();
  const timers = createVirtualTimers();
  const docId = "doc-wiki-full-save-still-dirty";

  let rustServerText = "# Spec v1";
  let savedText = null;
  let holdNextSave = true;
  let signalSaveEntered = null;
  const saveEnteredPromise = new Promise((resolve) => {
    signalSaveEntered = resolve;
  });
  let releaseSave = null;
  const saveGate = new Promise((resolve) => {
    releaseSave = resolve;
  });
  const savedDraftPayloads = [];
  let closeConfirmedCount = 0;
  let clearedRecoveryCount = 0;
  let refreshedDraftListCount = 0;

  const openTabs = new Map();
  let wiki = null;

  const tabWorkspace = new TabWorkspaceManager({
    onStateChanged: () => {},
    onCloseTabConfirmed: async () => {
      closeConfirmedCount += 1;
    },
  });

  const draftAutosave = new DraftAutosaveManager({
    saveDocumentDraft: async (req) => {
      savedDraftPayloads.push(req);
      return {
        saved: true,
        skipped_unchanged: false,
        ciphertext_bytes: 128,
        updated_at: "2026-12-14T03:45:00Z",
      };
    },
    getSession: () => ({
      status: "authenticated",
      session_id: "sess-1",
      vault_unlocked: true,
    }),
    isDisplayProtectionBlocked: () => false,
    isTabOpen: (id) => openTabs.has(id),
    onStatusChanged: (id, snapshot) => {
      tabWorkspace.updateTabMeta(id, { hasLocalDraft: snapshot.hasLocalDraft });
      wiki?.setDraftStatus(snapshot);
    },
    onSessionEnded: () => {},
    debounceMs: 10_000,
    maxIntervalMs: 30_000,
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  // Exact mirror of main.ts handleDocumentFullSaveCompleted(docId)
  function handleDocumentFullSaveCompleted(targetDocId) {
    const entry = openTabs.get(targetDocId);
    const stillDirty =
      entry && entry.kind !== "viewer"
        ? entry.kind === "wiki" || entry.kind === "lok"
          ? entry.controller.isDocumentDirty()
          : entry.controller.isDirty()
        : false;
    if (stillDirty) {
      draftAutosave.setConflictPaused(targetDocId, false);
      draftAutosave.setHasLocalDraft(targetDocId, false);
      clearedRecoveryCount += 1;
      draftAutosave.notifyContentEdited(targetDocId);
      tabWorkspace.updateTabMeta(targetDocId, {
        dirty: true,
        hasLocalDraft: false,
      });
      refreshedDraftListCount += 1;
      return;
    }
    draftAutosave.markCleanAndClear(targetDocId, { clearLocalDraftFlag: true });
    clearedRecoveryCount += 1;
    tabWorkspace.updateTabMeta(targetDocId, {
      dirty: false,
      hasLocalDraft: false,
    });
    refreshedDraftListCount += 1;
  }

  wiki = new MarkdownWikiController({
    onDirtyChanged: (dirtyDocId, dirty) => {
      tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
    },
    onContentEdited: (editedDocId) => {
      draftAutosave.notifyContentEdited(editedDocId);
    },
    onDocumentSaved: (res) => {
      handleDocumentFullSaveCompleted(res.document_session_id);
    },
    ipc: {
      editorApplyEdit: async (req) => {
        rustServerText = req.operation.text;
        return sampleWikiBuffer(docId, req.operation.text, true);
      },
      editorIoSaveDocument: async (req) => {
        const snapshot = rustServerText;
        if (holdNextSave) {
          signalSaveEntered?.();
          await saveGate;
        }
        savedText = snapshot;
        return sampleSaveResponse(req.document_session_id);
      },
    },
  });

  try {
    wiki.openEditableBuffer(
      {
        document: {
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-still-dirty",
          opaque_blob_id: "blob-still-dirty",
          key_version: 1,
          document_version: 1,
          original_filename: "Spec.md",
          virtual_path: "/Spec.md",
          mime_hint: "text/markdown",
          access_mode: "editable",
          watermark_required: true,
        },
        buffer: sampleWikiBuffer(docId, rustServerText, true),
        watermark_spec: sampleWatermarkSpec(docId),
      },
      null,
      "sess-1",
    );

    openTabs.set(docId, { kind: "wiki", docId, controller: wiki });
    tabWorkspace.openOrFocusTab(
      {
        tabId: docId,
        documentSessionId: docId,
        workspaceId: "ws-1",
        resourceId: "res-still-dirty",
        filename: "Spec.md",
        virtualPath: "/Spec.md",
        mimeHint: "text/markdown",
        iconKind: "md",
        kind: "wiki",
        accessMode: "editable",
        dirty: true,
        hasLocalDraft: false,
        zoom: 1.0,
        statusSummary: "",
        watermarkVerified: true,
        tamperLocked: false,
      },
      env.doc.createElement("div"),
    );

    draftAutosave.registerDocument({
      documentSessionId: docId,
      workspaceId: "ws-1",
      resourceId: "res-still-dirty",
      editorKind: "MarkdownWiki",
      isEditable: () => wiki.getMode() === "editable",
      isDirty: () => wiki.isDocumentDirty(),
      isBusy: () => wiki.isBusy(),
      getMarkdownContent: () => wiki.getDraftText(),
    });

    // Save a pre-save local draft so we also prove the superseded hasLocalDraft
    // flag is cleared when the full save commits the earlier snapshot.
    draftAutosave.notifyContentEdited(docId);
    await timers.advanceBy(10_000);
    assert.equal(savedDraftPayloads.length, 1);
    assert.equal(draftAutosave.hasLocalDraft(docId), true);
    assert.equal(tabWorkspace.getTab(docId)?.hasLocalDraft, true);

    // Start in-flight full save, then edit & flush locally while save is held.
    const savePromise = wiki.saveDocumentAsync(false);
    await saveEnteredPromise;

    const textarea = wiki.getElement().querySelector(".wiki-editor-textarea");
    textarea.value = "# Spec v1\nConcurrent edit typed during full save";
    textarea.dispatchEvent({ type: "input" });
    await wiki.flushPendingEdit();

    // Resolve the held save -> onSaved -> onDocumentSaved -> handleDocumentFullSaveCompleted.
    releaseSave();
    assert.equal(await savePromise, true);
    assert.equal(savedText, "# Spec v1");

    // 1. Live dirty state & tab dirty dot preserved; superseded local draft flag cleared.
    assert.equal(wiki.isDocumentDirty(), true);
    assert.equal(
      tabWorkspace.getTab(docId)?.dirty,
      true,
      "tab.dirty MUST remain true when concurrent edit occurred during save",
    );
    assert.equal(
      tabWorkspace.getTab(docId)?.hasLocalDraft,
      false,
      "superseded pre-save hasLocalDraft must be cleared on full save",
    );
    assert.equal(draftAutosave.hasLocalDraft(docId), false);
    assert.equal(clearedRecoveryCount, 1);
    assert.equal(refreshedDraftListCount, 1);

    // 2. Requesting tab close MUST prompt for unsaved changes (NOT silently close!).
    const closeResult = await tabWorkspace.requestCloseTab(docId);
    assert.equal(
      closeResult,
      "prompted",
      "requestCloseTab must prompt instead of silently closing a still-dirty tab",
    );
    assert.equal(
      tabWorkspace.getDirtyClosePrompt()?.kind,
      "single_tab",
      "dirty close prompt must be active for the still-dirty tab",
    );
    assert.equal(
      closeConfirmedCount,
      0,
      "onCloseTabConfirmed must NOT be called when tab is still dirty",
    );
    await tabWorkspace.resolveDirtyClosePrompt("cancel");

    // 3. DraftAutosaveManager must have fresh timers armed and save the NEW concurrent edit.
    assert.ok(
      draftAutosave.getPendingTimerCount() > 0,
      "draftAutosave must have timers armed for the concurrent edit after full save",
    );
    await timers.advanceBy(10_000);
    assert.equal(
      savedDraftPayloads.length,
      2,
      "virtual timer tick must persist a fresh local draft for the concurrent edit",
    );
    assert.equal(
      savedDraftPayloads[1].markdown_content,
      "# Spec v1\nConcurrent edit typed during full save",
    );
    assert.equal(draftAutosave.hasLocalDraft(docId), true);
    assert.equal(tabWorkspace.getTab(docId)?.hasLocalDraft, true);

    // 4. Subsequent clean save takes the !stillDirty branch, marks clean, clears timers,
    //    and allows tabWorkspace.requestCloseTab(docId) to close without prompting.
    holdNextSave = false;
    assert.equal(await wiki.saveDocumentAsync(false), true);
    assert.equal(
      savedText,
      "# Spec v1\nConcurrent edit typed during full save",
    );
    assert.equal(wiki.isDocumentDirty(), false);
    assert.equal(tabWorkspace.getTab(docId)?.dirty, false);
    assert.equal(tabWorkspace.getTab(docId)?.hasLocalDraft, false);
    assert.equal(draftAutosave.getPendingTimerCount(), 0);
    assert.equal(await tabWorkspace.requestCloseTab(docId), "closed");
    assert.equal(closeConfirmedCount, 1);
  } finally {
    draftAutosave.cancelAll("test_cleanup");
    wiki.purgeLocalOnly("test_cleanup");
    env.restore();
  }
});

test("[#193] Round-1 UI regressions: H-3/H-4/H-5/M-6/M-7 main.ts wiring and reloadOnly conflict bar", () => {
  const env = createMockDomEnv();
  try {
    // 1. H-4: renderStorageConflictBar({ reloadOnly: true }) hides Save as Copy & Overwrite
    let copyClicks = 0;
    let overwriteClicks = 0;
    let reloadClicks = 0;
    const bar = renderStorageConflictBar({
      busy: false,
      reloadConfirmOpen: true,
      reloadOnly: true,
      onSaveAsCopy: () => {
        copyClicks += 1;
      },
      onRequestOverwrite: () => {
        overwriteClicks += 1;
      },
      onConfirmReloadLatest: () => {
        reloadClicks += 1;
      },
    });
    assert.equal(bar.getAttribute("data-conflict-reload-only"), "true");
    assert.equal(bar.querySelector('[data-conflict-action="save-as-copy"]'), null);
    assert.equal(bar.querySelector('[data-conflict-action="overwrite"]'), null);
    assert.equal(bar.querySelector('[data-conflict-reload-confirm="true"]'), null);
    assert.ok(
      bar
        .querySelector(".conflict-resolution-message")
        .textContent.includes(RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE),
    );
    bar.querySelector('[data-conflict-action="reload-latest"]').click();
    assert.equal(reloadClicks, 1);
    assert.equal(copyClicks, 0);
    assert.equal(overwriteClicks, 0);

    // 2. Static verification of main.ts Round-1 invariants (H-3, H-4, H-5, M-6, M-7, opened check)
    const mainSrc = fs
      .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    const restoreFn = mainSrc.slice(
      mainSrc.indexOf("async function executeRestoreTabDraft("),
      mainSrc.indexOf("async function handleDiscardTabDraft("),
    );
    const discardFn = mainSrc.slice(
      mainSrc.indexOf("async function handleDiscardTabDraft("),
      mainSrc.indexOf("function setTabConflictState("),
    );
    const copyFn = mainSrc.slice(
      mainSrc.indexOf("async function handleConflictSaveAsCopy("),
      mainSrc.indexOf("async function handleConflictReloadLatest("),
    );
    const reloadFn = mainSrc.slice(
      mainSrc.indexOf("async function handleConflictReloadLatest("),
      mainSrc.indexOf("function handleConflictRequestOverwrite("),
    );
    const overwriteFn = mainSrc.slice(
      mainSrc.indexOf("async function executeForceOverwrite("),
      mainSrc.indexOf("async function handleRecoverDraftFromHub("),
    );

    // M-6: restore & discard guard against inFlightConflictResolutions and discard preserves conflict pause
    assert.ok(restoreFn.includes("inFlightConflictResolutions.has(docId)"));
    assert.ok(discardFn.includes("inFlightConflictResolutions.has(docId)"));
    assert.ok(discardFn.includes("draftAutosave.setConflictPaused(docId, true)"));

    // H-5: flushPendingEdit failures are NOT swallowed in Save as Copy or Overwrite
    assert.equal(copyFn.includes("flushPendingEdit().catch("), false);
    assert.equal(overwriteFn.includes("flushPendingEdit().catch("), false);
    assert.ok(copyFn.includes("await entry.controller.flushPendingEdit();"));
    assert.ok(overwriteFn.includes("await entry.controller.flushPendingEdit();"));

    // M-7 + Low polish: inFlightConflictResolutions released before tree refresh / handleOpenDocument
    // and const opened = await handleOpenDocument(...) checked
    assert.ok(
      copyFn.indexOf("inFlightConflictResolutions.delete(docId);") <
        copyFn.indexOf("refreshWorkspaceTreeAfterKeyRefresh"),
    );
    assert.ok(copyFn.includes("const opened = await handleOpenDocument("));
    assert.match(copyFn, /if\s*\(\s*!opened\s*&&/);

    // H-3 + H-4 + M-7 in reload handler:
    // - !wmGate.ok fail-closes surface and clears local draft if resp.draft_deleted
    // - sessionMountFailed reconciles clean/draft state
    // - inFlightConflictResolutions released before await refreshSnapshot
    // - catch triggers void refreshSnapshot()
    const wmFailBlock = reloadFn.slice(
      reloadFn.indexOf("if (!wmGate.ok)"),
      reloadFn.indexOf("const wmSpec = watermarkCoordinator.getSpec"),
    );
    assert.ok(wmFailBlock.includes("if (resp.draft_deleted)"));
    assert.ok(wmFailBlock.includes("lockViewportFailClosed"));
    assert.ok(wmFailBlock.includes("lockFailClosed"));
    assert.ok(reloadFn.includes("entry.controller.isSessionMountFailed()"));
    assert.ok(
      reloadFn.indexOf("inFlightConflictResolutions.delete(docId);") <
        reloadFn.indexOf("await refreshSnapshot("),
    );
    const reloadCatchBlock = reloadFn.slice(reloadFn.indexOf("} catch (err) {"));
    assert.ok(reloadCatchBlock.includes("void refreshSnapshot();"));
  } finally {
    env.restore();
  }
});

test("[#193] Round-1 UI regression: EditorViewportController disables body controls during conflictActionBusy and updates watermarkRequired on applyReloadedBuffer escalation", async () => {
  const env = createMockDomEnv();
  try {
    const docId = "doc-basic-r1";
    const viewport = new EditorViewportController();
    let renderCalls = 0;

    // Seed Basic editor open with watermarkRequired = false initially
    const optionalSpec = {
      ...sampleWatermarkSpec(docId),
      watermark_required: false,
      server_verified: false,
    };
    const initialBuf = {
      document_session_id: docId,
      workspace_id: "ws-1",
      resource_id: "res-basic-r1",
      virtual_path: "/Notes.txt",
      original_filename: "Notes.txt",
      format: "txt",
      revision: 1,
      dirty: true,
      modified_at: "2026-12-14T00:00:00Z",
      content: { format: "txt", text: "Local draft text" },
      runtime: {
        health: "running",
        active_sessions: 1,
        max_document_bytes: 1024 * 1024,
        sandboxed: true,
      },
    };
    const openedOk = await viewport.openRecoveredBuffer(
      {
        document: {
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-basic-r1",
          opaque_blob_id: "blob-1",
          key_version: 1,
          document_version: 1,
          original_filename: "Notes.txt",
          virtual_path: "/Notes.txt",
          mime_hint: "text/plain",
          access_mode: "editable",
          watermark_required: false,
        },
        buffer: initialBuf,
        watermark_spec: optionalSpec,
      },
      () => {
        renderCalls += 1;
      },
      { watermarkRequired: false },
    );
    assert.equal(openedOk, true);

    const card = viewport.renderCard(false, () => {
      renderCalls += 1;
    });
    const textarea = card.querySelector("textarea");
    const applyBtn = Array.from(card.querySelectorAll("button")).find((b) =>
      b.textContent.includes("Apply Changes"),
    );
    assert.ok(textarea, "Basic editor textarea should be rendered");
    assert.ok(applyBtn, "Basic editor Apply Changes button should be rendered");

    // Type unsaved text, trigger conflict busy -> body controls must disable WITHOUT wiping textarea
    textarea.value = "User typed text in flight";
    viewport.setConflictState(STORAGE_CONFLICT_BANNER_MESSAGE);
    viewport.setConflictActionBusy(true);
    assert.equal(textarea.disabled, true, "textarea must disable while conflictActionBusy");
    assert.equal(applyBtn.disabled, true, "body Apply button must disable while conflictActionBusy");
    assert.equal(
      textarea.value,
      "User typed text in flight",
      "disabling body controls must preserve unsaved textarea value",
    );

    viewport.setConflictActionBusy(false);
    assert.equal(textarea.disabled, false, "textarea must re-enable after conflictActionBusy");
    assert.equal(applyBtn.disabled, false, "body Apply button must re-enable after conflictActionBusy");

    // Escalate watermark_required from false -> true via applyReloadedBuffer with verified spec
    const escalatedVerifiedSpec = {
      ...sampleWatermarkSpec(docId),
      watermark_required: true,
      server_verified: true,
    };
    const escalatedApplied = viewport.applyReloadedBuffer(
      { ...initialBuf, revision: 2, dirty: false },
      () => {
        renderCalls += 1;
      },
      { watermarkSpec: escalatedVerifiedSpec },
    );
    assert.equal(escalatedApplied, true);

    // Subsequent reload with unverified spec MUST now fail closed because state.watermarkRequired updated to true
    const unverifiedSpec = {
      ...sampleWatermarkSpec(docId),
      watermark_required: true,
      server_verified: false,
    };
    const blockedReload = viewport.applyReloadedBuffer(
      { ...initialBuf, revision: 3, dirty: false },
      () => {
        renderCalls += 1;
      },
      { watermarkSpec: unverifiedSpec },
    );
    assert.equal(
      blockedReload,
      false,
      "escalated watermarkRequired must fail closed if a subsequent reload lacks server verification",
    );
    assert.ok(renderCalls > 0);
  } finally {
    env.restore();
  }
});





