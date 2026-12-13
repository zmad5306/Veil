import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  discardDocumentDraft,
  formatIpcError,
  isDraftAccessRevokedError,
  isSessionEndedError,
  listRecoverableDrafts,
  restoreDocumentDraft,
  saveDocumentDraft,
} from "../src/ipc.ts";
import {
  DEFAULT_AUTOSAVE_DEBOUNCE_MS,
  DEFAULT_AUTOSAVE_MAX_INTERVAL_MS,
  detectDraftLiveVersionConflict,
  DRAFT_CONFLICT_WARNING_TEXT,
  DraftAutosaveManager,
  DraftConflictConfirmModalController,
  formatDraftAutosaveStatusLabel,
  renderDocumentRecoveryBanner,
} from "../src/draftAutosave.ts";
import { EditorViewportController } from "../src/editorViewport.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import { TabWorkspaceManager } from "../src/tabWorkspace.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";
import { JitAuthCoordinator } from "../src/jitAuth.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

// ---------------------------------------------------------------------------
// Minimal Pure-Node DOM & Virtual Timer Shims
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
    if (this.children.length === 0) {
      return this._textContent;
    }
    return this.children.map((c) => c.textContent).join("");
  }

  set textContent(val) {
    this.children = [];
    this._textContent = val === null || val === undefined ? "" : String(val);
  }

  get firstChild() {
    return this.children[0] ?? null;
  }

  get lastElementChild() {
    return this.children[this.children.length - 1] ?? null;
  }

  appendChild(child) {
    if (child.parentNode) {
      const idx = child.parentNode.children.indexOf(child);
      if (idx >= 0) child.parentNode.children.splice(idx, 1);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  replaceChildren(...nodes) {
    for (const c of this.children) {
      c.parentNode = null;
    }
    this.children = [];
    this._textContent = "";
    for (const n of nodes) {
      if (typeof n === "string") {
        this._textContent += n;
      } else if (n) {
        this.appendChild(n);
      }
    }
  }

  remove() {
    if (this.parentNode) {
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) this.parentNode.children.splice(idx, 1);
      this.parentNode = null;
    }
  }

  setAttribute(name, value) {
    const val = String(value);
    this.attributes.set(name, val);
    if (name === "id") this.id = val;
    if (name === "class") this.className = val;
    if (name === "tabindex") this.tabIndex = Number.parseInt(val, 10);
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener(type, fn) {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }

  dispatchEvent(event) {
    const evt = {
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      ...event,
    };
    const list = this.listeners.get(evt.type) ?? [];
    for (const fn of [...list]) {
      fn(evt);
    }
    return !evt.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: "click" });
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

  contains(other) {
    if (other === this) return true;
    for (const c of this.children) {
      if (c.contains(other)) return true;
    }
    return false;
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
      drawImage() {},
      save() {},
      restore() {},
      scale() {},
      translate() {},
      strokeRect() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      stroke() {},
      createImageData(w, h) {
        return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
      },
    };
  }

  querySelector(selector) {
    return findFirst(this, selector);
  }

  querySelectorAll(selector) {
    return findAll(this, selector);
  }
}

function matchesSimpleSelector(node, selector) {
  if (selector.startsWith("[") && selector.endsWith("]")) {
    const inner = selector.slice(1, -1);
    const eq = inner.indexOf("=");
    if (eq === -1) {
      return node.getAttribute(inner) !== null;
    }
    const key = inner.slice(0, eq).trim();
    const rawVal = inner.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    return node.getAttribute(key) === rawVal;
  }
  if (selector.startsWith(".")) {
    return node.classList.contains(selector.slice(1));
  }
  if (selector.startsWith("#")) {
    return node.id === selector.slice(1);
  }
  return node.tagName === selector.toUpperCase();
}

function findAll(root, selector, out = []) {
  for (const child of root.children) {
    if (matchesSimpleSelector(child, selector)) {
      out.push(child);
    }
    findAll(child, selector, out);
  }
  return out;
}

function findFirst(root, selector) {
  return findAll(root, selector)[0] ?? null;
}

function installMockDomEnv() {
  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevNode = globalThis.Node;

  const doc = {
    activeElement: null,
    body: null,
    documentElement: null,
    listeners: new Map(),
    createElement(tag) {
      return new MockElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return new MockElement(tag, doc);
    },
    createTextNode(text) {
      const node = new MockElement("#text", doc);
      node._textContent = String(text ?? "");
      return node;
    },
    addEventListener(type, fn) {
      const list = doc.listeners.get(type) ?? [];
      list.push(fn);
      doc.listeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = doc.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    getElementById(id) {
      return doc.body ? findFirst(doc.body, `#${id}`) : null;
    },
  };
  doc.body = new MockElement("body", doc);
  doc.documentElement = new MockElement("html", doc);

  const winListeners = new Map();
  const win = {
    document: doc,
    devicePixelRatio: 1,
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener(type, fn) {
      const list = winListeners.get(type) ?? [];
      list.push(fn);
      winListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    print() {},
  };

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.Node = { ELEMENT_NODE: 1, TEXT_NODE: 3 };

  return {
    doc,
    win,
    setTauriInvoke(handler) {
      const internals = {
        invoke: async (cmd, args) => handler(cmd, args),
        transformCallback: () => 1,
        unregisterCallback: () => {},
      };
      const eventInternals = {
        unregisterListener: () => {},
      };
      globalThis.__TAURI_INTERNALS__ = internals;
      globalThis.__TAURI_EVENT_PLUGIN_INTERNALS__ = eventInternals;
      win.__TAURI_INTERNALS__ = internals;
      win.__TAURI_EVENT_PLUGIN_INTERNALS__ = eventInternals;
    },
    restore() {
      globalThis.document = prevDocument;
      globalThis.window = prevWindow;
      globalThis.__TAURI_INTERNALS__ = prevTauri;
      globalThis.Node = prevNode;
    },
  };
}

function createVirtualTimers() {
  let now = 0;
  let nextId = 1;
  const scheduled = new Map();

  const setTimeoutFn = (fn, ms = 0) => {
    const id = nextId++;
    scheduled.set(id, { id, fn, runAt: now + Math.max(0, ms) });
    return id;
  };
  const clearTimeoutFn = (id) => {
    scheduled.delete(id);
  };

  async function flushMicrotasks(rounds = 6) {
    for (let i = 0; i < rounds; i += 1) {
      await Promise.resolve();
    }
  }

  async function advanceBy(ms) {
    const target = now + ms;
    while (true) {
      let earliest = null;
      for (const task of scheduled.values()) {
        if (task.runAt <= target) {
          if (!earliest || task.runAt < earliest.runAt || (task.runAt === earliest.runAt && task.id < earliest.id)) {
            earliest = task;
          }
        }
      }
      if (!earliest) {
        break;
      }
      scheduled.delete(earliest.id);
      now = earliest.runAt;
      earliest.fn();
      await flushMicrotasks();
    }
    now = target;
    await flushMicrotasks();
  }

  return {
    setTimeoutFn,
    clearTimeoutFn,
    advanceBy,
    flushMicrotasks,
    pendingCount: () => scheduled.size,
  };
}

function makeAuthenticatedSession(overrides = {}) {
  return {
    status: "authenticated",
    server_url: "http://127.0.0.1:8080",
    user_id: "usr-1",
    username: "alice@example.com",
    session_id: "sess-111",
    role: "member",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev-1",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeOpenDocumentDto(overrides = {}) {
  return {
    document_session_id: "doc-sess-1",
    workspace_id: "ws-1",
    resource_id: "res-1",
    opaque_blob_id: "blob-v1",
    key_version: 2,
    cipher_suite: "xchacha20-poly1305",
    claim_id: "clm-1",
    server_key_id: "sk-1",
    access_mode: "editable",
    watermark_required: true,
    original_filename: "notes.txt",
    virtual_path: "/notes.txt",
    mime_hint: "text/plain",
    document_version: 5,
    plaintext_bytes: 24,
    plaintext_sha256: "abc123",
    created_at: "2026-12-13T10:00:00Z",
    modified_at: "2026-12-13T10:05:00Z",
    opened_at: "2026-12-13T10:06:00Z",
    claim_expires_at: "2099-01-01T00:00:00Z",
    ...overrides,
  };
}

function makeWatermarkSpec(docId, overrides = {}) {
  return {
    document_session_id: docId,
    watermark_required: true,
    server_verified: true,
    server_time_utc_ms: 1700000000000,
    claim_expires_at: "2099-01-01T00:00:00Z",
    display_lines: ["alice@example.com", "2026-12-13"],
    opacity: 0.14,
    angle_deg: -30,
    density: "normal",
    color_mode: "auto",
    ...overrides,
  };
}

function makeEditorBuffer(overrides = {}) {
  return {
    document_session_id: "doc-sess-1",
    workspace_id: "ws-1",
    resource_id: "res-1",
    original_filename: "notes.txt",
    virtual_path: "/notes.txt",
    format: "txt",
    revision: 1,
    dirty: false,
    plaintext_bytes: 12,
    plaintext_sha256: "sha-1",
    modified_at: "2026-12-13T10:05:00Z",
    runtime: {
      health: "healthy",
      active_editor_sessions: 1,
      restart_count: 0,
    },
    content: {
      format: "txt",
      text: "Hello world!",
    },
    ...overrides,
  };
}

function makeLokOpenedResponse(docId, filename = "budget.docx") {
  const doc = makeOpenDocumentDto({
    document_session_id: docId,
    original_filename: filename,
    virtual_path: `/${filename}`,
    mime_hint:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  });
  return {
    document: doc,
    format: "docx",
    metadata: {
      doc_type: "text",
      width_twips: 12240,
      height_twips: 15840,
      parts: [{ index: 0, name: "Page 1", width_twips: 12240, height_twips: 15840 }],
      active_part: 0,
    },
    watermark_spec: makeWatermarkSpec(docId),
    initial_events: [],
  };
}

function makeWorkspaceTree(wsId = "ws-1") {
  const entries = [
    {
      resource_id: "res-closed-1",
      name: "Q4 Plan.docx",
      folder_path: "/",
      virtual_path: "/Q4 Plan.docx",
      opaque_blob_id: "blob-closed-1",
      size_bytes: 1024,
      mime_hint:
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      effective_permission: "edit",
      permission_reason: "capability_editable",
      hydration: "hydrated",
      sync_status: "synced",
      conflict_blobs: [],
    },
    {
      resource_id: "res-open-1",
      name: "OpenNotes.md",
      folder_path: "/",
      virtual_path: "/OpenNotes.md",
      opaque_blob_id: "blob-open-1",
      size_bytes: 256,
      mime_hint: "text/markdown",
      effective_permission: "edit",
      permission_reason: "capability_editable",
      hydration: "hydrated",
      sync_status: "synced",
      conflict_blobs: [],
    },
  ];
  return {
    workspace_id: wsId,
    display_name: "Engineering",
    manifest_revision: 1,
    manifest_blob_id: "m-1",
    access_mode: "editable",
    total_files: entries.length,
    total_folders: 0,
    editable_file_count: entries.length,
    view_only_file_count: 0,
    conflict_file_count: 0,
    nodes: entries.map((e) => ({
      kind: "file",
      name: e.name,
      virtual_path: e.virtual_path,
      resource_id: e.resource_id,
      opaque_blob_id: e.opaque_blob_id,
      size_bytes: e.size_bytes,
      mime_hint: e.mime_hint,
      effective_permission: e.effective_permission,
      permission_reason: e.permission_reason,
      hydration: e.hydration,
      sync_status: e.sync_status,
      conflict_blobs: [],
    })),
    entries,
    unindexed_blobs: [],
    purged_previous_document_sessions: 0,
    sync_snapshot: {
      workspace_id: wsId,
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Typed IPC Wrappers & Error Mappings (Part 1)
// ---------------------------------------------------------------------------

test("Part 1: draft IPC wrappers send exact { request } snake_case payloads & PascalCase DraftEditorKind, and formatIpcError maps draft_access_revoked cleanly", async () => {
  const env = installMockDomEnv();
  const calls = [];
  try {
    env.setTauriInvoke((cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "save_document_draft") {
        return {
          draft_id: "drf_abc123",
          workspace_id: "ws-1",
          resource_id: "res-1",
          editor_kind: args.request.editor_kind ?? "Basic",
          updated_at: "2026-12-13T17:00:00Z",
          ciphertext_bytes: 512,
          kem_algorithm: "HybridPQ",
          saved: true,
          skipped_unchanged: false,
        };
      }
      if (cmd === "list_recoverable_drafts") {
        return { drafts: [], pruned_expired_count: 0, vault_unlocked: true };
      }
      if (cmd === "restore_document_draft") {
        return {
          document: makeOpenDocumentDto(),
          draft_id: "drf_abc123",
          editor_kind: "Basic",
          dirty: true,
          live_version_changed: false,
          draft_saved_at: "2026-12-13T17:00:00Z",
          base_blob_id: null,
          base_blob_version: 5,
          base_key_version: 2,
          live_blob_id: "blob-v1",
          live_document_version: 5,
          live_key_version: 2,
          editor_buffer: makeEditorBuffer({ dirty: true }),
        };
      }
      if (cmd === "discard_document_draft") {
        return {
          draft_id: "drf_abc123",
          workspace_id: "ws-1",
          resource_id: "res-1",
          deleted: true,
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    const saveRes = await saveDocumentDraft({
      document_session_id: "doc-1",
      expected_session_id: "sess-1",
      editor_kind: "MarkdownWiki",
      markdown_content: "# Draft heading",
    });
    assert.equal(saveRes.saved, true);
    assert.equal(calls[0].cmd, "save_document_draft");
    assert.deepEqual(calls[0].args, {
      request: {
        document_session_id: "doc-1",
        expected_session_id: "sess-1",
        editor_kind: "MarkdownWiki",
        markdown_content: "# Draft heading",
      },
    });

    await listRecoverableDrafts();
    assert.equal(calls[1].cmd, "list_recoverable_drafts");
    assert.deepEqual(calls[1].args, { request: {} });

    const restoreRes = await restoreDocumentDraft({
      workspace_id: "ws-1",
      resource_id: "res-1",
      document_session_id: "doc-1",
      expected_session_id: "sess-1",
      target_editor: "RichOffice",
    });
    assert.equal(restoreRes.dirty, true);
    assert.equal(restoreRes.base_blob_id, null);
    assert.equal(calls[2].cmd, "restore_document_draft");
    assert.equal(calls[2].args.request.target_editor, "RichOffice");

    const discardRes = await discardDocumentDraft({
      workspace_id: "ws-1",
      resource_id: "res-1",
      expected_session_id: "sess-1",
    });
    assert.equal(discardRes.deleted, true);
    assert.equal(calls[3].cmd, "discard_document_draft");

    const revokedErr = {
      code: "draft_access_revoked",
      message: "draft access revoked (revoked): local encrypted draft wiped",
    };
    assert.equal(isDraftAccessRevokedError(revokedErr), true);
    assert.equal(isDraftAccessRevokedError({ code: "vault_locked", message: "locked" }), false);
    const formatted = formatIpcError(revokedErr);
    assert.equal(
      formatted,
      "This draft was removed because you no longer have edit access to this document.",
    );
    assert.equal(isSessionEndedError({ code: "session_locked", message: "locked" }), true);
    assert.equal(isSessionEndedError({ code: "not_authenticated", message: "signed out" }), true);
    assert.equal(isSessionEndedError({ code: "UNAUTHORIZED", status: 401, message: "expired" }), true);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 2. Quiet Debounced Autosave (10s debounce + 30s max interval) & All 3 Editors
// ---------------------------------------------------------------------------

test("Part 2: DraftAutosaveManager enforces 10s quiet debounce and 30s max interval while continuously typing", async () => {
  const timers = createVirtualTimers();
  const savedRequests = [];
  const statuses = [];
  let session = makeAuthenticatedSession();

  const manager = new DraftAutosaveManager({
    saveDocumentDraft: async (req) => {
      savedRequests.push(req);
      return {
        draft_id: "drf_1",
        workspace_id: "ws-1",
        resource_id: "res-1",
        editor_kind: req.editor_kind ?? "Basic",
        updated_at: "2026-12-13T17:10:00Z",
        ciphertext_bytes: 256,
        kem_algorithm: "HybridPQ",
        saved: true,
        skipped_unchanged: false,
      };
    },
    getSession: () => session,
    isDisplayProtectionBlocked: () => false,
    isTabOpen: () => true,
    onStatusChanged: (_docId, snap) => {
      statuses.push(snap.status);
    },
    onSessionEnded: () => {},
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  assert.equal(DEFAULT_AUTOSAVE_DEBOUNCE_MS, 10_000);
  assert.equal(DEFAULT_AUTOSAVE_MAX_INTERVAL_MS, 30_000);

  manager.registerDocument({
    documentSessionId: "doc-1",
    workspaceId: "ws-1",
    resourceId: "res-1",
    editorKind: "Basic",
    isEditable: () => true,
    isDirty: () => true,
    isBusy: () => false,
  });

  // Debounce resets at t=0, t=5s, t=9s -> does NOT fire at t=10s, fires once at t=19s
  manager.notifyContentEdited("doc-1");
  await timers.advanceBy(5_000);
  manager.notifyContentEdited("doc-1");
  await timers.advanceBy(4_000);
  manager.notifyContentEdited("doc-1");
  await timers.advanceBy(1_000); // t=10s
  assert.equal(savedRequests.length, 0, "debounce must not fire early at t=10s");
  await timers.advanceBy(9_000); // t=19s
  assert.equal(savedRequests.length, 1, "debounce must fire 10s after last edit");
  assert.equal(savedRequests[0].editor_kind, "Basic");
  assert.equal("markdown_content" in savedRequests[0], false, "Basic must omit markdown_content");
  assert.deepEqual(statuses.slice(-2), ["saving", "saved"]);

  // Continuous typing every 5s forces a max-interval autosave at 30s
  for (let i = 0; i < 6; i += 1) {
    manager.notifyContentEdited("doc-1");
    await timers.advanceBy(5_000);
  }
  assert.equal(savedRequests.length, 2, "30s max interval must force autosave during continuous typing");
  assert.equal(manager.getPendingTimerCount(), 0);
});

test("Part 2: All 3 editors (Basic, LOK Rich Office, Markdown Wiki) wire autosave edits, status pills, markdown_content exclusivity, and clear on Full Save", async () => {
  const env = installMockDomEnv();
  const timers = createVirtualTimers();
  const saveDraftCalls = [];
  const session = makeAuthenticatedSession();
  try {
    env.setTauriInvoke((cmd) => {
      if (cmd === "plugin:event|listen") return 1;
      if (cmd === "plugin:event|unlisten") return undefined;
      if (cmd === "lok_render_tile") return new Uint8Array(64 * 64 * 4);
      if (cmd === "lok_post_key") return undefined;
      if (cmd === "lok_save_document") {
        return {
          document_session_id: "doc-lok",
          workspace_id: "ws-1",
          resource_id: "res-lok",
          previous_opaque_blob_id: "b1",
          opaque_blob_id: "b2",
          blob_version: "2",
          previous_key_version: 1,
          key_version: 1,
          rotated: false,
          nonce_refreshed: true,
          cipher_suite: "xchacha20-poly1305",
          document_version: 2,
          plaintext_bytes: 100,
          ciphertext_bytes: 200,
          plaintext_sha256: "sha2",
          modified_at: "2026-12-13T17:12:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 1,
          closed_after_save: false,
          purged_targets: 0,
        };
      }
      throw new Error(`Unexpected invoke: ${cmd}`);
    });

    const openDocs = new Set(["doc-basic", "doc-lok", "doc-wiki"]);
    const statusByDoc = new Map();

    const basicCtrl = new EditorViewportController();
    const lokCtrl = new LokEditorController({
      ipc: {
        lokRenderTile: async () => new Uint8Array(4 * 4 * 4),
        lokPostKey: async () => undefined,
        lokSaveDocument: async () => ({
          document_session_id: "doc-lok",
          workspace_id: "ws-1",
          resource_id: "res-lok",
          previous_opaque_blob_id: "b1",
          opaque_blob_id: "b2",
          blob_version: "2",
          previous_key_version: 1,
          key_version: 1,
          rotated: false,
          nonce_refreshed: true,
          cipher_suite: "xchacha20-poly1305",
          document_version: 2,
          plaintext_bytes: 100,
          ciphertext_bytes: 200,
          plaintext_sha256: "sha2",
          modified_at: "2026-12-13T17:12:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 1,
          closed_after_save: false,
          purged_targets: 0,
        }),
        onLokEvent: async () => () => {},
      },
      onContentEdited: (docId) => manager.notifyContentEdited(docId),
      onDocumentSaved: (res) => manager.markCleanAndClear(res.document_session_id, { clearLocalDraftFlag: true }),
    });
    const wikiCtrl = new MarkdownWikiController({
      ipc: {
        editorApplyEdit: async (req) =>
          makeEditorBuffer({
            document_session_id: req.document_session_id,
            original_filename: "Guide.md",
            virtual_path: "/Guide.md",
            format: "markdown",
            dirty: true,
            content: { format: "markdown", text: req.operation.text },
          }),
        editorIoSaveDocument: async (req) => ({
          document_session_id: req.document_session_id,
          workspace_id: "ws-1",
          resource_id: "res-wiki",
          previous_opaque_blob_id: "b1",
          opaque_blob_id: "b2",
          blob_version: "2",
          previous_key_version: 1,
          key_version: 1,
          rotated: false,
          nonce_refreshed: true,
          cipher_suite: "xchacha20-poly1305",
          document_version: 2,
          plaintext_bytes: 20,
          ciphertext_bytes: 64,
          plaintext_sha256: "sha-w",
          modified_at: "2026-12-13T17:13:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 1,
          closed_after_save: false,
          purged_targets: 0,
        }),
      },
      onContentEdited: (docId) => manager.notifyContentEdited(docId),
      onDocumentSaved: (res) => manager.markCleanAndClear(res.document_session_id, { clearLocalDraftFlag: true }),
    });

    const manager = new DraftAutosaveManager({
      saveDocumentDraft: async (req) => {
        saveDraftCalls.push(req);
        return {
          draft_id: `drf_${req.document_session_id}`,
          workspace_id: "ws-1",
          resource_id: req.document_session_id,
          editor_kind: req.editor_kind ?? "Basic",
          updated_at: "2026-12-13T17:10:00Z",
          ciphertext_bytes: 300,
          kem_algorithm: "HybridPQ",
          saved: true,
          skipped_unchanged: false,
        };
      },
      getSession: () => session,
      isDisplayProtectionBlocked: () => false,
      isTabOpen: (docId) => openDocs.has(docId),
      onStatusChanged: (docId, snap) => {
        statusByDoc.set(docId, snap);
        if (docId === "doc-basic") basicCtrl.setDraftStatus(snap);
        if (docId === "doc-lok") lokCtrl.setDraftStatus(snap);
        if (docId === "doc-wiki") wikiCtrl.setDraftStatus(snap);
      },
      onSessionEnded: () => {},
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });

    // --- 1. Basic Editor ---
    let basicBuffer = makeEditorBuffer({ document_session_id: "doc-basic" });
    await basicCtrl.openInEmbeddedEditor(
      "doc-basic",
      session.session_id,
      () => {},
      {
        watermarkRequired: true,
        onContentEdited: (docId) => manager.notifyContentEdited(docId),
        ipc: {
          editorOpenSession: async () => basicBuffer,
          getDocumentWatermarkSpec: async () => makeWatermarkSpec("doc-basic"),
          editorApplyEdit: async (req) => {
            basicBuffer = {
              ...basicBuffer,
              dirty: true,
              revision: basicBuffer.revision + 1,
              content: { format: "txt", text: req.operation.text },
            };
            return basicBuffer;
          },
        },
      },
    );
    manager.registerDocument({
      documentSessionId: "doc-basic",
      workspaceId: "ws-1",
      resourceId: "res-basic",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => basicCtrl.isDirty(),
      isBusy: () => basicCtrl.isBusy(),
    });
    const basicCard = basicCtrl.renderCard(false, () => {});
    const basicTextarea = basicCard.querySelector("textarea");
    assert.ok(basicTextarea, "Basic editor must render textarea");
    basicTextarea.value = "Updated basic text";
    const applyBtn = findAll(basicCard, "button").find((b) =>
      b.textContent.includes("Apply"),
    );
    assert.ok(applyBtn, "Basic editor must have Apply button");
    applyBtn.click();
    await timers.flushMicrotasks();
    await timers.advanceBy(10_000);
    assert.equal(saveDraftCalls.length, 1);
    assert.equal(saveDraftCalls[0].editor_kind, "Basic");
    assert.equal("markdown_content" in saveDraftCalls[0], false);
    const updatedBasicCard = basicCtrl.renderCard(false, () => {});
    const basicPill = updatedBasicCard.querySelector('[data-draft-autosave-status="saved"]');
    assert.ok(basicPill, "Basic editor save bar must render Draft saved locally pill");
    assert.equal(basicPill.textContent, "Draft saved locally");

    // --- 2. Rich Office (LOK) Editor ---
    const lokOpened = makeLokOpenedResponse("doc-lok");
    await lokCtrl.openOpenedDocument(lokOpened, session.session_id);
    manager.registerDocument({
      documentSessionId: "doc-lok",
      workspaceId: "ws-1",
      resourceId: "res-lok",
      editorKind: "RichOffice",
      isEditable: () => true,
      isDirty: () => lokCtrl.isDocumentDirty(),
      isBusy: () => lokCtrl.isBusy(),
    });
    await lokCtrl.postKeyEvent("key_input", 65, 65);
    await timers.advanceBy(10_000);
    assert.equal(saveDraftCalls.length, 2);
    assert.equal(saveDraftCalls[1].editor_kind, "RichOffice");
    assert.equal("markdown_content" in saveDraftCalls[1], false);
    const lokPill = lokCtrl.getElement().querySelector('[data-draft-autosave-status="saved"]');
    assert.ok(lokPill, "LOK save bar must render Draft saved locally pill");
    assert.equal(lokPill.textContent, "Draft saved locally");
    await lokCtrl.saveDocumentAsync(false);
    assert.equal(
      lokCtrl.getElement().querySelector('[data-draft-autosave-status="idle"]') !== null,
      true,
      "LOK full Save must clear draft status pill",
    );

    // --- 3. Markdown Wiki Editor ---
    wikiCtrl.openEditableBuffer(
      {
        document: makeOpenDocumentDto({
          document_session_id: "doc-wiki",
          original_filename: "Guide.md",
          virtual_path: "/Guide.md",
          mime_hint: "text/markdown",
        }),
        buffer: makeEditorBuffer({
          document_session_id: "doc-wiki",
          original_filename: "Guide.md",
          virtual_path: "/Guide.md",
          format: "markdown",
          content: { format: "markdown", text: "# Initial" },
        }),
        watermark_spec: makeWatermarkSpec("doc-wiki"),
      },
      null,
      session.session_id,
    );
    manager.registerDocument({
      documentSessionId: "doc-wiki",
      workspaceId: "ws-1",
      resourceId: "res-wiki",
      editorKind: "MarkdownWiki",
      isEditable: () => wikiCtrl.getMode() === "editable",
      isDirty: () => wikiCtrl.isDocumentDirty(),
      isBusy: () => wikiCtrl.isBusy(),
      getMarkdownContent: () => wikiCtrl.getDraftText(),
    });
    const wikiTextarea = wikiCtrl.getElement().querySelector("textarea");
    assert.ok(wikiTextarea, "Wiki editor must render textarea");
    wikiTextarea.value = "# Updated Wiki Draft";
    wikiTextarea.dispatchEvent({ type: "input" });
    await timers.advanceBy(10_000);
    assert.equal(saveDraftCalls.length, 3);
    assert.equal(saveDraftCalls[2].editor_kind, "MarkdownWiki");
    assert.equal(saveDraftCalls[2].markdown_content, "# Updated Wiki Draft");
    const wikiPill = wikiCtrl.getElement().querySelector('[data-draft-autosave-status="saved"]');
    assert.ok(wikiPill, "Wiki save bar must render Draft saved locally pill");
    assert.equal(wikiPill.textContent, "Draft saved locally");
    await wikiCtrl.saveDocumentAsync(false);
    assert.equal(
      wikiCtrl.getElement().querySelector('[data-draft-autosave-status="saved"]'),
      null,
      "Wiki full Save must clear draft status pill",
    );
    lokCtrl.purgeLocalOnly("test_cleanup");
    wikiCtrl.purgeLocalOnly("test_cleanup");
    basicCtrl.wipeForPurge("test_cleanup");
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 3. Strict Guards, Quiet Failure, 7 Teardown Paths & Post-Await Continuity
// ---------------------------------------------------------------------------

test("Part 2: Strict autosave guards skip cleanly, transient errors pause quietly without TOTP, and all 7 teardown events cancel timers", async () => {
  const timers = createVirtualTimers();
  let saveCalls = 0;
  let sessionEndedCalls = 0;
  let dirty = true;
  let editable = true;
  let busy = false;
  let displayBlocked = false;
  let tabOpen = true;
  let session = makeAuthenticatedSession();
  let failWith = null;
  const statuses = [];

  const manager = new DraftAutosaveManager({
    saveDocumentDraft: async (req) => {
      saveCalls += 1;
      if (failWith) throw failWith;
      return {
        draft_id: "drf_g",
        workspace_id: "ws-1",
        resource_id: "res-1",
        editor_kind: req.editor_kind ?? "Basic",
        updated_at: "2026-12-13T17:15:00Z",
        ciphertext_bytes: 128,
        kem_algorithm: "HybridPQ",
        saved: true,
        skipped_unchanged: false,
      };
    },
    getSession: () => session,
    isDisplayProtectionBlocked: () => displayBlocked,
    isTabOpen: () => tabOpen,
    onStatusChanged: (_docId, snap) => statuses.push(snap.status),
    onSessionEnded: () => {
      sessionEndedCalls += 1;
    },
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  manager.registerDocument({
    documentSessionId: "doc-g",
    workspaceId: "ws-1",
    resourceId: "res-1",
    editorKind: "Basic",
    isEditable: () => editable,
    isDirty: () => dirty,
    isBusy: () => busy,
  });

  // Guard 1: clean doc
  dirty = false;
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  dirty = true;
  // Guard 2: view-only doc
  editable = false;
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  editable = true;
  // Guard 3: busy (Full Save / restore in flight)
  busy = true;
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  busy = false;
  // Guard 4: vault locked in RAM
  session = makeAuthenticatedSession({ vault_unlocked: false });
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  // Guard 5: unauthenticated/locked session
  session = makeAuthenticatedSession({ status: "locked", vault_unlocked: false });
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  session = makeAuthenticatedSession({ vault_unlocked: true });
  // Guard 6: display protection blocked
  displayBlocked = true;
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  displayBlocked = false;
  assert.equal(saveCalls, 0, "all 6 pre-flight guards must block IPC calls");

  // Quiet transient failure -> "paused" pill, NO TOTP prompt
  failWith = { code: "io_error", message: "disk busy" };
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  assert.equal(statuses[statuses.length - 1], "paused");
  assert.equal(formatDraftAutosaveStatusLabel("paused"), "Draft autosave paused");
  assert.equal(sessionEndedCalls, 0);

  // TOTP step-up required error -> pauses quietly without prompting TOTP or ending session
  let jitPromptOpened = false;
  const jitGuard = new JitAuthCoordinator({
    getSession: () => session,
    setSession: (next) => {
      session = next;
    },
    onStateChanged: () => {
      if (jitGuard.isPromptOpen()) jitPromptOpened = true;
    },
    unlockVault: async () => session,
    verifyTotp: async () => session,
  });
  failWith = { code: "TOTP_STEP_UP_REQUIRED", message: "step-up required" };
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  assert.equal(statuses[statuses.length - 1], "paused");
  assert.equal(jitPromptOpened, false, "autosave must NEVER open a TOTP/JIT prompt");
  assert.equal(jitGuard.isPromptOpen(), false);
  assert.equal(sessionEndedCalls, 0);

  // Session ended error -> triggers onSessionEnded (refreshSnapshot)
  failWith = { code: "session_locked", message: "session locked" };
  assert.equal(await manager.flushDocumentNow("doc-g"), false);
  assert.equal(sessionEndedCalls, 1);
  assert.equal(statuses[statuses.length - 1], "idle");
  failWith = null;

  // All 7 teardown paths immediately cancel pending timers
  const teardownReasons = [
    () => manager.unregisterDocument("doc-g"),
    () => manager.markCleanAndClear("doc-g", { clearLocalDraftFlag: true }),
    () => manager.cancelAll("lock_session"),
    () => manager.cancelAll("logout"),
    () => manager.cancelAll("session_purged"),
    () => manager.cancelAll("workspace_switch"),
    () => manager.cancelAll("display_protection_blocked"),
  ];
  for (const teardown of teardownReasons) {
    manager.registerDocument({
      documentSessionId: "doc-g",
      workspaceId: "ws-1",
      resourceId: "res-1",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
    });
    manager.notifyContentEdited("doc-g");
    assert.equal(manager.getPendingTimerCount(), 2, "debounce + max timer must be armed");
    teardown();
    assert.equal(manager.getPendingTimerCount(), 0, "teardown must cancel all timers");
    assert.equal(timers.pendingCount(), 0, "virtual timer queue must be empty");
  }
});

test("Part 2: Post-await continuity guards block late saveDocumentDraft UI mutations on session change, display block, or tab close", async () => {
  const timers = createVirtualTimers();
  let resolveIpc;
  let session = makeAuthenticatedSession({ session_id: "sess-A" });
  let displayBlocked = false;
  let tabOpen = true;
  const statuses = [];

  const manager = new DraftAutosaveManager({
    saveDocumentDraft: () =>
      new Promise((resolve) => {
        resolveIpc = resolve;
      }),
    getSession: () => session,
    isDisplayProtectionBlocked: () => displayBlocked,
    isTabOpen: () => tabOpen,
    onStatusChanged: (_docId, snap) => statuses.push(snap.status),
    onSessionEnded: () => {},
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  });

  manager.registerDocument({
    documentSessionId: "doc-c",
    workspaceId: "ws-1",
    resourceId: "res-1",
    editorKind: "Basic",
    isEditable: () => true,
    isDirty: () => true,
    isBusy: () => false,
  });

  const inFlight = manager.flushDocumentNow("doc-c");
  assert.equal(statuses[statuses.length - 1], "saving");
  // Session changes mid-flight
  session = makeAuthenticatedSession({ session_id: "sess-B" });
  resolveIpc({
    draft_id: "drf_c",
    workspace_id: "ws-1",
    resource_id: "res-1",
    editor_kind: "Basic",
    updated_at: "2026-12-13T17:20:00Z",
    ciphertext_bytes: 200,
    kem_algorithm: "HybridPQ",
    saved: true,
    skipped_unchanged: false,
  });
  assert.equal(await inFlight, false);
  assert.equal(
    statuses.includes("saved"),
    false,
    "late resolve after session_id change must NOT emit saved status",
  );
  assert.equal(manager.hasLocalDraft("doc-c"), false);

  // Display protection trips mid-flight
  session = makeAuthenticatedSession({ session_id: "sess-B" });
  const inFlight2 = manager.flushDocumentNow("doc-c");
  displayBlocked = true;
  resolveIpc({
    draft_id: "drf_c",
    workspace_id: "ws-1",
    resource_id: "res-1",
    editor_kind: "Basic",
    updated_at: "2026-12-13T17:21:00Z",
    ciphertext_bytes: 200,
    kem_algorithm: "HybridPQ",
    saved: true,
    skipped_unchanged: false,
  });
  assert.equal(await inFlight2, false);
  assert.equal(statuses.includes("saved"), false);

  // Tab closes mid-flight (`isTabOpen` flips false before resolve)
  displayBlocked = false;
  tabOpen = true;
  const inFlight3 = manager.flushDocumentNow("doc-c");
  tabOpen = false;
  resolveIpc({
    draft_id: "drf_c",
    workspace_id: "ws-1",
    resource_id: "res-1",
    editor_kind: "Basic",
    updated_at: "2026-12-13T17:22:00Z",
    ciphertext_bytes: 200,
    kem_algorithm: "HybridPQ",
    saved: true,
    skipped_unchanged: false,
  });
  assert.equal(await inFlight3, false);
  assert.equal(
    statuses.includes("saved"),
    false,
    "late resolve after tab closes must NOT emit saved status",
  );
  assert.equal(manager.hasLocalDraft("doc-c"), false);
});

// ---------------------------------------------------------------------------
// 4. Per-Document Recovery Banner, Conflict Warning, JIT Unlock, Re-Key & Discard
// ---------------------------------------------------------------------------

test("Part 3: Per-document recovery banner mounts outside watermark hosts, detects conflicts, routes Restore via JIT vault unlock -> dirty=true, re-keys diverged session IDs, and handles Discard", async () => {
  const env = installMockDomEnv();
  try {
    const liveDoc = makeOpenDocumentDto({
      document_session_id: "doc-old",
      opaque_blob_id: "blob-v2",
      document_version: 6,
      key_version: 2,
    });
    const draftSummary = {
      draft_id: "drf_1",
      workspace_id: "ws-1",
      resource_id: "res-1",
      updated_at: "2026-12-13T16:00:00Z",
      saved_at: "2026-12-13T16:00:00Z",
      ciphertext_bytes: 340,
      kem_algorithm: "HybridPQ",
      metadata_locked: false,
      original_filename: "notes.txt",
      base_blob_id: "blob-v1",
      base_blob_version: 5,
      base_key_version: 2,
    };
    assert.equal(
      detectDraftLiveVersionConflict(draftSummary, liveDoc),
      true,
      "version mismatch must pre-detect live_version_changed conflict",
    );
    assert.equal(
      detectDraftLiveVersionConflict({ ...draftSummary, metadata_locked: true }, liveDoc),
      false,
      "metadata_locked draft must not false-positive conflict before unlock",
    );

    // Mount tab pane and verify recovery banner host is OUTSIDE body/watermark host
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });
    const editorBody = env.doc.createElement("div");
    const watermarkSurface = env.doc.createElement("div");
    watermarkSurface.className = "editor-viewport-surface";
    editorBody.appendChild(watermarkSurface);
    const refs = tabMgr.createDocumentTabPane(
      {
        tabId: "doc-old",
        documentSessionId: "doc-old",
        workspaceId: "ws-1",
        resourceId: "res-1",
        filename: "notes.txt",
        virtualPath: "/notes.txt",
        mimeHint: "text/plain",
        iconKind: "doc",
        kind: "editor",
        accessMode: "editable",
        dirty: false,
        zoom: 1.0,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      },
      editorBody,
    );
    tabMgr.openOrFocusTab(
      {
        tabId: "doc-old",
        documentSessionId: "doc-old",
        workspaceId: "ws-1",
        resourceId: "res-1",
        filename: "notes.txt",
        virtualPath: "/notes.txt",
        mimeHint: "text/plain",
        iconKind: "doc",
        kind: "editor",
        accessMode: "editable",
        dirty: false,
        zoom: 1.0,
        statusSummary: "Ready",
        watermarkVerified: true,
        tamperLocked: false,
      },
      refs.paneEl,
    );

    let restoreClicks = 0;
    let discardClicks = 0;
    const banner = renderDocumentRecoveryBanner({
      mode: "available",
      draftSavedAt: draftSummary.saved_at,
      liveVersionChanged: true,
      onRestore: () => {
        restoreClicks += 1;
      },
      onDiscard: () => {
        discardClicks += 1;
      },
    });
    tabMgr.setTabRecoveryBanner("doc-old", banner);
    assert.equal(
      watermarkSurface.contains(banner),
      false,
      "recovery banner MUST be strictly outside #44 watermark surface",
    );
    assert.equal(refs.recoveryBannerHostEl.contains(banner), true);
    const conflictEl = banner.querySelector('[data-draft-conflict-warning="true"]');
    assert.ok(conflictEl, "conflict warning must render inside recovery banner");
    assert.equal(conflictEl.textContent, DRAFT_CONFLICT_WARNING_TEXT);

    banner.querySelector('[data-draft-action="restore"]').click();
    banner.querySelector('[data-draft-action="discard"]').click();
    assert.equal(restoreClicks, 1);
    assert.equal(discardClicks, 1);

    // Pre-restore conflict modal: Escape, Tab/Shift+Tab focus trap, and focus restoration
    const openerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(openerBtn);
    openerBtn.focus();
    const conflictModal = new DraftConflictConfirmModalController(() => {});
    let cancelled = 0;
    conflictModal.open({
      filename: "notes.txt",
      draftSavedAt: draftSummary.saved_at,
      onConfirm: () => {},
      onCancel: () => {
        cancelled += 1;
      },
    });
    const modalBackdrop = conflictModal.renderModal();
    assert.ok(modalBackdrop);
    const dialog = modalBackdrop.querySelector('[role="dialog"]');
    const cancelBtn = modalBackdrop.querySelector('[data-draft-conflict-action="cancel"]');
    const confirmBtn = modalBackdrop.querySelector('[data-draft-conflict-action="confirm"]');
    confirmBtn.focus();
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: false });
    assert.equal(env.doc.activeElement, cancelBtn, "Tab from last focusable wraps to first");
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: true });
    assert.equal(env.doc.activeElement, confirmBtn, "Shift+Tab from first focusable wraps to last");
    dialog.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(conflictModal.isOpen(), false);
    assert.equal(cancelled, 1);
    assert.equal(env.doc.activeElement, openerBtn, "focus must restore to previouslyFocusedElement");

    // JIT vault unlock -> restoreDocumentDraft -> rekeyTab -> dirty=true
    let vaultUnlocked = false;
    let currentSession = makeAuthenticatedSession({ vault_unlocked: false });
    let restoreCalls = 0;
    const jit = new JitAuthCoordinator({
      getSession: () => currentSession,
      setSession: (next) => {
        currentSession = next;
      },
      onStateChanged: () => {},
      unlockVault: async () => {
        vaultUnlocked = true;
        currentSession = makeAuthenticatedSession({ vault_unlocked: true });
        return currentSession;
      },
      verifyTotp: async () => currentSession,
    });
    const runPromise = jit.runWithJitAuth(
      { actionContext: "restore your local draft for ‘notes.txt’", requiresVault: true },
      async () => {
        restoreCalls += 1;
        assert.equal(vaultUnlocked, true, "vault must be unlocked before restoreDocumentDraft");
        return {
          document: makeOpenDocumentDto({ document_session_id: "doc-new" }),
          draft_id: "drf_1",
          editor_kind: "Basic",
          dirty: true,
          live_version_changed: true,
          draft_saved_at: "2026-12-13T16:00:00Z",
          base_blob_id: "blob-v1",
          base_blob_version: 5,
          base_key_version: 2,
          live_blob_id: "blob-v2",
          live_document_version: 6,
          live_key_version: 2,
          editor_buffer: makeEditorBuffer({
            document_session_id: "doc-new",
            dirty: true,
            content: { format: "txt", text: "Recovered text" },
          }),
        };
      },
    );
    await Promise.resolve();
    const jitModal = jit.renderActiveModal();
    assert.ok(jitModal, "JIT vault unlock modal must open when vault_unlocked is false");
    const pwInput = jitModal.querySelector("input");
    pwInput.value = "my-secret-passphrase";
    pwInput.dispatchEvent({ type: "input" });
    const form = jitModal.querySelector("form");
    form.dispatchEvent({ type: "submit" });
    const restored = await runPromise;
    assert.equal(restoreCalls, 1);
    assert.equal(restored.dirty, true);
    assert.equal(restored.document.document_session_id, "doc-new");

    // Re-key tab onto diverged document_session_id & load recovered buffer marked dirty=true
    assert.equal(tabMgr.rekeyTab("doc-old", "doc-new"), true);
    assert.equal(tabMgr.getActiveTabId(), "doc-new");
    assert.equal(tabMgr.getTab("doc-old"), null);
    assert.equal(tabMgr.getTab("doc-new")?.documentSessionId, "doc-new");

    const basicCtrl = new EditorViewportController();
    assert.equal(
      basicCtrl.applyRecoveredBuffer(restored.editor_buffer, () => {}, {
        watermarkSpec: makeWatermarkSpec("doc-new"),
      }),
      true,
    );
    assert.equal(basicCtrl.isDirty(), true);
    assert.equal(basicCtrl.getActiveBuffer()?.content.text, "Recovered text");

    // Post-restore conflict banner renders clear conflict warning and dismisses on Escape
    let dismissed = false;
    const postBanner = renderDocumentRecoveryBanner({
      mode: "post_restore_conflict",
      draftSavedAt: restored.draft_saved_at,
      liveVersionChanged: true,
      onDismiss: () => {
        dismissed = true;
      },
    });
    tabMgr.setTabRecoveryBanner("doc-new", postBanner);
    assert.equal(
      postBanner.querySelector('[data-draft-conflict-warning="true"]')?.textContent,
      DRAFT_CONFLICT_WARNING_TEXT,
    );
    postBanner.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(dismissed, true);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 5. Workspace Hub Recovery Notice (metadata_locked vs unlocked, Open & Recover, Discard, Teardown)
// ---------------------------------------------------------------------------

test("Part 3: WorkspaceBrowserController shows closed-doc recovery notice, respects metadata_locked, supports Unlock / Open & Recover / Discard, and tears down cleanly", async () => {
  const env = installMockDomEnv();
  try {
    let vaultLocked = true;
    let displayBlocked = false;
    let session = makeAuthenticatedSession({
      vault_unlocked: false,
      open_document_sessions: [
        makeOpenDocumentDto({
          document_session_id: "doc-open-1",
          workspace_id: "ws-1",
          resource_id: "res-open-1",
          original_filename: "OpenNotes.md",
        }),
      ],
    });
    const discardedIds = [];
    const recoveredDrafts = [];
    const toasts = [];
    let jitUnlockCalls = 0;

    env.setTauriInvoke((cmd, args) => {
      if (cmd === "browse_workspace_tree") {
        return makeWorkspaceTree(args.request.workspace_id);
      }
      if (cmd === "list_recoverable_drafts") {
        if (vaultLocked) {
          return {
            vault_unlocked: false,
            pruned_expired_count: 0,
            drafts: [
              {
                draft_id: "drf_closed_1",
                workspace_id: "ws-1",
                resource_id: "res-closed-1",
                updated_at: "2026-12-13T15:00:00Z",
                ciphertext_bytes: 400,
                kem_algorithm: "HybridPQ",
                metadata_locked: true,
              },
              {
                draft_id: "drf_open_1",
                workspace_id: "ws-1",
                resource_id: "res-open-1",
                updated_at: "2026-12-13T15:10:00Z",
                ciphertext_bytes: 200,
                kem_algorithm: "HybridPQ",
                metadata_locked: true,
              },
            ],
          };
        }
        return {
          vault_unlocked: true,
          pruned_expired_count: 0,
          drafts: [
            {
              draft_id: "drf_closed_1",
              workspace_id: "ws-1",
              resource_id: "res-closed-1",
              updated_at: "2026-12-13T15:00:00Z",
              saved_at: "2026-12-13T15:00:00Z",
              ciphertext_bytes: 400,
              kem_algorithm: "HybridPQ",
              metadata_locked: false,
              original_filename: "Q4 Plan.docx",
              virtual_path: "/Q4 Plan.docx",
              editor_kind: "RichOffice",
            },
            {
              draft_id: "drf_open_1",
              workspace_id: "ws-1",
              resource_id: "res-open-1",
              updated_at: "2026-12-13T15:10:00Z",
              saved_at: "2026-12-13T15:10:00Z",
              ciphertext_bytes: 200,
              kem_algorithm: "HybridPQ",
              metadata_locked: false,
              original_filename: "OpenNotes.md",
              virtual_path: "/OpenNotes.md",
              editor_kind: "MarkdownWiki",
            },
          ],
        };
      }
      if (cmd === "discard_document_draft") {
        discardedIds.push(args.request.resource_id);
        return {
          draft_id: "drf_closed_1",
          workspace_id: args.request.workspace_id,
          resource_id: args.request.resource_id,
          deleted: true,
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    const browser = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      runWithJitAuth: async (opts, fn) => {
        if (opts.requiresVault && vaultLocked) {
          jitUnlockCalls += 1;
          vaultLocked = false;
          session = makeAuthenticatedSession({
            vault_unlocked: true,
            open_document_sessions: session.open_document_sessions,
          });
        }
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onRecoverDraft: async (draft) => {
        recoveredDrafts.push(draft);
        return true;
      },
      isDisplayProtectionBlocked: () => displayBlocked,
      requestRender: () => {},
    });

    // Open workspace while vault metadata is locked (using explicit passphrase so browse doesn't trigger JIT unlock)
    await browser.reloadActiveWorkspaceTree();
    await browser.openWorkspaceById("ws-1");
    // Reset vaultLocked to test locked Hub notice rendering directly
    vaultLocked = true;
    session = makeAuthenticatedSession({
      vault_unlocked: false,
      open_document_sessions: session.open_document_sessions,
    });
    await browser.refreshRecoverableDrafts();

    const hubEl = browser.renderHubWorkspace();
    const banner = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(banner, "Hub recovery banner must render for closed document drafts");
    assert.ok(
      banner.textContent.includes("You have 1 unsaved local draft available to recover"),
      "must count only closed document drafts (excluding res-open-1)",
    );
    assert.ok(
      banner.textContent.includes("Unlock Veil to view draft names"),
      "must prompt to unlock Veil when metadata_locked is true",
    );
    assert.equal(
      banner.textContent.includes("Q4 Plan.docx"),
      false,
      "must NOT leak filename while metadata_locked is true",
    );

    // Click Unlock Veil -> calls runWithJitAuth({ requiresVault: true }) and reveals filename
    const unlockBtn = banner.querySelector('[data-wb-draft-unlock="true"]');
    assert.ok(unlockBtn);
    unlockBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(jitUnlockCalls >= 1);
    const unlockedBanner = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(unlockedBanner.textContent.includes("Q4 Plan.docx"), "unlocked banner must list filename");
    assert.equal(unlockedBanner.textContent.includes("OpenNotes.md"), false, "open doc remains filtered out");

    // Click Open & Recover
    const recoverBtn = unlockedBanner.querySelector('[data-wb-draft-recover="res-closed-1"]');
    assert.ok(recoverBtn);
    recoverBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(recoveredDrafts.length, 1);
    assert.equal(recoveredDrafts[0].resource_id, "res-closed-1");
    assert.equal(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'), null);

    // Re-populate and test Discard Draft
    await browser.refreshRecoverableDrafts();
    const discardBtn = hubEl.querySelector('[data-wb-draft-discard="res-closed-1"]');
    assert.ok(discardBtn);
    discardBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(discardedIds, ["res-closed-1"]);
    assert.equal(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'), null);
    assert.ok(toasts.some((t) => t.msg.includes("Local draft discarded")));

    // Re-populate and verify Escape dismissal + purgeUiState full DOM/state teardown
    await browser.refreshRecoverableDrafts();
    const bannerBeforePurge = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(bannerBeforePurge);
    browser.purgeUiState(true);
    assert.equal(browser.getRecoverableDrafts().length, 0);
    assert.equal(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'), null);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 6. Dirty-Close Copy & Modal Accessibility (Escape, Tab/Shift+Tab, Focus Restore)
// ---------------------------------------------------------------------------

test("Part 3: Dirty-close confirmation updates copy when local draft exists and traps Tab/Shift+Tab + Escape + focus restoration", async () => {
  const env = installMockDomEnv();
  try {
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });
    const desc = {
      tabId: "doc-dirty-1",
      documentSessionId: "doc-dirty-1",
      workspaceId: "ws-1",
      resourceId: "res-dirty-1",
      filename: "Spec.docx",
      virtualPath: "/Spec.docx",
      mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      iconKind: "doc",
      kind: "lok",
      accessMode: "editable",
      dirty: true,
      hasLocalDraft: true,
      zoom: 1.0,
      statusSummary: "Page 1 of 1",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabMgr.createDocumentTabPane(desc, env.doc.createElement("div"));
    tabMgr.openOrFocusTab(desc, refs.paneEl);

    const triggerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(triggerBtn);
    triggerBtn.focus();

    assert.equal(await tabMgr.requestCloseTab("doc-dirty-1"), "prompted");
    const modal = tabMgr.renderDirtyCloseModal();
    assert.ok(modal);
    assert.ok(
      modal.textContent.includes("A local draft is saved on this device"),
      "dirty-close copy must note saved local draft when hasLocalDraft is true",
    );

    const dialog = modal.querySelector('[role="dialog"]');
    const cancelBtn = modal.querySelector('[data-dirty-action="cancel"]');
    const saveBtn = modal.querySelector('[data-dirty-action="save"]');
    saveBtn.focus();
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: false });
    assert.equal(env.doc.activeElement, cancelBtn, "Tab wraps from Save to Cancel");
    dialog.dispatchEvent({ type: "keydown", key: "Tab", shiftKey: true });
    assert.equal(env.doc.activeElement, saveBtn, "Shift+Tab wraps from Cancel to Save");
    dialog.dispatchEvent({ type: "keydown", key: "Escape" });
    await Promise.resolve();
    assert.equal(tabMgr.hasPendingDirtyClosePrompt(), false);
    assert.equal(env.doc.activeElement, triggerBtn, "Escape cancels and restores focus");

    // Without local draft, keeps standard discard warning copy
    tabMgr.updateTabMeta("doc-dirty-1", { hasLocalDraft: false });
    assert.equal(await tabMgr.requestCloseTab("doc-dirty-1"), "prompted");
    const modalNoDraft = tabMgr.renderDirtyCloseModal();
    assert.ok(
      modalNoDraft.textContent.includes(
        "Your unsaved changes will be discarded if you close without saving.",
      ),
    );
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 7. Static CSP, Storage, Date.now(, CSS Tokens, @media print, Jargon & Branding Audits
// ---------------------------------------------------------------------------

test("Part 4: Static security, CSP, zero WebView storage, zero Date.now(, semantic CSS, @media print, zero jargon, Veil branding, and package.json test retention audits", () => {
  const stripComments = (src) =>
    src
      .replace(/\r\n/g, "\n")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");

  const checkedTsFiles = [
    "draftAutosave.ts",
    "ipc.ts",
    "editorSaveControls.ts",
    "editorViewport.ts",
    "lokCanvas.ts",
    "markdownWiki.ts",
    "tabWorkspace.ts",
    "workspaceBrowser.ts",
    "main.ts",
  ];

  const cspForbidden = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /\.style\./,
    /setAttribute\(\s*["']style["']/,
    /createElement\(\s*["']style["']/,
    /\blocalStorage\b/,
    /\bsessionStorage\b/,
    /\bindexedDB\b/i,
  ];

  for (const file of checkedTsFiles) {
    const raw = fs.readFileSync(path.join(UI_ROOT, "src", file), "utf8");
    const code = stripComments(raw);
    for (const pattern of cspForbidden) {
      assert.equal(
        pattern.test(code),
        false,
        `${file} must not match forbidden CSP/storage pattern ${pattern}`,
      );
    }
    assert.equal(
      /Veil Office Suite/i.test(raw),
      false,
      `${file} must always brand as "Veil" (never "Veil Office Suite")`,
    );
    if (file !== "main.ts") {
      assert.equal(
        /import\s+["'][^"']+\.css["']/.test(code),
        false,
        `${file} must not import .css directly (CSS imports live exclusively in main.ts)`,
      );
    }
  }

  // Zero Date.now( in draftAutosave & editor/workspace controllers
  const noDateNowFiles = [
    "draftAutosave.ts",
    "editorViewport.ts",
    "lokCanvas.ts",
    "markdownWiki.ts",
    "tabWorkspace.ts",
    "jitAuth.ts",
    "moveModal.ts",
  ];
  for (const file of noDateNowFiles) {
    const code = stripComments(
      fs.readFileSync(path.join(UI_ROOT, "src", file), "utf8"),
    );
    assert.equal(
      /\bDate\.now\s*\(/.test(code),
      false,
      `${file} must not call Date.now(`,
    );
  }

  // Zero crypto/internal jargon in draftAutosave.ts & draftRecovery.css & UI copy
  const jargonPattern =
    /\b(DEK|WKEK|ML-KEM|X25519|AEAD|AES-GCM|HKDF|opaque blob|SecretBuffer|Veil Office Suite)\b|\.vdraft/i;
  for (const file of ["draftAutosave.ts", "draftRecovery.css"]) {
    const content = fs.readFileSync(path.join(UI_ROOT, "src", file), "utf8");
    assert.equal(
      jargonPattern.test(content),
      false,
      `${file} must not contain crypto/internal jargon`,
    );
    assert.equal(
      /\b(manifest|Rust)\b/.test(content),
      false,
      `${file} must not expose internal backend/manifest jargon`,
    );
  }

  // Semantic CSS tokens ONLY (zero bare hex/rgb/rgba) + @media print suppression
  const cssFiles = [
    "draftRecovery.css",
    "workspaceBrowser.css",
    "editorSaveControls.css",
    "tabWorkspace.css",
  ];
  for (const file of cssFiles) {
    const css = stripComments(
      fs.readFileSync(path.join(UI_ROOT, "src", file), "utf8"),
    );
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b|rgba?\s*\(/.test(css),
      false,
      `${file} must use semantic var(--...) tokens (zero bare hex/rgb/rgba)`,
    );
    assert.ok(
      /@media\s+print\s*\{[\s\S]*display:\s*none\s*!important/.test(css),
      `${file} must suppress draft banners/modals under @media print`,
    );
  }

  // main.ts wiring & Iteration 2 regression contract checks
  const mainCode = stripComments(
    fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8"),
  );
  assert.ok(mainCode.includes('import "./draftRecovery.css";'));
  assert.ok(mainCode.includes("new DraftAutosaveManager("));
  assert.ok(mainCode.includes("probeRecoverableDraftForTab("));
  assert.ok(mainCode.includes("handleRecoverDraftFromHub("));
  assert.ok(mainCode.includes("isDraftAccessRevokedError("));
  assert.ok(mainCode.includes("draftAutosave.cancelAll("));
  assert.ok(mainCode.includes("tabWorkspace.rekeyTab("));

  // Verify applyRestoredDraftInPlace re-keys BEFORE calling refreshSnapshot and re-mounts Wiki #44 watermark
  const applyStart = mainCode.indexOf("async function applyRestoredDraftInPlace(");
  const applyEnd = mainCode.indexOf("async function executeRestoreTabDraft(");
  assert.ok(applyStart > 0 && applyEnd > applyStart);
  const applyBody = mainCode.slice(applyStart, applyEnd);
  const rekeyIdx = applyBody.indexOf("tabWorkspace.rekeyTab(existingDocId, newDocId)");
  const refreshIdx = applyBody.indexOf("await refreshSnapshot(new Set([newDocId]))");
  assert.ok(
    rekeyIdx > 0 && refreshIdx > rekeyIdx,
    "applyRestoredDraftInPlace MUST re-key openTabEntries & tabWorkspace BEFORE refreshSnapshot",
  );
  assert.ok(
    applyBody.includes("mountWikiWatermarkForDocument(newDocId, entry.controller)"),
    "applyRestoredDraftInPlace MUST explicitly re-mount Wiki #44 watermark after applyRecoveredBuffer",
  );
  assert.ok(
    applyBody.includes("watermarkCoordinator.ensureMandatoryWatermarkReady(newDoc)"),
    "applyRestoredDraftInPlace MUST enforce fail-closed mandatory watermark verification",
  );

  // Verify applyDraftStatusToTab updates Basic Editor in place without renderEditorTabWrapper
  const statusStart = mainCode.indexOf("function applyDraftStatusToTab(");
  const statusEnd = mainCode.indexOf("const draftAutosave = new DraftAutosaveManager(");
  assert.ok(statusStart > 0 && statusEnd > statusStart);
  const statusBody = mainCode.slice(statusStart, statusEnd);
  assert.equal(
    statusBody.includes("renderEditorTabWrapper"),
    false,
    "applyDraftStatusToTab must update Basic Editor in place without re-rendering full card",
  );

  // Verify draftConflictModal shortcut blocking, Escape cancel(), and purge/close teardown
  const modalOpenMatch = mainCode.match(/const modalOpen\s*=[\s\S]*?;/);
  assert.ok(
    modalOpenMatch && modalOpenMatch[0].includes("draftConflictModal.isOpen()"),
    "modalOpen must include draftConflictModal.isOpen()",
  );
  const jitModalOpenMatch = mainCode.match(/jitOrContextualModalOpen:\s*[\s\S]*?,/);
  assert.ok(
    jitModalOpenMatch && jitModalOpenMatch[0].includes("draftConflictModal.isOpen()"),
    "jitOrContextualModalOpen must include draftConflictModal.isOpen()",
  );
  const escapeStart = mainCode.indexOf("function handleGlobalEscapeKey(");
  const escapeEnd = mainCode.indexOf("function attachGlobalHubListeners(");
  assert.ok(
    mainCode.slice(escapeStart, escapeEnd).includes("draftConflictModal.cancel(true)"),
    "handleGlobalEscapeKey must invoke draftConflictModal.cancel(true)",
  );
  const purgeStart = mainCode.indexOf("async function handleWorkspacePurge(");
  const purgeEnd = mainCode.indexOf("function syncWatermarkForDocument(");
  const purgeBody = mainCode.slice(purgeStart, purgeEnd);
  assert.ok(
    (purgeBody.match(/draftConflictModal\.close\(false\)/g) ?? []).length >= 2,
    "handleWorkspacePurge must close draftConflictModal on both full and partial workspace switch",
  );

  // Verify handleRecoverDraftFromHub closes orphaned Rust sessions on Wiki/Basic failure
  const hubRecoverStart = mainCode.indexOf("async function handleRecoverDraftFromHub(");
  const hubRecoverEnd = mainCode.indexOf("function refreshTabHeaderAndStatus(");
  const hubRecoverBody = mainCode.slice(hubRecoverStart, hubRecoverEnd);
  assert.ok(
    (hubRecoverBody.match(/closeOrphanedDocumentSessionBestEffort\(docId\)/g) ?? []).length >= 2,
    "handleRecoverDraftFromHub must close orphaned Rust sessions on Wiki/Basic failure",
  );

  // package.json retains all 16 existing tests + new 17th draftAutosaveAndRecovery.test.mjs
  const pkg = JSON.parse(
    fs.readFileSync(path.join(UI_ROOT, "package.json"), "utf8"),
  );
  const testScript = String(pkg.scripts?.test ?? "");
  const expectedTestFiles = [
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
  ];
  for (const tf of expectedTestFiles) {
    assert.ok(
      testScript.includes(tf),
      `package.json "test" script must include ${tf}`,
    );
  }
});

// ---------------------------------------------------------------------------
// 8. Iteration 2 Regressions (In-Place Basic Pill, Concurrency Races, LOK, Wiki, Modals, Hub)
// ---------------------------------------------------------------------------

test("Regression (Fix 1): Basic Editor setDraftStatus updates status pill in place without wiping textarea DOM node, unapplied typing, or focus", async () => {
  const env = installMockDomEnv();
  try {
    const basicCtrl = new EditorViewportController();
    const initialBuffer = makeEditorBuffer({
      document_session_id: "doc-basic-inplace",
      dirty: true,
      content: { format: "txt", text: "Saved baseline text" },
    });
    await basicCtrl.openInEmbeddedEditor(
      "doc-basic-inplace",
      "sess-1",
      () => {},
      {
        watermarkRequired: true,
        ipc: {
          editorOpenSession: async () => initialBuffer,
          getDocumentWatermarkSpec: async () =>
            makeWatermarkSpec("doc-basic-inplace"),
        },
      },
    );

    let fullCardRenders = 0;
    const card = basicCtrl.renderCard(false, () => {
      fullCardRenders += 1;
    });
    env.doc.body.appendChild(card);

    const textareaBefore = card.querySelector("textarea");
    assert.ok(textareaBefore, "Basic Editor must render textarea");
    textareaBefore.focus();
    textareaBefore.value = "Unapplied typing in progress — MUST NOT BE WIPED";

    // Transition saving -> saved -> paused -> idle via setDraftStatus
    basicCtrl.setDraftStatus({ status: "saving", hasLocalDraft: false });
    assert.equal(fullCardRenders, 0, "setDraftStatus must NOT trigger full card re-render");
    assert.equal(
      card.querySelector("textarea"),
      textareaBefore,
      "textarea DOM node must remain identical during saving transition",
    );
    assert.equal(
      textareaBefore.value,
      "Unapplied typing in progress — MUST NOT BE WIPED",
    );
    assert.equal(env.doc.activeElement, textareaBefore, "focus must stay on textarea");
    assert.equal(
      card.querySelector('[data-draft-autosave-status="saving"]')?.textContent,
      "Saving draft…",
    );

    basicCtrl.setDraftStatus({
      status: "saved",
      hasLocalDraft: true,
      updatedAt: "2026-12-13T18:00:00Z",
    });
    assert.equal(fullCardRenders, 0);
    assert.equal(card.querySelector("textarea"), textareaBefore);
    assert.equal(
      textareaBefore.value,
      "Unapplied typing in progress — MUST NOT BE WIPED",
    );
    assert.equal(env.doc.activeElement, textareaBefore);
    assert.equal(
      card.querySelector('[data-draft-autosave-status="saved"]')?.textContent,
      "Draft saved locally",
    );

    basicCtrl.wipeForPurge("test_cleanup");
  } finally {
    env.restore();
  }
});

test("Regression (Fix 3): DraftAutosaveManager handles Full Save + new edit while in flight, isBusy() retry, vault_unlocked mid-flight lock, and 2-tab session_ended", async () => {
  // (a) Full Save + new edit while prior autosave is still in flight
  {
    const timers = createVirtualTimers();
    let resolveFirst;
    let calls = 0;
    let dirty = true;
    const session = makeAuthenticatedSession();
    const manager = new DraftAutosaveManager({
      saveDocumentDraft: (req) => {
        calls += 1;
        if (calls === 1) {
          return new Promise((resolve) => {
            resolveFirst = resolve;
          });
        }
        return Promise.resolve({
          draft_id: "drf_retry_2",
          workspace_id: "ws-1",
          resource_id: "res-1",
          editor_kind: req.editor_kind ?? "Basic",
          updated_at: "2026-12-13T18:05:00Z",
          ciphertext_bytes: 222,
          kem_algorithm: "HybridPQ",
          saved: true,
          skipped_unchanged: false,
        });
      },
      getSession: () => session,
      isDisplayProtectionBlocked: () => false,
      isTabOpen: () => true,
      onStatusChanged: () => {},
      onSessionEnded: () => {},
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });
    manager.registerDocument({
      documentSessionId: "doc-race",
      workspaceId: "ws-1",
      resourceId: "res-1",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => dirty,
      isBusy: () => false,
    });
    const firstFlush = manager.flushDocumentNow("doc-race");
    assert.equal(calls, 1);

    // Full Save bumps entry.generation while Autosave #1 is still in flight
    dirty = false;
    manager.markCleanAndClear("doc-race", { clearLocalDraftFlag: true });
    // User immediately makes Edit #2 and 10s debounce fires before Autosave #1 resolves
    dirty = true;
    manager.notifyContentEdited("doc-race");
    await timers.advanceBy(10_000);
    assert.equal(calls, 1, "must serialize while Autosave #1 is still in flight");

    // Resolve Autosave #1 -> must NOT drop Edit #2 retry!
    resolveFirst({
      draft_id: "drf_retry_1",
      workspace_id: "ws-1",
      resource_id: "res-1",
      editor_kind: "Basic",
      updated_at: "2026-12-13T18:04:00Z",
      ciphertext_bytes: 111,
      kem_algorithm: "HybridPQ",
      saved: true,
      skipped_unchanged: false,
    });
    assert.equal(await firstFlush, false, "superseded Autosave #1 must not mutate state");
    assert.equal(manager.hasLocalDraft("doc-race"), false);
    assert.ok(manager.getPendingTimerCount() > 0, "Edit #2 retry timers must be armed");

    await timers.advanceBy(10_000);
    assert.equal(calls, 2, "Edit #2 MUST flush after Autosave #1 settles");
    assert.equal(manager.hasLocalDraft("doc-race"), true);
    assert.equal(manager.getPendingTimerCount(), 0);
  }

  // (b) isBusy() === true at 10s debounce reschedules and flushes once busy clears
  {
    const timers = createVirtualTimers();
    let calls = 0;
    let busy = false;
    const session = makeAuthenticatedSession();
    const manager = new DraftAutosaveManager({
      saveDocumentDraft: async (req) => {
        calls += 1;
        return {
          draft_id: "drf_busy",
          workspace_id: "ws-1",
          resource_id: "res-1",
          editor_kind: req.editor_kind ?? "Basic",
          updated_at: "2026-12-13T18:06:00Z",
          ciphertext_bytes: 180,
          kem_algorithm: "HybridPQ",
          saved: true,
          skipped_unchanged: false,
        };
      },
      getSession: () => session,
      isDisplayProtectionBlocked: () => false,
      isTabOpen: () => true,
      onStatusChanged: () => {},
      onSessionEnded: () => {},
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });
    manager.registerDocument({
      documentSessionId: "doc-busy",
      workspaceId: "ws-1",
      resourceId: "res-1",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => busy,
    });
    manager.notifyContentEdited("doc-busy");
    busy = true;
    await timers.advanceBy(10_000);
    assert.equal(calls, 0, "zero IPC calls while isBusy() is true");
    assert.equal(
      manager.getPendingTimerCount(),
      1,
      "debounce retry timer must remain armed when flush skipped due to isBusy()",
    );

    // Clear busy (simulating cancelled/failed Full Save) -> retry fires cleanly
    busy = false;
    await timers.advanceBy(10_000);
    assert.equal(calls, 1, "autosave must flush once isBusy() clears");
    assert.equal(manager.hasLocalDraft("doc-busy"), true);

    // Verify markCleanAndClear immediately cancels busy-retry timer
    busy = true;
    manager.notifyContentEdited("doc-busy");
    await timers.advanceBy(10_000);
    assert.equal(manager.getPendingTimerCount(), 1);
    manager.markCleanAndClear("doc-busy", { clearLocalDraftFlag: true });
    assert.equal(manager.getPendingTimerCount(), 0);
    assert.equal(timers.pendingCount(), 0);
  }

  // (c) vault_unlocked: true -> false mid-flight suppresses both resolve & reject mutations & arms 0 timers
  {
    const timers = createVirtualTimers();
    let resolveIpc;
    let rejectIpc;
    let session = makeAuthenticatedSession({ vault_unlocked: true });
    const statuses = [];
    const manager = new DraftAutosaveManager({
      saveDocumentDraft: () =>
        new Promise((resolve, reject) => {
          resolveIpc = resolve;
          rejectIpc = reject;
        }),
      getSession: () => session,
      isDisplayProtectionBlocked: () => false,
      isTabOpen: () => true,
      onStatusChanged: (_docId, snap) => statuses.push(snap.status),
      onSessionEnded: () => {},
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });
    manager.registerDocument({
      documentSessionId: "doc-vault",
      workspaceId: "ws-1",
      resourceId: "res-1",
      editorKind: "Basic",
      isEditable: () => true,
      isDirty: () => true,
      isBusy: () => false,
    });

    // Resolve path after vault locks mid-flight
    const p1 = manager.flushDocumentNow("doc-vault");
    session = makeAuthenticatedSession({ vault_unlocked: false });
    resolveIpc({
      draft_id: "drf_v",
      workspace_id: "ws-1",
      resource_id: "res-1",
      editor_kind: "Basic",
      updated_at: "2026-12-13T18:07:00Z",
      ciphertext_bytes: 100,
      kem_algorithm: "HybridPQ",
      saved: true,
      skipped_unchanged: false,
    });
    assert.equal(await p1, false);
    assert.equal(statuses.includes("saved"), false);
    assert.equal(manager.hasLocalDraft("doc-vault"), false);
    assert.equal(manager.getPendingTimerCount(), 0);

    // Reject path after vault locks mid-flight
    session = makeAuthenticatedSession({ vault_unlocked: true });
    const p2 = manager.flushDocumentNow("doc-vault");
    session = makeAuthenticatedSession({ vault_unlocked: false });
    rejectIpc({ code: "io_error", message: "transient" });
    assert.equal(await p2, false);
    assert.equal(statuses.includes("paused"), false);
    assert.equal(manager.getPendingTimerCount(), 0);

    // notifyContentEdited while vault_unlocked === false arms 0 timers
    manager.notifyContentEdited("doc-vault");
    assert.equal(manager.getPendingTimerCount(), 0);
    assert.equal(timers.pendingCount(), 0);
  }

  // (d) 2-tab isSessionEndedError immediately cancels sibling tab timers
  {
    const timers = createVirtualTimers();
    let sessionEndedCalls = 0;
    const session = makeAuthenticatedSession();
    const manager = new DraftAutosaveManager({
      saveDocumentDraft: async () => {
        throw { code: "SESSION_EXPIRED", status: 401, message: "expired" };
      },
      getSession: () => session,
      isDisplayProtectionBlocked: () => false,
      isTabOpen: () => true,
      onStatusChanged: () => {},
      onSessionEnded: () => {
        sessionEndedCalls += 1;
      },
      setTimeoutFn: timers.setTimeoutFn,
      clearTimeoutFn: timers.clearTimeoutFn,
    });
    for (const id of ["doc-A", "doc-B"]) {
      manager.registerDocument({
        documentSessionId: id,
        workspaceId: "ws-1",
        resourceId: `res-${id}`,
        editorKind: "Basic",
        isEditable: () => true,
        isDirty: () => true,
        isBusy: () => false,
      });
      manager.notifyContentEdited(id);
    }
    assert.equal(manager.getPendingTimerCount(), 4);
    assert.equal(await manager.flushDocumentNow("doc-A"), false);
    assert.equal(sessionEndedCalls, 1);
    assert.equal(
      manager.getPendingTimerCount(),
      0,
      "sibling tab timers must be cancelled immediately on isSessionEndedError",
    );
    assert.equal(timers.pendingCount(), 0);
  }
});

test("Regression (Fix 4): LokEditorController reports isBusy() during async openOpenedDocument, supports initialDirty, and marks Return/Tab/Backspace/Delete dirty (excluding ArrowDown/Escape)", async () => {
  const env = installMockDomEnv();
  try {
    let resolveListen;
    const tileResolvers = [];
    const dirtyCalls = [];
    const editedCalls = [];

    const noopUnlisten = async () => () => {};
    const lokCtrl = new LokEditorController({
      ipc: {
        listenInvalidateTiles: () =>
          new Promise((resolve) => {
            resolveListen = () => resolve(() => {});
          }),
        listenCursor: noopUnlisten,
        listenSelection: noopUnlisten,
        listenStateChanged: noopUnlisten,
        listenCellFormula: noopUnlisten,
        listenCellAddress: noopUnlisten,
        listenDocumentSizeChanged: noopUnlisten,
        listenPartsChanged: noopUnlisten,
        lokRenderTile: () =>
          new Promise((resolve) => {
            tileResolvers.push(() => resolve(new Uint8Array(64 * 64 * 4)));
          }),
        lokPostKey: async () => undefined,
      },
      onDirtyChanged: (docId, dirty) => dirtyCalls.push({ docId, dirty }),
      onContentEdited: (docId) => editedCalls.push(docId),
    });

    const opened = makeLokOpenedResponse("doc-lok-busy");
    const openPromise = lokCtrl.openOpenedDocument(opened, "sess-1", {
      initialDirty: true,
    });
    await Promise.resolve();
    assert.equal(typeof resolveListen, "function", "listenInvalidateTiles must be awaiting");
    assert.equal(
      lokCtrl.isBusy(),
      true,
      "LokEditorController.isBusy() must be true while awaiting attachLokEventListeners",
    );
    resolveListen();
    // Flush microtasks until lokRenderTile is reached
    for (let i = 0; i < 16; i += 1) {
      await Promise.resolve();
    }
    assert.ok(tileResolvers.length > 0, "lokRenderTile must be awaiting");
    assert.equal(
      lokCtrl.isBusy(),
      true,
      "LokEditorController.isBusy() must remain true while awaiting renderVisibleTiles",
    );
    while (tileResolvers.length > 0) {
      tileResolvers.shift()();
    }
    const ok = await openPromise;
    assert.equal(ok, true);
    assert.equal(lokCtrl.isBusy(), false, "isBusy() must clear after openOpenedDocument resolves");
    assert.equal(lokCtrl.isDocumentDirty(), true, "initialDirty: true must mark LOK dirty");
    assert.ok(
      dirtyCalls.some((c) => c.docId === "doc-lok-busy" && c.dirty === true),
    );

    // Now open a clean LOK doc and verify non-printable editing vs navigation keys
    const cleanCtrl = new LokEditorController({
      ipc: {
        listenInvalidateTiles: noopUnlisten,
        listenCursor: noopUnlisten,
        listenSelection: noopUnlisten,
        listenStateChanged: noopUnlisten,
        listenCellFormula: noopUnlisten,
        listenCellAddress: noopUnlisten,
        listenDocumentSizeChanged: noopUnlisten,
        listenPartsChanged: noopUnlisten,
        lokRenderTile: async () => new Uint8Array(64 * 64 * 4),
        lokPostKey: async () => undefined,
      },
      onContentEdited: (docId) => editedCalls.push(docId),
    });
    assert.equal(
      await cleanCtrl.openOpenedDocument(makeLokOpenedResponse("doc-lok-keys"), "sess-1"),
      true,
    );
    const viewport = cleanCtrl.getElement().querySelector(".lok-canvas-viewport");
    assert.ok(viewport);
    editedCalls.length = 0;

    // Pure navigation keys must NOT mark dirty or fire onContentEdited
    for (const key of ["ArrowDown", "Escape"]) {
      viewport.dispatchEvent({ type: "keydown", key, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false });
      await Promise.resolve();
    }
    assert.equal(cleanCtrl.isDocumentDirty(), false);
    assert.equal(editedCalls.length, 0);

    // Editing special keys MUST mark dirty and fire onContentEdited
    for (const key of ["Backspace", "Delete", "Enter", "Tab"]) {
      viewport.dispatchEvent({ type: "keydown", key, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false });
      await Promise.resolve();
    }
    assert.equal(cleanCtrl.isDocumentDirty(), true);
    assert.equal(editedCalls.length, 4, "Backspace/Delete/Enter/Tab must each fire onContentEdited");

    lokCtrl.purgeLocalOnly("test_cleanup");
    cleanCtrl.purgeLocalOnly("test_cleanup");
  } finally {
    env.restore();
  }
});

test("Regression (Fix 2 & Fix 5): Wiki applyRecoveredBuffer triggers onViewportOpen(newDocId), TabWorkspaceManager rekeyTab updates pane listeners & preserves double-open focus", async () => {
  const env = installMockDomEnv();
  try {
    // Markdown Wiki applyRecoveredBuffer invokes onViewportOpen(newDocId) for #44 watermark re-mount
    const viewportOpenIds = [];
    const wikiCtrl = new MarkdownWikiController({
      onViewportOpen: (docId) => viewportOpenIds.push(docId),
    });
    wikiCtrl.openEditableBuffer(
      {
        document: makeOpenDocumentDto({
          document_session_id: "doc-wiki-old",
          original_filename: "Runbook.md",
          virtual_path: "/Runbook.md",
          mime_hint: "text/markdown",
        }),
        buffer: makeEditorBuffer({
          document_session_id: "doc-wiki-old",
          original_filename: "Runbook.md",
          virtual_path: "/Runbook.md",
          format: "markdown",
          content: { format: "markdown", text: "# Old" },
        }),
        watermark_spec: makeWatermarkSpec("doc-wiki-old"),
      },
      null,
      "sess-1",
    );
    assert.deepEqual(viewportOpenIds, ["doc-wiki-old"]);

    const recoveredOk = wikiCtrl.applyRecoveredBuffer(
      makeEditorBuffer({
        document_session_id: "doc-wiki-new",
        original_filename: "Runbook.md",
        virtual_path: "/Runbook.md",
        format: "markdown",
        dirty: true,
        content: { format: "markdown", text: "# Recovered Draft" },
      }),
      {
        watermarkSpec: makeWatermarkSpec("doc-wiki-new"),
        expectedSessionId: "sess-1",
      },
    );
    assert.equal(recoveredOk, true);
    assert.deepEqual(
      viewportOpenIds,
      ["doc-wiki-old", "doc-wiki-new"],
      "applyRecoveredBuffer must invoke onViewportOpen(newDocId) to re-mount #44 watermark",
    );
    wikiCtrl.purgeLocalOnly("test_cleanup");

    // TabWorkspaceManager rekeyTab pane listeners emit newDocId + double-open focus restoration
    const events = { search: [], zoom: [], share: [] };
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
      onInDocSearch: (tabId, q, submitted) =>
        events.search.push({ tabId, q, submitted }),
      onZoomChange: (tabId, z) => events.zoom.push({ tabId, z }),
      onShareTab: (tab) => events.share.push(tab.tabId),
    });
    const desc = {
      tabId: "doc-pane-old",
      documentSessionId: "doc-pane-old",
      workspaceId: "ws-1",
      resourceId: "res-pane-1",
      filename: "Plan.pdf",
      virtualPath: "/Plan.pdf",
      mimeHint: "application/pdf",
      iconKind: "pdf",
      kind: "editor",
      accessMode: "editable",
      dirty: true,
      hasLocalDraft: true,
      zoom: 1.0,
      statusSummary: "Ready",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refs = tabMgr.createDocumentTabPane(desc, env.doc.createElement("div"));
    tabMgr.openOrFocusTab(desc, refs.paneEl);
    assert.equal(tabMgr.rekeyTab("doc-pane-old", "doc-pane-new"), true);

    refs.searchInputEl.value = "budget";
    refs.searchInputEl.dispatchEvent({ type: "input" });
    refs.searchInputEl.dispatchEvent({ type: "keydown", key: "Enter" });
    refs.zoomSelectEl.value = "150";
    refs.zoomSelectEl.dispatchEvent({ type: "change" });
    refs.zoomRangeEl.value = "125";
    refs.zoomRangeEl.dispatchEvent({ type: "input" });
    refs.shareBtn.click();

    assert.equal(events.search[0]?.tabId, "doc-pane-new");
    assert.equal(events.search[1]?.tabId, "doc-pane-new");
    assert.equal(events.search[1]?.submitted, true);
    assert.equal(events.zoom[0]?.tabId, "doc-pane-new");
    assert.equal(events.zoom[0]?.z, 1.5);
    assert.equal(events.zoom[1]?.tabId, "doc-pane-new");
    assert.equal(events.zoom[1]?.z, 1.25);
    assert.equal(events.share[0], "doc-pane-new");

    // Double-open dirty-close modal (single_tab -> window_close) preserves original trigger focus
    const modalHost = env.doc.createElement("div");
    const triggerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(triggerBtn);
    env.doc.body.appendChild(modalHost);
    triggerBtn.focus();

    assert.equal(await tabMgr.requestCloseTab("doc-pane-new"), "prompted");
    const modal1 = tabMgr.renderDirtyCloseModal();
    modalHost.replaceChildren(modal1);
    const modal1Cancel = modal1.querySelector('[data-dirty-action="cancel"]');
    modal1Cancel.focus();
    assert.equal(env.doc.activeElement, modal1Cancel);

    // Supersede with window-close modal (detaches modal1Cancel!)
    assert.equal(tabMgr.requestWindowClose(), false);
    const modal2 = tabMgr.renderDirtyCloseModal();
    modalHost.replaceChildren(modal2);
    assert.equal(modal1Cancel.isConnected, false, "first modal button must now be detached");

    modal2.querySelector('[role="dialog"]').dispatchEvent({ type: "keydown", key: "Escape" });
    await Promise.resolve();
    assert.equal(tabMgr.hasPendingDirtyClosePrompt(), false);
    assert.equal(
      env.doc.activeElement,
      triggerBtn,
      "double-open dirty-close modal must still restore focus to original triggerBtn",
    );
  } finally {
    env.restore();
  }
});

test("Regression (Fix 5): DraftConflictConfirmModalController double-open focus restoration, stale gen/busy click guards, and cancel()", async () => {
  const env = installMockDomEnv();
  try {
    const modalHost = env.doc.createElement("div");
    const triggerBtn = env.doc.createElement("button");
    env.doc.body.appendChild(triggerBtn);
    env.doc.body.appendChild(modalHost);
    triggerBtn.focus();

    let gen1Confirmed = 0;
    let gen1Cancelled = 0;
    let gen2Cancelled = 0;
    const ctrl = new DraftConflictConfirmModalController(() => {});

    const gen1 = ctrl.open({
      documentSessionId: "doc-1",
      filename: "First.docx",
      draftSavedAt: "2026-12-13T16:00:00Z",
      onConfirm: () => {
        gen1Confirmed += 1;
      },
      onCancel: () => {
        gen1Cancelled += 1;
      },
    });
    assert.equal(ctrl.getActiveDocumentSessionId(), "doc-1");
    const dom1 = ctrl.renderModal();
    modalHost.replaceChildren(dom1);
    const staleConfirmBtn = dom1.querySelector('[data-draft-conflict-action="confirm"]');
    const staleCancelBtn = dom1.querySelector('[data-draft-conflict-action="cancel"]');
    staleConfirmBtn.focus();

    // While busy on gen1, staleConfirmBtn click must be ignored
    ctrl.setBusy(true, gen1);
    staleConfirmBtn.click();
    assert.equal(gen1Confirmed, 0, "stale confirmBtn must be ignored after setBusy(true)");

    // Double-open gen2 while gen1 is open -> detaches dom1, preserves triggerBtn
    ctrl.open({
      documentSessionId: "doc-2",
      filename: "Second.docx",
      draftSavedAt: "2026-12-13T16:05:00Z",
      onConfirm: () => {},
      onCancel: () => {
        gen2Cancelled += 1;
      },
    });
    const dom2 = ctrl.renderModal();
    modalHost.replaceChildren(dom2);
    assert.equal(staleConfirmBtn.isConnected, false);

    // Clicking staleCancelBtn from gen1 must NOT dismiss gen2 or call gen1Cancelled
    staleCancelBtn.click();
    assert.equal(ctrl.isOpen(), true, "stale gen1 cancelBtn must not close gen2");
    assert.equal(gen1Cancelled, 0);

    // Calling cancel(true) (as Escape handler does) invokes gen2 onCancel and restores triggerBtn
    ctrl.cancel(true);
    assert.equal(ctrl.isOpen(), false);
    assert.equal(gen2Cancelled, 1);
    assert.equal(
      env.doc.activeElement,
      triggerBtn,
      "double-open conflict modal must restore focus to original triggerBtn",
    );
  } finally {
    env.restore();
  }
});

test("Regression (Fix 5): WorkspaceBrowserController Hub Dismiss/Escape, workspace-switch dismissal reset, and Unlock double-click re-entrancy guard", async () => {
  const env = installMockDomEnv();
  try {
    let session = makeAuthenticatedSession({ vault_unlocked: true });
    let jitUnlockCalls = 0;
    let resolveJit;
    let vaultUnlocked = false;

    env.setTauriInvoke((cmd, args) => {
      if (cmd === "browse_workspace_tree") {
        return makeWorkspaceTree(args.request.workspace_id);
      }
      if (cmd === "list_recoverable_drafts") {
        const wsId = args.request.workspace_id;
        return {
          vault_unlocked: vaultUnlocked,
          pruned_expired_count: 0,
          drafts: [
            {
              draft_id: `drf_${wsId}`,
              workspace_id: wsId,
              resource_id: `res_${wsId}`,
              updated_at: "2026-12-13T17:00:00Z",
              saved_at: "2026-12-13T17:00:00Z",
              ciphertext_bytes: 256,
              kem_algorithm: "HybridPQ",
              metadata_locked: !vaultUnlocked,
              ...(vaultUnlocked
                ? { original_filename: `Unlocked-${wsId}.docx` }
                : {}),
            },
          ],
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    const browser = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      runWithJitAuth: async (opts, fn) => {
        if (opts.actionContext === "view saved draft names") {
          jitUnlockCalls += 1;
          await new Promise((resolve) => {
            resolveJit = resolve;
          });
          vaultUnlocked = true;
          session = makeAuthenticatedSession({ vault_unlocked: true });
        }
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      isDisplayProtectionBlocked: () => false,
      requestRender: () => {},
    });

    await browser.openWorkspaceById("ws-1");
    session = makeAuthenticatedSession({ vault_unlocked: false });
    await browser.refreshRecoverableDrafts();
    const hubEl = browser.renderHubWorkspace();
    assert.ok(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'));

    // Rapid double-click on Unlock Veil while JIT auth is pending invokes runWithJitAuth strictly ONCE
    const unlockBtn = hubEl.querySelector('[data-wb-draft-unlock="true"]');
    assert.ok(unlockBtn);
    unlockBtn.click();
    unlockBtn.click();
    const unlockBtnDuringPending = hubEl.querySelector('[data-wb-draft-unlock="true"]');
    assert.equal(unlockBtnDuringPending.disabled, true, "Unlock button must disable while unlocking");
    assert.equal(jitUnlockCalls, 1, "double-click must not re-enter runWithJitAuth concurrently");

    resolveJit();
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(
      hubEl.querySelector('[data-wb-draft-recovery-banner="true"]')?.textContent.includes("Unlocked-ws-1.docx"),
    );

    // Dismiss button hides banner on ws-1
    const dismissBtn = hubEl.querySelector('[data-wb-draft-dismiss="true"]');
    assert.ok(dismissBtn);
    dismissBtn.click();
    assert.equal(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'), null);

    // Switching workspace to ws-2 resets dismissal and shows ws-2 banner
    await browser.openWorkspaceById("ws-2");
    const ws2Banner = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(ws2Banner, "workspace switch must show recovery banner for new workspace");

    // Pressing Escape on Hub banner dismisses it
    ws2Banner.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'), null);
  } finally {
    env.restore();
  }
});

// ---------------------------------------------------------------------------
// 10. Controller PR #197 Review Regression Suite (H-1..H-4, M-1..M-4, Lows)
// ---------------------------------------------------------------------------

test("Regression (M-2): EditorViewportController.applyRecoveredBuffer clears stale watermarkSpec on diverged docId when optional and fails closed when required", async () => {
  const env = installMockDomEnv();
  try {
    // Case 1: Optional watermark (watermarkRequired = false)
    const optionalCtrl = new EditorViewportController();
    const docOld = makeOpenDocumentDto({
      document_session_id: "doc-opt-old",
      watermark_required: false,
    });
    const oldBuf = makeEditorBuffer({
      document_session_id: "doc-opt-old",
      content: { format: "txt", text: "Original" },
    });
    const oldSpec = makeWatermarkSpec("doc-opt-old", {
      watermark_required: false,
    });
    const openedOpt = await optionalCtrl.openRecoveredBuffer(
      { document: docOld, buffer: oldBuf, watermark_spec: oldSpec },
      () => {},
      { watermarkRequired: false },
    );
    assert.equal(openedOpt, true);

    // Apply diverged buffer WITHOUT options.watermarkSpec -> must clear stale doc-opt-old spec, NOT false-positive mismatch lock
    const newBuf = makeEditorBuffer({
      document_session_id: "doc-opt-new",
      dirty: true,
      content: { format: "txt", text: "Recovered diverged draft" },
    });
    const appliedOpt = optionalCtrl.applyRecoveredBuffer(newBuf, () => {});
    assert.equal(
      appliedOpt,
      true,
      "optional watermark doc must apply diverged recovered buffer without false-positive Watermark Mismatch",
    );
    assert.equal(optionalCtrl.getActiveBuffer()?.document_session_id, "doc-opt-new");
    const renderedOpt = optionalCtrl.renderCard(false, () => {});
    assert.ok(renderedOpt);
    assert.equal(
      renderedOpt.textContent.includes("Watermark verification did not match"),
      false,
      "rendering after stale watermarkSpec clear must not fail-closed with Watermark Mismatch",
    );
    optionalCtrl.wipeForPurge("test_cleanup");

    // Case 2: Mandatory watermark (watermarkRequired = true) without options.watermarkSpec on diverged docId -> must fail closed cleanly
    let failClosedDocId = null;
    const reqCtrl = new EditorViewportController();
    const docReqOld = makeOpenDocumentDto({
      document_session_id: "doc-req-old",
      watermark_required: true,
    });
    const openedReq = await reqCtrl.openRecoveredBuffer(
      {
        document: docReqOld,
        buffer: makeEditorBuffer({ document_session_id: "doc-req-old" }),
        watermark_spec: makeWatermarkSpec("doc-req-old", {
          watermark_required: true,
        }),
      },
      () => {},
      {
        watermarkRequired: true,
        onWatermarkFailClosed: (lockedId) => {
          failClosedDocId = lockedId;
        },
      },
    );
    assert.equal(openedReq, true);

    const appliedReq = reqCtrl.applyRecoveredBuffer(
      makeEditorBuffer({
        document_session_id: "doc-req-new",
        dirty: true,
        content: { format: "txt", text: "Should fail closed" },
      }),
      () => {},
    );
    assert.equal(
      appliedReq,
      false,
      "mandatory watermark doc must fail closed when diverged recovered buffer omits watermarkSpec",
    );
    assert.equal(failClosedDocId, "doc-req-new");
    reqCtrl.wipeForPurge("test_cleanup");
  } finally {
    env.restore();
  }
});

test("Regression (H-4, M-4, M-3, Low): WorkspaceBrowserController vault-locked guard, resetRecoverableDrafts, Dismiss/Escape busy guards, Hub non-premature removal, and vault_unlocked=false snapshot resync", async () => {
  const env = installMockDomEnv();
  try {
    let session = makeAuthenticatedSession({
      session_id: "sess-A",
      vault_unlocked: false,
    });
    let hostBusy = false;
    let refreshSnapshotCalls = 0;
    let resolveRecover;
    let unlockResponseVaultUnlocked = false;
    let listCalls = 0;

    env.setTauriInvoke((cmd, args) => {
      if (cmd === "browse_workspace_tree") {
        return makeWorkspaceTree(args.request.workspace_id);
      }
      if (cmd === "list_recoverable_drafts") {
        listCalls += 1;
        return {
          vault_unlocked: unlockResponseVaultUnlocked,
          pruned_expired_count: 0,
          drafts: [
            {
              draft_id: "drf_secret_1",
              workspace_id: args.request.workspace_id,
              resource_id: "res_secret_1",
              updated_at: "2026-12-13T17:10:00Z",
              saved_at: "2026-12-13T17:10:00Z",
              ciphertext_bytes: 512,
              kem_algorithm: "HybridPQ",
              // Deliberately false even while sess.vault_unlocked is false to test H-4 defense-in-depth!
              metadata_locked: false,
              original_filename: "TopSecretMerger.docx",
            },
          ],
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    const browser = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => hostBusy,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {
        refreshSnapshotCalls += 1;
      },
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onRecoverDraft: async () =>
        new Promise((resolve) => {
          resolveRecover = resolve;
        }),
      isDisplayProtectionBlocked: () => false,
      requestRender: () => {},
    });

    await browser.openWorkspaceById("ws-1");
    const hubEl = browser.renderHubWorkspace();
    const bannerLocked = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(bannerLocked);
    // [H-4] Even when draft.metadata_locked === false, !sess.vault_unlocked MUST mask filename and show Unlock Veil
    assert.equal(
      bannerLocked.textContent.includes("TopSecretMerger.docx"),
      false,
      "H-4: Hub must mask draft filename whenever sess.vault_unlocked is false",
    );
    assert.ok(
      bannerLocked.textContent.includes("Unlock Veil to view draft names"),
      "H-4: Hub must show Unlock Veil prompt whenever sess.vault_unlocked is false",
    );

    // [Low] Clicking Unlock Veil when response.vault_unlocked === false must call refreshSnapshot() to resync
    const unlockBtn = bannerLocked.querySelector('[data-wb-draft-unlock="true"]');
    assert.ok(unlockBtn);
    unlockBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(
      refreshSnapshotCalls,
      1,
      "Low: handleUnlockToViewDrafts must call refreshSnapshot when response.vault_unlocked is false",
    );

    // Unlock vault so filename reveals
    unlockResponseVaultUnlocked = true;
    session = makeAuthenticatedSession({
      session_id: "sess-A",
      vault_unlocked: true,
    });
    await browser.refreshRecoverableDrafts();
    const bannerUnlocked = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    assert.ok(bannerUnlocked.textContent.includes("TopSecretMerger.docx"));

    // [M-4] While Open & Recover is in flight, Dismiss button is disabled and Escape/click do NOT dismiss
    const recoverBtn = bannerUnlocked.querySelector('[data-wb-draft-recover="res_secret_1"]');
    recoverBtn.click();
    const bannerDuringAction = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    const dismissDuringAction = bannerDuringAction.querySelector('[data-wb-draft-dismiss="true"]');
    assert.equal(
      dismissDuringAction.disabled,
      true,
      "M-4: Dismiss button must be disabled while a Hub draft action is busy",
    );
    dismissDuringAction.dispatchEvent({ type: "click" });
    bannerDuringAction.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.ok(
      hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'),
      "M-4: Dismiss click and Escape must be ignored while draft action is busy",
    );

    // [M-3] Resolving onRecoverDraft with false (e.g. existingTab handoff) must NOT prematurely remove draft from Hub
    resolveRecover(false);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(
      browser.getRecoverableDrafts().length,
      1,
      "M-3: returning false from onRecoverDraft must not prematurely drop the draft from Hub",
    );

    // [M-4] When host.isBusy() flips true even after render, live guard blocks Dismiss click and Escape
    const bannerIdle = hubEl.querySelector('[data-wb-draft-recovery-banner="true"]');
    const dismissIdle = bannerIdle.querySelector('[data-wb-draft-dismiss="true"]');
    hostBusy = true;
    dismissIdle.click();
    bannerIdle.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.ok(
      hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'),
      "M-4: live isBusy() guard must block Dismiss and Escape when host becomes busy",
    );
    hostBusy = false;

    // [H-4] resetRecoverableDrafts() (invoked on session-ID swap) clears drafts, dismissal, and DOM
    const priorListCalls = listCalls;
    browser.resetRecoverableDrafts();
    assert.equal(browser.getRecoverableDrafts().length, 0);
    assert.equal(
      hubEl.querySelector('[data-wb-draft-recovery-banner="true"]'),
      null,
      "H-4: resetRecoverableDrafts must immediately clear Hub recovery banner DOM",
    );
    assert.equal(listCalls, priorListCalls);
  } finally {
    env.restore();
  }
});

test("Regression (M-1 & Low): Wiki/LOK onViewportPurged fires after activeDoc clears (requires trackedDocId) and TabWorkspaceManager labels dirty-close 'Close Without Saving' when hasLocalDraft is true", async () => {
  const env = installMockDomEnv();
  try {
    // [M-1] Reproduce why trackedDocId is required: inside onViewportPurged, getDisplayedDocumentSessionId() is ALREADY null
    let wikiTrackedId = "doc-wiki-1";
    const wikiDestroyedIds = [];
    const wikiCtrl = new MarkdownWikiController({
      onViewportOpen: (docId) => {
        wikiTrackedId = docId;
      },
      onViewportPurged: () => {
        assert.equal(
          wikiCtrl.getDisplayedDocumentSessionId(),
          null,
          "MarkdownWikiController clears activeDocSessionId before calling onViewportPurged",
        );
        wikiDestroyedIds.push(wikiTrackedId);
      },
    });
    wikiCtrl.openEditableBuffer(
      {
        document: makeOpenDocumentDto({
          document_session_id: "doc-wiki-1",
          original_filename: "Guide.md",
          virtual_path: "/Guide.md",
          mime_hint: "text/markdown",
        }),
        buffer: makeEditorBuffer({
          document_session_id: "doc-wiki-1",
          format: "markdown",
          content: { format: "markdown", text: "# Initial" },
        }),
        watermark_spec: makeWatermarkSpec("doc-wiki-1"),
      },
      null,
      "sess-1",
    );
    wikiCtrl.applyRecoveredBuffer(
      makeEditorBuffer({
        document_session_id: "doc-wiki-2",
        format: "markdown",
        dirty: true,
        content: { format: "markdown", text: "# Diverged" },
      }),
      {
        watermarkSpec: makeWatermarkSpec("doc-wiki-2"),
        expectedSessionId: "sess-1",
      },
    );
    assert.equal(wikiTrackedId, "doc-wiki-2");
    wikiCtrl.purgeLocalOnly("test_purge");
    assert.deepEqual(
      wikiDestroyedIds,
      ["doc-wiki-2"],
      "M-1: trackedDocId updated in onViewportOpen ensures diverged doc-wiki-2 watermark is destroyed on purge",
    );

    // [Low] Dirty-close modal button label is "Close Without Saving" when hasLocalDraft === true, "Discard" when false
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });
    const baseDesc = {
      tabId: "doc-draft-yes",
      documentSessionId: "doc-draft-yes",
      workspaceId: "ws-1",
      resourceId: "res-1",
      filename: "Drafted.docx",
      virtualPath: "/Drafted.docx",
      mimeHint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      iconKind: "doc",
      kind: "editor",
      accessMode: "editable",
      dirty: true,
      hasLocalDraft: true,
      zoom: 1.0,
      statusSummary: "Ready",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const refsYes = tabMgr.createDocumentTabPane(baseDesc, env.doc.createElement("div"));
    tabMgr.openOrFocusTab(baseDesc, refsYes.paneEl);
    assert.equal(await tabMgr.requestCloseTab("doc-draft-yes"), "prompted");
    const modalWithDraft = tabMgr.renderDirtyCloseModal();
    assert.equal(
      modalWithDraft.querySelector('[data-dirty-action="discard"]')?.textContent,
      "Close Without Saving",
      "Low: single-tab dirty-close action must say 'Close Without Saving' when hasLocalDraft === true",
    );
    await tabMgr.resolveDirtyClosePrompt("cancel");

    const noDraftDesc = {
      ...baseDesc,
      tabId: "doc-draft-no",
      documentSessionId: "doc-draft-no",
      resourceId: "res-2",
      filename: "UnsavedOnly.docx",
      hasLocalDraft: false,
    };
    const refsNo = tabMgr.createDocumentTabPane(noDraftDesc, env.doc.createElement("div"));
    tabMgr.openOrFocusTab(noDraftDesc, refsNo.paneEl);
    assert.equal(await tabMgr.requestCloseTab("doc-draft-no"), "prompted");
    const modalWithoutDraft = tabMgr.renderDirtyCloseModal();
    assert.equal(
      modalWithoutDraft.querySelector('[data-dirty-action="discard"]')?.textContent,
      "Discard",
      "single-tab dirty-close action keeps 'Discard' when hasLocalDraft === false",
    );
    await tabMgr.resolveDirtyClosePrompt("cancel");
  } finally {
    env.restore();
  }
});

test("Regression (H-1, H-2, H-3, H-4, M-1, M-3, Low): Static wiring audit on main.ts verifies orphan cleanup, pinned expectedSessionId, diverged error recovery, modal mutual exclusion, session swap, watermark tracking, Hub guards & discard serialization", () => {
  const mainSrc = fs.readFileSync(path.join(UI_ROOT, "src/main.ts"), "utf8");

  // [H-1] Pinned expectedSessionId & orphan cleanup in executeRestoreTabDraft and handleRecoverDraftFromHub
  const execRestoreStart = mainSrc.indexOf("async function executeRestoreTabDraft(");
  const execRestoreEnd = mainSrc.indexOf("async function handleDiscardTabDraft(");
  const execRestoreBody = mainSrc.slice(execRestoreStart, execRestoreEnd);
  assert.ok(
    execRestoreBody.includes("expected_session_id: expectedSessionId"),
    "H-1: executeRestoreTabDraft must pass pinned expectedSessionId",
  );
  assert.equal(
    execRestoreBody.includes("expected_session_id: state.session?.session_id"),
    false,
    "H-1: executeRestoreTabDraft must NOT pass live state.session?.session_id",
  );
  assert.ok(
    execRestoreBody.includes("await closeOrphanedRestoredDocumentBestEffort(resp);"),
    "H-1: executeRestoreTabDraft must close orphaned restored doc on post-await continuity failure",
  );

  // [H-2] applyRestoredDraftInPlace resets busy/error/banner on every failure path, closes diverged LOK worker on mount failure, and catch resolves entry.docId
  const applyStart = mainSrc.indexOf("async function applyRestoredDraftInPlace(");
  const applyEnd = mainSrc.indexOf("async function executeRestoreTabDraft(");
  const applyBody = mainSrc.slice(applyStart, applyEnd);
  assert.ok(
    applyBody.includes("const failInPlaceRestore ="),
    "H-2: applyRestoredDraftInPlace must reset busy, set error, and re-render banner on failure paths",
  );
  assert.ok(
    applyBody.includes("closeDocumentSessionOnFailure: newDocId !== existingDocId"),
    "H-2: diverged LOK mount failure must close orphaned newDocId worker",
  );
  assert.ok(
    execRestoreBody.includes("const activeDocId = entry.docId;"),
    "H-2: executeRestoreTabDraft catch block must resolve entry.docId for post-rekey cleanup",
  );

  // [H-3] draftConflictModal mutual exclusion & teardown across all openers/teardowns
  const handleRestoreClickBody = mainSrc.slice(
    mainSrc.indexOf("function handleRestoreTabDraftClick("),
    mainSrc.indexOf("async function closeOrphanedRestoredDocumentBestEffort("),
  );
  for (const siblingClose of [
    "state.settingsModalOpen = false;",
    "contextualModal.close();",
    'shareModal.close("draft_conflict_modal");',
    'moveModal.close("draft_conflict_modal");',
  ]) {
    assert.ok(
      handleRestoreClickBody.includes(siblingClose),
      `H-3: handleRestoreTabDraftClick must close sibling modal (${siblingClose}) before opening draftConflictModal`,
    );
  }
  const shareModalBody = mainSrc.slice(
    mainSrc.indexOf("function openShareDocumentModal("),
    mainSrc.indexOf("function openMoveItemModal("),
  );
  assert.ok(shareModalBody.includes("draftConflictModal.close(false);"), "H-3: openShareDocumentModal");
  const moveModalBody = mainSrc.slice(
    mainSrc.indexOf("function openMoveItemModal("),
    mainSrc.indexOf("function handleShareDocumentTab("),
  );
  assert.ok(moveModalBody.includes("draftConflictModal.close(false);"), "H-3: openMoveItemModal");
  const openCtxBody = mainSrc.slice(
    mainSrc.indexOf("openContextualModal: (cfg) => {"),
    mainSrc.indexOf("runWithJitAuth,", mainSrc.indexOf("openContextualModal: (cfg) => {")),
  );
  assert.ok(openCtxBody.includes("draftConflictModal.close(false);"), "H-3: openContextualModal");
  const clearOpenDocsBody = mainSrc.slice(
    mainSrc.indexOf("clearOpenDocumentSessions: () => {"),
    mainSrc.indexOf("setErrorBanner: (message) => {"),
  );
  assert.ok(
    clearOpenDocsBody.includes("draftConflictModal.close(false);") &&
      clearOpenDocsBody.includes('draftAutosave.cancelAll("display_protection_failed");'),
    "H-3: clearOpenDocumentSessions must close draftConflictModal and cancel draftAutosave",
  );
  const settingsModalBody = mainSrc.slice(
    mainSrc.indexOf("function openSettingsModal("),
    mainSrc.indexOf("function closeSettingsModal("),
  );
  assert.ok(settingsModalBody.includes("draftConflictModal.close(false);"), "H-3: openSettingsModal");
  const reauthBody = mainSrc.slice(
    mainSrc.indexOf("async function handleReauthenticate("),
    mainSrc.indexOf("function startSessionHealthTimer("),
  );
  assert.ok(reauthBody.includes("draftConflictModal.close(false);"), "H-3: handleReauthenticate");
  const deleteTabsBody = mainSrc.slice(
    mainSrc.indexOf("async function closeDocumentTabsForDeletedPaths("),
    mainSrc.indexOf("const isNotFound =", mainSrc.indexOf("async function closeDocumentTabsForDeletedPaths(")),
  );
  assert.ok(
    deleteTabsBody.includes("if (draftConflictModal.getActiveDocumentSessionId() === docId)") &&
      deleteTabsBody.includes("draftConflictModal.close(false);"),
    "H-3: closeDocumentTabsForDeletedPaths must close draftConflictModal when its target doc is deleted",
  );

  // [H-4] refreshSnapshot session-ID swap clears inFlightDraftRestores, tabRecoveryState, banners & Hub drafts
  const refreshBody = mainSrc.slice(
    mainSrc.indexOf("if (prevSessionId && session.session_id !== prevSessionId) {"),
    mainSrc.indexOf("const activeIds = new Set("),
  );
  for (const snippet of [
    "inFlightDraftRestores.clear();",
    "inFlightDraftDiscards.clear();",
    "tabRecoveryState.clear();",
    "tabWorkspace.clearAllRecoveryBanners();",
    "workspaceBrowser.resetRecoverableDrafts();",
  ]) {
    assert.ok(refreshBody.includes(snippet), `H-4: refreshSnapshot session swap must include ${snippet}`);
  }

  // [M-1] Wiki & LOK per-tab controllers track trackedDocId updated on onViewportOpen and destroyed on onViewportPurged
  const wikiCtrlBody = mainSrc.slice(
    mainSrc.indexOf("function createPerTabWikiController("),
    mainSrc.indexOf("function createPerTabLokController("),
  );
  const lokCtrlBody = mainSrc.slice(
    mainSrc.indexOf("function createPerTabLokController("),
    mainSrc.indexOf("type RegisterDocumentTabResult"),
  );
  for (const [name, body] of [
    ["createPerTabWikiController", wikiCtrlBody],
    ["createPerTabLokController", lokCtrlBody],
  ]) {
    assert.ok(body.includes("let trackedDocId = docId;"), `M-1: ${name} must declare trackedDocId`);
    assert.ok(body.includes("trackedDocId = documentSessionId;"), `M-1: ${name} must update trackedDocId in onViewportOpen`);
    assert.ok(body.includes("rekeyedIds.add(trackedDocId);"), `M-1: ${name} must destroy trackedDocId in onViewportPurged`);
  }

  // [M-3] handleRecoverDraftFromHub edge cases
  const hubRecoverStart = mainSrc.indexOf("async function handleRecoverDraftFromHub(");
  const hubRecoverEnd = mainSrc.indexOf("interface PersistentWorkspaceShellRefs");
  const hubRecoverBody = mainSrc.slice(hubRecoverStart, hubRecoverEnd);
  assert.ok(
    hubRecoverBody.includes("expected_session_id: expectedSessionId"),
    "H-1: handleRecoverDraftFromHub must pass pinned expectedSessionId",
  );
  assert.equal(
    hubRecoverBody.includes("expected_session_id: state.session?.session_id"),
    false,
    "H-1: handleRecoverDraftFromHub must NOT pass live state.session?.session_id",
  );
  assert.ok(
    hubRecoverBody.includes("const inFlightKey = `${draft.workspace_id}\\0${draft.resource_id}`;") &&
      hubRecoverBody.includes("inFlightDocumentOpens.set(inFlightKey, recoverPromise);"),
    "M-3: handleRecoverDraftFromHub must share inFlightDocumentOpens keying with handleOpenDocument",
  );
  assert.ok(
    hubRecoverBody.includes("await closeOrphanedLokOnFailure(docId, true);"),
    "M-3: RichOffice ineligible path must call closeOrphanedLokOnFailure(docId, true)",
  );
  assert.ok(
    hubRecoverBody.includes('tabEditor.wipeForPurge("register_ineligible");') &&
      hubRecoverBody.includes("wrapperEl.replaceChildren();"),
    "M-3: Basic ineligible path must wipe tabEditor and clear wrapperEl",
  );
  assert.ok(
    hubRecoverBody.includes("Unable to open the restored draft in this editor."),
    "M-3: handleRecoverDraftFromHub must have an explicit else branch closing orphaned doc and surfacing an error",
  );

  // [Low] handleDiscardTabDraft serializes via inFlightDraftDiscards and re-arms autosave if still dirty
  const discardBody = mainSrc.slice(
    mainSrc.indexOf("async function handleDiscardTabDraft("),
    mainSrc.indexOf("async function handleRecoverDraftFromHub("),
  );
  assert.ok(
    discardBody.includes("inFlightDraftDiscards.add(docId);") &&
      discardBody.includes("inFlightDraftDiscards.delete(docId);") &&
      discardBody.includes("draftAutosave.notifyContentEdited(docId);"),
    "Low: handleDiscardTabDraft must serialize against draftAutosave and re-arm if still dirty",
  );
});


