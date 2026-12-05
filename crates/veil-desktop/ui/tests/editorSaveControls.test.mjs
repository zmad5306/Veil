/**
 * Native Node 22 verification suite for Embedded Editor Save, Key Rotation,
 * Optimistic Concurrency Conflict, and Close Controls (#37, #38).
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  executeEditorIoClose,
  executeEditorSave,
  getLastEditorSaveResponse,
  isStorageConflictError,
  renderEditorSaveControlsBar,
  wipeEditorSaveControlsState,
} from "../src/editorSaveControls.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

class MiniMockElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.type = "";
    this.name = "";
    this.autocomplete = "";
    this.placeholder = "";
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, []);
    }
    this.listeners.get(type).push(fn);
  }

  click() {
    for (const fn of this.listeners.get("click") ?? []) {
      fn({ preventDefault() {} });
    }
  }
}

function findAll(root, predicate, acc = []) {
  if (predicate(root)) {
    acc.push(root);
  }
  for (const child of root.children) {
    findAll(child, predicate, acc);
  }
  return acc;
}

function withMockDocument(fn) {
  const prevDoc = globalThis.document;
  globalThis.document = {
    createElement: (tag) => new MiniMockElement(tag),
  };
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      wipeEditorSaveControlsState();
      globalThis.document = prevDoc;
    });
}

function sampleBuffer(dirty = true) {
  return {
    document_session_id: "doc-session-38",
    workspace_id: "ws_test_38",
    resource_id: "res_doc_38",
    original_filename: "notes.txt",
    virtual_path: "/Team/notes.txt",
    format: "txt",
    revision: dirty ? 2 : 1,
    dirty,
    plaintext_bytes: 42,
    plaintext_sha256: "a".repeat(64),
    opened_at: "2026-12-05T00:00:00Z",
    modified_at: "2026-12-05T00:01:00Z",
    runtime: {
      backend_kind: "local_embedded_in_memory",
      health: "healthy",
      bound_endpoint: "127.0.0.1:45555",
      external_network_disabled: true,
      disk_persistence_disabled: true,
      restart_count: 0,
      max_restarts: 3,
      active_editor_sessions: 1,
      detail: "healthy",
    },
    content: { format: "txt", text: "updated text" },
  };
}

test("[#38] Save and Save & Rotate Key controls clear passphrase synchronously, display status, and track dirty state", async () => {
  await withMockDocument(async () => {
    const dispatched = [];
    const savedCallbacks = [];
    let renderCount = 0;

    const mockIpc = {
      editorIoSaveDocument: async (req) => {
        dispatched.push(req);
        if (req.rotate_key) {
          return {
            document_session_id: req.document_session_id,
            workspace_id: "ws_test_38",
            resource_id: "res_doc_38",
            previous_opaque_blob_id: "blob_old_001",
            opaque_blob_id: "blob_rotated_002",
            blob_version: "v3",
            previous_key_version: 1,
            key_version: 2,
            rotated: true,
            nonce_refreshed: true,
            cipher_suite: "aes-256-gcm",
            document_version: 3,
            plaintext_bytes: 42,
            ciphertext_bytes: 412,
            plaintext_sha256: "b".repeat(64),
            modified_at: "2026-12-05T00:03:00Z",
            revoked_previous_envelopes: 1,
            stored_new_envelopes: 2,
            manifest_revision: 4,
            closed_after_save: false,
            purged_targets: 4,
          };
        }
        return {
          document_session_id: req.document_session_id,
          workspace_id: "ws_test_38",
          resource_id: "res_doc_38",
          previous_opaque_blob_id: "blob_old_001",
          opaque_blob_id: "blob_old_001",
          blob_version: "v2",
          previous_key_version: 1,
          key_version: 1,
          rotated: false,
          nonce_refreshed: true,
          cipher_suite: "aes-256-gcm",
          document_version: 2,
          plaintext_bytes: 42,
          ciphertext_bytes: 400,
          plaintext_sha256: "b".repeat(64),
          modified_at: "2026-12-05T00:02:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 0,
          closed_after_save: false,
          purged_targets: 3,
        };
      },
      editorIoCloseDocument: async (req) => ({
        document_session_id: req.document_session_id,
        editor_session_closed: true,
        io_channel_closed: true,
        document_session_closed: true,
        purged_targets: 5,
        remaining_io_channels: 0,
      }),
    };

    const callbacks = {
      expectedSessionId: "sess-123",
      onRender: () => {
        renderCount += 1;
      },
      onSaved: (res) => {
        savedCallbacks.push(res);
      },
      ipc: mockIpc,
    };

    // Initial render shows Dirty badge and empty password input
    const bar1 = renderEditorSaveControlsBar(sampleBuffer(true), false, callbacks);
    const dirtyPill = findAll(bar1, (n) => n.getAttribute("data-editor-dirty-state") !== null)[0];
    assert.equal(dirtyPill.getAttribute("data-editor-dirty-state"), "dirty");

    const passInput = findAll(bar1, (n) => n.tagName === "INPUT")[0];
    assert.equal(passInput.type, "password");
    assert.equal(passInput.autocomplete, "off");

    // Clicking Save with empty passphrase fails fast without calling IPC
    const saveBtn = findAll(bar1, (n) => n.getAttribute("data-editor-action") === "save")[0];
    saveBtn.click();
    await new Promise((r) => setImmediate(r));
    assert.equal(dispatched.length, 0);

    // Supply passphrase and trigger Save -> passphrase cleared synchronously before IPC awaits
    passInput.value = "EphemeralKeystorePass!42";
    saveBtn.click();
    assert.equal(passInput.value, "", "passphrase input MUST be cleared synchronously on click");
    await new Promise((r) => setImmediate(r));

    assert.equal(dispatched.length, 1);
    assert.equal(dispatched[0].rotate_key, false);
    assert.equal(dispatched[0].expected_session_id, "sess-123");
    assert.equal(savedCallbacks.length, 1);
    assert.equal(getLastEditorSaveResponse().blob_version, "v2");
    assert.equal(getLastEditorSaveResponse().nonce_refreshed, true);

    // Re-render after save reflects Clean pill + status metadata
    const bar2 = renderEditorSaveControlsBar(sampleBuffer(false), false, callbacks);
    const cleanPill = findAll(bar2, (n) => n.getAttribute("data-editor-dirty-state") !== null)[0];
    assert.equal(cleanPill.getAttribute("data-editor-dirty-state"), "clean");
    const statusStrip = findAll(bar2, (n) => n.getAttribute("data-editor-save-status") === "true")[0];
    assert.ok(statusStrip, "save status strip should render after save");
    assert.ok(statusStrip.children.some((c) => c.textContent.includes("key_v1")));
    assert.ok(statusStrip.children.some((c) => c.textContent.includes("Fresh CSPRNG Nonce")));

    // Trigger Save & Rotate Key
    const passInput2 = findAll(bar2, (n) => n.tagName === "INPUT")[0];
    const rotateBtn = findAll(
      bar2,
      (n) => n.getAttribute("data-editor-action") === "save-rotate",
    )[0];
    passInput2.value = "EphemeralKeystorePass!42";
    rotateBtn.click();
    assert.equal(passInput2.value, "");
    await new Promise((r) => setImmediate(r));

    assert.equal(dispatched.length, 2);
    assert.equal(dispatched[1].rotate_key, true);
    assert.equal(getLastEditorSaveResponse().rotated, true);
    assert.equal(getLastEditorSaveResponse().key_version, 2);
    assert.equal(getLastEditorSaveResponse().opaque_blob_id, "blob_rotated_002");

    const bar3 = renderEditorSaveControlsBar(sampleBuffer(false), false, callbacks);
    const rotatedStatus = findAll(
      bar3,
      (n) => n.getAttribute("data-editor-save-status") === "true",
    )[0];
    assert.ok(rotatedStatus.children.some((c) => c.textContent.includes("Rotated v1→v2")));
    assert.ok(renderCount > 0);
  });
});

test("[#38] Storage conflict surfaces dedicated conflict banner and Close triggers Rust purge", async () => {
  await withMockDocument(async () => {
    assert.equal(
      isStorageConflictError({ code: "storage_conflict", message: "etag mismatch" }),
      true,
    );
    assert.equal(
      isStorageConflictError({ code: "capability_denied", message: "view only" }),
      false,
    );

    const closedEvents = [];
    const callbacks = {
      expectedSessionId: "sess-conflict",
      onRender: () => {},
      onClosed: (docId, resp) => {
        closedEvents.push({ docId, resp });
      },
      ipc: {
        editorIoSaveDocument: async () => {
          throw {
            code: "storage_conflict",
            message: "storage version conflict (expected v1, actual v2)",
          };
        },
        editorIoCloseDocument: async (req) => ({
          document_session_id: req.document_session_id,
          editor_session_closed: true,
          io_channel_closed: true,
          document_session_closed: true,
          purged_targets: 6,
          remaining_io_channels: 0,
        }),
      },
    };

    const res = await executeEditorSave(
      "doc-session-38",
      "Passphrase!99",
      false,
      callbacks,
    );
    assert.equal(res, null);

    const bar = renderEditorSaveControlsBar(sampleBuffer(true), false, callbacks);
    const conflictBanner = findAll(
      bar,
      (n) => n.getAttribute("data-editor-save-conflict") === "true",
    )[0];
    assert.ok(conflictBanner, "conflict banner must render on storage_conflict");
    assert.ok(conflictBanner.textContent.includes("storage_conflict"));
    assert.ok(conflictBanner.textContent.includes("writing plaintext to disk"));

    const closeResp = await executeEditorIoClose("doc-session-38", callbacks);
    assert.equal(closeResp.purged_targets, 6);
    assert.equal(closedEvents.length, 1);
    assert.equal(closedEvents[0].docId, "doc-session-38");
    assert.equal(getLastEditorSaveResponse(), null);
  });
});

test("[#37+#38] CSP compliance: editorSaveControls has zero inline styles, innerHTML, or web storage persistence", () => {
  const tsSrc = fs
    .readFileSync(path.join(UI_ROOT, "src", "editorSaveControls.ts"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");
  assert.equal(/\binnerHTML\b/.test(tsSrc), false, "must not use innerHTML");
  assert.equal(/\.style\./.test(tsSrc), false, "must not set inline styles via .style");
  assert.equal(/setAttribute\(\s*["']style["']/.test(tsSrc), false, "must not set style attribute");
  assert.equal(/localStorage|sessionStorage|indexedDB/i.test(tsSrc), false, "must not use web storage");
  assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket/.test(tsSrc), false, "must not make network calls");
});
