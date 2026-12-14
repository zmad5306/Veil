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
  isEditorSaveBusy,
  isStorageConflictError,
  renderEditorSaveControlsBar,
  wipeEditorSaveControlsState,
} from "../src/editorSaveControls.ts";
import {
  getActiveEditorDocumentId,
  getBlockedEditorDocumentId,
  openEditableDocumentViaMemoryPipe,
  renderEditorViewportCard,
  wipeEditorViewportForPurge,
} from "../src/editorViewport.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

class MiniMockElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.className = "";
    this._textContent = "";
    this.value = "";
    this.disabled = false;
    this.type = "";
    this.name = "";
    this.autocomplete = "";
    this.placeholder = "";
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.classList = {
      contains: (cls) => this.className.split(/\s+/).includes(cls),
    };
  }

  get textContent() {
    if (this.children.length > 0) {
      return this.children.map((c) => c.textContent).join("");
    }
    return this._textContent;
  }

  set textContent(value) {
    this._textContent = value == null ? "" : String(value);
    this.children = [];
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

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
    }
    return child;
  }

  replaceChildren(...nodes) {
    this.children = [...nodes];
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
      wipeEditorViewportForPurge("test_cleanup");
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

    // Initial render shows Dirty badge and ZERO persistent passphrase inputs (Wave 2)
    const bar1 = renderEditorSaveControlsBar(sampleBuffer(true), false, callbacks);
    const dirtyPill = findAll(bar1, (n) => n.getAttribute("data-editor-dirty-state") !== null)[0];
    assert.equal(dirtyPill.getAttribute("data-editor-dirty-state"), "dirty");

    const passInputs = findAll(bar1, (n) => n.tagName === "INPUT" && n.type === "password");
    assert.equal(
      passInputs.length,
      0,
      "Wave 2 save controls bar must render ZERO persistent passphrase inputs",
    );

    // Explicit empty passphrase passed directly to executeEditorSave still fails fast without IPC
    const emptyRes = await executeEditorSave("doc-session-38", "", false, callbacks);
    assert.equal(emptyRes, null);
    assert.equal(dispatched.length, 0);

    // Trigger Save via button -> uses unlocked session vault (passphrase omitted)
    const saveBtn = findAll(bar1, (n) => n.getAttribute("data-editor-action") === "save")[0];
    saveBtn.click();
    await new Promise((r) => setImmediate(r));

    assert.equal(dispatched.length, 1);
    assert.equal(dispatched[0].rotate_key, false);
    assert.equal(dispatched[0].passphrase, undefined);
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
    assert.ok(statusStrip.children.some((c) => c.textContent.includes("Key v1")));
    assert.ok(statusStrip.children.some((c) => c.textContent.includes("Encrypted")));

    // Trigger Save & Rotate Key
    const rotateBtn = findAll(
      bar2,
      (n) => n.getAttribute("data-editor-action") === "save-rotate",
    )[0];
    rotateBtn.click();
    await new Promise((r) => setImmediate(r));

    assert.equal(dispatched.length, 2);
    assert.equal(dispatched[1].rotate_key, true);
    assert.equal(dispatched[1].passphrase, undefined);
    assert.equal(getLastEditorSaveResponse().rotated, true);
    assert.equal(getLastEditorSaveResponse().key_version, 2);
    assert.equal(getLastEditorSaveResponse().opaque_blob_id, "blob_rotated_002");

    const bar3 = renderEditorSaveControlsBar(sampleBuffer(false), false, callbacks);
    const rotatedStatus = findAll(
      bar3,
      (n) => n.getAttribute("data-editor-save-status") === "true",
    )[0];
    assert.ok(rotatedStatus.children.some((c) => c.textContent.includes("Key Rotated (v1 → v2)")));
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
    assert.match(conflictBanner.textContent, /already exists|changed elsewhere|conflict/i);
    assert.ok(!conflictBanner.textContent.includes("[storage_conflict]"));
    assert.ok(conflictBanner.textContent.includes("local changes have been preserved"));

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

function sampleOpenResponse(docId, filename, text, purgedPrev = 0) {
  return {
    document: {
      document_session_id: docId,
      workspace_id: "ws_live_ui",
      resource_id: `res_${docId}`,
      opaque_blob_id: `blob_${docId}`,
      virtual_path: `/Team/${filename}`,
      original_filename: filename,
      mime_hint: "text/plain",
      access_mode: "editable",
      watermark_required: true,
      watermark_label: "CONFIDENTIAL",
      key_version: 1,
      cipher_suite: "aes-256-gcm",
      document_version: 1,
      plaintext_bytes: text.length,
      plaintext_sha256: "c".repeat(64),
      opened_at: "2026-12-05T00:00:00Z",
      modified_at: "2026-12-05T00:00:00Z",
      claim_expires_at: "2099-01-01T00:00:00Z",
      server_key_id: "ed25519-k1",
    },
    buffer: {
      ...sampleBuffer(false),
      document_session_id: docId,
      workspace_id: "ws_live_ui",
      resource_id: `res_${docId}`,
      original_filename: filename,
      virtual_path: `/Team/${filename}`,
      plaintext_bytes: text.length,
      content: { format: "txt", text },
    },
    channel_id: `chan-${docId}`,
    transport_kind: "os_memory_pipe",
    persistence_hardening: {
      disable_autosave: true,
      disable_backups: true,
      disable_lockfiles: true,
      disable_crash_recovery_dumps: true,
      disable_recent_files: true,
    },
    bytes_streamed: text.length,
    purged_previous_sessions: purgedPrev,
  };
}

function sampleWatermarkSpec(docId) {
  return {
    document_session_id: docId,
    workspace_id: "ws_live_ui",
    resource_id: `res_${docId}`,
    user_id: "usr_alice",
    username: "alice@veil.test",
    device_id: "dev_alice_1",
    client_ip: "127.0.0.1",
    access_mode: "editable",
    watermark_required: true,
    watermark_label: "CONFIDENTIAL",
    server_verified: true,
    server_time_utc_ms: Date.parse("2026-12-05T00:05:00Z"),
    claim_expires_at: "2099-01-01T00:00:00Z",
    server_key_id: "ed25519-k1",
    display_lines: ["alice@veil.test", "127.0.0.1", "CONFIDENTIAL"],
  };
}

test("[HIGH-1] Close button in live renderEditorViewportCard scrubs plaintext DOM synchronously and completes onClosed despite re-rendering", async () => {
  await withMockDocument(async () => {
    let resolveClose;
    const closePromise = new Promise((resolve) => {
      resolveClose = resolve;
    });
    const closedEvents = [];
    let latestCard = null;

    const saveIpc = {
      editorIoCloseDocument: async (req) => {
        await closePromise;
        return {
          document_session_id: req.document_session_id,
          editor_session_closed: true,
          io_channel_closed: true,
          document_session_closed: true,
          purged_targets: 4,
          remaining_io_channels: 0,
        };
      },
    };

    const renderLive = () => {
      latestCard = renderEditorViewportCard(false, renderLive, {
        expectedSessionId: "sess-close-test",
        saveIpc,
        onDocumentClosed: (docId, resp) => {
          closedEvents.push({ docId, resp });
        },
      });
    };

    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_live_ui",
        resource_id: "res_doc_close_1",
        passphrase: "Pass!1",
        expected_session_id: "sess-close-test",
        close_previous_editor_sessions: true,
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async () =>
            sampleOpenResponse(
              "doc-close-1",
              "SecretPlan.txt",
              "TOP_SECRET_PLAINTEXT_MUST_BE_PURGED",
            ),
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec("doc-close-1"),
        },
      },
    );

    assert.equal(getActiveEditorDocumentId(), "doc-close-1");
    const textareaBefore = findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0];
    assert.ok(textareaBefore);
    assert.equal(textareaBefore.value, "TOP_SECRET_PLAINTEXT_MUST_BE_PURGED");

    const closeBtn = findAll(
      latestCard,
      (n) => n.getAttribute("data-editor-action") === "close",
    )[0];
    assert.ok(closeBtn, "Close button must exist in save controls bar");

    // Click Close while IPC is still pending: plaintext MUST be scrubbed synchronously!
    closeBtn.click();
    assert.equal(
      textareaBefore.value,
      "",
      "live textarea value MUST be overwritten synchronously on Close click",
    );
    assert.equal(textareaBefore.disabled, true);
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(
      findAll(latestCard, (n) => n.tagName === "TEXTAREA").length,
      0,
      "re-rendered viewport card must contain zero plaintext textareas while close is in flight",
    );

    // Resolve IPC: onDocumentClosed MUST run (generation must NOT have been invalidated)
    resolveClose();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));

    assert.equal(closedEvents.length, 1, "onDocumentClosed MUST fire when Close IPC resolves");
    assert.equal(closedEvents[0].docId, "doc-close-1");
    assert.equal(closedEvents[0].resp.purged_targets, 4);
    assert.equal(isEditorSaveBusy(), false);

    // Also verify standalone renderEditorSaveControlsBar re-rendering inside onRender
    // without onBeforeClose STILL preserves closing generation and fires onClosed.
    const directClosed = [];
    const directBuf = sampleBuffer(true);
    let resolveDirectClose;
    const directCallbacks = {
      expectedSessionId: "sess-direct",
      onRender: () => {
        renderEditorSaveControlsBar(directBuf, false, directCallbacks);
      },
      onClosed: (docId, resp) => {
        directClosed.push({ docId, resp });
      },
      ipc: {
        editorIoCloseDocument: async (req) => {
          await new Promise((r) => {
            resolveDirectClose = r;
          });
          return {
            document_session_id: req.document_session_id,
            editor_session_closed: true,
            io_channel_closed: true,
            document_session_closed: true,
            purged_targets: 3,
            remaining_io_channels: 0,
          };
        },
      },
    };
    const closeTask = executeEditorIoClose(directBuf.document_session_id, directCallbacks);
    assert.equal(isEditorSaveBusy(), true);
    resolveDirectClose();
    const directResp = await closeTask;
    assert.ok(directResp, "standalone close must not be invalidated by onRender re-render");
    assert.equal(directClosed.length, 1);
    assert.equal(isEditorSaveBusy(), false);
  });
});

test("[HIGH-4] openEditableDocumentViaMemoryPipe invokes editor_io_open_document with close_previous_editor_sessions=true, enforces #44 fail-closed watermark, and purges prior doc on switch", async () => {
  await withMockDocument(async () => {
    const openCalls = [];
    let latestCard = null;
    const renderLive = () => {
      latestCard = renderEditorViewportCard(false, renderLive);
    };

    // 1. Open Doc A via memory pipe
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_live_ui",
        resource_id: "res_a",
        passphrase: "Pass!A",
        expected_session_id: "sess-switch-1",
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async (req) => {
            openCalls.push(req);
            return sampleOpenResponse("doc-a", "Alpha.txt", "DOC_A_PLAINTEXT_SECRET", 0);
          },
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec("doc-a"),
        },
      },
    );

    assert.equal(openCalls.length, 1);
    assert.equal(openCalls[0].close_previous_editor_sessions, true);
    assert.equal(openCalls[0].expected_session_id, "sess-switch-1");
    assert.equal(getActiveEditorDocumentId(), "doc-a");
    const docATextarea = findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0];
    assert.equal(docATextarea.value, "DOC_A_PLAINTEXT_SECRET");

    // 2. Switch to Doc B -> Doc A textarea MUST be scrubbed synchronously & Rust told to purge prior session
    let resolveDocBOpen;
    const switchPromise = openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_live_ui",
        resource_id: "res_b",
        passphrase: "Pass!B",
        expected_session_id: "sess-switch-1",
        close_previous_editor_sessions: true,
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async (req) => {
            openCalls.push(req);
            await new Promise((r) => {
              resolveDocBOpen = r;
            });
            return sampleOpenResponse("doc-b", "Beta.txt", "DOC_B_PLAINTEXT_SECRET", 1);
          },
          getDocumentWatermarkSpec: async () => sampleWatermarkSpec("doc-b"),
        },
      },
    );

    // Low #11a: While Doc B open IPC is still in flight, Doc A stays preserved (disabled via busy)
    // so a rejected open never destroys unsaved edits in Doc A (previous detached textarea is scrubbed on re-render).
    assert.equal(getActiveEditorDocumentId(), "doc-a");
    assert.equal(docATextarea.value, "", "detached prior textarea is scrubbed on re-render");
    const busyTextareas = findAll(latestCard, (n) => n.tagName === "TEXTAREA");
    assert.equal(busyTextareas.length, 1);
    assert.equal(busyTextareas[0].value, "DOC_A_PLAINTEXT_SECRET");
    assert.equal(busyTextareas[0].disabled, true);

    resolveDocBOpen();
    const openedB = await switchPromise;
    assert.equal(openedB.purged_previous_sessions, 1);
    assert.equal(openCalls.length, 2);
    assert.equal(openCalls[1].close_previous_editor_sessions, true);
    assert.equal(busyTextareas[0].value, "", "in-flight busy textarea MUST be scrubbed once Doc B succeeds");
    assert.equal(getActiveEditorDocumentId(), "doc-b");
    const docBTextarea = findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0];
    assert.equal(docBTextarea.value, "DOC_B_PLAINTEXT_SECRET");

    // 3. Watermark verification failure on memory-pipe open MUST fail closed with zero plaintext DOM
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_live_ui",
        resource_id: "res_wm_fail",
        passphrase: "Pass!C",
        expected_session_id: "sess-switch-1",
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async (req) => {
            openCalls.push(req);
            return sampleOpenResponse("doc-wm-fail", "Blocked.txt", "MUST_NOT_RENDER_IN_DOM", 1);
          },
          getDocumentWatermarkSpec: async () => {
            throw { code: "server_error", message: "watermark authority unreachable" };
          },
        },
      },
    );

    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-wm-fail");
    assert.equal(
      findAll(latestCard, (n) => n.tagName === "TEXTAREA").length,
      0,
      "fail-closed watermark error must block plaintext rendering in DOM",
    );
  });
});

test("[LOW-2] Double-save and double-close re-entrancy guards drop concurrent invocations while busy", async () => {
  await withMockDocument(async () => {
    let saveCalls = 0;
    let closeCalls = 0;
    let resolveSave;
    let resolveClose;

    const callbacks = {
      expectedSessionId: "sess-reentrant",
      onRender: () => {},
      ipc: {
        editorIoSaveDocument: async (req) => {
          saveCalls += 1;
          await new Promise((r) => {
            resolveSave = r;
          });
          return {
            document_session_id: req.document_session_id,
            workspace_id: "ws_test_38",
            resource_id: "res_doc_38",
            previous_opaque_blob_id: "blob_1",
            opaque_blob_id: "blob_1",
            blob_version: "v2",
            previous_key_version: 1,
            key_version: 1,
            rotated: false,
            nonce_refreshed: true,
            cipher_suite: "aes-256-gcm",
            document_version: 2,
            plaintext_bytes: 10,
            ciphertext_bytes: 100,
            plaintext_sha256: "d".repeat(64),
            modified_at: "2026-12-05T00:05:00Z",
            revoked_previous_envelopes: 0,
            stored_new_envelopes: 0,
            closed_after_save: false,
            purged_targets: 2,
          };
        },
        editorIoCloseDocument: async (req) => {
          closeCalls += 1;
          await new Promise((r) => {
            resolveClose = r;
          });
          return {
            document_session_id: req.document_session_id,
            editor_session_closed: true,
            io_channel_closed: true,
            document_session_closed: true,
            purged_targets: 3,
            remaining_io_channels: 0,
          };
        },
      },
    };

    // Concurrent double-save -> second call immediately returns null without invoking IPC
    const save1 = executeEditorSave("doc-reentrant", "Pass!1", false, callbacks);
    const save2 = await executeEditorSave("doc-reentrant", "Pass!1", false, callbacks);
    assert.equal(save2, null, "re-entrant save while busy must return null immediately");
    assert.equal(saveCalls, 1, "only one editorIoSaveDocument IPC call may be dispatched");
    resolveSave();
    const res1 = await save1;
    assert.equal(res1.blob_version, "v2");
    assert.equal(isEditorSaveBusy(), false);

    // Concurrent double-close -> second call immediately returns null without invoking IPC
    const close1 = executeEditorIoClose("doc-reentrant", callbacks);
    const close2 = await executeEditorIoClose("doc-reentrant", callbacks);
    assert.equal(close2, null, "re-entrant close while busy must return null immediately");
    assert.equal(closeCalls, 1, "only one editorIoCloseDocument IPC call may be dispatched");
    resolveClose();
    const closeRes = await close1;
    assert.equal(closeRes.purged_targets, 3);
    assert.equal(isEditorSaveBusy(), false);
  });
});

test("[MEDIUM-1] main.ts handleOpenDocument does not blindly destroy watermarks of non-editor view-only sessions", () => {
  const mainSrc = fs
    .readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8")
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");

  const startIdx = mainSrc.indexOf("async function handleOpenDocument(");
  assert.notEqual(startIdx, -1, "handleOpenDocument must exist in main.ts");
  const viewOnlyFallbackIdx = mainSrc.indexOf("await openDocumentSession(", startIdx);
  assert.notEqual(
    viewOnlyFallbackIdx,
    -1,
    "handleOpenDocument must preserve openDocumentSession view-only path",
  );
  const editableBranchBody = mainSrc.slice(startIdx, viewOnlyFallbackIdx);

  // Editable path must route through openEditableDocumentViaMemoryPipe
  assert.ok(
    editableBranchBody.includes("openEditableDocumentViaMemoryPipe("),
    "handleOpenDocument must route editable documents through openEditableDocumentViaMemoryPipe",
  );

  // Regression guard: editable open path must NEVER iterate state.session.open_document_sessions
  // to destroy watermarks (which would strip #44 overlays and clear watermarkTamperLocked
  // on still-open #40+#41 view-only viewer documents or sibling editable tabs).
  assert.equal(
    /open_document_sessions/.test(editableBranchBody),
    false,
    "editable branch of handleOpenDocument must NOT iterate open_document_sessions to destroy non-editor watermarks",
  );

  // Wave 3 multi-tab contract: opening a new editable document MUST pass
  // `close_previous_editor_sessions: false` so sibling view-only AND sibling editable
  // tabs keep their active sessions and #44 watermarks intact, while still delegating
  // authoritative session reconciliation to refreshSnapshot(new Set([docId])).
  assert.ok(
    editableBranchBody.includes("close_previous_editor_sessions: false"),
    "handleOpenDocument must pass close_previous_editor_sessions: false to preserve sibling tabs",
  );
  assert.ok(
    editableBranchBody.includes("new EditorViewportController("),
    "handleOpenDocument must instantiate an isolated per-tab EditorViewportController",
  );
  assert.ok(
    editableBranchBody.includes("refreshSnapshot(new Set([docId]))"),
    "handleOpenDocument must call refreshSnapshot(new Set([docId])) to reconcile closed sessions",
  );
});

test("[CLEANUP 3] Standalone EditorSaveControls.renderBar renders Close by default and omits it when showCloseButton is false", async () => {
  await withMockDocument(async () => {
    const buf = sampleBuffer(true);

    // Default (`showCloseButton` omitted): Save, Save & Rotate Key, and Close all render.
    const defaultBar = renderEditorSaveControlsBar(buf, false, {
      onRender: () => {},
    });
    assert.equal(
      findAll(defaultBar, (n) => n.getAttribute("data-editor-action") === "save").length,
      1,
    );
    assert.equal(
      findAll(defaultBar, (n) => n.getAttribute("data-editor-action") === "save-rotate").length,
      1,
    );
    assert.equal(
      findAll(defaultBar, (n) => n.getAttribute("data-editor-action") === "close").length,
      1,
      "standalone renderBar must render Close button by default when showCloseButton is omitted",
    );

    // Opt-out (`showCloseButton: false`): Close button is omitted while Save & Save & Rotate Key remain.
    const hostCardBar = renderEditorSaveControlsBar(buf, false, {
      showCloseButton: false,
      onRender: () => {},
    });
    assert.equal(
      findAll(hostCardBar, (n) => n.getAttribute("data-editor-action") === "save").length,
      1,
    );
    assert.equal(
      findAll(hostCardBar, (n) => n.getAttribute("data-editor-action") === "save-rotate").length,
      1,
    );
    assert.equal(
      findAll(hostCardBar, (n) => n.getAttribute("data-editor-action") === "close").length,
      0,
      "renderBar with showCloseButton: false must omit Close button so host cards do not stack duplicate red Close buttons",
    );
  });
});


