/**
 * Native Node 22 verification suite for Story #90 Phase 4 Desktop DLP & Session Hardening:
 * - High #1: Mandatory #44 awaitable watermark readiness gate, runtime fail-closed purge
 *   across BOTH editable & view-only viewports, and post-onViewportOpen abort guard.
 * - Medium #4: Display-capture protection startup & live event purge even at 0 open docs,
 *   plus display_protection_failed session purge handling.
 * - Medium #5 & Low #11a: Pre-watermark plaintext prevention (Rust-supplied watermark_spec),
 *   toolbar "Close Editor & Wipe Buffer" routed through editor_io_close_document, and
 *   prior-buffer preservation on invalid/rejected opens.
 * - Medium #6 & Low #8: Mid-flight viewer close cancellation + late payload zeroization,
 *   and onBeforePrint DLP guard detachment.
 * - Low #9: Aligned 7-extension editable filename allowlist & dotfile rejection.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  applyDisplayProtectionPolicySnapshot,
  DesktopWatermarkCoordinator,
  formatDisplayProtectionSummary,
  formatSecurityPostureSummary,
  handleSessionPurgedPolicyEvent,
  validateWatermarkSpecForOpen,
} from "../src/desktopSecurityGuards.ts";
import { isEditableDocumentFilename } from "../src/editorIpc.ts";
import {
  getActiveEditorDocumentId,
  getBlockedEditorDocumentId,
  openEditableDocumentViaMemoryPipe,
  openInEmbeddedEditor,
  renderEditorViewportCard,
  wipeEditorViewportForPurge,
} from "../src/editorViewport.ts";
import { wipeEditorSaveControlsState } from "../src/editorSaveControls.ts";
import { SecureViewerController } from "../src/viewerPanel.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");

class MockEventTarget {
  constructor() {
    this._listeners = new Map();
  }

  addEventListener(type, listener, options) {
    const capture =
      typeof options === "boolean" ? options : Boolean(options?.capture);
    const key = `${type}:${capture ? "1" : "0"}`;
    if (!this._listeners.has(key)) {
      this._listeners.set(key, new Set());
    }
    this._listeners.get(key).add(listener);
  }

  removeEventListener(type, listener, options) {
    const capture =
      typeof options === "boolean" ? options : Boolean(options?.capture);
    const key = `${type}:${capture ? "1" : "0"}`;
    this._listeners.get(key)?.delete(listener);
  }

  listenerCount(type, capture = false) {
    const key = `${type}:${capture ? "1" : "0"}`;
    return this._listeners.get(key)?.size ?? 0;
  }

  dispatch(type, event = {}, capture = false) {
    const key = `${type}:${capture ? "1" : "0"}`;
    for (const fn of [...(this._listeners.get(key) ?? [])]) {
      fn(event);
    }
  }
}

class MockClassList {
  constructor(initial = "") {
    this._set = new Set(initial.split(/\s+/).filter(Boolean));
  }
  add(...names) {
    for (const n of names) this._set.add(n);
  }
  remove(...names) {
    for (const n of names) this._set.delete(n);
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this._set.has(name)) {
        this._set.delete(name);
        return false;
      }
      this._set.add(name);
      return true;
    }
    if (force) {
      this._set.add(name);
      return true;
    }
    this._set.delete(name);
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
    this.type = "";
    this.name = "";
    this.autocomplete = "";
    this.placeholder = "";
    this.width = 0;
    this.height = 0;
    this.clientWidth = 640;
    this.clientHeight = 480;
    this.scrollLeft = 0;
    this.scrollTop = 0;
    this.classList = new MockClassList("");
  }

  get className() {
    return Array.from(this.classList._set).join(" ");
  }

  set className(val) {
    this.classList = new MockClassList(String(val ?? ""));
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  appendChild(child) {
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

  replaceChild(next, prev) {
    const idx = this.children.indexOf(prev);
    if (idx >= 0) {
      prev.parentNode = null;
      next.parentNode = this;
      this.children[idx] = next;
    }
    return prev;
  }

  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const n of nodes) this.appendChild(n);
  }

  getBoundingClientRect() {
    return { width: 640, height: 480, top: 0, left: 0, right: 640, bottom: 480 };
  }

  getContext(kind) {
    if (kind === "2d") {
      return {
        clearRect() {},
        fillRect() {},
        fillText() {},
        drawImage() {},
        save() {},
        restore() {},
        translate() {},
        rotate() {},
        scale() {},
        setTransform() {},
        measureText: (t) => ({ width: String(t).length * 8 }),
      };
    }
    return null;
  }
}

function findAll(root, pred, acc = []) {
  if (!root) return acc;
  if (pred(root)) acc.push(root);
  for (const child of root.children ?? []) {
    findAll(child, pred, acc);
  }
  return acc;
}

function withMockBrowserEnv(fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevDpr = globalThis.devicePixelRatio;
  const docTarget = new MockEventTarget();
  const winTarget = new MockEventTarget();
  const originalPrint = () => "original_print";
  winTarget.print = originalPrint;
  winTarget.devicePixelRatio = 1;
  docTarget.createElement = (tag) => new MockElement(tag);
  docTarget.getSelection = () => ({ removeAllRanges() {} });

  globalThis.document = docTarget;
  globalThis.window = winTarget;
  globalThis.devicePixelRatio = 1;

  return Promise.resolve()
    .then(() => fn({ mockDocument: docTarget, mockWindow: winTarget, originalPrint }))
    .finally(() => {
      wipeEditorViewportForPurge("test_cleanup");
      wipeEditorSaveControlsState();
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.devicePixelRatio = prevDpr;
    });
}

function makeDocSummary(overrides = {}) {
  return {
    document_session_id: "doc-90-1",
    workspace_id: "ws_90",
    resource_id: "res_90",
    opaque_blob_id: "blob_90",
    key_version: 1,
    cipher_suite: "aes-256-gcm",
    claim_id: "claim-90-1",
    server_key_id: "cap_ed25519_test",
    access_mode: "view_only",
    watermark_required: true,
    watermark_label: "CONFIDENTIAL",
    original_filename: "Memo.pdf",
    virtual_path: "/Board/Memo.pdf",
    mime_hint: "application/pdf",
    document_version: 1,
    plaintext_bytes: 512,
    plaintext_sha256: "a".repeat(64),
    created_at: "2026-12-06T00:00:00Z",
    modified_at: "2026-12-06T00:00:00Z",
    opened_at: "2026-12-06T00:00:00Z",
    claim_expires_at: "2026-12-06T02:00:00Z",
    ...overrides,
  };
}

function makeWatermarkSpec(overrides = {}) {
  return {
    document_session_id: "doc-90-1",
    workspace_id: "ws_90",
    resource_id: "res_90",
    claim_id: "claim-90-1",
    access_mode: "view_only",
    watermark_required: true,
    watermark_label: "CONFIDENTIAL",
    user_id: "usr_alice",
    username: "alice@veil.test",
    session_id: "sess-90-1",
    client_ip: "203.0.113.55",
    observed_client_ip: "203.0.113.55",
    server_time_utc: "2026-12-06T00:05:00Z",
    server_time_utc_ms: Date.parse("2026-12-06T00:05:00Z"),
    opened_at: "2026-12-06T00:00:00Z",
    claim_expires_at: "2026-12-06T02:00:00Z",
    server_verified: true,
    ...overrides,
  };
}

function makeEditorOpenResponse(docId, filename, text, watermarkSpec) {
  return {
    document: makeDocSummary({
      document_session_id: docId,
      access_mode: "editable",
      original_filename: filename,
      virtual_path: `/Team/${filename}`,
      mime_hint: "text/plain",
      watermark_required: true,
    }),
    buffer: {
      document_session_id: docId,
      workspace_id: "ws_90",
      resource_id: `res_${docId}`,
      original_filename: filename,
      virtual_path: `/Team/${filename}`,
      format: "txt",
      revision: 1,
      dirty: false,
      plaintext_bytes: text.length,
      plaintext_sha256: "b".repeat(64),
      opened_at: "2026-12-06T00:00:00Z",
      modified_at: "2026-12-06T00:00:00Z",
      runtime: {
        backend_kind: "simulated",
        health: "healthy",
        external_network_disabled: true,
        disk_persistence_disabled: true,
        restart_count: 0,
        max_restarts: 2,
        active_editor_sessions: 1,
        detail: "ok",
      },
      content: { format: "txt", text },
    },
    channel_id: `ch-${docId}`,
    transport_kind: "os_memory_pipe",
    persistence_hardening: {
      disable_autosave: true,
      disable_backups: true,
      disable_lockfiles: true,
      disable_crash_recovery_dumps: true,
      disable_recent_files: true,
    },
    bytes_streamed: text.length,
    purged_previous_sessions: 0,
    ...(watermarkSpec !== undefined ? { watermark_spec: watermarkSpec } : {}),
  };
}

test("[High #1] DesktopWatermarkCoordinator awaits in-flight watermark sync and blocks unverified/expired/tampered opens", async () => {
  const doc = makeDocSummary({ document_session_id: "doc-wm-gate", watermark_required: true });
  let resolveWm;
  let wmCalls = 0;
  let editorLocks = [];
  let viewerPurges = [];
  let rustFailClosedReports = [];

  const coordinator = new DesktopWatermarkCoordinator({
    getActiveSessionId: () => "sess-90-1",
    isDocumentActive: (id) => id === doc.document_session_id,
    getDocumentWatermarkSpec: async () => {
      wmCalls += 1;
      return new Promise((resolve) => {
        resolveWm = resolve;
      });
    },
    reportWatermarkFailClosed: async (req) => {
      rustFailClosedReports.push(req);
    },
    syncEditorWatermarkSpec: () => {},
    syncEditorWatermarkError: () => {},
    lockEditorViewportFailClosed: (docId, reason) => {
      editorLocks.push({ docId, reason });
    },
    getDisplayedViewerDocId: () => doc.document_session_id,
    purgeViewerLocalOnly: async (reason) => {
      viewerPurges.push(reason);
    },
    onStateChanged: () => {},
  });

  // Start background watermark sync; concurrent ensureMandatoryWatermarkReady MUST await
  // the exact same in-flight promise (not start a duplicate or resolve prematurely).
  const bgSync = coordinator.syncWatermarkForDocument(doc);
  assert.equal(coordinator.isInFlight(doc.document_session_id), true);

  let gateSettled = false;
  const gatePromise = coordinator.ensureMandatoryWatermarkReady(doc).then((res) => {
    gateSettled = true;
    return res;
  });

  await new Promise((r) => setTimeout(r, 10));
  assert.equal(gateSettled, false, "ensureMandatoryWatermarkReady MUST wait while watermark sync is in flight");
  assert.equal(wmCalls, 1, "must deduplicate concurrent watermark fetches via in-flight promise map");

  // First resolve with server_verified: false -> MUST fail closed!
  resolveWm(
    makeWatermarkSpec({
      document_session_id: doc.document_session_id,
      server_verified: false,
    }),
  );
  await bgSync;
  const unverifiedGate = await gatePromise;
  assert.equal(unverifiedGate.ok, false, "unverified mandatory watermark MUST block viewer open");
  assert.match(unverifiedGate.reason, /server-verified/i);
  assert.deepEqual(viewerPurges, ["watermark_verification_failed"]);

  // Now test valid server_verified: true spec -> MUST succeed.
  const validPromise = coordinator.ensureMandatoryWatermarkReady(doc);
  resolveWm(
    makeWatermarkSpec({
      document_session_id: doc.document_session_id,
      server_verified: true,
    }),
  );
  const verifiedGate = await validPromise;
  assert.equal(verifiedGate.ok, true);
  assert.equal(verifiedGate.spec?.server_verified, true);

  // Runtime fail-closed MUST purge BOTH editor AND active viewer AND report to Rust!
  coordinator.recordRuntimeFailClosed(doc.document_session_id, "dom_overlay_removed");
  assert.equal(coordinator.isTamperLocked(doc.document_session_id), true);
  assert.deepEqual(editorLocks, [
    { docId: doc.document_session_id, reason: "dom_overlay_removed" },
  ]);
  assert.deepEqual(viewerPurges, [
    "watermark_verification_failed",
    "watermark_fail_closed",
  ]);
  assert.deepEqual(rustFailClosedReports, [
    {
      document_session_id: doc.document_session_id,
      reason: "dom_overlay_removed",
    },
  ]);

  // Once tamper-locked, ensureMandatoryWatermarkReady MUST fail closed immediately without calling IPC.
  const callsBefore = wmCalls;
  const lockedGate = await coordinator.ensureMandatoryWatermarkReady(doc);
  assert.equal(lockedGate.ok, false);
  assert.equal(wmCalls, callsBefore);
});

test("[High #1] SecureViewerController aborts BEFORE fetching descriptor/payload when onViewportOpen triggers synchronous purgeLocalOnly", async () => {
  await withMockBrowserEnv(async () => {
    let descriptorCalls = 0;
    let payloadCalls = 0;
    let viewer;
    viewer = new SecureViewerController(
      {
        onViewportOpen: () => {
          void viewer.purgeLocalOnly("watermark_fail_closed");
        },
      },
      {
        openViewOnlyDescriptor: async () => {
          descriptorCalls += 1;
          throw new Error("should never be called");
        },
        fetchViewOnlyPayload: async () => {
          payloadCalls += 1;
          throw new Error("should never be called");
        },
        closeViewOnlyDocument: async () => ({
          document_session_id: "doc-abort",
          closed: true,
          viewer_session_cleared: true,
          purged_targets: 1,
          remaining_open_sessions: 0,
          remaining_viewer_sessions: 0,
          zero_filesystem_writes: true,
          zero_storage_sync_events: true,
        }),
      },
    );

    const res = await viewer.openDocument("doc-abort", "sess-90-1");
    assert.equal(res, null);
    assert.equal(descriptorCalls, 0, "must abort before openViewOnlyDescriptor");
    assert.equal(payloadCalls, 0, "must abort before fetchViewOnlyPayload");
  });
});

test("[Medium #4] Display-capture protection loss scrubs workspace tree, watermarks, editor, and viewer even at 0 open documents", () => {
  const calls = [];
  let storedSnapshot = null;
  let openDocs = [];
  let sessionStatus = "authenticated";
  let lastError = null;
  let lastNotice = null;

  const deps = {
    setDisplayProtection: (snap) => {
      storedSnapshot = snap;
      calls.push("setDisplayProtection");
    },
    purgeWorkspaceBrowser: (clearDiscovered) => {
      calls.push(`purgeWorkspaceBrowser:${String(clearDiscovered)}`);
    },
    destroyAllWatermarks: (clearMeta) => {
      calls.push(`destroyAllWatermarks:${String(clearMeta)}`);
    },
    wipeEditorViewport: (reason) => {
      calls.push(`wipeEditorViewport:${reason}`);
    },
    purgeViewerLocalOnly: (reason) => {
      calls.push(`purgeViewerLocalOnly:${reason}`);
    },
    clearOpenDocumentSessions: () => {
      openDocs = [];
      calls.push("clearOpenDocumentSessions");
    },
    setErrorBanner: (msg) => {
      lastError = msg;
      calls.push("setErrorBanner");
    },
    setNoticeBanner: (msg) => {
      lastNotice = msg;
      calls.push("setNoticeBanner");
    },
    clearAuthSecretInputs: () => {
      calls.push("clearAuthSecretInputs");
    },
    clearLocalActiveSessionState: (next) => {
      sessionStatus = next;
      calls.push(`clearLocalActiveSessionState:${next}`);
    },
    render: () => {
      calls.push("render");
    },
    refreshSnapshot: () => {
      calls.push("refreshSnapshot");
    },
    refreshDisplayProtectionStatus: () => {
      calls.push("refreshDisplayProtectionStatus");
    },
  };

  // Startup blocked snapshot with 0 open documents MUST still purge decrypted workspace tree & UI!
  const blockedSnapshot = {
    configured_mode: "exclude_from_capture",
    enforcement: "strict_fail_closed",
    host_platform: "windows",
    sensitive_documents_allowed: false,
    denial_reason: "SetWindowDisplayAffinity failed: ERROR_ACCESS_DENIED",
    windows: [],
  };
  assert.equal(openDocs.length, 0);
  const blocked = applyDisplayProtectionPolicySnapshot(blockedSnapshot, false, deps);
  assert.equal(blocked, true);
  assert.equal(storedSnapshot, blockedSnapshot);
  assert.equal(sessionStatus, "authenticated", "display protection loss does not log out user");
  assert.ok(calls.includes("purgeWorkspaceBrowser:false"));
  assert.ok(calls.includes("destroyAllWatermarks:true"));
  assert.ok(calls.includes("wipeEditorViewport:display_protection_failed"));
  assert.ok(calls.includes("purgeViewerLocalOnly:display_protection_failed"));
  assert.ok(calls.includes("clearOpenDocumentSessions"));
  assert.match(lastError ?? "", /ERROR_ACCESS_DENIED/);
  assert.match(formatDisplayProtectionSummary(blockedSnapshot), /BLOCKED \(Fail-Closed\)/);

  // Live veil://session-purged with reason "display_protection_failed" at 0 open docs
  calls.length = 0;
  handleSessionPurgedPolicyEvent(
    {
      reason: "display_protection_failed",
      purged_document_sessions: 0,
      purged_secret_targets: 0,
    },
    deps,
  );
  assert.equal(sessionStatus, "authenticated");
  assert.ok(calls.includes("purgeWorkspaceBrowser:false"));
  assert.ok(calls.includes("refreshDisplayProtectionStatus"));
  assert.equal(lastNotice, null);

  // Static wiring verification on main.ts bootstrap()
  const mainSrc = fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8");
  const bootstrapStart = mainSrc.indexOf("async function bootstrap()");
  assert.ok(bootstrapStart > 0, "main.ts must define async function bootstrap()");
  const bootstrapSrc = mainSrc.slice(bootstrapStart);
  const subIdx = bootstrapSrc.indexOf("await onDisplayProtectionStatus");
  const getIdx = bootstrapSrc.indexOf("await getDisplayProtectionStatus()");
  assert.ok(subIdx > 0 && getIdx > 0, "bootstrap() must wire both onDisplayProtectionStatus and getDisplayProtectionStatus");
  assert.ok(
    subIdx < getIdx,
    "bootstrap() must subscribe to veil://display-protection-status BEFORE querying getDisplayProtectionStatus()",
  );
  assert.ok(
    mainSrc.includes("ensureMandatoryWatermarkReady"),
    "main.ts must await ensureMandatoryWatermarkReady before opening secure viewer",
  );
});

test("[Medium #5 & Low #11a] Editor consumes Rust watermark_spec directly, routes toolbar close via editor_io_close_document, and preserves prior buffer on invalid/failed opens", async () => {
  await withMockBrowserEnv(async () => {
    let latestCard = null;
    const ioCloseCalls = [];
    const legacyCloseCalls = [];
    const onClosedNotifications = [];
    let getWmCalls = 0;

    const saveOptions = {
      expectedSessionId: "sess-90-1",
      saveIpc: {
        editorIoCloseDocument: async (req) => {
          ioCloseCalls.push(req);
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
      onDocumentClosed: (docId, res) => {
        onClosedNotifications.push({ docId, res });
      },
    };

    const renderLive = () => {
      latestCard = renderEditorViewportCard(false, renderLive, saveOptions);
    };

    // 1. Open Doc A with Rust-supplied verified watermark_spec -> ZERO post-plaintext getDocumentWatermarkSpec call!
    const specA = makeWatermarkSpec({
      document_session_id: "doc-ed-a",
      access_mode: "editable",
      watermark_required: true,
      server_verified: true,
    });
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_a",
        passphrase: "ValidPassword!",
        expected_session_id: "sess-90-1",
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async () =>
            makeEditorOpenResponse("doc-ed-a", "Alpha.txt", "DOC_A_UNSAVED_WORK", specA),
          getDocumentWatermarkSpec: async () => {
            getWmCalls += 1;
            return specA;
          },
          editorCloseSession: async (req) => {
            legacyCloseCalls.push(req);
            return {
              document_session_id: req.document_session_id,
              closed: true,
              purged_targets: 1,
              remaining_editor_sessions: 0,
            };
          },
        },
      },
    );
    assert.equal(getWmCalls, 0, "must consume Rust-supplied watermark_spec without post-plaintext fetch");
    assert.equal(getActiveEditorDocumentId(), "doc-ed-a");
    assert.equal(findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0].value, "DOC_A_UNSAVED_WORK");

    // 2. Low #11a: Invalid preconditions (empty passphrase) MUST preserve Doc A untouched!
    let openCalled = false;
    const invalidRes = await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_b",
        passphrase: "",
        expected_session_id: "sess-90-1",
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async () => {
            openCalled = true;
            return makeEditorOpenResponse("doc-ed-b", "Beta.txt", "SHOULD_NOT_OPEN", specA);
          },
        },
      },
    );
    assert.equal(invalidRes, null);
    assert.equal(openCalled, false);
    assert.equal(getActiveEditorDocumentId(), "doc-ed-a");
    assert.equal(findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0].value, "DOC_A_UNSAVED_WORK");

    // 3. Low #11a: Rejected editorIoOpenDocument (wrong passphrase / ViewOnly / .pdf) MUST preserve Doc A!
    await assert.rejects(
      () =>
        openEditableDocumentViaMemoryPipe(
          {
            workspace_id: "ws_90",
            resource_id: "res_pdf",
            passphrase: "WrongPassword",
            expected_session_id: "sess-90-1",
          },
          renderLive,
          {
            ipc: {
              editorIoOpenDocument: async () => {
                throw { code: "capability_denied", message: "PDF is view-only" };
              },
            },
          },
        ),
      (err) =>
        Boolean(err && typeof err === "object" && err.code === "capability_denied"),
    );
    assert.equal(getActiveEditorDocumentId(), "doc-ed-a", "rejected new open must preserve prior Doc A");
    assert.equal(findAll(latestCard, (n) => n.tagName === "TEXTAREA")[0].value, "DOC_A_UNSAVED_WORK");

    // 4. Medium #5: Toolbar "Close Editor & Wipe Buffer" MUST route through editorIoCloseDocument (NOT editorCloseSession)
    const closeBtn = findAll(
      latestCard,
      (n) => n.tagName === "BUTTON" && n.textContent === "Close Editor & Wipe Buffer",
    )[0];
    assert.ok(closeBtn, "Close Editor & Wipe Buffer button must exist");
    closeBtn.dispatch("click", { preventDefault() {} }, false);
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(legacyCloseCalls.length, 0, "toolbar close must NOT call editorCloseSession");
    assert.deepEqual(ioCloseCalls, [
      { document_session_id: "doc-ed-a", close_document_session: true },
    ]);
    assert.equal(onClosedNotifications.length, 1);
    assert.equal(onClosedNotifications[0].docId, "doc-ed-a");
    assert.equal(getActiveEditorDocumentId(), null);

    // 5. Medium #5: Unverified watermark_spec from Rust MUST block fail-closed, AND closing blocked viewport still calls editorIoCloseDocument
    const unverifiedSpec = makeWatermarkSpec({
      document_session_id: "doc-blocked-wm",
      access_mode: "editable",
      watermark_required: true,
      server_verified: false,
    });
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_blocked",
        passphrase: "ValidPassword!",
        expected_session_id: "sess-90-1",
      },
      renderLive,
      {
        ipc: {
          editorIoOpenDocument: async () =>
            makeEditorOpenResponse("doc-blocked-wm", "Blocked.txt", "SECRET_MUST_NOT_RENDER", unverifiedSpec),
        },
      },
    );
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-blocked-wm");
    assert.equal(findAll(latestCard, (n) => n.tagName === "TEXTAREA").length, 0);

    const blockedCloseBtn = findAll(
      latestCard,
      (n) => n.tagName === "BUTTON" && n.textContent === "Close Editor & Wipe Buffer",
    )[0];
    assert.ok(blockedCloseBtn);
    blockedCloseBtn.dispatch("click", { preventDefault() {} }, false);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(ioCloseCalls.length, 2);
    assert.deepEqual(ioCloseCalls[1], {
      document_session_id: "doc-blocked-wm",
      close_document_session: true,
    });
  });
});

test("[Medium #6 & Low #8] Viewer mid-flight close cancels loadingDocumentSessionId, zeroes late payload, and beforeprint detaches DLP guard", async () => {
  await withMockBrowserEnv(async ({ mockDocument, mockWindow, originalPrint }) => {
    let resolveDescriptor;
    const closedIds = [];
    const viewer = new SecureViewerController(
      {},
      {
        openViewOnlyDescriptor: () =>
          new Promise((resolve) => {
            resolveDescriptor = resolve;
          }),
        fetchViewOnlyPayload: async () => new Uint8Array([1, 2, 3, 4]),
        closeViewOnlyDocument: async (req) => {
          closedIds.push(req.document_session_id);
          return {
            document_session_id: req.document_session_id,
            closed: true,
            viewer_session_cleared: true,
            purged_targets: 2,
            remaining_open_sessions: 0,
            remaining_viewer_sessions: 0,
            zero_filesystem_writes: true,
            zero_storage_sync_events: true,
          };
        },
      },
    );

    // Start openDocument while descriptor IPC is still pending (activeDescriptor === null, loadingDocumentSessionId === "doc-inflight")
    const openPromise = viewer.openDocument("doc-inflight", "sess-90-1");
    assert.equal(viewer.getActiveDocumentSessionId(), null);
    assert.equal(viewer.getDisplayedDocumentSessionId(), "doc-inflight");

    // Medium #6: closeActiveDocument while loading MUST notify Rust with loadingDocumentSessionId!
    const closeRes = await viewer.closeActiveDocument({ notifyRust: true, reason: "user_cancel" });
    assert.deepEqual(closedIds, ["doc-inflight"]);
    assert.equal(closeRes?.closed, true);

    // Resolving superseded descriptor MUST return null without activating viewer
    resolveDescriptor({
      document_session_id: "doc-inflight",
      workspace_id: "ws_90",
      resource_id: "res_90",
      display_name: "Late.pdf",
      virtual_path: "/Late.pdf",
      mime_type: "application/pdf",
      format: "pdf",
      renderer_kind: "pdf_canvas",
      byte_length: 4,
      plaintext_sha256: "c".repeat(64),
      access_mode: "view_only",
      watermark_required: false,
      dlp_policy: {
        devtools_disabled: true,
        context_menu_blocked: true,
        clipboard_copy_blocked: true,
        print_blocked: true,
        save_as_blocked: true,
        drag_out_blocked: true,
        blob_urls_forbidden: true,
      },
    });
    assert.equal(await openPromise, null);
    assert.equal(viewer.getActiveDocumentSessionId(), null);

    // Low #8: Verify beforeprint detaches dlpGuard listeners and restores window.print
    let resolvePayload;
    const latePayload = new Uint8Array([9, 8, 7, 6]);
    const viewer2 = new SecureViewerController(
      {},
      {
        openViewOnlyDescriptor: async () => ({
          document_session_id: "doc-print-test",
          workspace_id: "ws_90",
          resource_id: "res_90",
          display_name: "Secret.pdf",
          virtual_path: "/Secret.pdf",
          mime_type: "application/pdf",
          format: "pdf",
          renderer_kind: "pdf_canvas",
          byte_length: 4,
          plaintext_sha256: "d".repeat(64),
          access_mode: "view_only",
          watermark_required: false,
          dlp_policy: {
            devtools_disabled: true,
            context_menu_blocked: true,
            clipboard_copy_blocked: true,
            print_blocked: true,
            save_as_blocked: true,
            drag_out_blocked: true,
            blob_urls_forbidden: true,
          },
        }),
        fetchViewOnlyPayload: () =>
          new Promise((resolve) => {
            resolvePayload = () => resolve(latePayload);
          }),
        closeViewOnlyDocument: async () => ({
          document_session_id: "doc-print-test",
          closed: true,
          viewer_session_cleared: true,
          purged_targets: 1,
          remaining_open_sessions: 0,
          remaining_viewer_sessions: 0,
          zero_filesystem_writes: true,
          zero_storage_sync_events: true,
        }),
      },
    );

    const open2 = viewer2.openDocument("doc-print-test", "sess-90-1");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(mockWindow.listenerCount("keydown", true), 1);
    assert.equal(mockWindow.listenerCount("beforeprint", true), 1);
    assert.equal(mockDocument.listenerCount("contextmenu", true), 1);
    assert.notEqual(mockWindow.print, originalPrint, "DLP guard overrides window.print while open");

    // Fire beforeprint -> MUST detach DLP guard AND restore window.print AND zero late payload!
    mockWindow.dispatch("beforeprint", { preventDefault() {} }, true);
    assert.equal(mockWindow.listenerCount("keydown", true), 0, "beforeprint must detach keydown guard");
    assert.equal(mockWindow.listenerCount("beforeprint", true), 0, "beforeprint must detach beforeprint guard");
    assert.equal(mockDocument.listenerCount("contextmenu", true), 0, "beforeprint must detach document contextmenu guard");
    assert.equal(mockWindow.print, originalPrint, "beforeprint must restore window.print");

    resolvePayload();
    assert.equal(await open2, null);
    assert.deepEqual(Array.from(latePayload), [0, 0, 0, 0], "superseded late payload must be zeroized");
  });
});

test("[Low #9] isEditableDocumentFilename matches the 7 workspace_browser Edit extensions and rejects dotfiles/view-only formats", () => {
  for (const allowed of [
    "notes.txt",
    "/Team/README.md",
    "ledger.CSV",
    "config.json",
    "Proposal.docx",
    "C:\\Vault\\Budget.XLSX",
    "Deck.pptx",
    "/Docs/notes.txt ",
    "/Docs/ notes.txt",
    "/Docs/sub\\notes.txt",
  ]) {
    assert.equal(isEditableDocumentFilename(allowed), true, `${allowed} must be editable`);
  }

  for (const rejected of [
    "Board_Memo.pdf",
    "diagram.png",
    "photo.jpg",
    "photo.jpeg",
    "banner.webp",
    ".txt",
    ".md",
    "/Vault/.docx",
    "..docx",
    "...txt",
    "notes.",
    "README",
    "",
    "Report.pdf\0.docx",
    "/Docs/\0notes.txt",
    "dir/ .txt",
    "dir/\t.md",
    "dir/. .json",
    "bad\x07name.txt",
    "/Docs/\tnotes.txt",
    "\tnotes.txt",
    "notes.txt\n",
    "\rnotes.txt",
    "/Docs/notes.txt\t",
    "/Docs/sub\\.txt",
    "/Docs/sub\\.md",
    "/Docs/sub\\ .txt",
    "/Docs/notes.txt\u0085",
    "\u0085notes.txt",
  ]) {
    assert.equal(isEditableDocumentFilename(rejected), false, `${rejected} must NOT be editable`);
  }
});

test("[High #1 / Challenger 2 #1] DesktopWatermarkCoordinator purges active viewer fail-closed on non-tamper mandatory watermark failure and IPC rejection", async () => {
  const purgedReasons = [];
  const editorErrors = [];
  let mode = "unverified";

  const coord = new DesktopWatermarkCoordinator({
    getActiveSessionId: () => "sess-90-viewer-purge",
    isDocumentActive: (docId) => docId === "doc-live-viewer",
    getDocumentWatermarkSpec: async ({ document_session_id }) => {
      if (mode === "reject") {
        throw new Error("HTTP 503 watermark service unavailable");
      }
      return makeWatermarkSpec({
        document_session_id,
        watermark_required: true,
        server_verified: false,
      });
    },
    syncEditorWatermarkSpec: () => {},
    syncEditorWatermarkError: (docId, msg) => editorErrors.push({ docId, msg }),
    lockEditorViewportFailClosed: () => {},
    getDisplayedViewerDocId: () => "doc-live-viewer",
    purgeViewerLocalOnly: async (reason) => {
      purgedReasons.push(reason);
    },
    onStateChanged: () => {},
  });

  const liveDoc = makeDocSummary({
    document_session_id: "doc-live-viewer",
    watermark_required: true,
  });

  // 1. Non-tamper validation failure (`server_verified: false`) MUST purge displayed viewer!
  const res1 = await coord.syncWatermarkForDocument(liveDoc, true);
  assert.equal(res1, null);
  assert.equal(editorErrors.length, 1);
  assert.deepEqual(purgedReasons, ["watermark_verification_failed"]);

  // 2. IPC rejection (`catch (err)`) MUST also purge displayed viewer!
  mode = "reject";
  const res2 = await coord.syncWatermarkForDocument(liveDoc, true);
  assert.equal(res2, null);
  assert.equal(editorErrors.length, 2);
  assert.deepEqual(purgedReasons, [
    "watermark_verification_failed",
    "watermark_verification_failed",
  ]);
});

test("[High #1 / Challenger 2 #2] Watermark policy downgrade blocked across doc/spec union and null watermark_spec handled safely", async () => {
  // 1. validateWatermarkSpecForOpen: doc.watermark_required=false + spec.watermark_required=true + server_verified=false MUST fail closed!
  const downgradeOpen = validateWatermarkSpecForOpen(
    makeDocSummary({
      document_session_id: "doc-union-open",
      watermark_required: false,
    }),
    makeWatermarkSpec({
      document_session_id: "doc-union-open",
      watermark_required: true,
      server_verified: false,
    }),
  );
  assert.equal(downgradeOpen.ok, false);

  await withMockBrowserEnv(async () => {
    wipeEditorViewportForPurge("test_reset");
    wipeEditorSaveControlsState();

    // 2. openEditableDocumentViaMemoryPipe: doc requires watermark, spec tries to downgrade to false + unverified + NaN.
    const downgradedSpec = makeWatermarkSpec({
      document_session_id: "doc-pipe-downgrade",
      access_mode: "editable",
      watermark_required: false,
      server_verified: false,
      server_time_utc_ms: Number.NaN,
    });
    let failClosedCalls = 0;
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_pipe_dg",
        passphrase: "pass",
        expected_session_id: "sess-90-1",
      },
      () => {},
      {
        onWatermarkFailClosed: () => {
          failClosedCalls += 1;
        },
        ipc: {
          editorIoOpenDocument: async () =>
            makeEditorOpenResponse(
              "doc-pipe-downgrade",
              "Sensitive.txt",
              "TOP SECRET",
              downgradedSpec,
            ),
        },
      },
    );
    assert.equal(
      getActiveEditorDocumentId(),
      null,
      "downgraded spec must NOT mount plaintext",
    );
    assert.equal(getBlockedEditorDocumentId(), "doc-pipe-downgrade");
    assert.equal(failClosedCalls, 1);

    // 3. openInEmbeddedEditor: watermarkRequired=true with downgraded spec MUST fail closed and never call editorOpenSession!
    let editorOpenCalled = 0;
    await openInEmbeddedEditor("doc-emb-downgrade", "sess-90-1", () => {}, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () =>
          makeWatermarkSpec({
            document_session_id: "doc-emb-downgrade",
            access_mode: "editable",
            watermark_required: false,
            server_verified: false,
            server_time_utc_ms: Number.NaN,
          }),
        editorOpenSession: async () => {
          editorOpenCalled += 1;
          return makeEditorOpenResponse(
            "doc-emb-downgrade",
            "Emb.txt",
            "SHOULD NOT LOAD",
          ).buffer;
        },
      },
    });
    assert.equal(editorOpenCalled, 0);
    assert.equal(getActiveEditorDocumentId(), null);
    assert.equal(getBlockedEditorDocumentId(), "doc-emb-downgrade");

    // 4. openEditableDocumentViaMemoryPipe with JSON `watermark_spec: null` falls back cleanly without TypeError!
    let fallbackWmCalls = 0;
    await openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_null_wm",
        passphrase: "pass",
        expected_session_id: "sess-90-1",
      },
      () => {},
      {
        ipc: {
          editorIoOpenDocument: async () =>
            makeEditorOpenResponse(
              "doc-null-wm",
              "NullSpec.txt",
              "SAFE FALLBACK",
              null,
            ),
          getDocumentWatermarkSpec: async () => {
            fallbackWmCalls += 1;
            return makeWatermarkSpec({
              document_session_id: "doc-null-wm",
              access_mode: "editable",
              watermark_required: true,
            });
          },
        },
      },
    );
    assert.equal(fallbackWmCalls, 1);
    assert.equal(getActiveEditorDocumentId(), "doc-null-wm");
  });
});

test("[Medium #5 / Challenger 2 #3] Superseded fallback getDocumentWatermarkSpec discards stale Doc B and preserves Doc C busy state", async () => {
  await withMockBrowserEnv(async () => {
    wipeEditorViewportForPurge("test_reset");
    wipeEditorSaveControlsState();

    let resolveWmB;
    let resolveOpenC;
    let wmLoadedB = 0;
    let latestCard = null;
    const render = () => {
      latestCard = renderEditorViewportCard(false, render, {
        expectedSessionId: "sess-90-1",
      });
    };

    // Start Doc B (no inline watermark_spec -> awaits fallback getDocumentWatermarkSpec).
    const openBPromise = openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_B",
        passphrase: "pass",
        expected_session_id: "sess-90-1",
      },
      render,
      {
        onWatermarkSpecLoaded: () => {
          wmLoadedB += 1;
        },
        ipc: {
          editorIoOpenDocument: async () =>
            makeEditorOpenResponse("doc-B-superseded", "B.txt", "STALE B"),
          getDocumentWatermarkSpec: () =>
            new Promise((resolve) => {
              resolveWmB = resolve;
            }),
        },
      },
    );

    // Let Doc B finish editorIoOpenDocument and enter awaiting getDocumentWatermarkSpec.
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(typeof resolveWmB, "function");

    // Start Doc C while Doc B's fallback watermark IPC is still pending.
    const openCPromise = openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws_90",
        resource_id: "res_C",
        passphrase: "pass",
        expected_session_id: "sess-90-1",
      },
      render,
      {
        ipc: {
          editorIoOpenDocument: () =>
            new Promise((resolve) => {
              resolveOpenC = resolve;
            }),
        },
      },
    );
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(typeof resolveOpenC, "function");

    // Resolve stale Doc B's watermark spec BEFORE Doc C completes.
    resolveWmB(
      makeWatermarkSpec({
        document_session_id: "doc-B-superseded",
        access_mode: "editable",
        watermark_required: true,
      }),
    );
    const resB = await openBPromise;
    assert.equal(resB, null, "superseded Doc B must return null");
    assert.equal(
      wmLoadedB,
      0,
      "superseded Doc B must not invoke onWatermarkSpecLoaded",
    );
    assert.equal(
      getActiveEditorDocumentId(),
      null,
      "superseded Doc B must not activate",
    );

    // Verify busy state was NOT cleared by Doc B's finally block while Doc C is in flight:
    // Check Health button is disabled when editorState.busy === true!
    render();
    const healthBtn = findAll(
      latestCard,
      (n) => n.tagName === "BUTTON" && n.textContent === "Check Health",
    )[0];
    assert.ok(healthBtn);
    assert.equal(
      healthBtn.disabled,
      true,
      "editorState.busy must remain true while Doc C is still in flight",
    );

    // Now resolve Doc C cleanly and verify Doc C activates!
    resolveOpenC(
      makeEditorOpenResponse(
        "doc-C-winner",
        "C.txt",
        "WINNER C",
        makeWatermarkSpec({
          document_session_id: "doc-C-winner",
          access_mode: "editable",
          watermark_required: true,
        }),
      ),
    );
    const resC = await openCPromise;
    assert.equal(resC?.document.document_session_id, "doc-C-winner");
    assert.equal(getActiveEditorDocumentId(), "doc-C-winner");
  });
});

test("[High #1 / Reviewer 4 BLOCKING-1] DesktopWatermarkCoordinator fails closed on wmError and purges active viewer even when doc.watermark_required === false (while preserving optional offline fallback)", async () => {
  const purgedReasons = [];
  let mode = "spec_requires_unverified";

  const coord = new DesktopWatermarkCoordinator({
    getActiveSessionId: () => "sess-90-opt-gate",
    isDocumentActive: (docId) => docId === "doc-opt-1",
    getDocumentWatermarkSpec: async ({ document_session_id }) => {
      if (mode === "spec_requires_unverified") {
        return makeWatermarkSpec({
          document_session_id,
          watermark_required: true,
          server_verified: false,
        });
      }
      if (mode === "rust_fail_closed_err") {
        throw {
          code: "security_policy_violation",
          message: "watermark fail-closed tripped for document: tamper",
        };
      }
      if (mode === "session_id_mismatch") {
        return makeWatermarkSpec({
          document_session_id: "doc-WRONG-ID",
          watermark_required: false,
          server_verified: true,
        });
      }
      // Benign optional-watermark offline fallback returned by Rust as Ok(...)
      return makeWatermarkSpec({
        document_session_id,
        watermark_required: false,
        server_verified: false,
      });
    },
    syncEditorWatermarkSpec: () => {},
    syncEditorWatermarkError: () => {},
    lockEditorViewportFailClosed: () => {},
    getDisplayedViewerDocId: () => "doc-opt-1",
    purgeViewerLocalOnly: async (reason) => {
      purgedReasons.push(reason);
    },
    onStateChanged: () => {},
  });

  const optionalDoc = makeDocSummary({
    document_session_id: "doc-opt-1",
    watermark_required: false,
  });

  // Case 1: doc.watermark_required === false, spec.watermark_required === true & server_verified === false
  mode = "spec_requires_unverified";
  const gate1 = await coord.ensureMandatoryWatermarkReady(optionalDoc);
  assert.equal(gate1.ok, false, "policy upgrade unverified spec must fail closed");
  assert.match(gate1.reason, /not server-verified/i);
  assert.deepEqual(purgedReasons, ["watermark_verification_failed"]);

  // Case 2: doc.watermark_required === false, Rust IPC rejects (e.g. fail-closed latch / 401 / 403)
  mode = "rust_fail_closed_err";
  const gate2 = await coord.ensureMandatoryWatermarkReady(optionalDoc);
  assert.equal(gate2.ok, false, "Rust IPC error must fail closed even when doc.watermark_required === false");
  assert.match(gate2.reason, /security_policy_violation|fail-closed/i);
  assert.deepEqual(purgedReasons, [
    "watermark_verification_failed",
    "watermark_verification_failed",
  ]);

  // Case 3: doc.watermark_required === false, spec.document_session_id mismatch
  mode = "session_id_mismatch";
  const gate3 = await coord.ensureMandatoryWatermarkReady(optionalDoc);
  assert.equal(gate3.ok, false, "document_session_id mismatch must fail closed");
  assert.match(gate3.reason, /mismatch/i);
  assert.deepEqual(purgedReasons, [
    "watermark_verification_failed",
    "watermark_verification_failed",
    "watermark_verification_failed",
  ]);

  // Case 4: Optional-watermark benign offline fallback (Ok({ watermark_required: false, server_verified: false }))
  // MUST still return { ok: true, spec } and NOT purge the viewer!
  mode = "optional_offline_ok";
  const gate4 = await coord.ensureMandatoryWatermarkReady(optionalDoc);
  assert.equal(gate4.ok, true, "benign optional-watermark offline fallback must remain allowed");
  assert.equal(gate4.spec?.watermark_required, false);
  assert.equal(gate4.spec?.server_verified, false);
  assert.equal(coord.getError("doc-opt-1"), undefined);
  assert.equal(purgedReasons.length, 3, "benign optional offline fallback must NOT trigger viewer purge");
});

test("[PR2 Item 4] Missing (undefined) mandatory watermark spec or recorded error fails closed in isDocumentWatermarkEligibleForDisplay and main.ts", () => {
  const coord = new DesktopWatermarkCoordinator({
    getActiveSessionId: () => "sess-wm-undef",
    isDocumentActive: () => true,
    getDocumentWatermarkSpec: async () => makeWatermarkSpec({ document_session_id: "doc-wm-1" }),
    syncEditorWatermarkSpec: () => {},
    syncEditorWatermarkError: () => {},
    lockEditorViewportFailClosed: () => {},
    getDisplayedViewerDocId: () => null,
    purgeViewerLocalOnly: () => {},
    onStateChanged: () => {},
  });

  const requiredDoc = makeDocSummary({
    document_session_id: "doc-wm-1",
    watermark_required: true,
  });

  // 1. Before any spec is cached, `getSpec()` returns `undefined` (never `null`) -> MUST fail closed!
  assert.equal(coord.getSpec("doc-wm-1"), undefined);
  assert.equal(
    coord.isDocumentWatermarkEligibleForDisplay(requiredDoc),
    false,
    "missing (undefined) watermark spec for mandatory-watermark doc MUST fail closed",
  );

  // 2. Once verified spec is set -> eligible.
  coord.setVerifiedSpec(
    "doc-wm-1",
    makeWatermarkSpec({ document_session_id: "doc-wm-1", watermark_required: true, server_verified: true }),
  );
  assert.equal(coord.isDocumentWatermarkEligibleForDisplay(requiredDoc), true);

  // 3. Recorded watermark error -> fails closed.
  coord.setError("doc-wm-1", "watermark verification failed");
  assert.equal(coord.isDocumentWatermarkEligibleForDisplay(requiredDoc), false);

  // 4. Tamper lock -> fails closed even for optional-watermark docs.
  const optionalDoc = makeDocSummary({
    document_session_id: "doc-wm-opt",
    watermark_required: false,
  });
  assert.equal(coord.isDocumentWatermarkEligibleForDisplay(optionalDoc), true);
  coord.markTamperLockedLocally("doc-wm-opt", "tamper_detected");
  assert.equal(coord.isDocumentWatermarkEligibleForDisplay(optionalDoc), false);

  // 5. Verify main.ts contains zero dead `getSpec(...) === null` checks.
  const mainSrc = fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8");
  assert.equal(
    /getSpec\([^)]*\)\s*===?\s*null/.test(mainSrc),
    false,
    "main.ts MUST NOT contain dead `getSpec(...) === null` checks",
  );
  assert.ok(
    mainSrc.includes("watermarkCoordinator.isDocumentWatermarkEligibleForDisplay(doc)"),
    "isWikiDocumentStillEligibleForDisplay must delegate to isDocumentWatermarkEligibleForDisplay",
  );
});

test("[PR2 Item 8b] formatSecurityPostureSummary and main.ts surface OS sandbox posture in renderStatusCard", () => {
  assert.equal(formatSecurityPostureSummary(null), "Probing OS sandbox…");
  assert.equal(
    formatSecurityPostureSummary({
      platform: "linux",
      enforcement_mode: "strict_fail_closed",
      os_sandbox_available: true,
      active_confinement_tier: "linux_namespaces",
      active_executor_name: "linux-namespaces",
      sandbox_capabilities: {
        network_isolated: true,
        filesystem_isolated: true,
        pid_isolated: true,
        ipc_isolated: true,
        core_dumps_disabled: true,
        child_process_creation_disabled: true,
        environment_sanitized: true,
        syscall_filtered: true,
      },
      hardware_attestation: {
        posture: "linux_kernel_hardened",
        verified: true,
        platform: "linux",
        key_algorithm: "x25519",
        details: "ok",
      },
      sandbox_compliant: true,
      csp_enforced: true,
      details: "ok",
    }),
    "linux_namespaces (strict_fail_closed, linux-namespaces)",
  );
  assert.match(
    formatSecurityPostureSummary({
      platform: "linux",
      enforcement_mode: "strict_fail_closed",
      os_sandbox_available: false,
      active_confinement_tier: "os_pipe_only",
      active_executor_name: "os-anonymous-pipe",
      sandbox_capabilities: {
        network_isolated: false,
        filesystem_isolated: false,
        pid_isolated: false,
        ipc_isolated: false,
        core_dumps_disabled: true,
        child_process_creation_disabled: false,
        environment_sanitized: true,
        syscall_filtered: false,
      },
      hardware_attestation: {
        posture: "software_only",
        verified: false,
        platform: "linux",
        key_algorithm: "x25519",
        details: "none",
      },
      sandbox_compliant: false,
      sandbox_denial_reason: "user namespaces disabled",
      csp_enforced: true,
      details: "denied",
    }),
    /BLOCKED \(Fail-Closed\) · os_pipe_only · user namespaces disabled/,
  );

  const mainSrc = fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8");
  assert.ok(mainSrc.includes("getSecurityPosture()"), "main.ts must call getSecurityPosture()");
  assert.ok(
    mainSrc.includes("formatSecurityPostureSummary(state.securityPosture)"),
    "renderStatusCard must render formatSecurityPostureSummary(state.securityPosture)",
  );
});


