import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DevicesSettingsPanelController,
  formatDeviceDate,
  formatFriendlyDeviceError,
  sortAccountDevices,
} from "../src/devicesSettingsPanel.ts";
import { EditorSaveControlsController } from "../src/editorSaveControls.ts";
import {
  DPOP_DEVICE_REVOKED_ERROR_MESSAGE,
  DPOP_VERIFICATION_ERROR_MESSAGE,
  formatDpopError,
  formatFriendlyAuthError,
  formatIpcError,
  isDpopDeviceRevokedError,
  isDpopError,
  isForbiddenError,
  isRecipientNotInWorkspaceError,
  isRotationRosterBlockedError,
  isSessionEndedError,
  isSessionRefreshAuthError,
  isWorkspaceKeysStaleError,
  listAccountDevices,
  parseIpcError,
  RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
  revokeAccountDevice,
  ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
  rotateWorkspaceWkek,
  UNEXPECTED_IPC_ERROR_MESSAGE,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
} from "../src/ipc.ts";
import { JitAuthCancelledError } from "../src/jitAuth.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import {
  formatFriendlyMoveError,
  MoveModalController,
} from "../src/moveModal.ts";
import {
  formatFriendlyShareError,
  ShareModalController,
} from "../src/shareModal.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";
import { evaluateProtectionHealth } from "../src/workspaceHubModel.ts";
import {
  formatFriendlyKeyRefreshError,
  formatKeyRefreshExplanation,
  formatKeyRefreshSuccessToast,
  WorkspaceKeyRefreshModalController,
} from "../src/workspaceKeyRefreshModal.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

const FORBIDDEN_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i;

function stripComments(source) {
  return source
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

class MockNode {
  constructor(tagName, namespaceURI = null) {
    this.tagName = tagName.toUpperCase();
    this.namespaceURI = namespaceURI;
    this.id = "";
    this.className = "";
    this.textContent = "";
    this.type = "";
    this.name = "";
    this.value = "";
    this.checked = false;
    this.tabIndex = 0;
    this.disabled = false;
    this.focused = false;
    this.isConnected = true;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.parentNode = null;
    this._classSet = new Set();
    const self = this;
    this.classList = {
      add(...names) {
        for (const n of names) {
          self._classSet.add(n);
        }
        self.className = [...self._classSet].join(" ");
      },
      remove(...names) {
        for (const n of names) {
          self._classSet.delete(n);
        }
        self.className = [...self._classSet].join(" ");
      },
      contains(n) {
        if (self.className) {
          for (const part of self.className.split(/\s+/)) {
            if (part) self._classSet.add(part);
          }
        }
        return self._classSet.has(n);
      },
    };
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  replaceChildren(...nodes) {
    this.children = [];
    for (const node of nodes) {
      this.appendChild(node);
    }
  }

  setAttribute(k, v) {
    this.attributes.set(k, String(v));
  }

  getAttribute(k) {
    return this.attributes.get(k) ?? null;
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, []);
    }
    this.listeners.get(type).push(fn);
  }

  focus() {
    this.focused = true;
    if (globalThis.document) {
      globalThis.document.activeElement = this;
    }
  }

  dispatch(type, extra = {}) {
    let prevented = false;
    let stopped = false;
    const evt = {
      type,
      target: this,
      preventDefault() {
        prevented = true;
      },
      stopPropagation() {
        stopped = true;
      },
      ...extra,
    };
    for (const fn of this.listeners.get(type) ?? []) {
      fn(evt);
    }
    return { prevented, stopped, evt };
  }

  getContext() {
    return {
      clearRect() {},
      fillRect() {},
      putImageData() {},
      createImageData(w, h) {
        return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
      },
    };
  }

  getBoundingClientRect() {
    return { width: 800, height: 600, top: 0, left: 0 };
  }
}

function installMockDocument() {
  const prevDoc = globalThis.document;
  const mockDoc = {
    activeElement: null,
    createElement(tag) {
      return new MockNode(tag);
    },
    createElementNS(ns, tag) {
      return new MockNode(tag, ns);
    },
  };
  globalThis.document = mockDoc;
  return () => {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
    }
  };
}

function installTauriInvokeMock(handler) {
  const prevWin = globalThis.window;
  const calls = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (cmd, args) => {
        calls.push({ cmd, args });
        return handler(cmd, args);
      },
    },
  };
  return {
    calls,
    restore() {
      if (prevWin === undefined) {
        delete globalThis.window;
      } else {
        globalThis.window = prevWin;
      }
    },
  };
}

function findAll(root, predicate) {
  const out = [];
  const walk = (node) => {
    if (!node) return;
    if (predicate(node)) out.push(node);
    for (const child of node.children ?? []) {
      walk(child);
    }
  };
  walk(root);
  return out;
}

function collectText(root) {
  const parts = [];
  const walk = (node) => {
    if (!node) return;
    if (node.textContent) parts.push(node.textContent);
    for (const child of node.children ?? []) {
      walk(child);
    }
  };
  walk(root);
  return parts.join(" ");
}

async function flushMicrotasks() {
  for (let i = 0; i < 8; i += 1) {
    await Promise.resolve();
  }
}

function createSampleTree(overrides = {}) {
  return {
    workspace_id: "ws_story183",
    display_name: "Board Operations",
    manifest_revision: 9,
    manifest_blob_id: "blob_manifest_9",
    access_mode: "editable",
    total_files: 1,
    total_folders: 1,
    editable_file_count: 1,
    view_only_file_count: 0,
    conflict_file_count: 0,
    nodes: [
      {
        kind: "folder",
        name: "Finance",
        path: "/Finance",
        file_count: 0,
        conflict_count: 0,
        children: [],
      },
      {
        kind: "file",
        name: "Brief.docx",
        virtual_path: "/Brief.docx",
        resource_id: "res_brief",
        opaque_blob_id: "blob_brief",
        size_bytes: 1024,
        mime_hint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        effective_permission: "edit",
        permission_reason: "workspace_editor",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
    ],
    entries: [
      {
        name: "Brief.docx",
        virtual_path: "/Brief.docx",
        resource_id: "res_brief",
        opaque_blob_id: "blob_brief",
        size_bytes: 1024,
        mime_hint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        effective_permission: "edit",
        permission_reason: "workspace_editor",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
    ],
    unindexed_blobs: [],
    sync_snapshot: {
      watching: true,
      state: "synced",
      last_sequence: 4,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
    wk_version: 2,
    wkek_stale: false,
    wkek_stale_reason: null,
    wkek_stale_since: null,
    caller_can_rotate_wkek: true,
    ...overrides,
  };
}

function createHealthyHealthInputs(overrides = {}) {
  const nowMs = Date.parse("2026-12-13T12:00:00Z");
  return {
    session: {
      status: "authenticated",
      server_url: "https://veil.example.test",
      user_id: "usr_owner",
      username: "owner@veil.example",
      session_id: "sess_183",
      role: "owner",
      totp_enrolled: true,
      totp_verified: true,
      step_up_valid: true,
      vault_unlocked: true,
      access_expires_at: "2026-12-13T12:30:00Z",
      refresh_expires_at: "2026-12-14T12:00:00Z",
      active_device_id: "dev_current",
      crypto_posture: "pq_hybrid_x25519_mlkem768",
      open_document_sessions: [],
    },
    status: {
      desktop_version: "0.2.0",
      core_version: "0.2.0",
      envelope_format_version: 2,
      cipher_suites: ["AES-256-GCM"],
      server_url: "https://veil.example.test",
      nextcloud_url: "https://cloud.example.test",
      sync_root_configured: true,
      platform: "linux",
      csp_enforced: true,
      open_document_sessions: 0,
    },
    displayProtection: {
      configured_mode: "exclude_from_capture",
      enforcement: "platform_adaptive",
      host_platform: "linux",
      sensitive_documents_allowed: true,
      windows: [],
    },
    securityPosture: {
      platform: "linux",
      enforcement_mode: "platform_adaptive",
      os_sandbox_available: true,
      active_confinement_tier: "linux_namespaces",
      active_executor_name: "sandbox",
      sandbox_capabilities: {
        network_isolation: true,
        filesystem_isolation: true,
        pid_isolation: true,
        memory_limit: true,
        cpu_quota: true,
        syscall_filtering: true,
        hardware_key_isolation: false,
        anonymous_memory_pipe: true,
      },
      hardware_attestation: {
        posture: "software_only",
        verified: false,
        platform: "linux",
        key_algorithm: "ed25519",
        details: "ok",
      },
      sandbox_compliant: true,
      csp_enforced: true,
      details: "ok",
    },
    syncSnapshot: {
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    nowMs,
    ...overrides,
  };
}

// ============================================================================
// 1. IPC Wrappers & Canonical Plain-English Error Mappings
// ============================================================================

test("[#183] IPC wrappers invoke exact Tauri command names with { request } payloads and zero passphrase fields", async () => {
  const mock = installTauriInvokeMock(async (cmd, args) => {
    if (cmd === "rotate_workspace_wkek") {
      return {
        workspace_id: args.request.workspace_id,
        previous_wk_version: 1,
        new_wk_version: 2,
        wrapped_device_count: 4,
        recipient_user_count: 2,
        all_pq_hybrid: true,
        wkek_stale: false,
      };
    }
    if (cmd === "list_account_devices") {
      return { current_device_id: "dev_1", devices: [] };
    }
    if (cmd === "revoke_account_device") {
      return {
        device_id: args.request.device_id,
        status: "revoked",
        revoked_at: "2026-12-13T12:00:00Z",
        revoked_envelopes: 2,
        affected_stale_workspace_ids: ["ws_1"],
        revoked_current_device: false,
      };
    }
    throw new Error(`Unexpected command ${cmd}`);
  });
  try {
    const rot = await rotateWorkspaceWkek({
      workspace_id: "ws_1",
      require_pq: true,
      device_id: "dev_1",
      expected_session_id: "sess_1",
    });
    assert.equal(rot.new_wk_version, 2);
    assert.equal(mock.calls[0].cmd, "rotate_workspace_wkek");
    assert.deepEqual(mock.calls[0].args, {
      request: {
        workspace_id: "ws_1",
        require_pq: true,
        device_id: "dev_1",
        expected_session_id: "sess_1",
      },
    });
    assert.equal("passphrase" in mock.calls[0].args.request, false);

    await listAccountDevices();
    assert.equal(mock.calls[1].cmd, "list_account_devices");
    assert.deepEqual(mock.calls[1].args, { request: {} });

    await listAccountDevices({ expected_session_id: "sess_1" });
    assert.deepEqual(mock.calls[2].args, {
      request: { expected_session_id: "sess_1" },
    });

    const rev = await revokeAccountDevice({
      device_id: "dev_old",
      expected_session_id: "sess_1",
    });
    assert.equal(rev.status, "revoked");
    assert.equal(mock.calls[3].cmd, "revoke_account_device");
    assert.deepEqual(mock.calls[3].args, {
      request: { device_id: "dev_old", expected_session_id: "sess_1" },
    });
    assert.equal("passphrase" in mock.calls[3].args.request, false);
  } finally {
    mock.restore();
  }
});

test("[#183] Error predicates and formatIpcError map WKEK_EPOCH_STALE, roster blockers, recipient errors, and DPoP errors to plain English", () => {
  const staleErr = { code: "WKEK_EPOCH_STALE", message: "raw stale message", status: 409 };
  const incompleteErr = { code: "ROTATION_ROSTER_INCOMPLETE", message: "missing dev_1", status: 409 };
  const pqErr = {
    code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
    message: "classical dev_legacy",
    status: 409,
  };
  const notMemberErr = {
    code: "RECIPIENT_NOT_IN_WORKSPACE",
    message: "usr_ext not a member",
    status: 409,
  };
  const dpopErr = { code: "DPOP_PROOF_INVALID", message: "bad proof", status: 401 };

  assert.equal(isWorkspaceKeysStaleError(staleErr), true);
  assert.equal(isWorkspaceKeysStaleError(incompleteErr), false);
  assert.equal(isRotationRosterBlockedError(incompleteErr), true);
  assert.equal(isRotationRosterBlockedError(pqErr), true);
  assert.equal(isRotationRosterBlockedError(staleErr), false);
  assert.equal(isRecipientNotInWorkspaceError(notMemberErr), true);

  assert.equal(formatIpcError(staleErr), WORKSPACE_KEYS_STALE_ERROR_MESSAGE);
  assert.equal(formatIpcError(incompleteErr), ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE);
  assert.equal(formatIpcError(pqErr), ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE);
  assert.equal(formatIpcError(notMemberErr), RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE);
  assert.equal(formatIpcError(dpopErr), DPOP_VERIFICATION_ERROR_MESSAGE);

  for (const msg of [
    WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
    RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
    formatIpcError(dpopErr),
  ]) {
    assert.equal(FORBIDDEN_JARGON_RE.test(msg), false, `Jargon leaked in: ${msg}`);
    assert.equal(/Veil Office Suite/i.test(msg), false);
  }

  // Malformed, empty, and non-Error fallback values must resolve to plain-English fallback
  const expectedFallback = "An unexpected error occurred. Please try again.";
  for (const bad of [
    null,
    undefined,
    { code: 123 },
    {},
    [1, 2],
    42,
    "",
    "   \t\n  ",
    new Error(""),
    new Error("   "),
    { message: "   " },
  ]) {
    const out = formatIpcError(bad);
    assert.equal(out, expectedFallback, `Unexpected fallback for ${String(bad)}: ${out}`);
    assert.equal(out.includes("[object Object]"), false);
    assert.equal(FORBIDDEN_JARGON_RE.test(out), false);
  }
  assert.equal(formatIpcError(new Error("Connection timed out")), "Connection timed out");
  assert.equal(formatIpcError("Temporary network outage"), "Temporary network outage");
});

// ============================================================================
// 2. F17 — HubAlertBanner (`workspace_keys_stale`)
// ============================================================================

test("[#183 F17] evaluateProtectionHealth emits Owner/Admin vs Editor/Viewer stale-key banners and suppresses when inactive or unauthenticated", () => {
  // Owner/Admin sees actionable banner
  const adminHealth = evaluateProtectionHealth(
    createHealthyHealthInputs({
      activeTree: createSampleTree({
        wkek_stale: true,
        wkek_stale_reason: "DEVICE_REVOKED",
        caller_can_rotate_wkek: true,
      }),
    }),
  );
  assert.equal(adminHealth.tone, "warning");
  assert.equal(adminHealth.label, "Attention");
  assert.equal(adminHealth.alerts.length, 1);
  assert.deepEqual(adminHealth.alerts[0], {
    id: "workspace_keys_stale",
    severity: "warning",
    message:
      "A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits.",
    actionLabel: "Refresh Workspace Keys",
    actionKind: "refresh_workspace_keys",
  });

  // Editor/Viewer sees non-actionable read-only pause notice
  const memberHealth = evaluateProtectionHealth(
    createHealthyHealthInputs({
      activeTree: createSampleTree({
        wkek_stale: true,
        caller_can_rotate_wkek: false,
      }),
    }),
  );
  assert.equal(memberHealth.tone, "warning");
  assert.equal(memberHealth.alerts.length, 1);
  assert.equal(memberHealth.alerts[0].id, "workspace_keys_stale");
  assert.equal(
    memberHealth.alerts[0].message,
    "New uploads and shared edits are paused while a workspace admin refreshes encryption keys after a recent security change. You can still view existing files.",
  );
  assert.equal(memberHealth.alerts[0].actionLabel, undefined);
  assert.equal(memberHealth.alerts[0].actionKind, undefined);

  // Active (not stale) -> healthy
  const freshHealth = evaluateProtectionHealth(
    createHealthyHealthInputs({
      activeTree: createSampleTree({ wkek_stale: false, caller_can_rotate_wkek: true }),
    }),
  );
  assert.equal(freshHealth.tone, "healthy");
  assert.equal(freshHealth.alerts.length, 0);

  // Unauthenticated / locked -> suppressed even if stale tree passed
  const lockedHealth = evaluateProtectionHealth(
    createHealthyHealthInputs({
      session: { ...createHealthyHealthInputs().session, status: "locked" },
      activeTree: createSampleTree({ wkek_stale: true, caller_can_rotate_wkek: true }),
    }),
  );
  assert.equal(
    lockedHealth.alerts.some((a) => a.id === "workspace_keys_stale"),
    false,
  );

  // Danger precedence preserved when display protection is blocked
  const dangerHealth = evaluateProtectionHealth(
    createHealthyHealthInputs({
      displayProtection: {
        configured_mode: "exclude_from_capture",
        enforcement: "strict_fail_closed",
        host_platform: "linux",
        sensitive_documents_allowed: false,
        windows: [],
      },
      activeTree: createSampleTree({ wkek_stale: true, caller_can_rotate_wkek: true }),
    }),
  );
  assert.equal(dangerHealth.tone, "danger");
  assert.equal(dangerHealth.label, "Action needed");
  assert.equal(dangerHealth.alerts[0].id, "display_protection");
  assert.equal(dangerHealth.alerts[1].id, "workspace_keys_stale");
});

// ============================================================================
// 3. F18 — Guided "Refresh Workspace Keys" Modal
// ============================================================================

test("[#183 F18] WorkspaceKeyRefreshModalController renders accessible dialog, pre-flight summary, executes JIT rotation, and restores focus", async () => {
  const restoreDoc = installMockDocument();
  try {
    const openerBtn = document.createElement("button");
    openerBtn.focus();

    const jitCalls = [];
    const rotateCalls = [];
    const toasts = [];
    const completed = [];
    let stateChanges = 0;

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async (req) => {
        rotateCalls.push(req);
        return {
          workspace_id: req.workspace_id,
          previous_wk_version: 2,
          new_wk_version: 3,
          wrapped_device_count: 5,
          recipient_user_count: 3,
          all_pq_hybrid: true,
          wkek_stale: false,
        };
      },
      runWithJitAuth: async (opts, fn) => {
        jitCalls.push(opts);
        return fn();
      },
      getDeviceId: () => "dev_admin",
      getExpectedSessionId: () => "sess_admin",
      getCryptoPosture: () => ({
        badgeLabel: "Post-Quantum Protected",
        detail: "Hybrid quantum-resistant encryption active",
        summary: "Post-Quantum Protected",
        tone: "pq-hybrid",
      }),
      isStepUpValid: () => false,
      onStateChanged: () => {
        stateChanges += 1;
      },
      onToast: (msg, tone) => toasts.push({ msg, tone }),
      onRefreshCompleted: (res) => {
        completed.push(res);
      },
    });

    modal.open({
      workspaceId: "ws_board",
      workspaceDisplayName: "Board Operations",
    });
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.getActiveWorkspaceId(), "ws_board");

    const backdrop = modal.renderModal();
    assert.ok(backdrop);
    const dialog = findAll(backdrop, (n) => n.getAttribute("role") === "dialog")[0];
    assert.ok(dialog);
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.equal(dialog.getAttribute("aria-labelledby"), "key-refresh-modal-title");

    const fullText = collectText(dialog);
    assert.ok(
      fullText.includes(formatKeyRefreshExplanation("Board Operations")),
      "must render exact ADR-005 explanation copy",
    );
    assert.ok(fullText.includes("All active workspace members"));
    assert.ok(fullText.includes("Post-Quantum Protected"));
    assert.ok(fullText.includes("Yes — 6-digit authenticator code"));
    assert.equal(FORBIDDEN_JARGON_RE.test(fullText), false);

    // Tab focus trap wraps cyclically
    const closeBtn = findAll(dialog, (n) => n.getAttribute("data-key-refresh-action") === "close")[0];
    const confirmBtn = findAll(dialog, (n) => n.getAttribute("data-key-refresh-action") === "confirm")[0];
    confirmBtn.focus();
    const fwd = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(fwd.prevented, true);
    assert.equal(document.activeElement, closeBtn);

    const bwd = dialog.dispatch("keydown", { key: "Tab", shiftKey: true });
    assert.equal(bwd.prevented, true);
    assert.equal(document.activeElement, confirmBtn);

    // Toggle strict PQ option
    const pqCheckbox = findAll(dialog, (n) => n.getAttribute("data-key-refresh-require-pq") === "true")[0];
    assert.equal(pqCheckbox.checked, false);
    pqCheckbox.checked = true;
    pqCheckbox.dispatch("change");
    assert.equal(modal.isStrictPostQuantumRequired(), true);

    // Submit via form
    const ok = await modal.submitRefresh();
    assert.equal(ok, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(jitCalls.length, 1);
    assert.equal(jitCalls[0].requiresVault, true);
    assert.equal(jitCalls[0].requiresStepUp, true);
    assert.equal(jitCalls[0].deviceId, "dev_admin");
    assert.deepEqual(rotateCalls[0], {
      workspace_id: "ws_board",
      require_pq: true,
      device_id: "dev_admin",
      expected_session_id: "sess_admin",
    });
    assert.equal(completed.length, 1);
    assert.equal(toasts[0].tone, "success");
    assert.equal(
      toasts[0].msg,
      formatKeyRefreshSuccessToast(completed[0], "Board Operations"),
    );
    assert.equal(document.activeElement, openerBtn, "focus must restore to opener on close");
    assert.ok(stateChanges > 0);
  } finally {
    restoreDoc();
  }
});

test("[#183 F18] WorkspaceKeyRefreshModalController handles roster blocker errors, Escape gating, JIT cancellation, and teardown", async () => {
  const restoreDoc = installMockDocument();
  try {
    let nextError = {
      code: "ROTATION_ROSTER_INCOMPLETE",
      message: "missing device dev_2",
      status: 409,
    };
    const cancelledReasons = [];
    let resolvePendingRotate;
    let blockRotate = false;

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: () => {
        if (blockRotate) {
          return new Promise((resolve) => {
            resolvePendingRotate = resolve;
          });
        }
        return Promise.reject(nextError);
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_1",
      getExpectedSessionId: () => "sess_1",
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (reason) => cancelledReasons.push(reason),
    });

    modal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
    const res1 = await modal.submitRefresh();
    assert.equal(res1, false);
    assert.equal(modal.isOpen(), true);
    let tree = modal.renderModal();
    let errEl = findAll(tree, (n) => n.getAttribute("data-key-refresh-error") === "true")[0];
    assert.equal(errEl.textContent, ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE);

    // Escape closes when idle
    const dialog = findAll(tree, (n) => n.getAttribute("role") === "dialog")[0];
    dialog.dispatch("keydown", { key: "Escape" });
    assert.equal(modal.isOpen(), false);

    // JIT cancel keeps modal open without error noise
    nextError = new JitAuthCancelledError("user_cancelled");
    modal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
    await modal.submitRefresh();
    assert.equal(modal.isOpen(), true);
    tree = modal.renderModal();
    assert.equal(
      findAll(tree, (n) => n.getAttribute("data-key-refresh-error") === "true").length,
      0,
    );

    // Closing while busy cancels owned JIT prompt and discards late response
    blockRotate = true;
    const inflight = modal.submitRefresh();
    assert.equal(modal.isBusy(), true);
    const busyTree = modal.renderModal();
    const busyDialog = findAll(busyTree, (n) => n.getAttribute("role") === "dialog")[0];
    busyDialog.dispatch("keydown", { key: "Escape" });
    assert.equal(modal.isOpen(), true, "Escape must not close modal while busy");

    modal.close("lock_session");
    assert.equal(modal.isOpen(), false);
    assert.deepEqual(cancelledReasons, ["lock_session"]);

    resolvePendingRotate({
      workspace_id: "ws_1",
      previous_wk_version: 1,
      new_wk_version: 2,
      wrapped_device_count: 2,
      recipient_user_count: 1,
      all_pq_hybrid: true,
      wkek_stale: false,
    });
    assert.equal(await inflight, false, "late response after teardown must be discarded");
  } finally {
    restoreDoc();
  }
});

test("[#183 F18] formatFriendlyKeyRefreshError maps all Story #183 error codes cleanly", () => {
  assert.equal(
    formatFriendlyKeyRefreshError({ code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION", message: "raw", status: 409 }),
    ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
  );
  assert.equal(
    formatFriendlyKeyRefreshError({ code: "RECIPIENT_NOT_IN_WORKSPACE", message: "raw", status: 409 }),
    RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
  );
  assert.match(
    formatFriendlyKeyRefreshError({ code: "FORBIDDEN", message: "raw", status: 403 }),
    /owners and admins/i,
  );
});

// ============================================================================
// 4. F19 — Interactive Settings -> Devices Panel
// ============================================================================

test("[#183 F19] DevicesSettingsPanelController lists sorted devices with PQ/Legacy badges, confirmation warning, revocation, and Refresh Affected Workspaces CTA", async () => {
  const restoreDoc = installMockDocument();
  try {
    let devicesState = [
      {
        device_id: "dev_revoked",
        label: "Old Phone",
        algorithm: "legacy-alg",
        is_post_quantum: false,
        status: "revoked",
        is_current_device: false,
        enrolled_at: "2026-01-10T00:00:00Z",
        revoked_at: "2026-06-01T00:00:00Z",
      },
      {
        device_id: "dev_legacy",
        label: "Backup Laptop",
        algorithm: "opaque-alg-a",
        is_post_quantum: false,
        status: "active",
        is_current_device: false,
        enrolled_at: "2026-10-05T00:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_current",
        label: "Workstation",
        algorithm: "opaque-alg-b",
        is_post_quantum: true,
        status: "active",
        is_current_device: true,
        enrolled_at: "2026-09-01T00:00:00Z",
        revoked_at: null,
      },
    ];
    const jitCalls = [];
    const refreshAffectedCalls = [];
    const deviceRevokedCalls = [];
    const toasts = [];

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: devicesState,
      }),
      revokeAccountDevice: async (req) => {
        devicesState = devicesState.map((d) =>
          d.device_id === req.device_id
            ? { ...d, status: "revoked", revoked_at: "2026-12-13T12:00:00Z" }
            : d,
        );
        return {
          device_id: req.device_id,
          status: "revoked",
          revoked_at: "2026-12-13T12:00:00Z",
          revoked_envelopes: 2,
          affected_stale_workspace_ids: ["ws_board", "ws_legal"],
          revoked_current_device: false,
        };
      },
      runWithJitAuth: async (opts, fn) => {
        jitCalls.push(opts);
        return fn();
      },
      getSession: () => createHealthyHealthInputs().session,
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "sess_183",
      resolveWorkspaceLabel: (id) => (id === "ws_board" ? "Board Operations" : "Legal"),
      onStateChanged: () => {},
      onToast: (msg, tone) => toasts.push({ msg, tone }),
      onSelfDeviceRevoked: () => {},
      onDeviceRevoked: (res) => {
        deviceRevokedCalls.push(res);
      },
      onRefreshAffectedWorkspaces: (ids, focus) => {
        refreshAffectedCalls.push({ ids, focus });
      },
    });

    await panel.activate();
    const sorted = sortAccountDevices(devicesState);
    assert.deepEqual(
      sorted.map((d) => d.device_id),
      ["dev_current", "dev_legacy", "dev_revoked"],
    );
    assert.equal(formatDeviceDate("2026-10-05T00:00:00Z"), "Oct 5, 2026");
    assert.equal(formatDeviceDate("not-a-date"), "Unknown date");

    let dom = panel.renderPanel();
    const rows = findAll(dom, (n) => n.getAttribute("data-device-id") !== null && n.tagName === "LI");
    assert.deepEqual(
      rows.map((r) => r.getAttribute("data-device-id")),
      ["dev_current", "dev_legacy", "dev_revoked"],
    );
    const fullText = collectText(dom);
    assert.ok(fullText.includes("Post-Quantum Protected"));
    assert.ok(fullText.includes("Legacy"));
    assert.ok(fullText.includes("This Device"));
    assert.ok(fullText.includes("Removed"));
    assert.equal(fullText.includes("Verified"), false, "must not fabricate Story 3 Verified roster claim");
    assert.equal(FORBIDDEN_JARGON_RE.test(fullText), false);

    // Open inline removal confirmation for dev_legacy
    panel.requestRemoveConfirmation("dev_legacy");
    assert.equal(panel.isConfirmingRemoval(), true);
    dom = panel.renderPanel();
    const confirmBox = findAll(dom, (n) => n.getAttribute("data-devices-confirm") === "dev_legacy")[0];
    assert.ok(confirmBox);
    assert.match(collectText(confirmBox), /pause new uploads and shared edits/i);
    assert.equal(
      findAll(confirmBox, (n) => n.getAttribute("data-devices-self-warning") === "true").length,
      0,
      "non-current device must not show self-sign-out warning",
    );

    // Cancel confirmation works
    assert.equal(panel.cancelConfirmation(), true);
    assert.equal(panel.isConfirmingRemoval(), false);

    // Confirm removal of dev_legacy
    panel.requestRemoveConfirmation("dev_legacy");
    const removed = await panel.confirmRemoveDevice("dev_legacy");
    assert.equal(removed, true);
    assert.equal(jitCalls[0].requiresVault, true);
    assert.equal(jitCalls[0].requiresStepUp, true);
    assert.equal(deviceRevokedCalls.length, 1);
    assert.equal(toasts[0].tone, "warning");
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), ["ws_board", "ws_legal"]);

    // Renders Refresh Affected Workspaces CTA and per-workspace buttons
    dom = panel.renderPanel();
    const ctaBtn = findAll(
      dom,
      (n) => n.getAttribute("data-devices-action") === "refresh-affected-workspaces",
    )[0];
    assert.ok(ctaBtn);
    ctaBtn.dispatch("click");
    assert.deepEqual(refreshAffectedCalls[0], {
      ids: ["ws_board", "ws_legal"],
      focus: "ws_board",
    });

    // Marking refreshed removes workspace from pending list
    panel.markWorkspaceKeysRefreshed("ws_board");
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), ["ws_legal"]);
    panel.markWorkspaceKeysRefreshed("ws_legal");
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), []);
  } finally {
    restoreDoc();
  }
});

test("[#183 F19] DevicesSettingsPanelController shows self-revocation warning, handles revoked_current_device, and cancels owned JIT on teardown", async () => {
  const restoreDoc = installMockDocument();
  try {
    const selfRevokedResults = [];
    const cancelledReasons = [];
    let holdRevoke = false;
    let resolveRevoke;

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_current",
            label: "This Laptop",
            algorithm: "pq",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-10-01T00:00:00Z",
            revoked_at: null,
          },
        ],
      }),
      revokeAccountDevice: async (req) => {
        if (holdRevoke) {
          return new Promise((resolve) => {
            resolveRevoke = resolve;
          });
        }
        return {
          device_id: req.device_id,
          status: "revoked",
          revoked_at: "2026-12-13T12:00:00Z",
          revoked_envelopes: 1,
          affected_stale_workspace_ids: ["ws_1"],
          revoked_current_device: true,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => createHealthyHealthInputs().session,
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "sess_183",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: (res) => {
        selfRevokedResults.push(res);
      },
      onRefreshAffectedWorkspaces: () => {},
      cancelJitPrompt: (reason) => cancelledReasons.push(reason),
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_current");
    const dom = panel.renderPanel();
    const selfWarn = findAll(dom, (n) => n.getAttribute("data-devices-self-warning") === "true")[0];
    assert.ok(selfWarn);
    assert.match(selfWarn.textContent, /immediately sign you out and lock Veil/i);

    const ok = await panel.confirmRemoveDevice("dev_current");
    assert.equal(ok, true);
    assert.equal(selfRevokedResults.length, 1);
    assert.equal(panel.getDevices(), null, "panel state must be cleared on self-revocation");
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), []);

    // Owned JIT prompt cancellation on teardown
    await panel.activate();
    holdRevoke = true;
    const inflight = panel.confirmRemoveDevice("dev_current");
    assert.equal(panel.isBusy(), true);
    panel.teardown("lock_session");
    assert.deepEqual(cancelledReasons, ["lock_session"]);
    resolveRevoke({
      device_id: "dev_current",
      status: "revoked",
      revoked_at: "2026-12-13T12:00:00Z",
      revoked_envelopes: 0,
      affected_stale_workspace_ids: [],
      revoked_current_device: true,
    });
    assert.equal(await inflight, false);
    assert.equal(selfRevokedResults.length, 1, "late self-revoke after teardown must be ignored");

    assert.match(
      formatFriendlyDeviceError({ code: "transport_error", message: "net" }, "list"),
      /Unable to reach the Veil server/i,
    );
  } finally {
    restoreDoc();
  }
});

// ============================================================================
// 5. F20 — Inline Refresh Workspace Keys CTAs (Share, Move, Editor, Upload)
// ============================================================================

test("[#183 F20] ShareModalController maps WKEK_EPOCH_STALE/roster/recipient errors and gates inline CTA on canRotateWorkspaceKeys", async () => {
  const restoreDoc = installMockDocument();
  try {
    assert.equal(
      formatFriendlyShareError({ code: "WKEK_EPOCH_STALE", message: "stale", status: 409 }, "share"),
      WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    );
    assert.equal(
      formatFriendlyShareError({ code: "ROTATION_ROSTER_INCOMPLETE", message: "inc", status: 409 }, "share"),
      ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
    );
    assert.equal(
      formatFriendlyShareError({ code: "RECIPIENT_NOT_IN_WORKSPACE", message: "nm", status: 409 }, "share"),
      RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
    );

    for (const canRotate of [true, false]) {
      const refreshedWorkspaces = [];
      const modal = new ShareModalController({
        listDocumentAccess: async () => ({
          workspace_id: "ws_1",
          resource_id: "res_1",
          document_grants: [],
          workspace_members: [],
        }),
        shareDocumentWithUser: async () => {
          throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
        },
        revokeDocumentAccess: async () => {
          throw new Error("unused");
        },
        runWithJitAuth: async (_opts, fn) => fn(),
        getDeviceId: () => "dev_1",
        getCurrentUserId: () => "usr_owner",
        onStateChanged: () => {},
        onToast: () => {},
        canRotateWorkspaceKeys: () => canRotate,
        onRefreshWorkspaceKeys: (wsId) => refreshedWorkspaces.push(wsId),
      });

      await modal.open({
        workspaceId: "ws_1",
        resourceId: "res_1",
        filename: "Plan.docx",
      });

      let dom = modal.renderModal();
      const input = findAll(dom, (n) => n.tagName === "INPUT")[0];
      input.value = "usr_member";
      input.dispatch("input");
      const form = findAll(dom, (n) => n.tagName === "FORM")[0];
      form.dispatch("submit");
      await flushMicrotasks();

      dom = modal.renderModal();
      const errBox = findAll(dom, (n) => n.getAttribute("data-share-error") === "true")[0];
      assert.ok(errBox);
      assert.ok(collectText(errBox).includes(WORKSPACE_KEYS_STALE_ERROR_MESSAGE));

      const ctaBtns = findAll(
        errBox,
        (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys",
      );
      if (canRotate) {
        assert.equal(ctaBtns.length, 1);
        ctaBtns[0].dispatch("click");
        assert.equal(modal.isOpen(), false);
        assert.deepEqual(refreshedWorkspaces, ["ws_1"]);
      } else {
        assert.equal(ctaBtns.length, 0, "non-admin must never see Refresh Workspace Keys CTA");
      }
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 F20] MoveModalController maps WKEK_EPOCH_STALE and gates inline CTA on tree.caller_can_rotate_wkek", async () => {
  const restoreDoc = installMockDocument();
  try {
    assert.equal(
      formatFriendlyMoveError({ code: "WKEK_EPOCH_STALE", message: "stale", status: 409 }, "file"),
      WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    );

    for (const canRotate of [true, false]) {
      const refreshedWorkspaces = [];
      const modal = new MoveModalController({
        moveWorkspaceItem: async () => {
          throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
        },
        runWithJitAuth: async (_opts, fn) => fn(),
        getDeviceId: () => "dev_1",
        onStateChanged: () => {},
        onToast: () => {},
        onRefreshWorkspaceKeys: (wsId) => refreshedWorkspaces.push(wsId),
      });

      modal.open({
        workspaceId: "ws_story183",
        itemKind: "file",
        itemName: "Brief.docx",
        sourcePath: "/Brief.docx",
        tree: createSampleTree({ caller_can_rotate_wkek: canRotate }),
      });
      modal.selectDestination("/Finance");
      await modal.submitMove();

      const dom = modal.renderModal();
      const errBox = findAll(dom, (n) => n.getAttribute("data-move-error") === "true")[0];
      assert.ok(errBox);
      assert.ok(collectText(errBox).includes(WORKSPACE_KEYS_STALE_ERROR_MESSAGE));
      const ctaBtns = findAll(
        errBox,
        (n) => n.getAttribute("data-move-action") === "refresh-workspace-keys",
      );
      if (canRotate) {
        assert.equal(ctaBtns.length, 1);
        ctaBtns[0].dispatch("click");
        assert.equal(modal.isOpen(), false);
        assert.deepEqual(refreshedWorkspaces, ["ws_story183"]);
      } else {
        assert.equal(ctaBtns.length, 0);
      }
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 F20] EditorSaveControlsController maps WKEK_EPOCH_STALE and renders inline CTA strictly for admins while keeping plain textContent for non-admins", async () => {
  const restoreDoc = installMockDocument();
  try {
    const buffer = {
      document_session_id: "doc_1",
      workspace_id: "ws_1",
      resource_id: "res_1",
      original_filename: "Memo.txt",
      virtual_path: "/Memo.txt",
      mime_hint: "text/plain",
      plaintext_bytes: 12,
      plaintext_sha256: "abc",
      modified_at: "2026-12-13T12:00:00Z",
      dirty: true,
      content: { format: "txt", text: "Hello" },
    };

    for (const canRotate of [true, false]) {
      let refreshClicks = 0;
      const ctrl = new EditorSaveControlsController();
      const callbacks = {
        onRender: () => {},
        canRefreshWorkspaceKeys: () => canRotate,
        onRefreshWorkspaceKeys: () => {
          refreshClicks += 1;
        },
        ipc: {
          editorIoSaveDocument: async () => {
            throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
          },
          editorIoCloseDocument: async () => {
            throw new Error("unused");
          },
        },
      };

      await ctrl.executeSave("doc_1", undefined, false, callbacks);
      const bar = ctrl.renderBar(buffer, false, callbacks);
      const errEl = findAll(bar, (n) => n.getAttribute("data-editor-save-error") === "true")[0];
      assert.ok(errEl);
      assert.ok(collectText(errEl).includes(WORKSPACE_KEYS_STALE_ERROR_MESSAGE));

      const ctaBtns = findAll(
        errEl,
        (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys",
      );
      if (canRotate) {
        assert.equal(ctaBtns.length, 1);
        ctaBtns[0].dispatch("click");
        assert.equal(refreshClicks, 1);
      } else {
        assert.equal(ctaBtns.length, 0);
        assert.equal(errEl.textContent, WORKSPACE_KEYS_STALE_ERROR_MESSAGE);
      }
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 F18/F20] WorkspaceBrowserController maps per-file WKEK_EPOCH_STALE upload failures and refreshWorkspaceTreeAfterKeyRefresh preserves folder without duplicate toast", async () => {
  const restoreDoc = installMockDocument();
  const staleTree = createSampleTree({ wkek_stale: true, caller_can_rotate_wkek: true });
  const freshTree = createSampleTree({ wkek_stale: false, wk_version: 3, caller_can_rotate_wkek: true });
  let activeResponseTree = staleTree;
  const mock = installTauriInvokeMock(async (cmd) => {
    if (cmd === "browse_workspace_tree") {
      return activeResponseTree;
    }
    if (cmd === "upload_workspace_files") {
      return {
        workspace_id: "ws_story183",
        folder_path: "/Finance",
        cancelled: false,
        uploaded: [],
        failed: [
          {
            filename: "Q4.xlsx",
            code: "WKEK_EPOCH_STALE",
            reason: "raw server stale reason",
          },
        ],
      };
    }
    throw new Error(`Unexpected cmd ${cmd}`);
  });
  try {
    const staleEvents = [];
    const toasts = [];
    const browser = new WorkspaceBrowserController({
      getSession: () => createHealthyHealthInputs().session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onWorkspaceKeysStaleError: (wsId, canRotate) => {
        staleEvents.push({ wsId, canRotate });
      },
      requestRender: () => {},
    });

    await browser.openWorkspaceById("ws_story183");
    browser.navigateToFolder("/Finance");
    toasts.length = 0;

    await browser.handleUploadFiles();
    assert.deepEqual(staleEvents, [{ wsId: "ws_story183", canRotate: true }]);
    assert.equal(toasts[0].tone, "error");
    assert.ok(toasts[0].msg.includes(WORKSPACE_KEYS_STALE_ERROR_MESSAGE));
    assert.equal(toasts[0].msg.includes("raw server stale reason"), false);

    // Refreshing a DIFFERENT workspace safely no-ops
    toasts.length = 0;
    const beforeBrowseCount = mock.calls.filter((c) => c.cmd === "browse_workspace_tree").length;
    await browser.refreshWorkspaceTreeAfterKeyRefresh("ws_other");
    assert.equal(
      mock.calls.filter((c) => c.cmd === "browse_workspace_tree").length,
      beforeBrowseCount,
    );

    // Refreshing active workspace clears wkek_stale, preserves /Finance, and suppresses "Opened" toast
    activeResponseTree = freshTree;
    await browser.refreshWorkspaceTreeAfterKeyRefresh("ws_story183");
    assert.equal(browser.getActiveTree()?.wkek_stale, false);
    assert.equal(browser.getCurrentFolderPath(), "/Finance");
    assert.equal(toasts.length, 0);
  } finally {
    mock.restore();
    restoreDoc();
  }
});

// ============================================================================
// 6. Static CSP, Jargon, Semantic CSS, Branding & main.ts Wiring Audits
// ============================================================================

test("[#183] Static CSP, jargon, semantic CSS, zero-.css-import, and main.ts teardown wiring audits pass", () => {
  const newControllers = [
    "workspaceKeyRefreshModal.ts",
    "devicesSettingsPanel.ts",
  ];
  for (const file of newControllers) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const codeOnly = stripComments(raw);
    assert.equal(
      /import\s+["'][^"']+\.css["']/.test(codeOnly),
      false,
      `${file} must not import .css directly`,
    );
    assert.equal(
      /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB)\b/.test(
        codeOnly,
      ),
      false,
      `${file} violated CSP/storage ban`,
    );
    assert.equal(
      /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/.test(
        codeOnly,
      ),
      false,
      `${file} violated inline style ban`,
    );
    assert.equal(
      /window\.(prompt|confirm)\s*\(|\bfetch\s*\(|\bDate\.now\s*\(|type\s*=\s*["']password["']|https?:\/\//.test(
        codeOnly,
      ),
      false,
      `${file} violated prompt/fetch/Date.now/password/url ban`,
    );
    assert.equal(
      FORBIDDEN_JARGON_RE.test(codeOnly),
      false,
      `${file} matched forbidden crypto jargon regex`,
    );
    assert.equal(/Veil Office Suite/i.test(raw), false);
    assert.equal(/not yet enabled|coming soon/i.test(codeOnly), false);
  }

  const newStylesheets = [
    { file: "workspaceKeyRefreshModal.css", printSelector: ".key-refresh-modal-backdrop" },
    { file: "devicesSettingsPanel.css", printSelector: ".devices-panel" },
  ];
  for (const { file, printSelector } of newStylesheets) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const cssOnly = stripComments(raw);
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(/.test(cssOnly),
      false,
      `${file} must use semantic CSS custom properties only (no bare hex/rgb/rgba)`,
    );
    assert.ok(
      cssOnly.includes("@media print") && cssOnly.includes(printSelector),
      `${file} must hide sensitive modal/panel content under @media print`,
    );
  }

  const mainSrc = stripComments(
    fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8"),
  );
  for (const requiredToken of [
    'import "./workspaceKeyRefreshModal.css"',
    'import "./devicesSettingsPanel.css"',
    "new WorkspaceKeyRefreshModalController(",
    "new DevicesSettingsPanelController(",
    'actionKind === "refresh_workspace_keys"',
    'keyRefreshModal.close("window_close")',
    'devicesSettingsPanel.teardown("window_close")',
    'keyRefreshModal.close("display_protection_blocked")',
    'devicesSettingsPanel.teardown("display_protection_blocked")',
    "function teardownKeyAndDevicePanels(reason: string): void",
    "keyRefreshModal.close(reason);",
    "devicesSettingsPanel.teardown(reason);",
    'teardownKeyAndDevicePanels("display_protection_failed")',
    'keyRefreshModal.close("session_inactive")',
    'devicesSettingsPanel.teardown("session_inactive")',
    'keyRefreshModal.close("session_changed")',
    'devicesSettingsPanel.teardown("session_changed")',
    'keyRefreshModal.close("reauthenticate")',
    'devicesSettingsPanel.teardown("reauthenticate")',
    'keyRefreshModal.close("login")',
    'devicesSettingsPanel.teardown("login")',
    'keyRefreshModal.close("lock_session")',
    'devicesSettingsPanel.teardown("lock_session")',
    'keyRefreshModal.close("logout")',
    'devicesSettingsPanel.teardown("logout")',
    "teardownKeyAndDevicePanels(`session_locked:${evt.reason}`)",
    "teardownKeyAndDevicePanels(`session_purged:${evt.reason}`)",
    "handleSelfDeviceRevoked",
    'state.settingsModalOpen &&\n    state.activeSettingsTab === "devices" &&\n    tab !== "devices"',
  ]) {
    assert.ok(
      mainSrc.includes(requiredToken),
      `main.ts missing required Story #183 wiring token: ${requiredToken}`,
    );
  }
  assert.equal(FORBIDDEN_JARGON_RE.test(mainSrc), false);
});

// ============================================================================
// 7. Iteration 2 Regression Tests (All 10 Review & Challenger Fixes)
// ============================================================================

test("[#183 Iter2 Fix1] parseIpcError unwraps JSON-stringified Error and raw JSON strings cleanly with zero jargon/path leakage", () => {
  const jargonAndPathMsg =
    "Device dev_1 uses X25519 instead of ML-KEM-768 WKEK DEK HKDF AEAD DPoP manifest at /home/alice/.config/veil/key.json";

  const storyCases = [
    {
      dto: { code: "WKEK_EPOCH_STALE", message: jargonAndPathMsg, status: 409 },
      expected: WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
      pred: isWorkspaceKeysStaleError,
    },
    {
      dto: { code: "ROTATION_ROSTER_INCOMPLETE", message: jargonAndPathMsg, status: 409 },
      expected: ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
      pred: isRotationRosterBlockedError,
    },
    {
      dto: {
        code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
        message: jargonAndPathMsg,
        status: 409,
      },
      expected: ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
      pred: isRotationRosterBlockedError,
    },
    {
      dto: { code: "RECIPIENT_NOT_IN_WORKSPACE", message: jargonAndPathMsg, status: 409 },
      expected: RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
      pred: isRecipientNotInWorkspaceError,
    },
  ];

  const allWrappings = (dto) => [
    dto,
    new Error(JSON.stringify(dto)),
    JSON.stringify(dto),
  ];

  for (const { dto, expected, pred } of storyCases) {
    for (const wrapped of allWrappings(dto)) {
      assert.equal(pred(wrapped), true, `predicate failed for ${dto.code}`);
      assert.equal(formatIpcError(wrapped), expected);
      assert.equal(formatFriendlyShareError(wrapped, "share"), expected);
      assert.equal(formatFriendlyShareError(wrapped, "list"), expected);
      assert.equal(formatFriendlyShareError(wrapped, "revoke"), expected);
      assert.equal(formatFriendlyMoveError(wrapped, "file"), expected);
      assert.equal(formatFriendlyMoveError(wrapped, "folder"), expected);
      assert.equal(formatFriendlyKeyRefreshError(wrapped), expected);
      for (const authCtx of ["login", "totp", "vault", "refresh"]) {
        const authMsg = formatFriendlyAuthError(wrapped, authCtx);
        assert.equal(FORBIDDEN_JARGON_RE.test(authMsg), false, `jargon in auth(${authCtx}): ${authMsg}`);
        assert.equal(/\bDPoP\b/i.test(authMsg), false);
        assert.equal(authMsg.includes("/home/alice"), false);
        if (authCtx !== "refresh") {
          assert.equal(authMsg, expected);
        }
      }
    }
  }

  // Non-JSON strings, malformed JSON, and arrays safely return null
  assert.equal(parseIpcError("plain text error"), null);
  assert.equal(parseIpcError("{not valid json"), null);
  assert.equal(parseIpcError("[1,2,3]"), null);
  assert.equal(parseIpcError("{}"), null);
});

test("[#183 Iter2 Fix2 + H-4] All real DPOP_* codes are mapped to plain English; transient DPOP errors stay in-modal while terminal DPOP_DEVICE_REVOKED / DPOP_SESSION_DEVICE_MISMATCH trigger teardown", async () => {
  const realDpopCases = [
    { code: "DPOP_PROOF_MISSING", status: 401, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_PROOF_INVALID", status: 401, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_CLOCK_SKEW_EXCEEDED", status: 401, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_REPLAY_DETECTED", status: 401, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_DEVICE_REVOKED", status: 403, expected: DPOP_DEVICE_REVOKED_ERROR_MESSAGE, terminal: true },
    { code: "DPOP_DEVICE_MISMATCH", status: 403, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_SESSION_DEVICE_MISMATCH", status: 403, expected: DPOP_DEVICE_REVOKED_ERROR_MESSAGE, terminal: true },
    { code: "DPOP_NONCE_STORE_SATURATED", status: 503, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
    { code: "DPOP_FUTURE_EXTENSION", status: 401, expected: DPOP_VERIFICATION_ERROR_MESSAGE, terminal: false },
  ];

  for (const { code, status, expected, terminal } of realDpopCases) {
    const dto = { code, message: `DPoP failure for dev_secret_99 at /tmp/key`, status };
    for (const wrapped of [dto, new Error(JSON.stringify(dto)), JSON.stringify(dto)]) {
      assert.equal(isDpopError(wrapped), true, `isDpopError failed for ${code}`);
      assert.equal(isDpopDeviceRevokedError(wrapped), terminal, `isDpopDeviceRevokedError mismatch for ${code}`);
      assert.equal(isSessionEndedError(wrapped), false, `isSessionEndedError hijacked ${code}`);
      assert.equal(isSessionRefreshAuthError(wrapped), false, `isSessionRefreshAuthError hijacked ${code}`);
      assert.equal(isForbiddenError(wrapped), false, `isForbiddenError hijacked ${code}`);
      assert.equal(formatDpopError(wrapped), expected);
      assert.equal(formatIpcError(wrapped), expected);
      assert.equal(formatFriendlyKeyRefreshError(wrapped), expected);
      assert.equal(formatFriendlyDeviceError(wrapped, "list"), expected);
      assert.equal(formatFriendlyDeviceError(wrapped, "revoke"), expected);
      assert.equal(formatFriendlyShareError(wrapped, "share"), expected);
      assert.equal(formatFriendlyMoveError(wrapped, "file"), expected);
      for (const ctx of ["login", "totp", "vault", "refresh"]) {
        assert.equal(formatFriendlyAuthError(wrapped, ctx), expected);
      }
      assert.equal(/\bDPoP\b/i.test(expected), false);
      assert.equal(FORBIDDEN_JARGON_RE.test(expected), false);
      assert.equal(expected.includes("dev_secret_99"), false);
    }
  }

  // Controller-level verification:
  // - Transient DPOP_* errors keep modals/panel open without permissionDenied lock.
  // - Terminal DPOP_DEVICE_REVOKED / DPOP_SESSION_DEVICE_MISMATCH immediately close/teardown + call onSessionEnded (H-4).
  const restoreDoc = installMockDocument();
  try {
    let keyRefreshSessionEnded = 0;
    let nextKeyErr = null;
    const keyModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw nextKeyErr;
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_1",
      getExpectedSessionId: () => "sess_1",
      onStateChanged: () => {},
      onToast: () => {},
      onSessionEnded: () => {
        keyRefreshSessionEnded += 1;
      },
    });
    keyModal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });

    for (const err of [
      { code: "DPOP_CLOCK_SKEW_EXCEEDED", message: "DPoP skew", status: 401 },
      { code: "DPOP_REPLAY_DETECTED", message: "DPoP replay", status: 401 },
      { code: "DPOP_DEVICE_MISMATCH", message: "DPoP mismatch", status: 403 },
    ]) {
      nextKeyErr = err;
      const ok = await keyModal.submitRefresh();
      assert.equal(ok, false);
      assert.equal(keyModal.isOpen(), true, `modal must remain open for transient ${err.code}`);
      assert.equal(keyRefreshSessionEnded, 0, `onSessionEnded must not fire for transient ${err.code}`);
      const dom = keyModal.renderModal();
      const errEl = findAll(dom, (n) => n.getAttribute("data-key-refresh-error") === "true")[0];
      assert.equal(errEl.textContent, formatDpopError(err));
      const confirmBtn = findAll(dom, (n) => n.getAttribute("data-key-refresh-action") === "confirm")[0];
      assert.equal(confirmBtn.disabled, false, `confirm button must not lock as permissionDenied for ${err.code}`);
    }

    for (const err of [
      { code: "DPOP_DEVICE_REVOKED", message: "DPoP revoked", status: 403 },
      { code: "DPOP_SESSION_DEVICE_MISMATCH", message: "DPoP session mismatch", status: 403 },
    ]) {
      keyModal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
      const before = keyRefreshSessionEnded;
      nextKeyErr = err;
      const ok = await keyModal.submitRefresh();
      assert.equal(ok, false);
      assert.equal(keyModal.isOpen(), false, `modal must close immediately on terminal ${err.code}`);
      assert.equal(keyRefreshSessionEnded, before + 1, `onSessionEnded must fire on terminal ${err.code}`);
    }

    let panelSessionEnded = 0;
    let nextRevokeErr = null;
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_cur",
        devices: [
          {
            device_id: "dev_cur",
            label: "This Laptop",
            algorithm: "pq",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-10-01T00:00:00Z",
            revoked_at: null,
          },
          {
            device_id: "dev_old",
            label: "Old Laptop",
            algorithm: "legacy",
            is_post_quantum: false,
            status: "active",
            is_current_device: false,
            enrolled_at: "2026-09-01T00:00:00Z",
            revoked_at: null,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        throw nextRevokeErr;
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => createHealthyHealthInputs().session,
      getDeviceId: () => "dev_cur",
      getExpectedSessionId: () => "sess_183",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      onSessionEnded: () => {
        panelSessionEnded += 1;
      },
    });
    await panel.activate();

    for (const err of [
      { code: "DPOP_CLOCK_SKEW_EXCEEDED", message: "DPoP skew", status: 401 },
      { code: "DPOP_DEVICE_MISMATCH", message: "DPoP mismatch", status: 403 },
    ]) {
      nextRevokeErr = err;
      const ok = await panel.confirmRemoveDevice("dev_old");
      assert.equal(ok, false);
      assert.equal(panelSessionEnded, 0, `panel must not trigger session_ended on transient ${err.code}`);
      assert.notEqual(panel.getDevices(), null, `panel must not teardown on transient ${err.code}`);
      const dom = panel.renderPanel();
      const errEl = findAll(dom, (n) => n.getAttribute("data-devices-error") === "true")[0];
      assert.equal(errEl.textContent, formatDpopError(err));
    }

    for (const err of [
      { code: "DPOP_DEVICE_REVOKED", message: "DPoP revoked", status: 403 },
      { code: "DPOP_SESSION_DEVICE_MISMATCH", message: "DPoP session mismatch", status: 403 },
    ]) {
      await panel.activate();
      const before = panelSessionEnded;
      nextRevokeErr = err;
      const ok = await panel.confirmRemoveDevice("dev_old");
      assert.equal(ok, false);
      assert.equal(panelSessionEnded, before + 1, `panel must trigger session_ended on terminal ${err.code}`);
      assert.equal(panel.getDevices(), null, `panel must teardown immediately on terminal ${err.code}`);
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 Iter2 Fix3] ShareModalController & MoveModalController clear stale actionErrorRequiresKeyRefresh on client-side validation & self-revoke errors", async () => {
  const restoreDoc = installMockDocument();
  try {
    const shareModal = new ShareModalController({
      listDocumentAccess: async () => ({
        workspace_id: "ws_1",
        resource_id: "res_1",
        document_grants: [
          {
            user_id: "usr_owner",
            role: "editor",
            granted_at: "2026-12-01T00:00:00Z",
          },
        ],
        workspace_members: [],
      }),
      shareDocumentWithUser: async () => {
        throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_1",
      getCurrentUserId: () => "usr_owner",
      onStateChanged: () => {},
      onToast: () => {},
      canRotateWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {},
    });

    await shareModal.open({ workspaceId: "ws_1", resourceId: "res_1", filename: "Doc.docx" });

    const triggerStaleShare = async () => {
      const dom = shareModal.renderModal();
      const input = findAll(dom, (n) => n.tagName === "INPUT")[0];
      input.value = "usr_member";
      input.dispatch("input");
      const form = findAll(dom, (n) => n.tagName === "FORM")[0];
      form.dispatch("submit");
      await flushMicrotasks();
      const afterDom = shareModal.renderModal();
      assert.equal(
        findAll(afterDom, (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys").length,
        1,
      );
    };

    // Validation branch 1: empty recipient
    await triggerStaleShare();
    {
      const dom = shareModal.renderModal();
      const input = findAll(dom, (n) => n.tagName === "INPUT")[0];
      input.value = "   ";
      input.dispatch("input");
      findAll(dom, (n) => n.tagName === "FORM")[0].dispatch("submit");
      const afterDom = shareModal.renderModal();
      assert.equal(
        findAll(afterDom, (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys").length,
        0,
        "empty recipient validation error must clear stale CTA",
      );
    }

    // Validation branch 2: invalid pattern
    await triggerStaleShare();
    {
      const dom = shareModal.renderModal();
      const input = findAll(dom, (n) => n.tagName === "INPUT")[0];
      input.value = "bad user!@#";
      input.dispatch("input");
      findAll(dom, (n) => n.tagName === "FORM")[0].dispatch("submit");
      const afterDom = shareModal.renderModal();
      assert.equal(
        findAll(afterDom, (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys").length,
        0,
        "invalid user ID validation error must clear stale CTA",
      );
    }

    // Validation branch 3: self-share
    await triggerStaleShare();
    {
      const dom = shareModal.renderModal();
      const input = findAll(dom, (n) => n.tagName === "INPUT")[0];
      input.value = "usr_owner";
      input.dispatch("input");
      findAll(dom, (n) => n.tagName === "FORM")[0].dispatch("submit");
      const afterDom = shareModal.renderModal();
      assert.equal(
        findAll(afterDom, (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys").length,
        0,
        "self-share validation error must clear stale CTA",
      );
    }

    // Validation branch 4: self-revoke
    await triggerStaleShare();
    {
      const dom = shareModal.renderModal();
      const revokeSelfBtn = findAll(
        dom,
        (n) =>
          n.getAttribute("data-share-action") === "revoke" &&
          n.getAttribute("data-user-id") === "usr_owner",
      )[0];
      if (revokeSelfBtn) {
        revokeSelfBtn.dispatch("click");
      } else {
        await shareModal.handleRevokeGrant("usr_owner");
      }
      const afterDom = shareModal.renderModal();
      assert.equal(
        findAll(afterDom, (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys").length,
        0,
        "self-revoke validation error must clear stale CTA",
      );
    }

    // MoveModalController defensive clearing
    const moveModal = new MoveModalController({
      moveWorkspaceItem: async () => {
        throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_1",
      onStateChanged: () => {},
      onToast: () => {},
      onRefreshWorkspaceKeys: () => {},
    });
    const tree = createSampleTree({ caller_can_rotate_wkek: true });
    moveModal.open({
      workspaceId: "ws_story183",
      itemKind: "file",
      itemName: "Brief.docx",
      sourcePath: "/Brief.docx",
      tree,
    });
    moveModal.selectDestination("/Finance");
    await moveModal.submitMove();
    assert.equal(
      findAll(moveModal.renderModal(), (n) => n.getAttribute("data-move-action") === "refresh-workspace-keys").length,
      1,
    );
    // Simulate tree becoming view_only before next submit -> must clear stale CTA
    tree.access_mode = "view_only";
    await moveModal.submitMove();
    assert.equal(
      findAll(moveModal.renderModal(), (n) => n.getAttribute("data-move-action") === "refresh-workspace-keys").length,
      0,
      "MoveModalController client-side validation error must clear stale CTA",
    );
  } finally {
    restoreDoc();
  }
});

test("[#183 Iter2 Fix4] WorkspaceBrowserController upload sanitizes DPOP_* failed[].reason and preserves fallback stale banner when showToast & callback are absent", async () => {
  const restoreDoc = installMockDocument();
  const staleTree = createSampleTree({ wkek_stale: true, caller_can_rotate_wkek: true });
  let nextUploadResponse = null;
  const mock = installTauriInvokeMock(async (cmd) => {
    if (cmd === "browse_workspace_tree") {
      return staleTree;
    }
    if (cmd === "upload_workspace_files") {
      return nextUploadResponse;
    }
    throw new Error(`Unexpected cmd ${cmd}`);
  });
  try {
    // 1. DPOP_* failed[].reason jargon is sanitized through formatIpcError
    const toasts = [];
    const browserWithToast = new WorkspaceBrowserController({
      getSession: () => createHealthyHealthInputs().session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    await browserWithToast.openWorkspaceById("ws_story183");
    toasts.length = 0;

    nextUploadResponse = {
      workspace_id: "ws_story183",
      folder_path: "/",
      cancelled: false,
      uploaded: [],
      failed: [
        {
          filename: "b.docx",
          code: "DPOP_CLOCK_SKEW_EXCEEDED",
          reason: "DPoP timestamp skew exceeded for dev_1",
        },
      ],
    };
    await browserWithToast.handleUploadFiles();
    assert.equal(toasts.length, 1);
    assert.equal(toasts[0].tone, "error");
    assert.ok(toasts[0].msg.includes(DPOP_VERIFICATION_ERROR_MESSAGE));
    assert.equal(/\bDPoP\b/i.test(toasts[0].msg), false);
    assert.equal(toasts[0].msg.includes("dev_1"), false);

    // 2. Host omitting BOTH showToast and onWorkspaceKeysStaleError preserves error banner
    const bannerHistory = [];
    const browserFallback = new WorkspaceBrowserController({
      getSession: () => createHealthyHealthInputs().session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: (notice, error) => bannerHistory.push({ notice, error }),
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    await browserFallback.openWorkspaceById("ws_story183");
    bannerHistory.length = 0;

    nextUploadResponse = {
      workspace_id: "ws_story183",
      folder_path: "/",
      cancelled: false,
      uploaded: [],
      failed: [
        {
          filename: "a.docx",
          code: "WKEK_EPOCH_STALE",
          reason: "raw WKEK stale reason",
        },
      ],
    };
    await browserFallback.handleUploadFiles();
    assert.equal(bannerHistory.length, 1);
    assert.deepEqual(bannerHistory[0], {
      notice: null,
      error: WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    });
  } finally {
    mock.restore();
    restoreDoc();
  }
});

test("[#183 Iter2 Fix5/7/8] DevicesSettingsPanelController prevents overlapping loadDevices/revocation races, clears stale confirmingDeviceId, and clears loadError/loadedForSessionId on teardown", async () => {
  const restoreDoc = installMockDocument();
  try {
    const activeDevices = () => [
      {
        device_id: "dev_cur",
        label: "Current",
        algorithm: "pq",
        is_post_quantum: true,
        status: "active",
        is_current_device: true,
        enrolled_at: "2026-10-01T00:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_a",
        label: "Device A",
        algorithm: "pq",
        is_post_quantum: true,
        status: "active",
        is_current_device: false,
        enrolled_at: "2026-09-01T00:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_b",
        label: "Device B",
        algorithm: "legacy",
        is_post_quantum: false,
        status: "active",
        is_current_device: false,
        enrolled_at: "2026-08-01T00:00:00Z",
        revoked_at: null,
      },
    ];

    // Repro A & B (Fix 5): busy guard across onDeviceRevoked + loadGeneration supersedes older fetches
    let resolveOnDeviceRevoked;
    let listQueue = [];
    let listCalls = 0;
    let revokeCalls = 0;
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: () => {
        listCalls += 1;
        if (listQueue.length > 0) {
          return listQueue.shift()();
        }
        return Promise.resolve({
          current_device_id: "dev_cur",
          devices: activeDevices(),
        });
      },
      revokeAccountDevice: async (req) => {
        revokeCalls += 1;
        return {
          device_id: req.device_id,
          status: "revoked",
          revoked_at: "2026-12-13T12:00:00Z",
          revoked_envelopes: 1,
          affected_stale_workspace_ids: ["ws_1"],
          revoked_current_device: false,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => createHealthyHealthInputs().session,
      getDeviceId: () => "dev_cur",
      getExpectedSessionId: () => "sess_183",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onDeviceRevoked: () =>
        new Promise((resolve) => {
          resolveOnDeviceRevoked = resolve;
        }),
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    assert.equal(listCalls, 1);

    // Prepare post-revocation device list (dev_a revoked)
    listQueue.push(() =>
      Promise.resolve({
        current_device_id: "dev_cur",
        devices: activeDevices().map((d) =>
          d.device_id === "dev_a" ? { ...d, status: "revoked", revoked_at: "2026-12-13T12:00:00Z" } : d,
        ),
      }),
    );

    const revokeAPromise = panel.confirmRemoveDevice("dev_a");
    await flushMicrotasks();
    // Suspended inside onDeviceRevoked -> panel MUST remain busy
    assert.equal(panel.isBusy(), true, "panel must stay busy while onDeviceRevoked is pending");

    // Repro A: refresh() during pending onDeviceRevoked is safely ignored (no stale overlapping fetch)
    await panel.refresh();
    assert.equal(listCalls, 1, "refresh() must not issue overlapping fetch during onDeviceRevoked");

    // Repro B: second confirmRemoveDevice("dev_b") during pending onDeviceRevoked is safely rejected
    const concurrentRevokeB = await panel.confirmRemoveDevice("dev_b");
    assert.equal(concurrentRevokeB, false, "second revocation must not start while onDeviceRevoked is pending");
    assert.equal(revokeCalls, 1);

    resolveOnDeviceRevoked();
    assert.equal(await revokeAPromise, true);
    assert.equal(listCalls, 2);
    assert.equal(
      panel.getDevices().find((d) => d.device_id === "dev_a")?.status,
      "revoked",
    );

    // Fix 7: stale invisible confirmingDeviceId cleared when refresh updates device to revoked
    panel.requestRemoveConfirmation("dev_b");
    assert.equal(panel.isConfirmingRemoval(), true);
    listQueue.push(() =>
      Promise.resolve({
        current_device_id: "dev_cur",
        devices: activeDevices().map((d) =>
          d.device_id === "dev_b" ? { ...d, status: "revoked", revoked_at: "2026-12-13T12:05:00Z" } : d,
        ),
      }),
    );
    await panel.refresh();
    assert.equal(panel.isConfirmingRemoval(), false, "confirmingDeviceId must clear when device is no longer active");
    assert.equal(panel.cancelConfirmation(), false);
    assert.equal(
      findAll(panel.renderPanel(), (n) => n.getAttribute("data-devices-confirm") !== null).length,
      0,
    );

    // Fix 8: soft refresh loadError cleared on teardown(preserveAffectedWorkspaces: true) and activate() re-fetches live state
    listQueue.push(() => Promise.reject({ code: "transport_error", message: "offline" }));
    await panel.refresh();
    assert.equal(
      findAll(panel.renderPanel(), (n) => n.getAttribute("data-devices-load-error") === "true").length,
      1,
    );
    panel.teardown("settings_closed", { preserveAffectedWorkspaces: true });
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), ["ws_1"], "affected workspaces must be preserved");
    assert.equal(
      findAll(panel.renderPanel(), (n) => n.getAttribute("data-devices-load-error") === "true").length,
      0,
      "teardown must clear stale loadError",
    );

    const callsBeforeReopen = listCalls;
    await panel.activate();
    assert.equal(listCalls, callsBeforeReopen + 1, "re-opening Settings -> Devices must re-fetch live state");
    assert.equal(
      findAll(panel.renderPanel(), (n) => n.getAttribute("data-devices-load-error") === "true").length,
      0,
    );

    // loadGeneration supersedes stale out-of-order fetch across teardown+activate
    let resolveStaleFetch;
    listQueue.push(
      () =>
        new Promise((resolve) => {
          resolveStaleFetch = resolve;
        }),
    );
    const staleRefresh = panel.refresh();
    panel.teardown("settings_closed", { preserveAffectedWorkspaces: true });
    listQueue.push(() =>
      Promise.resolve({
        current_device_id: "dev_cur",
        devices: activeDevices().map((d) =>
          d.device_id === "dev_a" ? { ...d, status: "revoked", revoked_at: "2026-12-13T12:00:00Z" } : d,
        ),
      }),
    );
    await panel.activate();
    resolveStaleFetch({
      current_device_id: "dev_cur",
      devices: activeDevices(), // stale: dev_a still active
    });
    await staleRefresh;
    assert.equal(
      panel.getDevices().find((d) => d.device_id === "dev_a")?.status,
      "revoked",
      "stale out-of-order fetch must not overwrite newer device list",
    );
  } finally {
    restoreDoc();
  }
});

test("[#183 Iter2 Fix6] Mid-JIT display-protection block & session change inside actionFn abort before calling rotateWorkspaceWkek / revokeAccountDevice", async () => {
  const restoreDoc = installMockDocument();
  try {
    // WorkspaceKeyRefreshModalController: display protection blocked mid-JIT
    {
      let displayBlocked = false;
      let rotateCalls = 0;
      const toasts = [];
      const modal = new WorkspaceKeyRefreshModalController({
        rotateWorkspaceWkek: async () => {
          rotateCalls += 1;
          throw new Error("must not be called");
        },
        runWithJitAuth: async (_opts, actionFn) => {
          displayBlocked = true;
          return actionFn();
        },
        getDeviceId: () => "dev_1",
        getExpectedSessionId: () => "sess_1",
        isDisplayProtectionBlocked: () => displayBlocked,
        onStateChanged: () => {},
        onToast: (msg, tone) => toasts.push({ msg, tone }),
      });
      modal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
      assert.equal(await modal.submitRefresh(), false);
      assert.equal(rotateCalls, 0);
      assert.equal(modal.isOpen(), false);
      assert.equal(toasts.length, 0);
    }

    // WorkspaceKeyRefreshModalController: session changed mid-JIT
    {
      let sessionId = "sess_1";
      let rotateCalls = 0;
      let sessionEndedCalls = 0;
      const modal = new WorkspaceKeyRefreshModalController({
        rotateWorkspaceWkek: async () => {
          rotateCalls += 1;
          throw new Error("must not be called");
        },
        runWithJitAuth: async (_opts, actionFn) => {
          sessionId = "sess_2";
          return actionFn();
        },
        getDeviceId: () => "dev_1",
        getExpectedSessionId: () => sessionId,
        onStateChanged: () => {},
        onToast: () => {},
        onSessionEnded: () => {
          sessionEndedCalls += 1;
        },
      });
      modal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
      assert.equal(await modal.submitRefresh(), false);
      assert.equal(rotateCalls, 0);
      assert.equal(modal.isOpen(), false);
      assert.equal(sessionEndedCalls, 1);
    }

    // DevicesSettingsPanelController: display protection blocked mid-JIT
    {
      let displayBlocked = false;
      let revokeCalls = 0;
      let stateChanges = 0;
      const panel = new DevicesSettingsPanelController({
        listAccountDevices: async () => ({
          current_device_id: "dev_cur",
          devices: [],
        }),
        revokeAccountDevice: async () => {
          revokeCalls += 1;
          throw new Error("must not be called");
        },
        runWithJitAuth: async (_opts, actionFn) => {
          displayBlocked = true;
          return actionFn();
        },
        getSession: () => createHealthyHealthInputs().session,
        getDeviceId: () => "dev_cur",
        getExpectedSessionId: () => "sess_183",
        isDisplayProtectionBlocked: () => displayBlocked,
        resolveWorkspaceLabel: (id) => id,
        onStateChanged: () => {
          stateChanges += 1;
        },
        onToast: () => {},
        onSelfDeviceRevoked: () => {},
        onRefreshAffectedWorkspaces: () => {},
      });
      await panel.activate();
      const beforeChanges = stateChanges;
      assert.equal(await panel.confirmRemoveDevice("dev_old"), false);
      assert.equal(revokeCalls, 0);
      assert.equal(panel.getDevices(), null);
      assert.ok(stateChanges > beforeChanges);
    }

    // DevicesSettingsPanelController: session changed mid-JIT
    {
      let sessionId = "sess_183";
      let revokeCalls = 0;
      let sessionEndedCalls = 0;
      const panel = new DevicesSettingsPanelController({
        listAccountDevices: async () => ({
          current_device_id: "dev_cur",
          devices: [],
        }),
        revokeAccountDevice: async () => {
          revokeCalls += 1;
          throw new Error("must not be called");
        },
        runWithJitAuth: async (_opts, actionFn) => {
          sessionId = "sess_other";
          return actionFn();
        },
        getSession: () => createHealthyHealthInputs().session,
        getDeviceId: () => "dev_cur",
        getExpectedSessionId: () => sessionId,
        resolveWorkspaceLabel: (id) => id,
        onStateChanged: () => {},
        onToast: () => {},
        onSelfDeviceRevoked: () => {},
        onRefreshAffectedWorkspaces: () => {},
        onSessionEnded: () => {
          sessionEndedCalls += 1;
        },
      });
      await panel.activate();
      assert.equal(await panel.confirmRemoveDevice("dev_old"), false);
      assert.equal(revokeCalls, 0);
      assert.equal(panel.getDevices(), null);
      assert.equal(sessionEndedCalls, 1);
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 Iter2 Fix9] WorkspaceKeyRefreshModalController calls stopPropagation on Escape and preserves strictCheckbox focus on toggle", async () => {
  const restoreDoc = installMockDocument();
  try {
    let lastDom = null;
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_1",
      getExpectedSessionId: () => "sess_1",
      onStateChanged: () => {
        lastDom = modal.renderModal();
      },
      onToast: () => {},
    });

    modal.open({ workspaceId: "ws_1", workspaceDisplayName: "Eng" });
    await flushMicrotasks();

    // Toggling strictCheckbox restores focus to the re-rendered strictCheckbox
    const initialCheckbox = findAll(
      lastDom,
      (n) => n.getAttribute("data-key-refresh-require-pq") === "true",
    )[0];
    initialCheckbox.checked = true;
    initialCheckbox.dispatch("change");
    const rerenderedCheckbox = findAll(
      lastDom,
      (n) => n.getAttribute("data-key-refresh-require-pq") === "true",
    )[0];
    assert.notEqual(rerenderedCheckbox, initialCheckbox);
    await flushMicrotasks();
    assert.equal(
      document.activeElement,
      rerenderedCheckbox,
      "strictCheckbox must retain keyboard focus across re-render",
    );

    // Escape calls both preventDefault() and stopPropagation()
    const dialog = findAll(lastDom, (n) => n.getAttribute("role") === "dialog")[0];
    const escResult = dialog.dispatch("keydown", { key: "Escape" });
    assert.equal(escResult.prevented, true);
    assert.equal(escResult.stopped, true);
    assert.equal(modal.isOpen(), false);
  } finally {
    restoreDoc();
  }
});

// ============================================================================
// 8. Tier 5 Adversarial Hardening & Regression Tests
// ============================================================================

test("[#183 T5] stripComments normalizes Windows CRLF line endings so multi-line source checks pass on windows-latest", () => {
  const rawMain = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  const crlfMain = rawMain.replace(/\r?\n/g, "\r\n");
  assert.ok(crlfMain.includes("\r\n"), "synthetic CRLF input must contain CRLF");
  const stripped = stripComments(crlfMain);
  assert.equal(stripped.includes("\r\n"), false, "stripComments must normalize CRLF to LF");
  assert.equal(
    stripped.includes(
      'state.settingsModalOpen &&\n    state.activeSettingsTab === "devices" &&\n    tab !== "devices"',
    ),
    true,
    "multi-line main.ts check must match after CRLF normalization",
  );
});

test("[#183 T5] main.ts clears workspace-scoped stale error banner in clearLocalActiveSessionState and handleWorkspacePurge", () => {
  const mainSrc = stripComments(
    fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8"),
  );

  assert.ok(
    mainSrc.includes("function clearWorkspaceScopedStaleErrorBanner("),
    "main.ts must define clearWorkspaceScopedStaleErrorBanner",
  );

  const clearStart = mainSrc.indexOf("function clearLocalActiveSessionState(");
  const purgeStart = mainSrc.indexOf("async function handleWorkspacePurge(");
  assert.ok(clearStart > 0 && purgeStart > clearStart);
  const clearBody = mainSrc.slice(clearStart, purgeStart);
  assert.ok(
    clearBody.includes("clearWorkspaceScopedStaleErrorBanner();"),
    "clearLocalActiveSessionState must invoke clearWorkspaceScopedStaleErrorBanner()",
  );

  const nextFnIdx = mainSrc.indexOf("\nfunction ", purgeStart + 1);
  const nextAsyncFnIdx = mainSrc.indexOf("\nasync function ", purgeStart + 1);
  const purgeEnd = Math.min(
    nextFnIdx > 0 ? nextFnIdx : mainSrc.length,
    nextAsyncFnIdx > 0 ? nextAsyncFnIdx : mainSrc.length,
  );
  const purgeBody = mainSrc.slice(purgeStart, purgeEnd);
  assert.ok(
    purgeBody.includes("clearWorkspaceScopedStaleErrorBanner();"),
    "handleWorkspacePurge full-purge branch must invoke clearWorkspaceScopedStaleErrorBanner()",
  );
  assert.ok(
    purgeBody.includes("clearWorkspaceScopedStaleErrorBanner(preserveWorkspaceId);"),
    "handleWorkspacePurge foreign-workspace branch must invoke clearWorkspaceScopedStaleErrorBanner(preserveWorkspaceId)",
  );
});

test("[#183 T5] Error formatters handle non-coercible JS primitives, throwing toString, whitespace-message DTOs, and JSON-wrapped Errors safely across all auth & modal contexts", () => {
  const throwingToString = {
    toString() {
      throw new Error("boom");
    },
  };
  const nullProto = Object.create(null);
  const fnVal = () => "fn";
  const adversarialPrimitives = [
    Symbol("secret_sym"),
    nullProto,
    throwingToString,
    42n,
    fnVal,
    null,
    undefined,
    "",
    "   \t\n  ",
  ];
  const whitespaceCustomDto = { code: "CUSTOM_ERR", message: "   " };
  const jsonWrappedStaleErr = new Error(
    JSON.stringify({ code: "WKEK_EPOCH_STALE" }),
  );
  const authContexts = ["login", "totp", "vault", "refresh"];

  const assertCleanMessage = (msg, label) => {
    assert.equal(typeof msg, "string", `${label} must return string`);
    assert.ok(msg.trim().length > 0, `${label} must return non-empty string`);
    assert.equal(msg.includes("[object Object]"), false, `${label} leaked [object Object]: ${msg}`);
    assert.equal(msg.includes("Symbol("), false, `${label} leaked Symbol(): ${msg}`);
    assert.equal(msg.includes("secret_sym"), false, `${label} leaked symbol description: ${msg}`);
    assert.equal(msg.includes("[CUSTOM_ERR]"), false, `${label} leaked empty custom code prefix: ${msg}`);
    assert.equal(FORBIDDEN_JARGON_RE.test(msg), false, `${label} leaked crypto jargon: ${msg}`);
  };

  for (const input of adversarialPrimitives) {
    assert.equal(parseIpcError(input), null);
    const ipcMsg = formatIpcError(input);
    assert.equal(ipcMsg, UNEXPECTED_IPC_ERROR_MESSAGE);
    assertCleanMessage(ipcMsg, "formatIpcError(primitive)");

    for (const ctx of authContexts) {
      assertCleanMessage(
        formatFriendlyAuthError(input, ctx),
        `formatFriendlyAuthError(primitive, ${ctx})`,
      );
    }
    assertCleanMessage(
      formatFriendlyKeyRefreshError(input),
      "formatFriendlyKeyRefreshError(primitive)",
    );
    for (const action of ["list", "revoke"]) {
      assertCleanMessage(
        formatFriendlyDeviceError(input, action),
        `formatFriendlyDeviceError(primitive, ${action})`,
      );
    }
    for (const action of ["list", "share", "revoke"]) {
      assertCleanMessage(
        formatFriendlyShareError(input, action),
        `formatFriendlyShareError(primitive, ${action})`,
      );
    }
    for (const kind of ["file", "folder"]) {
      assertCleanMessage(
        formatFriendlyMoveError(input, kind),
        `formatFriendlyMoveError(primitive, ${kind})`,
      );
    }
  }

  // Whitespace-only message with custom code must never emit "[CUSTOM_ERR] "
  assert.equal(formatIpcError(whitespaceCustomDto), UNEXPECTED_IPC_ERROR_MESSAGE);
  for (const ctx of authContexts) {
    assertCleanMessage(
      formatFriendlyAuthError(whitespaceCustomDto, ctx),
      `formatFriendlyAuthError(whitespaceCustomDto, ${ctx})`,
    );
  }
  assertCleanMessage(
    formatFriendlyKeyRefreshError(whitespaceCustomDto),
    "formatFriendlyKeyRefreshError(whitespaceCustomDto)",
  );
  assertCleanMessage(
    formatFriendlyDeviceError(whitespaceCustomDto, "list"),
    "formatFriendlyDeviceError(whitespaceCustomDto, list)",
  );
  assertCleanMessage(
    formatFriendlyDeviceError(whitespaceCustomDto, "revoke"),
    "formatFriendlyDeviceError(whitespaceCustomDto, revoke)",
  );
  assertCleanMessage(
    formatFriendlyShareError(whitespaceCustomDto, "share"),
    "formatFriendlyShareError(whitespaceCustomDto, share)",
  );
  assertCleanMessage(
    formatFriendlyMoveError(whitespaceCustomDto, "file"),
    "formatFriendlyMoveError(whitespaceCustomDto, file)",
  );

  // JSON-wrapped Error({ code: "WKEK_EPOCH_STALE" }) must resolve to WORKSPACE_KEYS_STALE_ERROR_MESSAGE
  assert.equal(parseIpcError(jsonWrappedStaleErr)?.code, "WKEK_EPOCH_STALE");
  assert.equal(formatIpcError(jsonWrappedStaleErr), WORKSPACE_KEYS_STALE_ERROR_MESSAGE);
  for (const ctx of ["login", "totp", "vault"]) {
    assert.equal(
      formatFriendlyAuthError(jsonWrappedStaleErr, ctx),
      WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    );
  }
  assertCleanMessage(
    formatFriendlyAuthError(jsonWrappedStaleErr, "refresh"),
    "formatFriendlyAuthError(jsonWrappedStaleErr, refresh)",
  );
  assert.equal(
    formatFriendlyKeyRefreshError(jsonWrappedStaleErr),
    WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  );
  assert.equal(
    formatFriendlyShareError(jsonWrappedStaleErr, "share"),
    WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  );
  assert.equal(
    formatFriendlyMoveError(jsonWrappedStaleErr, "file"),
    WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  );
  assertCleanMessage(
    formatFriendlyDeviceError(jsonWrappedStaleErr, "revoke"),
    "formatFriendlyDeviceError(jsonWrappedStaleErr, revoke)",
  );
});

// ============================================================================
// 8. Round-1 PR #198 Review Regression Tests (B-1, H-4, H-5, M-6, M-7, M-8, M-9)
// ============================================================================

test("[#183 Round-1 M-6 & M-8 & M-9] DevicesSettingsPanelController distinguishes isRevoking() from loading, isolates onDeviceRevoked failures, and shows display-protection-paused copy", async () => {
  const restoreDoc = installMockDocument();
  try {
    let resolveList;
    let resolveRevoke;
    let listCalls = 0;
    const toasts = [];
    let blocked = true;

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => {
        listCalls += 1;
        if (listCalls === 1) {
          return new Promise((resolve) => {
            resolveList = resolve;
          });
        }
        return {
          current_device_id: "dev_cur",
          devices: [
            {
              device_id: "dev_cur",
              label: "This Laptop",
              algorithm: "pq",
              is_post_quantum: true,
              status: "active",
              is_current_device: true,
              enrolled_at: "2026-10-01T00:00:00Z",
              revoked_at: null,
            },
          ],
        };
      },
      revokeAccountDevice: async (req) =>
        new Promise((resolve) => {
          resolveRevoke = () =>
            resolve({
              device_id: req.device_id,
              status: "revoked",
              revoked_at: "2026-12-13T12:00:00Z",
              revoked_envelopes: 2,
              affected_stale_workspace_ids: ["ws_1"],
              revoked_current_device: false,
            });
        }),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => createHealthyHealthInputs().session,
      getDeviceId: () => "dev_cur",
      getExpectedSessionId: () => "sess_183",
      isDisplayProtectionBlocked: () => blocked,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: (msg, tone) => toasts.push({ msg, tone }),
      onSelfDeviceRevoked: () => {},
      onDeviceRevoked: async () => {
        throw new Error("secondary workspace tree refresh failed");
      },
      onRefreshAffectedWorkspaces: () => {},
    });

    // M-9: While display protection is blocked and devices === null, show paused copy instead of sign-in copy.
    const blockedDom = panel.renderPanel();
    const blockedText = collectText(blockedDom);
    assert.ok(
      blockedText.includes("screen capture protection is unavailable"),
      `expected display-protection-paused copy, got: ${blockedText}`,
    );
    assert.equal(
      blockedText.includes("Sign in to view and manage enrolled devices."),
      false,
      "must not show Sign in copy when authenticated user is blocked by display protection",
    );

    blocked = false;

    // M-6: Slow listAccountDevices sets isBusy() === true, isRevoking() === false.
    const loadPromise = panel.activate();
    assert.equal(panel.isBusy(), true);
    assert.equal(panel.isRevoking(), false, "read-only list load must not report isRevoking()");
    resolveList({
      current_device_id: "dev_cur",
      devices: [
        {
          device_id: "dev_cur",
          label: "This Laptop",
          algorithm: "pq",
          is_post_quantum: true,
          status: "active",
          is_current_device: true,
          enrolled_at: "2026-10-01T00:00:00Z",
          revoked_at: null,
        },
        {
          device_id: "dev_old",
          label: "Old Laptop",
          algorithm: "legacy",
          is_post_quantum: false,
          status: "active",
          is_current_device: false,
          enrolled_at: "2026-09-01T00:00:00Z",
          revoked_at: null,
        },
      ],
    });
    await loadPromise;
    assert.equal(panel.isBusy(), false);
    assert.equal(panel.isRevoking(), false);

    // M-6 + M-8: During revocation, isRevoking() === true; throwing in onDeviceRevoked does NOT
    // overwrite success or skip reloading the device list.
    const revokePromise = panel.confirmRemoveDevice("dev_old");
    assert.equal(panel.isBusy(), true);
    assert.equal(panel.isRevoking(), true);
    resolveRevoke();
    const removed = await revokePromise;
    assert.equal(removed, true, "committed revocation must still return true when onDeviceRevoked throws");
    assert.equal(panel.isRevoking(), false);
    assert.equal(listCalls, 2, "must still call listAccountDevices after onDeviceRevoked failure");
    assert.equal(toasts.length, 1);
    const postDom = panel.renderPanel();
    assert.equal(
      findAll(postDom, (n) => n.getAttribute("data-devices-error") === "true").length,
      0,
      "secondary onDeviceRevoked failure must not render a device-removal error banner",
    );
  } finally {
    restoreDoc();
  }
});

test("[#183 Round-1 H-5 & M-7] EditorSaveControlsController and LokEditorController support inline stale-key CTA and clearStaleKeyError()", async () => {
  const restoreDoc = installMockDocument();
  try {
    // 1. EditorSaveControlsController.clearStaleKeyError() clears stale-key error but preserves unrelated errors.
    const saveCtrl = new EditorSaveControlsController();
    const buffer = {
      document_session_id: "doc_m7",
      workspace_id: "ws_m7",
      resource_id: "res_m7",
      original_filename: "Spec.txt",
      virtual_path: "/Spec.txt",
      editor_kind: "text",
      dirty: true,
      content: "hello",
      document_version: 1,
      plaintext_bytes: 5,
      plaintext_sha256: "abc",
      modified_at: "2026-12-13T12:00:00Z",
    };
    let renderCalls = 0;
    const baseCallbacks = {
      onRender: () => {
        renderCalls += 1;
      },
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {},
      ipc: {
        editorIoSaveDocument: async () => {
          throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
        },
        editorIoCloseDocument: async () => {
          throw new Error("unused");
        },
      },
    };
    await saveCtrl.executeSave("doc_m7", undefined, false, baseCallbacks);
    let bar = saveCtrl.renderBar(buffer, false, baseCallbacks);
    assert.equal(
      findAll(bar, (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys").length,
      1,
    );
    const beforeClear = renderCalls;
    saveCtrl.clearStaleKeyError(() => {
      renderCalls += 1;
    });
    assert.equal(renderCalls, beforeClear + 1);
    bar = saveCtrl.renderBar(buffer, false, baseCallbacks);
    assert.equal(
      findAll(bar, (n) => n.getAttribute("data-editor-save-error") === "true").length,
      0,
      "clearStaleKeyError must clear stale-key error banner",
    );

    // Non-stale error must NOT be cleared by clearStaleKeyError()
    const netCallbacks = {
      ...baseCallbacks,
      ipc: {
        ...baseCallbacks.ipc,
        editorIoSaveDocument: async () => {
          throw { code: "transport_error", message: "offline" };
        },
      },
    };
    await saveCtrl.executeSave("doc_m7", undefined, false, netCallbacks);
    saveCtrl.clearStaleKeyError();
    bar = saveCtrl.renderBar(buffer, false, netCallbacks);
    assert.equal(
      findAll(bar, (n) => n.getAttribute("data-editor-save-error") === "true").length,
      1,
      "clearStaleKeyError must leave non-stale save errors untouched",
    );

    // 2. LokEditorController inline stale-key banner (H-5) + clearStaleKeyError (M-7)
    for (const canRotate of [true, false]) {
      const staleCallbacks = [];
      const refreshClicks = [];
      const lok = new LokEditorController({
        canRefreshWorkspaceKeys: () => canRotate,
        onRefreshWorkspaceKeys: (wsId) => refreshClicks.push(wsId),
        onWorkspaceKeysStaleError: (wsId) => staleCallbacks.push(wsId),
        ipc: {
          lokSaveDocument: async () => {
            throw { code: "WKEK_EPOCH_STALE", message: "stale", status: 409 };
          },
          lokCloseDocument: async () => ({
            document_session_id: "doc_lok",
            editor_session_closed: true,
            io_channel_closed: true,
            document_session_closed: true,
            purged_targets: 1,
            remaining_io_channels: 0,
          }),
          lokRenderTile: async () => ({ width: 1, height: 1, rgba: new Uint8ClampedArray(4) }),
          lokRenderPartPreview: async () => ({ width: 1, height: 1, rgba: new Uint8ClampedArray(4) }),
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
      // Mount active document state directly through openOpenedDocument with verified watermark
      const opened = await lok.openOpenedDocument(
        {
          document: {
            document_session_id: "doc_lok",
            workspace_id: "ws_lok",
            resource_id: "res_lok",
            opaque_blob_id: "blob_lok",
            key_version: 1,
            cipher_suite: "aes256gcm",
            claim_id: "claim_1",
            server_key_id: "kid_1",
            access_mode: "editable",
            watermark_required: false,
            original_filename: "Budget.docx",
            virtual_path: "/Budget.docx",
            mime_hint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            document_version: 1,
            plaintext_bytes: 100,
            plaintext_sha256: "abc",
            created_at: "2026-12-13T12:00:00Z",
            modified_at: "2026-12-13T12:00:00Z",
            opened_at: "2026-12-13T12:00:00Z",
            claim_expires_at: "2026-12-13T13:00:00Z",
          },
          format: "docx",
          metadata: {
            doc_type: "text",
            width_twips: 12000,
            height_twips: 15000,
            parts: [{ index: 0, name: "Page 1" }],
            active_part: 0,
          },
          watermark_spec: {
            document_session_id: "doc_lok",
            watermark_required: false,
            server_verified: true,
            server_time_utc_ms: Date.parse("2026-12-13T12:05:00Z"),
            claim_expires_at: "2026-12-13T13:00:00Z",
            lines: ["alice"],
          },
          initial_events: [],
        },
        "sess_lok",
      );
      assert.equal(opened, true);
      const saved = await lok.saveDocumentAsync(false);
      assert.equal(saved, false);
      assert.deepEqual(staleCallbacks, ["ws_lok"]);

      const card = lok.getElement();
      const banner = findAll(card, (n) => n.getAttribute("data-lok-stale-key-banner") === "true")[0];
      assert.ok(banner);
      assert.equal(banner.classList.contains("lok-hidden"), false, "inline LOK stale banner must be visible");
      assert.ok(collectText(banner).includes(WORKSPACE_KEYS_STALE_ERROR_MESSAGE));

      const ctaBtns = findAll(banner, (n) => n.getAttribute("data-lok-action") === "refresh-workspace-keys");
      if (canRotate) {
        assert.equal(ctaBtns.length, 1, "Owner/Admin must see inline LOK Refresh Workspace Keys button");
        ctaBtns[0].dispatch("click");
        assert.deepEqual(refreshClicks, ["ws_lok"]);
      } else {
        assert.equal(ctaBtns.length, 0, "Non-admin must not see inline LOK Refresh Workspace Keys button");
      }

      lok.clearStaleKeyError();
      assert.equal(banner.classList.contains("lok-hidden"), true, "clearStaleKeyError must hide LOK stale banner");
      lok.purgeLocalOnly("test_cleanup");
    }
  } finally {
    restoreDoc();
  }
});

test("[#183 Round-1 B-1 & H-4 & M-6 & M-7 & M-9] Static wiring verification across editorViewport.ts, markdownWiki.ts, and main.ts", () => {
  const mainSrc = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8"));
  const editorViewportSrc = stripComments(
    fs.readFileSync(path.join(UI_SRC_DIR, "editorViewport.ts"), "utf8"),
  );
  const wikiSrc = stripComments(
    fs.readFileSync(path.join(UI_SRC_DIR, "markdownWiki.ts"), "utf8"),
  );

  // B-1 semantic trap 1: editorViewport.renderSaveControlsIntoHost forwards canRefreshWorkspaceKeys & onRefreshWorkspaceKeys
  const renderHostIdx = editorViewportSrc.indexOf("private renderSaveControlsIntoHost(): void");
  assert.notEqual(renderHostIdx, -1);
  const renderHostBody = editorViewportSrc.slice(renderHostIdx, renderHostIdx + 2400);
  assert.ok(renderHostBody.includes("canRefreshWorkspaceKeys: saveOptions?.canRefreshWorkspaceKeys"));
  assert.ok(renderHostBody.includes("onRefreshWorkspaceKeys: saveOptions?.onRefreshWorkspaceKeys"));

  // B-1 semantic trap 2: modal mutual exclusion with draftConflictModal + openContextualModal closing Settings
  assert.ok(mainSrc.includes("draftConflictModal.close("));
  assert.ok(mainSrc.includes("keyRefreshModal.close("));
  const ctxModalIdx = mainSrc.indexOf("openContextualModal: (cfg) =>");
  assert.notEqual(ctxModalIdx, -1);
  const ctxModalBody = mainSrc.slice(ctxModalIdx, ctxModalIdx + 900);
  assert.ok(ctxModalBody.includes("devicesSettingsPanel.teardown("));
  assert.ok(ctxModalBody.includes("state.settingsModalOpen = false"));

  // H-4: main.ts handleRefreshSession & runAction trigger refreshSnapshot() on isDpopDeviceRevokedError
  assert.ok(mainSrc.includes("isDpopDeviceRevokedError(err)"));
  assert.ok(mainSrc.includes("DPOP_DEVICE_REVOKED_ERROR_MESSAGE"));

  // M-6: main.ts must NOT use devicesSettingsPanel.isBusy() anywhere (must use isRevoking())
  assert.equal(
    mainSrc.includes("devicesSettingsPanel.isBusy()"),
    false,
    "main.ts must gate Settings close/tab/Sign Out/Escape on devicesSettingsPanel.isRevoking(), not isBusy()",
  );
  assert.ok(mainSrc.includes("devicesSettingsPanel.isRevoking()"));

  // M-7: main.ts onRefreshCompleted clears stale-key banners on open tabs
  assert.ok(mainSrc.includes("entry.controller.clearStaleKeyError()"));

  // M-9: markdownWiki.ts handles WKEK_EPOCH_STALE on page creation with inline banner + clearStaleKeyError
  assert.ok(wikiSrc.includes("isWorkspaceKeysStaleError(err)"));
  assert.ok(wikiSrc.includes("showInlineStaleKeyBanner()"));
  assert.ok(wikiSrc.includes("public clearStaleKeyError(): void"));
});


