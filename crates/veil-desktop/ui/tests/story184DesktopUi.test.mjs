import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DevicesSettingsPanelController,
  formatFriendlyDeviceError,
  isDevicePendingApproval,
  sortAccountDevices,
} from "../src/devicesSettingsPanel.ts";
import {
  approvePairedDevice,
  extractStaleRevokedSignerWarning,
  formatFriendlyAuthError,
  formatIpcError,
  formatStory3SecurityError,
  isDevicePairingSasMismatchError,
  isForbiddenError,
  isIdentityVerificationError,
  isSessionEndedError,
  isSessionRefreshAuthError,
  isStaleRevokedSignerConfirmationRequiredError,
  isStory3SecurityError,
  isWorkspaceIntegrityError,
  parseIpcError,
  rotateWorkspaceWkek,
  STORY3_SECURITY_ERROR_MESSAGES,
} from "../src/ipc.ts";
import { JitAuthCancelledError, JitAuthCoordinator } from "../src/jitAuth.ts";
import { formatFriendlyMoveError } from "../src/moveModal.ts";
import { formatFriendlyShareError } from "../src/shareModal.ts";
import {
  buildVerificationIntegrityAlert,
  evaluateProtectionHealth,
} from "../src/workspaceHubModel.ts";
import {
  formatFriendlyKeyRefreshError,
  WorkspaceKeyRefreshModalController,
} from "../src/workspaceKeyRefreshModal.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");
const UI_PKG_PATH = path.resolve(__dirname, "../package.json");

const FORBIDDEN_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i;

const EXTENDED_USER_COPY_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|Ed25519|RSK_u|RPK_u|DSK_d|DPK_d|opaque blob|ciphertext|manifest|roster|commitment|epoch)\b/i;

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
    const classes = new Set();
    this.classList = {
      add: (...names) => {
        for (const name of names) {
          classes.add(name);
        }
      },
      remove: (...names) => {
        for (const name of names) {
          classes.delete(name);
        }
      },
      contains: (name) => classes.has(name),
    };
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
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

  dispatchEvent(type, event = {}) {
    const handlers = this.listeners.get(type) ?? [];
    const payload = {
      type,
      target: this,
      preventDefault() {},
      stopPropagation() {},
      ...event,
    };
    for (const fn of handlers) {
      fn(payload);
    }
  }

  focus() {
    this.focused = true;
    if (globalThis.document) {
      globalThis.document.activeElement = this;
    }
  }
}

function installMockDocument() {
  const prevDocument = globalThis.document;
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
    if (prevDocument === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDocument;
    }
  };
}

function installMockTauri(invokeImpl) {
  const prevWindow = globalThis.window;
  const calls = [];
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke: async (cmd, args) => {
        calls.push({ cmd, args });
        return invokeImpl(cmd, args);
      },
    },
  };
  return {
    calls,
    restore() {
      if (prevWindow === undefined) {
        delete globalThis.window;
      } else {
        globalThis.window = prevWindow;
      }
    },
  };
}

function findNodes(root, predicate) {
  const results = [];
  const walk = (node) => {
    if (!node) return;
    if (predicate(node)) {
      results.push(node);
    }
    for (const child of node.children ?? []) {
      walk(child);
    }
  };
  walk(root);
  return results;
}

function collectText(root) {
  const parts = [];
  const walk = (node) => {
    if (!node) return;
    if (typeof node.textContent === "string" && node.textContent.trim()) {
      parts.push(node.textContent.trim());
    }
    for (const child of node.children ?? []) {
      walk(child);
    }
  };
  walk(root);
  return parts.join(" ");
}

function makeAuthenticatedSession(overrides = {}) {
  return {
    status: "authenticated",
    session_id: "11111111-2222-4333-8444-555555555555",
    user_id: "usr_alice",
    email: "alice@example.com",
    role: "member",
    active_device_id: "dev_alice_1",
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    access_expires_at: "2026-12-15T00:00:00Z",
    refresh_expires_at: "2026-12-20T00:00:00Z",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeHealthyProtectionInputs(overrides = {}) {
  return {
    session: makeAuthenticatedSession(),
    status: {
      desktop_version: "0.1.0",
      core_version: "0.1.0",
      envelope_format_version: 2,
      cipher_suites: ["aes-256-gcm"],
      key_wrap_algorithms: ["x25519-mlkem768"],
      server_url: "https://veil.example.com",
      nextcloud_url: "https://cloud.example.com",
      storage_configured: true,
      sync_root_configured: true,
      platform: "linux",
      csp_enforced: true,
      open_document_sessions: 0,
    },
    displayProtection: {
      sensitive_documents_allowed: true,
      enforcement: "strict",
      mode: "os_native",
      windows: [],
    },
    securityPosture: {
      sandbox_compliant: true,
      sandbox_mode: "strict",
      capabilities: {
        network_isolation: true,
        filesystem_isolation: true,
        pid_isolation: true,
        memory_limit: true,
        cpu_quota: true,
        syscall_filtering: true,
        hardware_key_isolation: true,
        anonymous_memory_pipe: true,
      },
      hardware_attestation: {
        posture: "linux_kernel_hardened",
        verified: true,
        detail: "verified",
      },
      degraded: false,
      warnings: [],
    },
    syncSnapshot: {
      state: "synced",
      pending_changes: 0,
      conflict_count: 0,
    },
    nowMs: 1_797_169_800_000,
    activeTree: null,
    ...overrides,
  };
}

const ALL_STORY3_CODES = [
  "WORKSPACE_AUTHORITY_INVALID",
  "WKEK_COMMITMENT_INVALID",
  "IDENTITY_KEY_MISMATCH",
  "DEVICE_ROSTER_UNVERIFIED",
  "DEVICE_ROSTER_ROLLBACK",
  "DEVICE_ROSTER_EQUIVOCATION",
  "SIGNED_AUTHORITY_REQUIRED",
  "PQ_HYBRID_KEM_REQUIRED",
  "DEVICE_PAIRING_SAS_MISMATCH",
  "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
];

// ---------------------------------------------------------------------------
// 1. ipc.ts Story 3 DTOs, Invoke Wrappers & Structured Error Parsing
// ---------------------------------------------------------------------------

test("1. approvePairedDevice and rotateWorkspaceWkek forward exact IPC payloads and parseIpcError extracts warning", async () => {
  const tauri = installMockTauri(async (cmd, args) => {
    if (cmd === "approve_paired_device") {
      return {
        device_id: args.request.device_id,
        status: "active",
        root_generation: 1,
        roster_seq: 2,
        roster_hash_hex: "ab".repeat(32),
        activated_device_ids: [args.request.device_id],
        pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        granted_workspace_ids: [],
      };
    }
    if (cmd === "rotate_workspace_wkek") {
      return {
        workspace_id: args.request.workspace_id,
        previous_wk_version: 2,
        new_wk_version: 3,
        wrapped_device_count: 2,
        recipient_user_count: 1,
        all_pq_hybrid: true,
        wkek_stale: false,
      };
    }
    throw new Error(`unexpected cmd ${cmd}`);
  });
  try {
    const approveResp = await approvePairedDevice({
      device_id: "dev_alice_2",
      expected_sas_digest: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
      root_passphrase: "ephemeral-root-pass",
      expected_session_id: "11111111-2222-4333-8444-555555555555",
    });
    assert.equal(approveResp.status, "active");
    assert.equal(approveResp.roster_seq, 2);
    assert.equal(tauri.calls[0].cmd, "approve_paired_device");
    assert.deepEqual(tauri.calls[0].args, {
      request: {
        device_id: "dev_alice_2",
        expected_sas_digest: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        root_passphrase: "ephemeral-root-pass",
        expected_session_id: "11111111-2222-4333-8444-555555555555",
      },
    });

    await rotateWorkspaceWkek({
      workspace_id: "ws_1",
      require_pq: true,
      confirm_revoked_signer: true,
      device_id: "dev_alice_1",
      expected_session_id: "11111111-2222-4333-8444-555555555555",
    });
    assert.equal(tauri.calls[1].cmd, "rotate_workspace_wkek");
    assert.equal(tauri.calls[1].args.request.confirm_revoked_signer, true);

    const warning = {
      workspace_id: "ws_1",
      wk_version: 2,
      signer_user_id: "usr_bob",
      signer_device_id: "dev_bob_1",
      signer_root_generation: 1,
      signer_roster_seq: 3,
      revoked_at: 1_797_123_456,
    };
    const dto = {
      code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
      message: "raw WKEK message",
      stale_revoked_signer_warning: warning,
    };

    for (const form of [dto, new Error(JSON.stringify(dto)), JSON.stringify(dto)]) {
      const parsed = parseIpcError(form);
      assert.equal(
        parsed?.code,
        "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
      );
      assert.deepEqual(parsed?.stale_revoked_signer_warning, warning);
      assert.equal(isStaleRevokedSignerConfirmationRequiredError(form), true);
      assert.deepEqual(extractStaleRevokedSignerWarning(form), warning);
    }

    // Reject malformed warning payloads safely.
    const malformed = parseIpcError({
      code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
      message: "bad warning",
      stale_revoked_signer_warning: { workspace_id: "", wk_version: -1 },
    });
    assert.equal(malformed?.stale_revoked_signer_warning, undefined);
  } finally {
    tauri.restore();
  }
});

// ---------------------------------------------------------------------------
// 2. All 10 Story 3 Error Codes — Calm Zero-Jargon Copy & Zero-Hijack Audit
// ---------------------------------------------------------------------------

test("2. All 10 Story 3 codes map to calm zero-jargon copy across all formatters and never hijack session/forbidden flows", () => {
  assert.equal(Object.keys(STORY3_SECURITY_ERROR_MESSAGES).length, 10);

  for (const code of ALL_STORY3_CODES) {
    const hostileErr = {
      code,
      status: 403,
      message:
        "WKEK DEK HKDF AEAD X25519 ML-KEM Ed25519 manifest /home/alice/.veil/root.keystore.json",
    };
    const hostile401 = { ...hostileErr, status: 401 };

    assert.equal(isStory3SecurityError(hostileErr), true, code);
    assert.equal(isForbiddenError(hostileErr), false, `${code} must not hijack forbidden`);
    assert.equal(isSessionEndedError(hostile401), false, `${code} must not end session`);
    assert.equal(
      isSessionRefreshAuthError(hostile401),
      false,
      `${code} must not fail session refresh auth`,
    );

    const formattedOutputs = [
      formatStory3SecurityError(hostileErr),
      formatIpcError(hostileErr),
      formatFriendlyAuthError(hostileErr, "vault"),
      formatFriendlyKeyRefreshError(hostileErr),
      formatFriendlyDeviceError(hostileErr, "approve"),
      formatFriendlyDeviceError(hostileErr, "list"),
      formatFriendlyShareError(hostileErr),
      formatFriendlyMoveError(hostileErr, "file"),
    ];
    for (const msg of formattedOutputs) {
      assert.ok(typeof msg === "string" && msg.length > 10, `${code}: non-empty message`);
      assert.equal(FORBIDDEN_JARGON_RE.test(msg), false, `${code} leaked jargon: ${msg}`);
      assert.equal(
        EXTENDED_USER_COPY_JARGON_RE.test(msg),
        false,
        `${code} leaked extended jargon: ${msg}`,
      );
      assert.equal(msg.includes("/home/alice"), false, `${code} leaked local path`);
    }
  }

  assert.equal(
    isDevicePairingSasMismatchError({ code: "DEVICE_PAIRING_SAS_MISMATCH", message: "" }),
    true,
  );
  assert.equal(
    isWorkspaceIntegrityError({ code: "WORKSPACE_AUTHORITY_INVALID", message: "" }),
    true,
  );
  assert.equal(
    isIdentityVerificationError({ code: "IDENTITY_KEY_MISMATCH", message: "" }),
    true,
  );
});

// ---------------------------------------------------------------------------
// 3. workspaceHubModel.ts Integrity & Identity Alert Banners
// ---------------------------------------------------------------------------

test("3. evaluateProtectionHealth surfaces integrity & identity alert banners without jargon", () => {
  const baseline = evaluateProtectionHealth(makeHealthyProtectionInputs());
  assert.equal(baseline.tone, "healthy");
  assert.equal(baseline.alerts.length, 0);

  for (const code of ["WORKSPACE_AUTHORITY_INVALID", "WKEK_COMMITMENT_INVALID"]) {
    const summary = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: code }),
    );
    assert.equal(summary.tone, "danger", code);
    const alert = summary.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(alert, `${code} banner present`);
    assert.equal(alert.severity, "error");
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(alert.message), false);
  }

  for (const code of ["SIGNED_AUTHORITY_REQUIRED", "PQ_HYBRID_KEM_REQUIRED"]) {
    const summary = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: code }),
    );
    assert.equal(summary.tone, "warning", code);
    const alert = summary.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(alert, `${code} banner present`);
    assert.equal(alert.severity, "warning");
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(alert.message), false);
  }

  for (const code of [
    "IDENTITY_KEY_MISMATCH",
    "DEVICE_ROSTER_UNVERIFIED",
    "DEVICE_ROSTER_ROLLBACK",
    "DEVICE_ROSTER_EQUIVOCATION",
  ]) {
    const summary = evaluateProtectionHealth(
      makeHealthyProtectionInputs({
        activeTree: {
          workspace_id: "ws_1",
          display_name: "Alpha",
          manifest_revision: 1,
          manifest_blob_id: "blob_1",
          access_mode: "editable",
          total_files: 0,
          total_folders: 0,
          editable_file_count: 0,
          view_only_file_count: 0,
          conflict_file_count: 0,
          nodes: [],
          entries: [],
          unindexed_blobs: [],
          sync_snapshot: { state: "synced", pending_changes: 0, conflict_count: 0 },
          purged_previous_document_sessions: 0,
          security_alert_code: code,
        },
      }),
    );
    assert.equal(summary.tone, "danger", code);
    const alert = summary.alerts.find((a) => a.id === "identity_verification_alert");
    assert.ok(alert, `${code} identity banner present`);
    assert.equal(alert.severity, "error");
    assert.equal(alert.actionKind, "open_devices_settings");
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(alert.message), false);
  }

  assert.equal(buildVerificationIntegrityAlert(null), null);
  assert.equal(buildVerificationIntegrityAlert("UNKNOWN_CODE"), null);
});

// ---------------------------------------------------------------------------
// 4. JitAuthCoordinator.requestRootPassphrase Security & Scrubbing
// ---------------------------------------------------------------------------

test("4. JitAuthCoordinator.requestRootPassphrase renders single-factor password modal and scrubs synchronously", async () => {
  const restoreDoc = installMockDocument();
  try {
    let renders = 0;
    const jit = new JitAuthCoordinator({
      getSession: () => makeAuthenticatedSession(),
      verifyTotp: async () => makeAuthenticatedSession(),
      unlockVault: async () => makeAuthenticatedSession(),
      onSessionUpdated: () => {},
      onStateChanged: () => {
        renders += 1;
      },
    });

    const promise = jit.requestRootPassphrase("approve this new device");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(jit.getActivePromptKind(), "root_passphrase");
    assert.ok(renders >= 1);

    const modal = jit.renderActiveModal();
    assert.ok(modal);
    const passInputs = findNodes(
      modal,
      (n) => n.tagName === "INPUT" && n.type === "password",
    );
    assert.equal(passInputs.length, 1);
    const passInput = passInputs[0];
    assert.equal(passInput.getAttribute("data-jit-root-passphrase"), "true");

    // Empty submit shows inline error without resolving.
    const form = findNodes(modal, (n) => n.tagName === "FORM")[0];
    form.dispatchEvent("submit");
    assert.equal(jit.isPromptOpen(), true);
    const modalWithErr = jit.renderActiveModal();
    const errNode = findNodes(
      modalWithErr,
      (n) => n.getAttribute("data-jit-error") === "true",
    )[0];
    assert.ok(errNode && errNode.textContent.length > 0);

    // Valid submit synchronously clears input.value BEFORE resolving promise.
    const nextInput = findNodes(
      modalWithErr,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    const nextForm = findNodes(modalWithErr, (n) => n.tagName === "FORM")[0];
    nextInput.value = "top-secret-root-passphrase";
    nextForm.dispatchEvent("submit");
    assert.equal(nextInput.value, "");
    assert.equal(jit.isPromptOpen(), false);
    const resolved = await promise;
    assert.equal(resolved, "top-secret-root-passphrase");

    // Cancel synchronously scrubs input and rejects with JitAuthCancelledError.
    const cancelPromise = jit.requestRootPassphrase("approve another device");
    const modal2 = jit.renderActiveModal();
    const input2 = findNodes(
      modal2,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    input2.value = "abandoned-root-secret";
    jit.cancelActivePrompt("escape");
    assert.equal(input2.value, "");
    assert.equal(jit.isPromptOpen(), false);
    await assert.rejects(cancelPromise, (err) => err instanceof JitAuthCancelledError);
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 5. DevicesSettingsPanelController Pending Approval, Verified Badge & Sorting
// ---------------------------------------------------------------------------

test("5. DevicesSettingsPanelController sorts pending_approval first, renders Verified badge strictly when roster_verified === true", async () => {
  const restoreDoc = installMockDocument();
  try {
    const sampleDevices = [
      {
        device_id: "dev_revoked",
        label: "Old Phone",
        algorithm: "x25519",
        is_post_quantum: false,
        status: "revoked",
        is_current_device: false,
        enrolled_at: "2026-01-01T00:00:00Z",
        revoked_at: "2026-02-01T00:00:00Z",
        roster_verified: true,
      },
      {
        device_id: "dev_active_other",
        label: "Workstation",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "active",
        is_current_device: false,
        enrolled_at: "2026-03-01T00:00:00Z",
        revoked_at: null,
        roster_verified: false,
      },
      {
        device_id: "dev_pending",
        label: "New Laptop",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "pending_approval",
        is_current_device: false,
        enrolled_at: "2026-04-01T00:00:00Z",
        revoked_at: null,
        roster_verified: false,
      },
      {
        device_id: "dev_current",
        label: "Primary Desktop",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "active",
        is_current_device: true,
        enrolled_at: "2026-02-15T00:00:00Z",
        revoked_at: null,
        roster_verified: true,
      },
    ];

    const sorted = sortAccountDevices(sampleDevices);
    assert.deepEqual(
      sorted.map((d) => d.device_id),
      ["dev_pending", "dev_current", "dev_active_other", "dev_revoked"],
    );
    assert.equal(isDevicePendingApproval(sorted[0]), true);

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: sampleDevices,
      }),
      revokeAccountDevice: async () => {
        throw new Error("not called");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const dom = panel.renderPanel();

    const rows = findNodes(dom, (n) => n.getAttribute("data-device-id") !== null && n.tagName === "LI");
    assert.equal(rows.length, 4);
    assert.equal(rows[0].getAttribute("data-device-status"), "pending_approval");

    // Pending row has "Pending approval" badge and "Approve" button, no Verified badge.
    assert.ok(collectText(rows[0]).includes("Pending approval"));
    assert.equal(
      findNodes(rows[0], (n) => n.getAttribute("data-devices-action") === "approve").length,
      1,
    );
    assert.equal(
      findNodes(rows[0], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
    );

    // Current device (`active` + `roster_verified: true`) renders Verified badge;
    // unverified active and revoked (even if forged `roster_verified: true`) do NOT.
    assert.equal(
      findNodes(rows[1], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      1,
    );
    assert.equal(
      findNodes(rows[2], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
    );
    assert.equal(rows[3].getAttribute("data-device-status"), "removed");
    assert.equal(
      findNodes(rows[3], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
      "revoked device must NEVER render Verified badge even if roster_verified is true",
    );

    // Defense-in-depth: forged pending_approval device with roster_verified: true NEVER renders Verified.
    const forgedPanel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_forged_pending",
            label: "Forged Pending",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "pending_approval",
            is_current_device: false,
            enrolled_at: "2026-04-02T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        throw new Error("not called");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });
    await forgedPanel.activate();
    const forgedDom = forgedPanel.renderPanel();
    assert.equal(
      findNodes(forgedDom, (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
      "pending_approval device must NEVER render Verified badge even if roster_verified is true",
    );
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 6. DevicesSettingsPanelController Full #124 Approval Flow & Edge Cases
// ---------------------------------------------------------------------------

test("6. DevicesSettingsPanelController completes #124 approval flow, validates empty code, and handles SAS mismatch without teardown", async () => {
  const restoreDoc = installMockDocument();
  try {
    let deviceStatus = "pending_approval";
    const approveCalls = [];
    const jitOptionsSeen = [];
    const toasts = [];
    let sessionEndedCalls = 0;

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_current",
            label: "Primary",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-01-01T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
          {
            device_id: "dev_new",
            label: "New Tablet",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: deviceStatus,
            is_current_device: false,
            enrolled_at: "2026-04-01T00:00:00Z",
            revoked_at: null,
            roster_verified: deviceStatus === "active",
          },
        ],
      }),
      revokeAccountDevice: async () => {
        throw new Error("not called");
      },
      approvePairedDevice: async (req) => {
        approveCalls.push(req);
        if (req.expected_sas_digest === "WRONG-CODE") {
          throw {
            code: "DEVICE_PAIRING_SAS_MISMATCH",
            message: "SAS mismatch",
          };
        }
        deviceStatus = "active";
        return {
          device_id: req.device_id,
          status: "active",
          root_generation: 1,
          roster_seq: 2,
          roster_hash_hex: "cd".repeat(32),
          activated_device_ids: [req.device_id],
          pairing_sas: req.expected_sas_digest,
          granted_workspace_ids: [],
        };
      },
      requestRootPassphrase: async () => "ephemeral-root-pass",
      runWithJitAuth: async (opts, fn) => {
        jitOptionsSeen.push(opts);
        return fn();
      },
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: (msg, tone) => toasts.push({ msg, tone }),
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      onSessionEnded: () => {
        sessionEndedCalls += 1;
      },
    });

    await panel.activate();
    panel.requestApproveConfirmation("dev_new");
    assert.equal(panel.isConfirmingApproval(), true);

    const domWithPanel = panel.renderPanel();
    const codeInput = findNodes(
      domWithPanel,
      (n) => n.getAttribute("data-devices-pairing-code") === "true",
    )[0];
    assert.ok(codeInput);
    assert.equal(codeInput.type, "text");

    // Empty code -> inline error, zero JIT/IPC calls.
    const emptyOk = await panel.confirmApproveDevice("dev_new", "   ");
    assert.equal(emptyOk, false);
    assert.equal(jitOptionsSeen.length, 0);
    assert.equal(approveCalls.length, 0);

    // Wrong SAS -> calm inline error, panel stays open, zero session teardown.
    const mismatchOk = await panel.confirmApproveDevice("dev_new", "WRONG-CODE");
    assert.equal(mismatchOk, false);
    assert.equal(panel.isConfirmingApproval(), true);
    assert.equal(sessionEndedCalls, 0);
    const errText = collectText(panel.renderPanel());
    assert.ok(errText.includes("pairing verification code did not match"));

    // Valid SAS -> full approval flow, success toast, refreshes device list.
    const validOk = await panel.confirmApproveDevice(
      "dev_new",
      "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
    );
    assert.equal(validOk, true);
    assert.equal(panel.isConfirmingApproval(), false);
    assert.equal(panel.isApproving(), false);
    assert.equal(jitOptionsSeen[jitOptionsSeen.length - 1].requiresVault, true);
    assert.equal(jitOptionsSeen[jitOptionsSeen.length - 1].requiresStepUp, true);
    assert.equal(approveCalls[1].expected_sas_digest, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    assert.equal(approveCalls[1].root_passphrase, "ephemeral-root-pass");
    assert.ok(toasts.some((t) => t.tone === "success"));
    const refreshedNew = panel.getDevices()?.find((d) => d.device_id === "dev_new");
    assert.equal(refreshedNew?.status, "active");
    assert.equal(refreshedNew?.roster_verified, true);

    // cancelConfirmation clears draft and closes approval box.
    panel.requestApproveConfirmation("dev_new");
    panel.setPairingCodeDraft("PARTIAL");
    assert.equal(panel.cancelConfirmation(), true);
    assert.equal(panel.isConfirmingApproval(), false);
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 7. WorkspaceKeyRefreshModalController Stale Revoked-Signer Confirmation Flow
// ---------------------------------------------------------------------------

test("7. WorkspaceKeyRefreshModalController handles Path B stale revoked-signer confirmation and resets on close/reopen", async () => {
  const restoreDoc = installMockDocument();
  try {
    const rotateCalls = [];
    const toasts = [];
    const warning = {
      workspace_id: "ws_1",
      wk_version: 2,
      signer_user_id: "usr_bob",
      signer_device_id: "dev_bob_1",
      signer_root_generation: 1,
      signer_roster_seq: 3,
      revoked_at: 1_797_123_456,
    };

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async (req) => {
        rotateCalls.push(req);
        if (!req.confirm_revoked_signer) {
          throw {
            code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
            message: "stale WKEK epoch signed by revoked device",
            stale_revoked_signer_warning: warning,
          };
        }
        return {
          workspace_id: req.workspace_id,
          previous_wk_version: 2,
          new_wk_version: 3,
          wrapped_device_count: 2,
          recipient_user_count: 1,
          all_pq_hybrid: true,
          wkek_stale: false,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_1",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      onStateChanged: () => {},
      onToast: (msg, tone) => toasts.push({ msg, tone }),
    });

    modal.open({
      workspaceId: "ws_1",
      workspaceDisplayName: "Team Vault",
      activeMemberCount: 2,
    });

    // Initial submit omits confirm_revoked_signer (preserving Story 183 payload shape).
    const firstOk = await modal.submitRefresh();
    assert.equal(firstOk, false);
    assert.equal(modal.isOpen(), true);
    assert.equal("confirm_revoked_signer" in rotateCalls[0], false);
    assert.deepEqual(modal.getPendingRevokedSignerWarning(), warning);

    // Renders warning panel with non-jargon metadata & disabled "Continue Refresh" button.
    const domWarn = modal.renderModal();
    const warnPanel = findNodes(
      domWarn,
      (n) => n.getAttribute("data-key-refresh-revoked-signer-warning") === "true",
    )[0];
    assert.ok(warnPanel);
    const warnText = collectText(warnPanel);
    assert.ok(warnText.includes("usr_bob"));
    assert.ok(warnText.includes("dev_bob_1"));
    assert.ok(warnText.includes("v2"));
    assert.ok(warnText.includes("#1 / #3"));
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(warnText), false, `jargon in warning: ${warnText}`);

    const confirmBtnBefore = findNodes(
      domWarn,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    )[0];
    assert.equal(confirmBtnBefore.textContent, "Continue Refresh");
    assert.equal(confirmBtnBefore.disabled, true);

    // Programmatic submitRefresh while unchecked blocks with inline error & 0 extra IPC calls.
    const blockedOk = await modal.submitRefresh();
    assert.equal(blockedOk, false);
    assert.equal(rotateCalls.length, 1);

    // Checking acknowledgment enables submit and sends confirm_revoked_signer: true.
    modal.setRevokedSignerAcknowledged(true);
    const domReady = modal.renderModal();
    const confirmBtnAfter = findNodes(
      domReady,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    )[0];
    assert.equal(confirmBtnAfter.disabled, false);

    const secondOk = await modal.submitRefresh();
    assert.equal(secondOk, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(rotateCalls.length, 2);
    assert.equal(rotateCalls[1].confirm_revoked_signer, true);
    assert.ok(toasts.some((t) => t.tone === "success"));

    // Reopening resets warning & acknowledgment cleanly.
    modal.open({ workspaceId: "ws_2", workspaceDisplayName: "Another" });
    assert.equal(modal.getPendingRevokedSignerWarning(), null);
    assert.equal(modal.isRevokedSignerAcknowledged(), false);
    modal.close();
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 8. Static CSP, Zero-Jargon, Zero-Password, Semantic CSS, Wiring & Registration Audit
// ---------------------------------------------------------------------------

test("8. Static CSP, zero-password, semantic CSS, @media print, main.ts wiring, and package.json registration audit", () => {
  const pkg = JSON.parse(fs.readFileSync(UI_PKG_PATH, "utf8"));
  assert.ok(
    pkg.scripts.test.includes("tests/story184DesktopUi.test.mjs"),
    "story184DesktopUi.test.mjs must be registered in ui/package.json scripts.test",
  );

  const cspCheckedFiles = [
    "devicesSettingsPanel.ts",
    "workspaceKeyRefreshModal.ts",
    "workspaceHubModel.ts",
    "jitAuth.ts",
    "ipc.ts",
  ];
  for (const fname of cspCheckedFiles) {
    const src = stripComments(
      fs.readFileSync(path.join(UI_SRC_DIR, fname), "utf8"),
    );
    assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(src), false, `${fname}: zero HTML injection`);
    assert.equal(/\.style\.|setAttribute\(\s*["']style["']/.test(src), false, `${fname}: zero inline style`);
    assert.equal(/\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b/.test(src), false, `${fname}: zero web storage`);
    assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket/.test(src), false, `${fname}: zero ambient network`);
    assert.equal(/\bimport\s+["'][^"']+\.css["']/.test(src), false, `${fname}: zero .css imports`);
  }

  // devicesSettingsPanel.ts & workspaceKeyRefreshModal.ts MUST have ZERO type="password" inputs.
  for (const fname of ["devicesSettingsPanel.ts", "workspaceKeyRefreshModal.ts"]) {
    const src = stripComments(
      fs.readFileSync(path.join(UI_SRC_DIR, fname), "utf8"),
    );
    assert.equal(
      /type\s*=\s*["']password["']/.test(src),
      false,
      `${fname}: zero inline password inputs`,
    );
  }

  // Semantic CSS audit (zero raw hex/rgb/rgba literals, @media print present).
  for (const cssFile of ["devicesSettingsPanel.css", "workspaceKeyRefreshModal.css"]) {
    const css = stripComments(
      fs.readFileSync(path.join(UI_SRC_DIR, cssFile), "utf8"),
    );
    assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(css), false, `${cssFile}: zero bare hex colors`);
    assert.equal(/\brgba?\s*\(/.test(css), false, `${cssFile}: zero bare rgb/rgba colors`);
    assert.ok(css.includes("@media print"), `${cssFile}: @media print required`);
  }

  // main.ts Story 183 + Story 184 wiring invariants.
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.equal(mainSrc.includes("devicesSettingsPanel.isBusy()"), false);
  assert.equal(mainSrc.includes("devicesSettingsPanel.isRevoking()"), true);
  assert.equal(mainSrc.includes("devicesSettingsPanel.isApproving()"), true);
  assert.equal(mainSrc.includes("approvePairedDevice"), true);
  assert.equal(mainSrc.includes("requestRootPassphrase"), true);
  assert.equal(mainSrc.includes("open_devices_settings"), true);
  assert.equal(mainSrc.includes("workspaceVerificationAlertCode"), true);

  // Verify handleWorkspacePurge clears workspace-scoped verificationAlertCode on workspace switch
  // (preserveWorkspaceId !== undefined) so switching to a healthy workspace never pins stale alerts.
  const purgeIdx = mainSrc.indexOf("async function handleWorkspacePurge(");
  assert.ok(purgeIdx > 0, "handleWorkspacePurge present in main.ts");
  const purgeBody = mainSrc.slice(purgeIdx, purgeIdx + 2000);
  const preserveCallIdx = purgeBody.indexOf("clearWorkspaceScopedStaleErrorBanner(preserveWorkspaceId)");
  assert.ok(preserveCallIdx > 0, "preserveWorkspaceId branch present");
  const afterPreserve = purgeBody.slice(preserveCallIdx, preserveCallIdx + 500);
  assert.ok(
    afterPreserve.includes("isWorkspaceIntegrityError") &&
      afterPreserve.includes("state.verificationAlertCode = null"),
    "handleWorkspacePurge must clear workspace-scoped state.verificationAlertCode on workspace switch",
  );
});

// ---------------------------------------------------------------------------
// 9. Stale root_passphrase Form Submit & Cancel Regression Guard (chal2_1 #1)
// ---------------------------------------------------------------------------

test("9. Stale root_passphrase form submit after prompt supersession scrubs input and does NOT clobber newer prompt", async () => {
  const restoreDoc = installMockDocument();
  try {
    let stateChanges = 0;
    const jit = new JitAuthCoordinator({
      getSession: () => makeAuthenticatedSession(),
      verifyTotp: async () => makeAuthenticatedSession(),
      unlockVault: async () => makeAuthenticatedSession(),
      onSessionUpdated: () => {},
      onStateChanged: () => {
        stateChanges += 1;
      },
    });

    const p1 = jit.requestRootPassphrase("first action");
    const modal1 = jit.renderActiveModal();
    const form1 = findNodes(modal1, (n) => n.tagName === "FORM")[0];
    const input1 = findNodes(
      modal1,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    const cancel1 = findNodes(
      modal1,
      (n) => n.getAttribute("data-jit-cancel") === "true",
    )[0];

    // Supersede p1 with p2.
    const p2 = jit.requestRootPassphrase("second action");
    await assert.rejects(p1, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.isPromptOpen(), true);

    const rendersBeforeStale = stateChanges;
    input1.value = "stale-secret-pass";
    form1.dispatchEvent("submit");
    assert.equal(input1.value, "", "stale submit must scrub input1.value");
    assert.equal(jit.isPromptOpen(), true, "stale submit must NOT clobber p2");
    assert.equal(stateChanges, rendersBeforeStale, "stale submit must NOT fire onStateChanged");

    // Stale cancel button click must also be ignored.
    cancel1.dispatchEvent("click");
    assert.equal(jit.isPromptOpen(), true, "stale cancel must NOT cancel p2");

    // Submitting p2's own form resolves p2 cleanly.
    const modal2 = jit.renderActiveModal();
    const form2 = findNodes(modal2, (n) => n.tagName === "FORM")[0];
    const input2 = findNodes(
      modal2,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    input2.value = "fresh-p2-passphrase";
    form2.dispatchEvent("submit");
    assert.equal(input2.value, "");
    assert.equal(jit.isPromptOpen(), false);
    assert.equal(await p2, "fresh-p2-passphrase");
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 10. Reject-Path Session & Display-Protection Guards + Signed-Roster Revoke (chal2_1 #2, chal1_1 #4)
// ---------------------------------------------------------------------------

test("10. Session change / display-protection block on reject paths tears down cleanly without leaking actionError, and signed-roster revoke sends root_passphrase", async () => {
  const restoreDoc = installMockDocument();
  try {
    // Part A: Session change mid-approvePairedDevice reject path must NOT leak actionError.
    let currentSessionId = "11111111-2222-4333-8444-555555555555";
    let sessionEndedCount = 0;
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_current",
            label: "Primary",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-01-01T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
          {
            device_id: "dev_new",
            label: "Tablet",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "pending_approval",
            is_current_device: false,
            enrolled_at: "2026-04-01T00:00:00Z",
            revoked_at: null,
            roster_verified: false,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        currentSessionId = "44444444-5555-4666-8777-888888888888";
        throw { code: "CONFLICT", message: "stale error from previous session" };
      },
      approvePairedDevice: async () => {
        currentSessionId = "44444444-5555-4666-8777-888888888888";
        throw { code: "DEVICE_PAIRING_SAS_MISMATCH", message: "mismatch" };
      },
      requestRootPassphrase: async () => "root-pass",
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession({ session_id: currentSessionId }),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => currentSessionId,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      onSessionEnded: () => {
        sessionEndedCount += 1;
      },
    });

    await panel.activate();
    const approveOk = await panel.confirmApproveDevice("dev_new", "VALID-SAS-CODE");
    assert.equal(approveOk, false);
    assert.equal(sessionEndedCount, 1);
    const domAfterApprove = panel.renderPanel();
    assert.equal(
      findNodes(domAfterApprove, (n) => n.getAttribute("data-devices-error") === "true").length,
      0,
      "session-changed approve reject must NOT leak actionError into DOM",
    );

    // Part B: Display protection block mid-revokeAccountDevice reject path must NOT leak actionError.
    let displayBlocked = false;
    const panel2 = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_current",
            label: "Primary",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-01-01T00:00:00Z",
            revoked_at: null,
            roster_verified: false,
          },
          {
            device_id: "dev_other",
            label: "Laptop",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: false,
            enrolled_at: "2026-02-01T00:00:00Z",
            revoked_at: null,
            roster_verified: false,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        displayBlocked = true;
        throw { code: "CONFLICT", message: "blocked error" };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      isDisplayProtectionBlocked: () => displayBlocked,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });
    await panel2.activate();
    const revokeBlockedOk = await panel2.confirmRemoveDevice("dev_other");
    assert.equal(revokeBlockedOk, false);
    assert.equal(
      findNodes(panel2.renderPanel(), (n) => n.getAttribute("data-devices-error") === "true").length,
      0,
      "display-blocked revoke reject must NOT leak actionError into DOM",
    );

    // Part C: Signed-roster confirmRemoveDevice collects root_passphrase and forwards it.
    const revokePayloads = [];
    const signedPanel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_current",
        devices: [
          {
            device_id: "dev_current",
            label: "Primary",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-01-01T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
          {
            device_id: "dev_peer",
            label: "Peer Laptop",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: false,
            enrolled_at: "2026-02-01T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
        ],
      }),
      revokeAccountDevice: async (req) => {
        revokePayloads.push(req);
        return {
          device_id: req.device_id,
          status: "revoked",
          revoked_at: "2026-04-05T00:00:00Z",
          revoked_envelopes: 1,
          affected_stale_workspace_ids: [],
          revoked_current_device: false,
        };
      },
      requestRootPassphrase: async () => "signed-revoke-root-pass",
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });
    await signedPanel.activate();
    const signedRevokeOk = await signedPanel.confirmRemoveDevice("dev_peer");
    assert.equal(signedRevokeOk, true);
    assert.deepEqual(revokePayloads[0], {
      device_id: "dev_peer",
      root_passphrase: "signed-revoke-root-pass",
      expected_session_id: "11111111-2222-4333-8444-555555555555",
    });

    // Part D: WorkspaceKeyRefreshModalController session-change on reject closes cleanly.
    let refreshSessionId = "11111111-2222-4333-8444-555555555555";
    let refreshSessionEnded = 0;
    const refreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        refreshSessionId = "99999999-2222-4333-8444-555555555555";
        throw { code: "WKEK_COMMITMENT_INVALID", message: "stale reject" };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_current",
      getExpectedSessionId: () => refreshSessionId,
      onStateChanged: () => {},
      onToast: () => {},
      onSessionEnded: () => {
        refreshSessionEnded += 1;
      },
    });
    refreshModal.open({ workspaceId: "ws_1", workspaceDisplayName: "Alpha" });
    const refreshOk = await refreshModal.submitRefresh();
    assert.equal(refreshOk, false);
    assert.equal(refreshModal.isOpen(), false);
    assert.equal(refreshSessionEnded, 1);
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 11. Tier 5: Stale backdrop/closeBtn Listeners in JitAuthCoordinator & Healthy Tree Alert Clear (C-5)
// ---------------------------------------------------------------------------

test("11. Tier 5 (C-5): Stale backdrop/closeBtn clicks do NOT cancel superseded JIT prompt, and healthy workspace mount clears stale workspace-only alert while preserving account identity alerts", async () => {
  const restoreDoc = installMockDocument();
  try {
    // Part A: Stale detached closeBtn and backdrop listeners from Prompt #1 MUST NOT cancel Prompt #2.
    let stateChanges = 0;
    const jit = new JitAuthCoordinator({
      getSession: () => makeAuthenticatedSession(),
      verifyTotp: async () => makeAuthenticatedSession(),
      unlockVault: async () => makeAuthenticatedSession(),
      onSessionUpdated: () => {},
      onStateChanged: () => {
        stateChanges += 1;
      },
    });

    const p1 = jit.requestRootPassphrase("first action");
    const modal1 = jit.renderActiveModal();
    assert.ok(modal1, "modal1 should render");
    const closeBtn1 = findNodes(
      modal1,
      (n) => n.tagName === "BUTTON" && n.className.includes("hub-icon-btn"),
    )[0];
    assert.ok(closeBtn1, "modal1 close button should exist");

    // Supersede p1 with p2 (increments promptGeneration).
    const p2 = jit.requestRootPassphrase("second action");
    await assert.rejects(p1, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.isPromptOpen(), true);

    const rendersBeforeStale = stateChanges;
    closeBtn1.dispatchEvent("click");
    assert.equal(
      jit.isPromptOpen(),
      true,
      "stale closeBtn click from Prompt #1 MUST NOT cancel Prompt #2",
    );
    assert.equal(stateChanges, rendersBeforeStale);

    modal1.dispatchEvent("click", { target: modal1 });
    assert.equal(
      jit.isPromptOpen(),
      true,
      "stale backdrop click from Prompt #1 MUST NOT cancel Prompt #2",
    );
    assert.equal(stateChanges, rendersBeforeStale);

    // Current prompt's own closeBtn still cancels cleanly.
    const modal2 = jit.renderActiveModal();
    const closeBtn2 = findNodes(
      modal2,
      (n) => n.tagName === "BUTTON" && n.className.includes("hub-icon-btn"),
    )[0];
    closeBtn2.dispatchEvent("click");
    await assert.rejects(p2, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.isPromptOpen(), false);

    // And current prompt's own backdrop click still cancels cleanly.
    const p3 = jit.requestRootPassphrase("third action");
    const modal3 = jit.renderActiveModal();
    modal3.dispatchEvent("click", { target: modal3 });
    await assert.rejects(p3, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.isPromptOpen(), false);

    // Part B: main.ts onTreeUpdated clears workspace-scoped verificationAlertCode on healthy tree
    // mount while preserving account-wide identity alerts (e.g. IDENTITY_KEY_MISMATCH).
    const mainSrc = stripComments(
      fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8"),
    );
    const onTreeIdx = mainSrc.indexOf("onTreeUpdated: (tree) => {");
    assert.ok(onTreeIdx > 0, "onTreeUpdated callback must exist in main.ts");
    const onTreeBody = mainSrc.slice(onTreeIdx, onTreeIdx + 600);
    assert.ok(
      onTreeBody.includes("tree !== null") &&
        onTreeBody.includes("!tree.security_alert_code") &&
        onTreeBody.includes("isWorkspaceIntegrityError") &&
        onTreeBody.includes("state.verificationAlertCode = null"),
      "onTreeUpdated must clear workspace-scoped verificationAlertCode when a healthy workspace tree loads",
    );

    // Verify classification invariant: workspace integrity codes clear; account-wide identity codes persist.
    for (const wsCode of [
      "WORKSPACE_AUTHORITY_INVALID",
      "WKEK_COMMITMENT_INVALID",
      "SIGNED_AUTHORITY_REQUIRED",
      "PQ_HYBRID_KEM_REQUIRED",
    ]) {
      assert.equal(
        isWorkspaceIntegrityError({ code: wsCode, message: "" }),
        true,
        `${wsCode} must classify as workspace-scoped integrity error`,
      );
    }
    for (const idCode of [
      "IDENTITY_KEY_MISMATCH",
      "DEVICE_ROSTER_ROLLBACK",
      "DEVICE_ROSTER_EQUIVOCATION",
      "DEVICE_ROSTER_UNVERIFIED",
    ]) {
      assert.equal(
        isWorkspaceIntegrityError({ code: idCode, message: "" }),
        false,
        `${idCode} must NOT be cleared as a workspace-scoped error`,
      );
      assert.equal(
        isIdentityVerificationError({ code: idCode, message: "" }),
        true,
        `${idCode} must classify as account-wide identity error`,
      );
    }
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 12. Tier 5 Round 2: Stale totp/vault Detached-DOM Listeners & Post-Success Generation Bump
// ---------------------------------------------------------------------------

test("12. Tier 5 (C-5 follow-up): Stale totp/vault cancelBtn, form submit, and otp.onComplete CANNOT cancel superseded root_passphrase or hijack/corrupt newer totp/vault prompts", async () => {
  const restoreDoc = installMockDocument();
  try {
    let stateChanges = 0;
    const verifyTotpCalls = [];
    const unlockVaultCalls = [];
    let currentSession = makeAuthenticatedSession({
      vault_unlocked: false,
      step_up_valid: false,
    });

    const jit = new JitAuthCoordinator({
      getSession: () => currentSession,
      setSession: (next) => {
        currentSession = next;
      },
      verifyTotp: async (req) => {
        verifyTotpCalls.push(req);
        return { ...currentSession, step_up_valid: true };
      },
      unlockVault: async (req) => {
        unlockVaultCalls.push(req);
        return { ...currentSession, vault_unlocked: true };
      },
      onStateChanged: () => {
        stateChanges += 1;
      },
    });

    // Part A: Stale detached totp cancelBtn CANNOT cancel a superseded root_passphrase prompt.
    const totp1 = jit.requestTotpStepUp("approve device", true);
    const totpModal1 = jit.renderActiveModal();
    assert.ok(totpModal1);
    const totpCancel1 = findNodes(
      totpModal1,
      (n) => n.getAttribute("data-jit-cancel") === "true",
    )[0];
    const totpBoxes1 = findNodes(
      totpModal1,
      (n) => n.getAttribute("data-otp-digit-index") !== null,
    );
    assert.ok(totpCancel1);
    assert.equal(totpBoxes1.length, 6);

    const root1 = jit.requestRootPassphrase("confirm account identity");
    await assert.rejects(totp1, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(jit.getActivePromptKind(), "root_passphrase");

    const rendersBeforeStaleTotpCancel = stateChanges;
    totpBoxes1[0].value = "7";
    totpCancel1.dispatchEvent("click");
    assert.equal(totpBoxes1[0].value, "", "stale totp cancelBtn must scrub detached OTP boxes");
    assert.equal(jit.isPromptOpen(), true, "stale totp cancelBtn MUST NOT cancel root_passphrase");
    assert.equal(jit.getActivePromptKind(), "root_passphrase");
    assert.equal(stateChanges, rendersBeforeStaleTotpCancel);

    // Part B: Stale detached vault cancelBtn scrubs passInput and CANNOT cancel a superseded root_passphrase prompt.
    const vault1 = jit.requestVaultUnlock("unlock vault", undefined, true);
    await assert.rejects(root1, (err) => err instanceof JitAuthCancelledError);
    const vaultModal1 = jit.renderActiveModal();
    assert.ok(vaultModal1);
    const vaultCancel1 = findNodes(
      vaultModal1,
      (n) => n.getAttribute("data-jit-cancel") === "true",
    )[0];
    const vaultInput1 = findNodes(
      vaultModal1,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    assert.ok(vaultCancel1);
    assert.ok(vaultInput1);

    const root2 = jit.requestRootPassphrase("confirm account identity again");
    await assert.rejects(vault1, (err) => err instanceof JitAuthCancelledError);
    assert.equal(jit.getActivePromptKind(), "root_passphrase");

    const rendersBeforeStaleVaultCancel = stateChanges;
    vaultInput1.value = "stale-vault-passphrase";
    vaultCancel1.dispatchEvent("click");
    assert.equal(vaultInput1.value, "", "stale vault cancelBtn MUST scrub passInput.value");
    assert.equal(jit.isPromptOpen(), true, "stale vault cancelBtn MUST NOT cancel root_passphrase");
    assert.equal(jit.getActivePromptKind(), "root_passphrase");
    assert.equal(stateChanges, rendersBeforeStaleVaultCancel);

    jit.cancelActivePrompt("cleanup");
    await assert.rejects(root2, (err) => err instanceof JitAuthCancelledError);

    // Part C: Stale detached vault form submit CANNOT hijack, resolve, or inject errors into a newer vault prompt.
    const vaultA = jit.requestVaultUnlock("vault action A", undefined, true);
    const vaultModalA = jit.renderActiveModal();
    const vaultFormA = findNodes(vaultModalA, (n) => n.tagName === "FORM")[0];
    const vaultInputA = findNodes(
      vaultModalA,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];
    jit.cancelActivePrompt("cancel_A");
    await assert.rejects(vaultA, (err) => err instanceof JitAuthCancelledError);

    const vaultB = jit.requestVaultUnlock("vault action B", undefined, true);
    const vaultModalB = jit.renderActiveModal();
    const vaultFormB = findNodes(vaultModalB, (n) => n.tagName === "FORM")[0];
    const vaultInputB = findNodes(
      vaultModalB,
      (n) => n.tagName === "INPUT" && n.type === "password",
    )[0];

    const rendersBeforeStaleVaultSubmit = stateChanges;
    vaultInputA.value = "stale-hijack-pass";
    vaultFormA.dispatchEvent("submit");
    assert.equal(vaultInputA.value, "", "stale vault submit MUST scrub passInput.value");
    assert.equal(unlockVaultCalls.length, 0, "stale vault submit MUST NOT invoke unlockVault");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(stateChanges, rendersBeforeStaleVaultSubmit);

    // Empty stale vault submit MUST NOT inject an inline validation error into vaultB.
    vaultInputA.value = "";
    vaultFormA.dispatchEvent("submit");
    assert.equal(unlockVaultCalls.length, 0);
    assert.equal(stateChanges, rendersBeforeStaleVaultSubmit);
    assert.equal(
      findNodes(jit.renderActiveModal(), (n) => n.getAttribute("data-jit-error") === "true").length,
      0,
      "stale empty vault submit MUST NOT inject validation error into vaultB",
    );

    // Real vaultB submit succeeds and increments promptGeneration so vaultFormB becomes stale too.
    vaultInputB.value = "real-vault-pass";
    vaultFormB.dispatchEvent("submit");
    await vaultB;
    assert.equal(unlockVaultCalls.length, 1);
    assert.equal(unlockVaultCalls[0].passphrase, "real-vault-pass");
    assert.equal(jit.isPromptOpen(), false);

    const vaultC = jit.requestVaultUnlock("vault action C", undefined, true);
    const rendersBeforePostSuccessVaultReplay = stateChanges;
    vaultInputB.value = "replayed-pass";
    vaultFormB.dispatchEvent("submit");
    assert.equal(vaultInputB.value, "", "post-success stale vault submit MUST scrub input");
    assert.equal(unlockVaultCalls.length, 1, "post-success stale vault submit MUST NOT hijack vaultC");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(stateChanges, rendersBeforePostSuccessVaultReplay);
    jit.cancelActivePrompt("cleanup");
    await assert.rejects(vaultC, (err) => err instanceof JitAuthCancelledError);

    // Part D: Stale detached totp form submit & otp.onComplete CANNOT hijack, resolve, or inject errors into a newer totp prompt.
    const totpA = jit.requestTotpStepUp("totp action A", true);
    const totpModalA = jit.renderActiveModal();
    const totpFormA = findNodes(totpModalA, (n) => n.tagName === "FORM")[0];
    const totpBoxesA = findNodes(
      totpModalA,
      (n) => n.getAttribute("data-otp-digit-index") !== null,
    );
    jit.cancelActivePrompt("cancel_totp_A");
    await assert.rejects(totpA, (err) => err instanceof JitAuthCancelledError);

    const totpB = jit.requestTotpStepUp("totp action B", true);
    const totpModalB = jit.renderActiveModal();
    const totpFormB = findNodes(totpModalB, (n) => n.tagName === "FORM")[0];
    const totpBoxesB = findNodes(
      totpModalB,
      (n) => n.getAttribute("data-otp-digit-index") !== null,
    );

    // D1: Stale partial totp form submit MUST NOT inject a validation error into totpB.
    const rendersBeforeStaleTotpSubmit = stateChanges;
    totpBoxesA[0].value = "9";
    totpFormA.dispatchEvent("submit");
    assert.equal(totpBoxesA[0].value, "", "stale totp form submit must scrub detached OTP boxes");
    assert.equal(verifyTotpCalls.length, 0);
    assert.equal(stateChanges, rendersBeforeStaleTotpSubmit);
    assert.equal(
      findNodes(jit.renderActiveModal(), (n) => n.getAttribute("data-jit-error") === "true").length,
      0,
      "stale partial totp form submit MUST NOT inject validation error into totpB",
    );

    // D2: Stale 6-digit otp.onComplete via input event MUST NOT hijack totpB.
    for (let i = 0; i < 6; i += 1) {
      totpBoxesA[i].value = String(i + 1);
    }
    totpBoxesA[5].dispatchEvent("input");
    assert.equal(
      totpBoxesA.every((b) => b.value === ""),
      true,
      "stale otp.onComplete must leave detached OTP boxes scrubbed",
    );
    assert.equal(verifyTotpCalls.length, 0, "stale otp.onComplete MUST NOT invoke verifyTotp");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(stateChanges, rendersBeforeStaleTotpSubmit);

    // D3: Stale 6-digit totp form submit directly MUST NOT hijack totpB.
    for (let i = 0; i < 6; i += 1) {
      totpBoxesA[i].value = String(6 - i);
    }
    totpFormA.dispatchEvent("submit");
    assert.equal(
      totpBoxesA.every((b) => b.value === ""),
      true,
      "stale full totp form submit must scrub detached OTP boxes",
    );
    assert.equal(verifyTotpCalls.length, 0, "stale full totp form submit MUST NOT invoke verifyTotp");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(stateChanges, rendersBeforeStaleTotpSubmit);

    // D4: Real totpB submit succeeds and increments promptGeneration so totpModalB becomes stale too.
    for (let i = 0; i < 6; i += 1) {
      totpBoxesB[i].value = String((i + 2) % 10);
    }
    totpBoxesB[5].dispatchEvent("input");
    await totpB;
    assert.equal(verifyTotpCalls.length, 1);
    assert.equal(verifyTotpCalls[0].code, "234567");
    assert.equal(jit.isPromptOpen(), false);

    const totpC = jit.requestTotpStepUp("totp action C", true);
    const rendersBeforePostSuccessTotpReplay = stateChanges;
    for (let i = 0; i < 6; i += 1) {
      totpBoxesB[i].value = "8";
    }
    totpBoxesB[5].dispatchEvent("input");
    totpFormB.dispatchEvent("submit");
    assert.equal(verifyTotpCalls.length, 1, "post-success stale totp replay MUST NOT hijack totpC");
    assert.equal(jit.isPromptOpen(), true);
    assert.equal(stateChanges, rendersBeforePostSuccessTotpReplay);
    jit.cancelActivePrompt("cleanup");
    await assert.rejects(totpC, (err) => err instanceof JitAuthCancelledError);
  } finally {
    restoreDoc();
  }
});

// ---------------------------------------------------------------------------
// 13. Round-1 Review Regressions (M-8, M-9, caller_device_id, onVerificationAlert)
// ---------------------------------------------------------------------------

test("13. Round-1 UI fixes: M-8 revoke/approve errors, M-9 --font-mono, caller_device_id, and onVerificationAlert propagation", async () => {
  // M-8: crypto_error & config_error map cleanly for BOTH approve and revoke.
  for (const action of ["approve", "revoke"]) {
    const cryptoMsg = formatFriendlyDeviceError(
      { code: "crypto_error", message: "bad root passphrase" },
      action,
    );
    assert.ok(cryptoMsg.includes("account identity passphrase"), `M-8 crypto_error for ${action}: ${cryptoMsg}`);
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(cryptoMsg), false);

    const cfgMsg = formatFriendlyDeviceError(
      { code: "config_error", message: "missing local root keystore" },
      action,
    );
    assert.ok(cfgMsg.includes("account identity key"), `M-8 config_error for ${action}: ${cfgMsg}`);
    assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(cfgMsg), false);
  }

  // M-8: revoke + SIGNED_AUTHORITY_REQUIRED returns device-removal passphrase copy (not workspace-membership copy).
  const revokeSignedMsg = formatFriendlyDeviceError(
    { code: "SIGNED_AUTHORITY_REQUIRED", message: "root passphrase needed" },
    "revoke",
  );
  assert.ok(
    revokeSignedMsg.includes("Enter your account identity passphrase to confirm removing this device."),
    `M-8 revoke SIGNED_AUTHORITY_REQUIRED copy: ${revokeSignedMsg}`,
  );
  assert.equal(EXTENDED_USER_COPY_JARGON_RE.test(revokeSignedMsg), false);

  // M-9: styles.css defines --font-mono in :root.
  const stylesCss = fs.readFileSync(path.join(UI_SRC_DIR, "styles.css"), "utf8");
  assert.ok(/--font-mono\s*:/.test(stylesCss), "M-9: styles.css must define --font-mono in :root");

  // Low: confirmApproveDevice forwards caller_device_id AND DevicesSettingsPanel + KeyRefreshModal propagate onVerificationAlert.
  const restoreDoc = installMockDocument();
  try {
    const approvedPayloads = [];
    const alerts = [];
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_caller_primary",
        devices: [
          {
            device_id: "dev_caller_primary",
            label: "Primary",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "active",
            is_current_device: true,
            enrolled_at: "2026-01-01T00:00:00Z",
            revoked_at: null,
            roster_verified: true,
          },
          {
            device_id: "dev_pending_new",
            label: "New Tablet",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "pending_approval",
            is_current_device: false,
            enrolled_at: "2026-04-01T00:00:00Z",
            revoked_at: null,
            roster_verified: false,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        throw { code: "IDENTITY_KEY_MISMATCH", message: "mismatch" };
      },
      approvePairedDevice: async (req) => {
        approvedPayloads.push(req);
        return {
          device_id: req.device_id,
          roster_seq: 2,
          granted_workspace_ids: [],
          skipped_workspace_ids: [],
        };
      },
      requestRootPassphrase: async () => "test-root-passphrase",
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthenticatedSession(),
      getDeviceId: () => "dev_caller_primary",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      onVerificationAlert: (code) => alerts.push(code),
    });

    await panel.activate();
    await panel.confirmApproveDevice(
      "dev_pending_new",
      "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
    );
    assert.equal(approvedPayloads.length, 1);
    assert.equal(approvedPayloads[0].caller_device_id, "dev_caller_primary");

    // Revoke raising IDENTITY_KEY_MISMATCH triggers onVerificationAlert.
    await panel.confirmRemoveDevice("dev_caller_primary");
    assert.ok(alerts.includes("IDENTITY_KEY_MISMATCH"));

    // WorkspaceKeyRefreshModalController raising WORKSPACE_AUTHORITY_INVALID triggers onVerificationAlert.
    const modalAlerts = [];
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw {
          code: "WORKSPACE_AUTHORITY_INVALID",
          message: "authority broken",
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_caller_primary",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      onStateChanged: () => {},
      onToast: () => {},
      onRefreshSucceeded: () => {},
      onVerificationAlert: (code) => modalAlerts.push(code),
    });
    modal.open({
      workspaceId: "ws_alert_test",
      workspaceDisplayName: "Alert Workspace",
      staleReason: "device_revoked",
      staleSince: "2026-04-01T00:00:00Z",
    });
    await modal.submitRefresh();
    assert.deepEqual(modalAlerts, ["WORKSPACE_AUTHORITY_INVALID"]);
  } finally {
    restoreDoc();
  }
});


