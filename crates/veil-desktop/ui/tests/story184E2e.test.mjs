/**
 * ADR-005 Story 3 (GitHub Issue #184) — Opaque-Box E2E Desktop UI Suite (F24 + T4-07 UI).
 *
 * Self-contained Node 22 native test suite (`node --experimental-strip-types --test`):
 * - 5 Tier 1 happy-path tests (`^t1_`)
 * - 5 Tier 2 adversarial / static CSP / jargon / teardown tests (`^t2_`)
 * - 2 Tier 3 multi-component operator journey tests (`^t3_`, including T4-07 UI journey)
 *
 * Zero edits to implementation code; verifies public UI modules and strict CSP/security invariants.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DevicesSettingsPanelController,
  formatFriendlyDeviceError,
  isDeviceActive,
  isDevicePendingApproval,
  sortAccountDevices,
} from "../src/devicesSettingsPanel.ts";
import { EditorSaveControlsController } from "../src/editorSaveControls.ts";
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
  revokeAccountDevice,
  rotateWorkspaceWkek,
  STORY3_SECURITY_ERROR_MESSAGES,
} from "../src/ipc.ts";
import { JitAuthCoordinator } from "../src/jitAuth.ts";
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
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.resolve(UI_ROOT, "src");
const UI_PKG_PATH = path.resolve(UI_ROOT, "package.json");
const DESKTOP_ROOT = path.resolve(UI_ROOT, "..");
const REPO_ROOT = path.resolve(DESKTOP_ROOT, "..", "..");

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

const WORKSPACE_INTEGRITY_CODES = new Set([
  "WORKSPACE_AUTHORITY_INVALID",
  "WKEK_COMMITMENT_INVALID",
  "SIGNED_AUTHORITY_REQUIRED",
  "PQ_HYBRID_KEM_REQUIRED",
]);

const IDENTITY_VERIFICATION_CODES = new Set([
  "IDENTITY_KEY_MISMATCH",
  "DEVICE_ROSTER_UNVERIFIED",
  "DEVICE_ROSTER_ROLLBACK",
  "DEVICE_ROSTER_EQUIVOCATION",
]);

const FORBIDDEN_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i;

const EXTENDED_USER_COPY_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|Ed25519|RSK_u|RPK_u|DSK_d|DPK_d|opaque blob|ciphertext|DPoP|manifest|keystore)\b/i;

const PATH_LEAK_RE =
  /(\/home\/|\/Users\/|\/tmp\/|\/var\/|C:\\Users\\|\.root\.keystore\.json|identity_pins\.json)/i;

function stripComments(source) {
  return source
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

function assertCalmCopy(text, label) {
  assert.equal(typeof text, "string", `${label}: must be string`);
  assert.ok(text.trim().length > 0, `${label}: must be non-empty`);
  assert.doesNotMatch(
    text,
    FORBIDDEN_JARGON_RE,
    `${label}: leaked forbidden crypto jargon: ${text}`,
  );
  assert.doesNotMatch(
    text,
    EXTENDED_USER_COPY_JARGON_RE,
    `${label}: leaked extended crypto/internal jargon: ${text}`,
  );
  assert.doesNotMatch(
    text,
    PATH_LEAK_RE,
    `${label}: leaked host filesystem path: ${text}`,
  );
  assert.doesNotMatch(
    text,
    /Veil Office Suite/i,
    `${label}: deprecated brand name`,
  );
  assert.doesNotMatch(
    text,
    /\[object Object\]|Symbol\(/,
    `${label}: leaked JS object coercion`,
  );
}

class FakeElement {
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
    this.disabled = false;
    this.tabIndex = 0;
    this.focused = false;
    this.isConnected = true;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.parentNode = null;
    this._classes = new Set();
    this.classList = {
      add: (...names) => {
        for (const n of names) this._classes.add(n);
      },
      remove: (...names) => {
        for (const n of names) this._classes.delete(n);
      },
      toggle: (name, force) => {
        if (force === undefined) {
          if (this._classes.has(name)) {
            this._classes.delete(name);
            return false;
          }
          this._classes.add(name);
          return true;
        }
        if (force) this._classes.add(name);
        else this._classes.delete(name);
        return Boolean(force);
      },
      contains: (name) => this._classes.has(name),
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
    let defaultPrevented = false;
    let propagationStopped = false;
    const payload = {
      type,
      target: this,
      preventDefault() {
        defaultPrevented = true;
      },
      stopPropagation() {
        propagationStopped = true;
      },
      ...event,
    };
    const handlers = this.listeners.get(type) ?? [];
    for (const fn of handlers) {
      fn(payload);
    }
    return { defaultPrevented, propagationStopped };
  }

  focus() {
    this.focused = true;
    if (globalThis.document) {
      globalThis.document.activeElement = this;
    }
  }
}

function installFakeDom() {
  const prevDoc = globalThis.document;
  globalThis.document = {
    activeElement: null,
    createElement(tag) {
      return new FakeElement(tag);
    },
    createElementNS(ns, tag) {
      return new FakeElement(tag, ns);
    },
  };
  return () => {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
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

function findAll(root, pred) {
  const out = [];
  const walk = (n) => {
    if (!n) return;
    if (pred(n)) out.push(n);
    for (const c of n.children ?? []) walk(c);
  };
  walk(root);
  return out;
}

function collectDomText(root) {
  const parts = [];
  const walk = (n) => {
    if (!n) return;
    if (typeof n.textContent === "string" && n.textContent.trim()) {
      parts.push(n.textContent.trim());
    }
    for (const c of n.children ?? []) walk(c);
  };
  walk(root);
  return parts.join(" ");
}

function makeAuthSession(overrides = {}) {
  return {
    status: "authenticated",
    session_id: "11111111-2222-4333-8444-555555555555",
    user_id: "usr_alice",
    email: "alice@veil.test",
    role: "member",
    active_device_id: "dev_alice_laptop",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    step_up_expires_at: "2099-01-01T00:05:00Z",
    vault_unlocked: true,
    access_expires_at: "2099-01-01T00:00:00Z",
    refresh_expires_at: "2099-01-06T00:00:00Z",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeHealthyProtectionInputs(overrides = {}) {
  return {
    session: makeAuthSession(),
    status: {
      desktop_version: "0.1.0",
      core_version: "0.1.0",
      envelope_format_version: 2,
      cipher_suites: ["aes-256-gcm"],
      key_wrap_algorithms: ["x25519-mlkem768"],
      server_url: "http://127.0.0.1:8080",
      nextcloud_url: "http://127.0.0.1:8081",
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
    activeTree: {
      workspace_id: "ws_team_alpha",
      workspace_name: "Team Alpha",
      manifest_revision: 3,
      wk_version: 2,
      authority_seq: 2,
      security_alert_code: null,
      wkek_stale: false,
      wkek_stale_reason: null,
      caller_can_rotate_wkek: true,
      all_active_envelopes_pq_hybrid: true,
      root: {
        name: "/",
        path: "/",
        folders: [],
        files: [],
      },
      total_files: 0,
      total_folders: 0,
    },
    workspaceVerificationAlertCode: null,
    ...overrides,
  };
}

function makeSampleRevokedWarning(overrides = {}) {
  return {
    workspace_id: "ws_team_alpha",
    wk_version: 2,
    signer_user_id: "usr_dan",
    signer_device_id: "dev_dan_stolen",
    signer_root_generation: 1,
    signer_roster_seq: 3,
    revoked_at: 1797240000,
    ...overrides,
  };
}

function makeSampleEditorBuffer(overrides = {}) {
  return {
    document_session_id: "doc_sess_184",
    workspace_id: "ws_team_alpha",
    resource_id: "res_wiki_spec",
    virtual_path: "/notes/spec.md",
    original_filename: "spec.md",
    mime_type: "text/markdown",
    access_mode: "read_write",
    content: "# Veil Spec\n",
    dirty: true,
    document_version: 2,
    key_version: 2,
    wk_version: 2,
    cipher_suite: "aes-256-gcm",
    ...overrides,
  };
}

// ============================================================================
// TIER 1 — HAPPY PATH (5 tests: F24 Desktop UI)
// ============================================================================

test("t1_f24_ui_ipc_maps_all_story184_error_codes_to_friendly_jargon_free_veil_copy", () => {
  const warning = makeSampleRevokedWarning();

  assert.equal(Object.keys(STORY3_SECURITY_ERROR_MESSAGES).length, 10);

  for (const code of ALL_STORY3_CODES) {
    const baseDto = {
      code,
      message: `backend detail for ${code}`,
      status: code === "SIGNED_AUTHORITY_REQUIRED" ? 409 : 403,
      ...(code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED"
        ? { stale_revoked_signer_warning: warning }
        : {}),
    };

    const shapes = [
      baseDto,
      new Error(JSON.stringify(baseDto)),
      JSON.stringify(baseDto),
    ];

    for (const shape of shapes) {
      const parsed = parseIpcError(shape);
      assert.ok(parsed, `parseIpcError failed for ${code}`);
      assert.equal(parsed.code, code);

      assert.equal(isStory3SecurityError(shape), true, `${code} must be Story 3`);
      assert.equal(
        isWorkspaceIntegrityError(shape),
        WORKSPACE_INTEGRITY_CODES.has(code),
      );
      assert.equal(
        isIdentityVerificationError(shape),
        IDENTITY_VERIFICATION_CODES.has(code),
      );
      assert.equal(
        isDevicePairingSasMismatchError(shape),
        code === "DEVICE_PAIRING_SAS_MISMATCH",
      );
      assert.equal(
        isStaleRevokedSignerConfirmationRequiredError(shape),
        code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
      );

      if (code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED") {
        assert.deepEqual(extractStaleRevokedSignerWarning(shape), warning);
      } else {
        assert.equal(extractStaleRevokedSignerWarning(shape), null);
      }

      // Non-hijack invariants: even with status 403 or 401, Story 3 codes must NOT be hijacked.
      const with401 = { ...baseDto, status: 401 };
      assert.equal(isForbiddenError(shape), false, `${code} hijacked as forbidden`);
      assert.equal(isSessionEndedError(shape), false, `${code} hijacked as session ended`);
      assert.equal(
        isSessionRefreshAuthError(with401),
        false,
        `${code} hijacked as refresh auth`,
      );

      const formattedStory3 = formatStory3SecurityError(shape);
      assert.equal(formattedStory3, STORY3_SECURITY_ERROR_MESSAGES[code]);
      assertCalmCopy(formattedStory3, `formatStory3SecurityError(${code})`);

      assertCalmCopy(formatIpcError(shape), `formatIpcError(${code})`);
      for (const ctx of ["login", "totp", "vault", "refresh"]) {
        assertCalmCopy(
          formatFriendlyAuthError(shape, ctx),
          `formatFriendlyAuthError(${code}, ${ctx})`,
        );
      }
      assertCalmCopy(
        formatFriendlyKeyRefreshError(shape),
        `formatFriendlyKeyRefreshError(${code})`,
      );
      for (const action of ["list", "revoke", "approve"]) {
        assertCalmCopy(
          formatFriendlyDeviceError(shape, action),
          `formatFriendlyDeviceError(${code}, ${action})`,
        );
      }
      for (const action of ["list", "share", "revoke"]) {
        assertCalmCopy(
          formatFriendlyShareError(shape, action),
          `formatFriendlyShareError(${code}, ${action})`,
        );
      }
      for (const kind of ["file", "folder"]) {
        assertCalmCopy(
          formatFriendlyMoveError(shape, kind),
          `formatFriendlyMoveError(${code}, ${kind})`,
        );
      }
    }
  }
});

test("t1_f24_ui_workspace_hub_model_emits_calm_alerts_for_identity_and_authority_posture", () => {
  const healthy = evaluateProtectionHealth(makeHealthyProtectionInputs());
  assert.equal(healthy.tone, "healthy");
  assert.equal(healthy.alerts.length, 0);

  for (const code of ["WORKSPACE_AUTHORITY_INVALID", "WKEK_COMMITMENT_INVALID"]) {
    const direct = buildVerificationIntegrityAlert(code);
    assert.ok(direct);
    assert.equal(direct.id, "workspace_integrity_alert");
    assert.equal(direct.severity, "error");
    assert.equal(direct.actionKind, "open_settings");
    assert.equal(direct.actionLabel, "Open Settings");
    assertCalmCopy(`${direct.title} ${direct.message}`, `alert(${code})`);

    const summary = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: code }),
    );
    assert.equal(summary.tone, "danger");
    assert.ok(summary.alerts.some((a) => a.id === "workspace_integrity_alert"));
  }

  for (const code of ["SIGNED_AUTHORITY_REQUIRED", "PQ_HYBRID_KEM_REQUIRED"]) {
    const summary = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: code }),
    );
    assert.equal(summary.tone, "warning");
    const banner = summary.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(banner);
    assert.equal(banner.severity, "warning");
    assert.equal(banner.actionKind, "open_settings");
    assertCalmCopy(`${banner.title} ${banner.message}`, `alert(${code})`);
  }

  for (const code of [
    "IDENTITY_KEY_MISMATCH",
    "DEVICE_ROSTER_UNVERIFIED",
    "DEVICE_ROSTER_ROLLBACK",
    "DEVICE_ROSTER_EQUIVOCATION",
  ]) {
    // Check both explicit workspaceVerificationAlertCode AND activeTree.security_alert_code
    const fromInput = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: code }),
    );
    assert.equal(fromInput.tone, "danger");
    const b1 = fromInput.alerts.find((a) => a.id === "identity_verification_alert");
    assert.ok(b1);
    assert.equal(b1.severity, "error");
    assert.equal(b1.actionKind, "open_devices_settings");
    assert.equal(b1.actionLabel, "Review Devices");
    assertCalmCopy(`${b1.title} ${b1.message}`, `input_alert(${code})`);

    const base = makeHealthyProtectionInputs();
    base.activeTree.security_alert_code = code;
    const fromTree = evaluateProtectionHealth(base);
    assert.equal(fromTree.tone, "danger");
    assert.ok(fromTree.alerts.some((a) => a.id === "identity_verification_alert"));
  }

  // Unauthenticated session clears verification alerts cleanly.
  const locked = evaluateProtectionHealth(
    makeHealthyProtectionInputs({
      session: { ...makeAuthSession(), status: "locked" },
      workspaceVerificationAlertCode: "IDENTITY_KEY_MISMATCH",
    }),
  );
  assert.equal(
    locked.alerts.some(
      (a) =>
        a.id === "identity_verification_alert" ||
        a.id === "workspace_integrity_alert",
    ),
    false,
  );
});

test("t1_f24_ui_devices_settings_panel_renders_verified_badges_and_pending_approval_flow", async () => {
  const restoreDom = installFakeDom();
  let devices = [
    {
      device_id: "dev_revoked_old",
      label: "Old Phone",
      algorithm: "x25519",
      is_post_quantum: false,
      status: "revoked",
      is_current_device: false,
      enrolled_at: "2026-10-01T10:00:00Z",
      revoked_at: "2026-11-01T10:00:00Z",
      roster_verified: true, // forged flag on revoked device must NOT render Verified
    },
    {
      device_id: "dev_alice_laptop",
      label: "Work Laptop",
      algorithm: "x25519-mlkem768",
      is_post_quantum: true,
      status: "active",
      is_current_device: true,
      enrolled_at: "2026-11-15T08:00:00Z",
      revoked_at: null,
      roster_verified: true,
    },
    {
      device_id: "dev_alice_tablet",
      label: "New Tablet",
      algorithm: "x25519-mlkem768",
      is_post_quantum: true,
      status: "pending_approval",
      is_current_device: false,
      enrolled_at: "2026-12-14T08:00:00Z",
      revoked_at: null,
      roster_verified: true, // forged flag on pending device must NOT render Verified
    },
  ];

  const tauri = installMockTauri(async (cmd, args) => {
    if (cmd === "list_account_devices") {
      return { current_device_id: "dev_alice_laptop", devices };
    }
    if (cmd === "approve_paired_device") {
      assert.equal(args.request.device_id, "dev_alice_tablet");
      assert.equal(args.request.expected_sas_digest, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
      assert.equal(args.request.root_passphrase, "RootPass-Alice-E2E!");
      devices = devices.map((d) =>
        d.device_id === "dev_alice_tablet"
          ? { ...d, status: "active", roster_verified: true }
          : d,
      );
      return {
        device_id: "dev_alice_tablet",
        status: "active",
        root_generation: 1,
        roster_seq: 2,
        roster_hash_hex: "aa".repeat(32),
        activated_device_ids: ["dev_alice_laptop", "dev_alice_tablet"],
        pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        granted_workspace_ids: [],
      };
    }
    throw new Error(`unexpected cmd: ${cmd}`);
  });

  try {
    const sorted = sortAccountDevices(devices);
    assert.equal(sorted[0].device_id, "dev_alice_tablet");
    assert.equal(isDevicePendingApproval(sorted[0]), true);
    assert.equal(sorted[1].device_id, "dev_alice_laptop");
    assert.equal(isDeviceActive(sorted[1]), true);
    assert.equal(sorted[2].device_id, "dev_revoked_old");

    const session = makeAuthSession();
    const toasts = [];
    const approvedEvents = [];
    let jitSession = session;
    const jit = new JitAuthCoordinator({
      getSession: () => jitSession,
      setSession: (next) => {
        jitSession = next;
      },
      verifyTotp: async () => jitSession,
      unlockVault: async () => jitSession,
      onStateChanged: () => {},
    });

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) =>
        globalThis.window.__TAURI_INTERNALS__.invoke("list_account_devices", { request: req }),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      approvePairedDevice: (req) => approvePairedDevice(req),
      requestRootPassphrase: (ctx) => jit.requestRootPassphrase(ctx),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => jitSession,
      getDeviceId: () => "dev_alice_laptop",
      getExpectedSessionId: () => jitSession.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: (t) => toasts.push(t),
      onSelfDeviceRevoked: async () => {},
      onDeviceApproved: (resp) => approvedEvents.push(resp),
      onRefreshAffectedWorkspaces: async () => {},
    });

    await panel.activate();
    const initialTree = panel.renderPanel();

    const rows = findAll(initialTree, (n) => n.tagName === "LI" && n.getAttribute("data-device-id"));
    assert.equal(rows.length, 3);
    assert.equal(rows[0].getAttribute("data-device-id"), "dev_alice_tablet");
    assert.equal(rows[0].getAttribute("data-device-status"), "pending_approval");
    assert.equal(rows[1].getAttribute("data-device-id"), "dev_alice_laptop");
    assert.equal(rows[1].getAttribute("data-device-status"), "active");
    assert.equal(rows[2].getAttribute("data-device-id"), "dev_revoked_old");

    // Verified badge rendered STRICTLY iff active && roster_verified === true
    assert.equal(
      findAll(rows[0], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
    );
    assert.equal(
      findAll(rows[1], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      1,
    );
    assert.equal(
      findAll(rows[2], (n) => n.getAttribute("data-device-roster-verified") === "true").length,
      0,
    );

    const pendingText = collectDomText(rows[0]);
    assert.match(pendingText, /Pending approval/i);
    assert.equal(
      findAll(rows[0], (n) => n.getAttribute("data-devices-action") === "approve").length,
      1,
    );
    // Zero raw public keys in rendered DOM
    assert.doesNotMatch(collectDomText(initialTree), /public_key|x25519-mlkem768/i);

    // Open approval box and verify plain-text pairing input (zero type="password")
    panel.requestApproveConfirmation("dev_alice_tablet");
    const approveTree = panel.renderPanel();
    const approvePanels = findAll(
      approveTree,
      (n) => n.getAttribute("data-devices-approve-panel") === "dev_alice_tablet",
    );
    assert.equal(approvePanels.length, 1);
    const sasInputs = findAll(
      approveTree,
      (n) => n.getAttribute("data-devices-pairing-code") === "true",
    );
    assert.equal(sasInputs.length, 1);
    assert.equal(sasInputs[0].type, "text");
    assert.equal(
      findAll(approveTree, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
    );

    panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    const approvePromise = panel.confirmApproveDevice("dev_alice_tablet");

    // Wait one microtask for JitAuthCoordinator root passphrase modal to open
    await Promise.resolve();
    assert.equal(jit.getActivePromptKind(), "root_passphrase");
    const jitModal = jit.renderActiveModal();
    assert.ok(jitModal);
    const rootInput = findAll(
      jitModal,
      (n) => n.getAttribute("data-jit-root-passphrase") === "true",
    )[0];
    assert.ok(rootInput);
    rootInput.value = "RootPass-Alice-E2E!";
    const jitForm = findAll(jitModal, (n) => n.tagName === "FORM")[0];
    jitForm.dispatchEvent("submit");
    assert.equal(rootInput.value, "", "root passphrase input must be scrubbed synchronously");

    const ok = await approvePromise;
    assert.equal(ok, true);
    assert.equal(approvedEvents.length, 1);
    assert.equal(approvedEvents[0].roster_seq, 2);
    assert.ok(toasts.length >= 1);
    const toastMsg = typeof toasts[0] === "string" ? toasts[0] : toasts[0].message;
    assertCalmCopy(toastMsg, "approval success toast");

    // After refresh, tablet is active & Verified
    const refreshedTree = panel.renderPanel();
    const verifiedBadges = findAll(
      refreshedTree,
      (n) => n.getAttribute("data-device-roster-verified") === "true",
    );
    assert.equal(verifiedBadges.length, 2);
  } finally {
    tauri.restore();
    restoreDom();
  }
});

test("t1_f24_ui_workspace_key_refresh_modal_renders_stale_revoked_signer_confirmation_warning", async () => {
  const restoreDom = installFakeDom();
  const warning = makeSampleRevokedWarning();
  const rotateCalls = [];

  const tauri = installMockTauri(async (cmd, args) => {
    assert.equal(cmd, "rotate_workspace_wkek");
    rotateCalls.push(args.request);
    if (!args.request.confirm_revoked_signer) {
      throw {
        code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
        message: "confirmation required",
        stale_revoked_signer_warning: warning,
      };
    }
    return {
      workspace_id: "ws_team_alpha",
      previous_wk_version: 2,
      new_wk_version: 3,
      wrapped_device_count: 2,
      recipient_user_count: 2,
      all_pq_hybrid: true,
      wkek_stale: false,
      superseded_manifest_conflict: false,
    };
  });

  try {
    const toasts = [];
    const completed = [];
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_laptop",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      onStateChanged: () => {},
      onToast: (t) => toasts.push(t),
      onRefreshCompleted: (r) => completed.push(r),
    });

    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });

    const firstResult = await modal.submitRefresh();
    assert.equal(firstResult, false);
    assert.equal(rotateCalls.length, 1);
    assert.equal(rotateCalls[0].confirm_revoked_signer, undefined);
    assert.deepEqual(modal.getPendingRevokedSignerWarning(), warning);

    const warningDom = modal.renderModal();
    assert.ok(warningDom);
    const warningBoxes = findAll(
      warningDom,
      (n) => n.getAttribute("data-key-refresh-revoked-signer-warning") === "true",
    );
    assert.equal(warningBoxes.length, 1);
    assert.equal(warningBoxes[0].getAttribute("role"), "alert");
    const boxText = collectDomText(warningBoxes[0]);
    assert.match(boxText, /v2/);
    assert.match(boxText, /usr_dan/);
    assert.match(boxText, /dev_dan_stolen/);
    assert.match(boxText, /#1 \/ #3/);
    assert.match(boxText, /Dec 14, 2026.*UTC/);
    assertCalmCopy(boxText, "revoked signer warning box");

    // Confirm button disabled and programmatic retry blocked until acknowledged
    const confirmBtnBefore = findAll(
      warningDom,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    )[0];
    assert.equal(confirmBtnBefore.disabled, true);
    assert.equal(confirmBtnBefore.textContent, "Continue Refresh");

    const blockedRetry = await modal.submitRefresh();
    assert.equal(blockedRetry, false);
    assert.equal(rotateCalls.length, 1, "unacknowledged retry must not invoke IPC");

    // Check acknowledgment checkbox -> button enables and sends confirm_revoked_signer: true
    const ackBoxes = findAll(
      warningDom,
      (n) => n.getAttribute("data-key-refresh-confirm-revoked-signer") === "true",
    );
    assert.equal(ackBoxes.length, 1);
    ackBoxes[0].checked = true;
    ackBoxes[0].dispatchEvent("change");
    assert.equal(modal.isRevokedSignerAcknowledged(), true);

    const enabledDom = modal.renderModal();
    const confirmBtnAfter = findAll(
      enabledDom,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    )[0];
    assert.equal(confirmBtnAfter.disabled, false);

    const secondResult = await modal.submitRefresh();
    assert.equal(secondResult, true);
    assert.equal(rotateCalls.length, 2);
    assert.equal(rotateCalls[1].confirm_revoked_signer, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(completed.length, 1);
    assert.equal(completed[0].new_wk_version, 3);
    assert.ok(toasts.length >= 1);
    const refreshToastMsg = typeof toasts[0] === "string" ? toasts[0] : toasts[0].message;
    assertCalmCopy(refreshToastMsg, "refresh success toast");

    // Reopening resets warning & acknowledgment state
    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 3,
      staleReason: null,
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(modal.getPendingRevokedSignerWarning(), null);
    assert.equal(modal.isRevokedSignerAcknowledged(), false);
  } finally {
    tauri.restore();
    restoreDom();
  }
});

test("t1_f24_ui_approve_paired_device_ipc_wrapper_sends_exact_command_and_request_shape", async () => {
  const tauri = installMockTauri(async (cmd, args) => {
    if (cmd === "approve_paired_device") {
      return {
        device_id: args.request.device_id,
        status: "active",
        root_generation: 1,
        roster_seq: 4,
        roster_hash_hex: "bb".repeat(32),
        activated_device_ids: ["dev_alice_laptop", args.request.device_id],
        pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        granted_workspace_ids: args.request.workspace_ids_to_grant ?? [],
      };
    }
    if (cmd === "revoke_account_device") {
      return {
        device_id: args.request.device_id,
        status: "revoked",
        revoked_sessions: 1,
        affected_workspace_ids: ["ws_team_alpha"],
        revoked_current_device: false,
      };
    }
    throw new Error(`unexpected cmd: ${cmd}`);
  });

  try {
    const approveReq = {
      device_id: "dev_tablet_2",
      expected_sas_digest: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
      root_passphrase: "RootPass-Wrapper-Test!",
      workspace_ids_to_grant: ["ws_team_alpha", "ws_team_beta"],
      caller_device_id: "dev_alice_laptop",
      expected_session_id: "11111111-2222-4333-8444-555555555555",
    };
    const approveResp = await approvePairedDevice(approveReq);
    assert.equal(tauri.calls[0].cmd, "approve_paired_device");
    assert.deepEqual(tauri.calls[0].args, { request: approveReq });
    assert.equal(approveResp.root_generation, 1);
    assert.equal(approveResp.roster_seq, 4);
    assert.equal(approveResp.roster_hash_hex, "bb".repeat(32));
    assert.deepEqual(approveResp.activated_device_ids, ["dev_alice_laptop", "dev_tablet_2"]);
    assert.equal(approveResp.pairing_sas, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    assert.deepEqual(approveResp.granted_workspace_ids, ["ws_team_alpha", "ws_team_beta"]);

    const revokeReq = {
      device_id: "dev_tablet_2",
      root_passphrase: "RootPass-Wrapper-Test!",
      expected_session_id: "11111111-2222-4333-8444-555555555555",
    };
    const revokeResp = await revokeAccountDevice(revokeReq);
    assert.equal(tauri.calls[1].cmd, "revoke_account_device");
    assert.deepEqual(tauri.calls[1].args, { request: revokeReq });
    assert.equal(revokeResp.status, "revoked");
  } finally {
    tauri.restore();
  }
});

// ============================================================================
// TIER 2 — ADVERSARIAL / STATIC CSP / JARGON / TEARDOWN (5 tests)
// ============================================================================

test("t2_f24_ui_static_strict_csp_zero_innerhtml_zero_inline_style_zero_storage_zero_password_in_panels", () => {
  // Synthetic CRLF normalization verification (windows-latest safety)
  const syntheticCrlf = "const a = 1; // innerHTML\r\n/* localStorage\r\n */\r\nconst b = 2;\r\n";
  assert.equal(stripComments(syntheticCrlf).includes("\r"), false);
  assert.equal(stripComments(syntheticCrlf).includes("innerHTML"), false);
  assert.equal(stripComments(syntheticCrlf).includes("localStorage"), false);

  const tsFiles = fs
    .readdirSync(UI_SRC_DIR)
    .filter((f) => f.endsWith(".ts"))
    .sort();
  assert.ok(tsFiles.length >= 10, "expected UI TS controllers");

  const forbiddenDomStorageRe =
    /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB)\b/;
  const forbiddenInlineStyleRe =
    /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/;
  const cssImportRe = /import\s+["'][^"']+\.css["']/;

  for (const file of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const code = stripComments(raw);
    assert.doesNotMatch(code, forbiddenDomStorageRe, `${file}: forbidden DOM/storage API`);
    assert.doesNotMatch(code, forbiddenInlineStyleRe, `${file}: forbidden inline style`);
    assert.doesNotMatch(code, /Veil Office Suite/i, `${file}: forbidden old brand`);
    assert.doesNotMatch(code, /not yet enabled|coming soon/i, `${file}: placeholder copy`);
    if (file !== "main.ts") {
      assert.doesNotMatch(
        code,
        cssImportRe,
        `${file}: Node-testable controller must not import .css`,
      );
    }
  }

  const indexHtml = fs.readFileSync(path.join(UI_ROOT, "index.html"), "utf8").replace(/\r\n/g, "\n");
  assert.ok(indexHtml.includes("<title>Veil</title>"), "index.html must use Veil title");
  assert.doesNotMatch(indexHtml, forbiddenDomStorageRe, "index.html: forbidden DOM/storage");
  assert.doesNotMatch(indexHtml, forbiddenInlineStyleRe, "index.html: forbidden inline style");
  assert.doesNotMatch(indexHtml, /<style\b/i, "index.html: forbidden <style> tag");

  // Zero type="password" in devicesSettingsPanel.ts & workspaceKeyRefreshModal.ts (and peer panels)
  for (const file of [
    "devicesSettingsPanel.ts",
    "workspaceKeyRefreshModal.ts",
    "workspaceHubModel.ts",
    "shareModal.ts",
    "moveModal.ts",
    "ipc.ts",
  ]) {
    const code = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"));
    assert.doesNotMatch(
      code,
      /type\s*=\s*["']password["']|setAttribute\s*\(\s*["']type["']\s*,\s*["']password["']\s*\)/,
      `${file}: must not render type="password"`,
    );
  }

  // Scoped ban on window.prompt / confirm / fetch / eval / Function / Date.now
  const scopedBannedGlobalsRe =
    /\b(window\.prompt|window\.confirm|window\.fetch|eval\s*\(|new\s+Function\b|Date\.now\s*\()/;
  for (const file of [
    "devicesSettingsPanel.ts",
    "workspaceKeyRefreshModal.ts",
    "workspaceHubModel.ts",
    "ipc.ts",
    "jitAuth.ts",
    "shareModal.ts",
    "moveModal.ts",
  ]) {
    const code = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"));
    assert.doesNotMatch(code, scopedBannedGlobalsRe, `${file}: forbidden global/timer API`);
  }

  // Semantic CSS tokens only + @media print suppression on Story 3 CSS files
  const bareColorRe = /#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(/;
  for (const cssFile of ["devicesSettingsPanel.css", "workspaceKeyRefreshModal.css"]) {
    const css = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, cssFile), "utf8"));
    assert.doesNotMatch(css, bareColorRe, `${cssFile}: bare hex/rgb color forbidden`);
    assert.match(css, /@media\s+print/, `${cssFile}: missing @media print suppression`);
    assert.match(css, /display\s*:\s*none\s*!important/, `${cssFile}: print must hide sensitive UI`);
  }

  // Verify main.ts Story 184 wiring invariants
  const mainSrc = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8"));
  for (const token of [
    "approvePairedDevice",
    "requestRootPassphrase",
    "open_devices_settings",
    "workspaceVerificationAlertCode",
    "devicesSettingsPanel.isRevoking()",
    "devicesSettingsPanel.isApproving()",
  ]) {
    assert.ok(mainSrc.includes(token), `main.ts missing Story 184 wiring token: ${token}`);
  }
  assert.equal(
    mainSrc.includes("devicesSettingsPanel.isBusy()"),
    false,
    "main.ts must check isRevoking()/isApproving() rather than coarse isBusy()",
  );

  // Frozen untouched security & policy files verified intact
  const expectedCsp =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'";
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  assert.equal(tauriConf.app.security.csp, expectedCsp);
  assert.equal(tauriConf.app.withGlobalTauri, false);
  assert.equal(tauriConf.app.security.freezePrototype, true);

  const cap = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"), "utf8"),
  );
  assert.deepEqual(cap.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);

  const securityRs = fs.readFileSync(path.join(DESKTOP_ROOT, "src", "security.rs"), "utf8");
  assert.ok(securityRs.includes("ALLOWED_CAPABILITY_PERMISSIONS"));
  assert.ok(securityRs.includes("'unsafe-eval'"));
  assert.ok(securityRs.includes("'unsafe-inline'"));

  for (const rel of ["scripts/audit-unsafe.sh", "deny.toml", ".cargo/audit.toml"]) {
    const abs = path.join(REPO_ROOT, rel);
    assert.ok(fs.existsSync(abs), `frozen policy file missing: ${rel}`);
    assert.ok(fs.readFileSync(abs, "utf8").trim().length > 0);
  }

  const storageCargo = fs.readFileSync(
    path.join(REPO_ROOT, "crates", "veil-storage", "Cargo.toml"),
    "utf8",
  );
  assert.doesNotMatch(storageCargo, /^\s*veil-crypto\s*=/m);

  const pkg = JSON.parse(fs.readFileSync(UI_PKG_PATH, "utf8"));
  assert.ok(pkg.scripts.test.includes("tests/story184DesktopUi.test.mjs"));
  assert.ok(pkg.scripts.test.includes("tests/story184E2e.test.mjs"));
});

test("t2_f24_ui_static_and_runtime_zero_crypto_jargon_and_zero_path_leakage_on_hostile_server_messages", async () => {
  // Static check across the 8 UI TS controller/model files (excluding ipc.ts wire type literals)
  for (const file of [
    "devicesSettingsPanel.ts",
    "workspaceKeyRefreshModal.ts",
    "workspaceHubModel.ts",
    "workspaceBrowser.ts",
    "jitAuth.ts",
    "moveModal.ts",
    "shareModal.ts",
    "main.ts",
  ]) {
    const code = stripComments(fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"));
    assert.doesNotMatch(code, FORBIDDEN_JARGON_RE, `${file}: forbidden crypto jargon in source`);
  }

  const hostileMessage =
    "AES-GCM AEAD HKDF WKEK DEK X25519 ML-KEM Ed25519 opaque blob DPoP manifest " +
    "/home/alice/.config/veil/identities/usr_1.root.keystore.json " +
    "C:\\Users\\alice\\keystore.json";

  for (const code of ALL_STORY3_CODES) {
    const hostileErr = {
      code,
      message: hostileMessage,
      status: 403,
      ...(code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED"
        ? { stale_revoked_signer_warning: makeSampleRevokedWarning() }
        : {}),
    };
    assertCalmCopy(formatIpcError(hostileErr), `hostile formatIpcError(${code})`);
    assertCalmCopy(
      formatFriendlyKeyRefreshError(hostileErr),
      `hostile formatFriendlyKeyRefreshError(${code})`,
    );
    assertCalmCopy(
      formatFriendlyDeviceError(hostileErr, "approve"),
      `hostile formatFriendlyDeviceError(${code})`,
    );
    assertCalmCopy(
      formatFriendlyShareError(hostileErr, "share"),
      `hostile formatFriendlyShareError(${code})`,
    );
    assertCalmCopy(
      formatFriendlyMoveError(hostileErr, "file"),
      `hostile formatFriendlyMoveError(${code})`,
    );
  }

  // Verify hostile error rendered in DevicesSettingsPanelController & WorkspaceKeyRefreshModalController DOM
  const restoreDom = installFakeDom();
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_a",
        devices: [
          {
            device_id: "dev_b",
            label: "Phone",
            algorithm: "x25519-mlkem768",
            is_post_quantum: true,
            status: "pending_approval",
            is_current_device: false,
            enrolled_at: "2026-12-14T00:00:00Z",
            revoked_at: null,
            roster_verified: false,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        throw new Error("unused");
      },
      approvePairedDevice: async () => {
        throw { code: "IDENTITY_KEY_MISMATCH", message: hostileMessage };
      },
      requestRootPassphrase: async () => "RootPass-HostileTest!",
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthSession(),
      getDeviceId: () => "dev_a",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: async () => {},
      onRefreshAffectedWorkspaces: async () => {},
    });

    await panel.activate();
    panel.requestApproveConfirmation("dev_b");
    panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    await panel.confirmApproveDevice("dev_b");
    const panelDom = panel.renderPanel();
    const errNodes = findAll(panelDom, (n) => n.getAttribute("data-devices-error") === "true");
    assert.equal(errNodes.length, 1);
    assertCalmCopy(collectDomText(errNodes[0]), "hostile devices DOM error");

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw { code: "WKEK_COMMITMENT_INVALID", message: hostileMessage };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_a",
      onStateChanged: () => {},
      onToast: () => {},
    });
    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    await modal.submitRefresh();
    const modalDom = modal.renderModal();
    const modalErr = findAll(modalDom, (n) => n.getAttribute("data-key-refresh-error") === "true");
    assert.equal(modalErr.length, 1);
    assertCalmCopy(collectDomText(modalErr[0]), "hostile modal DOM error");

    const hub = evaluateProtectionHealth(
      makeHealthyProtectionInputs({ workspaceVerificationAlertCode: "WKEK_COMMITMENT_INVALID" }),
    );
    for (const alert of hub.alerts) {
      assertCalmCopy(`${alert.title} ${alert.message}`, "hub alert");
    }
  } finally {
    restoreDom();
  }
});

test("t2_f24_ui_stale_revoked_signer_warning_cancel_or_escape_aborts_without_second_rotate_invoke", async () => {
  const restoreDom = installFakeDom();
  let invokeCount = 0;

  try {
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        invokeCount += 1;
        throw {
          code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
          message: "confirm revoked signer",
          stale_revoked_signer_warning: makeSampleRevokedWarning(),
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // Subcase A: Cancel button click aborts cleanly with strictly 1 rotate invoke
    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(invokeCount, 1);
    assert.ok(modal.getPendingRevokedSignerWarning());

    const domA = modal.renderModal();
    const cancelBtn = findAll(
      domA,
      (n) => n.getAttribute("data-key-refresh-action") === "cancel",
    )[0];
    assert.ok(cancelBtn);
    cancelBtn.dispatchEvent("click");
    assert.equal(modal.isOpen(), false);
    assert.equal(modal.getPendingRevokedSignerWarning(), null);
    assert.equal(modal.isRevokedSignerAcknowledged(), false);
    assert.equal(invokeCount, 1);

    // Subcase B: Escape keydown on role="dialog" calls preventDefault + stopPropagation & closes cleanly
    invokeCount = 0;
    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(invokeCount, 1);
    modal.setRevokedSignerAcknowledged(true);
    assert.equal(modal.isRevokedSignerAcknowledged(), true);

    const domB = modal.renderModal();
    const dialog = findAll(domB, (n) => n.getAttribute("role") === "dialog")[0];
    assert.ok(dialog);
    const ev = dialog.dispatchEvent("keydown", { key: "Escape" });
    assert.equal(ev.defaultPrevented, true);
    assert.equal(ev.propagationStopped, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(modal.getPendingRevokedSignerWarning(), null);
    assert.equal(modal.isRevokedSignerAcknowledged(), false);
    assert.equal(invokeCount, 1);
  } finally {
    restoreDom();
  }
});

test("t2_f24_ui_devices_panel_teardown_on_session_change_or_display_protection_discards_inflight_approval", async () => {
  const restoreDom = installFakeDom();
  try {
    const pendingDevice = {
      device_id: "dev_pending_1",
      label: "Tablet",
      algorithm: "x25519-mlkem768",
      is_post_quantum: true,
      status: "pending_approval",
      is_current_device: false,
      enrolled_at: "2026-12-14T00:00:00Z",
      revoked_at: null,
      roster_verified: false,
    };

    // (a) Explicit teardown("display_protection_blocked") mid-flight discards resolve
    {
      let resolveApprove;
      const toasts = [];
      const approved = [];
      const panel = new DevicesSettingsPanelController({
        listAccountDevices: async () => ({
          current_device_id: "dev_main",
          devices: [pendingDevice],
        }),
        revokeAccountDevice: async () => {
          throw new Error("unused");
        },
        approvePairedDevice: () =>
          new Promise((resolve) => {
            resolveApprove = resolve;
          }),
        requestRootPassphrase: async () => "RootPass-Teardown!",
        runWithJitAuth: async (_opts, fn) => fn(),
        getSession: () => makeAuthSession(),
        getDeviceId: () => "dev_main",
        getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
        resolveWorkspaceLabel: (id) => id,
        onStateChanged: () => {},
        onToast: (t) => toasts.push(t),
        onSelfDeviceRevoked: async () => {},
        onDeviceApproved: (r) => approved.push(r),
        onRefreshAffectedWorkspaces: async () => {},
      });

      await panel.activate();
      panel.requestApproveConfirmation("dev_pending_1");
      panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
      const inflight = panel.confirmApproveDevice("dev_pending_1");
      await Promise.resolve();
      assert.equal(panel.isApproving(), true);

      panel.teardown("display_protection_blocked");
      assert.equal(panel.isApproving(), false);

      resolveApprove({
        device_id: "dev_pending_1",
        status: "active",
        root_generation: 1,
        roster_seq: 2,
        roster_hash_hex: "cc".repeat(32),
        activated_device_ids: ["dev_main", "dev_pending_1"],
        pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        granted_workspace_ids: [],
      });
      const res = await inflight;
      assert.equal(res, false);
      assert.equal(panel.isApproving(), false);
      assert.equal(toasts.length, 0);
      assert.equal(approved.length, 0);
    }

    // (b) expectedSessionId changes mid-flight (both resolve AND reject paths)
    for (const shouldReject of [false, true]) {
      let settle;
      let currentSessionId = "11111111-2222-4333-8444-555555555555";
      const toasts = [];
      let sessionEndedCount = 0;
      const panel = new DevicesSettingsPanelController({
        listAccountDevices: async () => ({
          current_device_id: "dev_main",
          devices: [pendingDevice],
        }),
        revokeAccountDevice: async () => {
          throw new Error("unused");
        },
        approvePairedDevice: () =>
          new Promise((resolve, reject) => {
            settle = shouldReject ? reject : resolve;
          }),
        requestRootPassphrase: async () => "RootPass-SessionSwap!",
        runWithJitAuth: async (_opts, fn) => fn(),
        getSession: () => makeAuthSession({ session_id: currentSessionId }),
        getDeviceId: () => "dev_main",
        getExpectedSessionId: () => currentSessionId,
        resolveWorkspaceLabel: (id) => id,
        onStateChanged: () => {},
        onToast: (t) => toasts.push(t),
        onSelfDeviceRevoked: async () => {},
        onSessionEnded: () => {
          sessionEndedCount += 1;
        },
        onRefreshAffectedWorkspaces: async () => {},
      });

      await panel.activate();
      panel.requestApproveConfirmation("dev_pending_1");
      panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
      const inflight = panel.confirmApproveDevice("dev_pending_1");
      await Promise.resolve();

      // Switch session ID while IPC is in flight
      currentSessionId = "99999999-8888-4777-8666-555555555555";
      if (shouldReject) {
        settle({ code: "session_locked", message: "session ended" });
      } else {
        settle({
          device_id: "dev_pending_1",
          status: "active",
          root_generation: 1,
          roster_seq: 2,
          roster_hash_hex: "dd".repeat(32),
          activated_device_ids: ["dev_main", "dev_pending_1"],
          pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
          granted_workspace_ids: [],
        });
      }
      const res = await inflight;
      assert.equal(res, false);
      assert.equal(sessionEndedCount, 1);
      assert.equal(toasts.length, 0);
      const dom = panel.renderPanel();
      assert.equal(
        findAll(dom, (n) => n.getAttribute("data-devices-error") === "true").length,
        0,
      );
    }

    // (c) isDisplayProtectionBlocked() flips true mid-flight
    {
      let resolveApprove;
      let dpBlocked = false;
      const toasts = [];
      const panel = new DevicesSettingsPanelController({
        listAccountDevices: async () => ({
          current_device_id: "dev_main",
          devices: [pendingDevice],
        }),
        revokeAccountDevice: async () => {
          throw new Error("unused");
        },
        approvePairedDevice: () =>
          new Promise((resolve) => {
            resolveApprove = resolve;
          }),
        requestRootPassphrase: async () => "RootPass-DpBlock!",
        runWithJitAuth: async (_opts, fn) => fn(),
        getSession: () => makeAuthSession(),
        getDeviceId: () => "dev_main",
        getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
        isDisplayProtectionBlocked: () => dpBlocked,
        resolveWorkspaceLabel: (id) => id,
        onStateChanged: () => {},
        onToast: (t) => toasts.push(t),
        onSelfDeviceRevoked: async () => {},
        onRefreshAffectedWorkspaces: async () => {},
      });

      await panel.activate();
      panel.requestApproveConfirmation("dev_pending_1");
      panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
      const inflight = panel.confirmApproveDevice("dev_pending_1");
      await Promise.resolve();

      dpBlocked = true;
      resolveApprove({
        device_id: "dev_pending_1",
        status: "active",
        root_generation: 1,
        roster_seq: 2,
        roster_hash_hex: "ee".repeat(32),
        activated_device_ids: ["dev_main", "dev_pending_1"],
        pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
        granted_workspace_ids: [],
      });
      const res = await inflight;
      assert.equal(res, false);
      assert.equal(toasts.length, 0);
      const dom = panel.renderPanel();
      assert.equal(
        findAll(dom, (n) => n.getAttribute("data-devices-error") === "true").length,
        0,
      );
    }
  } finally {
    restoreDom();
  }
});

test("t2_f24_ui_devices_panel_surfaces_approval_errors_without_locking_out_retry_and_handles_adversarial_primitives", async () => {
  const restoreDom = installFakeDom();
  try {
    const errorsQueue = [
      { code: "DEVICE_PAIRING_SAS_MISMATCH", message: "sas mismatch" },
      { code: "DEVICE_ROSTER_INVALID", message: "roster invalid" },
      { code: "IDENTITY_KEY_MISMATCH", message: "rpk mismatch" },
      { code: "crypto_error", message: "wrong passphrase" },
    ];
    let devices = [
      {
        device_id: "dev_retry_tablet",
        label: "Retry Tablet",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "pending_approval",
        is_current_device: false,
        enrolled_at: "2026-12-14T00:00:00Z",
        revoked_at: null,
        roster_verified: false,
      },
    ];
    let approveCalls = 0;

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_main",
        devices,
      }),
      revokeAccountDevice: async () => {
        throw new Error("unused");
      },
      approvePairedDevice: async () => {
        approveCalls += 1;
        const nextErr = errorsQueue.shift();
        if (nextErr) throw nextErr;
        devices = devices.map((d) => ({ ...d, status: "active", roster_verified: true }));
        return {
          device_id: "dev_retry_tablet",
          status: "active",
          root_generation: 1,
          roster_seq: 2,
          roster_hash_hex: "ff".repeat(32),
          activated_device_ids: ["dev_main", "dev_retry_tablet"],
          pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
          granted_workspace_ids: [],
        };
      },
      requestRootPassphrase: async () => "RootPass-Retry!",
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeAuthSession(),
      getDeviceId: () => "dev_main",
      getExpectedSessionId: () => "11111111-2222-4333-8444-555555555555",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: async () => {},
      onRefreshAffectedWorkspaces: async () => {},
    });

    await panel.activate();
    panel.requestApproveConfirmation("dev_retry_tablet");

    // Empty SAS fails locally before IPC and keeps approval panel open
    assert.equal(await panel.confirmApproveDevice("dev_retry_tablet"), false);
    assert.equal(approveCalls, 0);
    assert.equal(panel.isConfirmingApproval(), true);

    panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    for (let i = 0; i < 4; i += 1) {
      assert.equal(await panel.confirmApproveDevice("dev_retry_tablet"), false);
      assert.equal(panel.isConfirmingApproval(), true, "approval panel must stay open for retry");
      const dom = panel.renderPanel();
      const errs = findAll(dom, (n) => n.getAttribute("data-devices-error") === "true");
      assert.equal(errs.length, 1);
      assertCalmCopy(collectDomText(errs[0]), `retry error #${i}`);
    }

    // 5th attempt succeeds cleanly
    assert.equal(await panel.confirmApproveDevice("dev_retry_tablet"), true);
    assert.equal(approveCalls, 5);
    assert.equal(panel.isConfirmingApproval(), false);

    // Adversarial JS primitives never throw or leak [object Object] / Symbol(
    const hostilePrimitives = [
      null,
      undefined,
      42,
      42n,
      Symbol("secret_sym"),
      Object.create(null),
      {
        toString() {
          throw new Error("boom_to_string");
        },
      },
      {
        code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
        message: "malformed warning",
        stale_revoked_signer_warning: { workspace_id: "", wk_version: -5 },
      },
    ];
    for (const prim of hostilePrimitives) {
      const parsed = parseIpcError(prim);
      if (parsed?.code === "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED") {
        assert.equal(parsed.stale_revoked_signer_warning, undefined);
        assert.equal(extractStaleRevokedSignerWarning(prim), null);
      }
      assertCalmCopy(formatIpcError(prim), "primitive formatIpcError");
      assertCalmCopy(formatFriendlyDeviceError(prim, "approve"), "primitive formatFriendlyDeviceError");
      assertCalmCopy(formatFriendlyKeyRefreshError(prim), "primitive formatFriendlyKeyRefreshError");
      assertCalmCopy(formatFriendlyShareError(prim, "share"), "primitive formatFriendlyShareError");
      assertCalmCopy(formatFriendlyMoveError(prim, "file"), "primitive formatFriendlyMoveError");
    }
  } finally {
    restoreDom();
  }
});

// ============================================================================
// TIER 3 — MULTI-COMPONENT OPERATOR JOURNEYS (2 tests: T3-30, T3-31 / T4-07)
// ============================================================================

test("t3_30_f23_f24_ui_stale_revoked_signer_modal_confirm_and_cancel_clears_hub_and_editor", async () => {
  const restoreDom = installFakeDom();
  let workspaceStale = true;
  let wkVersion = 2;
  let rotateCalls = 0;

  const tauri = installMockTauri(async (cmd, args) => {
    if (cmd === "editor_io_save_document") {
      if (workspaceStale) {
        throw {
          code: "WKEK_EPOCH_STALE",
          message: "workspace encryption epoch is stale",
          status: 409,
        };
      }
      return {
        document_session_id: args.request.document_session_id,
        workspace_id: "ws_team_alpha",
        resource_id: "res_wiki_spec",
        previous_opaque_blob_id: "blob_v2",
        opaque_blob_id: "blob_v3",
        blob_version: "ver_3",
        previous_key_version: 2,
        key_version: 3,
        rotated: true,
        nonce_refreshed: true,
        cipher_suite: "aes-256-gcm",
        document_version: 3,
        plaintext_bytes: 128,
        ciphertext_bytes: 256,
        plaintext_sha256: "11".repeat(32),
        modified_at: "2026-12-14T10:00:00Z",
        revoked_previous_envelopes: 1,
        stored_new_envelopes: 2,
        manifest_revision: 4,
        closed_after_save: false,
        purged_targets: 1,
        key_wrapping_mode: "workspace_wkek",
        wk_version: wkVersion,
      };
    }
    if (cmd === "rotate_workspace_wkek") {
      rotateCalls += 1;
      if (!args.request.confirm_revoked_signer) {
        throw {
          code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
          message: "confirm revoked signer",
          stale_revoked_signer_warning: makeSampleRevokedWarning(),
        };
      }
      workspaceStale = false;
      wkVersion = 3;
      return {
        workspace_id: "ws_team_alpha",
        previous_wk_version: 2,
        new_wk_version: 3,
        wrapped_device_count: 2,
        recipient_user_count: 2,
        all_pq_hybrid: true,
        wkek_stale: false,
        superseded_manifest_conflict: false,
      };
    }
    throw new Error(`unexpected cmd: ${cmd}`);
  });

  try {
    const hubInputs = makeHealthyProtectionInputs();
    hubInputs.activeTree.wkek_stale = true;
    hubInputs.activeTree.wkek_stale_reason = "device_revoked";

    const editorSave = new EditorSaveControlsController();
    const buffer = makeSampleEditorBuffer();
    const saveCallbacks = {
      expectedSessionId: hubInputs.session.session_id,
      documentLabel: "spec.md",
      onRender: () => {},
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {},
      ipc: {
        editorIoSaveDocument: (req) =>
          globalThis.window.__TAURI_INTERNALS__.invoke("editor_io_save_document", { request: req }),
      },
    };

    // 1. Stale workspace fails save with WKEK_EPOCH_STALE -> Editor shows Refresh CTA & Hub shows stale banner
    const failedSave = await editorSave.executeSave("doc_sess_184", undefined, true, saveCallbacks);
    assert.equal(failedSave, null);
    const barBefore = editorSave.renderBar(buffer, false, saveCallbacks);
    assert.equal(
      findAll(barBefore, (n) => n.getAttribute("data-editor-save-error") === "true").length,
      1,
    );
    assert.equal(
      findAll(barBefore, (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys")
        .length,
      1,
    );

    const hubStale = evaluateProtectionHealth(hubInputs);
    assert.ok(hubStale.alerts.some((a) => a.id === "workspace_keys_stale"));

    // 2. Owner opens refresh modal, gets revoked-signer warning, CANCELS first -> 0 extra calls, banners remain
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_laptop",
      getExpectedSessionId: () => hubInputs.session.session_id,
      onStateChanged: () => {},
      onToast: () => {},
      onRefreshCompleted: () => {
        hubInputs.activeTree.wkek_stale = false;
        hubInputs.activeTree.wk_version = 3;
        editorSave.clearStaleKeyError();
      },
    });

    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(rotateCalls, 1);
    modal.close("cancel");
    assert.equal(rotateCalls, 1);
    assert.equal(workspaceStale, true);
    assert.equal(
      findAll(
        editorSave.renderBar(buffer, false, saveCallbacks),
        (n) => n.getAttribute("data-editor-save-error") === "true",
      ).length,
      1,
    );

    // 3. Owner reopens, acknowledges revoked-signer warning, confirms -> clears BOTH Editor & Hub banners
    modal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(rotateCalls, 2);
    modal.setRevokedSignerAcknowledged(true);
    assert.equal(await modal.submitRefresh(), true);
    assert.equal(rotateCalls, 3);
    assert.equal(workspaceStale, false);

    const barAfter = editorSave.renderBar(buffer, false, saveCallbacks);
    assert.equal(
      findAll(barAfter, (n) => n.getAttribute("data-editor-save-error") === "true").length,
      0,
    );
    const hubHealthy = evaluateProtectionHealth(hubInputs);
    assert.equal(hubHealthy.tone, "healthy");
    assert.equal(
      hubHealthy.alerts.some((a) => a.id === "workspace_keys_stale"),
      false,
    );

    // 4. Follow-up editor save succeeds cleanly
    const saved = await editorSave.executeSave("doc_sess_184", undefined, true, saveCallbacks);
    assert.ok(saved);
    assert.equal(saved.wk_version, 3);
    assert.equal(saved.document_version, 3);
  } finally {
    tauri.restore();
    restoreDom();
  }
});

test("t3_31_f24_f23_ui_devices_approve_jit_auth_hub_health_and_full_operator_journey", async () => {
  const restoreDom = installFakeDom();

  // Stateful mock backend representing full T4-07 desktop operator journey
  const nowMs = 1_797_169_800_000;
  let session = makeAuthSession({
    step_up_valid: false,
    step_up_expires_at: null,
    vault_unlocked: false,
  });
  let verificationAlertCode = "IDENTITY_KEY_MISMATCH";
  let workspaceStale = false;
  let devices = [
    {
      device_id: "dev_alice_laptop",
      label: "Alice Laptop",
      algorithm: "x25519-mlkem768",
      is_post_quantum: true,
      status: "active",
      is_current_device: true,
      enrolled_at: "2026-11-01T00:00:00Z",
      revoked_at: null,
      roster_verified: true,
    },
    {
      device_id: "dev_alice_tablet",
      label: "Alice Tablet",
      algorithm: "x25519-mlkem768",
      is_post_quantum: true,
      status: "pending_approval",
      is_current_device: false,
      enrolled_at: "2026-12-14T00:00:00Z",
      revoked_at: null,
      roster_verified: false,
    },
  ];
  const capturedRootPassphrases = [];

  const tauri = installMockTauri(async (cmd, args) => {
    if (cmd === "list_account_devices") {
      return { current_device_id: "dev_alice_laptop", devices };
    }
    if (cmd === "approve_paired_device") {
      assert.equal(session.step_up_valid, true);
      assert.equal(session.vault_unlocked, true);
      capturedRootPassphrases.push(args.request.root_passphrase);
      devices = devices.map((d) =>
        d.device_id === args.request.device_id
          ? { ...d, status: "active", roster_verified: true }
          : d,
      );
      return {
        device_id: args.request.device_id,
        status: "active",
        root_generation: 1,
        roster_seq: 2,
        roster_hash_hex: "12".repeat(32),
        activated_device_ids: ["dev_alice_laptop", "dev_alice_tablet"],
        pairing_sas: args.request.expected_sas_digest,
        granted_workspace_ids: ["ws_team_alpha"],
      };
    }
    if (cmd === "revoke_account_device") {
      assert.equal(typeof args.request.root_passphrase, "string");
      assert.ok(args.request.root_passphrase.length > 0);
      capturedRootPassphrases.push(args.request.root_passphrase);
      devices = devices.map((d) =>
        d.device_id === args.request.device_id
          ? { ...d, status: "revoked", roster_verified: false, revoked_at: "2026-12-14T11:00:00Z" }
          : d,
      );
      workspaceStale = true;
      return {
        device_id: args.request.device_id,
        status: "revoked",
        revoked_sessions: 1,
        affected_workspace_ids: ["ws_team_alpha"],
        revoked_current_device: false,
      };
    }
    if (cmd === "rotate_workspace_wkek") {
      if (!args.request.confirm_revoked_signer) {
        throw {
          code: "WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED",
          message: "revoked signer confirmation needed",
          stale_revoked_signer_warning: makeSampleRevokedWarning({
            signer_user_id: "usr_alice",
            signer_device_id: "dev_alice_tablet",
          }),
        };
      }
      workspaceStale = false;
      return {
        workspace_id: "ws_team_alpha",
        previous_wk_version: 2,
        new_wk_version: 3,
        wrapped_device_count: 1,
        recipient_user_count: 1,
        all_pq_hybrid: true,
        wkek_stale: false,
        superseded_manifest_conflict: false,
      };
    }
    throw new Error(`unexpected cmd: ${cmd}`);
  });

  try {
    const evalHub = () => {
      const inputs = makeHealthyProtectionInputs({
        session,
        workspaceVerificationAlertCode: verificationAlertCode,
      });
      inputs.activeTree.wkek_stale = workspaceStale;
      return evaluateProtectionHealth(inputs);
    };

    // 1. Hub initially shows identity_verification_alert (open_devices_settings)
    const hub1 = evalHub();
    assert.equal(hub1.tone, "danger");
    const idAlert = hub1.alerts.find((a) => a.id === "identity_verification_alert");
    assert.ok(idAlert);
    assert.equal(idAlert.actionKind, "open_devices_settings");

    // 2. Wire real JitAuthCoordinator (using setSession!) + DevicesSettingsPanelController
    const jit = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => {
        session = {
          ...session,
          totp_verified: true,
          step_up_valid: true,
          step_up_expires_at: new Date(nowMs + 300_000).toISOString(),
        };
        return session;
      },
      unlockVault: async () => {
        session = { ...session, vault_unlocked: true };
        return session;
      },
      getDeviceId: () => "dev_alice_laptop",
      nowMs: () => nowMs,
      onStateChanged: () => {},
    });

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) =>
        globalThis.window.__TAURI_INTERNALS__.invoke("list_account_devices", { request: req }),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      approvePairedDevice: (req) => approvePairedDevice(req),
      requestRootPassphrase: (ctx) => jit.requestRootPassphrase(ctx),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => session,
      getDeviceId: () => "dev_alice_laptop",
      getExpectedSessionId: () => session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: async () => {},
      onDeviceApproved: () => {
        verificationAlertCode = null;
      },
      onRefreshAffectedWorkspaces: async () => {},
    });

    await panel.activate();
    const domBefore = panel.renderPanel();
    assertCalmCopy(collectDomText(domBefore), "devices panel before approval");

    // 3. Approve tablet: triggers real JIT vault -> TOTP -> root_passphrase modal sequence
    panel.requestApproveConfirmation("dev_alice_tablet");
    panel.setPairingCodeDraft("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789");
    const approvePromise = panel.confirmApproveDevice("dev_alice_tablet");

    // Step through active JIT modals (vault -> totp -> root_passphrase) cleanly
    for (let step = 0; step < 6; step += 1) {
      await new Promise((r) => setTimeout(r, 0));
      const kind = jit.getActivePromptKind();
      if (!kind) break;
      const m = jit.renderActiveModal();
      assert.ok(m);
      const inputs = findAll(m, (n) => n.tagName === "INPUT");
      assert.ok(inputs.length >= 1);
      if (kind === "vault") {
        inputs[0].value = "VaultPass-Alice-Journey!";
        const form = findAll(m, (n) => n.tagName === "FORM")[0];
        form.dispatchEvent("submit");
        assert.equal(inputs[0].value, "", "JIT vault input must be scrubbed synchronously");
      } else if (kind === "totp") {
        assert.equal(inputs.length, 6, "TOTP modal must render 6 single-digit inputs");
        for (let i = 0; i < 6; i += 1) {
          inputs[i].value = String(i + 1);
          inputs[i].dispatchEvent("input");
        }
      } else if (kind === "root_passphrase") {
        inputs[0].value = "RootPass-Alice-Journey!";
        const form = findAll(m, (n) => n.tagName === "FORM")[0];
        form.dispatchEvent("submit");
        assert.equal(
          inputs[0].value,
          "",
          "JIT root_passphrase input must be scrubbed synchronously",
        );
      }
    }

    assert.equal(await approvePromise, true);
    assert.equal(verificationAlertCode, null);
    assert.equal(evalHub().tone, "healthy");

    // 4. Signed-roster revoke sends root_passphrase & marks workspace stale -> Hub shows workspace_keys_stale
    panel.requestRemoveConfirmation("dev_alice_tablet");
    const revokePromise = panel.confirmRemoveDevice("dev_alice_tablet");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(jit.getActivePromptKind(), "root_passphrase");
    const revokeRootModal = jit.renderActiveModal();
    const revokeRootInput = findAll(
      revokeRootModal,
      (n) => n.getAttribute("data-jit-root-passphrase") === "true",
    )[0];
    revokeRootInput.value = "RootPass-Alice-Journey!";
    findAll(revokeRootModal, (n) => n.tagName === "FORM")[0].dispatchEvent("submit");
    assert.equal(revokeRootInput.value, "");
    assert.equal(await revokePromise, true);
    assert.equal(capturedRootPassphrases.length, 2);

    const hubStale = evalHub();
    assert.ok(hubStale.alerts.some((a) => a.id === "workspace_keys_stale"));

    // 5. Owner runs revoked-signer warning confirmation in WorkspaceKeyRefreshModalController -> Hub healthy
    const refreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => "dev_alice_laptop",
      getExpectedSessionId: () => session.session_id,
      onStateChanged: () => {},
      onToast: () => {},
    });
    refreshModal.open({
      workspaceId: "ws_team_alpha",
      workspaceDisplayName: "Team Alpha",
      wkVersion: 2,
      staleReason: "device_revoked",
      allActiveEnvelopesPqHybrid: true,
    });
    assert.equal(await refreshModal.submitRefresh(), false);
    const warnDom = refreshModal.renderModal();
    assertCalmCopy(collectDomText(warnDom), "journey revoked signer warning DOM");
    refreshModal.setRevokedSignerAcknowledged(true);
    assert.equal(await refreshModal.submitRefresh(), true);

    assert.equal(evalHub().tone, "healthy");
    assert.equal(evalHub().alerts.length, 0);
  } finally {
    tauri.restore();
    restoreDom();
  }
});
