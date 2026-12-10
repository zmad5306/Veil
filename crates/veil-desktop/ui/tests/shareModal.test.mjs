import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  isForbiddenError,
  isSessionEndedError,
  listDocumentAccess,
  revokeDocumentAccess,
  shareDocumentWithUser,
} from "../src/ipc.ts";
import { JitAuthCoordinator } from "../src/jitAuth.ts";
import {
  formatFriendlyShareError,
  formatRevokeSuccessToast,
  formatShareRoleLabel,
  formatShareSuccessToast,
  SHARE_PERMISSION_DENIED_MESSAGE,
  SHARE_SELF_ERROR_MESSAGE,
  ShareModalController,
} from "../src/shareModal.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

const FORBIDDEN_JARGON_RE =
  /\b(envelope|envelopes|DEK|WKEK|ML-KEM|X25519|AEAD|ciphertext)\b/i;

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
    this.placeholder = "";
    this.autocomplete = "";
    this.spellcheck = false;
    this.inputMode = "";
    this.maxLength = -1;
    this.tabIndex = 0;
    this.disabled = false;
    this.selected = false;
    this.open = false;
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

  getBoundingClientRect() {
    return { top: 40, bottom: 80, left: 20, right: 200, width: 180, height: 40 };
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
    const handlers = this.listeners.get(type) ?? [];
    for (const fn of handlers) {
      fn(evt);
    }
    return { prevented, stopped, evt };
  }
}

function installMockDocument() {
  const prevDoc = globalThis.document;
  globalThis.document = {
    activeElement: null,
    createElement: (tag) => new MockNode(tag),
    createElementNS: (ns, tag) => new MockNode(tag, ns),
  };
  return () => {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
    }
  };
}

function findAll(root, predicate, acc = []) {
  if (!root) return acc;
  if (predicate(root)) acc.push(root);
  for (const child of root.children ?? []) {
    findAll(child, predicate, acc);
  }
  return acc;
}

function collectText(node) {
  if (!node) return "";
  let out = node.textContent || "";
  for (const child of node.children ?? []) {
    out += " " + collectText(child);
  }
  return out;
}

function makeSession(overrides = {}) {
  return {
    status: "authenticated",
    server_url: "http://127.0.0.1:8080",
    user_id: "usr_alice",
    username: "alice@veil.test",
    session_id: "sess-share-01",
    role: "user",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev_alice_01",
    open_document_sessions: [],
    ...overrides,
  };
}

function flushMicrotasks() {
  return new Promise((resolve) => setTimeout(resolve, 10));
}

// ---------------------------------------------------------------------------
// 1. IPC Wrapper Contract & isForbiddenError Classification
// ---------------------------------------------------------------------------

test("[#174] IPC wrappers invoke exact snake_case Tauri commands and isForbiddenError excludes TOTP 403s", async () => {
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const calls = [];
  const mockInternals = {
    invoke: async (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "list_document_access") {
        return {
          workspace_id: "ws_1",
          resource_id: "res_1",
          document_grants: [],
          workspace_members: [],
        };
      }
      if (cmd === "share_document_with_user") {
        return {
          workspace_id: "ws_1",
          resource_id: "res_1",
          recipient_user_id: "usr_bob",
          role: "viewer",
          key_version: 1,
          shared_envelopes: 2,
          pq_protected_devices: 1,
          classical_devices: 1,
        };
      }
      if (cmd === "revoke_document_access") {
        return {
          workspace_id: "ws_1",
          resource_id: "res_1",
          recipient_user_id: "usr_bob",
          revoked: true,
          revoked_envelopes: 2,
          has_inherited_workspace_role: false,
        };
      }
      throw new Error(`unexpected command ${cmd}`);
    },
    transformCallback: () => 0,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockInternals };

  try {
    await listDocumentAccess({ workspace_id: "ws_1", resource_id: "res_1" });
    await shareDocumentWithUser({
      workspace_id: "ws_1",
      resource_id: "res_1",
      recipient_user_id: "usr_bob",
      role: "viewer",
      device_id: "dev_alice_01",
    });
    await revokeDocumentAccess({
      workspace_id: "ws_1",
      resource_id: "res_1",
      recipient_user_id: "usr_bob",
    });

    assert.deepEqual(calls, [
      {
        cmd: "list_document_access",
        args: { request: { workspace_id: "ws_1", resource_id: "res_1" } },
      },
      {
        cmd: "share_document_with_user",
        args: {
          request: {
            workspace_id: "ws_1",
            resource_id: "res_1",
            recipient_user_id: "usr_bob",
            role: "viewer",
            device_id: "dev_alice_01",
          },
        },
      },
      {
        cmd: "revoke_document_access",
        args: {
          request: {
            workspace_id: "ws_1",
            resource_id: "res_1",
            recipient_user_id: "usr_bob",
          },
        },
      },
    ]);

    // isForbiddenError classification
    assert.equal(isForbiddenError({ status: 403, code: "FORBIDDEN", message: "denied" }), true);
    assert.equal(isForbiddenError({ status: 403, code: "ADMIN_REQUIRED", message: "denied" }), true);
    assert.equal(isForbiddenError({ code: "capability_denied", message: "denied" }), true);
    assert.equal(isForbiddenError({ code: "ROLE_INSUFFICIENT", message: "denied" }), true);
    assert.equal(isForbiddenError({ code: "NO_ROLE_ASSIGNMENT", message: "denied" }), true);
    assert.equal(isForbiddenError({ code: "EXPLICIT_ABAC_DENY", message: "denied" }), true);
    assert.equal(isForbiddenError({ code: "ABAC_POLICY_NOT_SATISFIED", message: "denied" }), true);

    // Must NOT treat TOTP 403s or unrelated errors as permission-denied
    assert.equal(
      isForbiddenError({ status: 403, code: "TOTP_STEP_UP_REQUIRED", message: "totp" }),
      false,
    );
    assert.equal(
      isForbiddenError({ status: 403, code: "TOTP_STEP_UP_EXPIRED", message: "totp" }),
      false,
    );
    assert.equal(
      isForbiddenError({ status: 403, code: "TOTP_STEP_UP_INVALID", message: "totp" }),
      false,
    );
    assert.equal(
      isForbiddenError({ status: 403, code: "TOTP_ENROLLMENT_REQUIRED", message: "totp" }),
      false,
    );
    assert.equal(isForbiddenError({ status: 401, code: "SESSION_EXPIRED", message: "x" }), false);
    assert.equal(isForbiddenError({ status: 404, code: "NOT_FOUND", message: "x" }), false);
    assert.equal(isForbiddenError({ code: "vault_locked", message: "x" }), false);
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
  }
});

// ---------------------------------------------------------------------------
// 2. Open Modal, List Grants + Inherited Members, Add, Revoke & Toasts
// ---------------------------------------------------------------------------

test("[#174] ShareModalController lists grants & inherited members, adds people, and revokes with honest inherited-access notice", async () => {
  const restore = installMockDocument();
  try {
    let grants = [
      {
        user_id: "usr_bob",
        role: "viewer",
        granted_by: "usr_alice",
        granted_at: "2026-12-09T20:00:00Z",
      },
    ];
    const members = [
      {
        user_id: "usr_alice",
        role: "owner",
        granted_by: "usr_alice",
        granted_at: "2026-12-01T00:00:00Z",
      },
      {
        user_id: "usr_carol",
        role: "viewer",
        granted_by: "usr_alice",
        granted_at: "2026-12-02T00:00:00Z",
      },
    ];

    const toasts = [];
    const jitCalls = [];
    const shareCalls = [];
    const revokeCalls = [];

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => ({
        workspace_id: req.workspace_id,
        resource_id: req.resource_id,
        document_grants: [...grants],
        workspace_members: [...members],
      }),
      shareDocumentWithUser: async (req) => {
        shareCalls.push(req);
        grants = [
          ...grants.filter((g) => g.user_id !== req.recipient_user_id),
          {
            user_id: req.recipient_user_id,
            role: req.role,
            granted_by: "usr_alice",
            granted_at: "2026-12-09T20:10:00Z",
          },
        ];
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          role: req.role,
          key_version: 1,
          shared_envelopes: 2,
          pq_protected_devices: 1,
          classical_devices: 1,
        };
      },
      revokeDocumentAccess: async (req) => {
        revokeCalls.push(req);
        grants = grants.filter((g) => g.user_id !== req.recipient_user_id);
        const inherited = members.find((m) => m.user_id === req.recipient_user_id);
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          revoked: true,
          revoked_envelopes: 2,
          has_inherited_workspace_role: Boolean(inherited),
          inherited_workspace_role: inherited?.role,
        };
      },
      runWithJitAuth: async (options, fn) => {
        jitCalls.push(options);
        return fn();
      },
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: (message, tone) => toasts.push({ message, tone }),
    });

    await controller.open({
      workspaceId: "ws_alpha",
      resourceId: "res_report",
      filename: "Q4_Report.pdf",
    });

    assert.equal(controller.isOpen(), true);
    assert.equal(jitCalls[0].requiresStepUp, true);
    assert.equal(jitCalls[0].requiresVault, false);

    let dom = controller.renderModal();
    const dialog = findAll(dom, (n) => n.getAttribute("role") === "dialog")[0];
    assert.ok(dialog);
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.ok(collectText(dom).includes('Share "Q4_Report.pdf"'));
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(dom)), false);

    // Direct access list shows Bob with Can view + Remove button
    const directSection = findAll(
      dom,
      (n) => n.getAttribute("data-share-section") === "direct",
    )[0];
    assert.ok(collectText(directSection).includes("usr_bob"));
    assert.ok(collectText(directSection).includes("Can view"));
    assert.equal(
      findAll(directSection, (n) => n.getAttribute("data-share-action") === "revoke")
        .length,
      1,
    );

    // Inherited workspace members section is collapsible <details> with ZERO Remove buttons
    const inheritedSection = findAll(
      dom,
      (n) => n.getAttribute("data-share-section") === "inherited",
    )[0];
    const detailsEl = findAll(inheritedSection, (n) => n.tagName === "DETAILS")[0];
    assert.ok(detailsEl);
    assert.ok(collectText(inheritedSection).includes("Workspace members (inherited)"));
    assert.ok(collectText(inheritedSection).includes("usr_alice"));
    assert.ok(collectText(inheritedSection).includes("usr_carol"));
    assert.equal(
      findAll(
        inheritedSection,
        (n) => n.getAttribute("data-share-action") === "revoke",
      ).length,
      0,
    );

    // Empty recipient shows inline validation error without calling share IPC
    const form = findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0];
    form.dispatch("submit");
    await flushMicrotasks();
    assert.equal(shareCalls.length, 0);
    dom = controller.renderModal();
    const valErr = findAll(dom, (n) => n.getAttribute("data-share-error") === "true")[0];
    assert.ok(valErr);

    // Submit Carol with Can edit
    const recipientInput = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    const roleSelect = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "role",
    )[0];
    recipientInput.value = "  usr_carol  ";
    recipientInput.dispatch("input");
    roleSelect.value = "editor";
    roleSelect.dispatch("change");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(shareCalls.length, 1);
    assert.deepEqual(shareCalls[0], {
      workspace_id: "ws_alpha",
      resource_id: "res_report",
      recipient_user_id: "usr_carol",
      role: "editor",
      device_id: "dev_alice_01",
    });
    assert.equal(jitCalls[1].requiresVault, true);
    assert.equal(jitCalls[1].requiresStepUp, true);
    assert.equal(
      toasts[0].message,
      "Shared 'Q4_Report.pdf' with usr_carol (Can edit).",
    );
    assert.equal(toasts[0].tone, "success");

    // Revoke Bob (no workspace role) -> clean success toast
    dom = controller.renderModal();
    const removeBob = findAll(
      dom,
      (n) =>
        n.getAttribute("data-share-action") === "revoke" &&
        n.getAttribute("data-share-user-id") === "usr_bob",
    )[0];
    removeBob.dispatch("click");
    await flushMicrotasks();

    assert.equal(revokeCalls[0].recipient_user_id, "usr_bob");
    assert.equal(toasts[1].message, "Removed access for usr_bob.");
    assert.equal(toasts[1].tone, "success");

    // Revoke Carol (has inherited workspace viewer role) -> honest warning toast
    dom = controller.renderModal();
    const removeCarol = findAll(
      dom,
      (n) =>
        n.getAttribute("data-share-action") === "revoke" &&
        n.getAttribute("data-share-user-id") === "usr_carol",
    )[0];
    removeCarol.dispatch("click");
    await flushMicrotasks();

    assert.ok(toasts[2].message.includes("Removed access for usr_carol."));
    assert.ok(toasts[2].message.includes("inherited workspace access"));
    assert.equal(toasts[2].tone, "warning");

    // Direct access list now shows friendly empty state
    dom = controller.renderModal();
    const emptyDirect = findAll(
      dom,
      (n) => n.getAttribute("data-share-direct-empty") === "true",
    )[0];
    assert.ok(emptyDirect);
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(dom)), false);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// 3. 403 Permission-Denied State & Jargon-Free Error Formatting
// ---------------------------------------------------------------------------

test("[#174] 403 renders exact permission-denied state and hides Add people form; all error copy is jargon-free", async () => {
  const restore = installMockDocument();
  try {
    const controller = new ShareModalController({
      listDocumentAccess: async () => {
        throw {
          status: 403,
          code: "ADMIN_REQUIRED",
          message: "workspace owner or admin role required",
        };
      },
      shareDocumentWithUser: async () => {
        throw new Error("should not be called");
      },
      revokeDocumentAccess: async () => {
        throw new Error("should not be called");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    await controller.open({
      workspaceId: "ws_alpha",
      resourceId: "res_report",
      filename: "Confidential.docx",
    });

    const dom = controller.renderModal();
    const denied = findAll(
      dom,
      (n) => n.getAttribute("data-share-permission-denied") === "true",
    )[0];
    assert.ok(denied);
    assert.ok(collectText(denied).includes(SHARE_PERMISSION_DENIED_MESSAGE));
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-form") === "true").length,
      0,
      "Add people form must be hidden in 403 state",
    );

    // Close button still works
    const closeBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "close",
    )[0];
    closeBtn.dispatch("click");
    assert.equal(controller.isOpen(), false);

    // Verify all error mappings & toast formatters contain zero crypto jargon
    const sampleErrors = [
      { status: 403, code: "FORBIDDEN", message: "envelope access denied" },
      { status: 409, code: "TEAM_POOL_RESOURCE_SHARE_CONFLICT", message: "workspace_wrapped_dek WKEK conflict" },
      { status: 409, code: "ENVELOPE_REVOKED_AT_VERSION", message: "revoked envelope at DEK version 1" },
      { status: 400, code: "PQ_HYBRID_KEM_REQUIRED", message: "ML-KEM-768 X25519 required" },
      { status: 400, code: "INVALID_WRAPPED_ENVELOPE", message: "AEAD ciphertext invalid" },
      { code: "invalid_input", message: "recipient `usr_x` has no active enrolled devices" },
      { code: "crypto_error", message: "X25519 DEK unwrap failed" },
      { code: "storage_conflict", message: "this document uses workspace-wide team access" },
      { status: 404, code: "NOT_FOUND", message: "target user account not found" },
      { status: 500, code: "INTERNAL", message: "unexpected DEK envelope failure" },
    ];
    for (const err of sampleErrors) {
      for (const action of ["list", "share", "revoke"]) {
        const msg = formatFriendlyShareError(err, action);
        assert.equal(
          FORBIDDEN_JARGON_RE.test(msg),
          false,
          `Error text must contain zero crypto jargon: "${msg}"`,
        );
      }
    }
    assert.equal(
      FORBIDDEN_JARGON_RE.test(
        formatShareSuccessToast("Budget.xlsx", "usr_bob", "viewer"),
      ),
      false,
    );
    assert.equal(
      FORBIDDEN_JARGON_RE.test(
        formatRevokeSuccessToast("usr_bob", {
          has_inherited_workspace_role: true,
          inherited_workspace_role: "editor",
        }),
      ),
      false,
    );
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// 4. Real JitAuthCoordinator Orchestration (Vault + TOTP + Cancel + Generation)
// ---------------------------------------------------------------------------

test("[#174] Real JitAuthCoordinator orchestrates TOTP on open, sequential Vault -> TOTP on share with draft preserved, and generation guard on close", async () => {
  const restore = installMockDocument();
  try {
    let session = makeSession({
      step_up_valid: false,
      vault_unlocked: false,
    });
    const totpCodes = [];
    const vaultPassphrases = [];
    const toasts = [];
    let listCalls = 0;
    let shareCalls = 0;
    let revokeCalls = 0;

    const jitAuth = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async (req) => {
        totpCodes.push(req.code);
        session = { ...session, step_up_valid: true };
        return session;
      },
      unlockVault: async (req) => {
        vaultPassphrases.push(req.passphrase);
        session = { ...session, vault_unlocked: true };
        return session;
      },
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onSessionInvalidated: () => {},
      onToast: (m, t) => toasts.push({ m, t }),
    });

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => {
        listCalls += 1;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          document_grants: [
            {
              user_id: "usr_bob",
              role: "viewer",
              granted_by: "usr_alice",
              granted_at: "2026-12-09T20:00:00Z",
            },
          ],
          workspace_members: [],
        };
      },
      shareDocumentWithUser: async (req) => {
        shareCalls += 1;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          role: req.role,
          key_version: 1,
          shared_envelopes: 1,
          pq_protected_devices: 1,
          classical_devices: 0,
        };
      },
      revokeDocumentAccess: async (req) => {
        revokeCalls += 1;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          revoked: true,
          revoked_envelopes: 1,
          has_inherited_workspace_role: false,
        };
      },
      runWithJitAuth: (opts, fn) => jitAuth.runWithJitAuth(opts, fn),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: (m, t) => toasts.push({ m, t }),
    });

    // 4a. Opening when step-up expired prompts TOTP ONLY; cancelling closes Share modal cleanly
    const openCancelPromise = controller.open({
      workspaceId: "ws_alpha",
      resourceId: "res_1",
      filename: "Plan.docx",
    });
    await flushMicrotasks();
    assert.equal(jitAuth.getActivePromptKind(), "totp");
    assert.equal(listCalls, 0);
    jitAuth.cancelActivePrompt("user_cancel");
    await openCancelPromise;
    assert.equal(controller.isOpen(), false, "cancelling initial TOTP must close Share modal");

    // 4b. Opening and completing TOTP loads grants (Vault remains locked!)
    const openPromise = controller.open({
      workspaceId: "ws_alpha",
      resourceId: "res_1",
      filename: "Plan.docx",
    });
    await flushMicrotasks();
    assert.equal(jitAuth.getActivePromptKind(), "totp");
    const totpModal = jitAuth.renderActiveModal();
    const otpInputs = findAll(totpModal, (n) => n.tagName === "INPUT");
    assert.equal(otpInputs.length, 6);
    "123456".split("").forEach((digit, idx) => {
      otpInputs[idx].value = digit;
      otpInputs[idx].dispatch("input");
    });
    await openPromise;
    assert.equal(listCalls, 1);
    assert.equal(vaultPassphrases.length, 0, "open/list must never prompt vault unlock");

    // 4c. Sharing with locked vault + expired step-up runs Vault Unlock FIRST, then TOTP, preserving draft
    session = { ...session, step_up_valid: false, vault_unlocked: false };
    let dom = controller.renderModal();
    const recipientInput = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    const roleSelect = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "role",
    )[0];
    recipientInput.value = "usr_dave";
    recipientInput.dispatch("input");
    roleSelect.value = "editor";
    roleSelect.dispatch("change");

    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    // First prompt must be Vault Unlock (passphrase only)
    assert.equal(jitAuth.getActivePromptKind(), "vault");
    const vaultModal = jitAuth.renderActiveModal();
    const pwInput = findAll(vaultModal, (n) => n.type === "password")[0];
    assert.ok(pwInput);
    pwInput.value = "VaultPass!2026";
    pwInput.dispatch("input");
    findAll(vaultModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await flushMicrotasks();

    // Draft preserved during JIT re-renders!
    dom = controller.renderModal();
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-input") === "recipient")[0].value,
      "usr_dave",
    );
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-input") === "role")[0].value,
      "editor",
    );

    // Second prompt must be TOTP step-up
    assert.equal(jitAuth.getActivePromptKind(), "totp");
    const stepUpModal = jitAuth.renderActiveModal();
    const otp2 = findAll(stepUpModal, (n) => n.tagName === "INPUT");
    "654321".split("").forEach((digit, idx) => {
      otp2[idx].value = digit;
      otp2[idx].dispatch("input");
    });
    await flushMicrotasks();

    assert.equal(vaultPassphrases.length, 1);
    assert.equal(totpCodes.length, 2);
    assert.equal(shareCalls, 1);

    // 4d. Revoke with expired step-up prompts TOTP ONLY (never vault)
    session = { ...session, step_up_valid: false, vault_unlocked: false };
    dom = controller.renderModal();
    const removeBob = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "revoke",
    )[0];
    removeBob.dispatch("click");
    await flushMicrotasks();
    assert.equal(jitAuth.getActivePromptKind(), "totp");
    const revokeTotpModal = jitAuth.renderActiveModal();
    const otp3 = findAll(revokeTotpModal, (n) => n.tagName === "INPUT");
    "777888".split("").forEach((digit, idx) => {
      otp3[idx].value = digit;
      otp3[idx].dispatch("input");
    });
    await flushMicrotasks();
    assert.equal(revokeCalls, 1);
    assert.equal(vaultPassphrases.length, 1, "revoke must never prompt vault unlock");
  } finally {
    restore();
  }
});

test("[#174] Mid-flight modal close discards stale async share responses and emits zero stale toasts", async () => {
  const restore = installMockDocument();
  try {
    let resolveShare = null;
    const toasts = [];
    const controller = new ShareModalController({
      listDocumentAccess: async (req) => ({
        workspace_id: req.workspace_id,
        resource_id: req.resource_id,
        document_grants: [],
        workspace_members: [],
      }),
      shareDocumentWithUser: () =>
        new Promise((resolve) => {
          resolveShare = resolve;
        }),
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: (m, t) => toasts.push({ m, t }),
    });

    await controller.open({
      workspaceId: "ws_alpha",
      resourceId: "res_1",
      filename: "Draft.docx",
    });

    const dom = controller.renderModal();
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    input.value = "usr_bob";
    input.dispatch("input");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(controller.isBusy(), true);
    // Simulate security teardown closing modal mid-flight
    controller.close();
    assert.equal(controller.isOpen(), false);

    resolveShare({
      workspace_id: "ws_alpha",
      resource_id: "res_1",
      recipient_user_id: "usr_bob",
      role: "viewer",
      key_version: 1,
      shared_envelopes: 1,
      pq_protected_devices: 1,
      classical_devices: 0,
    });
    await flushMicrotasks();

    assert.equal(toasts.length, 0, "stale response after close must not emit a toast");
    assert.equal(controller.isOpen(), false);
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// 5. Workspace Hub Context Menu & Details Drawer Entry Points
// ---------------------------------------------------------------------------

test("[#174] Workspace Hub renders Share… in row context menu and Details drawer for editable & view-only files (never folders)", async () => {
  const restore = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const syncSnapshot = {
    workspace_id: "ws_hub_share",
    watching: false,
    state: "synced",
    last_sequence: 1,
    blob_states: {},
    active_conflicts: {},
  };
  const docxEntry = {
    name: "Agreement.docx",
    folder_path: "Contracts",
    virtual_path: "Contracts/Agreement.docx",
    resource_id: "res_docx",
    opaque_blob_id: "blob_docx",
    size_bytes: 1200,
    mime_hint:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    effective_permission: "edit",
    permission_reason: "editable_office_format",
    hydration: "hydrated",
    sync_status: "synced",
    conflict_blobs: [],
  };
  const pdfEntry = {
    name: "Board_Deck.pdf",
    folder_path: "",
    virtual_path: "Board_Deck.pdf",
    resource_id: "res_pdf",
    opaque_blob_id: "blob_pdf",
    size_bytes: 5400,
    mime_hint: "application/pdf",
    effective_permission: "view_only",
    permission_reason: "format_view_only",
    hydration: "hydrated",
    sync_status: "synced",
    conflict_blobs: [],
  };
  const tree = {
    workspace_id: "ws_hub_share",
    display_name: "Finance",
    manifest_revision: 1,
    manifest_blob_id: "blob_m",
    access_mode: "editable",
    total_files: 2,
    total_folders: 1,
    editable_file_count: 1,
    view_only_file_count: 1,
    conflict_file_count: 0,
    unindexed_blobs: [],
    sync_snapshot: syncSnapshot,
    purged_previous_document_sessions: 0,
    entries: [docxEntry, pdfEntry],
    nodes: [
      {
        kind: "folder",
        name: "Contracts",
        path: "Contracts",
        file_count: 1,
        conflict_count: 0,
        children: [
          {
            kind: "file",
            name: docxEntry.name,
            virtual_path: docxEntry.virtual_path,
            resource_id: docxEntry.resource_id,
            opaque_blob_id: docxEntry.opaque_blob_id,
            size_bytes: docxEntry.size_bytes,
            mime_hint: docxEntry.mime_hint,
            effective_permission: docxEntry.effective_permission,
            permission_reason: docxEntry.permission_reason,
            hydration: docxEntry.hydration,
            sync_status: docxEntry.sync_status,
            conflict_blobs: [],
          },
        ],
      },
      {
        kind: "file",
        name: pdfEntry.name,
        virtual_path: pdfEntry.virtual_path,
        resource_id: pdfEntry.resource_id,
        opaque_blob_id: pdfEntry.opaque_blob_id,
        size_bytes: pdfEntry.size_bytes,
        mime_hint: pdfEntry.mime_hint,
        effective_permission: pdfEntry.effective_permission,
        permission_reason: pdfEntry.permission_reason,
        hydration: pdfEntry.hydration,
        sync_status: pdfEntry.sync_status,
        conflict_blobs: [],
      },
    ],
  };

  const mockInternals = {
    invoke: async (cmd) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "discover_workspaces") return { workspaces: [] };
      if (cmd === "get_workspace_sync_state") return syncSnapshot;
      return {};
    },
    transformCallback: () => 0,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = {
    __TAURI_INTERNALS__: mockInternals,
    innerHeight: 900,
  };

  try {
    const shareTargets = [];
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onShareDocument: (target) => {
        shareTargets.push(target);
      },
      requestRender: () => {},
    });

    await controller.openWorkspaceById(tree.workspace_id);
    let root = controller.renderHubWorkspace();

    // Root contains folder "Contracts" and view-only PDF "Board_Deck.pdf"
    const menuTriggers = findAll(root, (n) =>
      n.classList.contains("hub-more-btn"),
    );
    assert.equal(menuTriggers.length, 2);

    // Folder row context menu must NOT contain Share…
    menuTriggers[0].dispatch("click");
    root = controller.renderHubWorkspace();
    assert.equal(
      findAll(root, (n) => n.getAttribute("data-context-action") === "share")
        .length,
      0,
      "folders must not show Share… in context menu",
    );

    // View-only PDF row context menu MUST contain Share… and invoke onShareDocument
    const pdfTrigger = findAll(root, (n) =>
      n.classList.contains("hub-more-btn"),
    )[1];
    pdfTrigger.dispatch("click");
    root = controller.renderHubWorkspace();
    const shareMenuItem = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "share",
    )[0];
    assert.ok(shareMenuItem, "view-only PDF must show Share… in context menu");
    assert.equal(shareMenuItem.disabled, false);
    assert.equal(shareMenuItem.textContent, "Share…");
    shareMenuItem.dispatch("click");
    assert.equal(shareTargets.length, 1);
    assert.equal(shareTargets[0].workspaceId, "ws_hub_share");
    assert.equal(shareTargets[0].resourceId, "res_pdf");
    assert.equal(shareTargets[0].filename, "Board_Deck.pdf");

    // Open Details drawer for PDF -> must contain data-details-action="share"
    const pdfTriggerAgain = findAll(root, (n) =>
      n.classList.contains("hub-more-btn"),
    )[1];
    pdfTriggerAgain.dispatch("click");
    root = controller.renderHubWorkspace();
    const detailsItem = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "details",
    )[0];
    detailsItem.dispatch("click");
    root = controller.renderHubWorkspace();
    const detailsShareBtn = findAll(
      root,
      (n) => n.getAttribute("data-details-action") === "share",
    )[0];
    assert.ok(detailsShareBtn, "Details drawer for file must show Share… button");
    detailsShareBtn.dispatch("click");
    assert.equal(shareTargets.length, 2);
    assert.equal(shareTargets[1].resourceId, "res_pdf");

    // Navigate into Contracts folder -> editable .docx also has Share… in context menu
    const folderTrigger = findAll(root, (n) =>
      n.classList.contains("hub-more-btn"),
    )[0];
    folderTrigger.dispatch("click");
    root = controller.renderHubWorkspace();
    findAll(root, (n) => n.getAttribute("data-context-action") === "open")[0].dispatch(
      "click",
    );
    root = controller.renderHubWorkspace();
    const docxTrigger = findAll(root, (n) =>
      n.classList.contains("hub-more-btn"),
    )[0];
    assert.ok(docxTrigger);
    docxTrigger.dispatch("click");
    root = controller.renderHubWorkspace();
    const docxShareItem = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "share",
    )[0];
    assert.ok(docxShareItem, "editable .docx must show Share… in context menu");
    docxShareItem.dispatch("click");
    assert.equal(shareTargets.length, 3);
    assert.equal(shareTargets[2].resourceId, "res_docx");
    assert.equal(shareTargets[2].filename, "Agreement.docx");
  } finally {
    restore();
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
  }
});

// ---------------------------------------------------------------------------
// 6. Static CSP, Token-Only CSS, Placeholder Removal & main.ts Wiring Audit
// ---------------------------------------------------------------------------

test("[#174] Static CSP, token-only CSS, print suppression, jargon-free copy, and main.ts wiring audit", () => {
  const shareModalTs = fs.readFileSync(
    path.join(UI_SRC_DIR, "shareModal.ts"),
    "utf8",
  );
  const shareModalCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "shareModal.css"),
    "utf8",
  );
  const mainTs = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  // Strict CSP / Node test runner constraints on shareModal.ts
  assert.equal(/\.css["']/.test(shareModalTs), false, "zero .css imports in shareModal.ts");
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML/.test(shareModalTs), false);
  assert.equal(/\.style\.|setAttribute\(\s*["']style["']|createElement\(\s*["']style["']/.test(shareModalTs), false);
  assert.equal(/localStorage|sessionStorage|indexedDB|window\.prompt|fetch\(|Date\.now\(|type\s*=\s*["']password["']/.test(shareModalTs), false);

  // Token-only CSS & @media print suppression
  const cssNoComments = shareModalCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(cssNoComments), false, "zero bare hex in shareModal.css");
  assert.equal(/\brgba?\s*\(/.test(cssNoComments), false, "zero rgb()/rgba() in shareModal.css");
  assert.ok(cssNoComments.includes("@media print"), "shareModal.css must suppress modal under @media print");

  // main.ts wiring & complete removal of placeholder toast
  const legacyShareStubRe = new RegExp(
    `Verified \\u2014 sharing${" "}controls|sharing${" "}controls${" "}for`,
  );
  assert.equal(legacyShareStubRe.test(mainTs), false);
  assert.ok(mainTs.includes('import "./shareModal.css";'));
  assert.ok(mainTs.includes("new ShareModalController("));
  assert.ok(mainTs.includes("shareModal.renderModal()"));
  assert.ok(mainTs.includes("shareModal.isOpen()"));
  assert.ok(mainTs.includes("shareModal.close()"));
  assert.ok(mainTs.includes("onShareDocument:"));

  // Verify refreshSnapshot(), openContextualModal, handleReauthenticate, and workspace purge close shareModal
  const refreshFnStart = mainTs.indexOf("async function refreshSnapshot(");
  assert.notEqual(refreshFnStart, -1, "refreshSnapshot must exist in main.ts");
  const refreshFnSlice = mainTs.slice(refreshFnStart, refreshFnStart + 1100);
  assert.match(
    refreshFnSlice,
    /if\s*\(\s*session\.status\s*!==\s*"authenticated"\s*\)\s*\{[\s\S]*?shareModal\.close\([^)]*\);/,
    "refreshSnapshot() must close shareModal when session.status !== \"authenticated\"",
  );
  assert.match(
    refreshFnSlice,
    /prevSessionId\s*&&\s*session\.session_id\s*!==\s*prevSessionId[\s\S]*?shareModal\.close\(/,
    "refreshSnapshot() must close shareModal on authenticated session_id swap",
  );
  assert.match(
    mainTs,
    /openContextualModal:\s*\(cfg\)\s*=>\s*\{[\s\S]*?shareModal\.close\(/,
    "openContextualModal must close shareModal",
  );
  assert.match(
    mainTs,
    /async function handleReauthenticate\([\s\S]*?shareModal\.close\(/,
    "handleReauthenticate must close shareModal",
  );
  assert.ok(
    mainTs.includes("getCurrentUserId: () => state.session?.user_id"),
    "main.ts must wire getCurrentUserId into ShareModalController",
  );
  assert.ok(
    mainTs.includes("cancelJitPrompt:"),
    "main.ts must wire cancelJitPrompt into ShareModalController",
  );
});

// ---------------------------------------------------------------------------
// 7. Iteration 2 Regression Tests (JIT Stale Generation, Retry/Cancel,
//    Refresh Alert, Double-Click Retry, Role Reset, List 404, Initial Focus)
// ---------------------------------------------------------------------------

test("[#174] Closing or switching modal during pending JIT Vault/TOTP executes 0 stale share/revoke/list IPC calls", async () => {
  const restore = installMockDocument();
  try {
    let session = makeSession({
      step_up_valid: true,
      vault_unlocked: false,
    });
    const shareCalls = [];
    const revokeCalls = [];
    const listCalls = [];

    const jitAuth = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => {
        session = { ...session, step_up_valid: true };
        return session;
      },
      unlockVault: async () => {
        session = { ...session, vault_unlocked: true };
        return session;
      },
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onSessionInvalidated: () => {},
      onToast: () => {},
    });

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => {
        listCalls.push(req);
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          document_grants: [
            {
              user_id: "usr_bob",
              role: "viewer",
              granted_by: "usr_alice",
              granted_at: "2026-12-09T20:00:00Z",
            },
          ],
          workspace_members: [],
        };
      },
      shareDocumentWithUser: async (req) => {
        shareCalls.push(req);
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          role: req.role,
          key_version: 1,
          shared_envelopes: 1,
          pq_protected_devices: 1,
          classical_devices: 0,
        };
      },
      revokeDocumentAccess: async (req) => {
        revokeCalls.push(req);
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          revoked: true,
          revoked_envelopes: 1,
          has_inherited_workspace_role: false,
        };
      },
      runWithJitAuth: (opts, fn) => jitAuth.runWithJitAuth(opts, fn),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // 7a. Share paused in JIT Vault -> close() before Vault completes -> 0 shareDocumentWithUser calls
    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_A",
      filename: "DocA.docx",
    });
    let dom = controller.renderModal();
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    input.value = "usr_external";
    input.dispatch("input");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(jitAuth.getActivePromptKind(), "vault");
    // Simulate workspace purge or settings modal closing shareModal while JIT prompt remains open
    controller.close();
    assert.equal(controller.isOpen(), false);

    // Now user completes the still-mounted Vault prompt
    const vaultModal = jitAuth.renderActiveModal();
    const pwInput = findAll(vaultModal, (n) => n.type === "password")[0];
    pwInput.value = "VaultPass!2026";
    pwInput.dispatch("input");
    findAll(vaultModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await flushMicrotasks();

    assert.equal(
      shareCalls.length,
      0,
      "stale share actionFn must throw JitAuthCancelledError and execute 0 shareDocumentWithUser calls",
    );

    // 7b. Revoke paused in JIT TOTP -> switch to DocB before TOTP completes -> 0 revokeDocumentAccess calls
    session = makeSession({ step_up_valid: true, vault_unlocked: true });
    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_A",
      filename: "DocA.docx",
    });
    session = { ...session, step_up_valid: false };
    dom = controller.renderModal();
    const revokeBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "revoke",
    )[0];
    revokeBtn.dispatch("click");
    await flushMicrotasks();

    assert.equal(jitAuth.getActivePromptKind(), "totp");
    // Switch modal to DocB while DocA revoke is paused in TOTP
    const openDocB = controller.open({
      workspaceId: "ws_1",
      resourceId: "res_B",
      filename: "DocB.docx",
    });
    await flushMicrotasks();

    // Complete the active TOTP prompt
    const totpModal = jitAuth.renderActiveModal();
    const otpInputs = findAll(totpModal, (n) => n.tagName === "INPUT");
    "112233".split("").forEach((digit, idx) => {
      otpInputs[idx].value = digit;
      otpInputs[idx].dispatch("input");
    });
    await openDocB;
    await flushMicrotasks();

    assert.equal(
      revokeCalls.length,
      0,
      "stale revoke actionFn must execute 0 revokeDocumentAccess calls after switching documents",
    );
    assert.equal(
      listCalls.at(-1)?.resource_id,
      "res_B",
      "DocB listDocumentAccess should succeed for the current generation",
    );
  } finally {
    restore();
  }
});

test("[#174] Initial load error -> Retry -> cancel JIT TOTP keeps error+retry state and never renders empty form", async () => {
  const restore = installMockDocument();
  try {
    let session = makeSession({ step_up_valid: true });
    let listAttempts = 0;

    const jitAuth = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => {
        session = { ...session, step_up_valid: true };
        return session;
      },
      unlockVault: async () => session,
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onSessionInvalidated: () => {},
      onToast: () => {},
    });

    const controller = new ShareModalController({
      listDocumentAccess: async () => {
        listAttempts += 1;
        throw { code: "transport_error", message: "offline" };
      },
      shareDocumentWithUser: async () => {
        throw new Error("unused");
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: (opts, fn) => jitAuth.runWithJitAuth(opts, fn),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // Initial load fails with transport error -> shows load error + Try again button
    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Memo.docx",
    });
    assert.equal(listAttempts, 1);

    let dom = controller.renderModal();
    const retryBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "retry",
    )[0];
    assert.ok(retryBtn);

    // Step-up expires before clicking Try again; user cancels the TOTP prompt
    session = { ...session, step_up_valid: false };
    retryBtn.dispatch("click");
    await flushMicrotasks();
    assert.equal(jitAuth.getActivePromptKind(), "totp");
    jitAuth.cancelActivePrompt("user_cancel");
    await flushMicrotasks();

    dom = controller.renderModal();
    assert.equal(controller.isOpen(), true);
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-form") === "true").length,
      0,
      "must NEVER fall through to interactive Add people form when accessList === null",
    );
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-direct-empty") === "true")
        .length,
      0,
      "must NEVER falsely claim no one has direct access when accessList === null",
    );
    const loadErr = findAll(
      dom,
      (n) => n.getAttribute("data-share-load-error") === "true",
    )[0];
    assert.ok(loadErr, "must retain visible load error alert");
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(loadErr)), false);
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-action") === "retry").length,
      1,
      "must retain working Try again button",
    );
  } finally {
    restore();
  }
});

test("[#174] Post-share/post-revoke refresh failure shows jargon-free role=alert + working Refresh button; share resets selectedRole to viewer", async () => {
  const restore = installMockDocument();
  try {
    let failList = false;
    let grants = [
      {
        user_id: "usr_bob",
        role: "viewer",
        granted_by: "usr_alice",
        granted_at: "2026-12-09T20:00:00Z",
      },
    ];

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => {
        if (failList) {
          throw { code: "transport_error", message: "DEK envelope sync dropped" };
        }
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          document_grants: [...grants],
          workspace_members: [],
        };
      },
      shareDocumentWithUser: async (req) => {
        grants = [
          ...grants,
          {
            user_id: req.recipient_user_id,
            role: req.role,
            granted_by: "usr_alice",
            granted_at: "2026-12-09T20:05:00Z",
          },
        ];
        failList = true;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          role: req.role,
          key_version: 1,
          shared_envelopes: 1,
          pq_protected_devices: 1,
          classical_devices: 0,
        };
      },
      revokeDocumentAccess: async (req) => {
        grants = grants.filter((g) => g.user_id !== req.recipient_user_id);
        failList = true;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          revoked: true,
          revoked_envelopes: 1,
          has_inherited_workspace_role: false,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Budget.xlsx",
    });

    // Share with Carol as "editor" -> succeeds, resets BOTH recipientDraft & selectedRole,
    // and post-share refresh fails -> renders visible role="alert" + Refresh button!
    let dom = controller.renderModal();
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    const roleSelect = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "role",
    )[0];
    input.value = "usr_carol";
    input.dispatch("input");
    roleSelect.value = "editor";
    roleSelect.dispatch("change");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    dom = controller.renderModal();
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-input") === "recipient")[0]
        .value,
      "",
      "recipientDraft must reset to empty string after successful share",
    );
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-input") === "role")[0].value,
      "viewer",
      "selectedRole must reset to least-privilege 'viewer' after successful share",
    );

    const refreshAlert = findAll(
      dom,
      (n) => n.getAttribute("data-share-refresh-error") === "true",
    )[0];
    assert.ok(refreshAlert, "post-share refresh failure must render inline role=alert");
    assert.equal(refreshAlert.getAttribute("role"), "alert");
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(refreshAlert)), false);

    // Click Refresh / Try again after network recovers -> clears alert & shows updated list
    failList = false;
    const refreshBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "refresh",
    )[0];
    assert.ok(refreshBtn);
    refreshBtn.dispatch("click");
    await flushMicrotasks();

    dom = controller.renderModal();
    assert.equal(
      findAll(dom, (n) => n.getAttribute("data-share-refresh-error") === "true")
        .length,
      0,
      "successful refresh must clear refresh error alert",
    );
    assert.ok(collectText(dom).includes("usr_carol"));

    // Post-revoke refresh failure also surfaces role="alert" + Refresh button
    const removeBob = findAll(
      dom,
      (n) =>
        n.getAttribute("data-share-action") === "revoke" &&
        n.getAttribute("data-share-user-id") === "usr_bob",
    )[0];
    removeBob.dispatch("click");
    await flushMicrotasks();

    dom = controller.renderModal();
    const postRevokeAlert = findAll(
      dom,
      (n) => n.getAttribute("data-share-refresh-error") === "true",
    )[0];
    assert.ok(postRevokeAlert, "post-revoke refresh failure must render inline role=alert");
    assert.equal(postRevokeAlert.getAttribute("role"), "alert");
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(postRevokeAlert)), false);
  } finally {
    restore();
  }
});

test("[#174] Double-clicking retryBtn dispatches only 1 listDocumentAccess call; list 404 copy & initial focus work cleanly", async () => {
  const restore = installMockDocument();
  try {
    // 1. Verify list 404 copy vs share/revoke 404 copy & security_policy_violation copy
    assert.equal(
      formatFriendlyShareError({ status: 404, code: "NOT_FOUND", message: "missing" }, "list"),
      "This document could not be found.",
    );
    assert.equal(
      formatFriendlyShareError({ status: 404, code: "NOT_FOUND", message: "missing" }, "share"),
      "We could not find that user account. Check the user ID and try again.",
    );
    assert.equal(
      formatFriendlyShareError({ status: 404, code: "NOT_FOUND", message: "missing" }, "revoke"),
      "We could not find that user account. Check the user ID and try again.",
    );
    const secMsg = formatFriendlyShareError(
      { code: "security_policy_violation", message: "mismatched user_id for DEK key" },
      "share",
    );
    assert.equal(FORBIDDEN_JARGON_RE.test(secMsg), false);
    assert.ok(secMsg.includes("device security information"));

    // 2. Double-clicking retryBtn dispatches only 1 concurrent listDocumentAccess call
    let listCallCount = 0;
    let resolveRetry = null;
    const controller = new ShareModalController({
      listDocumentAccess: (req) => {
        listCallCount += 1;
        if (listCallCount === 1) {
          return Promise.reject({ code: "transport_error", message: "offline" });
        }
        return new Promise((resolve) => {
          resolveRetry = () =>
            resolve({
              workspace_id: req.workspace_id,
              resource_id: req.resource_id,
              document_grants: [],
              workspace_members: [],
            });
        });
      },
      shareDocumentWithUser: async () => {
        throw new Error("unused");
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Policy.pdf",
    });
    assert.equal(listCallCount, 1);

    // Initial load error moves initial focus to close button
    let dom = controller.renderModal();
    await flushMicrotasks();
    const errorCloseBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "close",
    )[0];
    assert.equal(
      errorCloseBtn.focused,
      true,
      "initial focus on load error must move into dialog close button",
    );

    // Rapid double-click on retryBtn before re-render dispatches only 1 call
    const retryBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "retry",
    )[0];
    retryBtn.dispatch("click");
    retryBtn.dispatch("click");
    await flushMicrotasks();
    assert.equal(
      listCallCount,
      2,
      "double-clicking retryBtn must dispatch only 1 retry listDocumentAccess call",
    );

    // Resolve retry -> transitions from loading to loaded -> initial focus moves to recipient input
    resolveRetry();
    await flushMicrotasks();
    dom = controller.renderModal();
    await flushMicrotasks();
    const recipientInput = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    assert.equal(
      recipientInput.focused,
      true,
      "initial focus after loading access list must move to recipient input",
    );

    // Subsequent routine render (e.g. draft typing) must NOT steal focus again
    recipientInput.value = "usr_carol";
    recipientInput.dispatch("input");
    const dom2 = controller.renderModal();
    await flushMicrotasks();
    const recipientInput2 = findAll(
      dom2,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    assert.equal(
      recipientInput2.focused,
      false,
      "routine re-render must not steal keyboard focus",
    );
  } finally {
    restore();
  }
});

// ---------------------------------------------------------------------------
// 8. Controller Review Regression Tests (High #3, Medium #5/#6/#7/#8, Low Polish)
// ---------------------------------------------------------------------------

test("[#174] Self-sharing/self-revocation guards, workspace-member badge, and pre-JIT recipient user ID validation", async () => {
  const restore = installMockDocument();
  try {
    let jitInvokeCount = 0;
    let shareCalls = 0;
    let revokeCalls = 0;

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => ({
        workspace_id: req.workspace_id,
        resource_id: req.resource_id,
        document_grants: [
          {
            user_id: "usr_alice",
            role: "owner",
            granted_by: "usr_alice",
            granted_at: "2026-12-09T20:00:00Z",
          },
          {
            user_id: "usr_carol",
            role: "admin",
            granted_by: "usr_alice",
            granted_at: "2026-12-09T20:01:00Z",
          },
        ],
        workspace_members: [
          {
            user_id: "usr_alice",
            role: "owner",
            granted_by: "usr_alice",
            granted_at: "2026-12-01T00:00:00Z",
          },
          {
            user_id: "usr_carol",
            role: "viewer",
            granted_by: "usr_alice",
            granted_at: "2026-12-02T00:00:00Z",
          },
        ],
      }),
      shareDocumentWithUser: async () => {
        shareCalls += 1;
        throw new Error("should not be invoked");
      },
      revokeDocumentAccess: async () => {
        revokeCalls += 1;
        throw new Error("should not be invoked");
      },
      runWithJitAuth: async (_opts, fn) => {
        jitInvokeCount += 1;
        return fn();
      },
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });

    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Roadmap.docx",
    });
    assert.equal(jitInvokeCount, 1);

    let dom = controller.renderModal();

    // Direct access renders "(You)" with NO Remove button for usr_alice, and Owner/Admin labels
    assert.equal(formatShareRoleLabel("owner"), "Owner");
    assert.equal(formatShareRoleLabel("admin"), "Admin");
    assert.equal(formatShareRoleLabel("editor"), "Can edit");
    assert.equal(formatShareRoleLabel("viewer"), "Can view");

    const aliceRow = findAll(
      dom,
      (n) => n.getAttribute("data-share-grant-user") === "usr_alice",
    )[0];
    assert.ok(aliceRow);
    assert.ok(collectText(aliceRow).includes("(You)"));
    assert.ok(collectText(aliceRow).includes("Owner"));
    assert.equal(
      findAll(aliceRow, (n) => n.getAttribute("data-share-action") === "revoke")
        .length,
      0,
      "current user direct grant row must omit Remove button",
    );

    const carolRow = findAll(
      dom,
      (n) => n.getAttribute("data-share-grant-user") === "usr_carol",
    )[0];
    assert.ok(carolRow);
    assert.ok(collectText(carolRow).includes("Admin"));
    assert.equal(
      findAll(
        carolRow,
        (n) => n.getAttribute("data-share-also-workspace-member") === "true",
      ).length,
      1,
      "direct grant who also appears in workspace_members should be badged",
    );
    assert.equal(
      findAll(carolRow, (n) => n.getAttribute("data-share-action") === "revoke")
        .length,
      1,
    );

    // Input enforces maxLength = 128
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    assert.equal(input.maxLength, 128);
    assert.equal(input.getAttribute("maxlength"), "128");

    // Pre-JIT validation rejects malformed IDs / emails / oversized strings without calling runWithJitAuth
    for (const badId of ["bob@example.com", "usr bob", "u".repeat(129), "bad/id"]) {
      input.value = badId;
      input.dispatch("input");
      findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
        "submit",
      );
      await flushMicrotasks();
      assert.equal(jitInvokeCount, 1, `malformed ID "${badId}" must not trigger JIT auth`);
      assert.equal(shareCalls, 0);
      dom = controller.renderModal();
      await flushMicrotasks();
      assert.ok(
        findAll(dom, (n) => n.getAttribute("data-share-error") === "true")[0],
      );
      assert.equal(
        findAll(dom, (n) => n.getAttribute("data-share-input") === "recipient")[0]
          .focused,
        true,
        "validation error must restore focus to recipient input",
      );
    }

    // Self-sharing rejected inline before JIT auth
    const inputForSelf = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    inputForSelf.value = "usr_alice";
    inputForSelf.dispatch("input");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(jitInvokeCount, 1, "self-share must not trigger JIT auth");
    assert.equal(shareCalls, 0);
    dom = controller.renderModal();
    const selfErr = findAll(
      dom,
      (n) => n.getAttribute("data-share-error") === "true",
    )[0];
    assert.equal(collectText(selfErr).trim(), SHARE_SELF_ERROR_MESSAGE);
    assert.equal(revokeCalls, 0);
  } finally {
    restore();
  }
});

test("[#174] Error classification excludes ACCOUNT_SUSPENDED/REVOKED from 403 forbidden, handles 401/session-end with refreshSnapshot, and refreshes on share_partial_failure", async () => {
  const restore = installMockDocument();
  try {
    // Error classification checks
    assert.equal(
      isForbiddenError({ status: 403, code: "ACCOUNT_SUSPENDED", message: "suspended" }),
      false,
    );
    assert.equal(
      isForbiddenError({ status: 403, code: "ACCOUNT_REVOKED", message: "revoked" }),
      false,
    );
    assert.equal(
      isSessionEndedError({ status: 403, code: "ACCOUNT_SUSPENDED", message: "suspended" }),
      true,
    );
    assert.equal(
      isSessionEndedError({ status: 403, code: "ACCOUNT_REVOKED", message: "revoked" }),
      true,
    );
    assert.equal(
      isSessionEndedError({ status: 401, code: "SESSION_REVOKED", message: "revoked" }),
      true,
    );
    assert.equal(
      isSessionEndedError({ status: 401, code: "SESSION_EXPIRED", message: "expired" }),
      true,
    );
    assert.equal(
      isSessionEndedError({ status: 401, code: "TOTP_INVALID_CODE", message: "bad code" }),
      false,
      "invalid TOTP code 401 must NOT be misclassified as session-ended",
    );

    // 1. Server 401 / ACCOUNT_SUSPENDED closes modal AND triggers onSessionEnded (refreshSnapshot)
    let sessionEndedCalls = 0;
    const sessionEndCtrl = new ShareModalController({
      listDocumentAccess: async () => {
        throw { status: 403, code: "ACCOUNT_SUSPENDED", message: "account suspended" };
      },
      shareDocumentWithUser: async () => {
        throw new Error("unused");
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
      onSessionEnded: () => {
        sessionEndedCalls += 1;
      },
    });
    await sessionEndCtrl.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Brief.pdf",
    });
    assert.equal(sessionEndCtrl.isOpen(), false);
    assert.equal(sessionEndedCalls, 1);

    // 2. share_partial_failure surfaces jargon-free warning AND triggers post-error access list refresh
    let listCalls = 0;
    const partialCtrl = new ShareModalController({
      listDocumentAccess: async (req) => {
        listCalls += 1;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          document_grants: [],
          workspace_members: [],
        };
      },
      shareDocumentWithUser: async () => {
        throw {
          code: "share_partial_failure",
          message: "encrypted access updated, role update failed",
        };
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
    });
    await partialCtrl.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Brief.pdf",
    });
    assert.equal(listCalls, 1);

    let dom = partialCtrl.renderModal();
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    input.value = "usr_bob";
    input.dispatch("input");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(listCalls, 2, "share_partial_failure must refresh the access list");
    dom = partialCtrl.renderModal();
    const errEl = findAll(dom, (n) => n.getAttribute("data-share-error") === "true")[0];
    assert.ok(errEl);
    assert.ok(collectText(errEl).includes("partially updated"));
    assert.equal(FORBIDDEN_JARGON_RE.test(collectText(errEl)), false);
  } finally {
    restore();
  }
});

test("[#174] Focus trap wraps Tab/Shift+Tab, close() restores trigger focus, share-owned JIT cancels on close/re-open, and post-mutation JIT cancel shows stale notice", async () => {
  const restore = installMockDocument();
  try {
    // 1. Focus trap + trigger focus restoration
    const triggerBtn = document.createElement("button");
    triggerBtn.focus();
    assert.equal(document.activeElement, triggerBtn);

    const cancelledReasons = [];
    let session = makeSession({ step_up_valid: true, vault_unlocked: true });
    let listAttempt = 0;

    const jitAuth = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => {
        session = { ...session, step_up_valid: true };
        return session;
      },
      unlockVault: async () => {
        session = { ...session, vault_unlocked: true };
        return session;
      },
      getDeviceId: () => "dev_alice_01",
      onStateChanged: () => {},
      onSessionInvalidated: () => {},
      onToast: () => {},
    });

    const controller = new ShareModalController({
      listDocumentAccess: async (req) => {
        listAttempt += 1;
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          document_grants: [],
          workspace_members: [],
        };
      },
      shareDocumentWithUser: async (req) => {
        // Expire step-up right after share so post-mutation refresh prompts TOTP
        session = { ...session, step_up_valid: false };
        return {
          workspace_id: req.workspace_id,
          resource_id: req.resource_id,
          recipient_user_id: req.recipient_user_id,
          role: req.role,
          key_version: 1,
          shared_envelopes: 1,
          pq_protected_devices: 1,
          classical_devices: 0,
        };
      },
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: (opts, fn) => jitAuth.runWithJitAuth(opts, fn),
      getDeviceId: () => "dev_alice_01",
      getCurrentUserId: () => "usr_alice",
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (reason) => {
        cancelledReasons.push(reason);
        jitAuth.cancelActivePrompt(reason);
      },
    });

    await controller.open({
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Spec.docx",
    });
    assert.equal(listAttempt, 1);

    let dom = controller.renderModal();
    const dialog = findAll(dom, (n) => n.getAttribute("role") === "dialog")[0];
    const closeBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "close",
    )[0];
    const doneBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "done",
    )[0];

    // Tab on last focusable element wraps to first (closeBtn)
    doneBtn.focus();
    const tabForward = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabForward.prevented, true);
    assert.equal(document.activeElement, closeBtn);

    // Shift+Tab on first focusable element wraps to last (doneBtn)
    closeBtn.focus();
    const tabBack = dialog.dispatch("keydown", { key: "Tab", shiftKey: true });
    assert.equal(tabBack.prevented, true);
    assert.equal(document.activeElement, doneBtn);

    // 2. Post-mutation refresh JIT cancellation shows stale-list refresh notice
    const input = findAll(
      dom,
      (n) => n.getAttribute("data-share-input") === "recipient",
    )[0];
    input.value = "usr_bob";
    input.dispatch("input");
    findAll(dom, (n) => n.getAttribute("data-share-form") === "true")[0].dispatch(
      "submit",
    );
    await flushMicrotasks();

    assert.equal(jitAuth.getActivePromptKind(), "totp");
    jitAuth.cancelActivePrompt("user_cancel");
    await flushMicrotasks();

    dom = controller.renderModal();
    const staleAlert = findAll(
      dom,
      (n) => n.getAttribute("data-share-refresh-error") === "true",
    )[0];
    assert.ok(staleAlert, "post-mutation JIT cancel must display inline stale-list notice");
    assert.ok(collectText(staleAlert).includes("could not be refreshed"));

    // 3. Closing while a share-owned JIT prompt is active cancels the JIT prompt AND restores focus to triggerBtn
    session = { ...session, step_up_valid: false };
    const retryRefreshBtn = findAll(
      dom,
      (n) => n.getAttribute("data-share-action") === "refresh",
    )[0];
    retryRefreshBtn.dispatch("click");
    await flushMicrotasks();
    assert.equal(jitAuth.getActivePromptKind(), "totp");

    controller.close("workspace_purge");
    await flushMicrotasks();
    assert.equal(controller.isOpen(), false);
    assert.equal(jitAuth.getActivePromptKind(), null);
    assert.deepEqual(cancelledReasons, ["workspace_purge"]);
    assert.equal(
      document.activeElement,
      triggerBtn,
      "closing share modal must restore focus to triggering element",
    );
  } finally {
    restore();
  }
});
