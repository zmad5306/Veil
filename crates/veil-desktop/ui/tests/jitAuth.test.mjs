import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  formatFriendlyAuthError,
  isSessionRefreshAuthError,
  isTotpStepUpError,
  isVaultLockedError,
  refreshSession,
} from "../src/ipc.ts";
import {
  ContextualModalController,
  createSixDigitOtpInput,
  formatLogoutFeedback,
  isJitAuthCancelledError,
  isStepUpWindowActive,
  JitAuthCoordinator,
  renderAuthWizardCard,
  resolveAuthWizardView,
  resolvePostClearAuthStatus,
  shouldRenderWorkspaceShell,
  ToastManager,
} from "../src/jitAuth.ts";
import { shouldTriggerHubSearchShortcut } from "../src/workspaceHubModel.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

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
    this.inputMode = "";
    this.maxLength = -1;
    this.disabled = false;
    this.focused = false;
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
    server_url: "127.0.0.1:8080",
    user_id: "usr_alice",
    username: "alice@veil.test",
    session_id: "sess-wave2-01",
    role: "user",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: false,
    vault_unlocked: true,
    active_device_id: "dev_alice_01",
    open_document_sessions: [],
    ...overrides,
  };
}

test("[#149] 6-digit OTP input supports digit-advance, Backspace, Arrow nav, paste stripping spaces/hyphens, single-flight auto-submit, and immediate DOM clearing", async () => {
  const restore = installMockDocument();
  try {
    const submitted = [];
    let releaseSubmit = null;
    const otp = createSixDigitOtpInput({
      onComplete: (code) => {
        submitted.push(code);
        return new Promise((resolve) => {
          releaseSubmit = resolve;
        });
      },
    });

    assert.equal(otp.inputs.length, 6);
    assert.equal(otp.inputs[0].autocomplete, "one-time-code");
    assert.equal(otp.inputs[1].autocomplete, "off");
    for (let i = 0; i < 6; i += 1) {
      assert.equal(otp.inputs[i].inputMode, "numeric");
      assert.equal(otp.inputs[i].maxLength, 1);
    }

    // Non-digit ignored
    otp.inputs[0].value = "a";
    otp.inputs[0].dispatch("input");
    assert.equal(otp.inputs[0].value, "");

    // Typing digits advances focus
    otp.inputs[0].value = "4";
    otp.inputs[0].dispatch("input");
    assert.equal(otp.inputs[1].focused, true);

    otp.inputs[1].value = "8";
    otp.inputs[1].dispatch("input");
    assert.equal(otp.inputs[2].focused, true);

    // Backspace on empty box 2 moves back and clears box 1
    otp.inputs[2].dispatch("keydown", { key: "Backspace" });
    assert.equal(otp.inputs[1].value, "");
    assert.equal(otp.inputs[1].focused, true);

    // ArrowLeft moves to box 0; ArrowRight moves to box 1
    otp.inputs[0].focused = false;
    otp.inputs[1].dispatch("keydown", { key: "ArrowLeft" });
    assert.equal(otp.inputs[0].focused, true);
    otp.inputs[1].focused = false;
    otp.inputs[0].dispatch("keydown", { key: "ArrowRight" });
    assert.equal(otp.inputs[1].focused, true);

    // Pasting non-digits does not submit
    otp.clear();
    otp.inputs[0].dispatch("paste", {
      clipboardData: { getData: () => "abcdef" },
    });
    assert.equal(submitted.length, 0);
    assert.equal(otp.getCode(), "");

    // Partial paste fills from current index without submitting
    otp.inputs[0].dispatch("paste", {
      clipboardData: { getData: () => "12" },
    });
    assert.equal(otp.getCode(), "12");
    assert.equal(submitted.length, 0);

    // Full formatted paste ("123 456" or "123-456") fills all 6 boxes and auto-submits ONCE,
    // clearing all 6 DOM inputs synchronously BEFORE onComplete settles
    otp.inputs[2].dispatch("paste", {
      clipboardData: { getData: () => "123-456" },
    });
    assert.deepEqual(submitted, ["123456"]);
    for (const box of otp.inputs) {
      assert.equal(
        box.value,
        "",
        "every OTP digit box must be cleared synchronously on auto-submit",
      );
    }

    // Single-flight guard blocks duplicate submit while first submission is in-flight
    assert.equal(otp.triggerSubmitIfComplete(), false);
    assert.equal(submitted.length, 1);

    // Release first submit and verify subsequent 6-digit typed entry works
    releaseSubmit();
    await new Promise((r) => setImmediate(r));

    for (let i = 0; i < 6; i += 1) {
      otp.inputs[i].value = String(i + 1);
      otp.inputs[i].dispatch("input");
    }
    assert.deepEqual(submitted, ["123456", "123456"]);
    for (const box of otp.inputs) {
      assert.equal(box.value, "");
    }
    releaseSubmit();
    await new Promise((r) => setImmediate(r));
  } finally {
    restore();
  }
});

test("[#149] JitAuthCoordinator Path A ('Verify it’s you'): single-factor TOTP modal, 5-min silent reuse, expiry re-prompt, invalid code inline error, and immediate auto-resume", async () => {
  const restore = installMockDocument();
  try {
    let now = Date.parse("2026-12-09T10:00:00Z");
    let session = makeSession({
      step_up_valid: false,
      step_up_expires_at: undefined,
      vault_unlocked: true,
    });
    const verifyCalls = [];
    const toasts = [];
    let stateChanges = 0;

    const coord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async ({ code }) => {
        verifyCalls.push(code);
        if (code === "000000") {
          throw { code: "TOTP_INVALID_CODE", message: "invalid code", status: 401 };
        }
        return {
          ...session,
          step_up_valid: true,
          step_up_expires_at: new Date(now + 5 * 60 * 1000).toISOString(),
        };
      },
      unlockVault: async () => {
        throw new Error("unlockVault must NEVER be called for Path A TOTP step-up");
      },
      onStateChanged: () => {
        stateChanges += 1;
      },
      onToast: (msg, tone) => {
        toasts.push({ msg, tone });
      },
      nowMs: () => now,
    });

    // 1. Trigger action that fails with TOTP_STEP_UP_REQUIRED -> opens "Verify it’s you"
    let actionAttempts = 0;
    const actionPromise = coord.runWithJitAuth(
      { actionContext: "share ‘Q4 Board Packet’" },
      async () => {
        actionAttempts += 1;
        if (!isStepUpWindowActive(session, () => now)) {
          throw {
            code: "TOTP_STEP_UP_REQUIRED",
            message: "step-up required",
            status: 403,
          };
        }
        return "SHARED_OK";
      },
    );
    await new Promise((r) => setImmediate(r));

    assert.equal(coord.getActivePromptKind(), "totp");
    let modal = coord.renderActiveModal();
    assert.ok(modal);
    const modalText = collectText(modal);
    assert.ok(modalText.includes("Verify it’s you"));
    assert.ok(
      modalText.includes(
        "Enter the 6-digit code from your authenticator app to share ‘Q4 Board Packet’.",
      ),
    );
    assert.ok(modalText.includes("Applies for 5 minutes across elevated actions."));
    assert.ok(modalText.includes("Verify & Continue"));
    assert.ok(modalText.includes("Cancel"));

    // Strict single-factor mutual exclusion: ZERO password/passphrase inputs!
    assert.equal(
      findAll(modal, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
      "Verify it’s you modal MUST NEVER render a password/passphrase input",
    );

    // Wrong 6-digit code shows calm inline error without closing modal, clearing all 6 boxes
    let boxes = findAll(modal, (n) => n.classList.contains("otp-digit-box"));
    assert.equal(boxes.length, 6);
    boxes[0].dispatch("paste", { clipboardData: { getData: () => "000000" } });
    await new Promise((r) => setImmediate(r));
    assert.equal(coord.getActivePromptKind(), "totp");
    modal = coord.renderActiveModal();
    const errEl = findAll(modal, (n) => n.getAttribute("data-jit-error") === "true")[0];
    assert.ok(errEl, "expected inline error after wrong TOTP code");
    assert.ok(errEl.textContent.includes("Invalid code"));

    // Valid 6-digit code immediately verifies, closes modal, and auto-resumes blocked action
    boxes = findAll(modal, (n) => n.classList.contains("otp-digit-box"));
    boxes[0].dispatch("paste", { clipboardData: { getData: () => "654321" } });
    const result = await actionPromise;
    assert.equal(result, "SHARED_OK");
    assert.equal(actionAttempts, 2);
    assert.deepEqual(verifyCalls, ["000000", "654321"]);
    assert.equal(coord.isPromptOpen(), false);
    assert.ok(stateChanges > 0);
    assert.ok(toasts.some((t) => t.msg.includes("5 minutes")));

    // 2. Second elevated action within 5-minute window runs SILENTLY (ZERO prompt!)
    now += 2 * 60 * 1000; // +2 min
    const silentResult = await coord.runWithJitAuth(
      { actionContext: "revoke device ‘MacBook Pro’", requiresStepUp: true },
      async () => "REVOKED_SILENTLY",
    );
    assert.equal(silentResult, "REVOKED_SILENTLY");
    assert.equal(verifyCalls.length, 2, "must silently reuse active 5-min step-up window");

    // 3. Advance clock past 5-minute window -> next elevated action re-prompts!
    now += 4 * 60 * 1000; // +6 min total
    const expiredPromise = coord.runWithJitAuth(
      { actionContext: "rotate workspace key", requiresStepUp: true },
      async () => "ROTATED_OK",
    );
    await new Promise((r) => setImmediate(r));
    assert.equal(coord.getActivePromptKind(), "totp");
    const expiredModal = coord.renderActiveModal();
    const expBoxes = findAll(expiredModal, (n) =>
      n.classList.contains("otp-digit-box"),
    );
    expBoxes[0].dispatch("paste", { clipboardData: { getData: () => "112233" } });
    assert.equal(await expiredPromise, "ROTATED_OK");
    assert.equal(verifyCalls.length, 3);
  } finally {
    restore();
  }
});

test("[#149] JitAuthCoordinator Path B ('Unlock Veil'), sequential dual-factor elevation, concurrent coalescing, and Esc/Cancel scrubbing", async () => {
  const restore = installMockDocument();
  try {
    let now = Date.parse("2026-12-09T11:00:00Z");
    let session = makeSession({
      step_up_valid: false,
      vault_unlocked: false,
    });
    const unlockCalls = [];
    const verifyCalls = [];

    const coord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      unlockVault: async ({ passphrase }) => {
        unlockCalls.push(passphrase);
        if (passphrase === "wrong") {
          throw { code: "crypto_error", message: "bad passphrase" };
        }
        return { ...session, vault_unlocked: true };
      },
      verifyTotp: async ({ code }) => {
        verifyCalls.push(code);
        return {
          ...session,
          step_up_valid: true,
          step_up_expires_at: new Date(now + 5 * 60 * 1000).toISOString(),
        };
      },
      onStateChanged: () => {},
      nowMs: () => now,
    });

    // Sequential dual-factor: action first hits vault_locked, then hits TOTP_STEP_UP_REQUIRED!
    let step = 0;
    const dualPromise = coord.runWithJitAuth(
      { actionContext: "save and rotate key for ‘Budget.xlsx’" },
      async () => {
        step += 1;
        if (!session.vault_unlocked) {
          throw { code: "vault_locked", message: "vault is locked" };
        }
        if (!isStepUpWindowActive(session, () => now)) {
          throw { code: "TOTP_STEP_UP_REQUIRED", message: "step up required" };
        }
        return "DUAL_SAVED";
      },
    );
    await new Promise((r) => setImmediate(r));

    // Step 1: ONLY "Unlock Veil" modal (passphrase ONLY — ZERO OTP boxes!)
    assert.equal(coord.getActivePromptKind(), "vault");
    let vaultModal = coord.renderActiveModal();
    assert.ok(collectText(vaultModal).includes("Unlock Veil"));
    assert.equal(
      findAll(vaultModal, (n) => n.classList.contains("otp-digit-box")).length,
      0,
      "Unlock Veil modal MUST NEVER show 6-digit TOTP boxes",
    );

    // Wrong passphrase shows friendly inline error and clears input
    let passInput = findAll(vaultModal, (n) => n.name === "vault_passphrase")[0];
    passInput.value = "wrong";
    findAll(vaultModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.equal(passInput.value, "", "passphrase input cleared synchronously on submit");
    await new Promise((r) => setImmediate(r));
    vaultModal = coord.renderActiveModal();
    assert.ok(
      collectText(vaultModal).includes("Incorrect vault passphrase"),
    );

    // Right passphrase unlocks vault, then action retries and hits TOTP_STEP_UP_REQUIRED -> "Verify it’s you"
    passInput = findAll(vaultModal, (n) => n.name === "vault_passphrase")[0];
    passInput.value = "CorrectVaultPass!2026";
    findAll(vaultModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.equal(passInput.value, "");
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));

    // Step 2: ONLY "Verify it’s you" modal (6-digit OTP ONLY — ZERO password inputs!)
    assert.equal(coord.getActivePromptKind(), "totp");
    const totpModal = coord.renderActiveModal();
    assert.equal(
      findAll(totpModal, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
    );
    const otpBoxes = findAll(totpModal, (n) =>
      n.classList.contains("otp-digit-box"),
    );
    otpBoxes[0].dispatch("paste", { clipboardData: { getData: () => "777888" } });

    assert.equal(await dualPromise, "DUAL_SAVED");
    assert.equal(step, 3);
    assert.deepEqual(unlockCalls, ["wrong", "CorrectVaultPass!2026"]);
    assert.deepEqual(verifyCalls, ["777888"]);

    // Concurrent coalescing: 2 simultaneous TOTP step-up requests share ONE modal
    now += 10 * 60 * 1000;
    const p1 = coord.requestTotpStepUp("action one");
    const p2 = coord.requestTotpStepUp("action two");
    const coalescedModal = coord.renderActiveModal();
    const cBoxes = findAll(coalescedModal, (n) =>
      n.classList.contains("otp-digit-box"),
    );
    cBoxes[0].dispatch("paste", { clipboardData: { getData: () => "999000" } });
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1.step_up_valid, true);
    assert.equal(r2.step_up_valid, true);
    assert.equal(verifyCalls.length, 2, "concurrent requests must coalesce into a single verify_totp call");

    // Cancel / Escape synchronously clears sensitive input and throws JitAuthCancelledError
    session = makeSession({ vault_unlocked: false });
    const cancelPromise = coord.requestVaultUnlock("open ‘Secret.pdf’");
    const cancelModal = coord.renderActiveModal();
    const cancelPassInput = findAll(
      cancelModal,
      (n) => n.name === "vault_passphrase",
    )[0];
    cancelPassInput.value = "TypedBeforeEscape!";
    assert.equal(coord.cancelActivePrompt("escape"), true);
    assert.equal(
      cancelPassInput.value,
      "",
      "Esc/Cancel MUST scrub vault passphrase input synchronously",
    );
    await assert.rejects(cancelPromise, (err) => isJitAuthCancelledError(err));
  } finally {
    restore();
  }
});

test("[#149] 3-step Sign-In Wizard & Calm Lock Screen ('Welcome back — Unlock Veil') enforce single-step separation and secret clearing", () => {
  const restore = installMockDocument();
  try {
    const noop = () => {};
    const status = {
      server_url: "vault.example.test",
      storage_backend: "nextcloud",
      storage_configured: true,
    };

    // Step 1: Unauthenticated -> Email + Password ONLY, ZERO TOTP input, collapsed Connection settings
    assert.equal(resolveAuthWizardView(null), "signin_step1");
    let loginArgs = null;
    const step1 = renderAuthWizardCard({
      session: null,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: (email, password) => {
        loginArgs = { email, password };
      },
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    assert.ok(collectText(step1.card).includes("Sign in to Veil"));
    assert.ok(collectText(step1.card).includes("Connection settings"));
    assert.equal(
      findAll(step1.card, (n) => n.classList.contains("otp-digit-box")).length,
      0,
      "Step 1 must NOT show TOTP digit boxes",
    );
    const emailInput = findAll(step1.card, (n) => n.name === "email")[0];
    const pwInput = findAll(step1.card, (n) => n.name === "password")[0];
    assert.equal(emailInput.value, "alice@veil.test");
    pwInput.value = "AlicePassword!2026";
    findAll(step1.card, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.equal(pwInput.value, "", "Step 1 password input must clear synchronously");
    assert.deepEqual(loginArgs, {
      email: "alice@veil.test",
      password: "AlicePassword!2026",
    });

    // Step 2: PendingTotp -> 6-digit OTP boxes ONLY, ZERO password input
    const pendingSess = makeSession({
      status: "pending_totp",
      vault_unlocked: false,
    });
    assert.equal(resolveAuthWizardView(pendingSess), "signin_step2_totp");
    const step2 = renderAuthWizardCard({
      session: pendingSess,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: noop,
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    assert.equal(
      findAll(step2.card, (n) => n.classList.contains("otp-digit-box")).length,
      6,
    );
    assert.equal(
      findAll(step2.card, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
    );

    // Step 3: Authenticated + vault_unlocked === false -> Unlock Vault ONLY, ZERO TOTP boxes
    const lockedVaultSess = makeSession({
      status: "authenticated",
      vault_unlocked: false,
    });
    assert.equal(resolveAuthWizardView(lockedVaultSess), "signin_step3_vault");
    let unlockArgs = null;
    const step3 = renderAuthWizardCard({
      session: lockedVaultSess,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: noop,
      onVerifyTotp: noop,
      onUnlockVault: (pw, dev) => {
        unlockArgs = { pw, dev };
      },
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    assert.ok(collectText(step3.card).includes("Unlock Vault"));
    assert.equal(
      findAll(step3.card, (n) => n.classList.contains("otp-digit-box")).length,
      0,
    );
    const vInput = findAll(step3.card, (n) => n.name === "vault_passphrase")[0];
    vInput.value = "MyVaultPass!99";
    findAll(step3.card, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.equal(vInput.value, "");
    assert.deepEqual(unlockArgs, { pw: "MyVaultPass!99", dev: undefined });

    // Unlocked workspace -> wizard returns null
    assert.equal(
      resolveAuthWizardView(makeSession({ status: "authenticated", vault_unlocked: true })),
      null,
    );

    // Calm Lock Screen -> exact heading "Welcome back — Unlock Veil" + Switch account
    const lockedSess = makeSession({ status: "locked", vault_unlocked: false });
    assert.equal(resolveAuthWizardView(lockedSess), "lock_screen");
    let switched = false;
    const lockView = renderAuthWizardCard({
      session: lockedSess,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: noop,
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: () => {
        switched = true;
      },
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    assert.ok(collectText(lockView.card).includes("Welcome back — Unlock Veil"));
    const switchBtn = findAll(
      lockView.card,
      (n) => n.getAttribute("data-lock-switch-account") === "true",
    )[0];
    assert.ok(switchBtn);
    switchBtn.dispatch("click");
    assert.equal(switched, true);
  } finally {
    restore();
  }
});

test("[#149] Contextual CRUD Modals, ToastManager, error classifiers, and Cmd/Ctrl+K modifier guards behave cleanly", async () => {
  const restore = installMockDocument();
  try {
    // 1. Contextual CRUD modals
    const ctrl = new ContextualModalController(() => {});
    const events = [];

    ctrl.open({
      kind: "new_folder",
      folderLabel: "Board Room",
      onConfirm: (name) => events.push(["new_folder", name]),
    });
    let modal = ctrl.renderModal();
    assert.ok(collectText(modal).includes("New Folder"));
    assert.equal(findAll(modal, (n) => n.type === "password").length, 0);
    findAll(modal, (n) => n.name === "folder_name")[0].value = "Financials";
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.deepEqual(events[0], ["new_folder", "Financials"]);
    assert.equal(ctrl.isOpen(), false);

    ctrl.open({
      kind: "rename",
      itemName: "Q4_Plan.docx",
      onConfirm: (name) => events.push(["rename", name]),
    });
    modal = ctrl.renderModal();
    const renameInput = findAll(modal, (n) => n.name === "rename_value")[0];
    assert.equal(renameInput.value, "Q4_Plan.docx");
    renameInput.value = "Q4_Final.docx";
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.deepEqual(events[1], ["rename", "Q4_Final.docx"]);

    ctrl.open({
      kind: "delete_confirm",
      itemName: "Old_Notes.md",
      itemKind: "file",
      onConfirm: () => events.push(["delete", "Old_Notes.md"]),
    });
    modal = ctrl.renderModal();
    assert.ok(collectText(modal).includes("Old_Notes.md"));
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.deepEqual(events[2], ["delete", "Old_Notes.md"]);

    ctrl.open({
      kind: "new_office_document",
      format: "xlsx",
      folderLabel: "Board Room",
      onConfirm: (title) => events.push(["new_office_document", title]),
    });
    modal = ctrl.renderModal();
    assert.ok(collectText(modal).includes("New Spreadsheet"));
    assert.equal(findAll(modal, (n) => n.type === "password").length, 0);
    findAll(modal, (n) => n.name === "office_document_title")[0].value = "Q4 Model";
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.deepEqual(events[3], ["new_office_document", "Q4 Model"]);
    assert.equal(ctrl.isOpen(), false);

    // 2. ToastManager auto-dismiss + clearAll
    const host = new MockNode("div");
    const toasts = new ToastManager(30);
    toasts.attachHost(host);
    const id = toasts.show("Saved", "success", 30);
    assert.equal(host.children.length, 1);
    assert.ok(collectText(host).includes("Saved"));
    toasts.dismiss(id);
    assert.equal(host.children.length, 0);

    toasts.show("Folder created", "success", 5000);
    assert.equal(host.children.length, 1);
    toasts.clearAll();
    assert.equal(host.children.length, 0);

    // 3. Error classifiers & friendly error formatting
    assert.equal(isVaultLockedError({ code: "vault_locked", message: "locked" }), true);
    assert.equal(isTotpStepUpError({ code: "TOTP_STEP_UP_REQUIRED", message: "req" }), true);
    assert.equal(isTotpStepUpError({ code: "TOTP_STEP_UP_EXPIRED", message: "exp" }), true);
    assert.equal(isTotpStepUpError({ code: "TOTP_STEP_UP_INVALID", message: "inv" }), true);
    assert.ok(
      formatFriendlyAuthError({ code: "crypto_error", message: "decrypt failed" }, "vault")
        .includes("Incorrect vault passphrase"),
    );

    // 4. Cmd/Ctrl+K shortcut rejects Shift/Alt and active JIT/contextual modals
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: true,
        ctrlKey: false,
        shiftKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: false,
      }),
      false,
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: false,
        ctrlKey: true,
        altKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: false,
      }),
      false,
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: true,
        ctrlKey: false,
        settingsModalOpen: false,
        jitOrContextualModalOpen: true,
        lokCanvasHasFocus: false,
      }),
      false,
    );
  } finally {
    restore();
  }
});

test("[#149] Static Wave 2 security & zero-persistent-passphrase audit across UI modules", () => {
  const jitSrc = fs.readFileSync(path.join(UI_SRC_DIR, "jitAuth.ts"), "utf8");
  const strippedJit = jitSrc
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");

  assert.equal(/\.css["']/.test(strippedJit), false, "jitAuth.ts must have ZERO .css imports");
  assert.equal(/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML/.test(strippedJit), false);
  assert.equal(/\.style\.|setAttribute\(\s*["']style["']/.test(strippedJit), false);
  assert.equal(/localStorage|sessionStorage|indexedDB/i.test(strippedJit), false);
  assert.equal(/window\.prompt\s*\(|createObjectURL|https?:\/\//i.test(strippedJit), false);
  assert.equal(/\bDate\.now\s*\(/.test(strippedJit), false, "jitAuth.ts must avoid Date.now()");

  // Zero persistent passphrase inputs in unlocked workspace/editor modules
  for (const filename of [
    "workspaceBrowser.ts",
    "editorSaveControls.ts",
    "lokCanvas.ts",
    "markdownWiki.ts",
  ]) {
    const src = fs
      .readFileSync(path.join(UI_SRC_DIR, filename), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    assert.equal(
      /\.type\s*=\s*["']password["']/.test(src),
      false,
      `${filename} must contain ZERO persistent password/passphrase inputs in Wave 2`,
    );
  }

  // Verify main.ts auth handlers have single-flight guards, Lock Screen status preservation,
  // and full session flag reset in clearLocalActiveSessionState
  const mainSrc = fs
    .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
    .replace(/\r\n/g, "\n");
  const sliceTopLevelFunction = (src, fnSig) => {
    const start = src.indexOf(fnSig);
    assert.notEqual(start, -1, `expected ${fnSig} in main.ts`);
    const nextFnMatch = /\n(?:async\s+)?function\s+/.exec(
      src.slice(start + 1),
    );
    const end = nextFnMatch ? start + 1 + nextFnMatch.index : src.length;
    return src.slice(start, end);
  };
  for (const fnSig of [
    "async function handleLogin(",
    "async function handleVerifyTotp(",
    "async function handleUnlockVault(",
  ]) {
    const bodyHead = sliceTopLevelFunction(mainSrc, fnSig).slice(0, 400);
    assert.ok(
      bodyHead.includes("if (state.busy)"),
      `${fnSig} must guard re-entrancy with if (state.busy)`,
    );
  }
  const loginSlice = sliceTopLevelFunction(
    mainSrc,
    "async function handleLogin(",
  );
  assert.ok(
    loginSlice.includes("resolvePostClearAuthStatus(state.session?.status)"),
    "handleLogin must preserve locked status via resolvePostClearAuthStatus",
  );
  const clearSlice = sliceTopLevelFunction(
    mainSrc,
    "function clearLocalActiveSessionState(",
  );
  for (const fieldReset of [
    "totp_verified: false",
    "step_up_valid: false",
    "vault_unlocked: false",
    "access_expires_at: undefined",
    "step_up_expires_at: undefined",
  ]) {
    assert.ok(
      clearSlice.includes(fieldReset),
      `clearLocalActiveSessionState must reset ${fieldReset}`,
    );
  }
});

test("[#149] Step 2 OTP single-flight race (6th digit + Enter + form submit) and Step 1 / Lock Screen / Step 3 rapid double-submit fire exactly once", async () => {
  const restore = installMockDocument();
  try {
    const noop = () => {};
    const status = {
      server_url: "vault.example.test",
      storage_backend: "nextcloud",
      storage_configured: true,
    };

    // 1. Step 2: rapid 6th-digit input + Enter keydown + form submit invokes onVerifyTotp ONCE with "123456" (never "")
    const verifyCalls = [];
    let releaseVerify = null;
    const step2 = renderAuthWizardCard({
      session: makeSession({ status: "pending_totp", vault_unlocked: false }),
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: noop,
      onVerifyTotp: (code) => {
        verifyCalls.push(code);
        return new Promise((resolve) => {
          releaseVerify = resolve;
        });
      },
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    const boxes = findAll(step2.card, (n) => n.classList.contains("otp-digit-box"));
    const step2Form = findAll(step2.card, (n) => n.tagName === "FORM")[0];
    assert.equal(boxes.length, 6);

    for (let i = 0; i < 6; i += 1) {
      boxes[i].value = String(i + 1);
      boxes[i].dispatch("input");
    }
    // Rapid Enter keydown on box 5 while in-flight MUST preventDefault
    const enterRes = boxes[5].dispatch("keydown", { key: "Enter" });
    assert.equal(
      enterRes.prevented,
      true,
      "Enter keydown while OTP is submitting MUST call event.preventDefault()",
    );
    // Rapid Verify click / form submit while in-flight MUST NOT fire duplicate or empty calls
    step2Form.dispatch("submit");
    step2Form.dispatch("submit");
    assert.deepEqual(verifyCalls, ["123456"]);

    releaseVerify();
    await new Promise((r) => setImmediate(r));

    // Submitting Step 2 with incomplete code focuses first empty box and never sends ""
    boxes[0].value = "9";
    boxes[0].dispatch("input");
    boxes[1].focused = false;
    step2Form.dispatch("submit");
    assert.equal(boxes[1].focused, true);
    assert.deepEqual(verifyCalls, ["123456"]);

    // 2. Step 1 rapid double-submit invokes onLogin ONCE
    const step1Calls = [];
    let releaseStep1 = null;
    const step1 = renderAuthWizardCard({
      session: null,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: (email, password) => {
        step1Calls.push({ email, password });
        return new Promise((resolve) => {
          releaseStep1 = resolve;
        });
      },
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    const step1Pw = findAll(step1.card, (n) => n.name === "password")[0];
    const step1Form = findAll(step1.card, (n) => n.tagName === "FORM")[0];
    step1Pw.value = "MySecret!1";
    step1Form.dispatch("submit");
    step1Form.dispatch("submit");
    assert.deepEqual(step1Calls, [
      { email: "alice@veil.test", password: "MySecret!1" },
    ]);
    releaseStep1();
    await new Promise((r) => setImmediate(r));

    // 3. Calm Lock Screen rapid double-submit invokes onLogin ONCE & auto-focuses passwordInput
    const lockCalls = [];
    let releaseLockLogin = null;
    const lockCard = renderAuthWizardCard({
      session: makeSession({ status: "locked", vault_unlocked: false }),
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: (email, password) => {
        lockCalls.push({ email, password });
        return new Promise((resolve) => {
          releaseLockLogin = resolve;
        });
      },
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    await Promise.resolve();
    const lockPw = findAll(lockCard.card, (n) => n.name === "password")[0];
    assert.equal(
      lockPw.focused,
      true,
      "Lock Screen must auto-focus passwordInput when rememberedEmail is pre-filled",
    );
    const lockForm = findAll(lockCard.card, (n) => n.tagName === "FORM")[0];
    lockPw.value = "UnlockPass!2";
    lockForm.dispatch("submit");
    lockForm.dispatch("submit");
    assert.deepEqual(lockCalls, [
      { email: "alice@veil.test", password: "UnlockPass!2" },
    ]);
    releaseLockLogin();
    await new Promise((r) => setImmediate(r));

    // 3b. Synchronous (non-Promise) return resets submitted flag so retry is never wedged (L3)
    const syncCalls = [];
    const syncCard = renderAuthWizardCard({
      session: null,
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: (email, password) => {
        syncCalls.push({ email, password });
      },
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    const syncPw = findAll(syncCard.card, (n) => n.name === "password")[0];
    const syncForm = findAll(syncCard.card, (n) => n.tagName === "FORM")[0];
    syncPw.value = "FirstSync!1";
    syncForm.dispatch("submit");
    syncPw.value = "SecondSync!2";
    syncForm.dispatch("submit");
    assert.deepEqual(syncCalls, [
      { email: "alice@veil.test", password: "FirstSync!1" },
      { email: "alice@veil.test", password: "SecondSync!2" },
    ]);

    // 4. Step 3 rapid double-submit invokes onUnlockVault ONCE
    const step3Calls = [];
    let releaseStep3 = null;
    const step3 = renderAuthWizardCard({
      session: makeSession({ status: "authenticated", vault_unlocked: false }),
      status,
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: null,
      onLogin: noop,
      onVerifyTotp: noop,
      onUnlockVault: (passphrase) => {
        step3Calls.push(passphrase);
        return new Promise((resolve) => {
          releaseStep3 = resolve;
        });
      },
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    const step3Pw = findAll(step3.card, (n) => n.name === "vault_passphrase")[0];
    const step3Form = findAll(step3.card, (n) => n.tagName === "FORM")[0];
    step3Pw.value = "VaultPass!3";
    step3Form.dispatch("submit");
    step3Form.dispatch("submit");
    assert.deepEqual(step3Calls, ["VaultPass!3"]);
    releaseStep3();
    await new Promise((r) => setImmediate(r));
  } finally {
    restore();
  }
});

test("[#149] createSixDigitOtpInput rejecting async onComplete resets submitting cleanly with zero unhandledRejection events", async () => {
  const restore = installMockDocument();
  const unhandled = [];
  const onUnhandled = (reason) => {
    unhandled.push(reason);
  };
  process.on("unhandledRejection", onUnhandled);
  try {
    const calls = [];
    const otp = createSixDigitOtpInput({
      onComplete: async (code) => {
        calls.push(code);
        throw new Error("TOTP_INVALID_CODE");
      },
    });
    assert.equal(otp.isSubmitting(), false);

    otp.inputs[0].dispatch("paste", {
      clipboardData: { getData: () => "123456" },
    });
    assert.equal(otp.isSubmitting(), true);
    assert.deepEqual(calls, ["123456"]);

    // Flush microtasks + macrotask tick so any unhandledRejection would surface
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(
      otp.isSubmitting(),
      false,
      "submitting flag must reset to false after async onComplete rejects",
    );
    assert.equal(
      unhandled.length,
      0,
      "rejecting async onComplete must trigger 0 unhandledRejection events",
    );

    // Subsequent valid 6-digit entry still works after rejection recovery
    otp.inputs[0].dispatch("paste", {
      clipboardData: { getData: () => "654321" },
    });
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(calls, ["123456", "654321"]);
    assert.equal(otp.isSubmitting(), false);
    assert.equal(unhandled.length, 0);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    restore();
  }
});

test("[#149] resolvePostClearAuthStatus preserves Calm Lock Screen ('locked') on failed password re-entry", () => {
  const restore = installMockDocument();
  try {
    assert.equal(resolvePostClearAuthStatus("locked"), "locked");
    assert.equal(resolvePostClearAuthStatus("unauthenticated"), "unauthenticated");
    assert.equal(resolvePostClearAuthStatus("authenticated"), "unauthenticated");
    assert.equal(resolvePostClearAuthStatus("pending_totp"), "unauthenticated");
    assert.equal(resolvePostClearAuthStatus(null), "unauthenticated");
    assert.equal(resolvePostClearAuthStatus(undefined), "unauthenticated");

    // Simulate failed password re-entry from Calm Lock Screen: status stays "locked",
    // view stays "lock_screen" with "Welcome back — Unlock Veil", inline error, and "Switch account".
    const lockedAfterClear = {
      ...makeSession({ status: "locked", vault_unlocked: true, step_up_valid: true }),
      status: resolvePostClearAuthStatus("locked"),
      totp_verified: false,
      step_up_valid: false,
      vault_unlocked: false,
      access_expires_at: undefined,
      step_up_expires_at: undefined,
      open_document_sessions: [],
    };
    assert.equal(resolveAuthWizardView(lockedAfterClear), "lock_screen");
    const noop = () => {};
    const card = renderAuthWizardCard({
      session: lockedAfterClear,
      status: {
        server_url: "vault.example.test",
        storage_backend: "nextcloud",
        storage_configured: true,
      },
      lastEmail: "alice@veil.test",
      busy: false,
      inlineError: "Incorrect email or password. Please try again.",
      onLogin: noop,
      onVerifyTotp: noop,
      onUnlockVault: noop,
      onSwitchAccount: noop,
      onSignOut: noop,
      onOpenSecuritySettings: noop,
      populateProtectedPill: noop,
    });
    const text = collectText(card.card);
    assert.ok(text.includes("Welcome back — Unlock Veil"));
    assert.ok(text.includes("Incorrect email or password. Please try again."));
    assert.ok(
      findAll(card.card, (n) => n.getAttribute("data-lock-switch-account") === "true")
        .length === 1,
      "Lock Screen must retain Switch account button after failed password attempt",
    );
  } finally {
    restore();
  }
});

test("[#149] M1: JitAuthCoordinator fails closed on lock/session-switch races and recovers cleanly on mid-modal session_locked", async () => {
  const restore = installMockDocument();
  try {
    // 1. Session locks while an action fails with vault_locked -> must NOT open JIT modal or retry action.
    let session = makeSession({
      session_id: "sess_alice_1",
      status: "authenticated",
      vault_unlocked: true,
    });
    let invalidatedCount = 0;
    const coord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => session,
      unlockVault: async () => session,
      onStateChanged: () => {},
      onSessionInvalidated: () => {
        invalidatedCount += 1;
      },
    });

    let actionCalls = 0;
    await assert.rejects(
      () =>
        coord.runWithJitAuth({ actionContext: "open ‘Board.docx’" }, async () => {
          actionCalls += 1;
          session = makeSession({
            session_id: "sess_alice_1",
            status: "locked",
            vault_unlocked: false,
          });
          throw { code: "vault_locked", message: "vault locked" };
        }),
      (err) => isJitAuthCancelledError(err) && err.reason === "session_ended",
    );
    assert.equal(actionCalls, 1);
    assert.equal(coord.isPromptOpen(), false);

    // 2. Cross-account session_id switch while a JIT modal is open -> must NOT re-invoke actionFn under new session!
    session = makeSession({
      session_id: "sess_alice_1",
      status: "authenticated",
      vault_unlocked: false,
    });
    let switchedActionCalls = 0;
    const switchPromise = coord.runWithJitAuth(
      { actionContext: "share ‘Q4.pdf’", requiresVault: true },
      async () => {
        switchedActionCalls += 1;
        return "should-not-run";
      },
    );
    assert.equal(coord.isPromptOpen(), true);
    const unlockCoord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => {
        throw { code: "session_locked", message: "expired" };
      },
      unlockVault: async () => {
        // Simulate server returning a different session_id (e.g. account switch race)
        return makeSession({
          session_id: "sess_bob_2",
          status: "authenticated",
          vault_unlocked: true,
        });
      },
      onStateChanged: () => {},
      onSessionInvalidated: () => {
        invalidatedCount += 1;
      },
    });
    coord.cancelActivePrompt("test_cleanup");
    await assert.rejects(() => switchPromise, isJitAuthCancelledError);

    let bobCalls = 0;
    const crossSessionPromise = unlockCoord.runWithJitAuth(
      { actionContext: "share ‘Q4.pdf’", requiresVault: true },
      async () => {
        bobCalls += 1;
        return "leaked";
      },
    );
    const modal = unlockCoord.renderActiveModal();
    assert.ok(modal);
    const pwInput = findAll(modal, (n) => n.name === "vault_passphrase")[0];
    const form = findAll(modal, (n) => n.tagName === "FORM")[0];
    pwInput.value = "pass123";
    form.dispatch("submit");
    await assert.rejects(
      () => crossSessionPromise,
      (err) => isJitAuthCancelledError(err) && err.reason === "session_ended",
    );
    assert.equal(
      bobCalls,
      0,
      "actionFn must NEVER execute after session_id changes mid-JIT-auth",
    );

    // 3. Mid-modal verifyTotp returning session_locked cancels modal and invokes onSessionInvalidated.
    session = makeSession({
      session_id: "sess_alice_3",
      status: "authenticated",
      vault_unlocked: true,
      step_up_valid: false,
    });
    const totpPromise = unlockCoord.runWithJitAuth(
      { actionContext: "rotate key", requiresStepUp: true },
      async () => "never",
    );
    const totpModal = unlockCoord.renderActiveModal();
    assert.ok(totpModal);
    const boxes = findAll(totpModal, (n) => n.classList.contains("otp-digit-box"));
    assert.equal(boxes.length, 6);
    boxes[0].dispatch("paste", {
      clipboardData: { getData: () => "123456" },
    });
    await assert.rejects(
      () => totpPromise,
      (err) => isJitAuthCancelledError(err) && err.reason === "session_ended",
    );
    assert.equal(unlockCoord.isPromptOpen(), false);
    assert.equal(invalidatedCount, 1);
  } finally {
    restore();
  }
});

test("[#149] M3 & L1: isPromptBusy tracks in-flight JIT submission and main.ts/markdownWiki.ts enforce busy & watermark guards", async () => {
  const restore = installMockDocument();
  try {
    let session = makeSession({
      session_id: "sess_busy",
      status: "authenticated",
      vault_unlocked: false,
    });
    let resolveUnlock = null;
    const coord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => session,
      unlockVault: () =>
        new Promise((resolve) => {
          resolveUnlock = resolve;
        }),
      onStateChanged: () => {},
    });

    const pending = coord.requestVaultUnlock("open ‘Plan.docx’");
    assert.equal(coord.isPromptOpen(), true);
    assert.equal(coord.isPromptBusy(), false);

    const modal = coord.renderActiveModal();
    assert.ok(modal);
    const pwInput = findAll(modal, (n) => n.name === "vault_passphrase")[0];
    const form = findAll(modal, (n) => n.tagName === "FORM")[0];
    pwInput.value = "MyVaultPass!";
    form.dispatch("submit");

    assert.equal(
      coord.isPromptBusy(),
      true,
      "isPromptBusy() must be true while unlockVault IPC is in flight",
    );

    resolveUnlock(makeSession({ ...session, vault_unlocked: true }));
    const updated = await pending;
    assert.equal(updated.vault_unlocked, true);
    assert.equal(coord.isPromptOpen(), false);
    assert.equal(coord.isPromptBusy(), false);

    // Static verification of main.ts Escape busy guard, workspaceUnlocked modal mount, and markdownWiki.ts L1 guard
    const mainSrc = fs
      .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    assert.ok(
      mainSrc.includes("if (!jitAuth.isPromptBusy())") &&
        mainSrc.includes('jitAuth.cancelActivePrompt("escape")'),
      "main.ts handleGlobalEscapeKey must ignore Escape while jitAuth.isPromptBusy()",
    );
    assert.ok(
      mainSrc.includes("showWorkspaceShell ? jitAuth.renderActiveModal() : null") &&
        mainSrc.includes("shouldRenderWorkspaceShell("),
      "main.ts must mount workspace shell and jitAuth.renderActiveModal() via shouldRenderWorkspaceShell",
    );
    assert.ok(
      mainSrc.includes("onSessionInvalidated:"),
      "main.ts must wire onSessionInvalidated to refreshSnapshot()",
    );

    const wikiSrc = fs
      .readFileSync(path.join(UI_SRC_DIR, "markdownWiki.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    const triggerSaveStart = wikiSrc.indexOf("public triggerSave(");
    assert.notEqual(triggerSaveStart, -1);
    const triggerSaveHead = wikiSrc.slice(triggerSaveStart, triggerSaveStart + 300);
    assert.ok(triggerSaveHead.includes("this.watermarkFailClosedReason !== null"));
    assert.ok(triggerSaveHead.includes("!this.activeWatermarkSpec"));
    assert.ok(
      triggerSaveHead.includes("this.saveControls.isBusy()") ||
        triggerSaveHead.includes("isEditorSaveBusy()"),
    );
  } finally {
    restore();
  }
});

test("[#149] vault_locked recovery keeps workspace shell + JIT vault modal mounted, auto-resumes on single passphrase, and never orphans a prompt", async () => {
  const restore = installMockDocument();
  try {
    // 1. Matrix check on shouldRenderWorkspaceShell
    assert.equal(shouldRenderWorkspaceShell(null, null), false);
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "unauthenticated", vault_unlocked: false }), "vault"),
      false,
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "locked", vault_unlocked: false }), "vault"),
      false,
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "pending_totp", vault_unlocked: false }), "vault"),
      false,
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "authenticated", vault_unlocked: false }), null),
      false,
      "authenticated + vault_unlocked=false with NO JIT vault prompt renders Step 3 wizard",
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "authenticated", vault_unlocked: false }), "totp"),
      false,
      "authenticated + vault_unlocked=false must NOT keep workspace shell open for a TOTP prompt",
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "authenticated", vault_unlocked: false }), "vault"),
      true,
      "authenticated + vault_unlocked=false WITH active JIT vault prompt keeps workspace shell + JIT modal mounted",
    );
    assert.equal(
      shouldRenderWorkspaceShell(makeSession({ status: "authenticated", vault_unlocked: true }), null),
      true,
    );

    // 2. Live runtime flow: action fails with vault_locked -> coordinator sets vault_unlocked=false & opens JIT vault modal.
    //    Shell MUST stay mounted (NOT fall back to Step 3 and hide the JIT modal), user enters passphrase ONCE,
    //    vault unlocks, action auto-resumes, and zero orphaned JIT prompt remains.
    let session = makeSession({
      session_id: "sess_vault_recover",
      status: "authenticated",
      vault_unlocked: true,
    });
    const unlockCalls = [];
    const renderSnapshots = [];

    const coord = new JitAuthCoordinator({
      getSession: () => session,
      setSession: (next) => {
        session = next;
      },
      verifyTotp: async () => session,
      unlockVault: async (req) => {
        unlockCalls.push(req.passphrase);
        return makeSession({
          ...session,
          vault_unlocked: true,
        });
      },
      onStateChanged: () => {
        const showShell = shouldRenderWorkspaceShell(
          session,
          coord.getActivePromptKind(),
        );
        const modal = showShell ? coord.renderActiveModal() : null;
        renderSnapshots.push({
          vaultUnlocked: Boolean(session?.vault_unlocked),
          promptKind: coord.getActivePromptKind(),
          showShell,
          modalMounted: Boolean(modal),
        });
      },
    });

    let actionAttempts = 0;
    const actionPromise = coord.runWithJitAuth(
      { actionContext: "open ‘Budget.xlsx’" },
      async () => {
        actionAttempts += 1;
        if (actionAttempts === 1) {
          throw { code: "vault_locked", message: "Vault is locked" };
        }
        return "opened_budget";
      },
    );

    // Yield microtask so actionFn throws and coordinator transitions to JIT vault prompt.
    await new Promise((r) => setImmediate(r));
    assert.equal(session.vault_unlocked, false);
    assert.equal(coord.getActivePromptKind(), "vault");
    assert.equal(
      shouldRenderWorkspaceShell(session, coord.getActivePromptKind()),
      true,
      "workspace shell MUST stay visible while recovering from vault_locked via JIT modal",
    );
    const activeModal = coord.renderActiveModal();
    assert.ok(activeModal, "JIT Unlock Veil modal MUST be mounted during vault_locked recovery");
    assert.ok(
      collectText(activeModal).includes("open ‘Budget.xlsx’"),
      "JIT Unlock Veil modal must preserve exact action context",
    );

    // Submit passphrase ONCE inside the JIT modal -> auto-resumes actionFn without a second prompt.
    const pwInput = findAll(activeModal, (n) => n.name === "vault_passphrase")[0];
    const form = findAll(activeModal, (n) => n.tagName === "FORM")[0];
    pwInput.value = "SingleEntry!42";
    form.dispatch("submit");

    const result = await actionPromise;
    assert.equal(result, "opened_budget");
    assert.equal(actionAttempts, 2);
    assert.deepEqual(unlockCalls, ["SingleEntry!42"]);
    assert.equal(session.vault_unlocked, true);
    assert.equal(coord.isPromptOpen(), false);
    assert.equal(coord.getActivePromptKind(), null);
    assert.equal(coord.renderActiveModal(), null);
    assert.ok(
      renderSnapshots.some((s) => !s.vaultUnlocked && s.promptKind === "vault" && s.showShell && s.modalMounted),
      "render cycle during vault_locked recovery must mount the JIT modal over the workspace shell",
    );

    // 3. Cancelling a JIT vault prompt while vault_unlocked=false cleanly falls back to Step 3 with zero orphan.
    session = makeSession({
      session_id: "sess_vault_recover",
      status: "authenticated",
      vault_unlocked: true,
    });
    const cancelledPromise = coord.runWithJitAuth(
      { actionContext: "save ‘Notes.md’" },
      async () => {
        throw { code: "vault_locked", message: "Vault is locked" };
      },
    );
    await new Promise((r) => setImmediate(r));
    assert.equal(coord.getActivePromptKind(), "vault");
    coord.cancelActivePrompt("cancel_button");
    await assert.rejects(() => cancelledPromise, isJitAuthCancelledError);
    assert.equal(coord.isPromptOpen(), false);
    assert.equal(
      shouldRenderWorkspaceShell(session, coord.getActivePromptKind()),
      false,
      "after cancelling JIT vault prompt while vault is locked, shell cleanly yields to Step 3",
    );
    assert.equal(resolveAuthWizardView(session), "signin_step3_vault");

    // 4. Verify main.ts defensive cancel in handleUnlockVault and vault_unlocked=false in clearOpenDocumentSessions.
    const mainSrc = fs
      .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    const handleUnlockStart = mainSrc.indexOf("async function handleUnlockVault(");
    assert.notEqual(handleUnlockStart, -1);
    const handleUnlockSlice = mainSrc.slice(handleUnlockStart, handleUnlockStart + 1000);
    assert.ok(
      handleUnlockSlice.includes('jitAuth.getActivePromptKind() === "vault"') &&
        handleUnlockSlice.includes("jitAuth.cancelActivePrompt("),
      "handleUnlockVault must defensively cancel any active JIT vault prompt when Step 3 unlocks directly",
    );

    const clearDocsStart = mainSrc.indexOf("clearOpenDocumentSessions:");
    assert.notEqual(clearDocsStart, -1);
    const clearDocsSlice = mainSrc.slice(clearDocsStart, clearDocsStart + 450);
    assert.ok(
      clearDocsSlice.includes('state.session.status === "authenticated"') &&
        clearDocsSlice.includes("vault_unlocked: false"),
      "displayProtectionUiDeps.clearOpenDocumentSessions must set vault_unlocked: false when authenticated",
    );
  } finally {
    restore();
  }
});

test("Fix 1 IPC refreshSession(), isSessionRefreshAuthError(), formatFriendlyAuthError('refresh'), and reauthenticate_confirm modal", async () => {
  // 1. Auth/session refresh error classification (non-retriable vs transient)
  for (const code of [
    "not_authenticated",
    "session_locked",
    "totp_required",
    "security_policy_violation",
    "SESSION_INVALID",
    "SESSION_EXPIRED",
    "SESSION_REVOKED",
    "UNAUTHORIZED",
    "ACCOUNT_SUSPENDED",
    "ACCOUNT_REVOKED",
  ]) {
    assert.equal(
      isSessionRefreshAuthError({ code, message: "auth failure" }),
      true,
      `expected ${code} to be classified as session refresh auth error`,
    );
  }
  assert.equal(
    isSessionRefreshAuthError({
      code: "CUSTOM_UNAUTHORIZED",
      status: 401,
      message: "unauthorized",
    }),
    true,
  );
  assert.equal(
    isSessionRefreshAuthError({
      code: "transport_error",
      message: "offline",
    }),
    false,
  );
  assert.equal(
    isSessionRefreshAuthError({
      code: "INTERNAL_ERROR",
      status: 500,
      message: "server error",
    }),
    false,
  );
  assert.equal(isSessionRefreshAuthError(null), false);
  assert.equal(isSessionRefreshAuthError(new Error("plain error")), false);

  // 2. Friendly refresh error copy (zero jargon)
  const offlineMsg = formatFriendlyAuthError(
    { code: "transport_error", message: "connection refused" },
    "refresh",
  );
  assert.match(offlineMsg, /Unable to reach the Veil server/i);
  assert.doesNotMatch(offlineMsg, /\b(jwt|bearer|refresh_token|access_token)\b/i);

  const authMsg = formatFriendlyAuthError(
    { code: "SESSION_REVOKED", status: 401, message: "revoked" },
    "refresh",
  );
  assert.match(authMsg, /sign in again/i);
  assert.doesNotMatch(authMsg, /\b(jwt|bearer|refresh_token|access_token)\b/i);

  const serverErrMsg = formatFriendlyAuthError(
    { code: "INTERNAL_ERROR", status: 500, message: "internal server error" },
    "refresh",
  );
  assert.equal(
    serverErrMsg,
    "Unable to extend your session right now. Please try again.",
  );
  assert.doesNotMatch(serverErrMsg, /\[INTERNAL_ERROR\]/i);

  // 3. refreshSession() invokes Tauri command "refresh_session"
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const invoked = [];
  const sampleRefreshed = makeSession({
    session_id: "sess_refreshed_1",
    status: "authenticated",
    access_expires_at: "2026-12-09T01:15:00.000Z",
    refresh_expires_at: "2026-12-09T03:00:00.000Z",
  });
  try {
    const tauriMock = {
      invoke: async (cmd, payload) => {
        invoked.push({ cmd, payload });
        return sampleRefreshed;
      },
      transformCallback: () => 1,
      unregisterCallback: () => {},
    };
    globalThis.__TAURI_INTERNALS__ = tauriMock;
    globalThis.window = { __TAURI_INTERNALS__: tauriMock };

    const res = await refreshSession();
    assert.equal(invoked.length, 1);
    assert.equal(invoked[0].cmd, "refresh_session");
    assert.equal(res.refresh_expires_at, "2026-12-09T03:00:00.000Z");
  } finally {
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }

  // 4. ContextualModalController kind: "reauthenticate_confirm" (singular, plural, cancel, confirm)
  const restoreDoc = installMockDocument();
  try {
    let confirmed = 0;
    const modal = new ContextualModalController(() => {});

    // Singular unsaved file + Cancel does not invoke onConfirm
    modal.open({
      kind: "reauthenticate_confirm",
      filenames: ["Budget.xlsx"],
      onConfirm: () => {
        confirmed += 1;
      },
    });
    assert.equal(modal.getActiveKind(), "reauthenticate_confirm");
    const singleEl = modal.renderModal();
    assert.ok(singleEl);
    assert.match(collectText(singleEl), /Unsaved changes/);
    assert.match(collectText(singleEl), /Budget\.xlsx/);
    const cancelBtn = findAll(
      singleEl,
      (n) => n.getAttribute("data-crud-cancel") === "true",
    )[0];
    assert.ok(cancelBtn);
    cancelBtn.dispatch("click");
    assert.equal(modal.isOpen(), false);
    assert.equal(confirmed, 0);

    // Plural unsaved files + Confirm invokes onConfirm
    modal.open({
      kind: "reauthenticate_confirm",
      filenames: ["Draft.docx", "Notes.md"],
      onConfirm: () => {
        confirmed += 1;
      },
    });
    const pluralEl = modal.renderModal();
    assert.ok(pluralEl);
    const pluralText = collectText(pluralEl);
    assert.match(pluralText, /2 documents/);
    assert.match(pluralText, /Draft\.docx/);
    assert.match(pluralText, /Notes\.md/);
    const confirmBtn = findAll(
      pluralEl,
      (n) => n.getAttribute("data-crud-confirm") === "true",
    )[0];
    assert.ok(confirmBtn);
    assert.equal(confirmBtn.textContent, "Discard & Sign In Again");
    const form = findAll(pluralEl, (n) => n.tagName === "FORM")[0];
    assert.ok(form);
    form.dispatch("submit");
    assert.equal(modal.isOpen(), false);
    assert.equal(confirmed, 1);
  } finally {
    restoreDoc();
  }
});

test("[#161] formatLogoutFeedback distinguishes confirmed server revocation vs local-only sign-out and handleLogout stays CSP-clean", () => {
  const confirmed = formatLogoutFeedback({
    session_revoked: true,
    local_session_cleared: true,
    purged_document_sessions: 1,
    purged_secret_targets: 4,
  });
  assert.equal(confirmed.toastTone, "success");
  assert.equal(confirmed.bannerNotice, null);
  assert.match(confirmed.toastMessage, /revoked/i);

  const localOnly = formatLogoutFeedback({
    session_revoked: false,
    local_session_cleared: true,
    purged_document_sessions: 0,
    purged_secret_targets: 2,
  });
  assert.equal(localOnly.toastTone, "warning");
  assert.ok(localOnly.bannerNotice && localOnly.bannerNotice.length > 0);
  assert.match(localOnly.toastMessage, /locally/i);
  assert.match(localOnly.bannerNotice, /server session revocation could not be confirmed/i);

  const alreadySignedOut = formatLogoutFeedback({
    session_revoked: false,
    local_session_cleared: false,
    purged_document_sessions: 0,
    purged_secret_targets: 0,
  });
  assert.equal(alreadySignedOut.toastTone, "info");
  assert.equal(alreadySignedOut.bannerNotice, null);

  const staleLoginMsg = formatFriendlyAuthError(
    { code: "session_locked", message: "login superseded" },
    "login",
  );
  assert.match(staleLoginMsg, /interrupted|locked|signed out/i);

  const memLockMsg = formatFriendlyAuthError(
    { code: "memory_lock_failed", message: "RLIMIT_MEMLOCK" },
    "vault",
  );
  assert.match(memLockMsg, /memory pinning/i);

  const mainSrc = fs
    .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
    .replace(/\r\n/g, "\n");
  const start = mainSrc.indexOf("async function handleLogout(");
  assert.notEqual(start, -1);
  const handleLogoutSlice = mainSrc.slice(start, start + 900);
  assert.ok(handleLogoutSlice.includes("const result = await logout()"));
  assert.ok(handleLogoutSlice.includes("formatLogoutFeedback(result)"));
  assert.ok(handleLogoutSlice.includes("setBanner(feedback.bannerNotice, null)"));
  assert.ok(handleLogoutSlice.includes("showToast(feedback.toastMessage, feedback.toastTone)"));
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|style=/.test(handleLogoutSlice));
});
