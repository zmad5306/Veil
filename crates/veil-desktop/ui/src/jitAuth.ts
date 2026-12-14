/**
 * Wave 2 (#149): Reusable Just-in-Time Auth Coordinator, 6-Digit Authenticator
 * Code Input, Step-by-Step Sign-In Wizard, Calm Lock Screen, Contextual CRUD
 * Modals, and Quiet Transient Toast Notifications.
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports (stylesheets live in `styles.css`, imported in `main.ts`).
 * - ZERO `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `.style.*`,
 *   `setAttribute("style", ...)`, `createElement("style")`.
 * - ZERO `localStorage`, `sessionStorage`, `indexedDB`, or `window.prompt`.
 * - Single-factor mutual exclusion:
 *   - "Verify it’s you" renders ONLY the 6-digit authenticator input (NEVER passphrase).
 *   - "Unlock Veil" renders ONLY the vault passphrase input (NEVER TOTP).
 * - Every sensitive input (`password`, `passphrase`, 6 OTP digit boxes) clears its
 *   DOM `.value = ""` synchronously on submit, error, cancel, Escape, lock, or logout.
 */

import {
  formatFriendlyAuthError,
  isDpopDeviceRevokedError,
  isSessionEndedError,
  isTotpStepUpError,
  isVaultLockedError,
  type AppStatusDto,
  type LogoutResponseDto,
  type OfficeDocumentFormat,
  type SessionStateDto,
  type UnlockVaultRequest,
  type VerifyTotpRequest,
} from "./ipc.ts";
import { createNavIcon, createVeilLogoMark } from "./icons.ts";
import { formatStorageStatusSummary } from "./desktopSecurityGuards.ts";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function defaultNowMs(): number {
  return new Date().getTime();
}

// ---------------------------------------------------------------------------
// 1. Shared 6-Digit Authenticator Code (OTP) Input Component
// ---------------------------------------------------------------------------

export interface SixDigitOtpOptions {
  disabled?: boolean;
  onComplete: (code: string) => void | Promise<void>;
  onChange?: (partialCode: string) => void;
}

export interface SixDigitOtpHandle {
  element: HTMLElement;
  inputs: HTMLInputElement[];
  getCode: () => string;
  clear: () => void;
  focusFirst: () => void;
  setDisabled: (disabled: boolean) => void;
  resetSubmitting: () => void;
  isSubmitting: () => boolean;
  triggerSubmitIfComplete: () => boolean;
}

export function createSixDigitOtpInput(
  options: SixDigitOtpOptions,
): SixDigitOtpHandle {
  const grid = el("div", "otp-digit-grid");
  grid.setAttribute("role", "group");
  grid.setAttribute("aria-label", "6-digit authenticator code");

  const inputs: HTMLInputElement[] = [];
  let submitting = false;
  let disabled = Boolean(options.disabled);

  const syncFilledClasses = (): void => {
    for (const box of inputs) {
      if (box.value.length > 0) {
        box.classList.add("is-filled");
      } else {
        box.classList.remove("is-filled");
      }
    }
  };

  const getCode = (): string =>
    inputs
      .map((box) => box.value.replace(/\D/g, "").slice(0, 1))
      .join("");

  const clear = (): void => {
    for (const box of inputs) {
      box.value = "";
      box.classList.remove("is-filled");
    }
    submitting = false;
  };

  const focusBox = (idx: number): void => {
    const clamped = Math.max(0, Math.min(inputs.length - 1, idx));
    const target = inputs[clamped];
    if (target && typeof target.focus === "function") {
      target.focus();
    }
  };

  const triggerSubmitIfComplete = (): boolean => {
    if (submitting || disabled) {
      return false;
    }
    const code = getCode();
    if (code.length !== 6) {
      return false;
    }
    submitting = true;
    // Synchronously clear all 6 sensitive DOM inputs BEFORE dispatching async IPC.
    for (const box of inputs) {
      box.value = "";
      box.classList.remove("is-filled");
    }
    let result: void | Promise<void>;
    try {
      result = options.onComplete(code);
    } catch {
      submitting = false;
      return true;
    }
    if (result && typeof (result as Promise<void>).then === "function") {
      void (result as Promise<void>).then(
        () => {
          submitting = false;
        },
        () => {
          submitting = false;
        },
      );
    } else {
      submitting = false;
    }
    return true;
  };

  const applyDigitsFrom = (startIndex: number, rawDigits: string): void => {
    const digits = rawDigits.replace(/\D/g, "");
    if (!digits) {
      syncFilledClasses();
      options.onChange?.(getCode());
      return;
    }
    // Full 6+ digit paste always populates from box 0 cleanly regardless of target box.
    const begin = digits.length >= 6 ? 0 : startIndex;
    let cursor = begin;
    for (let i = 0; i < digits.length && cursor < 6; i += 1) {
      const targetBox = inputs[cursor];
      const ch = digits[i];
      if (targetBox && ch !== undefined) {
        targetBox.value = ch;
      }
      cursor += 1;
    }
    syncFilledClasses();
    options.onChange?.(getCode());

    if (getCode().length === 6) {
      triggerSubmitIfComplete();
      return;
    }
    const nextEmpty = inputs.findIndex((b) => b.value.length === 0);
    focusBox(nextEmpty >= 0 ? nextEmpty : Math.min(5, cursor));
  };

  for (let idx = 0; idx < 6; idx += 1) {
    const box = el("input", "otp-digit-box");
    box.type = "text";
    box.inputMode = "numeric";
    box.maxLength = 1;
    box.name = `totp_digit_${idx + 1}`;
    box.autocomplete = idx === 0 ? "one-time-code" : "off";
    box.disabled = disabled;
    box.setAttribute("aria-label", `Digit ${idx + 1} of 6`);
    box.setAttribute("data-otp-digit-index", String(idx));

    box.addEventListener("input", () => {
      if (disabled || submitting) {
        box.value = "";
        return;
      }
      const digits = box.value.replace(/\D/g, "");
      if (!digits) {
        box.value = "";
        syncFilledClasses();
        options.onChange?.(getCode());
        return;
      }
      if (digits.length > 1) {
        box.value = "";
        applyDigitsFrom(idx, digits);
        return;
      }
      box.value = digits.charAt(0);
      syncFilledClasses();
      options.onChange?.(getCode());
      if (getCode().length === 6) {
        triggerSubmitIfComplete();
      } else if (idx < 5) {
        focusBox(idx + 1);
      }
    });

    box.addEventListener("keydown", (event) => {
      if (disabled || submitting) {
        if (event.key === "Enter") {
          event.preventDefault();
        }
        return;
      }
      if (event.key === "Backspace") {
        if (box.value.length > 0) {
          event.preventDefault();
          box.value = "";
          syncFilledClasses();
          options.onChange?.(getCode());
        } else if (idx > 0) {
          event.preventDefault();
          const prevBox = inputs[idx - 1];
          if (prevBox) {
            prevBox.value = "";
          }
          syncFilledClasses();
          options.onChange?.(getCode());
          focusBox(idx - 1);
        }
        return;
      }
      if (event.key === "ArrowLeft" && idx > 0) {
        event.preventDefault();
        focusBox(idx - 1);
        return;
      }
      if (event.key === "ArrowRight" && idx < 5) {
        event.preventDefault();
        focusBox(idx + 1);
        return;
      }
      if (event.key === "Enter") {
        if (getCode().length === 6) {
          event.preventDefault();
          triggerSubmitIfComplete();
        }
      }
    });

    box.addEventListener("paste", (event) => {
      event.preventDefault();
      if (disabled || submitting) {
        return;
      }
      const clipboardEvent = event as ClipboardEvent;
      const pasted = clipboardEvent.clipboardData?.getData("text") ?? "";
      const digits = pasted.replace(/\D/g, "");
      if (!digits) {
        return;
      }
      applyDigitsFrom(idx, digits);
    });

    inputs.push(box);
    grid.appendChild(box);
  }

  return {
    element: grid,
    inputs,
    getCode,
    clear,
    focusFirst: () => focusBox(0),
    setDisabled: (next: boolean) => {
      disabled = next;
      for (const box of inputs) {
        box.disabled = next;
      }
    },
    resetSubmitting: () => {
      submitting = false;
    },
    isSubmitting: () => submitting,
    triggerSubmitIfComplete,
  };
}

// ---------------------------------------------------------------------------
// 2. Just-in-Time Auth Coordinator ("Verify it’s you" & "Unlock Veil")
// ---------------------------------------------------------------------------

export class JitAuthCancelledError extends Error {
  public readonly reason: string;

  constructor(reason = "cancelled") {
    super("Action cancelled.");
    this.name = "JitAuthCancelledError";
    this.reason = reason;
  }
}

export function isJitAuthCancelledError(err: unknown): err is JitAuthCancelledError {
  return err instanceof JitAuthCancelledError;
}

export type ToastTone = "info" | "success" | "warning" | "error";

export interface JitAuthActionOptions {
  /** Human-readable action phrase, e.g. "share ‘Q4 Board Packet’" or "open ‘Budget.xlsx’". */
  actionContext: string;
  /** Proactively ensure local vault is unlocked before running action. */
  requiresVault?: boolean;
  /** Proactively ensure 5-minute TOTP step-up window is active before running action. */
  requiresStepUp?: boolean;
  /** Optional explicit device ID override for local vault unlock. */
  deviceId?: string;
  /** Bounded automatic retry cap after JIT verification (default: 3). */
  maxRetries?: number;
}

export interface JitAuthCoordinatorDeps {
  getSession: () => SessionStateDto | null;
  setSession: (next: SessionStateDto) => void;
  verifyTotp: (req: VerifyTotpRequest) => Promise<SessionStateDto>;
  unlockVault: (req: UnlockVaultRequest) => Promise<SessionStateDto>;
  getDeviceId?: () => string | undefined;
  onStateChanged: () => void;
  onSessionInvalidated?: () => void | Promise<void>;
  onToast?: (message: string, tone?: ToastTone) => void;
  nowMs?: () => number;
}

interface ActiveJitPromptState {
  kind: "totp" | "vault" | "root_passphrase";
  actionContext: string;
  deviceId?: string;
  busy: boolean;
  error: string | null;
  waiters: Array<{
    resolve: (session: SessionStateDto) => void;
    reject: (err: unknown) => void;
  }>;
  stringWaiters?: Array<{
    resolve: (value: string) => void;
    reject: (err: unknown) => void;
  }>;
  otpHandle: SixDigitOtpHandle | null;
  passphraseInput: HTMLInputElement | null;
}

export function isStepUpWindowActive(
  session: SessionStateDto | null,
  nowMs: () => number = defaultNowMs,
): boolean {
  if (!session || session.status !== "authenticated") {
    return false;
  }
  if (!session.step_up_valid) {
    return false;
  }
  if (session.step_up_expires_at) {
    const expMs = Date.parse(session.step_up_expires_at);
    if (!Number.isNaN(expMs) && expMs <= nowMs()) {
      return false;
    }
  }
  return true;
}

export class JitAuthCoordinator {
  private readonly deps: JitAuthCoordinatorDeps;
  private readonly nowMs: () => number;
  private activePrompt: ActiveJitPromptState | null = null;
  private promptGeneration = 0;

  constructor(deps: JitAuthCoordinatorDeps) {
    this.deps = deps;
    this.nowMs = deps.nowMs ?? defaultNowMs;
  }

  public isPromptOpen(): boolean {
    return this.activePrompt !== null;
  }

  public isPromptBusy(): boolean {
    return Boolean(this.activePrompt?.busy);
  }

  public getActivePromptKind(): "totp" | "vault" | "root_passphrase" | null {
    return this.activePrompt?.kind ?? null;
  }

  public isStepUpValid(): boolean {
    return isStepUpWindowActive(this.deps.getSession(), this.nowMs);
  }

  public isVaultUnlocked(): boolean {
    const sess = this.deps.getSession();
    return Boolean(sess && sess.status === "authenticated" && sess.vault_unlocked);
  }

  private assertSessionContinuity(initialSessionId: string | undefined): SessionStateDto {
    const sess = this.deps.getSession();
    if (
      !sess ||
      sess.status !== "authenticated" ||
      (initialSessionId && sess.session_id !== initialSessionId)
    ) {
      if (this.activePrompt) {
        this.cancelActivePrompt("session_ended");
      }
      throw new JitAuthCancelledError("session_ended");
    }
    return sess;
  }

  /**
   * Synchronously clears all sensitive DOM inputs inside any active JIT modal.
   */
  public scrubActiveInputs(): void {
    if (!this.activePrompt) {
      return;
    }
    if (this.activePrompt.otpHandle) {
      this.activePrompt.otpHandle.clear();
    }
    if (this.activePrompt.passphraseInput) {
      this.activePrompt.passphraseInput.value = "";
    }
  }

  /**
   * Immediately cancels any open JIT modal, scrubs all sensitive DOM inputs
   * synchronously, rejects waiting callers with `JitAuthCancelledError`, and
   * notifies the host to unmount the modal.
   */
  public cancelActivePrompt(reason = "cancelled"): boolean {
    const prompt = this.activePrompt;
    if (!prompt) {
      return false;
    }
    this.promptGeneration += 1;
    this.scrubActiveInputs();
    prompt.otpHandle = null;
    prompt.passphraseInput = null;
    this.activePrompt = null;
    const cancelErr = new JitAuthCancelledError(reason);
    for (const waiter of prompt.waiters) {
      waiter.reject(cancelErr);
    }
    if (prompt.stringWaiters) {
      for (const waiter of prompt.stringWaiters) {
        waiter.reject(cancelErr);
      }
    }
    this.deps.onStateChanged();
    return true;
  }

  /**
   * Collects an ephemeral account identity passphrase via a dedicated single-factor
   * modal. Scrubs the password input synchronously BEFORE resolving and never retains
   * the entered passphrase on coordinator state.
   */
  public requestRootPassphrase(actionContext: string): Promise<string> {
    const current = this.deps.getSession();
    if (!current || current.status !== "authenticated") {
      return Promise.reject(new JitAuthCancelledError("session_ended"));
    }
    if (this.activePrompt) {
      this.cancelActivePrompt("superseded");
    }
    this.promptGeneration += 1;
    return new Promise<string>((resolve, reject) => {
      this.activePrompt = {
        kind: "root_passphrase",
        actionContext,
        busy: false,
        error: null,
        waiters: [],
        stringWaiters: [{ resolve, reject }],
        otpHandle: null,
        passphraseInput: null,
      };
      this.deps.onStateChanged();
    });
  }

  /**
   * Requests a 6-digit TOTP step-up verification via the "Verify it’s you" modal,
   * silently reusing an active 5-minute window unless `forcePrompt` is true.
   * Coalesces concurrent requests so modals never stack.
   */
  public requestTotpStepUp(
    actionContext: string,
    forcePrompt = false,
  ): Promise<SessionStateDto> {
    const current = this.deps.getSession();
    if (!current || current.status !== "authenticated") {
      return Promise.reject(new JitAuthCancelledError("session_ended"));
    }
    if (!forcePrompt && isStepUpWindowActive(current, this.nowMs)) {
      return Promise.resolve(current);
    }
    if (this.activePrompt?.kind === "totp") {
      return new Promise<SessionStateDto>((resolve, reject) => {
        this.activePrompt!.waiters.push({ resolve, reject });
      });
    }
    if (this.activePrompt) {
      this.cancelActivePrompt("superseded");
    }
    this.promptGeneration += 1;
    return new Promise<SessionStateDto>((resolve, reject) => {
      this.activePrompt = {
        kind: "totp",
        actionContext,
        busy: false,
        error: null,
        waiters: [{ resolve, reject }],
        otpHandle: null,
        passphraseInput: null,
      };
      this.deps.onStateChanged();
    });
  }

  /**
   * Requests local device vault unlock via the "Unlock Veil" modal (passphrase ONLY),
   * silently returning if `session.vault_unlocked === true` unless `forcePrompt` is true.
   * Coalesces concurrent requests so modals never stack.
   */
  public requestVaultUnlock(
    actionContext: string,
    deviceId?: string,
    forcePrompt = false,
  ): Promise<SessionStateDto> {
    const current = this.deps.getSession();
    if (!current || current.status !== "authenticated") {
      return Promise.reject(new JitAuthCancelledError("session_ended"));
    }
    if (!forcePrompt && current.vault_unlocked) {
      return Promise.resolve(current);
    }
    if (this.activePrompt?.kind === "vault") {
      return new Promise<SessionStateDto>((resolve, reject) => {
        this.activePrompt!.waiters.push({ resolve, reject });
      });
    }
    if (this.activePrompt) {
      this.cancelActivePrompt("superseded");
    }
    this.promptGeneration += 1;
    return new Promise<SessionStateDto>((resolve, reject) => {
      this.activePrompt = {
        kind: "vault",
        actionContext,
        deviceId,
        busy: false,
        error: null,
        waiters: [{ resolve, reject }],
        otpHandle: null,
        passphraseInput: null,
      };
      this.deps.onStateChanged();
    });
  }

  /**
   * Wraps any sensitive or keystore-decrypting action with automatic JIT single-factor
   * verification ("Unlock Veil" for `vault_locked`, "Verify it’s you" for `TOTP_STEP_UP_*`)
   * and immediate automatic action resumption on confirmation.
   *
   * Handles sequential dual-factor elevation cleanly (never combining both factors in one
   * modal) with a bounded retry cap so misconfigured backends cannot loop infinitely.
   */
  public async runWithJitAuth<T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ): Promise<T> {
    const maxRetries = Math.max(1, options.maxRetries ?? 3);

    const initialSession = this.assertSessionContinuity(undefined);
    const initialSessionId = initialSession.session_id;

    // Optional proactive single-factor check before first attempt.
    if (options.requiresVault && !initialSession.vault_unlocked) {
      await this.requestVaultUnlock(options.actionContext, options.deviceId);
    }

    const sessionAfterVault = this.assertSessionContinuity(initialSessionId);
    if (
      options.requiresStepUp &&
      sessionAfterVault.totp_enrolled &&
      !isStepUpWindowActive(sessionAfterVault, this.nowMs)
    ) {
      await this.requestTotpStepUp(options.actionContext);
    }

    let attempts = 0;
    while (true) {
      this.assertSessionContinuity(initialSessionId);
      try {
        return await actionFn();
      } catch (err) {
        if (attempts >= maxRetries) {
          throw err;
        }
        if (isVaultLockedError(err)) {
          attempts += 1;
          const sess = this.assertSessionContinuity(initialSessionId);
          this.deps.setSession({ ...sess, vault_unlocked: false });
          await this.requestVaultUnlock(
            options.actionContext,
            options.deviceId,
            true,
          );
          continue;
        }
        if (isTotpStepUpError(err)) {
          attempts += 1;
          const sess = this.assertSessionContinuity(initialSessionId);
          this.deps.setSession({
            ...sess,
            step_up_valid: false,
            step_up_expires_at: undefined,
          });
          await this.requestTotpStepUp(options.actionContext, true);
          continue;
        }
        throw err;
      }
    }
  }

  private async submitTotp(code: string): Promise<void> {
    const prompt = this.activePrompt;
    if (!prompt || prompt.kind !== "totp" || prompt.busy) {
      return;
    }
    const gen = this.promptGeneration;
    const trimmed = code.replace(/\D/g, "");
    this.scrubActiveInputs();
    if (trimmed.length !== 6) {
      prompt.error = "Enter the 6-digit code from your authenticator app.";
      this.deps.onStateChanged();
      return;
    }

    prompt.busy = true;
    prompt.error = null;
    this.deps.onStateChanged();

    try {
      const updated = await this.deps.verifyTotp({ code: trimmed });
      if (gen !== this.promptGeneration || this.activePrompt !== prompt) {
        return;
      }
      this.deps.setSession(updated);
      this.scrubActiveInputs();
      const waiters = prompt.waiters;
      this.promptGeneration += 1;
      this.activePrompt = null;
      this.deps.onStateChanged();
      this.deps.onToast?.("Verified for 5 minutes", "success");
      for (const waiter of waiters) {
        waiter.resolve(updated);
      }
    } catch (err) {
      if (gen !== this.promptGeneration || this.activePrompt !== prompt) {
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.cancelActivePrompt(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        void this.deps.onSessionInvalidated?.();
        return;
      }
      prompt.busy = false;
      prompt.error = formatFriendlyAuthError(err, "totp");
      this.scrubActiveInputs();
      this.deps.onStateChanged();
      prompt.otpHandle?.focusFirst();
    }
  }

  private async submitVaultUnlock(passphrase: string): Promise<void> {
    const prompt = this.activePrompt;
    if (!prompt || prompt.kind !== "vault" || prompt.busy) {
      return;
    }
    const gen = this.promptGeneration;
    this.scrubActiveInputs();
    if (!passphrase) {
      prompt.error = "Enter your vault passphrase to continue.";
      this.deps.onStateChanged();
      prompt.passphraseInput?.focus();
      return;
    }

    prompt.busy = true;
    prompt.error = null;
    this.deps.onStateChanged();

    try {
      const deviceId = prompt.deviceId ?? this.deps.getDeviceId?.();
      const updated = await this.deps.unlockVault({
        passphrase,
        device_id: deviceId || undefined,
      });
      if (gen !== this.promptGeneration || this.activePrompt !== prompt) {
        return;
      }
      this.deps.setSession(updated);
      this.scrubActiveInputs();
      const waiters = prompt.waiters;
      this.promptGeneration += 1;
      this.activePrompt = null;
      this.deps.onStateChanged();
      this.deps.onToast?.("Vault unlocked", "success");
      for (const waiter of waiters) {
        waiter.resolve(updated);
      }
    } catch (err) {
      if (gen !== this.promptGeneration || this.activePrompt !== prompt) {
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.cancelActivePrompt(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        void this.deps.onSessionInvalidated?.();
        return;
      }
      prompt.busy = false;
      prompt.error = formatFriendlyAuthError(err, "vault");
      this.scrubActiveInputs();
      this.deps.onStateChanged();
      prompt.passphraseInput?.focus();
    }
  }

  /**
   * Renders the active single-factor JIT modal over a dimmed/blurred backdrop
   * suitable for mounting directly inside `#veil-modal-host`.
   */
  public renderActiveModal(): HTMLElement | null {
    const prompt = this.activePrompt;
    if (!prompt) {
      return null;
    }
    const renderedGeneration = this.promptGeneration;

    const backdrop = el("div", "hub-modal-backdrop jit-modal-backdrop");
    backdrop.addEventListener("click", (event) => {
      if (this.promptGeneration !== renderedGeneration) {
        return;
      }
      if (event.target === backdrop && !prompt.busy) {
        this.cancelActivePrompt("backdrop");
      }
    });

    const dialog = el("section", "hub-modal jit-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("data-jit-modal", prompt.kind);

    const header = el("div", "hub-modal-header jit-modal-header");
    const titleGroup = el("div", "hub-modal-title-group");
    titleGroup.appendChild(
      createNavIcon(
        prompt.kind === "totp" ? "shield" : "lock",
        "hub-modal-icon",
      ),
    );
    const titleText =
      prompt.kind === "totp"
        ? "Verify it’s you"
        : prompt.kind === "root_passphrase"
          ? "Confirm Account Identity"
          : "Unlock Veil";
    const titleEl = el("h2", "hub-modal-title", titleText);
    titleEl.id = "veil-jit-modal-title";
    dialog.setAttribute("aria-labelledby", titleEl.id);
    titleGroup.appendChild(titleEl);
    header.appendChild(titleGroup);

    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.disabled = prompt.busy;
    closeBtn.setAttribute("aria-label", `Cancel ${titleText}`);
    closeBtn.appendChild(createNavIcon("close", "hub-btn-icon"));
    closeBtn.addEventListener("click", () => {
      if (this.promptGeneration !== renderedGeneration) {
        return;
      }
      this.cancelActivePrompt("close_button");
    });
    header.appendChild(closeBtn);
    dialog.appendChild(header);

    const body = el("div", "hub-modal-body jit-modal-body");

    if (prompt.kind === "totp") {
      prompt.passphraseInput = null;
      body.appendChild(
        el(
          "p",
          "jit-modal-subtitle",
          `Enter the 6-digit code from your authenticator app to ${prompt.actionContext}.`,
        ),
      );

      const form = el("form", "form-stack jit-modal-form");
      const otp = createSixDigitOtpInput({
        disabled: prompt.busy,
        onComplete: (code) => {
          if (
            this.promptGeneration !== renderedGeneration ||
            this.activePrompt !== prompt
          ) {
            return;
          }
          return this.submitTotp(code);
        },
      });
      prompt.otpHandle = otp;
      form.appendChild(otp.element);

      if (prompt.error) {
        const errEl = el("div", "jit-inline-error", prompt.error);
        errEl.setAttribute("role", "alert");
        errEl.setAttribute("data-jit-error", "true");
        form.appendChild(errEl);
      }

      body.appendChild(form);
      form.appendChild(
        el(
          "p",
          "jit-modal-caption",
          "Applies for 5 minutes across elevated actions.",
        ),
      );

      const actions = el("div", "jit-modal-actions");
      const cancelBtn = el("button", "btn btn-secondary", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.disabled = prompt.busy;
      cancelBtn.setAttribute("data-jit-cancel", "true");
      cancelBtn.addEventListener("click", () => {
        if (
          this.promptGeneration !== renderedGeneration ||
          this.activePrompt !== prompt
        ) {
          otp.clear();
          return;
        }
        this.cancelActivePrompt("cancel_button");
      });

      const verifyBtn = el(
        "button",
        "btn btn-primary",
        prompt.busy ? "Verifying…" : "Verify & Continue",
      );
      verifyBtn.type = "submit";
      verifyBtn.disabled = prompt.busy;
      verifyBtn.setAttribute("data-jit-submit", "true");

      actions.appendChild(cancelBtn);
      actions.appendChild(verifyBtn);
      form.appendChild(actions);

      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (
          this.promptGeneration !== renderedGeneration ||
          this.activePrompt !== prompt
        ) {
          otp.clear();
          return;
        }
        if (prompt.busy || otp.isSubmitting()) {
          return;
        }
        if (!otp.triggerSubmitIfComplete()) {
          void this.submitTotp(otp.getCode());
        }
      });

      queueMicrotask(() => {
        if (this.activePrompt === prompt && !prompt.busy) {
          otp.focusFirst();
        }
      });
    } else if (prompt.kind === "root_passphrase") {
      // Path C: Ephemeral Account Identity Passphrase ONLY (strict single-factor).
      prompt.otpHandle = null;
      body.appendChild(
        el(
          "p",
          "jit-modal-subtitle",
          `Enter your account identity passphrase to ${prompt.actionContext}.`,
        ),
      );

      const form = el("form", "form-stack jit-modal-form");
      const field = el("label", "field");
      field.appendChild(el("span", "field-label", "Account identity passphrase"));
      const passInput = el("input", "field-input");
      passInput.type = "password";
      passInput.name = "account_root_passphrase";
      passInput.placeholder = "Enter your account identity passphrase";
      passInput.autocomplete = "off";
      passInput.disabled = prompt.busy;
      passInput.setAttribute("aria-label", "Account identity passphrase");
      passInput.setAttribute("data-jit-root-passphrase", "true");
      prompt.passphraseInput = passInput;
      field.appendChild(passInput);
      form.appendChild(field);

      if (prompt.error) {
        const errEl = el("div", "jit-inline-error", prompt.error);
        errEl.setAttribute("role", "alert");
        errEl.setAttribute("data-jit-error", "true");
        form.appendChild(errEl);
      }

      const gen = this.promptGeneration;
      const actions = el("div", "jit-modal-actions");
      const cancelBtn = el("button", "btn btn-secondary", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.disabled = prompt.busy;
      cancelBtn.setAttribute("data-jit-cancel", "true");
      cancelBtn.addEventListener("click", () => {
        passInput.value = "";
        if (gen !== this.promptGeneration || this.activePrompt !== prompt) {
          return;
        }
        this.cancelActivePrompt("cancel_button");
      });

      const confirmBtn = el("button", "btn btn-primary", "Confirm");
      confirmBtn.type = "submit";
      confirmBtn.disabled = prompt.busy;
      confirmBtn.setAttribute("data-jit-submit", "true");

      actions.appendChild(cancelBtn);
      actions.appendChild(confirmBtn);
      form.appendChild(actions);

      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (
          gen !== this.promptGeneration ||
          this.activePrompt !== prompt ||
          prompt.busy
        ) {
          passInput.value = "";
          return;
        }
        const pass = passInput.value;
        passInput.value = "";
        if (!pass) {
          prompt.error = "Enter your account identity passphrase to continue.";
          this.deps.onStateChanged();
          return;
        }
        const waiters = prompt.stringWaiters ? [...prompt.stringWaiters] : [];
        prompt.stringWaiters = [];
        prompt.passphraseInput = null;
        this.promptGeneration += 1;
        this.activePrompt = null;
        this.deps.onStateChanged();
        for (const w of waiters) {
          w.resolve(pass);
        }
      });

      body.appendChild(form);

      queueMicrotask(() => {
        if (this.activePrompt === prompt && !prompt.busy) {
          passInput.focus();
        }
      });
    } else {
      // Path B: "Unlock Veil" — vault passphrase ONLY, NEVER TOTP!
      prompt.otpHandle = null;
      body.appendChild(
        el(
          "p",
          "jit-modal-subtitle",
          `Enter your vault passphrase to ${prompt.actionContext}.`,
        ),
      );

      const form = el("form", "form-stack jit-modal-form");
      const field = el("label", "field");
      field.appendChild(el("span", "field-label", "Vault passphrase"));
      const passInput = el("input", "field-input");
      passInput.type = "password";
      passInput.name = "vault_passphrase";
      passInput.placeholder = "Enter your vault passphrase";
      passInput.autocomplete = "off";
      passInput.disabled = prompt.busy;
      passInput.setAttribute("aria-label", "Vault passphrase");
      prompt.passphraseInput = passInput;
      field.appendChild(passInput);
      form.appendChild(field);

      if (prompt.error) {
        const errEl = el("div", "jit-inline-error", prompt.error);
        errEl.setAttribute("role", "alert");
        errEl.setAttribute("data-jit-error", "true");
        form.appendChild(errEl);
      }

      const actions = el("div", "jit-modal-actions");
      const cancelBtn = el("button", "btn btn-secondary", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.disabled = prompt.busy;
      cancelBtn.setAttribute("data-jit-cancel", "true");
      cancelBtn.addEventListener("click", () => {
        passInput.value = "";
        if (
          this.promptGeneration !== renderedGeneration ||
          this.activePrompt !== prompt
        ) {
          return;
        }
        this.cancelActivePrompt("cancel_button");
      });

      const unlockBtn = el(
        "button",
        "btn btn-primary",
        prompt.busy ? "Unlocking…" : "Unlock",
      );
      unlockBtn.type = "submit";
      unlockBtn.disabled = prompt.busy;
      unlockBtn.setAttribute("data-jit-submit", "true");

      actions.appendChild(cancelBtn);
      actions.appendChild(unlockBtn);
      form.appendChild(actions);

      form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (
          this.promptGeneration !== renderedGeneration ||
          this.activePrompt !== prompt ||
          prompt.busy
        ) {
          passInput.value = "";
          return;
        }
        const pass = passInput.value;
        passInput.value = "";
        void this.submitVaultUnlock(pass);
      });

      body.appendChild(form);

      queueMicrotask(() => {
        if (this.activePrompt === prompt && !prompt.busy) {
          passInput.focus();
        }
      });
    }

    dialog.appendChild(body);
    backdrop.appendChild(dialog);
    return backdrop;
  }
}

// ---------------------------------------------------------------------------
// 3. Contextual CRUD Modals (New Folder, New Wiki Page, Rename, Delete)
// ---------------------------------------------------------------------------

export type ContextualModalConfig =
  | {
      kind: "new_wiki_page";
      folderLabel: string;
      initialTitle?: string;
      onConfirm: (title: string) => void | Promise<void>;
    }
  | {
      kind: "new_office_document";
      format: OfficeDocumentFormat;
      folderLabel: string;
      initialTitle?: string;
      onConfirm: (title: string) => void | Promise<void>;
    }
  | {
      kind: "new_folder";
      folderLabel: string;
      onConfirm: (folderName: string) => void | Promise<void>;
    }
  | {
      kind: "rename";
      itemName: string;
      onConfirm: (newName: string) => void | Promise<void>;
    }
  | {
      kind: "delete_confirm";
      itemName: string;
      itemKind?: "folder" | "file";
      childFileCount?: number;
      childFolderCount?: number;
      restrictedFileCount?: number;
      warningText?: string;
      confirmLabel?: string;
      onConfirm: () => void | Promise<void>;
    }
  | {
      kind: "reauthenticate_confirm";
      filenames: string[];
      onConfirm: () => void | Promise<void>;
    };

function formatDeleteFolderCountWarning(
  childFileCount: number,
  childFolderCount: number,
  restrictedFileCount = 0,
): string | null {
  const files = Math.max(0, Math.trunc(childFileCount));
  const folders = Math.max(0, Math.trunc(childFolderCount));
  const restricted = Math.max(0, Math.trunc(restrictedFileCount));
  const total = files + folders;
  if (total <= 0) {
    return null;
  }
  const filePart = `${files} ${files === 1 ? "file" : "files"}`;
  const folderPart = `${folders} ${folders === 1 ? "subfolder" : "subfolders"}`;
  const restrictedSuffix =
    restricted > 0
      ? ` Includes ${restricted} shared ${restricted === 1 ? "file" : "files"} with individual access permissions that will also be permanently deleted.`
      : "";
  if (files > 0 && folders > 0) {
    return `This folder contains ${filePart} and ${folderPart} (${total} items total). Deleting it will permanently remove the folder and everything inside.${restrictedSuffix}`;
  }
  if (files > 0) {
    return `This folder contains ${filePart}. Deleting it will permanently remove the folder and all files inside.${restrictedSuffix}`;
  }
  return `This folder contains ${folderPart}. Deleting it will permanently remove the folder and all subfolders inside.${restrictedSuffix}`;
}

function isContextualFocusableElement(node: HTMLElement): boolean {
  const tag = (node.tagName ?? "").toUpperCase();
  const disabled = (node as HTMLButtonElement).disabled === true;
  if (disabled) {
    return false;
  }
  if (
    tag === "BUTTON" ||
    tag === "INPUT" ||
    tag === "SELECT" ||
    tag === "TEXTAREA" ||
    tag === "SUMMARY"
  ) {
    return true;
  }
  if (tag === "A" && node.getAttribute("href") !== null) {
    return true;
  }
  const tabIndexAttr = node.getAttribute("tabindex");
  if (tabIndexAttr !== null) {
    const parsed = Number.parseInt(tabIndexAttr, 10);
    return !Number.isNaN(parsed) && parsed >= 0;
  }
  return false;
}

function collectContextualFocusableElements(root: HTMLElement): HTMLElement[] {
  const results: HTMLElement[] = [];
  const walk = (parent: HTMLElement): void => {
    const children = Array.from(parent.children ?? []) as HTMLElement[];
    for (const child of children) {
      if (isContextualFocusableElement(child)) {
        results.push(child);
      }
      walk(child);
    }
  };
  walk(root);
  return results;
}

function officeDocumentModalCopy(
  format: OfficeDocumentFormat,
  folderLabel: string,
): {
  title: string;
  subtitle: string;
  fieldLabel: string;
  placeholder: string;
  confirmLabel: string;
  emptyError: string;
} {
  switch (format) {
    case "docx":
      return {
        title: "New Document",
        subtitle: `Create a new encrypted Word document in ${folderLabel}.`,
        fieldLabel: "Document name",
        placeholder: "e.g. Q4 Executive Summary",
        confirmLabel: "Create Document",
        emptyError: "Enter a name for the new document.",
      };
    case "xlsx":
      return {
        title: "New Spreadsheet",
        subtitle: `Create a new encrypted Spreadsheet in ${folderLabel}.`,
        fieldLabel: "Spreadsheet name",
        placeholder: "e.g. Q4 Budget Model",
        confirmLabel: "Create Spreadsheet",
        emptyError: "Enter a name for the new spreadsheet.",
      };
    case "pptx":
      return {
        title: "New Presentation",
        subtitle: `Create a new encrypted Presentation in ${folderLabel}.`,
        fieldLabel: "Presentation name",
        placeholder: "e.g. Board Review Deck",
        confirmLabel: "Create Presentation",
        emptyError: "Enter a name for the new presentation.",
      };
  }
}

export class ContextualModalController {
  private active: ContextualModalConfig | null = null;
  private busy = false;
  private error: string | null = null;
  private modalGeneration = 0;
  private previouslyFocusedElement: HTMLElement | null = null;
  private readonly onStateChanged: () => void;

  constructor(onStateChanged: () => void) {
    this.onStateChanged = onStateChanged;
  }

  public isOpen(): boolean {
    return this.active !== null;
  }

  public getActiveKind(): ContextualModalConfig["kind"] | null {
    return this.active?.kind ?? null;
  }

  public open(config: ContextualModalConfig): void {
    if (!this.active && typeof document !== "undefined") {
      const current = document.activeElement as HTMLElement | null;
      if (current && typeof current.focus === "function") {
        this.previouslyFocusedElement = current;
      }
    }
    this.modalGeneration += 1;
    this.active = config;
    this.busy = false;
    this.error = null;
    this.onStateChanged();
  }

  public close(): boolean {
    if (!this.active) {
      return false;
    }
    const restoreTarget = this.previouslyFocusedElement;
    this.previouslyFocusedElement = null;
    this.modalGeneration += 1;
    this.active = null;
    this.busy = false;
    this.error = null;
    this.onStateChanged();
    if (
      restoreTarget &&
      typeof restoreTarget.focus === "function" &&
      restoreTarget.isConnected !== false
    ) {
      restoreTarget.focus();
    }
    return true;
  }

  public renderModal(): HTMLElement | null {
    const cfg = this.active;
    if (!cfg) {
      return null;
    }
    const generation = this.modalGeneration;

    const backdrop = el("div", "hub-modal-backdrop jit-modal-backdrop");
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && !this.busy) {
        this.close();
      }
    });

    const dialog = el("section", "hub-modal crud-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("data-contextual-modal", cfg.kind);
    dialog.tabIndex = -1;
    if (cfg.kind === "new_office_document") {
      dialog.setAttribute("data-office-format", cfg.format);
    }
    dialog.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!this.busy) {
          this.close();
        }
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      const focusable = collectContextualFocusableElements(dialog);
      if (focusable.length === 0) {
        event.preventDefault();
        if (typeof dialog.focus === "function") {
          dialog.focus();
        }
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        return;
      }
      const activeEl =
        typeof document !== "undefined"
          ? (document.activeElement as HTMLElement | null)
          : null;
      const activeIdx = activeEl ? focusable.indexOf(activeEl) : -1;
      if (event.shiftKey) {
        if (activeIdx <= 0) {
          event.preventDefault();
          last.focus();
        }
      } else if (activeIdx === -1 || activeIdx >= focusable.length - 1) {
        event.preventDefault();
        first.focus();
      }
    });

    const itemKind =
      cfg.kind === "delete_confirm" ? (cfg.itemKind ?? "file") : "file";
    const titleText =
      cfg.kind === "new_wiki_page"
        ? "New Wiki Page"
        : cfg.kind === "new_office_document"
          ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).title
          : cfg.kind === "new_folder"
            ? "New Folder"
            : cfg.kind === "rename"
              ? "Rename"
              : cfg.kind === "reauthenticate_confirm"
                ? "Unsaved changes"
                : `Delete ${itemKind === "folder" ? "Folder" : "File"}`;

    const header = el("div", "hub-modal-header");
    const titleEl = el("h2", "hub-modal-title", titleText);
    titleEl.id = "veil-crud-modal-title";
    dialog.setAttribute("aria-labelledby", titleEl.id);
    header.appendChild(titleEl);

    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.disabled = this.busy;
    closeBtn.setAttribute("aria-label", `Close ${titleText}`);
    closeBtn.appendChild(createNavIcon("close", "hub-btn-icon"));
    closeBtn.addEventListener("click", () => {
      this.close();
    });
    header.appendChild(closeBtn);
    dialog.appendChild(header);

    const body = el("div", "hub-modal-body");
    const form = el("form", "form-stack");

    let textInput: HTMLInputElement | null = null;
    if (cfg.kind === "delete_confirm") {
      body.appendChild(
        el(
          "p",
          "jit-modal-subtitle",
          `Are you sure you want to delete ‘${cfg.itemName}’?`,
        ),
      );
      const countWarning =
        cfg.warningText ??
        (itemKind === "folder"
          ? formatDeleteFolderCountWarning(
              cfg.childFileCount ?? 0,
              cfg.childFolderCount ?? 0,
              cfg.restrictedFileCount ?? 0,
            )
          : null);
      if (countWarning) {
        const warningEl = el("div", "jit-inline-error", countWarning);
        warningEl.setAttribute("role", "alert");
        warningEl.setAttribute("data-delete-warning", "true");
        body.appendChild(warningEl);
      }
    } else if (cfg.kind === "reauthenticate_confirm") {
      const count = cfg.filenames.length;
      const singleName = cfg.filenames[0] ?? "this document";
      const message =
        count <= 1
          ? `You have unsaved changes in ‘${singleName}’. Signing in again will close open documents and discard unsaved edits.`
          : `You have unsaved changes in ${count} documents. Signing in again will close open documents and discard unsaved edits.`;
      body.appendChild(el("p", "jit-modal-subtitle", message));
      if (count > 1) {
        const list = el("ul", "dirty-close-file-list");
        for (const filename of cfg.filenames) {
          list.appendChild(el("li", undefined, filename));
        }
        body.appendChild(list);
      }
    } else {
      const subtitle =
        cfg.kind === "new_wiki_page"
          ? `Create a new encrypted Wiki page in ${cfg.folderLabel}.`
          : cfg.kind === "new_office_document"
            ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).subtitle
            : cfg.kind === "new_folder"
              ? `Create a new folder in ${cfg.folderLabel}. Use "/" to create nested folders (for example, Finance/2026/Q4).`
              : `Enter a new name for ‘${cfg.itemName}’.`;
      body.appendChild(el("p", "jit-modal-subtitle", subtitle));

      const field = el("label", "field");
      const fieldLabel =
        cfg.kind === "new_wiki_page"
          ? "Page title"
          : cfg.kind === "new_office_document"
            ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).fieldLabel
            : cfg.kind === "new_folder"
              ? "Folder name or path"
              : "New name";
      field.appendChild(el("span", "field-label", fieldLabel));

      const input = el("input", "field-input");
      input.type = "text";
      input.name =
        cfg.kind === "new_wiki_page"
          ? "wiki_page_title"
          : cfg.kind === "new_office_document"
            ? "office_document_title"
            : cfg.kind === "new_folder"
              ? "folder_name"
              : "rename_value";
      input.placeholder =
        cfg.kind === "new_wiki_page"
          ? "e.g. Q4 Board Notes"
          : cfg.kind === "new_office_document"
            ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).placeholder
            : cfg.kind === "new_folder"
              ? "e.g. Finance/2026/Q4"
              : cfg.itemName;
      input.autocomplete = "off";
      input.disabled = this.busy;
      input.value =
        cfg.kind === "rename"
          ? cfg.itemName
          : cfg.kind === "new_wiki_page" || cfg.kind === "new_office_document"
            ? (cfg.initialTitle ?? "")
            : "";
      textInput = input;
      field.appendChild(input);
      form.appendChild(field);
    }

    if (this.error) {
      const errEl = el("div", "jit-inline-error", this.error);
      errEl.setAttribute("role", "alert");
      form.appendChild(errEl);
    }

    const actions = el("div", "jit-modal-actions");
    const cancelBtn = el("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = this.busy;
    cancelBtn.setAttribute("data-crud-cancel", "true");
    cancelBtn.addEventListener("click", () => {
      this.close();
    });

    const confirmLabel =
      cfg.kind === "new_wiki_page"
        ? "Create Page"
        : cfg.kind === "new_office_document"
          ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).confirmLabel
          : cfg.kind === "new_folder"
            ? "Create Folder"
            : cfg.kind === "rename"
              ? "Rename"
              : cfg.kind === "reauthenticate_confirm"
                ? "Discard & Sign In Again"
                : (cfg.confirmLabel ?? "Delete");
    const isDestructive =
      cfg.kind === "delete_confirm" || cfg.kind === "reauthenticate_confirm";
    const confirmBtn = el(
      "button",
      isDestructive ? "btn btn-danger" : "btn btn-primary",
      this.busy ? "Working…" : confirmLabel,
    );
    confirmBtn.type = "submit";
    confirmBtn.disabled = this.busy;
    confirmBtn.setAttribute("data-crud-confirm", "true");

    actions.appendChild(cancelBtn);
    actions.appendChild(confirmBtn);
    form.appendChild(actions);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (this.busy || this.active !== cfg) {
        return;
      }
      if (cfg.kind === "delete_confirm" || cfg.kind === "reauthenticate_confirm") {
        const handler = cfg.onConfirm;
        this.close();
        void handler();
        return;
      }
      const value = textInput?.value.trim() ?? "";
      if (!value) {
        this.error =
          cfg.kind === "new_wiki_page"
            ? "Enter a title for the new Wiki page."
            : cfg.kind === "new_office_document"
              ? officeDocumentModalCopy(cfg.format, cfg.folderLabel).emptyError
              : cfg.kind === "new_folder"
                ? "Enter a folder name."
                : "Enter a new name.";
        this.onStateChanged();
        return;
      }
      const handler = cfg.onConfirm;
      this.close();
      void handler(value);
    });

    body.appendChild(form);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    const focusTarget: HTMLElement = textInput ?? cancelBtn;
    queueMicrotask(() => {
      if (
        this.active === cfg &&
        this.modalGeneration === generation &&
        typeof focusTarget.focus === "function"
      ) {
        focusTarget.focus();
      }
    });

    return backdrop;
  }
}

// ---------------------------------------------------------------------------
// 4. Quiet Transient Toast Manager (`#veil-toast-host`)
// ---------------------------------------------------------------------------

export interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

export class ToastManager {
  private items: ToastItem[] = [];
  private nextId = 1;
  private timers = new Map<number, ReturnType<typeof setTimeout>>();
  private hostEl: HTMLElement | null = null;
  private readonly defaultDurationMs: number;

  constructor(defaultDurationMs = 3500) {
    this.defaultDurationMs = defaultDurationMs;
  }

  public attachHost(host: HTMLElement | null): void {
    this.hostEl = host;
    this.renderIntoHost();
  }

  public getItems(): readonly ToastItem[] {
    return this.items;
  }

  public show(
    message: string,
    tone: ToastTone = "info",
    durationMs = this.defaultDurationMs,
  ): number {
    const trimmed = message.trim();
    if (!trimmed) {
      return 0;
    }
    const id = this.nextId++;
    this.items = [...this.items.slice(-3), { id, message: trimmed, tone }];
    this.renderIntoHost();

    if (durationMs > 0) {
      const timer = setTimeout(() => {
        this.dismiss(id);
      }, durationMs);
      this.timers.set(id, timer);
    }
    return id;
  }

  public dismiss(id: number): void {
    const timer = this.timers.get(id);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
    const before = this.items.length;
    this.items = this.items.filter((item) => item.id !== id);
    if (this.items.length !== before) {
      this.renderIntoHost();
    }
  }

  public clearAll(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
    this.items = [];
    this.renderIntoHost();
  }

  public renderIntoHost(): void {
    const host = this.hostEl;
    if (!host) {
      return;
    }
    host.replaceChildren();
    for (const item of this.items) {
      const toast = el("div", `veil-toast veil-toast-${item.tone}`);
      toast.setAttribute("role", "status");
      toast.setAttribute("aria-live", "polite");
      toast.setAttribute("data-toast-id", String(item.id));
      toast.appendChild(el("span", "veil-toast-text", item.message));

      const closeBtn = el("button", "veil-toast-close");
      closeBtn.type = "button";
      closeBtn.setAttribute("aria-label", "Dismiss notification");
      closeBtn.appendChild(createNavIcon("close", "veil-toast-close-icon"));
      closeBtn.addEventListener("click", () => {
        this.dismiss(item.id);
      });
      toast.appendChild(closeBtn);
      host.appendChild(toast);
    }
  }
}

// ---------------------------------------------------------------------------
// 5. Step-by-Step Sign-In Wizard & Calm Lock Screen
// ---------------------------------------------------------------------------

export type AuthWizardView =
  | "signin_step1"
  | "signin_step2_totp"
  | "signin_step3_vault"
  | "lock_screen";

export function resolveAuthWizardView(
  session: SessionStateDto | null,
): AuthWizardView | null {
  if (!session || session.status === "unauthenticated") {
    return "signin_step1";
  }
  if (session.status === "locked") {
    return "lock_screen";
  }
  if (session.status === "pending_totp") {
    return "signin_step2_totp";
  }
  if (session.status === "authenticated" && !session.vault_unlocked) {
    return "signin_step3_vault";
  }
  return null;
}

/**
 * Returns true when the main workspace shell (and any active JIT modal) should remain
 * mounted. In addition to a fully unlocked workspace, keeps the shell mounted while an
 * authenticated session is actively recovering from `vault_locked` via a JIT "vault"
 * prompt so the user unlocks once in-place and auto-resumes their pending action
 * without stranding an orphaned JIT modal behind Step 3.
 */
export function shouldRenderWorkspaceShell(
  session: SessionStateDto | null,
  activePromptKind: "totp" | "vault" | "root_passphrase" | null,
): boolean {
  if (resolveAuthWizardView(session) === null) {
    return true;
  }
  return session?.status === "authenticated" && activePromptKind === "vault";
}

export function resolvePostClearAuthStatus(
  currentStatus: SessionStateDto["status"] | null | undefined,
): "locked" | "unauthenticated" {
  return currentStatus === "locked" ? "locked" : "unauthenticated";
}

export interface AuthWizardRefs {
  clearSecretInputs: () => void;
}

export interface AuthWizardProps {
  session: SessionStateDto | null;
  status: AppStatusDto | null;
  lastEmail: string;
  busy: boolean;
  inlineError: string | null;
  onLogin: (email: string, password: string) => void | Promise<void>;
  onVerifyTotp: (code: string) => void | Promise<void>;
  onUnlockVault: (passphrase: string, deviceId?: string) => void | Promise<void>;
  onSwitchAccount: () => void | Promise<void>;
  onSignOut: () => void | Promise<void>;
  onOpenSecuritySettings: () => void;
  populateProtectedPill: (btn: HTMLButtonElement) => void;
  onRegisterProtectedPill?: (btn: HTMLButtonElement) => void;
}

function stripUrlSchemeForDisplay(raw?: string): string {
  if (!raw) {
    return "Configured via environment";
  }
  return raw.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
}

export function renderAuthWizardCard(props: AuthWizardProps): {
  card: HTMLElement;
  refs: AuthWizardRefs;
} {
  const view = resolveAuthWizardView(props.session) ?? "signin_step1";
  const card = el("section", "card hub-auth-card");
  card.id = "veil-auth-panel";
  card.setAttribute("data-auth-wizard-view", view);

  const brand = el("div", "hub-auth-brand");
  brand.appendChild(createVeilLogoMark("veil-logo-lg"));
  brand.appendChild(el("h1", "hub-auth-wordmark", "Veil"));
  card.appendChild(brand);

  let activePasswordInput: HTMLInputElement | null = null;
  let activePassphraseInput: HTMLInputElement | null = null;
  let activeOtpHandle: SixDigitOtpHandle | null = null;
  let resetFormSubmitted: (() => void) | null = null;

  const clearSecretInputs = (): void => {
    if (activePasswordInput) {
      activePasswordInput.value = "";
    }
    if (activePassphraseInput) {
      activePassphraseInput.value = "";
    }
    if (activeOtpHandle) {
      activeOtpHandle.clear();
    }
    resetFormSubmitted?.();
  };

  if (view === "signin_step1" || view === "lock_screen") {
    const isLocked = view === "lock_screen";
    const rememberedEmail = props.session?.username || props.lastEmail || "";

    card.appendChild(
      el(
        "h2",
        "hub-auth-heading",
        isLocked ? "Welcome back — Unlock Veil" : "Sign in to Veil",
      ),
    );

    if (isLocked) {
      card.appendChild(
        el(
          "p",
          "hub-auth-subtitle",
          "Veil is locked and decrypted documents have been cleared from memory.",
        ),
      );
    }

    const form = el("form", "form-stack");

    const emailField = el("label", "field");
    emailField.appendChild(el("span", "field-label", "Email"));
    const emailInput = el("input", "field-input");
    emailInput.type = "email";
    emailInput.name = "email";
    emailInput.placeholder = "name@company.com";
    emailInput.autocomplete = "username";
    emailInput.value = rememberedEmail;
    emailInput.disabled = props.busy;
    emailField.appendChild(emailInput);
    form.appendChild(emailField);

    const passwordField = el("label", "field");
    passwordField.appendChild(el("span", "field-label", "Password"));
    const passwordInput = el("input", "field-input");
    passwordInput.type = "password";
    passwordInput.name = "password";
    passwordInput.placeholder = "Enter your password";
    passwordInput.autocomplete = "off";
    passwordInput.disabled = props.busy;
    activePasswordInput = passwordInput;
    passwordField.appendChild(passwordInput);
    form.appendChild(passwordField);

    if (props.inlineError) {
      const errEl = el("div", "jit-inline-error", props.inlineError);
      errEl.setAttribute("role", "alert");
      errEl.setAttribute("data-auth-error", "true");
      form.appendChild(errEl);
    }

    // Collapsed "Connection settings" disclosure on Step 1
    if (!isLocked) {
      const disclosure = el(
        "details",
        "hub-advanced-disclosure wizard-connection-disclosure",
      );
      disclosure.setAttribute("data-connection-settings", "true");
      disclosure.appendChild(el("summary", undefined, "Connection settings"));

      const connGrid = el("dl", "wizard-conn-meta");
      const serverRow = el("div", "wizard-conn-row");
      serverRow.appendChild(el("dt", "meta-key", "Server"));
      serverRow.appendChild(
        el(
          "dd",
          "meta-val mono",
          stripUrlSchemeForDisplay(
            props.status?.server_url ?? props.session?.server_url,
          ),
        ),
      );
      connGrid.appendChild(serverRow);

      const storageRow = el("div", "wizard-conn-row");
      storageRow.appendChild(el("dt", "meta-key", "Storage"));
      storageRow.appendChild(
        el("dd", "meta-val", formatStorageStatusSummary(props.status)),
      );
      connGrid.appendChild(storageRow);

      disclosure.appendChild(connGrid);
      form.appendChild(disclosure);
    }

    const submitBtn = el(
      "button",
      "btn btn-primary hub-auth-submit",
      props.busy
        ? isLocked
          ? "Unlocking…"
          : "Signing in…"
        : isLocked
          ? "Continue to Unlock"
          : "Sign In",
    );
    submitBtn.type = "submit";
    submitBtn.disabled = props.busy;
    form.appendChild(submitBtn);

    if (isLocked) {
      const secondaryRow = el("div", "wizard-secondary-actions");
      const switchBtn = el("button", "btn btn-ghost btn-sm", "Switch account");
      switchBtn.type = "button";
      switchBtn.disabled = props.busy;
      switchBtn.setAttribute("data-lock-switch-account", "true");
      switchBtn.addEventListener("click", () => {
        clearSecretInputs();
        void props.onSwitchAccount();
      });
      secondaryRow.appendChild(switchBtn);
      form.appendChild(secondaryRow);
    }

    let submitted = false;
    resetFormSubmitted = () => {
      submitted = false;
    };

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (props.busy || submitted) {
        return;
      }
      submitted = true;
      const email = emailInput.value.trim();
      const password = passwordInput.value;
      // Clear password synchronously BEFORE dispatching async login!
      passwordInput.value = "";
      let result: void | Promise<void>;
      try {
        result = props.onLogin(email, password);
      } catch {
        submitted = false;
        return;
      }
      if (result && typeof (result as Promise<void>).then === "function") {
        void (result as Promise<void>).then(
          () => {
            submitted = false;
          },
          () => {
            submitted = false;
          },
        );
      } else {
        submitted = false;
      }
    });

    card.appendChild(form);
    queueMicrotask(() => {
      if (isLocked && rememberedEmail && !props.busy) {
        passwordInput.focus();
      }
    });
  } else if (view === "signin_step2_totp") {
    card.appendChild(el("div", "wizard-step-badge", "Step 2 of 3"));
    card.appendChild(el("h2", "hub-auth-heading", "Two-factor verification"));
    card.appendChild(
      el(
        "p",
        "hub-auth-subtitle",
        "Enter the 6-digit code from your authenticator app to continue signing in.",
      ),
    );

    const form = el("form", "form-stack");
    const otp = createSixDigitOtpInput({
      disabled: props.busy,
      onComplete: (code) => props.onVerifyTotp(code),
    });
    activeOtpHandle = otp;
    form.appendChild(otp.element);

    if (props.inlineError) {
      const errEl = el("div", "jit-inline-error", props.inlineError);
      errEl.setAttribute("role", "alert");
      errEl.setAttribute("data-auth-error", "true");
      form.appendChild(errEl);
    }

    const btnRow = el("div", "hub-unlock-actions");
    const verifyBtn = el(
      "button",
      "btn btn-primary",
      props.busy ? "Verifying…" : "Verify & Continue",
    );
    verifyBtn.type = "submit";
    verifyBtn.disabled = props.busy;
    btnRow.appendChild(verifyBtn);

    const signOutBtn = el("button", "btn btn-secondary", "Sign Out");
    signOutBtn.type = "button";
    signOutBtn.disabled = props.busy;
    signOutBtn.addEventListener("click", () => {
      clearSecretInputs();
      void props.onSignOut();
    });
    btnRow.appendChild(signOutBtn);
    form.appendChild(btnRow);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (props.busy || otp.isSubmitting()) {
        return;
      }
      if (otp.triggerSubmitIfComplete()) {
        return;
      }
      const firstEmpty = otp.inputs.find((box) => box.value.length === 0);
      if (firstEmpty && typeof firstEmpty.focus === "function") {
        firstEmpty.focus();
      } else {
        otp.focusFirst();
      }
    });

    card.appendChild(form);
    queueMicrotask(() => {
      if (!props.busy) {
        otp.focusFirst();
      }
    });
  } else {
    // Step 3: Unlock Vault (once per session — NEVER shows TOTP input here!)
    const totalSteps = props.session?.totp_enrolled ? 3 : 2;
    card.appendChild(
      el("div", "wizard-step-badge", `Step ${totalSteps} of ${totalSteps}`),
    );
    card.appendChild(el("h2", "hub-auth-heading", "Unlock Vault"));
    card.appendChild(
      el(
        "p",
        "hub-auth-subtitle",
        "Enter your vault passphrase once for this session. You won’t be asked again until Veil locks.",
      ),
    );

    const form = el("form", "form-stack");
    const passField = el("label", "field");
    passField.appendChild(el("span", "field-label", "Vault passphrase"));
    const passInput = el("input", "field-input");
    passInput.type = "password";
    passInput.name = "vault_passphrase";
    passInput.placeholder = "Enter your vault passphrase";
    passInput.autocomplete = "off";
    passInput.disabled = props.busy;
    activePassphraseInput = passInput;
    passField.appendChild(passInput);
    form.appendChild(passField);

    // Optional device override tucked cleanly inside collapsed disclosure
    const advanced = el("details", "hub-advanced-disclosure");
    advanced.appendChild(el("summary", undefined, "Device options"));
    const devField = el("label", "field");
    devField.appendChild(el("span", "field-label", "Device override (optional)"));
    const devInput = el("input", "field-input mono");
    devInput.type = "text";
    devInput.name = "device_id";
    devInput.placeholder = props.session?.active_device_id
      ? "Using enrolled device"
      : "Default device";
    devInput.autocomplete = "off";
    devInput.disabled = props.busy;
    devField.appendChild(devInput);
    advanced.appendChild(devField);
    form.appendChild(advanced);

    if (props.inlineError) {
      const errEl = el("div", "jit-inline-error", props.inlineError);
      errEl.setAttribute("role", "alert");
      errEl.setAttribute("data-auth-error", "true");
      form.appendChild(errEl);
    }

    const btnRow = el("div", "hub-unlock-actions");
    const unlockBtn = el(
      "button",
      "btn btn-primary",
      props.busy ? "Unlocking…" : "Unlock Veil",
    );
    unlockBtn.type = "submit";
    unlockBtn.disabled = props.busy;
    btnRow.appendChild(unlockBtn);

    const signOutBtn = el("button", "btn btn-secondary", "Sign Out");
    signOutBtn.type = "button";
    signOutBtn.disabled = props.busy;
    signOutBtn.addEventListener("click", () => {
      clearSecretInputs();
      void props.onSignOut();
    });
    btnRow.appendChild(signOutBtn);
    form.appendChild(btnRow);

    let submitted = false;
    resetFormSubmitted = () => {
      submitted = false;
    };

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (props.busy || submitted) {
        return;
      }
      submitted = true;
      const passphrase = passInput.value;
      const deviceId = devInput.value.trim();
      // Clear passphrase synchronously BEFORE dispatching async unlock_vault!
      passInput.value = "";
      let result: void | Promise<void>;
      try {
        result = props.onUnlockVault(passphrase, deviceId || undefined);
      } catch {
        submitted = false;
        return;
      }
      if (result && typeof (result as Promise<void>).then === "function") {
        void (result as Promise<void>).then(
          () => {
            submitted = false;
          },
          () => {
            submitted = false;
          },
        );
      } else {
        submitted = false;
      }
    });

    card.appendChild(form);
    queueMicrotask(() => {
      if (!props.busy) {
        passInput.focus();
      }
    });
  }

  const cardFooter = el("div", "hub-auth-footer");
  const protectedBtn = el("button", "hub-protected-pill");
  protectedBtn.type = "button";
  protectedBtn.id = "veil-protected-pill";
  props.populateProtectedPill(protectedBtn);
  protectedBtn.addEventListener("click", () => {
    props.onOpenSecuritySettings();
  });
  props.onRegisterProtectedPill?.(protectedBtn);
  cardFooter.appendChild(protectedBtn);
  card.appendChild(cardFooter);

  return {
    card,
    refs: {
      clearSecretInputs,
    },
  };
}

export interface LogoutFeedback {
  toastMessage: string;
  toastTone: ToastTone;
  bannerNotice: string | null;
}

/**
 * Formats non-secret sign-out feedback distinguishing confirmed remote server
 * session revocation from local-only memory purge.
 */
export function formatLogoutFeedback(result: LogoutResponseDto): LogoutFeedback {
  if (result.session_revoked) {
    return {
      toastMessage: "Signed out — server session revoked.",
      toastTone: "success",
      bannerNotice: null,
    };
  }
  if (result.local_session_cleared) {
    return {
      toastMessage: "Signed out locally — server revocation unconfirmed.",
      toastTone: "warning",
      bannerNotice:
        "Signed out locally and cleared device memory, but server session revocation could not be confirmed.",
    };
  }
  return {
    toastMessage: "Signed out.",
    toastTone: "info",
    bannerNotice: null,
  };
}
