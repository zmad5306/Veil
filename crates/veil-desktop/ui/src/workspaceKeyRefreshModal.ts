/**
 * CSP-Safe, Keyboard-Accessible Guided "Refresh Workspace Keys" Modal Controller (Story #183).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports here (`./workspaceKeyRefreshModal.css` is imported centrally in `main.ts`)
 *   so this module is directly testable under Node 22 `--experimental-strip-types`.
 * - Pure DOM construction (`document.createElement`, `textContent`): ZERO `innerHTML`,
 *   `outerHTML`, `insertAdjacentHTML`, inline `style=""`, or `.style.*` mutations.
 * - ZERO `localStorage`, `sessionStorage`, `IndexedDB`, `window.prompt`, `fetch`, `Date.now()`,
 *   or inline passphrase fields (all cryptographic work uses Rust RAM-only unlocked vault + TOTP step-up).
 */

import type { CryptoPostureDisplay } from "./desktopSecurityGuards.ts";
import { createNavIcon } from "./icons.ts";
import {
  extractStaleRevokedSignerWarning,
  formatDpopError,
  formatStory3SecurityError,
  formatStory4SecurityError,
  isDpopDeviceRevokedError,
  isDpopError,
  isForbiddenError,
  isIdentityVerificationError,
  isRecipientNotInWorkspaceError,
  isRotationRosterBlockedError,
  isSessionEndedError,
  isStaleRevokedSignerConfirmationRequiredError,
  isTotpStepUpError,
  isVaultLockedError,
  isWorkspaceIntegrityError,
  isWorkspaceKeysStaleError,
  parseIpcError,
  RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
  ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  type RotateWorkspaceWkekRequest,
  type RotateWorkspaceWkekResponseDto,
  type StaleRevokedSignerWarningDto,
} from "./ipc.ts";
import {
  isJitAuthCancelledError,
  JitAuthCancelledError,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth.ts";

export interface WorkspaceKeyRefreshTarget {
  workspaceId: string;
  workspaceDisplayName: string;
  deviceId?: string;
  activeMemberCount?: number;
  staleReason?: string | null;
  staleSince?: string | null;
}

export interface WorkspaceKeyRefreshModalDeps {
  rotateWorkspaceWkek: (
    request: RotateWorkspaceWkekRequest,
  ) => Promise<RotateWorkspaceWkekResponseDto>;
  runWithJitAuth: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  getDeviceId: () => string | undefined;
  getExpectedSessionId?: () => string | undefined;
  getCryptoPosture?: () => CryptoPostureDisplay;
  isStepUpValid?: () => boolean;
  isDisplayProtectionBlocked?: () => boolean;
  onStateChanged: () => void;
  onToast: (message: string, tone?: ToastTone) => void;
  onRefreshCompleted?: (
    result: RotateWorkspaceWkekResponseDto,
  ) => void | Promise<void>;
  onVerificationAlert?: (code: string) => void;
  onSessionEnded?: () => void;
  cancelJitPrompt?: (reason: string) => void;
}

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

export function formatKeyRefreshExplanation(
  workspaceDisplayName: string,
): string {
  const name = workspaceDisplayName.trim() || "this workspace";
  return `Refreshing keys for ‘${name}’ secures future uploads against recently removed devices. Existing documents stay readable for current team members without re-uploading.`;
}

export function formatKeyRefreshSuccessToast(
  result: Pick<
    RotateWorkspaceWkekResponseDto,
    "recipient_user_count" | "wrapped_device_count"
  >,
  workspaceDisplayName: string,
): string {
  const name = workspaceDisplayName.trim() || "Workspace";
  const members = result.recipient_user_count;
  const devices = result.wrapped_device_count;
  if (members > 0 && devices > 0) {
    return `Refreshed encryption keys for ‘${name}’ (${members} team ${members === 1 ? "member" : "members"} across ${devices} ${devices === 1 ? "device" : "devices"}).`;
  }
  return `Refreshed encryption keys for ‘${name}’.`;
}

const UTC_TIMESTAMP_FORMATTER = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
  timeZoneName: "short",
});

function formatUnixSecondsUtc(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return "Unknown time";
  }
  return UTC_TIMESTAMP_FORMATTER.format(date);
}

export function formatFriendlyKeyRefreshError(err: unknown): string {
  if (isDpopError(err)) {
    return formatDpopError(err);
  }
  const story3Msg = formatStory3SecurityError(err);
  if (story3Msg) {
    return story3Msg;
  }
  const story4Msg = formatStory4SecurityError(err);
  if (story4Msg) {
    return story4Msg;
  }
  if (isForbiddenError(err)) {
    return "Only workspace owners and admins can refresh workspace encryption keys.";
  }
  if (isRotationRosterBlockedError(err)) {
    return ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE;
  }
  if (isRecipientNotInWorkspaceError(err)) {
    return RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE;
  }
  if (isWorkspaceKeysStaleError(err)) {
    return WORKSPACE_KEYS_STALE_ERROR_MESSAGE;
  }
  const parsed = parseIpcError(err);
  if (parsed) {
    if (parsed.code === "TOTP_ENROLLMENT_REQUIRED") {
      return "Two-factor authentication must be set up on your account before refreshing workspace encryption keys.";
    }
    if (isTotpStepUpError(err)) {
      return "Two-factor verification is required to refresh workspace encryption keys.";
    }
    if (isVaultLockedError(err)) {
      return "Unlock Veil to refresh workspace encryption keys.";
    }
    if (isSessionEndedError(err)) {
      return "Your session has ended. Please sign in again to continue.";
    }
    if (parsed.code === "BLOB_COMMITMENT_REQUIRED") {
      return "This workspace requires an updated Veil app to save changes. Update Veil and try again.";
    }
    if (parsed.code === "BLOB_COMMITMENT_INVALID") {
      return "Veil could not verify the security details for this save. Refresh your workspace and try again.";
    }
    if (parsed.code === "transport_error" || parsed.code === "storage_error") {
      return "Unable to reach the Veil server right now. Check your connection and try again.";
    }
    if (parsed.code === "storage_conflict" || parsed.status === 409) {
      return "Workspace membership or encryption state changed while refreshing keys. Try again.";
    }
    if (parsed.code === "not_found" || parsed.status === 404) {
      return "This workspace could not be found. Refresh your workspace list and try again.";
    }
    if (parsed.code === "security_policy_violation") {
      return "This action was blocked by your workspace security policy.";
    }
  }
  return "Unable to refresh workspace encryption keys right now. Please try again.";
}

function isFocusableElement(node: HTMLElement): boolean {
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

function collectFocusableElements(root: HTMLElement): HTMLElement[] {
  const results: HTMLElement[] = [];
  const walk = (parent: HTMLElement): void => {
    const children = Array.from(parent.children ?? []) as HTMLElement[];
    for (const child of children) {
      if (isFocusableElement(child)) {
        results.push(child);
      }
      walk(child);
    }
  };
  walk(root);
  return results;
}

export class WorkspaceKeyRefreshModalController {
  private readonly deps: WorkspaceKeyRefreshModalDeps;
  private target: WorkspaceKeyRefreshTarget | null = null;
  private requireStrictPq = false;
  private submitting = false;
  private permissionDenied = false;
  private actionError: string | null = null;
  private pendingRevokedSignerWarning: StaleRevokedSignerWarningDto | null = null;
  private revokedSignerAcknowledged = false;
  private pendingInitialFocus = false;
  private pendingFocusStrictPq = false;
  private modalGeneration = 0;
  private activeJitRequests = 0;
  private previouslyFocusedElement: HTMLElement | null = null;

  constructor(deps: WorkspaceKeyRefreshModalDeps) {
    this.deps = deps;
  }

  isOpen(): boolean {
    return this.target !== null;
  }

  isBusy(): boolean {
    return this.submitting;
  }

  getActiveWorkspaceId(): string | null {
    return this.target?.workspaceId ?? null;
  }

  isStrictPostQuantumRequired(): boolean {
    return this.requireStrictPq;
  }

  getPendingRevokedSignerWarning(): StaleRevokedSignerWarningDto | null {
    return this.pendingRevokedSignerWarning
      ? { ...this.pendingRevokedSignerWarning }
      : null;
  }

  isRevokedSignerAcknowledged(): boolean {
    return this.revokedSignerAcknowledged;
  }

  setRevokedSignerAcknowledged(acknowledged: boolean): void {
    if (
      !this.target ||
      this.submitting ||
      this.permissionDenied ||
      !this.pendingRevokedSignerWarning
    ) {
      return;
    }
    this.revokedSignerAcknowledged = acknowledged;
    if (acknowledged) {
      this.actionError = null;
    }
    this.deps.onStateChanged();
  }

  setStrictPostQuantumRequired(required: boolean): void {
    if (!this.target || this.submitting || this.permissionDenied) {
      return;
    }
    this.requireStrictPq = required;
    this.pendingFocusStrictPq = true;
    this.deps.onStateChanged();
  }

  private isCurrentGeneration(generation: number): boolean {
    return this.target !== null && this.modalGeneration === generation;
  }

  private async runOwnedJitAuth<T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ): Promise<T> {
    this.activeJitRequests += 1;
    try {
      return await this.deps.runWithJitAuth(options, actionFn);
    } finally {
      this.activeJitRequests = Math.max(0, this.activeJitRequests - 1);
    }
  }

  open(target: WorkspaceKeyRefreshTarget): void {
    if (!this.target && typeof document !== "undefined") {
      const active = document.activeElement as HTMLElement | null;
      if (active && typeof active.focus === "function") {
        this.previouslyFocusedElement = active;
      }
    }
    if (this.activeJitRequests > 0) {
      this.deps.cancelJitPrompt?.("key_refresh_modal_reopened");
    }
    this.modalGeneration += 1;
    this.target = {
      ...target,
      workspaceDisplayName: target.workspaceDisplayName.trim() || "Workspace",
    };
    this.requireStrictPq = false;
    this.submitting = false;
    this.permissionDenied = false;
    this.actionError = null;
    this.pendingRevokedSignerWarning = null;
    this.revokedSignerAcknowledged = false;
    this.pendingInitialFocus = true;
    this.pendingFocusStrictPq = false;
    this.deps.onStateChanged();
  }

  close(reason = "key_refresh_modal_closed"): void {
    if (!this.target) {
      return;
    }
    if (this.activeJitRequests > 0) {
      this.deps.cancelJitPrompt?.(reason);
    }
    const restoreTarget = this.previouslyFocusedElement;
    this.previouslyFocusedElement = null;

    this.modalGeneration += 1;
    this.target = null;
    this.requireStrictPq = false;
    this.submitting = false;
    this.permissionDenied = false;
    this.actionError = null;
    this.pendingRevokedSignerWarning = null;
    this.revokedSignerAcknowledged = false;
    this.pendingInitialFocus = false;
    this.pendingFocusStrictPq = false;
    this.deps.onStateChanged();

    if (
      restoreTarget &&
      typeof restoreTarget.focus === "function" &&
      restoreTarget.isConnected !== false
    ) {
      restoreTarget.focus();
    }
  }

  async submitRefresh(): Promise<boolean> {
    const activeTarget = this.target;
    if (!activeTarget || this.submitting || this.permissionDenied) {
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      this.close("display_protection_blocked");
      return false;
    }
    if (
      this.pendingRevokedSignerWarning !== null &&
      !this.revokedSignerAcknowledged
    ) {
      this.actionError =
        "Confirm that you have reviewed the removed device details before continuing.";
      this.deps.onStateChanged();
      return false;
    }

    const generation = this.modalGeneration;
    const deviceId = activeTarget.deviceId ?? this.deps.getDeviceId();
    const expectedSessionId = this.deps.getExpectedSessionId?.();
    const requirePq = this.requireStrictPq;
    const confirmRevokedSigner =
      this.pendingRevokedSignerWarning !== null &&
      this.revokedSignerAcknowledged;

    this.submitting = true;
    this.actionError = null;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: `refresh encryption keys for ‘${activeTarget.workspaceDisplayName}’`,
          requiresVault: true,
          requiresStepUp: true,
          deviceId,
        },
        () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          if (this.deps.isDisplayProtectionBlocked?.()) {
            this.close("display_protection_blocked");
            throw new JitAuthCancelledError("display_protection_blocked");
          }
          if (
            expectedSessionId !== undefined &&
            this.deps.getExpectedSessionId?.() !== expectedSessionId
          ) {
            this.close("session_changed");
            this.deps.onSessionEnded?.();
            throw new JitAuthCancelledError("session_changed");
          }
          return this.deps.rotateWorkspaceWkek({
            workspace_id: activeTarget.workspaceId,
            require_pq: requirePq,
            ...(confirmRevokedSigner ? { confirm_revoked_signer: true } : {}),
            device_id: deviceId ?? null,
            expected_session_id: expectedSessionId ?? null,
          });
        },
      );
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.close("display_protection_blocked");
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId?.() !== expectedSessionId
      ) {
        this.close("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }

      const toastMsg = formatKeyRefreshSuccessToast(
        response,
        activeTarget.workspaceDisplayName,
      );
      this.submitting = false;
      this.close("key_refresh_completed");
      this.deps.onToast(toastMsg, "success");
      await this.deps.onRefreshCompleted?.(response);
      return true;
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      this.submitting = false;
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.close("display_protection_blocked");
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId?.() !== expectedSessionId
      ) {
        this.close("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isJitAuthCancelledError(err)) {
        this.pendingInitialFocus = true;
        this.deps.onStateChanged();
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.close(isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended");
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isStaleRevokedSignerConfirmationRequiredError(err)) {
        const warning = extractStaleRevokedSignerWarning(err);
        this.pendingRevokedSignerWarning = warning;
        this.revokedSignerAcknowledged = false;
        this.actionError = warning ? null : formatFriendlyKeyRefreshError(err);
        this.pendingInitialFocus = true;
        this.deps.onStateChanged();
        return false;
      }
      if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
        const alertCode = parseIpcError(err)?.code;
        if (alertCode) {
          this.deps.onVerificationAlert?.(alertCode);
        }
      }
      if (isForbiddenError(err)) {
        this.permissionDenied = true;
      }
      this.actionError = formatFriendlyKeyRefreshError(err);
      this.pendingInitialFocus = true;
      this.deps.onStateChanged();
      return false;
    }
  }

  renderModal(): HTMLElement | null {
    const activeTarget = this.target;
    if (!activeTarget) {
      return null;
    }

    const backdrop = el(
      "div",
      "hub-modal-backdrop key-refresh-modal-backdrop",
    );
    backdrop.setAttribute("data-key-refresh-modal", "true");
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && !this.isBusy()) {
        this.close("backdrop");
      }
    });

    const dialog = el("div", "hub-modal key-refresh-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "key-refresh-modal-title");
    dialog.tabIndex = -1;
    dialog.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        if (!this.isBusy()) {
          this.close("escape");
        }
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      const focusable = collectFocusableElements(dialog);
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
      const active =
        typeof document !== "undefined"
          ? (document.activeElement as HTMLElement | null)
          : null;
      const activeIdx = active ? focusable.indexOf(active) : -1;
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

    // Header
    const header = el("div", "hub-modal-header");
    const titleGroup = el("div", "hub-modal-title-group");
    const iconWrap = el("span", "hub-modal-icon");
    iconWrap.appendChild(createNavIcon("shield", "veil-icon-md"));
    titleGroup.appendChild(iconWrap);
    const title = el(
      "h2",
      "hub-modal-title key-refresh-modal-title",
      "Refresh Workspace Keys",
    );
    title.id = "key-refresh-modal-title";
    titleGroup.appendChild(title);
    header.appendChild(titleGroup);

    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close refresh workspace keys dialog");
    closeBtn.setAttribute("data-key-refresh-action", "close");
    closeBtn.disabled = this.isBusy();
    closeBtn.appendChild(createNavIcon("close", "veil-icon-sm"));
    closeBtn.addEventListener("click", () => {
      if (!this.isBusy()) {
        this.close("close_button");
      }
    });
    header.appendChild(closeBtn);
    dialog.appendChild(header);

    // Body
    const body = el("div", "hub-modal-body key-refresh-modal-body");

    const explanation = el(
      "p",
      "jit-modal-subtitle key-refresh-explanation",
      formatKeyRefreshExplanation(activeTarget.workspaceDisplayName),
    );
    explanation.setAttribute("data-key-refresh-explanation", "true");
    body.appendChild(explanation);

    const form = el("form", "key-refresh-modal-form");
    form.setAttribute("data-key-refresh-form", "true");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.submitRefresh();
    });

    // Pre-flight summary
    const summary = el("dl", "key-refresh-summary");
    summary.setAttribute("data-key-refresh-summary", "true");

    const memberCount = activeTarget.activeMemberCount;
    const memberSummaryText =
      typeof memberCount === "number" &&
      Number.isFinite(memberCount) &&
      memberCount > 0
        ? `${Math.trunc(memberCount)} active team ${Math.trunc(memberCount) === 1 ? "member" : "members"}`
        : "All active workspace members";

    const memberRow = el("div", "key-refresh-summary-row");
    memberRow.appendChild(
      el("dt", "key-refresh-summary-key", "Team members included"),
    );
    memberRow.appendChild(
      el("dd", "key-refresh-summary-val", memberSummaryText),
    );
    summary.appendChild(memberRow);

    const posture = this.deps.getCryptoPosture?.() ?? {
      badgeLabel: "Post-Quantum Protected",
      detail: "Protected with post-quantum encryption.",
      summary: "Post-quantum protection active.",
      tone: "pq-hybrid" as const,
    };
    const effectiveBadgeLabel = this.requireStrictPq
      ? "Post-Quantum Protected"
      : posture.badgeLabel;
    const effectiveBadgeTone = this.requireStrictPq
      ? "pq-hybrid"
      : posture.tone;

    const postureRow = el("div", "key-refresh-summary-row");
    postureRow.appendChild(
      el("dt", "key-refresh-summary-key", "Protection level"),
    );
    const postureVal = el("dd", "key-refresh-summary-val");
    postureVal.appendChild(
      el(
        "span",
        `crypto-posture-badge crypto-posture-${effectiveBadgeTone}`,
        effectiveBadgeLabel,
      ),
    );
    postureRow.appendChild(postureVal);
    summary.appendChild(postureRow);

    const stepUpActive = this.deps.isStepUpValid?.() === true;
    const mfaRow = el("div", "key-refresh-summary-row");
    mfaRow.appendChild(
      el("dt", "key-refresh-summary-key", "Two-factor code required"),
    );
    mfaRow.appendChild(
      el(
        "dd",
        "key-refresh-summary-val",
        stepUpActive
          ? "Verified recently (active for 5 minutes)"
          : "Yes — 6-digit authenticator code",
      ),
    );
    summary.appendChild(mfaRow);

    form.appendChild(summary);

    // Optional strict post-quantum protection checkbox
    const strictOption = el("label", "key-refresh-option");
    const strictCheckbox = el("input", "key-refresh-checkbox");
    strictCheckbox.type = "checkbox";
    strictCheckbox.checked = this.requireStrictPq;
    strictCheckbox.disabled = this.isBusy() || this.permissionDenied;
    strictCheckbox.setAttribute("data-key-refresh-require-pq", "true");
    strictCheckbox.addEventListener("change", () => {
      this.setStrictPostQuantumRequired(strictCheckbox.checked);
    });
    const strictCopy = el("span", "key-refresh-option-text");
    strictCopy.appendChild(
      el(
        "span",
        "key-refresh-option-title",
        "Require post-quantum protection for all devices",
      ),
    );
    strictCopy.appendChild(
      el(
        "span",
        "key-refresh-option-hint",
        "Blocks refresh if any active team member still uses a legacy device.",
      ),
    );
    strictOption.appendChild(strictCheckbox);
    strictOption.appendChild(strictCopy);
    form.appendChild(strictOption);

    if (this.pendingRevokedSignerWarning) {
      const warning = this.pendingRevokedSignerWarning;
      const warnBox = el("div", "key-refresh-revoked-warning");
      warnBox.setAttribute("role", "alert");
      warnBox.setAttribute("data-key-refresh-revoked-signer-warning", "true");

      warnBox.appendChild(
        el(
          "p",
          "key-refresh-revoked-warning-title",
          "Confirm Key Refresh After Device Removal",
        ),
      );
      warnBox.appendChild(
        el(
          "p",
          "key-refresh-revoked-warning-text",
          "The previous workspace key update was signed by a device that has since been removed. Verify out of band with your team before continuing.",
        ),
      );

      const metaList = el("dl", "key-refresh-warning-meta");
      const addMetaRow = (label: string, value: string): void => {
        const row = el("div", "key-refresh-warning-row");
        row.appendChild(el("dt", "key-refresh-warning-key", label));
        row.appendChild(el("dd", "key-refresh-warning-val", value));
        metaList.appendChild(row);
      };
      addMetaRow("Key version", `v${warning.wk_version}`);
      addMetaRow("Account", warning.signer_user_id);
      addMetaRow("Removed device", warning.signer_device_id);
      addMetaRow(
        "Identity revision",
        `#${warning.signer_root_generation} / #${warning.signer_roster_seq}`,
      );
      if (typeof warning.revoked_at === "number") {
        addMetaRow("Removed on", formatUnixSecondsUtc(warning.revoked_at));
      }
      warnBox.appendChild(metaList);

      const ackLabel = el("label", "key-refresh-confirm-check");
      const ackInput = el("input", "key-refresh-checkbox");
      ackInput.type = "checkbox";
      ackInput.checked = this.revokedSignerAcknowledged;
      ackInput.disabled = this.isBusy() || this.permissionDenied;
      ackInput.setAttribute("data-key-refresh-confirm-revoked-signer", "true");
      ackInput.addEventListener("change", () => {
        this.setRevokedSignerAcknowledged(ackInput.checked);
      });
      ackLabel.appendChild(ackInput);
      ackLabel.appendChild(
        el(
          "span",
          undefined,
          "I verified this change and want to continue refreshing workspace keys.",
        ),
      );
      warnBox.appendChild(ackLabel);
      form.appendChild(warnBox);
    }

    if (this.actionError) {
      const alertEl = el("div", "jit-inline-error key-refresh-action-error");
      alertEl.setAttribute("role", "alert");
      alertEl.setAttribute("data-key-refresh-error", "true");
      alertEl.textContent = this.actionError;
      form.appendChild(alertEl);
    }

    const footer = el("div", "jit-modal-actions key-refresh-modal-footer");
    const cancelBtn = el("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.setAttribute("data-key-refresh-action", "cancel");
    cancelBtn.disabled = this.isBusy();
    cancelBtn.addEventListener("click", () => {
      if (!this.isBusy()) {
        this.close("cancel_button");
      }
    });

    const confirmBtn = el(
      "button",
      "btn btn-primary",
      this.submitting
        ? "Refreshing Keys…"
        : this.pendingRevokedSignerWarning
          ? "Continue Refresh"
          : "Refresh Workspace Keys",
    );
    confirmBtn.type = "submit";
    confirmBtn.setAttribute("data-key-refresh-action", "confirm");
    confirmBtn.disabled =
      this.isBusy() ||
      this.permissionDenied ||
      (this.pendingRevokedSignerWarning !== null &&
        !this.revokedSignerAcknowledged);

    footer.appendChild(cancelBtn);
    footer.appendChild(confirmBtn);
    form.appendChild(footer);

    body.appendChild(form);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    if (this.submitting) {
      this.pendingFocusStrictPq = false;
      const focusGeneration = this.modalGeneration;
      queueMicrotask(() => {
        if (
          this.isCurrentGeneration(focusGeneration) &&
          this.submitting &&
          dialog.isConnected !== false &&
          typeof dialog.focus === "function"
        ) {
          dialog.focus();
        }
      });
    } else if (this.pendingFocusStrictPq) {
      this.pendingFocusStrictPq = false;
      const focusGeneration = this.modalGeneration;
      const focusTarget: HTMLElement = !strictCheckbox.disabled
        ? strictCheckbox
        : closeBtn;
      queueMicrotask(() => {
        if (
          this.isCurrentGeneration(focusGeneration) &&
          focusTarget.isConnected !== false &&
          typeof focusTarget.focus === "function"
        ) {
          focusTarget.focus();
        }
      });
    } else if (this.pendingInitialFocus) {
      this.pendingInitialFocus = false;
      const focusGeneration = this.modalGeneration;
      const focusTarget: HTMLElement = !confirmBtn.disabled
        ? confirmBtn
        : closeBtn;
      queueMicrotask(() => {
        if (
          this.isCurrentGeneration(focusGeneration) &&
          focusTarget.isConnected !== false &&
          typeof focusTarget.focus === "function"
        ) {
          focusTarget.focus();
        }
      });
    }

    return backdrop;
  }
}
