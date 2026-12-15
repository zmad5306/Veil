import { createNavIcon } from "./icons.ts";
import {
  formatDpopError,
  formatStory3SecurityError,
  formatStory4SecurityError,
  isDpopDeviceRevokedError,
  isDpopError,
  isForbiddenError,
  isRecipientNotInWorkspaceError,
  isRotationRosterBlockedError,
  isSessionEndedError,
  isTotpStepUpError,
  isVaultLockedError,
  isWorkspaceKeysStaleError,
  parseIpcError,
  RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE,
  ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  type DocumentAccessGrantDto,
  type DocumentAccessListDto,
  type DocumentShareRole,
  type ListDocumentAccessRequest,
  type RevokeDocumentAccessRequest,
  type RevokeDocumentAccessResponseDto,
  type ShareDocumentWithUserRequest,
  type ShareDocumentWithUserResponseDto,
} from "./ipc.ts";
import {
  isJitAuthCancelledError,
  JitAuthCancelledError,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth.ts";

export const SHARE_PERMISSION_DENIED_MESSAGE =
  "Only workspace owners and admins can manage sharing for this document.";

export const SHARE_SELF_ERROR_MESSAGE =
  "You already have access to this document.";

export const SHARE_RECIPIENT_USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

export interface ShareDocumentTarget {
  workspaceId: string;
  resourceId: string;
  filename: string;
  deviceId?: string;
}

export interface ShareModalDeps {
  listDocumentAccess: (
    request: ListDocumentAccessRequest,
  ) => Promise<DocumentAccessListDto>;
  shareDocumentWithUser: (
    request: ShareDocumentWithUserRequest,
  ) => Promise<ShareDocumentWithUserResponseDto>;
  revokeDocumentAccess: (
    request: RevokeDocumentAccessRequest,
  ) => Promise<RevokeDocumentAccessResponseDto>;
  runWithJitAuth: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  getDeviceId: () => string | undefined;
  getCurrentUserId: () => string | undefined;
  onStateChanged: () => void;
  onToast: (message: string, tone?: ToastTone) => void;
  onSessionEnded?: () => void;
  cancelJitPrompt?: (reason: string) => void;
  canRotateWorkspaceKeys?: (workspaceId: string) => boolean;
  onRefreshWorkspaceKeys?: (workspaceId: string) => void;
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

export function formatShareRoleLabel(role: string): string {
  const normalized = role.trim().toLowerCase();
  switch (normalized) {
    case "owner":
      return "Owner";
    case "admin":
      return "Admin";
    case "editor":
      return "Can edit";
    default:
      return "Can view";
  }
}

export function formatWorkspaceRoleLabel(role: string | undefined): string {
  const normalized = (role ?? "").trim().toLowerCase();
  switch (normalized) {
    case "owner":
      return "Owner";
    case "admin":
      return "Admin";
    case "editor":
      return "Can edit";
    case "viewer":
      return "Can view";
    default:
      return "Workspace member";
  }
}

export function formatShareSuccessToast(
  filename: string,
  recipientUserId: string,
  role: DocumentShareRole,
): string {
  return `Shared '${filename}' with ${recipientUserId} (${formatShareRoleLabel(role)}).`;
}

export function formatRevokeSuccessToast(
  recipientUserId: string,
  response: Pick<
    RevokeDocumentAccessResponseDto,
    "has_inherited_workspace_role" | "inherited_workspace_role"
  >,
): string {
  if (response.has_inherited_workspace_role) {
    const roleLabel = response.inherited_workspace_role
      ? ` (${formatWorkspaceRoleLabel(response.inherited_workspace_role)})`
      : "";
    return `Removed access for ${recipientUserId}. Note: inherited workspace access${roleLabel} still applies.`;
  }
  return `Removed access for ${recipientUserId}.`;
}

export function formatFriendlyShareError(
  err: unknown,
  action: "list" | "share" | "revoke",
): string {
  if (isDpopError(err)) {
    return formatDpopError(err);
  }
  if (isForbiddenError(err)) {
    return SHARE_PERMISSION_DENIED_MESSAGE;
  }
  if (isWorkspaceKeysStaleError(err)) {
    return WORKSPACE_KEYS_STALE_ERROR_MESSAGE;
  }
  if (isRotationRosterBlockedError(err)) {
    return ROTATION_ROSTER_BLOCKED_ERROR_MESSAGE;
  }
  if (isRecipientNotInWorkspaceError(err)) {
    return RECIPIENT_NOT_IN_WORKSPACE_ERROR_MESSAGE;
  }
  const parsed = parseIpcError(err);
  if (parsed) {
    if (parsed.code === "share_partial_failure") {
      return "Access was partially updated, but saving the permission level did not finish. The access list has been refreshed — please review and try again.";
    }
    if (parsed.code === "TOTP_ENROLLMENT_REQUIRED") {
      return "Two-factor authentication must be set up on your account before managing sharing.";
    }
    if (isTotpStepUpError(err)) {
      return "Two-factor verification is required to manage sharing.";
    }
    if (isVaultLockedError(err)) {
      return "Unlock Veil to share this document.";
    }
    if (isSessionEndedError(err)) {
      return "Your session has ended. Please sign in again to manage sharing.";
    }
    if (parsed.code === "transport_error") {
      return "Unable to reach the Veil server. Check your connection and try again.";
    }
    if (parsed.status === 429) {
      return "Too many requests. Please wait a moment and try again.";
    }
    if (
      parsed.code === "TEAM_POOL_RESOURCE_SHARE_CONFLICT" ||
      (parsed.code === "storage_conflict" &&
        /workspace-wide team access/i.test(parsed.message))
    ) {
      return "This document is shared with the entire workspace. Manage workspace members to change access.";
    }
    if (parsed.code === "ENVELOPE_REVOKED_AT_VERSION") {
      return "Access for this person was previously removed. Save a new version of this document before sharing it with them again.";
    }
    if (parsed.code === "PQ_HYBRID_KEM_REQUIRED") {
      return "This workspace requires an updated Veil app on the recipient's device before sharing.";
    }
    const story3Msg = formatStory3SecurityError(err);
    if (story3Msg) {
      return story3Msg;
    }
    const story4Msg = formatStory4SecurityError(err);
    if (story4Msg) {
      return story4Msg;
    }
    if (parsed.code === "RECIPIENT_ACCOUNT_INACTIVE") {
      return "This account is currently inactive and cannot be granted access.";
    }
    if (
      parsed.code === "INVALID_WRAPPED_ENVELOPE" ||
      parsed.code === "INVALID_PUBLIC_KEY" ||
      parsed.code === "WRAP_ALGORITHM_DEVICE_MISMATCH" ||
      parsed.code === "security_policy_violation" ||
      parsed.code === "crypto_error" ||
      parsed.code === "serialization_error"
    ) {
      return "We could not verify this person's device security information. Ask them to sign in again and try later.";
    }
    if (parsed.status === 404 || parsed.code === "NOT_FOUND") {
      if (action === "list") {
        return "This document could not be found.";
      }
      return "We could not find that user account. Check the user ID and try again.";
    }
    if (
      parsed.code === "invalid_input" ||
      parsed.code === "validation_error"
    ) {
      if (/no active enrolled devices/i.test(parsed.message)) {
        return "This person does not have an active device set up yet. Ask them to sign in to Veil first.";
      }
      if (/manifest/i.test(parsed.message)) {
        return "This workspace item cannot be shared directly.";
      }
      if (/role/i.test(parsed.message)) {
        return "Choose either Can view or Can edit.";
      }
      return "Check the user ID and try again.";
    }
  }

  if (action === "list") {
    return "Unable to load sharing settings right now. Please try again.";
  }
  if (action === "revoke") {
    return "Unable to remove access right now. Please try again.";
  }
  return "Unable to share this document right now. Please try again.";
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

export class ShareModalController {
  private readonly deps: ShareModalDeps;
  private target: ShareDocumentTarget | null = null;
  private accessList: DocumentAccessListDto | null = null;
  private loading = false;
  private loadingInFlightGeneration: number | null = null;
  private submitting = false;
  private revokingUserId: string | null = null;
  private permissionDenied = false;
  private loadError: string | null = null;
  private loadErrorRequiresKeyRefresh = false;
  private actionError: string | null = null;
  private actionErrorRequiresKeyRefresh = false;
  private recipientDraft = "";
  private selectedRole: DocumentShareRole = "viewer";
  private inheritedExpanded = false;
  private pendingInitialFocus = false;
  private pendingRecipientInputFocus = false;
  private modalGeneration = 0;
  private activeJitRequests = 0;
  private previouslyFocusedElement: HTMLElement | null = null;

  constructor(deps: ShareModalDeps) {
    this.deps = deps;
  }

  isOpen(): boolean {
    return this.target !== null;
  }

  isBusy(): boolean {
    return this.loading || this.submitting || this.revokingUserId !== null;
  }

  getActiveWorkspaceId(): string | null {
    return this.target?.workspaceId ?? null;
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

  open(target: ShareDocumentTarget): Promise<void> {
    if (!this.target && typeof document !== "undefined") {
      const active = document.activeElement as HTMLElement | null;
      if (active && typeof active.focus === "function") {
        this.previouslyFocusedElement = active;
      }
    }
    if (this.activeJitRequests > 0) {
      this.deps.cancelJitPrompt?.("share_modal_reopened");
    }
    this.modalGeneration += 1;
    const generation = this.modalGeneration;
    this.target = { ...target };
    this.accessList = null;
    this.loading = true;
    this.loadingInFlightGeneration = null;
    this.submitting = false;
    this.revokingUserId = null;
    this.permissionDenied = false;
    this.loadError = null;
    this.loadErrorRequiresKeyRefresh = false;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.recipientDraft = "";
    this.selectedRole = "viewer";
    this.inheritedExpanded = false;
    this.pendingInitialFocus = true;
    this.pendingRecipientInputFocus = false;
    this.deps.onStateChanged();

    return this.loadAccessList(generation, true);
  }

  close(reason = "share_modal_closed"): void {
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
    this.accessList = null;
    this.loading = false;
    this.loadingInFlightGeneration = null;
    this.submitting = false;
    this.revokingUserId = null;
    this.permissionDenied = false;
    this.loadError = null;
    this.loadErrorRequiresKeyRefresh = false;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.recipientDraft = "";
    this.selectedRole = "viewer";
    this.inheritedExpanded = false;
    this.pendingInitialFocus = false;
    this.pendingRecipientInputFocus = false;
    this.deps.onStateChanged();

    if (
      restoreTarget &&
      typeof restoreTarget.focus === "function" &&
      restoreTarget.isConnected !== false
    ) {
      restoreTarget.focus();
    }
  }

  private isCurrentGeneration(generation: number): boolean {
    return this.target !== null && this.modalGeneration === generation;
  }

  private async loadAccessList(
    generation: number,
    closeOnJitCancel: boolean,
  ): Promise<void> {
    const activeTarget = this.target;
    if (
      !activeTarget ||
      !this.isCurrentGeneration(generation) ||
      this.loadingInFlightGeneration === generation
    ) {
      return;
    }
    const wasInitialLoad = this.accessList === null;
    const previousLoadError = this.loadError;
    this.loadingInFlightGeneration = generation;
    this.loading = true;
    this.loadError = null;
    this.loadErrorRequiresKeyRefresh = false;
    this.permissionDenied = false;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: `manage sharing for '${activeTarget.filename}'`,
          requiresStepUp: true,
          requiresVault: false,
        },
        () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          return this.deps.listDocumentAccess({
            workspace_id: activeTarget.workspaceId,
            resource_id: activeTarget.resourceId,
          });
        },
      );
      if (this.loadingInFlightGeneration === generation) {
        this.loadingInFlightGeneration = null;
      }
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      this.accessList = response;
      this.loading = false;
      this.permissionDenied = false;
      this.loadError = null;
      if (wasInitialLoad) {
        this.pendingInitialFocus = true;
      }
      this.deps.onStateChanged();
    } catch (err) {
      if (this.loadingInFlightGeneration === generation) {
        this.loadingInFlightGeneration = null;
      }
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      if (isJitAuthCancelledError(err)) {
        if (closeOnJitCancel && this.accessList === null) {
          this.close("jit_cancelled");
          return;
        }
        this.loading = false;
        if (this.accessList === null) {
          this.loadError =
            previousLoadError ??
            "Two-factor verification is required to load sharing settings.";
          this.pendingInitialFocus = true;
        } else {
          this.loadError =
            "Changes were saved, but the access list could not be refreshed because verification was cancelled.";
        }
        this.deps.onStateChanged();
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.close(isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended");
        this.deps.onSessionEnded?.();
        return;
      }
      this.loading = false;
      if (isForbiddenError(err)) {
        this.permissionDenied = true;
        this.loadError = null;
        this.loadErrorRequiresKeyRefresh = false;
      } else {
        this.loadError = formatFriendlyShareError(err, "list");
        this.loadErrorRequiresKeyRefresh = isWorkspaceKeysStaleError(err);
      }
      if (wasInitialLoad) {
        this.pendingInitialFocus = true;
      }
      this.deps.onStateChanged();
    }
  }

  private async handleSubmitShare(): Promise<void> {
    const activeTarget = this.target;
    if (!activeTarget || this.isBusy() || this.permissionDenied) {
      return;
    }
    const recipientUserId = this.recipientDraft.trim();
    if (!recipientUserId) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError = "Enter a user ID to share this document.";
      this.pendingRecipientInputFocus = true;
      this.deps.onStateChanged();
      return;
    }
    if (!SHARE_RECIPIENT_USER_ID_PATTERN.test(recipientUserId)) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError =
        "Enter a valid user ID (letters, numbers, hyphens, or underscores only).";
      this.pendingRecipientInputFocus = true;
      this.deps.onStateChanged();
      return;
    }
    const currentUserId = this.deps.getCurrentUserId()?.trim();
    if (currentUserId && recipientUserId === currentUserId) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError = SHARE_SELF_ERROR_MESSAGE;
      this.pendingRecipientInputFocus = true;
      this.deps.onStateChanged();
      return;
    }

    const generation = this.modalGeneration;
    const role = this.selectedRole;
    const deviceId = activeTarget.deviceId ?? this.deps.getDeviceId();
    this.submitting = true;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: `share '${activeTarget.filename}'`,
          requiresVault: true,
          requiresStepUp: true,
          deviceId,
        },
        () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          return this.deps.shareDocumentWithUser({
            workspace_id: activeTarget.workspaceId,
            resource_id: activeTarget.resourceId,
            recipient_user_id: recipientUserId,
            role,
            device_id: deviceId,
          });
        },
      );
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      this.recipientDraft = "";
      this.selectedRole = "viewer";
      this.submitting = false;
      this.actionError = null;
      this.deps.onToast(
        formatShareSuccessToast(
          activeTarget.filename,
          response.recipient_user_id,
          response.role,
        ),
        "success",
      );
      await this.loadAccessList(generation, false);
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      this.submitting = false;
      if (isJitAuthCancelledError(err)) {
        this.deps.onStateChanged();
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.close(isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended");
        this.deps.onSessionEnded?.();
        return;
      }
      if (isForbiddenError(err)) {
        this.permissionDenied = true;
        this.actionError = null;
        this.actionErrorRequiresKeyRefresh = false;
        this.deps.onStateChanged();
        return;
      }
      const parsed = parseIpcError(err);
      this.actionError = formatFriendlyShareError(err, "share");
      this.actionErrorRequiresKeyRefresh = isWorkspaceKeysStaleError(err);
      this.deps.onStateChanged();
      if (parsed?.code === "share_partial_failure") {
        await this.loadAccessList(generation, false);
      }
    }
  }

  private async handleRevokeGrant(recipientUserId: string): Promise<void> {
    const activeTarget = this.target;
    if (!activeTarget || this.isBusy() || this.permissionDenied) {
      return;
    }
    const currentUserId = this.deps.getCurrentUserId()?.trim();
    if (currentUserId && recipientUserId === currentUserId) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError = "You cannot remove your own access to this document.";
      this.deps.onStateChanged();
      return;
    }

    const generation = this.modalGeneration;
    this.revokingUserId = recipientUserId;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: `remove access to '${activeTarget.filename}'`,
          requiresStepUp: true,
          requiresVault: false,
        },
        () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          return this.deps.revokeDocumentAccess({
            workspace_id: activeTarget.workspaceId,
            resource_id: activeTarget.resourceId,
            recipient_user_id: recipientUserId,
          });
        },
      );
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      this.revokingUserId = null;
      this.actionError = null;
      this.deps.onToast(
        formatRevokeSuccessToast(recipientUserId, response),
        response.has_inherited_workspace_role ? "warning" : "success",
      );
      await this.loadAccessList(generation, false);
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return;
      }
      this.revokingUserId = null;
      if (isJitAuthCancelledError(err)) {
        this.deps.onStateChanged();
        return;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.close(isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended");
        this.deps.onSessionEnded?.();
        return;
      }
      if (isForbiddenError(err)) {
        this.permissionDenied = true;
        this.actionError = null;
        this.actionErrorRequiresKeyRefresh = false;
      } else {
        this.actionError = formatFriendlyShareError(err, "revoke");
        this.actionErrorRequiresKeyRefresh = isWorkspaceKeysStaleError(err);
      }
      this.deps.onStateChanged();
    }
  }

  renderModal(): HTMLElement | null {
    const activeTarget = this.target;
    if (!activeTarget) {
      return null;
    }

    const backdrop = el(
      "div",
      "hub-modal-backdrop share-modal-backdrop",
    );
    backdrop.setAttribute("data-share-modal", "true");
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && !this.isBusy()) {
        this.close("backdrop");
      }
    });

    const dialog = el("div", "hub-modal share-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "share-modal-title");
    dialog.tabIndex = -1;
    dialog.addEventListener("keydown", (event: KeyboardEvent) => {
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
    iconWrap.appendChild(createNavIcon("share", "veil-icon-md"));
    titleGroup.appendChild(iconWrap);
    const title = el(
      "h2",
      "hub-modal-title share-modal-title",
      `Share "${activeTarget.filename}"`,
    );
    title.id = "share-modal-title";
    titleGroup.appendChild(title);
    header.appendChild(titleGroup);

    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close share dialog");
    closeBtn.setAttribute("data-share-action", "close");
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
    const body = el("div", "hub-modal-body share-modal-body");
    let recipientInputEl: HTMLInputElement | null = null;

    if (this.permissionDenied) {
      const denied = el("div", "share-permission-denied");
      denied.setAttribute("role", "alert");
      denied.setAttribute("data-share-permission-denied", "true");
      const deniedIcon = el("span", "share-permission-denied-icon");
      deniedIcon.appendChild(createNavIcon("lock", "veil-icon-md"));
      denied.appendChild(deniedIcon);
      denied.appendChild(
        el("p", "share-permission-denied-text", SHARE_PERMISSION_DENIED_MESSAGE),
      );
      body.appendChild(denied);
    } else if (this.loading && this.accessList === null) {
      const loadingEl = el("div", "share-loading-state");
      loadingEl.setAttribute("role", "status");
      loadingEl.setAttribute("data-share-loading", "true");
      loadingEl.textContent = "Loading sharing settings…";
      body.appendChild(loadingEl);
    } else if (this.accessList === null) {
      const canShowLoadRefreshCta =
        this.loadErrorRequiresKeyRefresh &&
        this.deps.canRotateWorkspaceKeys?.(activeTarget.workspaceId) === true &&
        typeof this.deps.onRefreshWorkspaceKeys === "function";
      const loadMessage =
        this.loadError ??
        "Unable to load sharing settings right now. Please try again.";
      const errorBox = el(
        "div",
        canShowLoadRefreshCta
          ? "jit-inline-error share-load-error share-action-error-with-cta"
          : "jit-inline-error share-load-error",
      );
      errorBox.setAttribute("role", "alert");
      errorBox.setAttribute("data-share-load-error", "true");
      if (canShowLoadRefreshCta) {
        errorBox.appendChild(el("span", "share-error-text", loadMessage));
        const refreshKeysBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          "Refresh Workspace Keys",
        );
        refreshKeysBtn.type = "button";
        refreshKeysBtn.disabled = this.isBusy();
        refreshKeysBtn.setAttribute(
          "data-share-action",
          "refresh-workspace-keys",
        );
        refreshKeysBtn.addEventListener("click", () => {
          const workspaceId = activeTarget.workspaceId;
          this.close("refresh_workspace_keys");
          this.deps.onRefreshWorkspaceKeys?.(workspaceId);
        });
        errorBox.appendChild(refreshKeysBtn);
      } else {
        errorBox.textContent = loadMessage;
      }
      body.appendChild(errorBox);

      const retryRow = el("div", "share-retry-row");
      const retryBtn = el("button", "btn btn-secondary btn-sm", "Try again");
      retryBtn.type = "button";
      retryBtn.disabled = this.isBusy();
      retryBtn.setAttribute("data-share-action", "retry");
      const generation = this.modalGeneration;
      retryBtn.addEventListener("click", () => {
        if (this.isBusy()) {
          return;
        }
        void this.loadAccessList(generation, false);
      });
      retryRow.appendChild(retryBtn);
      body.appendChild(retryRow);
    } else {
      // 1. Add people form
      const addPeople = this.renderAddPeopleSection();
      recipientInputEl = addPeople.recipientInput;
      body.appendChild(addPeople.section);

      // Inline error alert (validation or share/revoke error)
      if (this.actionError) {
        const canShowRefreshCta =
          this.actionErrorRequiresKeyRefresh &&
          this.deps.canRotateWorkspaceKeys?.(activeTarget.workspaceId) === true &&
          typeof this.deps.onRefreshWorkspaceKeys === "function";
        const alertEl = el(
          "div",
          canShowRefreshCta
            ? "jit-inline-error share-action-error share-action-error-with-cta"
            : "jit-inline-error share-action-error",
        );
        alertEl.setAttribute("role", "alert");
        alertEl.setAttribute("data-share-error", "true");
        if (canShowRefreshCta) {
          alertEl.appendChild(el("span", "share-error-text", this.actionError));
          const refreshKeysBtn = el(
            "button",
            "btn btn-secondary btn-sm",
            "Refresh Workspace Keys",
          );
          refreshKeysBtn.type = "button";
          refreshKeysBtn.disabled = this.isBusy();
          refreshKeysBtn.setAttribute(
            "data-share-action",
            "refresh-workspace-keys",
          );
          refreshKeysBtn.addEventListener("click", () => {
            const workspaceId = activeTarget.workspaceId;
            this.close("refresh_workspace_keys");
            this.deps.onRefreshWorkspaceKeys?.(workspaceId);
          });
          alertEl.appendChild(refreshKeysBtn);
        } else {
          alertEl.textContent = this.actionError;
        }
        body.appendChild(alertEl);
      }

      // Inline refresh failure alert when a post-mutation refresh fails or is cancelled
      if (this.loadError) {
        const refreshAlert = el("div", "jit-inline-error share-refresh-error");
        refreshAlert.setAttribute("role", "alert");
        refreshAlert.setAttribute("data-share-refresh-error", "true");
        refreshAlert.appendChild(
          el("span", "share-refresh-error-text", this.loadError),
        );
        const refreshBtn = el("button", "btn btn-secondary btn-sm", "Try again");
        refreshBtn.type = "button";
        refreshBtn.disabled = this.isBusy();
        refreshBtn.setAttribute("data-share-action", "refresh");
        const generation = this.modalGeneration;
        refreshBtn.addEventListener("click", () => {
          if (this.isBusy()) {
            return;
          }
          void this.loadAccessList(generation, false);
        });
        refreshAlert.appendChild(refreshBtn);
        body.appendChild(refreshAlert);
      }

      // 2. People with direct access
      const grants = this.accessList.document_grants;
      const members = this.accessList.workspace_members;
      body.appendChild(this.renderDirectAccessSection(grants, members));

      // 3. Workspace members (inherited)
      body.appendChild(this.renderWorkspaceMembersSection(members));
    }

    dialog.appendChild(body);

    // Footer
    const footer = el("div", "jit-modal-actions share-modal-footer");
    const doneBtn = el("button", "btn btn-secondary", "Close");
    doneBtn.type = "button";
    doneBtn.setAttribute("data-share-action", "done");
    doneBtn.disabled = this.isBusy();
    doneBtn.addEventListener("click", () => {
      if (!this.isBusy()) {
        this.close("done_button");
      }
    });
    footer.appendChild(doneBtn);
    dialog.appendChild(footer);

    backdrop.appendChild(dialog);

    if (this.pendingInitialFocus || this.pendingRecipientInputFocus) {
      const wantsRecipient = this.pendingRecipientInputFocus;
      this.pendingInitialFocus = false;
      this.pendingRecipientInputFocus = false;
      const focusGeneration = this.modalGeneration;
      const focusTarget: HTMLElement =
        recipientInputEl && !recipientInputEl.disabled
          ? recipientInputEl
          : wantsRecipient
            ? dialog
            : closeBtn;
      queueMicrotask(() => {
        if (
          this.isCurrentGeneration(focusGeneration) &&
          typeof focusTarget.focus === "function"
        ) {
          focusTarget.focus();
        }
      });
    }

    return backdrop;
  }

  private renderAddPeopleSection(): {
    section: HTMLElement;
    recipientInput: HTMLInputElement;
  } {
    const section = el("section", "hub-modal-section share-section");
    section.appendChild(el("h3", "share-section-title", "Add people"));

    const form = el("form", "share-add-form");
    form.setAttribute("data-share-form", "true");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.handleSubmitShare();
    });

    const userInput = el("input", "field-input share-recipient-input");
    userInput.type = "text";
    userInput.placeholder = "User ID (e.g. usr_...)";
    userInput.value = this.recipientDraft;
    userInput.maxLength = 128;
    userInput.setAttribute("maxlength", "128");
    userInput.autocomplete = "off";
    userInput.spellcheck = false;
    userInput.disabled = this.isBusy();
    userInput.setAttribute("aria-label", "Recipient user ID");
    userInput.setAttribute("data-share-input", "recipient");
    userInput.addEventListener("input", () => {
      this.recipientDraft = userInput.value;
    });
    form.appendChild(userInput);

    const roleSelect = el("select", "field-input share-role-select");
    roleSelect.disabled = this.isBusy();
    roleSelect.setAttribute("aria-label", "Permission level");
    roleSelect.setAttribute("data-share-input", "role");

    const viewerOpt = el("option", undefined, "Can view");
    viewerOpt.value = "viewer";
    viewerOpt.selected = this.selectedRole === "viewer";
    roleSelect.appendChild(viewerOpt);

    const editorOpt = el("option", undefined, "Can edit");
    editorOpt.value = "editor";
    editorOpt.selected = this.selectedRole === "editor";
    roleSelect.appendChild(editorOpt);

    roleSelect.value = this.selectedRole;
    roleSelect.addEventListener("change", () => {
      this.selectedRole = roleSelect.value === "editor" ? "editor" : "viewer";
    });
    form.appendChild(roleSelect);

    const submitBtn = el(
      "button",
      "btn btn-primary share-submit-btn",
      this.submitting ? "Sharing…" : "Share",
    );
    submitBtn.type = "submit";
    submitBtn.disabled = this.isBusy();
    submitBtn.setAttribute("data-share-action", "submit");
    form.appendChild(submitBtn);

    section.appendChild(form);
    return { section, recipientInput: userInput };
  }

  private renderDirectAccessSection(
    grants: DocumentAccessGrantDto[],
    workspaceMembers: DocumentAccessGrantDto[],
  ): HTMLElement {
    const section = el("section", "hub-modal-section share-section");
    section.setAttribute("data-share-section", "direct");
    section.appendChild(
      el("h3", "share-section-title", "People with direct access"),
    );

    if (grants.length === 0) {
      const empty = el(
        "p",
        "share-empty-state",
        "No one has direct access to this document yet.",
      );
      empty.setAttribute("data-share-direct-empty", "true");
      section.appendChild(empty);
      return section;
    }

    const currentUserId = this.deps.getCurrentUserId()?.trim();
    const workspaceMemberIds = new Set(workspaceMembers.map((m) => m.user_id));

    const list = el("ul", "share-access-list");
    list.setAttribute("data-share-direct-list", "true");

    for (const grant of grants) {
      const isSelf = Boolean(currentUserId && grant.user_id === currentUserId);
      const isWorkspaceMember = workspaceMemberIds.has(grant.user_id);

      const row = el("li", "share-access-row");
      row.setAttribute("data-share-grant-user", grant.user_id);

      const identity = el("div", "share-access-identity");
      identity.appendChild(el("span", "share-user-id", grant.user_id));
      if (isSelf) {
        const selfTag = el("span", "share-self-tag", "(You)");
        selfTag.setAttribute("data-share-self", "true");
        identity.appendChild(selfTag);
      }
      if (isWorkspaceMember) {
        const wsBadge = el(
          "span",
          "share-role-badge share-role-badge-inherited",
          "Workspace member",
        );
        wsBadge.setAttribute("data-share-also-workspace-member", "true");
        identity.appendChild(wsBadge);
      }
      row.appendChild(identity);

      const controls = el("div", "share-access-controls");
      const normalizedRole = grant.role.trim().toLowerCase();
      const roleClass =
        normalizedRole === "editor" ||
        normalizedRole === "admin" ||
        normalizedRole === "owner"
          ? "share-role-badge share-role-badge-editor"
          : "share-role-badge share-role-badge-viewer";
      controls.appendChild(
        el("span", roleClass, formatShareRoleLabel(grant.role)),
      );

      if (!isSelf) {
        const isRevokingThis = this.revokingUserId === grant.user_id;
        const removeBtn = el(
          "button",
          "btn btn-secondary btn-sm share-remove-btn",
          isRevokingThis ? "Removing…" : "Remove",
        );
        removeBtn.type = "button";
        removeBtn.disabled = this.isBusy();
        removeBtn.setAttribute("data-share-action", "revoke");
        removeBtn.setAttribute("data-share-user-id", grant.user_id);
        removeBtn.setAttribute(
          "aria-label",
          `Remove access for ${grant.user_id}`,
        );
        removeBtn.addEventListener("click", () => {
          void this.handleRevokeGrant(grant.user_id);
        });
        controls.appendChild(removeBtn);
      }

      row.appendChild(controls);
      list.appendChild(row);
    }

    section.appendChild(list);
    return section;
  }

  private renderWorkspaceMembersSection(
    members: DocumentAccessGrantDto[],
  ): HTMLElement {
    const section = el("section", "hub-modal-section share-section");
    section.setAttribute("data-share-section", "inherited");

    const details = el("details", "hub-advanced-disclosure share-inherited-disclosure");
    details.open = this.inheritedExpanded;
    details.setAttribute("data-share-inherited-details", "true");
    details.addEventListener("toggle", () => {
      this.inheritedExpanded = details.open;
    });

    const summary = el("summary", "share-inherited-summary");
    summary.appendChild(
      el(
        "span",
        "share-inherited-summary-label",
        `Workspace members (inherited) (${members.length})`,
      ),
    );
    summary.appendChild(
      createNavIcon("chevron_down", "veil-icon-sm share-inherited-chevron"),
    );
    details.appendChild(summary);

    if (members.length === 0) {
      details.appendChild(
        el("p", "share-empty-state", "No workspace-wide members found."),
      );
    } else {
      const currentUserId = this.deps.getCurrentUserId()?.trim();
      const list = el("ul", "share-access-list share-inherited-list");
      list.setAttribute("data-share-inherited-list", "true");
      for (const member of members) {
        const isSelf = Boolean(
          currentUserId && member.user_id === currentUserId,
        );
        const row = el("li", "share-access-row share-access-row-readonly");
        row.setAttribute("data-share-member-user", member.user_id);

        const identity = el("div", "share-access-identity");
        identity.appendChild(el("span", "share-user-id", member.user_id));
        if (isSelf) {
          const selfTag = el("span", "share-self-tag", "(You)");
          selfTag.setAttribute("data-share-self", "true");
          identity.appendChild(selfTag);
        }
        row.appendChild(identity);

        const controls = el("div", "share-access-controls");
        controls.appendChild(
          el(
            "span",
            "share-role-badge share-role-badge-inherited",
            formatWorkspaceRoleLabel(member.role),
          ),
        );
        row.appendChild(controls);
        list.appendChild(row);
      }
      details.appendChild(list);
    }

    section.appendChild(details);
    return section;
  }
}
