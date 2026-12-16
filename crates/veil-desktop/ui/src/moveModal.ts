/**
 * CSP-Safe, Keyboard-Accessible "Move to Folder" Modal Controller (Story #181).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports here (`./moveModal.css` is imported centrally in `main.ts`)
 *   so this module is directly testable under Node 22 `--experimental-strip-types`.
 * - Pure DOM construction (`document.createElement`, `textContent`): ZERO `innerHTML`,
 *   `outerHTML`, `insertAdjacentHTML`, inline `style=""`, or `.style.*` mutations.
 * - Arbitrary folder nesting depth uses nested `<ul>` elements styled via static CSS classes.
 * - ZERO `localStorage`, `sessionStorage`, `IndexedDB`, `window.prompt`, `fetch`, or passwords.
 */

import { createFileTypeIcon, createNavIcon } from "./icons.ts";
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
  type MoveWorkspaceItemRequest,
  type MoveWorkspaceItemResponseDto,
  type WorkspaceItemKind,
} from "./ipc.ts";
import {
  isJitAuthCancelledError,
  JitAuthCancelledError,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth.ts";
import type { WorkspaceTreeDto } from "./workspaceBrowser.ts";
import {
  classifyMoveDestination,
  collectFolderHierarchy,
  normalizeFolderPath,
  type FolderHierarchyNode,
  type MoveDestinationBlockReason,
} from "./workspaceHubModel.ts";

export interface MoveItemTarget {
  workspaceId: string;
  itemKind: WorkspaceItemKind;
  itemName: string;
  sourcePath: string;
  tree: WorkspaceTreeDto;
  deviceId?: string;
}

export interface MoveModalDeps {
  moveWorkspaceItem: (
    request: MoveWorkspaceItemRequest,
  ) => Promise<MoveWorkspaceItemResponseDto>;
  runWithJitAuth: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  getDeviceId: () => string | undefined;
  getExpectedSessionId?: () => string | undefined;
  isDisplayProtectionBlocked?: () => boolean;
  onStateChanged: () => void;
  onToast: (message: string, tone?: ToastTone) => void;
  onMoveCompleted?: (
    result: MoveWorkspaceItemResponseDto,
  ) => void | Promise<void>;
  onSessionEnded?: () => void;
  cancelJitPrompt?: (reason: string) => void;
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

function disabledReasonBadgeText(reason: MoveDestinationBlockReason): string {
  switch (reason) {
    case "same_parent":
      return "Current location";
    case "self":
      return "Current folder";
    case "descendant":
      return "Inside folder";
  }
}

export function formatMoveSuccessToast(
  itemName: string,
  destinationFolderPath: string,
  workspaceDisplayName: string,
): string {
  const normalized = normalizeFolderPath(destinationFolderPath);
  const targetLabel =
    normalized === "/"
      ? workspaceDisplayName.trim() || "Workspace"
      : normalized;
  return `Moved ‘${itemName}’ to ${targetLabel}.`;
}

export function formatFriendlyMoveError(
  err: unknown,
  itemKind: WorkspaceItemKind,
): string {
  const itemLabel = itemKind === "folder" ? "folder" : "file";
  if (isDpopError(err)) {
    return formatDpopError(err);
  }
  if (isForbiddenError(err)) {
    return "This workspace is view only. Moving items requires edit access.";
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
  const story3Msg = formatStory3SecurityError(err);
  if (story3Msg) {
    return story3Msg;
  }
  const story4Msg = formatStory4SecurityError(err);
  if (story4Msg) {
    return story4Msg;
  }
  const parsed = parseIpcError(err);
  if (parsed) {
    if (parsed.code === "TOTP_ENROLLMENT_REQUIRED") {
      return "Two-factor authentication must be set up on your account before moving items.";
    }
    if (isTotpStepUpError(err)) {
      return "Two-factor verification is required to move this item.";
    }
    if (isVaultLockedError(err)) {
      return "Unlock Veil to move this item.";
    }
    if (isSessionEndedError(err)) {
      return "Your session has ended. Please sign in again to continue.";
    }
    if (parsed.code === "transport_error" || parsed.code === "storage_error") {
      return "Unable to reach your cloud storage right now. Check your connection and try again.";
    }
    if (parsed.code === "storage_conflict") {
      return "An item with that name already exists in the chosen folder, or the workspace changed. Refresh and try again.";
    }
    if (parsed.code === "not_found" || parsed.status === 404) {
      return "The selected folder or item could no longer be found. Refresh the workspace and try again.";
    }
    if (
      parsed.code === "invalid_input" ||
      parsed.code === "validation_error"
    ) {
      if (/depth/i.test(parsed.message)) {
        return "Moving this folder there would exceed the maximum nested folder depth.";
      }
      if (/descendant|itself|destination/i.test(parsed.message)) {
        return "Choose a different destination folder.";
      }
      return `Unable to move this ${itemLabel} to the selected folder. Choose another destination and try again.`;
    }
    if (parsed.code === "security_policy_violation") {
      return "This action was blocked by your workspace security policy.";
    }
  }
  return `Unable to move this ${itemLabel} right now. Please try again.`;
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

function hasFolderInHierarchy(
  node: FolderHierarchyNode | null,
  targetPath: string,
): boolean {
  if (!node) {
    return false;
  }
  if (node.path === targetPath) {
    return true;
  }
  for (const child of node.children) {
    if (hasFolderInHierarchy(child, targetPath)) {
      return true;
    }
  }
  return false;
}

export class MoveModalController {
  private readonly deps: MoveModalDeps;
  private target: MoveItemTarget | null = null;
  private hierarchy: FolderHierarchyNode | null = null;
  private selectedDestinationPath: string | null = null;
  private submitting = false;
  private permissionDenied = false;
  private actionError: string | null = null;
  private actionErrorRequiresKeyRefresh = false;
  private pendingInitialFocus = false;
  private pendingFocusDestinationPath: string | null = null;
  private modalGeneration = 0;
  private activeJitRequests = 0;
  private previouslyFocusedElement: HTMLElement | null = null;

  constructor(deps: MoveModalDeps) {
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

  getSelectedDestinationPath(): string | null {
    return this.selectedDestinationPath;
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

  open(target: MoveItemTarget): void {
    if (!this.target && typeof document !== "undefined") {
      const active = document.activeElement as HTMLElement | null;
      if (active && typeof active.focus === "function") {
        this.previouslyFocusedElement = active;
      }
    }
    if (this.activeJitRequests > 0) {
      this.deps.cancelJitPrompt?.("move_modal_reopened");
    }
    this.modalGeneration += 1;
    this.target = {
      ...target,
      sourcePath: normalizeFolderPath(target.sourcePath),
    };
    this.hierarchy = collectFolderHierarchy(target.tree);
    this.selectedDestinationPath = null;
    this.submitting = false;
    this.permissionDenied = false;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.pendingInitialFocus = true;
    this.pendingFocusDestinationPath = null;
    this.deps.onStateChanged();
  }

  close(reason = "move_modal_closed"): void {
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
    this.hierarchy = null;
    this.selectedDestinationPath = null;
    this.submitting = false;
    this.permissionDenied = false;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.pendingInitialFocus = false;
    this.pendingFocusDestinationPath = null;
    this.deps.onStateChanged();

    if (
      restoreTarget &&
      typeof restoreTarget.focus === "function" &&
      restoreTarget.isConnected !== false
    ) {
      restoreTarget.focus();
    }
  }

  selectDestination(destinationPath: string): boolean {
    const activeTarget = this.target;
    if (!activeTarget || this.submitting || this.permissionDenied) {
      return false;
    }
    const normalized = normalizeFolderPath(destinationPath);
    if (!hasFolderInHierarchy(this.hierarchy, normalized)) {
      return false;
    }
    const classification = classifyMoveDestination(
      { kind: activeTarget.itemKind, virtualPath: activeTarget.sourcePath },
      normalized,
    );
    if (!classification.allowed) {
      return false;
    }
    this.selectedDestinationPath = normalized;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.pendingFocusDestinationPath = normalized;
    this.deps.onStateChanged();
    return true;
  }

  async submitMove(): Promise<boolean> {
    const activeTarget = this.target;
    if (!activeTarget || this.submitting || this.permissionDenied) {
      return false;
    }
    if (activeTarget.tree.access_mode !== "editable") {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError =
        "This workspace is view only. Moving items requires edit access.";
      this.pendingFocusDestinationPath = this.selectedDestinationPath;
      this.pendingInitialFocus = true;
      this.deps.onStateChanged();
      return false;
    }
    if (!this.selectedDestinationPath) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError = "Select a destination folder to continue.";
      this.pendingFocusDestinationPath = this.selectedDestinationPath;
      this.pendingInitialFocus = true;
      this.deps.onStateChanged();
      return false;
    }
    const destinationFolderPath = normalizeFolderPath(
      this.selectedDestinationPath,
    );
    const classification = classifyMoveDestination(
      { kind: activeTarget.itemKind, virtualPath: activeTarget.sourcePath },
      destinationFolderPath,
    );
    if (
      !hasFolderInHierarchy(this.hierarchy, destinationFolderPath) ||
      !classification.allowed
    ) {
      this.actionErrorRequiresKeyRefresh = false;
      this.actionError = "Choose a different destination folder.";
      this.pendingFocusDestinationPath = null;
      this.pendingInitialFocus = true;
      this.deps.onStateChanged();
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      this.close("display_protection_blocked");
      return false;
    }

    const generation = this.modalGeneration;
    const deviceId = activeTarget.deviceId ?? this.deps.getDeviceId();
    const expectedSessionId = this.deps.getExpectedSessionId?.();

    this.submitting = true;
    this.actionError = null;
    this.actionErrorRequiresKeyRefresh = false;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: `move ‘${activeTarget.itemName}’`,
          requiresVault: true,
          requiresStepUp: true,
          deviceId,
        },
        () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          return this.deps.moveWorkspaceItem({
            workspace_id: activeTarget.workspaceId,
            item_kind: activeTarget.itemKind,
            source_path: activeTarget.sourcePath,
            destination_folder_path: destinationFolderPath,
            device_id: deviceId,
            expected_session_id: expectedSessionId,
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
      const toastMsg = formatMoveSuccessToast(
        activeTarget.itemName,
        destinationFolderPath,
        activeTarget.tree.display_name,
      );
      this.submitting = false;
      this.close("move_completed");
      this.deps.onToast(toastMsg, "success");
      await this.deps.onMoveCompleted?.(response);
      return true;
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      this.submitting = false;
      if (isJitAuthCancelledError(err)) {
        this.pendingFocusDestinationPath = this.selectedDestinationPath;
        this.pendingInitialFocus = true;
        this.deps.onStateChanged();
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.close(isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended");
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isForbiddenError(err)) {
        this.permissionDenied = true;
      }
      this.actionError = formatFriendlyMoveError(err, activeTarget.itemKind);
      this.actionErrorRequiresKeyRefresh = isWorkspaceKeysStaleError(err);
      this.pendingFocusDestinationPath = this.selectedDestinationPath;
      this.pendingInitialFocus = true;
      this.deps.onStateChanged();
      return false;
    }
  }

  private renderFolderNode(
    node: FolderHierarchyNode,
    activeTarget: MoveItemTarget,
    stateOut: {
      firstEnabledBtn: HTMLButtonElement | null;
      pendingDestinationBtn: HTMLButtonElement | null;
      enabledCount: number;
    },
  ): HTMLElement {
    const li = el("li", "move-tree-item");
    li.setAttribute("role", "treeitem");

    const classification = classifyMoveDestination(
      { kind: activeTarget.itemKind, virtualPath: activeTarget.sourcePath },
      node.path,
    );
    const isSelected =
      classification.allowed && this.selectedDestinationPath === node.path;

    const rowClasses = ["move-tree-row"];
    if (isSelected) {
      rowClasses.push("is-selected");
    }
    if (!classification.allowed || this.permissionDenied) {
      rowClasses.push("is-disabled");
    }

    const btn = el("button", rowClasses.join(" "));
    btn.type = "button";
    btn.setAttribute("data-move-destination", node.path);
    btn.disabled =
      !classification.allowed || this.submitting || this.permissionDenied;
    if (!classification.allowed) {
      btn.setAttribute("aria-disabled", "true");
      if (classification.reason) {
        btn.setAttribute("data-move-disabled-reason", classification.reason);
      }
    } else {
      stateOut.enabledCount += 1;
      if (!btn.disabled) {
        if (!stateOut.firstEnabledBtn) {
          stateOut.firstEnabledBtn = btn;
        }
        if (
          this.pendingFocusDestinationPath !== null &&
          node.path === this.pendingFocusDestinationPath
        ) {
          stateOut.pendingDestinationBtn = btn;
        }
      }
    }
    if (isSelected) {
      btn.setAttribute("aria-selected", "true");
      btn.setAttribute("aria-pressed", "true");
    } else {
      btn.setAttribute("aria-selected", "false");
      btn.setAttribute("aria-pressed", "false");
    }

    const left = el("span", "move-tree-row-main");
    left.appendChild(createFileTypeIcon("folder", "veil-file-icon-sm"));
    left.appendChild(el("span", "move-tree-label", node.label));
    if (node.path === "/") {
      left.appendChild(el("span", "move-tree-root-tag", "Root"));
    }
    btn.appendChild(left);

    if (!classification.allowed && classification.reason) {
      btn.appendChild(
        el(
          "span",
          "move-tree-badge",
          disabledReasonBadgeText(classification.reason),
        ),
      );
    }

    btn.addEventListener("click", () => {
      if (btn.disabled) {
        return;
      }
      this.selectDestination(node.path);
    });
    btn.addEventListener("dblclick", () => {
      if (btn.disabled) {
        return;
      }
      if (this.selectDestination(node.path)) {
        void this.submitMove();
      }
    });

    li.appendChild(btn);

    if (node.children.length > 0) {
      const childList = el("ul", "move-tree-children");
      childList.setAttribute("role", "group");
      for (const child of node.children) {
        childList.appendChild(
          this.renderFolderNode(child, activeTarget, stateOut),
        );
      }
      li.appendChild(childList);
    }

    return li;
  }

  renderModal(): HTMLElement | null {
    const activeTarget = this.target;
    const hierarchy = this.hierarchy;
    if (!activeTarget || !hierarchy) {
      return null;
    }

    const backdrop = el("div", "hub-modal-backdrop move-modal-backdrop");
    backdrop.setAttribute("data-move-modal", "true");
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop && !this.isBusy()) {
        this.close("backdrop");
      }
    });

    const dialog = el("div", "hub-modal move-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "move-modal-title");
    dialog.tabIndex = -1;
    dialog.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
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
    iconWrap.appendChild(createFileTypeIcon("folder", "veil-file-icon-md"));
    titleGroup.appendChild(iconWrap);
    const title = el(
      "h2",
      "hub-modal-title move-modal-title",
      `Move ‘${activeTarget.itemName}’`,
    );
    title.id = "move-modal-title";
    titleGroup.appendChild(title);
    header.appendChild(titleGroup);

    const closeBtn = el("button", "hub-icon-btn");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close move dialog");
    closeBtn.setAttribute("data-move-action", "close");
    closeBtn.disabled = this.isBusy();
    closeBtn.appendChild(createNavIcon("close", "veil-icon-sm"));
    closeBtn.addEventListener("click", () => {
      if (!this.isBusy()) {
        this.close("close_button");
      }
    });
    header.appendChild(closeBtn);
    dialog.appendChild(header);

    // Body + Form
    const body = el("div", "hub-modal-body move-modal-body");
    body.appendChild(
      el(
        "p",
        "jit-modal-subtitle move-modal-subtitle",
        "Choose a destination folder in this workspace.",
      ),
    );

    const form = el("form", "move-modal-form");
    form.setAttribute("data-move-form", "true");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.submitMove();
    });

    const treeWrap = el("div", "move-tree-wrap");
    const treeList = el("ul", "move-tree-list");
    treeList.setAttribute("role", "tree");
    treeList.setAttribute("aria-label", "Workspace folders");

    const renderState: {
      firstEnabledBtn: HTMLButtonElement | null;
      pendingDestinationBtn: HTMLButtonElement | null;
      enabledCount: number;
    } = {
      firstEnabledBtn: null,
      pendingDestinationBtn: null,
      enabledCount: 0,
    };
    treeList.appendChild(
      this.renderFolderNode(hierarchy, activeTarget, renderState),
    );
    treeWrap.appendChild(treeList);
    form.appendChild(treeWrap);

    if (renderState.enabledCount === 0) {
      form.appendChild(
        el(
          "p",
          "move-empty-hint",
          "No other destination folders are available yet. Create a folder first to move this item into it.",
        ),
      );
    }

    if (this.actionError) {
      const canShowRefreshCta =
        this.actionErrorRequiresKeyRefresh &&
        activeTarget.tree.caller_can_rotate_wkek === true &&
        typeof this.deps.onRefreshWorkspaceKeys === "function";
      const alertEl = el(
        "div",
        canShowRefreshCta
          ? "jit-inline-error move-action-error move-action-error-with-cta"
          : "jit-inline-error move-action-error",
      );
      alertEl.setAttribute("role", "alert");
      alertEl.setAttribute("data-move-error", "true");
      if (canShowRefreshCta) {
        alertEl.appendChild(el("span", "move-error-text", this.actionError));
        const refreshKeysBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          "Refresh Workspace Keys",
        );
        refreshKeysBtn.type = "button";
        refreshKeysBtn.disabled = this.isBusy();
        refreshKeysBtn.setAttribute(
          "data-move-action",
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
      form.appendChild(alertEl);
    }

    const footer = el("div", "jit-modal-actions move-modal-footer");
    const cancelBtn = el("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.setAttribute("data-move-action", "cancel");
    cancelBtn.disabled = this.isBusy();
    cancelBtn.addEventListener("click", () => {
      if (!this.isBusy()) {
        this.close("cancel_button");
      }
    });

    const confirmBtn = el(
      "button",
      "btn btn-primary",
      this.submitting ? "Moving…" : "Move here",
    );
    confirmBtn.type = "submit";
    confirmBtn.setAttribute("data-move-action", "confirm");
    confirmBtn.disabled =
      this.isBusy() ||
      this.permissionDenied ||
      this.selectedDestinationPath === null;

    footer.appendChild(cancelBtn);
    footer.appendChild(confirmBtn);
    form.appendChild(footer);

    body.appendChild(form);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    if (this.submitting) {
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
    } else if (
      this.pendingInitialFocus ||
      this.pendingFocusDestinationPath !== null
    ) {
      this.pendingInitialFocus = false;
      this.pendingFocusDestinationPath = null;
      const focusGeneration = this.modalGeneration;
      const focusTarget: HTMLElement =
        renderState.pendingDestinationBtn ??
        renderState.firstEnabledBtn ??
        closeBtn;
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
