/* Check-Out Conflict Prompt Modal for Concurrent Document Editing (Issue #194).
 * Pure DOM (document.createElement + textContent), strict CSP, zero CSS import
 * (editLeaseModal.css is imported centrally in main.ts).
 */

import { attachDialogFocusTrap } from "./draftAutosave.ts";
import type { DocumentEditLeaseDto } from "./ipc.ts";

export const EDIT_ANYWAY_CONFLICT_NOTICE =
  "Editing while another person has this document open — saving may create a conflict copy.";

export interface EditLeaseHolderContext {
  currentUserId?: string | null;
  currentUsername?: string | null;
}

export function formatEditLeaseHolderLabel(
  lease: Pick<DocumentEditLeaseDto, "holder_user_id" | "is_self">,
  context?: EditLeaseHolderContext,
): string {
  const rawId = lease.holder_user_id?.trim() ?? "";
  if (lease.is_self) {
    return "You";
  }
  if (context?.currentUserId && rawId === context.currentUserId) {
    const label = context.currentUsername?.trim() || rawId;
    return `${label} (another device)`;
  }
  return rawId.length > 0 ? rawId : "Another team member";
}

export function formatEditAnywayHeaderNotice(holderLabel: string): string {
  const clean = holderLabel.trim() || "Another team member";
  return `Being edited by ${clean} — saving may create a conflict copy`;
}

export function formatReadOnlyHeaderNotice(holderLabel: string): string {
  const clean = holderLabel.trim() || "Another team member";
  return `Being edited by ${clean} — opened read-only`;
}

export interface EditLeaseModalState {
  workspaceId: string;
  resourceId: string;
  virtualPath?: string;
  filename: string;
  lease: DocumentEditLeaseDto;
  holderLabel: string;
  canForceRelease: boolean;
  releaseConfirmOpen: boolean;
  busy: boolean;
  error: string | null;
  onOpenReadOnly: (generation: number) => void | Promise<void>;
  onEditAnyway: (generation: number) => void | Promise<void>;
  onConfirmForceRelease: (generation: number) => void | Promise<void>;
  onCancel: () => void;
}

export interface EditLeaseModalDeps {
  cancelJitPrompt?: (reason: string) => void;
}

function createEl<K extends keyof HTMLElementTagNameMap>(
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

export class EditLeaseModalController {
  private activeState: EditLeaseModalState | null = null;
  private previouslyFocusedElement: HTMLElement | null = null;
  private modalGeneration = 0;
  private activeJitRequests = 0;
  private pendingInitialFocus = false;
  private pendingConfirmFocus = false;
  private pendingReleaseBtnFocus = false;
  private readonly onStateChanged: () => void;
  private readonly deps: EditLeaseModalDeps;

  constructor(onStateChanged: () => void, deps: EditLeaseModalDeps = {}) {
    this.onStateChanged = onStateChanged;
    this.deps = deps;
  }

  public isOpen(): boolean {
    return this.activeState !== null;
  }

  public isBusy(): boolean {
    return Boolean(this.activeState?.busy);
  }

  public getGeneration(): number {
    return this.modalGeneration;
  }

  public getActiveWorkspaceId(): string | null {
    return this.activeState?.workspaceId ?? null;
  }

  public getActiveResourceId(): string | null {
    return this.activeState?.resourceId ?? null;
  }

  public getActiveVirtualPath(): string | null {
    return this.activeState?.virtualPath ?? null;
  }

  public isReleaseConfirmOpen(): boolean {
    return Boolean(this.activeState?.releaseConfirmOpen);
  }

  public cancelReleaseConfirmation(): boolean {
    const state = this.activeState;
    if (!state || state.busy || !state.releaseConfirmOpen) {
      return false;
    }
    this.activeState = {
      ...state,
      releaseConfirmOpen: false,
      error: null,
    };
    this.pendingConfirmFocus = false;
    this.pendingReleaseBtnFocus = true;
    this.onStateChanged();
    return true;
  }

  public beginJitRequest(expectedGeneration?: number): boolean {
    if (!this.activeState) {
      return false;
    }
    if (
      expectedGeneration !== undefined &&
      expectedGeneration !== this.modalGeneration
    ) {
      return false;
    }
    this.activeJitRequests += 1;
    return true;
  }

  public endJitRequest(expectedGeneration?: number): void {
    if (
      expectedGeneration !== undefined &&
      expectedGeneration !== this.modalGeneration
    ) {
      return;
    }
    this.activeJitRequests = Math.max(0, this.activeJitRequests - 1);
  }

  public open(
    config: Omit<EditLeaseModalState, "releaseConfirmOpen" | "busy" | "error">,
  ): number {
    const wasClosed = this.activeState === null;
    const hadActiveJit = !wasClosed && this.activeJitRequests > 0;
    this.modalGeneration += 1;
    const openedGeneration = this.modalGeneration;
    this.activeJitRequests = 0;
    if (wasClosed || this.previouslyFocusedElement === null) {
      if (
        typeof document !== "undefined" &&
        document.activeElement &&
        typeof (document.activeElement as HTMLElement).focus === "function"
      ) {
        this.previouslyFocusedElement = document.activeElement as HTMLElement;
      } else {
        this.previouslyFocusedElement = null;
      }
    }
    this.activeState = {
      ...config,
      releaseConfirmOpen: false,
      busy: false,
      error: null,
    };
    this.pendingInitialFocus = false;
    this.pendingConfirmFocus = false;
    this.pendingReleaseBtnFocus = false;
    if (hadActiveJit) {
      this.deps.cancelJitPrompt?.("modal_reopened");
    }
    if (this.modalGeneration !== openedGeneration || !this.activeState) {
      return openedGeneration;
    }
    this.pendingInitialFocus = true;
    this.onStateChanged();
    return openedGeneration;
  }

  public setBusy(busy: boolean, expectedGeneration?: number): void {
    if (!this.activeState) {
      return;
    }
    if (
      expectedGeneration !== undefined &&
      expectedGeneration !== this.modalGeneration
    ) {
      return;
    }
    this.activeState = { ...this.activeState, busy };
    this.onStateChanged();
  }

  public setError(message: string | null, expectedGeneration?: number): void {
    if (!this.activeState) {
      return;
    }
    if (
      expectedGeneration !== undefined &&
      expectedGeneration !== this.modalGeneration
    ) {
      return;
    }
    this.activeState = {
      ...this.activeState,
      error: message,
    };
    this.onStateChanged();
  }

  public cancel(restoreFocus = true): void {
    const state = this.activeState;
    if (!state || state.busy) {
      return;
    }
    const cancelCb = state.onCancel;
    this.close("user_cancel", restoreFocus);
    cancelCb();
  }

  public close(
    reason = "edit_lease_modal_closed",
    restoreFocus = true,
  ): void {
    const hadOwnedJit = this.activeJitRequests > 0;
    this.activeJitRequests = 0;
    if (!this.activeState) {
      if (hadOwnedJit) {
        this.deps.cancelJitPrompt?.(reason);
      }
      return;
    }
    this.modalGeneration += 1;
    this.activeState = null;
    this.pendingInitialFocus = false;
    this.pendingConfirmFocus = false;
    this.pendingReleaseBtnFocus = false;
    const prev = this.previouslyFocusedElement;
    this.previouslyFocusedElement = null;
    if (hadOwnedJit) {
      this.deps.cancelJitPrompt?.(reason);
    }
    this.onStateChanged();
    if (
      restoreFocus &&
      prev &&
      typeof prev.focus === "function" &&
      prev.isConnected !== false
    ) {
      prev.focus();
    }
  }

  public renderModal(): HTMLElement | null {
    const state = this.activeState;
    if (!state) {
      return null;
    }
    const generation = this.modalGeneration;
    const shouldFocusInitially = this.pendingInitialFocus;
    const shouldFocusConfirm = this.pendingConfirmFocus;
    const shouldFocusReleaseBtn = this.pendingReleaseBtnFocus;
    this.pendingInitialFocus = false;
    this.pendingConfirmFocus = false;
    this.pendingReleaseBtnFocus = false;

    const backdrop = createEl(
      "div",
      "hub-modal-backdrop edit-lease-modal-backdrop",
    );
    backdrop.setAttribute("data-edit-lease-modal", "true");
    backdrop.addEventListener("click", (event) => {
      if (
        event.target !== backdrop ||
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      this.cancel(true);
    });

    const dialog = createEl("div", "hub-modal edit-lease-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "veil-edit-lease-title");
    attachDialogFocusTrap(dialog, {
      isBusy: () => this.isBusy(),
      onEscape: () => {
        if (
          this.modalGeneration !== generation ||
          this.isBusy() ||
          this.activeState !== state
        ) {
          return;
        }
        if (this.cancelReleaseConfirmation()) {
          return;
        }
        this.cancel(true);
      },
    });

    const head = createEl("div", "hub-modal-head");
    const title = createEl(
      "h2",
      "hub-modal-title",
      "Document is currently being edited",
    );
    title.id = "veil-edit-lease-title";
    head.appendChild(title);
    dialog.appendChild(head);

    const body = createEl("div", "hub-modal-body edit-lease-modal-body");
    const holderLabel = state.holderLabel.trim() || "Another team member";
    const filename = state.filename.trim() || "this document";

    const lead = createEl(
      "p",
      "edit-lease-modal-lead",
      `${holderLabel} is currently editing this document`,
    );
    lead.setAttribute("data-edit-lease-lead", "true");
    body.appendChild(lead);

    const subline = createEl(
      "p",
      "edit-lease-modal-subline",
      `Opening ‘${filename}’ in read-only mode lets you review it without creating conflicting edits.`,
    );
    body.appendChild(subline);

    let keepLockBtn: HTMLButtonElement | null = null;
    if (state.canForceRelease && state.releaseConfirmOpen) {
      const confirmBox = createEl("div", "edit-lease-confirm-box");
      confirmBox.setAttribute("role", "alert");
      confirmBox.setAttribute("data-edit-lease-release-confirm", "true");

      const confirmText = createEl(
        "p",
        "edit-lease-confirm-text",
        `Releasing this lock lets you edit ‘${filename}’ now, but ${holderLabel} may get a conflict copy when they save their changes. Two-factor verification is required.`,
      );
      confirmBox.appendChild(confirmText);

      const confirmActions = createEl("div", "edit-lease-confirm-actions");

      keepLockBtn = createEl("button", "btn btn-ghost btn-sm", "Keep Lock");
      keepLockBtn.type = "button";
      keepLockBtn.disabled = state.busy;
      keepLockBtn.setAttribute("data-edit-lease-action", "cancel-release-lock");
      keepLockBtn.addEventListener("click", () => {
        if (
          this.modalGeneration !== generation ||
          this.isBusy() ||
          this.activeState !== state
        ) {
          return;
        }
        this.cancelReleaseConfirmation();
      });

      const confirmReleaseBtn = createEl(
        "button",
        "btn btn-danger btn-sm",
        state.busy ? "Releasing Lock…" : "Confirm Release Lock",
      );
      confirmReleaseBtn.type = "button";
      confirmReleaseBtn.disabled = state.busy;
      confirmReleaseBtn.setAttribute(
        "data-edit-lease-action",
        "confirm-release-lock",
      );
      confirmReleaseBtn.addEventListener("click", () => {
        if (
          this.modalGeneration !== generation ||
          this.isBusy() ||
          this.activeState !== state
        ) {
          return;
        }
        void state.onConfirmForceRelease(generation);
      });

      confirmActions.appendChild(keepLockBtn);
      confirmActions.appendChild(confirmReleaseBtn);
      confirmBox.appendChild(confirmActions);
      body.appendChild(confirmBox);
    }

    if (state.error) {
      const errBox = createEl("div", "edit-lease-error");
      errBox.setAttribute("role", "alert");
      errBox.setAttribute("data-edit-lease-error", "true");
      errBox.appendChild(createEl("span", "edit-lease-error-text", state.error));
      body.appendChild(errBox);
    }

    const actions = createEl("div", "edit-lease-modal-actions");

    const openReadOnlyBtn = createEl(
      "button",
      "btn btn-primary",
      "Open Read-Only",
    );
    openReadOnlyBtn.type = "button";
    openReadOnlyBtn.disabled = state.busy;
    openReadOnlyBtn.setAttribute("data-edit-lease-action", "open-read-only");
    openReadOnlyBtn.addEventListener("click", () => {
      if (
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      void state.onOpenReadOnly(generation);
    });

    const editAnywayBtn = createEl(
      "button",
      "btn btn-secondary",
      "Edit Anyway",
    );
    editAnywayBtn.type = "button";
    editAnywayBtn.disabled = state.busy;
    editAnywayBtn.setAttribute("data-edit-lease-action", "edit-anyway");
    editAnywayBtn.addEventListener("click", () => {
      if (
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      void state.onEditAnyway(generation);
    });

    const cancelBtn = createEl("button", "btn btn-ghost", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = state.busy;
    cancelBtn.setAttribute("data-edit-lease-action", "cancel");
    cancelBtn.addEventListener("click", () => {
      if (
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      this.cancel(true);
    });

    let releaseLockBtn: HTMLButtonElement | null = null;
    if (state.canForceRelease) {
      releaseLockBtn = createEl("button", "btn btn-danger", "Release Lock");
      releaseLockBtn.type = "button";
      releaseLockBtn.disabled = state.busy;
      releaseLockBtn.setAttribute("data-edit-lease-action", "release-lock");
      releaseLockBtn.setAttribute(
        "aria-expanded",
        state.releaseConfirmOpen ? "true" : "false",
      );
      releaseLockBtn.addEventListener("click", () => {
        if (
          this.modalGeneration !== generation ||
          this.isBusy() ||
          this.activeState !== state
        ) {
          return;
        }
        if (state.releaseConfirmOpen) {
          this.cancelReleaseConfirmation();
          return;
        }
        this.activeState = {
          ...state,
          releaseConfirmOpen: true,
          error: null,
        };
        this.pendingConfirmFocus = true;
        this.pendingReleaseBtnFocus = false;
        this.onStateChanged();
      });
    }

    const primaryGroup = createEl("div", "edit-lease-modal-actions-primary");
    primaryGroup.appendChild(openReadOnlyBtn);
    primaryGroup.appendChild(editAnywayBtn);
    primaryGroup.appendChild(cancelBtn);
    actions.appendChild(primaryGroup);

    if (releaseLockBtn) {
      const adminGroup = createEl("div", "edit-lease-modal-actions-admin");
      adminGroup.appendChild(releaseLockBtn);
      actions.appendChild(adminGroup);
    }

    body.appendChild(actions);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    if (shouldFocusInitially) {
      queueMicrotask(() => {
        if (
          this.modalGeneration === generation &&
          this.activeState === state &&
          !openReadOnlyBtn.disabled &&
          typeof openReadOnlyBtn.focus === "function"
        ) {
          openReadOnlyBtn.focus();
        }
      });
    } else if (shouldFocusConfirm && keepLockBtn) {
      const targetBtn = keepLockBtn;
      queueMicrotask(() => {
        if (
          this.modalGeneration === generation &&
          this.activeState === state &&
          !targetBtn.disabled &&
          typeof targetBtn.focus === "function"
        ) {
          targetBtn.focus();
        }
      });
    } else if (shouldFocusReleaseBtn && releaseLockBtn) {
      const targetBtn = releaseLockBtn;
      queueMicrotask(() => {
        if (
          this.modalGeneration === generation &&
          this.activeState === state &&
          !targetBtn.disabled &&
          typeof targetBtn.focus === "function"
        ) {
          targetBtn.focus();
        }
      });
    }

    return backdrop;
  }
}
