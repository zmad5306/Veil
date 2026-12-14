/**
 * Shared CSP-Safe Actionable Conflict Resolution Bar & Overwrite Confirmation Modal (Story #193).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports (`./conflictResolution.css` is imported centrally in `main.ts`)
 *   so this module runs directly under Node 22 `--experimental-strip-types --test`.
 * - Pure DOM construction (`document.createElement` + `textContent`): ZERO `innerHTML`,
 *   `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`,
 *   `.style.*`, `setAttribute("style", ...)`, `createElement("style")`, inline `style="..."`,
 *   `localStorage`, `sessionStorage`, `indexedDB`, `fetch(...)`, or `Date.now()`.
 * - Calm, jargon-free Veil copy only.
 */

import { attachDialogFocusTrap } from "./draftAutosave.ts";
import type { EditorBufferDto } from "./editorIpc.ts";
import type {
  DraftEditorKind,
  ReloadDocumentSessionResponseDto,
} from "./ipc.ts";

export const STORAGE_CONFLICT_BANNER_MESSAGE =
  "This document was changed elsewhere. Your local changes have been preserved.";

export const RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE =
  "The latest saved version was loaded, but the document view could not reconnect. Choose Reload Latest to try again.";

export const RELOAD_LATEST_CONFIRM_WARNING =
  "Your local unsaved changes will be discarded and replaced with the latest saved version.";

export const OVERWRITE_CONFLICT_MODAL_WARNING =
  "Overwriting will replace the newer saved version with your current changes. To keep both versions, cancel and choose Save as Copy instead.";

export const OVERWRITE_CONFLICT_RACED_MESSAGE =
  "Another newer version was saved while overwriting. Your local changes have been preserved — choose how to resolve this conflict.";

export type EditableConflictTabKind = "editor" | "wiki" | "lok";

export type ReloadSessionPlan =
  | { kind: "apply_lok" }
  | { kind: "apply_buffer"; effectiveEditorKind: "Basic" | "MarkdownWiki" }
  | { kind: "format_mismatch" };

/**
 * Classifies a `reload_document_session` response against the active tab kind,
 * explicitly checking `resp.editor_kind` across all 3 editor types so `.txt <-> .md`
 * renames stay aligned with Rust's updated session format while `RichOffice <-> text`
 * mismatches fail safely.
 */
export function classifyReloadSessionResponse(
  tabKind: EditableConflictTabKind,
  resp: Pick<
    ReloadDocumentSessionResponseDto,
    "editor_kind" | "editor_buffer" | "lok_session"
  >,
): ReloadSessionPlan {
  if (tabKind === "lok") {
    if (resp.editor_kind === "RichOffice" && resp.lok_session) {
      return { kind: "apply_lok" };
    }
    return { kind: "format_mismatch" };
  }
  if (
    (resp.editor_kind === "MarkdownWiki" || resp.editor_kind === "Basic") &&
    resp.editor_buffer
  ) {
    if (
      tabKind === "wiki" &&
      resp.editor_buffer.content.format !== "markdown" &&
      resp.editor_buffer.content.format !== "txt"
    ) {
      return { kind: "format_mismatch" };
    }
    return { kind: "apply_buffer", effectiveEditorKind: resp.editor_kind };
  }
  return { kind: "format_mismatch" };
}

/**
 * Resolves the effective `DraftAutosaveManager` `editorKind` and whether
 * `getMarkdownContent` should be attached for a tab (omitting it whenever the
 * effective editor kind is not `"MarkdownWiki"`).
 */
export function resolveAutosaveEditorKind(
  tabKind: EditableConflictTabKind,
  editorKindOverride?: DraftEditorKind,
): { editorKind: DraftEditorKind; includeMarkdownContent: boolean } {
  const editorKind: DraftEditorKind =
    editorKindOverride ??
    (tabKind === "lok"
      ? "RichOffice"
      : tabKind === "wiki"
        ? "MarkdownWiki"
        : "Basic");
  return {
    editorKind,
    includeMarkdownContent:
      tabKind === "wiki" && editorKind === "MarkdownWiki",
  };
}

/**
 * Gates `markdown_content` on `save_document_as_copy` and
 * `force_overwrite_document_session` strictly to active Markdown Wiki buffers so
 * a `.md -> .txt` reload never triggers Rust's `InvalidInput` rejection.
 */
export function shouldAttachMarkdownContent(
  tabKind: EditableConflictTabKind,
  activeBufferFormat: EditorBufferDto["content"]["format"] | null,
): boolean {
  return tabKind === "wiki" && activeBufferFormat === "markdown";
}

export interface StorageConflictBarOptions {
  busy: boolean;
  reloadConfirmOpen: boolean;
  /**
   * When true (e.g., Rust reload already replaced the live buffer and deleted `.vdraft`,
   * but WebView event-listener attachment failed), hides Save as Copy and Overwrite and
   * renders a reload-only recovery bar (`H-4`).
   */
  reloadOnly?: boolean;
  message?: string | null;
  actionError?: string | null;
  actionErrorRequiresKeyRefresh?: boolean;
  canRefreshWorkspaceKeys?: boolean;
  onSaveAsCopy?: () => void;
  onToggleReloadConfirm?: (open: boolean) => void;
  onConfirmReloadLatest?: () => void;
  onRequestOverwrite?: () => void;
  onRefreshWorkspaceKeys?: () => void;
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

/**
 * Renders the shared actionable conflict resolution bar used across all three
 * Veil editors (Basic, Markdown Wiki, and Rich Office).
 */
export function renderStorageConflictBar(
  options: StorageConflictBarOptions,
): HTMLElement {
  const disabled = Boolean(options.busy);
  const reloadOnly = Boolean(options.reloadOnly);
  const banner = createEl(
    "div",
    "editor-save-banner editor-save-banner-conflict conflict-resolution-bar",
  );
  banner.setAttribute("role", "alert");
  banner.setAttribute("data-editor-save-conflict", "true");
  if (reloadOnly) {
    banner.setAttribute("data-conflict-reload-only", "true");
  }

  const topRow = createEl("div", "conflict-resolution-top");
  const defaultMessage = reloadOnly
    ? RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE
    : STORAGE_CONFLICT_BANNER_MESSAGE;
  const messageEl = createEl(
    "p",
    "conflict-resolution-message",
    options.message?.trim() || defaultMessage,
  );
  topRow.appendChild(messageEl);

  const actions = createEl("div", "conflict-resolution-actions");

  if (!reloadOnly) {
    const saveAsCopyBtn = createEl(
      "button",
      "btn btn-primary btn-sm",
      "Save as Copy",
    );
    saveAsCopyBtn.type = "button";
    saveAsCopyBtn.disabled = disabled;
    saveAsCopyBtn.setAttribute("data-conflict-action", "save-as-copy");
    saveAsCopyBtn.addEventListener("click", () => {
      if (disabled) {
        return;
      }
      options.onSaveAsCopy?.();
    });
    actions.appendChild(saveAsCopyBtn);
  }

  const reloadLatestBtn = createEl(
    "button",
    reloadOnly ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm",
    "Reload Latest",
  );
  reloadLatestBtn.type = "button";
  reloadLatestBtn.disabled = disabled;
  reloadLatestBtn.setAttribute("data-conflict-action", "reload-latest");
  if (!reloadOnly) {
    reloadLatestBtn.setAttribute(
      "aria-expanded",
      options.reloadConfirmOpen ? "true" : "false",
    );
  }
  reloadLatestBtn.addEventListener("click", () => {
    if (disabled) {
      return;
    }
    if (reloadOnly) {
      options.onConfirmReloadLatest?.();
    } else {
      options.onToggleReloadConfirm?.(!options.reloadConfirmOpen);
    }
  });
  actions.appendChild(reloadLatestBtn);

  if (!reloadOnly) {
    const overwriteBtn = createEl(
      "button",
      "btn btn-danger btn-sm",
      "Overwrite",
    );
    overwriteBtn.type = "button";
    overwriteBtn.disabled = disabled;
    overwriteBtn.setAttribute("data-conflict-action", "overwrite");
    overwriteBtn.addEventListener("click", () => {
      if (disabled) {
        return;
      }
      options.onRequestOverwrite?.();
    });
    actions.appendChild(overwriteBtn);
  }

  topRow.appendChild(actions);
  banner.appendChild(topRow);

  if (!reloadOnly && options.reloadConfirmOpen) {
    const confirmBox = createEl("div", "conflict-reload-confirm");
    confirmBox.setAttribute("role", "alert");
    confirmBox.setAttribute("data-conflict-reload-confirm", "true");

    confirmBox.appendChild(
      createEl(
        "p",
        "conflict-reload-confirm-text",
        RELOAD_LATEST_CONFIRM_WARNING,
      ),
    );

    const confirmActions = createEl("div", "conflict-reload-confirm-actions");

    const cancelReloadBtn = createEl("button", "btn btn-ghost btn-sm", "Cancel");
    cancelReloadBtn.type = "button";
    cancelReloadBtn.disabled = disabled;
    cancelReloadBtn.setAttribute("data-conflict-action", "cancel-reload-latest");
    cancelReloadBtn.addEventListener("click", () => {
      if (disabled) {
        return;
      }
      options.onToggleReloadConfirm?.(false);
    });
    confirmActions.appendChild(cancelReloadBtn);

    const discardAndReloadBtn = createEl(
      "button",
      "btn btn-danger btn-sm",
      "Discard & Reload",
    );
    discardAndReloadBtn.type = "button";
    discardAndReloadBtn.disabled = disabled;
    discardAndReloadBtn.setAttribute(
      "data-conflict-action",
      "confirm-reload-latest",
    );
    discardAndReloadBtn.addEventListener("click", () => {
      if (disabled) {
        return;
      }
      options.onConfirmReloadLatest?.();
    });
    confirmActions.appendChild(discardAndReloadBtn);

    confirmBox.appendChild(confirmActions);
    banner.appendChild(confirmBox);
  }

  if (options.actionError) {
    const errorEl = createEl("div", "conflict-resolution-error");
    errorEl.setAttribute("role", "alert");
    errorEl.setAttribute("data-conflict-action-error", "true");

    errorEl.appendChild(
      createEl("span", "conflict-resolution-error-text", options.actionError),
    );

    if (
      options.actionErrorRequiresKeyRefresh &&
      options.canRefreshWorkspaceKeys &&
      typeof options.onRefreshWorkspaceKeys === "function"
    ) {
      const refreshKeysBtn = createEl(
        "button",
        "btn btn-secondary btn-sm",
        "Refresh Workspace Keys",
      );
      refreshKeysBtn.type = "button";
      refreshKeysBtn.disabled = disabled;
      refreshKeysBtn.setAttribute(
        "data-editor-action",
        "refresh-workspace-keys",
      );
      refreshKeysBtn.setAttribute(
        "data-conflict-action",
        "refresh-workspace-keys",
      );
      refreshKeysBtn.addEventListener("click", () => {
        if (disabled) {
          return;
        }
        options.onRefreshWorkspaceKeys?.();
      });
      errorEl.appendChild(refreshKeysBtn);
    }

    banner.appendChild(errorEl);
  }

  return banner;
}

export interface OverwriteConflictModalState {
  documentSessionId: string;
  workspaceId: string;
  filename: string;
  busy: boolean;
  error: string | null;
  errorRequiresKeyRefresh: boolean;
  canRefreshWorkspaceKeys?: () => boolean;
  onRefreshWorkspaceKeys?: () => void;
  onConfirm: (generation: number) => void | Promise<void>;
  onCancel: () => void;
}

export interface OverwriteConflictModalDeps {
  cancelJitPrompt?: (reason: string) => void;
}

export class OverwriteConflictConfirmModalController {
  private activeState: OverwriteConflictModalState | null = null;
  private previouslyFocusedElement: HTMLElement | null = null;
  private modalGeneration = 0;
  private activeJitRequests = 0;
  private pendingInitialFocus = false;
  private readonly onStateChanged: () => void;
  private readonly deps: OverwriteConflictModalDeps;

  constructor(
    onStateChanged: () => void,
    deps: OverwriteConflictModalDeps = {},
  ) {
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

  public getActiveDocumentSessionId(): string | null {
    return this.activeState?.documentSessionId ?? null;
  }

  public getActiveWorkspaceId(): string | null {
    return this.activeState?.workspaceId ?? null;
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
    config: Omit<
      OverwriteConflictModalState,
      "busy" | "error" | "errorRequiresKeyRefresh"
    >,
  ): number {
    const wasClosed = this.activeState === null;
    this.modalGeneration += 1;
    if (!wasClosed && this.activeJitRequests > 0) {
      this.activeJitRequests = 0;
      this.deps.cancelJitPrompt?.("modal_reopened");
    }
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
      busy: false,
      error: null,
      errorRequiresKeyRefresh: false,
    };
    this.pendingInitialFocus = true;
    this.onStateChanged();
    return this.modalGeneration;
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

  public setError(
    message: string | null,
    requiresKeyRefresh = false,
    expectedGeneration?: number,
  ): void {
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
      errorRequiresKeyRefresh: Boolean(message && requiresKeyRefresh),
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
    reason = "overwrite_conflict_modal_closed",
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
    this.pendingInitialFocus = false;

    const backdrop = createEl(
      "div",
      "hub-modal-backdrop overwrite-conflict-modal-backdrop",
    );
    backdrop.setAttribute("data-overwrite-conflict-modal", "true");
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

    const dialog = createEl("div", "hub-modal overwrite-conflict-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "veil-overwrite-conflict-title");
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
        this.cancel(true);
      },
    });

    const head = createEl("div", "hub-modal-head");
    const title = createEl(
      "h2",
      "hub-modal-title",
      "Overwrite newer version?",
    );
    title.id = "veil-overwrite-conflict-title";
    head.appendChild(title);
    dialog.appendChild(head);

    const body = createEl(
      "div",
      "hub-modal-body overwrite-conflict-modal-body",
    );
    const filename = state.filename.trim() || "this document";
    body.appendChild(
      createEl(
        "p",
        "overwrite-conflict-modal-lead",
        `Another person saved a newer version of ‘${filename}’.`,
      ),
    );

    const warning = createEl(
      "p",
      "overwrite-conflict-warning",
      OVERWRITE_CONFLICT_MODAL_WARNING,
    );
    warning.setAttribute("role", "alert");
    warning.setAttribute("data-overwrite-conflict-warning", "true");
    body.appendChild(warning);

    if (state.error) {
      const errBox = createEl("div", "overwrite-conflict-error");
      errBox.setAttribute("role", "alert");
      errBox.setAttribute("data-overwrite-conflict-error", "true");
      errBox.appendChild(
        createEl("span", "overwrite-conflict-error-text", state.error),
      );
      if (
        state.errorRequiresKeyRefresh &&
        state.canRefreshWorkspaceKeys?.() === true &&
        typeof state.onRefreshWorkspaceKeys === "function"
      ) {
        const refreshBtn = createEl(
          "button",
          "btn btn-secondary btn-sm",
          "Refresh Workspace Keys",
        );
        refreshBtn.type = "button";
        refreshBtn.disabled = state.busy;
        refreshBtn.setAttribute(
          "data-editor-action",
          "refresh-workspace-keys",
        );
        refreshBtn.setAttribute(
          "data-overwrite-conflict-action",
          "refresh-workspace-keys",
        );
        refreshBtn.addEventListener("click", () => {
          if (
            this.modalGeneration !== generation ||
            this.isBusy() ||
            this.activeState !== state
          ) {
            return;
          }
          state.onRefreshWorkspaceKeys?.();
        });
        errBox.appendChild(refreshBtn);
      }
      body.appendChild(errBox);
    }

    const actions = createEl("div", "overwrite-conflict-modal-actions");

    const cancelBtn = createEl("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = state.busy;
    cancelBtn.setAttribute("data-overwrite-conflict-action", "cancel");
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

    const confirmBtn = createEl(
      "button",
      "btn btn-danger",
      state.busy ? "Overwriting…" : "Overwrite Document",
    );
    confirmBtn.type = "button";
    confirmBtn.disabled = state.busy;
    confirmBtn.setAttribute("data-overwrite-conflict-action", "confirm");
    confirmBtn.addEventListener("click", () => {
      if (
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      void state.onConfirm(generation);
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(confirmBtn);
    body.appendChild(actions);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    if (shouldFocusInitially) {
      queueMicrotask(() => {
        if (
          this.modalGeneration === generation &&
          this.activeState === state &&
          !cancelBtn.disabled &&
          typeof cancelBtn.focus === "function"
        ) {
          cancelBtn.focus();
        }
      });
    }

    return backdrop;
  }
}
