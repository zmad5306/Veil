/**
 * Embedded Editor Atomic Save, Key Rotation, and Close Controls (#37, #38).
 *
 * Security & CSP Invariants:
 * - ZERO inline `style="..."` attributes or `<style>` tags (`style-src 'self'`).
 * - ZERO `innerHTML` with dynamic/untrusted data (strictly `createElement` + `textContent`).
 * - ZERO WebView storage persistence (`localStorage`, `sessionStorage`, `IndexedDB`).
 * - Device keystore passphrase is read ephemerally from `<input type="password">`,
 *   cleared synchronously BEFORE IPC dispatch, NEVER logged, and wiped on close/purge.
 * - All AEAD re-encryption, fresh CSPRNG nonce generation, key rotation (`POST /v1/keys/rotate`),
 *   optimistic concurrency (`IfMatch`), and memory zeroization execute strictly in Rust.
 */

import { invoke } from "@tauri-apps/api/core";
import {
  formatIpcError,
  isDpopDeviceRevokedError,
  isSessionEndedError,
  isStorageConflictError,
  isWorkspaceKeysStaleError,
  type OpenDocumentSessionDto,
} from "./ipc.ts";
import {
  renderStorageConflictBar,
  STORAGE_CONFLICT_BANNER_MESSAGE,
} from "./conflictResolution.ts";
import {
  formatDraftAutosaveStatusLabel,
  type DraftAutosaveStatusSnapshot,
} from "./draftAutosave.ts";
import { isJitAuthCancelledError, type JitAuthActionOptions } from "./jitAuth.ts";
import type { EditorBufferDto } from "./editorIpc.ts";
import type { WatermarkSpecDto } from "./watermarkIpc.ts";

export interface EditorPersistenceHardeningDto {
  disable_autosave: boolean;
  disable_backups: boolean;
  disable_lockfiles: boolean;
  disable_crash_recovery_dumps: boolean;
  disable_recent_files: boolean;
}

export type MemoryTransportKind = "os_memory_pipe" | "anonymous_stdio_pipe";

export interface EditorIoOpenRequest {
  workspace_id: string;
  resource_id: string;
  device_id?: string;
  passphrase?: string;
  expected_session_id?: string;
  close_previous_editor_sessions?: boolean;
  read_only?: boolean;
  skip_edit_lease?: boolean;
}

export interface EditorIoOpenResponseDto {
  document: OpenDocumentSessionDto;
  buffer: EditorBufferDto;
  channel_id: string;
  transport_kind: MemoryTransportKind;
  persistence_hardening: EditorPersistenceHardeningDto;
  bytes_streamed: number;
  purged_previous_sessions: number;
  watermark_spec?: WatermarkSpecDto;
}

export interface EditorSaveDocumentRequest {
  document_session_id: string;
  passphrase?: string;
  device_id?: string;
  expected_session_id?: string;
  rotate_key?: boolean;
  cipher_suite?: string;
  additional_recipient_users?: string[];
  close_after_save?: boolean;
}

export interface EditorSaveDocumentResponseDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  previous_opaque_blob_id: string;
  opaque_blob_id: string;
  blob_version: string;
  previous_key_version: number;
  key_version: number;
  rotated: boolean;
  nonce_refreshed: boolean;
  cipher_suite: string;
  document_version: number;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  plaintext_sha256: string;
  modified_at: string;
  revoked_previous_envelopes: number;
  stored_new_envelopes: number;
  manifest_revision?: number;
  closed_after_save: boolean;
  purged_targets: number;
  key_wrapping_mode?: string;
  wk_version?: number;
}

export interface EditorIoCloseRequest {
  document_session_id: string;
  close_document_session?: boolean;
}

export interface EditorIoCloseResponseDto {
  document_session_id: string;
  editor_session_closed: boolean;
  io_channel_closed: boolean;
  document_session_closed: boolean;
  purged_targets: number;
  remaining_io_channels: number;
}

export interface EditorSaveControlsIpcDeps {
  editorIoSaveDocument: (
    request: EditorSaveDocumentRequest,
  ) => Promise<EditorSaveDocumentResponseDto>;
  editorIoCloseDocument: (
    request: EditorIoCloseRequest,
  ) => Promise<EditorIoCloseResponseDto>;
}

export function editorIoOpenDocument(
  request: EditorIoOpenRequest,
): Promise<EditorIoOpenResponseDto> {
  return invoke<EditorIoOpenResponseDto>("editor_io_open_document", { request });
}

export function editorIoSaveDocument(
  request: EditorSaveDocumentRequest,
): Promise<EditorSaveDocumentResponseDto> {
  return invoke<EditorSaveDocumentResponseDto>("editor_io_save_document", {
    request,
  });
}

export function editorIoCloseDocument(
  request: EditorIoCloseRequest,
): Promise<EditorIoCloseResponseDto> {
  return invoke<EditorIoCloseResponseDto>("editor_io_close_document", {
    request,
  });
}

const DEFAULT_SAVE_IPC: EditorSaveControlsIpcDeps = {
  editorIoSaveDocument,
  editorIoCloseDocument,
};

export interface EditorSaveControlsCallbacks {
  expectedSessionId?: string;
  documentLabel?: string;
  /** Whether to render the Save bar's Close button (defaults to `true`). Set `false` when the host card renders its own Close button. */
  showCloseButton?: boolean;
  onRender: () => void;
  onSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onBeforeClose?: (documentSessionId: string) => void;
  onClosed?: (documentSessionId: string, response?: EditorIoCloseResponseDto) => void;
  onRequestCloseTab?: (documentSessionId: string) => void | Promise<void>;
  canRefreshWorkspaceKeys?: () => boolean;
  onRefreshWorkspaceKeys?: () => void;
  onConflictStateChanged?: (
    documentSessionId: string,
    inConflict: boolean,
  ) => void;
  onConflictSaveAsCopy?: (documentSessionId: string) => void | Promise<void>;
  onConflictReloadLatest?: (documentSessionId: string) => void | Promise<void>;
  onConflictRequestOverwrite?: (documentSessionId: string) => void;
  onSessionEnded?: (err: unknown) => void;
  runWithJitAuth?: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  ipc?: Partial<EditorSaveControlsIpcDeps>;
}

interface SaveControlsState {
  activeDocumentId: string | null;
  closingDocumentId: string | null;
  busy: boolean;
  lastSave: EditorSaveDocumentResponseDto | null;
  draftStatus: DraftAutosaveStatusSnapshot | null;
  notice: string | null;
  conflict: string | null;
  conflictReloadConfirmOpen: boolean;
  conflictActionBusy: boolean;
  conflictError: string | null;
  conflictErrorRequiresKeyRefresh: boolean;
  error: string | null;
  errorRequiresKeyRefresh: boolean;
}

export class EditorSaveControlsController {
  private readonly state: SaveControlsState = {
    activeDocumentId: null,
    closingDocumentId: null,
    busy: false,
    lastSave: null,
    draftStatus: null,
    notice: null,
    conflict: null,
    conflictReloadConfirmOpen: false,
    conflictActionBusy: false,
    conflictError: null,
    conflictErrorRequiresKeyRefresh: false,
    error: null,
    errorRequiresKeyRefresh: false,
  };
  private generation = 0;

  /**
   * Immediately wipes all save/rotation status and conflict banners
   * on close, document switch, lock, logout, tamper-lock, or purge.
   */
  wipe(): void {
    this.generation += 1;
    this.state.activeDocumentId = null;
    this.state.closingDocumentId = null;
    this.state.busy = false;
    this.state.lastSave = null;
    this.state.draftStatus = null;
    this.state.notice = null;
    this.state.conflict = null;
    this.state.conflictReloadConfirmOpen = false;
    this.state.conflictActionBusy = false;
    this.state.conflictError = null;
    this.state.conflictErrorRequiresKeyRefresh = false;
    this.state.error = null;
    this.state.errorRequiresKeyRefresh = false;
  }

  /**
   * Resets save status cleanly when switching to a different active editable document.
   * Does NOT invalidate an in-flight `executeClose` for the same document.
   */
  syncDocument(documentSessionId: string | null): void {
    if (documentSessionId === null) {
      this.wipe();
      return;
    }
    if (
      this.state.closingDocumentId !== null &&
      this.state.closingDocumentId === documentSessionId
    ) {
      return;
    }
    if (this.state.activeDocumentId !== documentSessionId) {
      this.generation += 1;
      this.state.activeDocumentId = documentSessionId;
      this.state.closingDocumentId = null;
      this.state.busy = false;
      this.state.lastSave = null;
      this.state.draftStatus = null;
      this.state.notice = null;
      this.state.conflict = null;
      this.state.conflictReloadConfirmOpen = false;
      this.state.conflictActionBusy = false;
      this.state.conflictError = null;
      this.state.conflictErrorRequiresKeyRefresh = false;
      this.state.error = null;
      this.state.errorRequiresKeyRefresh = false;
    }
  }

  /**
   * Updates the subtle quiet autosave status indicator for the active editor document.
   */
  setDraftStatus(snapshot: DraftAutosaveStatusSnapshot | null): void {
    if (!snapshot || snapshot.status === "idle") {
      this.state.draftStatus = null;
      return;
    }
    this.state.draftStatus = { ...snapshot };
  }

  /**
   * Clears a stale workspace-key save error banner once the workspace keys have been refreshed (M-7).
   */
  clearStaleKeyError(onRender?: () => void): void {
    const hadSaveErr = this.state.errorRequiresKeyRefresh;
    const hadConflictErr = this.state.conflictErrorRequiresKeyRefresh;
    if (!hadSaveErr && !hadConflictErr) {
      return;
    }
    if (hadSaveErr) {
      this.state.error = null;
      this.state.errorRequiresKeyRefresh = false;
    }
    if (hadConflictErr) {
      this.state.conflictError = null;
      this.state.conflictErrorRequiresKeyRefresh = false;
    }
    onRender?.();
  }

  /**
   * Returns `true` when an unresolved storage conflict banner is active.
   */
  hasConflict(): boolean {
    return this.state.conflict !== null;
  }

  /**
   * Sets or updates the active conflict state (e.g., when a third concurrent save
   * races an overwrite attempt) and resets transient reload confirmation state.
   */
  setConflictState(
    message: string = STORAGE_CONFLICT_BANNER_MESSAGE,
    onRender?: () => void,
  ): void {
    this.state.conflict = message;
    this.state.conflictReloadConfirmOpen = false;
    this.state.conflictError = null;
    this.state.conflictErrorRequiresKeyRefresh = false;
    this.state.error = null;
    this.state.errorRequiresKeyRefresh = false;
    this.state.notice = null;
    onRender?.();
  }

  /**
   * Marks conflict resolution actions (Save as Copy / Reload Latest / Overwrite)
   * as in-flight so all Save & Conflict controls disable cleanly.
   */
  setConflictActionBusy(busy: boolean, onRender?: () => void): void {
    this.state.conflictActionBusy = busy;
    onRender?.();
  }

  /**
   * Displays an inline error inside the active conflict banner (including optional
   * stale workspace keys CTA when `requiresKeyRefresh` is true).
   */
  setConflictError(
    message: string | null,
    requiresKeyRefresh = false,
    onRender?: () => void,
  ): void {
    this.state.conflictError = message;
    this.state.conflictErrorRequiresKeyRefresh = Boolean(
      message && requiresKeyRefresh,
    );
    onRender?.();
  }

  /**
   * Clears the conflict banner cleanly once resolved (Save as Copy, Reload Latest, or Overwrite).
   */
  clearConflict(notice?: string | null, onRender?: () => void): void {
    this.state.conflict = null;
    this.state.conflictReloadConfirmOpen = false;
    this.state.conflictActionBusy = false;
    this.state.conflictError = null;
    this.state.conflictErrorRequiresKeyRefresh = false;
    if (notice !== undefined) {
      this.state.notice = notice;
    }
    onRender?.();
  }

  /**
   * Updates save controls state cleanly after an explicit conflict overwrite commits.
   */
  applyOverwriteSuccess(
    response: EditorSaveDocumentResponseDto,
    onRender?: () => void,
  ): void {
    this.state.lastSave = response;
    this.state.draftStatus = null;
    this.state.error = null;
    this.state.errorRequiresKeyRefresh = false;
    this.state.conflict = null;
    this.state.conflictReloadConfirmOpen = false;
    this.state.conflictActionBusy = false;
    this.state.conflictError = null;
    this.state.conflictErrorRequiresKeyRefresh = false;
    this.state.notice = response.rotated
      ? `Overwrote document and rotated encryption key (v${response.document_version}).`
      : `Overwrote document (v${response.document_version}).`;
    onRender?.();
  }

  /**
   * Returns the latest committed save/rotation summary for the currently active editor document.
   */
  getLastSaveResponse(): EditorSaveDocumentResponseDto | null {
    return this.state.lastSave;
  }

  /**
   * Returns `true` when an atomic save, close, or conflict-resolution IPC call is currently in flight.
   */
  isBusy(): boolean {
    return this.state.busy || this.state.conflictActionBusy;
  }

  /**
   * Executes an atomic in-memory save (standard fresh-nonce or key-rotating) via Rust IPC.
   * When `passphrase` is omitted, Rust uses the active session's RAM-only unlocked vault
   * and `runWithJitAuth` handles `vault_locked` or `TOTP_STEP_UP_*` seamlessly.
   */
  async executeSave(
    documentSessionId: string,
    passphrase: string | undefined,
    rotateKey: boolean,
    callbacks: EditorSaveControlsCallbacks,
  ): Promise<EditorSaveDocumentResponseDto | null> {
    if (this.isBusy()) {
      return null;
    }
    this.syncDocument(documentSessionId);
    if (passphrase !== undefined && passphrase.length === 0) {
      this.state.error = "Vault passphrase must not be empty.";
      this.state.errorRequiresKeyRefresh = false;
      this.state.conflict = null;
      this.state.conflictReloadConfirmOpen = false;
      this.state.conflictError = null;
      this.state.conflictErrorRequiresKeyRefresh = false;
      this.state.notice = null;
      callbacks.onRender();
      return null;
    }

    const ipc: EditorSaveControlsIpcDeps = {
      ...DEFAULT_SAVE_IPC,
      ...callbacks.ipc,
    };
    const generation = this.generation;
    const previousConflict = this.state.conflict;
    const previousConflictError = this.state.conflictError;
    const previousConflictErrorRequiresKeyRefresh =
      this.state.conflictErrorRequiresKeyRefresh;
    const wasInConflict = previousConflict !== null;
    this.state.busy = true;
    this.state.error = null;
    this.state.errorRequiresKeyRefresh = false;
    this.state.conflict = null;
    this.state.conflictReloadConfirmOpen = false;
    this.state.conflictError = null;
    this.state.conflictErrorRequiresKeyRefresh = false;
    this.state.notice = rotateKey
      ? "Encrypting and rotating document key…"
      : "Encrypting and saving…";
    callbacks.onRender();

    const label = callbacks.documentLabel
      ? `‘${callbacks.documentLabel}’`
      : "this document";
    const actionContext = rotateKey
      ? `save and rotate the encryption key for ${label}`
      : `save ${label}`;

    try {
      const dispatchSave = () =>
        ipc.editorIoSaveDocument({
          document_session_id: documentSessionId,
          ...(passphrase !== undefined ? { passphrase } : {}),
          expected_session_id: callbacks.expectedSessionId,
          rotate_key: rotateKey,
          close_after_save: false,
        });
      const response = callbacks.runWithJitAuth
        ? await callbacks.runWithJitAuth(
            {
              actionContext,
              requiresVault: passphrase === undefined,
              requiresStepUp: rotateKey,
            },
            dispatchSave,
          )
        : await dispatchSave();
      if (
        generation !== this.generation ||
        this.state.activeDocumentId !== documentSessionId
      ) {
        return null;
      }
      this.state.lastSave = response;
      this.state.draftStatus = null;
      this.state.error = null;
      this.state.errorRequiresKeyRefresh = false;
      this.state.conflict = null;
      this.state.conflictReloadConfirmOpen = false;
      this.state.conflictError = null;
      this.state.conflictErrorRequiresKeyRefresh = false;
      this.state.notice = response.rotated
        ? `Saved and rotated encryption key (v${response.document_version}).`
        : `Saved (v${response.document_version}).`;
      if (wasInConflict) {
        callbacks.onConflictStateChanged?.(documentSessionId, false);
      }
      callbacks.onSaved?.(response);
      return response;
    } catch (err) {
      if (
        generation !== this.generation ||
        this.state.activeDocumentId !== documentSessionId
      ) {
        return null;
      }
      this.state.notice = null;
      if (isJitAuthCancelledError(err)) {
        this.state.conflict = previousConflict;
        this.state.conflictReloadConfirmOpen = false;
        this.state.conflictError = previousConflict
          ? previousConflictError
          : null;
        this.state.conflictErrorRequiresKeyRefresh = previousConflict
          ? previousConflictErrorRequiresKeyRefresh
          : false;
        this.state.error = null;
        this.state.errorRequiresKeyRefresh = false;
        return null;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.state.conflict = null;
        this.state.conflictReloadConfirmOpen = false;
        this.state.conflictError = null;
        this.state.conflictErrorRequiresKeyRefresh = false;
        this.state.error = formatIpcError(err);
        this.state.errorRequiresKeyRefresh = false;
        callbacks.onSessionEnded?.(err);
        return null;
      }
      if (isStorageConflictError(err)) {
        this.state.conflict = STORAGE_CONFLICT_BANNER_MESSAGE;
        this.state.conflictReloadConfirmOpen = false;
        this.state.conflictError = null;
        this.state.conflictErrorRequiresKeyRefresh = false;
        this.state.error = null;
        this.state.errorRequiresKeyRefresh = false;
        callbacks.onConflictStateChanged?.(documentSessionId, true);
      } else {
        this.state.conflict = null;
        this.state.conflictReloadConfirmOpen = false;
        this.state.conflictError = null;
        this.state.conflictErrorRequiresKeyRefresh = false;
        this.state.error = formatIpcError(err);
        this.state.errorRequiresKeyRefresh = isWorkspaceKeysStaleError(err);
        if (wasInConflict) {
          callbacks.onConflictStateChanged?.(documentSessionId, false);
        }
      }
      return null;
    } finally {
      if (
        generation === this.generation &&
        this.state.activeDocumentId === documentSessionId
      ) {
        this.state.busy = false;
        callbacks.onRender();
      }
    }
  }

  /**
   * Closes and zeroizes the active editor session, in-memory I/O pipe, and Rust document session.
   */
  async executeClose(
    documentSessionId: string,
    callbacks: EditorSaveControlsCallbacks,
  ): Promise<EditorIoCloseResponseDto | null> {
    if (this.isBusy()) {
      return null;
    }
    const ipc: EditorSaveControlsIpcDeps = {
      ...DEFAULT_SAVE_IPC,
      ...callbacks.ipc,
    };
    // Synchronously scrub editor viewport plaintext & controls BEFORE awaiting Rust IPC.
    callbacks.onBeforeClose?.(documentSessionId);
    this.wipe();
    const generation = this.generation;
    this.state.busy = true;
    this.state.closingDocumentId = documentSessionId;
    callbacks.onRender();

    try {
      const response = await ipc.editorIoCloseDocument({
        document_session_id: documentSessionId,
        close_document_session: true,
      });
      if (generation !== this.generation) {
        return null;
      }
      this.state.closingDocumentId = null;
      this.state.notice = "Document closed and cleared from memory.";
      callbacks.onClosed?.(documentSessionId, response);
      return response;
    } catch (err) {
      if (generation !== this.generation) {
        return null;
      }
      this.state.closingDocumentId = null;
      this.state.error = formatIpcError(err);
      callbacks.onClosed?.(documentSessionId, undefined);
      return null;
    } finally {
      if (generation === this.generation) {
        this.state.busy = false;
        this.state.closingDocumentId = null;
        callbacks.onRender();
      }
    }
  }

  /**
   * Renders the atomic Save, Save & Rotate Key, and Close controls bar for an active
   * editable document viewport.
   */
  renderBar(
    buffer: EditorBufferDto,
    parentDisabled: boolean,
    callbacks: EditorSaveControlsCallbacks,
  ): HTMLElement {
    this.syncDocument(buffer.document_session_id);

    const disabled = parentDisabled || this.isBusy();
    const wrapper = createEl("div", "editor-save-controls");
    wrapper.setAttribute("data-editor-save-controls", "true");

    const row = createEl("div", "editor-save-row");

    const dirtyPill = createEl(
      "span",
      buffer.dirty
        ? "editor-save-pill editor-save-pill-dirty"
        : "editor-save-pill editor-save-pill-clean",
      buffer.dirty ? "Unsaved changes" : "Saved",
    );
    dirtyPill.setAttribute(
      "data-editor-dirty-state",
      buffer.dirty ? "dirty" : "clean",
    );
    row.appendChild(dirtyPill);

    if (this.state.draftStatus && this.state.draftStatus.status !== "idle") {
      const label = formatDraftAutosaveStatusLabel(this.state.draftStatus.status);
      if (label) {
        const draftPill = createEl(
          "span",
          `draft-status-pill draft-status-${this.state.draftStatus.status}`,
          label,
        );
        draftPill.setAttribute(
          "data-draft-autosave-status",
          this.state.draftStatus.status,
        );
        draftPill.setAttribute("role", "status");
        row.appendChild(draftPill);
      }
    }

    const actions = createEl("div", "editor-save-actions");

    const effectiveCallbacks: EditorSaveControlsCallbacks = {
      ...callbacks,
      documentLabel: callbacks.documentLabel ?? buffer.original_filename,
    };

    const saveBtn = createEl("button", "btn btn-primary btn-sm", "Save");
    saveBtn.type = "button";
    saveBtn.disabled = disabled;
    saveBtn.setAttribute("data-editor-action", "save");
    saveBtn.addEventListener("click", () => {
      void this.executeSave(
        buffer.document_session_id,
        undefined,
        false,
        effectiveCallbacks,
      );
    });
    actions.appendChild(saveBtn);

    const rotateBtn = createEl(
      "button",
      "btn btn-secondary btn-sm",
      "Save & Rotate Key",
    );
    rotateBtn.type = "button";
    rotateBtn.disabled = disabled;
    rotateBtn.setAttribute("data-editor-action", "save-rotate");
    rotateBtn.addEventListener("click", () => {
      void this.executeSave(
        buffer.document_session_id,
        undefined,
        true,
        effectiveCallbacks,
      );
    });
    actions.appendChild(rotateBtn);

    if (effectiveCallbacks.showCloseButton !== false) {
      const closeBtn = createEl("button", "btn btn-danger btn-sm", "Close");
      closeBtn.type = "button";
      closeBtn.disabled = disabled;
      closeBtn.setAttribute("data-editor-action", "close");
      closeBtn.addEventListener("click", () => {
        if (effectiveCallbacks.onRequestCloseTab) {
          void effectiveCallbacks.onRequestCloseTab(buffer.document_session_id);
          return;
        }
        void this.executeClose(buffer.document_session_id, effectiveCallbacks);
      });
      actions.appendChild(closeBtn);
    }

    row.appendChild(actions);
    wrapper.appendChild(row);

    if (this.state.lastSave) {
      const ls = this.state.lastSave;
      const status = createEl("div", "editor-save-status mono");
      status.setAttribute("data-editor-save-status", "true");
      status.appendChild(
        createEl(
          "span",
          undefined,
          `Version ${ls.document_version} · Key v${ls.key_version} · ${ls.ciphertext_bytes} B encrypted`,
        ),
      );
      if (ls.rotated) {
        status.appendChild(
          createEl(
            "span",
            "editor-save-pill editor-save-pill-rotated",
            `Key Rotated (v${ls.previous_key_version} → v${ls.key_version})`,
          ),
        );
      }
      if (ls.nonce_refreshed) {
        status.appendChild(
          createEl(
            "span",
            "editor-save-pill editor-save-pill-clean",
            "Encrypted",
          ),
        );
      }
      wrapper.appendChild(status);
    }

    if (this.state.notice) {
      const notice = createEl(
        "div",
        "editor-save-banner editor-save-banner-notice",
        this.state.notice,
      );
      notice.setAttribute("data-editor-save-notice", "true");
      wrapper.appendChild(notice);
    }

    if (this.state.conflict) {
      const docId = buffer.document_session_id;
      const conflictBar = renderStorageConflictBar({
        busy: disabled,
        reloadConfirmOpen: this.state.conflictReloadConfirmOpen,
        message: this.state.conflict,
        actionError: this.state.conflictError,
        actionErrorRequiresKeyRefresh: this.state.conflictErrorRequiresKeyRefresh,
        canRefreshWorkspaceKeys:
          effectiveCallbacks.canRefreshWorkspaceKeys?.() === true,
        onSaveAsCopy: () => {
          if (this.isBusy()) {
            return;
          }
          if (this.state.conflictReloadConfirmOpen) {
            this.state.conflictReloadConfirmOpen = false;
            effectiveCallbacks.onRender();
          }
          void effectiveCallbacks.onConflictSaveAsCopy?.(docId);
        },
        onToggleReloadConfirm: (open) => {
          if (this.isBusy()) {
            return;
          }
          this.state.conflictReloadConfirmOpen = open;
          if (open) {
            this.state.conflictError = null;
            this.state.conflictErrorRequiresKeyRefresh = false;
          }
          effectiveCallbacks.onRender();
        },
        onConfirmReloadLatest: () => {
          if (this.isBusy()) {
            return;
          }
          if (this.state.conflictReloadConfirmOpen) {
            this.state.conflictReloadConfirmOpen = false;
            effectiveCallbacks.onRender();
          }
          void effectiveCallbacks.onConflictReloadLatest?.(docId);
        },
        onRequestOverwrite: () => {
          if (this.isBusy()) {
            return;
          }
          if (this.state.conflictReloadConfirmOpen) {
            this.state.conflictReloadConfirmOpen = false;
            effectiveCallbacks.onRender();
          }
          effectiveCallbacks.onConflictRequestOverwrite?.(docId);
        },
        onRefreshWorkspaceKeys: effectiveCallbacks.onRefreshWorkspaceKeys
          ? () => {
              if (this.isBusy()) {
                return;
              }
              effectiveCallbacks.onRefreshWorkspaceKeys?.();
            }
          : undefined,
      });
      wrapper.appendChild(conflictBar);
    }

    if (this.state.error) {
      const canShowRefreshCta =
        this.state.errorRequiresKeyRefresh &&
        effectiveCallbacks.canRefreshWorkspaceKeys?.() === true &&
        typeof effectiveCallbacks.onRefreshWorkspaceKeys === "function";
      if (canShowRefreshCta) {
        const errEl = createEl(
          "div",
          "editor-save-banner editor-save-banner-error editor-save-banner-actionable",
        );
        errEl.setAttribute("role", "alert");
        errEl.setAttribute("data-editor-save-error", "true");
        errEl.appendChild(
          createEl("span", "editor-save-banner-text", this.state.error),
        );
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
        refreshKeysBtn.addEventListener("click", () => {
          if (this.isBusy()) {
            return;
          }
          effectiveCallbacks.onRefreshWorkspaceKeys?.();
        });
        errEl.appendChild(refreshKeysBtn);
        wrapper.appendChild(errEl);
      } else {
        const errEl = createEl(
          "div",
          "editor-save-banner editor-save-banner-error",
          this.state.error,
        );
        errEl.setAttribute("data-editor-save-error", "true");
        wrapper.appendChild(errEl);
      }
    }

    return wrapper;
  }
}

export const defaultEditorSaveControls = new EditorSaveControlsController();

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

export { isStorageConflictError } from "./ipc.ts";

/**
 * Immediately wipes all save/rotation status and conflict banners
 * on close, document switch, lock, logout, tamper-lock, or purge.
 */
export function wipeEditorSaveControlsState(): void {
  defaultEditorSaveControls.wipe();
}

/**
 * Resets save status cleanly when switching to a different active editable document.
 * Does NOT invalidate an in-flight `executeEditorIoClose` for the same document.
 */
export function syncSaveControlsDocument(documentSessionId: string | null): void {
  defaultEditorSaveControls.syncDocument(documentSessionId);
}

/**
 * Returns the latest committed save/rotation summary for the currently active editor document.
 */
export function getLastEditorSaveResponse(): EditorSaveDocumentResponseDto | null {
  return defaultEditorSaveControls.getLastSaveResponse();
}

/**
 * Returns `true` when an atomic save or close IPC call is currently in flight.
 */
export function isEditorSaveBusy(): boolean {
  return defaultEditorSaveControls.isBusy();
}

/**
 * Executes an atomic in-memory save (standard fresh-nonce or key-rotating) via Rust IPC.
 */
export function executeEditorSave(
  documentSessionId: string,
  passphrase: string | undefined,
  rotateKey: boolean,
  callbacks: EditorSaveControlsCallbacks,
): Promise<EditorSaveDocumentResponseDto | null> {
  return defaultEditorSaveControls.executeSave(
    documentSessionId,
    passphrase,
    rotateKey,
    callbacks,
  );
}

/**
 * Closes and zeroizes the active editor session, in-memory I/O pipe, and Rust document session.
 */
export function executeEditorIoClose(
  documentSessionId: string,
  callbacks: EditorSaveControlsCallbacks,
): Promise<EditorIoCloseResponseDto | null> {
  return defaultEditorSaveControls.executeClose(documentSessionId, callbacks);
}

/**
 * Renders the atomic Save, Save & Rotate Key, and Close controls bar for an active
 * editable document viewport.
 */
export function renderEditorSaveControlsBar(
  buffer: EditorBufferDto,
  parentDisabled: boolean,
  callbacks: EditorSaveControlsCallbacks,
): HTMLElement {
  return defaultEditorSaveControls.renderBar(buffer, parentDisabled, callbacks);
}
