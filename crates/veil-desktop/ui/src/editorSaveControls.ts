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
import { formatIpcError, type IpcErrorDto, type OpenDocumentSessionDto } from "./ipc.ts";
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
  passphrase: string;
  expected_session_id?: string;
  close_previous_editor_sessions?: boolean;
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
  passphrase: string;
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
  onRender: () => void;
  onSaved?: (response: EditorSaveDocumentResponseDto) => void;
  onBeforeClose?: (documentSessionId: string) => void;
  onClosed?: (documentSessionId: string, response?: EditorIoCloseResponseDto) => void;
  ipc?: Partial<EditorSaveControlsIpcDeps>;
}

interface SaveControlsState {
  activeDocumentId: string | null;
  closingDocumentId: string | null;
  busy: boolean;
  lastSave: EditorSaveDocumentResponseDto | null;
  notice: string | null;
  conflict: string | null;
  error: string | null;
}

const saveState: SaveControlsState = {
  activeDocumentId: null,
  closingDocumentId: null,
  busy: false,
  lastSave: null,
  notice: null,
  conflict: null,
  error: null,
};

let activePassphraseInput: HTMLInputElement | null = null;
let saveGeneration = 0;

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

export function isStorageConflictError(err: unknown): boolean {
  if (typeof err === "object" && err !== null && "code" in err) {
    const dto = err as Partial<IpcErrorDto>;
    return dto.code === "storage_conflict";
  }
  return false;
}

function scrubPassphraseInput(): void {
  if (activePassphraseInput) {
    activePassphraseInput.value = "";
    activePassphraseInput.disabled = true;
    activePassphraseInput = null;
  }
}

/**
 * Immediately wipes all save/rotation status, conflict banners, and passphrase DOM
 * inputs on close, document switch, lock, logout, tamper-lock, or purge.
 */
export function wipeEditorSaveControlsState(): void {
  saveGeneration += 1;
  scrubPassphraseInput();
  saveState.activeDocumentId = null;
  saveState.closingDocumentId = null;
  saveState.busy = false;
  saveState.lastSave = null;
  saveState.notice = null;
  saveState.conflict = null;
  saveState.error = null;
}

/**
 * Resets save status cleanly when switching to a different active editable document.
 * Does NOT invalidate an in-flight `executeEditorIoClose` for the same document.
 */
export function syncSaveControlsDocument(documentSessionId: string | null): void {
  if (documentSessionId === null) {
    wipeEditorSaveControlsState();
    return;
  }
  if (
    saveState.closingDocumentId !== null &&
    saveState.closingDocumentId === documentSessionId
  ) {
    return;
  }
  if (saveState.activeDocumentId !== documentSessionId) {
    saveGeneration += 1;
    scrubPassphraseInput();
    saveState.activeDocumentId = documentSessionId;
    saveState.closingDocumentId = null;
    saveState.busy = false;
    saveState.lastSave = null;
    saveState.notice = null;
    saveState.conflict = null;
    saveState.error = null;
  }
}

/**
 * Returns the latest committed save/rotation summary for the currently active editor document.
 */
export function getLastEditorSaveResponse(): EditorSaveDocumentResponseDto | null {
  return saveState.lastSave;
}

/**
 * Returns `true` when an atomic save or close IPC call is currently in flight.
 */
export function isEditorSaveBusy(): boolean {
  return saveState.busy;
}

/**
 * Executes an atomic in-memory save (standard fresh-nonce or key-rotating) via Rust IPC.
 */
export async function executeEditorSave(
  documentSessionId: string,
  passphrase: string,
  rotateKey: boolean,
  callbacks: EditorSaveControlsCallbacks,
): Promise<EditorSaveDocumentResponseDto | null> {
  if (saveState.busy) {
    return null;
  }
  syncSaveControlsDocument(documentSessionId);
  const trimmedPassphrase = passphrase;
  if (!trimmedPassphrase) {
    saveState.error =
      "Enter your local device keystore passphrase to authorize re-encryption and save.";
    saveState.conflict = null;
    saveState.notice = null;
    callbacks.onRender();
    return null;
  }

  const ipc: EditorSaveControlsIpcDeps = {
    ...DEFAULT_SAVE_IPC,
    ...callbacks.ipc,
  };
  const generation = saveGeneration;
  saveState.busy = true;
  saveState.error = null;
  saveState.conflict = null;
  saveState.notice = rotateKey
    ? "Re-encrypting in RAM with rotated DEK & fresh CSPRNG nonces…"
    : "Re-encrypting in RAM with fresh CSPRNG nonces & atomic commit…";
  callbacks.onRender();

  try {
    const response = await ipc.editorIoSaveDocument({
      document_session_id: documentSessionId,
      passphrase: trimmedPassphrase,
      expected_session_id: callbacks.expectedSessionId,
      rotate_key: rotateKey,
      close_after_save: false,
    });
    if (
      generation !== saveGeneration ||
      saveState.activeDocumentId !== documentSessionId
    ) {
      return null;
    }
    saveState.lastSave = response;
    saveState.error = null;
    saveState.conflict = null;
    saveState.notice = response.rotated
      ? `Saved & rotated key (key_v${response.previous_key_version} -> key_v${response.key_version}, rev #${response.document_version}, blob ${response.blob_version}).`
      : `Saved atomically with fresh CSPRNG nonces (rev #${response.document_version}, key_v${response.key_version}, blob ${response.blob_version}).`;
    callbacks.onSaved?.(response);
    return response;
  } catch (err) {
    if (
      generation !== saveGeneration ||
      saveState.activeDocumentId !== documentSessionId
    ) {
      return null;
    }
    saveState.notice = null;
    if (isStorageConflictError(err)) {
      saveState.conflict =
        `Conflict detected: remote encrypted blob changed out-of-band (${formatIpcError(err)}). Your local RAM buffer was preserved without corrupting remote ciphertext or writing plaintext to disk.`;
      saveState.error = null;
    } else {
      saveState.conflict = null;
      saveState.error = formatIpcError(err);
    }
    return null;
  } finally {
    if (
      generation === saveGeneration &&
      saveState.activeDocumentId === documentSessionId
    ) {
      saveState.busy = false;
      callbacks.onRender();
    }
  }
}

/**
 * Closes and zeroizes the active editor session, in-memory I/O pipe, and Rust document session.
 */
export async function executeEditorIoClose(
  documentSessionId: string,
  callbacks: EditorSaveControlsCallbacks,
): Promise<EditorIoCloseResponseDto | null> {
  if (saveState.busy) {
    return null;
  }
  const ipc: EditorSaveControlsIpcDeps = {
    ...DEFAULT_SAVE_IPC,
    ...callbacks.ipc,
  };
  // Synchronously scrub editor viewport plaintext & controls BEFORE awaiting Rust IPC.
  callbacks.onBeforeClose?.(documentSessionId);
  wipeEditorSaveControlsState();
  const generation = saveGeneration;
  saveState.busy = true;
  saveState.closingDocumentId = documentSessionId;
  callbacks.onRender();

  try {
    const response = await ipc.editorIoCloseDocument({
      document_session_id: documentSessionId,
      close_document_session: true,
    });
    if (generation !== saveGeneration) {
      return null;
    }
    saveState.closingDocumentId = null;
    saveState.notice = `Closed and zeroized ${response.purged_targets} Rust buffer/pipe target(s).`;
    callbacks.onClosed?.(documentSessionId, response);
    return response;
  } catch (err) {
    if (generation !== saveGeneration) {
      return null;
    }
    saveState.closingDocumentId = null;
    saveState.error = formatIpcError(err);
    callbacks.onClosed?.(documentSessionId, undefined);
    return null;
  } finally {
    if (generation === saveGeneration) {
      saveState.busy = false;
      saveState.closingDocumentId = null;
      callbacks.onRender();
    }
  }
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
  syncSaveControlsDocument(buffer.document_session_id);
  scrubPassphraseInput();

  const disabled = parentDisabled || saveState.busy;
  const wrapper = createEl("div", "editor-save-controls");
  wrapper.setAttribute("data-editor-save-controls", "true");

  const row = createEl("div", "editor-save-row");

  const dirtyPill = createEl(
    "span",
    buffer.dirty
      ? "editor-save-pill editor-save-pill-dirty"
      : "editor-save-pill editor-save-pill-clean",
    buffer.dirty ? "Dirty · Unsaved RAM Edits" : "Clean · Synced to Blind Storage",
  );
  dirtyPill.setAttribute("data-editor-dirty-state", buffer.dirty ? "dirty" : "clean");
  row.appendChild(dirtyPill);

  const passGroup = createEl("label", "editor-save-passphrase-group");
  passGroup.appendChild(
    createEl("span", "editor-save-passphrase-label", "Keystore Passphrase"),
  );
  const passInput = createEl("input", "editor-save-passphrase-input");
  passInput.type = "password";
  passInput.name = "editor_save_passphrase";
  passInput.autocomplete = "off";
  passInput.placeholder = "Required to save/rotate (cleared immediately)";
  passInput.disabled = disabled;
  passInput.setAttribute("aria-label", "Device keystore passphrase for save");
  activePassphraseInput = passInput;
  passGroup.appendChild(passInput);
  row.appendChild(passGroup);

  const actions = createEl("div", "editor-save-actions");

  const saveBtn = createEl("button", "btn btn-primary btn-sm", "Save");
  saveBtn.type = "button";
  saveBtn.disabled = disabled;
  saveBtn.setAttribute("data-editor-action", "save");
  saveBtn.addEventListener("click", () => {
    const pass = passInput.value;
    // Synchronously clear secret passphrase DOM value BEFORE awaiting IPC.
    passInput.value = "";
    void executeEditorSave(buffer.document_session_id, pass, false, callbacks);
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
    const pass = passInput.value;
    // Synchronously clear secret passphrase DOM value BEFORE awaiting IPC.
    passInput.value = "";
    void executeEditorSave(buffer.document_session_id, pass, true, callbacks);
  });
  actions.appendChild(rotateBtn);

  const closeBtn = createEl("button", "btn btn-danger btn-sm", "Close");
  closeBtn.type = "button";
  closeBtn.disabled = disabled;
  closeBtn.setAttribute("data-editor-action", "close");
  closeBtn.addEventListener("click", () => {
    passInput.value = "";
    void executeEditorIoClose(buffer.document_session_id, callbacks);
  });
  actions.appendChild(closeBtn);

  row.appendChild(actions);
  wrapper.appendChild(row);

  if (saveState.lastSave) {
    const ls = saveState.lastSave;
    const status = createEl("div", "editor-save-status mono");
    status.setAttribute("data-editor-save-status", "true");
    status.appendChild(
      createEl(
        "span",
        undefined,
        `rev #${ls.document_version} · key_v${ls.key_version} · version: ${ls.blob_version} · blob: ${ls.opaque_blob_id.slice(0, 18)}… · ${ls.ciphertext_bytes} B`,
      ),
    );
    if (ls.rotated) {
      status.appendChild(
        createEl(
          "span",
          "editor-save-pill editor-save-pill-rotated",
          `Rotated v${ls.previous_key_version}→v${ls.key_version} (${ls.stored_new_envelopes} env)`,
        ),
      );
    }
    if (ls.nonce_refreshed) {
      status.appendChild(
        createEl(
          "span",
          "editor-save-pill editor-save-pill-clean",
          "Fresh CSPRNG Nonce",
        ),
      );
    }
    wrapper.appendChild(status);
  }

  if (saveState.notice) {
    const notice = createEl(
      "div",
      "editor-save-banner editor-save-banner-notice",
      saveState.notice,
    );
    notice.setAttribute("data-editor-save-notice", "true");
    wrapper.appendChild(notice);
  }

  if (saveState.conflict) {
    const conflict = createEl(
      "div",
      "editor-save-banner editor-save-banner-conflict",
      saveState.conflict,
    );
    conflict.setAttribute("data-editor-save-conflict", "true");
    wrapper.appendChild(conflict);
  }

  if (saveState.error) {
    const errEl = createEl(
      "div",
      "editor-save-banner editor-save-banner-error",
      saveState.error,
    );
    errEl.setAttribute("data-editor-save-error", "true");
    wrapper.appendChild(errEl);
  }

  return wrapper;
}
