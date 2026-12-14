/**
 * Quiet Encrypted Local Draft Autosave & Recovery Coordinator (Story #190).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports (`draftRecovery.css` is imported centrally in `main.ts`)
 *   so this module runs directly under Node 22 `--experimental-strip-types --test`.
 * - ZERO `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
 *   `new Function`, `.style.*`, `setAttribute("style", ...)`, `createElement("style")`,
 *   `localStorage`, `sessionStorage`, `indexedDB`, or `Date.now()`.
 * - Pure dual-`setTimeout` scheduler (10s debounce after last edit, 30s max interval
 *   while continuously dirty) with strict pre-flight and post-`await` continuity guards.
 * - Autosave NEVER prompts TOTP or displays blocking error modals on transient failures.
 */

import {
  isDpopDeviceRevokedError,
  isSessionEndedError,
  type DraftEditorKind,
  type OpenDocumentSessionDto,
  type RecoverableDraftSummaryDto,
  type SaveDocumentDraftRequest,
  type SaveDocumentDraftResponseDto,
  type SessionStateDto,
} from "./ipc.ts";

export const DEFAULT_AUTOSAVE_DEBOUNCE_MS = 10_000;
export const DEFAULT_AUTOSAVE_MAX_INTERVAL_MS = 30_000;

export const DRAFT_CONFLICT_WARNING_TEXT =
  "A newer saved version exists. Restoring your draft will replace what's shown here until you save.";

export type DraftAutosaveStatus = "idle" | "saving" | "saved" | "paused";

export interface DraftAutosaveStatusSnapshot {
  status: DraftAutosaveStatus;
  updatedAt?: string;
  hasLocalDraft: boolean;
}

export interface AutosaveDocumentContext {
  documentSessionId: string;
  workspaceId: string;
  resourceId: string;
  editorKind: DraftEditorKind;
  isEditable: () => boolean;
  isDirty: () => boolean;
  isBusy: () => boolean;
  /** Strictly provided for Markdown Wiki editors only; omitted for Basic & RichOffice. */
  getMarkdownContent?: () => string;
}

export interface DraftAutosaveManagerDeps {
  saveDocumentDraft: (
    request: SaveDocumentDraftRequest,
  ) => Promise<SaveDocumentDraftResponseDto>;
  getSession: () => SessionStateDto | null;
  isDisplayProtectionBlocked: () => boolean;
  isTabOpen: (documentSessionId: string) => boolean;
  onStatusChanged: (
    documentSessionId: string,
    snapshot: DraftAutosaveStatusSnapshot,
  ) => void;
  onSessionEnded: () => void;
  debounceMs?: number;
  maxIntervalMs?: number;
  setTimeoutFn?: typeof setTimeout;
  clearTimeoutFn?: typeof clearTimeout;
}

interface TrackedAutosaveEntry {
  ctx: AutosaveDocumentContext;
  debounceTimer: ReturnType<typeof setTimeout> | null;
  maxTimer: ReturnType<typeof setTimeout> | null;
  inFlight: boolean;
  pendingRetryAfterInFlight: boolean;
  conflictPaused: boolean;
  generation: number;
  status: DraftAutosaveStatus;
  updatedAt?: string;
  hasLocalDraft: boolean;
}

export function formatDraftAutosaveStatusLabel(
  status: DraftAutosaveStatus,
): string {
  switch (status) {
    case "saving":
      return "Saving draft…";
    case "saved":
      return "Draft saved locally";
    case "paused":
      return "Draft autosave paused";
    case "idle":
      return "";
  }
}

export function formatDraftSavedTime(isoTimestamp: string): string {
  const parsed = new Date(isoTimestamp);
  if (Number.isNaN(parsed.getTime())) {
    return "recently";
  }
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    }).format(parsed);
  } catch {
    return isoTimestamp;
  }
}

export function detectDraftLiveVersionConflict(
  draft: Pick<
    RecoverableDraftSummaryDto,
    "metadata_locked" | "base_blob_id" | "base_blob_version" | "base_key_version"
  >,
  liveDoc: Pick<
    OpenDocumentSessionDto,
    "opaque_blob_id" | "document_version" | "key_version"
  >,
): boolean {
  if (draft.metadata_locked) {
    return false;
  }
  if (
    draft.base_blob_id !== undefined &&
    draft.base_blob_id !== liveDoc.opaque_blob_id
  ) {
    return true;
  }
  if (
    draft.base_blob_version !== undefined &&
    draft.base_blob_version !== liveDoc.document_version
  ) {
    return true;
  }
  if (
    draft.base_key_version !== undefined &&
    draft.base_key_version !== liveDoc.key_version
  ) {
    return true;
  }
  return false;
}

export class DraftAutosaveManager {
  private readonly deps: DraftAutosaveManagerDeps;
  private readonly debounceMs: number;
  private readonly maxIntervalMs: number;
  private readonly scheduleTimeout: typeof setTimeout;
  private readonly cancelTimeout: typeof clearTimeout;
  private readonly entries = new Map<string, TrackedAutosaveEntry>();
  private teardownGeneration = 0;

  constructor(deps: DraftAutosaveManagerDeps) {
    this.deps = deps;
    this.debounceMs = deps.debounceMs ?? DEFAULT_AUTOSAVE_DEBOUNCE_MS;
    this.maxIntervalMs = deps.maxIntervalMs ?? DEFAULT_AUTOSAVE_MAX_INTERVAL_MS;
    this.scheduleTimeout =
      deps.setTimeoutFn ?? ((fn, ms) => setTimeout(fn, ms));
    this.cancelTimeout = deps.clearTimeoutFn ?? ((id) => clearTimeout(id));
  }

  public registerDocument(
    ctx: AutosaveDocumentContext,
    options?: { initialHasLocalDraft?: boolean },
  ): void {
    const existing = this.entries.get(ctx.documentSessionId);
    if (existing) {
      this.clearEntryTimers(existing);
      existing.ctx = ctx;
      existing.generation += 1;
      if (options?.initialHasLocalDraft !== undefined) {
        existing.hasLocalDraft = options.initialHasLocalDraft;
      }
      return;
    }
    this.entries.set(ctx.documentSessionId, {
      ctx,
      debounceTimer: null,
      maxTimer: null,
      inFlight: false,
      pendingRetryAfterInFlight: false,
      conflictPaused: false,
      generation: 0,
      status: "idle",
      updatedAt: undefined,
      hasLocalDraft: Boolean(options?.initialHasLocalDraft),
    });
  }

  public unregisterDocument(documentSessionId: string): void {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return;
    }
    entry.generation += 1;
    this.clearEntryTimers(entry);
    entry.pendingRetryAfterInFlight = false;
    entry.conflictPaused = false;
    this.entries.delete(documentSessionId);
    this.deps.onStatusChanged(documentSessionId, {
      status: "idle",
      hasLocalDraft: false,
    });
  }

  public rekeyDocument(
    oldDocumentSessionId: string,
    newCtx: AutosaveDocumentContext,
    options?: { preserveHasLocalDraft?: boolean },
  ): void {
    const prev = this.entries.get(oldDocumentSessionId);
    const hadDraft = prev?.hasLocalDraft ?? false;
    if (prev) {
      prev.generation += 1;
      this.clearEntryTimers(prev);
      prev.pendingRetryAfterInFlight = false;
      prev.conflictPaused = false;
      this.entries.delete(oldDocumentSessionId);
    }
    this.registerDocument(newCtx, {
      initialHasLocalDraft:
        options?.preserveHasLocalDraft === false ? false : hadDraft,
    });
  }

  /**
   * Pauses or resumes draft autosave for a document while conflict resolution is
   * active or in-flight. Leaves `hasLocalDraft` intact for crash recovery while
   * paused, and quietly re-arms when unpaused if the document is still dirty.
   */
  public setConflictPaused(documentSessionId: string, paused: boolean): void {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return;
    }
    if (paused) {
      entry.conflictPaused = true;
      entry.generation += 1;
      this.clearEntryTimers(entry);
      entry.pendingRetryAfterInFlight = false;
      if (entry.status === "saving") {
        entry.status = entry.hasLocalDraft ? "saved" : "idle";
        this.emitStatus(documentSessionId, entry);
      }
      return;
    }
    const wasPaused = entry.conflictPaused;
    entry.conflictPaused = false;
    if (wasPaused && entry.ctx.isDirty()) {
      this.notifyContentEdited(documentSessionId);
    }
  }

  public isConflictPaused(documentSessionId: string): boolean {
    return this.entries.get(documentSessionId)?.conflictPaused ?? false;
  }

  public setHasLocalDraft(
    documentSessionId: string,
    hasLocalDraft: boolean,
  ): void {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return;
    }
    entry.hasLocalDraft = hasLocalDraft;
    if (!hasLocalDraft && entry.status === "saved") {
      entry.status = "idle";
      entry.updatedAt = undefined;
      this.emitStatus(documentSessionId, entry);
    }
  }

  public hasLocalDraft(documentSessionId: string): boolean {
    return this.entries.get(documentSessionId)?.hasLocalDraft ?? false;
  }

  public getStatus(
    documentSessionId: string,
  ): DraftAutosaveStatusSnapshot | null {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return null;
    }
    return {
      status: entry.status,
      updatedAt: entry.updatedAt,
      hasLocalDraft: entry.hasLocalDraft,
    };
  }

  public getPendingTimerCount(): number {
    let count = 0;
    for (const entry of this.entries.values()) {
      if (entry.debounceTimer !== null) {
        count += 1;
      }
      if (entry.maxTimer !== null) {
        count += 1;
      }
    }
    return count;
  }

  /**
   * Called on EVERY content edit in Basic, Rich Office, or Markdown Wiki editors.
   * Resets the 10s quiet debounce timer while preserving any active 30s max-interval timer.
   */
  public notifyContentEdited(documentSessionId: string): void {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return;
    }
    if (entry.conflictPaused) {
      return;
    }
    if (!entry.ctx.isEditable() || !this.deps.isTabOpen(documentSessionId)) {
      return;
    }
    if (this.deps.isDisplayProtectionBlocked()) {
      return;
    }
    const session = this.deps.getSession();
    if (
      !session ||
      session.status !== "authenticated" ||
      !session.session_id ||
      session.vault_unlocked !== true
    ) {
      return;
    }

    this.armDebounceTimer(documentSessionId, entry);

    if (entry.maxTimer === null) {
      const scheduledGen = entry.generation;
      const scheduledGlobalGen = this.teardownGeneration;
      entry.maxTimer = this.scheduleTimeout(() => {
        entry.maxTimer = null;
        if (
          scheduledGlobalGen !== this.teardownGeneration ||
          this.entries.get(documentSessionId) !== entry ||
          entry.generation !== scheduledGen
        ) {
          return;
        }
        void this.flushDocumentNow(documentSessionId);
      }, this.maxIntervalMs);
    }
  }

  private armDebounceTimer(
    documentSessionId: string,
    entry: TrackedAutosaveEntry,
  ): void {
    if (entry.debounceTimer !== null) {
      this.cancelTimeout(entry.debounceTimer);
      entry.debounceTimer = null;
    }
    const scheduledGen = entry.generation;
    const scheduledGlobalGen = this.teardownGeneration;
    entry.debounceTimer = this.scheduleTimeout(() => {
      entry.debounceTimer = null;
      if (
        scheduledGlobalGen !== this.teardownGeneration ||
        this.entries.get(documentSessionId) !== entry ||
        entry.generation !== scheduledGen
      ) {
        return;
      }
      void this.flushDocumentNow(documentSessionId);
    }, this.debounceMs);
  }

  /**
   * Cancels pending timers and resets status indicators for one document (e.g. after Full Save).
   */
  public markCleanAndClear(
    documentSessionId: string,
    options?: { clearLocalDraftFlag?: boolean },
  ): void {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return;
    }
    entry.generation += 1;
    this.clearEntryTimers(entry);
    entry.pendingRetryAfterInFlight = false;
    entry.conflictPaused = false;
    entry.status = "idle";
    entry.updatedAt = undefined;
    if (options?.clearLocalDraftFlag) {
      entry.hasLocalDraft = false;
    }
    this.emitStatus(documentSessionId, entry);
  }

  /**
   * Cancels all pending autosave timers and clears all status indicators across every open tab.
   * Called on lock, logout, session purge, workspace switch, and display-protection block.
   */
  public cancelAll(_reason?: string): void {
    this.teardownGeneration += 1;
    const snapshotIds = Array.from(this.entries.keys());
    for (const entry of this.entries.values()) {
      entry.generation += 1;
      this.clearEntryTimers(entry);
      entry.pendingRetryAfterInFlight = false;
      entry.conflictPaused = false;
      entry.status = "idle";
      entry.updatedAt = undefined;
      entry.hasLocalDraft = false;
    }
    this.entries.clear();
    for (const docId of snapshotIds) {
      this.deps.onStatusChanged(docId, {
        status: "idle",
        hasLocalDraft: false,
      });
    }
  }

  public async flushDocumentNow(documentSessionId: string): Promise<boolean> {
    const entry = this.entries.get(documentSessionId);
    if (!entry) {
      return false;
    }
    this.clearEntryTimers(entry);

    if (entry.conflictPaused) {
      return false;
    }

    if (entry.inFlight) {
      entry.pendingRetryAfterInFlight = true;
      return false;
    }

    // Strict pre-flight gate: ALL 7 preconditions must hold.
    if (!this.deps.isTabOpen(documentSessionId)) {
      return false;
    }
    if (!entry.ctx.isDirty()) {
      return false;
    }
    if (!entry.ctx.isEditable()) {
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked()) {
      return false;
    }
    const session = this.deps.getSession();
    if (
      !session ||
      session.status !== "authenticated" ||
      !session.session_id ||
      session.vault_unlocked !== true
    ) {
      return false;
    }
    if (entry.ctx.isBusy()) {
      // Reschedule a quiet debounce retry so dirty edits are not abandoned if a
      // Full Save or restore fails/is cancelled or overlaps an edit window.
      this.armDebounceTimer(documentSessionId, entry);
      return false;
    }

    const expectedSessionId = session.session_id;
    const docGen = entry.generation;
    const globalGen = this.teardownGeneration;

    entry.inFlight = true;
    entry.pendingRetryAfterInFlight = false;
    entry.status = "saving";
    this.emitStatus(documentSessionId, entry);

    const request: SaveDocumentDraftRequest = {
      document_session_id: documentSessionId,
      expected_session_id: expectedSessionId,
      editor_kind: entry.ctx.editorKind,
      ...(entry.ctx.editorKind === "MarkdownWiki" &&
      entry.ctx.getMarkdownContent
        ? { markdown_content: entry.ctx.getMarkdownContent() }
        : {}),
    };

    try {
      const response = await this.deps.saveDocumentDraft(request);
      if (
        !this.isPostAwaitContinuityValid(
          documentSessionId,
          entry,
          docGen,
          globalGen,
          expectedSessionId,
        )
      ) {
        return false;
      }
      if (
        response.saved ||
        (response.skipped_unchanged && response.ciphertext_bytes > 0)
      ) {
        entry.hasLocalDraft = true;
        entry.updatedAt = response.updated_at;
        entry.status = "saved";
      } else {
        entry.status = "idle";
      }
      this.emitStatus(documentSessionId, entry);
      return true;
    } catch (err) {
      if (
        globalGen !== this.teardownGeneration ||
        this.entries.get(documentSessionId) !== entry ||
        entry.generation !== docGen
      ) {
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.cancelAll(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        this.deps.onSessionEnded();
        return false;
      }
      if (
        !this.isPostAwaitContinuityValid(
          documentSessionId,
          entry,
          docGen,
          globalGen,
          expectedSessionId,
        )
      ) {
        return false;
      }
      // Quiet non-intrusive failure: NEVER prompt TOTP or show a blocking modal.
      entry.status = "paused";
      this.emitStatus(documentSessionId, entry);
      return false;
    } finally {
      entry.inFlight = false;
      const shouldRetry =
        entry.pendingRetryAfterInFlight &&
        this.isCurrentRetryEligible(
          documentSessionId,
          entry,
          globalGen,
          expectedSessionId,
        );
      entry.pendingRetryAfterInFlight = false;
      if (shouldRetry) {
        this.notifyContentEdited(documentSessionId);
      }
    }
  }

  private isCurrentRetryEligible(
    documentSessionId: string,
    entry: TrackedAutosaveEntry,
    globalGen: number,
    expectedSessionId: string,
  ): boolean {
    if (
      globalGen !== this.teardownGeneration ||
      this.entries.get(documentSessionId) !== entry ||
      entry.conflictPaused
    ) {
      return false;
    }
    if (!this.deps.isTabOpen(documentSessionId)) {
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked()) {
      return false;
    }
    if (!entry.ctx.isDirty() || !entry.ctx.isEditable()) {
      return false;
    }
    const current = this.deps.getSession();
    return (
      current?.status === "authenticated" &&
      current.session_id === expectedSessionId &&
      current.vault_unlocked === true
    );
  }

  private isPostAwaitContinuityValid(
    documentSessionId: string,
    entry: TrackedAutosaveEntry,
    docGen: number,
    globalGen: number,
    expectedSessionId: string,
  ): boolean {
    if (
      globalGen !== this.teardownGeneration ||
      this.entries.get(documentSessionId) !== entry ||
      entry.generation !== docGen
    ) {
      return false;
    }
    if (!this.deps.isTabOpen(documentSessionId)) {
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked()) {
      return false;
    }
    const current = this.deps.getSession();
    return (
      current?.status === "authenticated" &&
      current.session_id === expectedSessionId &&
      current.vault_unlocked === true
    );
  }

  private clearEntryTimers(entry: TrackedAutosaveEntry): void {
    if (entry.debounceTimer !== null) {
      this.cancelTimeout(entry.debounceTimer);
      entry.debounceTimer = null;
    }
    if (entry.maxTimer !== null) {
      this.cancelTimeout(entry.maxTimer);
      entry.maxTimer = null;
    }
  }

  private emitStatus(
    documentSessionId: string,
    entry: TrackedAutosaveEntry,
  ): void {
    this.deps.onStatusChanged(documentSessionId, {
      status: entry.status,
      updatedAt: entry.updatedAt,
      hasLocalDraft: entry.hasLocalDraft,
    });
  }
}

// ---------------------------------------------------------------------------
// CSP-Safe Accessibility & Recovery Banner / Conflict Modal Helpers
// ---------------------------------------------------------------------------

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

function isFocusableElement(node: HTMLElement): boolean {
  if ("disabled" in node && (node as HTMLButtonElement).disabled) {
    return false;
  }
  const tag = node.tagName.toUpperCase();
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
    return Number.isFinite(parsed) && parsed >= 0;
  }
  return typeof node.tabIndex === "number" && node.tabIndex >= 0;
}

export function collectDialogFocusableElements(
  root: HTMLElement,
): HTMLElement[] {
  const result: HTMLElement[] = [];
  const walk = (parent: HTMLElement): void => {
    const children = parent.children;
    if (!children) {
      return;
    }
    for (let i = 0; i < children.length; i += 1) {
      const child = children[i] as HTMLElement | undefined;
      if (!child) {
        continue;
      }
      if (isFocusableElement(child)) {
        result.push(child);
      }
      walk(child);
    }
  };
  walk(root);
  return result;
}

export function attachDialogFocusTrap(
  dialog: HTMLElement,
  options: {
    isBusy: () => boolean;
    onEscape: () => void;
  },
): void {
  dialog.tabIndex = -1;
  dialog.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      event.preventDefault();
      if (!options.isBusy()) {
        options.onEscape();
      }
      return;
    }
    if (event.key !== "Tab") {
      return;
    }
    const focusable = collectDialogFocusableElements(dialog);
    if (focusable.length === 0) {
      event.preventDefault();
      if (typeof dialog.focus === "function") {
        dialog.focus();
      }
      return;
    }
    const first = focusable[0]!;
    const last = focusable[focusable.length - 1]!;
    const active =
      typeof document !== "undefined"
        ? (document.activeElement as HTMLElement | null)
        : null;
    const activeIndex = active ? focusable.indexOf(active) : -1;
    if (event.shiftKey) {
      if (activeIndex <= 0) {
        event.preventDefault();
        last.focus();
      }
      return;
    }
    if (activeIndex === -1 || activeIndex >= focusable.length - 1) {
      event.preventDefault();
      first.focus();
    }
  });
}

export interface DocumentRecoveryBannerOptions {
  mode: "available" | "post_restore_conflict";
  draftSavedAt: string;
  liveVersionChanged: boolean;
  busy?: boolean;
  error?: string | null;
  onRestore?: () => void;
  onDiscard?: () => void;
  onDismiss?: () => void;
}

export function renderDocumentRecoveryBanner(
  options: DocumentRecoveryBannerOptions,
): HTMLElement {
  const isConflict =
    options.mode === "post_restore_conflict" || options.liveVersionChanged;
  const banner = createEl(
    "div",
    isConflict
      ? "draft-recovery-banner draft-recovery-banner-conflict"
      : "draft-recovery-banner",
  );
  banner.setAttribute("role", isConflict ? "alert" : "status");
  banner.setAttribute("aria-label", "Local draft recovery");
  banner.setAttribute("data-draft-recovery-banner", options.mode);

  const content = createEl("div", "draft-recovery-content");

  if (options.mode === "post_restore_conflict") {
    content.appendChild(
      createEl(
        "p",
        "draft-recovery-title",
        "Draft restored — newer saved version detected",
      ),
    );
    const conflictNote = createEl(
      "p",
      "draft-recovery-conflict-note",
      DRAFT_CONFLICT_WARNING_TEXT,
    );
    conflictNote.setAttribute("data-draft-conflict-warning", "true");
    content.appendChild(conflictNote);
    banner.appendChild(content);

    const actions = createEl("div", "draft-recovery-actions");
    const dismissBtn = createEl("button", "btn btn-ghost btn-sm", "Dismiss");
    dismissBtn.type = "button";
    dismissBtn.setAttribute("data-draft-action", "dismiss");
    dismissBtn.setAttribute("aria-label", "Dismiss draft conflict notice");
    dismissBtn.addEventListener("click", () => {
      options.onDismiss?.();
    });
    actions.appendChild(dismissBtn);
    banner.appendChild(actions);
    banner.addEventListener("keydown", (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        options.onDismiss?.();
      }
    });
    return banner;
  }

  const savedTimeText = formatDraftSavedTime(options.draftSavedAt);
  content.appendChild(
    createEl(
      "p",
      "draft-recovery-title",
      `Unsaved local draft available (saved ${savedTimeText})`,
    ),
  );
  content.appendChild(
    createEl(
      "p",
      "draft-recovery-detail",
      "Restore your local draft to continue where you left off, or discard it to keep the latest saved document.",
    ),
  );

  if (options.liveVersionChanged) {
    const conflictNote = createEl(
      "p",
      "draft-recovery-conflict-note",
      DRAFT_CONFLICT_WARNING_TEXT,
    );
    conflictNote.setAttribute("role", "alert");
    conflictNote.setAttribute("data-draft-conflict-warning", "true");
    content.appendChild(conflictNote);
  }

  if (options.error) {
    const errorEl = createEl("p", "draft-recovery-error", options.error);
    errorEl.setAttribute("role", "alert");
    errorEl.setAttribute("data-draft-recovery-error", "true");
    content.appendChild(errorEl);
  }

  banner.appendChild(content);

  const actions = createEl("div", "draft-recovery-actions");
  const disabled = Boolean(options.busy);

  const restoreBtn = createEl(
    "button",
    "btn btn-primary btn-sm",
    disabled ? "Restoring…" : "Restore Draft",
  );
  restoreBtn.type = "button";
  restoreBtn.disabled = disabled;
  restoreBtn.setAttribute("data-draft-action", "restore");
  restoreBtn.addEventListener("click", () => {
    if (!disabled) {
      options.onRestore?.();
    }
  });
  actions.appendChild(restoreBtn);

  const discardBtn = createEl(
    "button",
    "btn btn-ghost btn-sm",
    "Discard Draft",
  );
  discardBtn.type = "button";
  discardBtn.disabled = disabled;
  discardBtn.setAttribute("data-draft-action", "discard");
  discardBtn.addEventListener("click", () => {
    if (!disabled) {
      options.onDiscard?.();
    }
  });
  actions.appendChild(discardBtn);

  banner.appendChild(actions);
  banner.addEventListener("keydown", (event: KeyboardEvent) => {
    if (event.key === "Escape" && !disabled) {
      event.preventDefault();
      options.onDismiss?.();
    }
  });

  return banner;
}

export interface DraftConflictModalState {
  documentSessionId?: string;
  filename: string;
  draftSavedAt: string;
  busy: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export class DraftConflictConfirmModalController {
  private activeState: DraftConflictModalState | null = null;
  private previouslyFocusedElement: HTMLElement | null = null;
  private modalGeneration = 0;
  private readonly onStateChanged: () => void;

  constructor(onStateChanged: () => void) {
    this.onStateChanged = onStateChanged;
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

  public open(config: Omit<DraftConflictModalState, "busy">): number {
    const wasClosed = this.activeState === null;
    this.modalGeneration += 1;
    if (wasClosed) {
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
    };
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

  public cancel(restoreFocus = true): void {
    const state = this.activeState;
    if (!state || state.busy) {
      return;
    }
    const cancelCb = state.onCancel;
    this.close(restoreFocus);
    cancelCb();
  }

  public close(restoreFocus = true): void {
    if (!this.activeState) {
      return;
    }
    this.modalGeneration += 1;
    this.activeState = null;
    const prev = this.previouslyFocusedElement;
    this.previouslyFocusedElement = null;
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
    const backdrop = createEl(
      "div",
      "hub-modal-backdrop draft-conflict-modal-backdrop",
    );
    backdrop.setAttribute("data-draft-conflict-modal", "true");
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

    const dialog = createEl("div", "hub-modal draft-conflict-modal");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "veil-draft-conflict-title");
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
      "Newer saved version available",
    );
    title.id = "veil-draft-conflict-title";
    head.appendChild(title);
    dialog.appendChild(head);

    const body = createEl("div", "hub-modal-body draft-conflict-modal-body");
    body.appendChild(
      createEl(
        "p",
        "draft-conflict-modal-lead",
        `Restore local draft for ‘${state.filename}’ (saved ${formatDraftSavedTime(state.draftSavedAt)})?`,
      ),
    );
    const warning = createEl(
      "p",
      "draft-recovery-conflict-note",
      DRAFT_CONFLICT_WARNING_TEXT,
    );
    warning.setAttribute("role", "alert");
    warning.setAttribute("data-draft-conflict-warning", "true");
    body.appendChild(warning);

    const actions = createEl("div", "draft-conflict-modal-actions");
    const cancelBtn = createEl("button", "btn btn-secondary", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.disabled = state.busy;
    cancelBtn.setAttribute("data-draft-conflict-action", "cancel");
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
      "btn btn-primary",
      state.busy ? "Restoring…" : "Restore Draft",
    );
    confirmBtn.type = "button";
    confirmBtn.disabled = state.busy;
    confirmBtn.setAttribute("data-draft-conflict-action", "confirm");
    confirmBtn.addEventListener("click", () => {
      if (
        this.modalGeneration !== generation ||
        this.isBusy() ||
        this.activeState !== state
      ) {
        return;
      }
      state.onConfirm();
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(confirmBtn);
    body.appendChild(actions);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);

    queueMicrotask(() => {
      if (
        this.modalGeneration === generation &&
        this.activeState === state &&
        !confirmBtn.disabled &&
        typeof confirmBtn.focus === "function"
      ) {
        confirmBtn.focus();
      }
    });

    return backdrop;
  }
}
