import {
  appStatus,
  closeDocumentSession,
  formatIpcError,
  lockSession,
  login,
  logout,
  onSessionLocked,
  onSessionPurged,
  openDocumentSession,
  sessionState,
  verifyTotp,
  type AppStatusDto,
  type OpenDocumentSessionDto,
  type SessionStateDto,
} from "./ipc";
import "./editorSaveControls.css";
import "./editorViewport.css";
import "./viewerPanel.css";
import "./watermarkOverlay.css";
import { isEditableDocumentFilename } from "./editorIpc";
import { editorIoCloseDocument } from "./editorSaveControls";
import {
  destroyEditorViewportWatermark,
  getActiveEditorDocumentId,
  getBlockedEditorDocumentId,
  getPendingEditorDocumentId,
  lockEditorViewportFailClosed,
  mountEditorViewportWatermark,
  openEditableDocumentViaMemoryPipe,
  openInEmbeddedEditor,
  renderEditorViewportCard,
  syncEditorWatermarkError,
  syncEditorWatermarkSpec,
  wipeEditorViewportForPurge,
} from "./editorViewport";
import { isSupportedViewOnlyDocument } from "./viewerIpc";
import { SecureViewerController } from "./viewerPanel";
import { getDocumentWatermarkSpec, type WatermarkSpecDto } from "./watermarkIpc";
import {
  attachFailClosedGuard,
  attachWatermarkOverlay,
  type WatermarkController,
} from "./watermarkOverlay";
import {
  stopWorkspaceSyncWatch,
  WorkspaceBrowserController,
  type EffectivePermission,
} from "./workspaceBrowser";

interface UiState {
  status: AppStatusDto | null;
  session: SessionStateDto | null;
  notice: string | null;
  error: string | null;
  busy: boolean;
}

const state: UiState = {
  status: null,
  session: null,
  notice: null,
  error: null,
  busy: false,
};

let activePasswordInput: HTMLInputElement | null = null;
let activeTotpInput: HTMLInputElement | null = null;

const viewerController = new SecureViewerController({
  onStatusNotice: (message) => {
    setBanner(message, null);
    render();
  },
  onError: (message) => {
    setBanner(null, message);
    render();
  },
  onDocumentClosed: () => {
    destroyViewerWatermark(false);
    void refreshSnapshot();
  },
  onViewportOpen: (documentSessionId) => {
    mountViewerWatermarkForDocument(documentSessionId);
  },
  onViewportPurged: () => {
    destroyViewerWatermark(false);
  },
});

const workspaceBrowser = new WorkspaceBrowserController({
  getSession: () => state.session,
  isBusy: () => state.busy,
  runAction,
  setBanner,
  refreshSnapshot,
  onWorkspacePurge: handleWorkspacePurge,
  onOpenDocument: handleOpenDocument,
  onCloseDocument: handleCloseDocument,
  requestRender: render,
});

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

function clearAuthSecretInputs(): void {
  if (activePasswordInput) {
    activePasswordInput.value = "";
  }
  if (activeTotpInput) {
    activeTotpInput.value = "";
  }
}

function setBanner(notice: string | null, error: string | null): void {
  state.notice = notice;
  state.error = error;
}

interface MountedWatermarkEntry {
  controller: WatermarkController;
  persistFailClosedOnRerender: boolean;
}

interface MountedViewerWatermarkEntry extends MountedWatermarkEntry {
  docId: string;
}

type PendingWatermarkMount =
  | {
      kind: "overlay";
      docId: string;
      viewport: HTMLElement;
      spec: WatermarkSpecDto;
      initialFailClosedReason?: string;
    }
  | {
      kind: "fail_closed_guard";
      docId: string;
      viewport: HTMLElement;
      reason: string;
      title?: string;
      persistFailClosedOnRerender: boolean;
    };

const watermarkControllers = new Map<string, MountedWatermarkEntry>();
let viewerWatermark: MountedViewerWatermarkEntry | null = null;
const watermarkSpecs = new Map<string, WatermarkSpecDto>();
const watermarkErrors = new Map<string, string>();
const watermarkPending = new Set<string>();
const watermarkTamperLocked = new Set<string>();
const watermarkTamperLockedReasons = new Map<string, string>();
const watermarkRequestSeq = new Map<string, number>();
let watermarkLifecycleEpoch = 0;
let isRendering = false;

function nextWatermarkRequestSeq(documentSessionId: string): number {
  const next = (watermarkRequestSeq.get(documentSessionId) ?? 0) + 1;
  watermarkRequestSeq.set(documentSessionId, next);
  return next;
}

function recordRuntimeFailClosed(docId: string, reason: string): void {
  const wasAlreadyLocked = watermarkTamperLocked.has(docId);
  watermarkTamperLocked.add(docId);
  if (reason) {
    watermarkTamperLockedReasons.set(docId, reason);
  }
  lockEditorViewportFailClosed(docId, reason);
  if (!wasAlreadyLocked && !isRendering) {
    queueMicrotask(() => {
      if (
        watermarkTamperLocked.has(docId) &&
        state.session?.status === "authenticated" &&
        state.session.open_document_sessions.some(
          (d) => d.document_session_id === docId,
        )
      ) {
        render();
      }
    });
  }
}

function destroyViewerWatermark(clearMetadata: boolean): void {
  if (!viewerWatermark) {
    return;
  }
  const entry = viewerWatermark;
  viewerWatermark = null;
  if (
    !clearMetadata &&
    entry.persistFailClosedOnRerender &&
    entry.controller.isFailClosed()
  ) {
    watermarkTamperLocked.add(entry.docId);
    const reason = entry.controller.getFailClosedReason();
    if (reason) {
      watermarkTamperLockedReasons.set(entry.docId, reason);
    }
  }
  entry.controller.destroy();
}

function mountViewerWatermarkForDocument(docId: string): void {
  destroyViewerWatermark(false);
  if (state.session?.status !== "authenticated") {
    return;
  }
  const hostEl = viewerController.getWatermarkHostElement();
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "Document session is no longer active. View-only viewport blocked fail-closed.",
    );
    viewerWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
    return;
  }

  const spec = watermarkSpecs.get(docId);
  const wmError = watermarkErrors.get(docId);
  const isTamperLocked = watermarkTamperLocked.has(docId);

  if (isTamperLocked) {
    const reason =
      watermarkTamperLockedReasons.get(docId) ??
      "Watermark integrity violation or claim expiration locked this viewport fail-closed. Close and reopen the document to re-verify access.";
    const controller = spec
      ? attachWatermarkOverlay(hostEl, spec, {
          initialFailClosedReason: reason,
        })
      : attachFailClosedGuard(hostEl, reason);
    viewerWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    };
    return;
  }

  if (spec) {
    const controller = attachWatermarkOverlay(hostEl, spec, {
      onFailClosed: (reason) => recordRuntimeFailClosed(docId, reason),
    });
    viewerWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    };
    if (controller.isFailClosed()) {
      watermarkTamperLocked.add(docId);
      const reason = controller.getFailClosedReason();
      if (reason) {
        watermarkTamperLockedReasons.set(docId, reason);
      }
    }
    return;
  }

  if (doc.watermark_required) {
    const title = wmError
      ? "Document Viewport Blocked — Required Watermark Verification Failed"
      : "Verifying Server Watermark Specification…";
    const reason =
      wmError ??
      "Policy mandates a server-verified watermark before this view-only document can be displayed.";
    const controller = attachFailClosedGuard(hostEl, reason, title);
    viewerWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
  }
}

function destroyAllWatermarks(clearMetadata: boolean): void {
  destroyViewerWatermark(clearMetadata);
  destroyEditorViewportWatermark(clearMetadata);
  if (!clearMetadata) {
    for (const [docId, entry] of watermarkControllers.entries()) {
      if (entry.persistFailClosedOnRerender && entry.controller.isFailClosed()) {
        watermarkTamperLocked.add(docId);
        const reason = entry.controller.getFailClosedReason();
        if (reason) {
          watermarkTamperLockedReasons.set(docId, reason);
        }
      }
    }
  }
  for (const entry of watermarkControllers.values()) {
    entry.controller.destroy();
  }
  watermarkControllers.clear();
  if (clearMetadata) {
    watermarkLifecycleEpoch += 1;
    watermarkRequestSeq.clear();
    watermarkSpecs.clear();
    watermarkErrors.clear();
    watermarkPending.clear();
    watermarkTamperLocked.clear();
    watermarkTamperLockedReasons.clear();
  }
}

function destroyWatermarkForDocument(documentSessionId: string): void {
  nextWatermarkRequestSeq(documentSessionId);
  if (viewerWatermark?.docId === documentSessionId) {
    destroyViewerWatermark(true);
  }
  if (
    getActiveEditorDocumentId() === documentSessionId ||
    getPendingEditorDocumentId() === documentSessionId ||
    getBlockedEditorDocumentId() === documentSessionId
  ) {
    wipeEditorViewportForPurge("document_closed");
  }
  const entry = watermarkControllers.get(documentSessionId);
  if (entry) {
    entry.controller.destroy();
    watermarkControllers.delete(documentSessionId);
  }
  watermarkSpecs.delete(documentSessionId);
  watermarkErrors.delete(documentSessionId);
  watermarkPending.delete(documentSessionId);
  watermarkTamperLocked.delete(documentSessionId);
  watermarkTamperLockedReasons.delete(documentSessionId);
}

function clearLocalActiveSessionState(
  nextStatus: "locked" | "unauthenticated",
): void {
  destroyAllWatermarks(true);
  if (state.session) {
    state.session = {
      ...state.session,
      status: nextStatus,
      open_document_sessions: [],
    };
  }
}

async function handleWorkspacePurge(
  reason: string,
  preserveWorkspaceId?: string,
): Promise<void> {
  if (preserveWorkspaceId === undefined) {
    destroyAllWatermarks(true);
    wipeEditorViewportForPurge(reason);
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: [],
      };
    }
    const viewerPurgePromise = viewerController.purgeLocalOnly(reason);
    render();
    await viewerPurgePromise;
    return;
  }

  const currentDocs = state.session?.open_document_sessions ?? [];
  const preservedDocIds = new Set(
    currentDocs
      .filter((doc) => doc.workspace_id === preserveWorkspaceId)
      .map((doc) => doc.document_session_id),
  );

  if (state.session) {
    state.session = {
      ...state.session,
      open_document_sessions: currentDocs.filter(
        (doc) => doc.workspace_id === preserveWorkspaceId,
      ),
    };
  }

  const trackedIds = new Set<string>([
    ...watermarkSpecs.keys(),
    ...watermarkErrors.keys(),
    ...watermarkTamperLocked.keys(),
    ...watermarkTamperLockedReasons.keys(),
    ...watermarkControllers.keys(),
  ]);
  for (const id of trackedIds) {
    if (!preservedDocIds.has(id)) {
      destroyWatermarkForDocument(id);
    }
  }
  if (viewerWatermark && !preservedDocIds.has(viewerWatermark.docId)) {
    destroyViewerWatermark(true);
  }

  const activeEditorDocId = getActiveEditorDocumentId();
  const pendingEditorDocId = getPendingEditorDocumentId();
  const blockedEditorDocId = getBlockedEditorDocumentId();
  if (
    (activeEditorDocId && !preservedDocIds.has(activeEditorDocId)) ||
    (pendingEditorDocId && !preservedDocIds.has(pendingEditorDocId)) ||
    (blockedEditorDocId && !preservedDocIds.has(blockedEditorDocId))
  ) {
    wipeEditorViewportForPurge(reason);
  }

  const displayedViewerDocId = viewerController.getDisplayedDocumentSessionId();
  if (displayedViewerDocId && !preservedDocIds.has(displayedViewerDocId)) {
    const viewerPurgePromise = viewerController.purgeLocalOnly(reason);
    render();
    await viewerPurgePromise;
    return;
  }

  render();
}

async function syncWatermarkForDocument(
  doc: OpenDocumentSessionDto,
  forceRefresh = false,
): Promise<void> {
  const docId = doc.document_session_id;
  const expectedSessionId = state.session?.session_id;
  if (!expectedSessionId || state.session?.status !== "authenticated") {
    return;
  }
  if (!forceRefresh && watermarkPending.has(docId)) {
    return;
  }

  const epoch = watermarkLifecycleEpoch;
  const seq = nextWatermarkRequestSeq(docId);
  watermarkPending.add(docId);
  try {
    const spec = await getDocumentWatermarkSpec({
      document_session_id: docId,
      force_refresh: forceRefresh,
    });
    if (
      epoch !== watermarkLifecycleEpoch ||
      watermarkRequestSeq.get(docId) !== seq
    ) {
      return;
    }
    const stillActive =
      state.session?.status === "authenticated" &&
      state.session.session_id === expectedSessionId &&
      state.session.open_document_sessions.some(
        (d) => d.document_session_id === docId,
      );
    if (!stillActive) {
      return;
    }
    watermarkSpecs.set(docId, spec);
    watermarkErrors.delete(docId);
    syncEditorWatermarkSpec(docId, spec);
  } catch (err) {
    if (
      epoch !== watermarkLifecycleEpoch ||
      watermarkRequestSeq.get(docId) !== seq
    ) {
      return;
    }
    const stillActive =
      state.session?.status === "authenticated" &&
      state.session.session_id === expectedSessionId &&
      state.session.open_document_sessions.some(
        (d) => d.document_session_id === docId,
      );
    if (!stillActive) {
      return;
    }
    const formattedErr = formatIpcError(err);
    watermarkSpecs.delete(docId);
    watermarkErrors.set(docId, formattedErr);
    syncEditorWatermarkError(docId, formattedErr);
  } finally {
    if (
      epoch === watermarkLifecycleEpoch &&
      watermarkRequestSeq.get(docId) === seq
    ) {
      watermarkPending.delete(docId);
      render();
    }
  }
}

async function refreshSnapshot(
  skipAutoWatermarkSync?: Set<string>,
): Promise<void> {
  const [status, session] = await Promise.all([appStatus(), sessionState()]);
  state.status = status;
  state.session = session;
  if (session.status !== "authenticated") {
    workspaceBrowser.purgeUiState(session.status === "unauthenticated");
    destroyAllWatermarks(true);
    void viewerController.purgeLocalOnly("session_inactive");
    wipeEditorViewportForPurge("session_inactive");
  } else {
    const activeIds = new Set(
      session.open_document_sessions.map((d) => d.document_session_id),
    );
    const displayedViewerDocId =
      viewerController.getDisplayedDocumentSessionId();
    if (displayedViewerDocId && !activeIds.has(displayedViewerDocId)) {
      void viewerController.purgeLocalOnly("document_closed");
    }
    const activeEditorDocId = getActiveEditorDocumentId();
    const pendingEditorDocId = getPendingEditorDocumentId();
    const blockedEditorDocId = getBlockedEditorDocumentId();
    if (
      (activeEditorDocId && !activeIds.has(activeEditorDocId)) ||
      (pendingEditorDocId && !activeIds.has(pendingEditorDocId)) ||
      (blockedEditorDocId && !activeIds.has(blockedEditorDocId))
    ) {
      wipeEditorViewportForPurge("document_closed");
    }
    const trackedIds = new Set<string>([
      ...watermarkSpecs.keys(),
      ...watermarkErrors.keys(),
      ...watermarkTamperLocked.keys(),
      ...watermarkTamperLockedReasons.keys(),
      ...watermarkControllers.keys(),
    ]);
    for (const id of trackedIds) {
      if (!activeIds.has(id)) {
        destroyWatermarkForDocument(id);
      }
    }
    for (const doc of session.open_document_sessions) {
      const docId = doc.document_session_id;
      if (
        !skipAutoWatermarkSync?.has(docId) &&
        !watermarkSpecs.has(docId) &&
        !watermarkErrors.has(docId) &&
        !watermarkTamperLocked.has(docId)
      ) {
        void syncWatermarkForDocument(doc);
      }
    }
  }
  render();
}

function createField(
  labelText: string,
  inputType: string,
  name: string,
  placeholder: string,
  initialValue = "",
): { wrapper: HTMLLabelElement; input: HTMLInputElement } {
  const wrapper = el("label", "field");
  wrapper.appendChild(el("span", "field-label", labelText));
  const input = el("input", "field-input");
  input.type = inputType;
  input.name = name;
  input.placeholder = placeholder;
  input.autocomplete = "off";
  input.value = initialValue;
  wrapper.appendChild(input);
  return { wrapper, input };
}

function renderTopBar(): HTMLElement {
  const header = el("header", "topbar");

  const brand = el("div", "brand");
  brand.appendChild(el("span", "brand-mark", "V"));
  const titles = el("div", "brand-titles");
  titles.appendChild(el("h1", "brand-name", "Veil"));
  titles.appendChild(
    el(
      "p",
      "brand-subtitle",
      "Zero-Knowledge Desktop Client · Hardened Rust-to-WebView IPC",
    ),
  );
  brand.appendChild(titles);
  header.appendChild(brand);

  const controls = el("div", "topbar-actions");

  const statusText = state.session ? state.session.status : "initializing";
  const pill = el("span", `status-pill status-${statusText}`, statusText);
  controls.appendChild(pill);

  const cspBadge = el(
    "span",
    "security-badge",
    state.status?.csp_enforced ? "CSP Enforced · Rust Keys" : "Initializing",
  );
  controls.appendChild(cspBadge);

  if (
    state.session &&
    (state.session.status === "authenticated" ||
      state.session.status === "pending_totp")
  ) {
    const lockBtn = el("button", "btn btn-secondary", "Lock Session");
    lockBtn.type = "button";
    lockBtn.disabled = state.busy;
    lockBtn.addEventListener("click", () => {
      void handleLock();
    });
    controls.appendChild(lockBtn);

    const logoutBtn = el("button", "btn btn-danger", "Logout & Purge");
    logoutBtn.type = "button";
    logoutBtn.disabled = state.busy;
    logoutBtn.addEventListener("click", () => {
      void handleLogout();
    });
    controls.appendChild(logoutBtn);
  }

  header.appendChild(controls);
  return header;
}

function renderStatusCard(): HTMLElement {
  const card = el("section", "card");
  card.appendChild(el("h2", "card-title", "Runtime & Security Boundary"));

  const grid = el("dl", "meta-grid");
  const rows: Array<[string, string]> = state.status
    ? [
        [
          "Desktop / Core",
          `v${state.status.desktop_version} / v${state.status.core_version}`,
        ],
        ["Platform", state.status.platform],
        ["Orchestration Server", state.status.server_url],
        ["Cipher Suites", state.status.cipher_suites.join(", ")],
        [
          "Sync Root",
          state.status.sync_root_configured ? "Configured" : "Not configured",
        ],
        [
          "Open Rust Doc Sessions",
          String(state.status.open_document_sessions),
        ],
      ]
    : [["Runtime", "Connecting to Tauri Rust core..."]];

  for (const [k, v] of rows) {
    const item = el("div", "meta-item");
    item.appendChild(el("dt", "meta-key", k));
    item.appendChild(el("dd", "meta-val", v));
    grid.appendChild(item);
  }

  card.appendChild(grid);
  return card;
}

function renderAuthCard(): HTMLElement {
  const card = el("section", "card");
  card.id = "veil-auth-panel";
  const sess = state.session;

  if (!sess || sess.status === "unauthenticated" || sess.status === "locked") {
    card.appendChild(
      el(
        "h2",
        "card-title",
        sess?.status === "locked"
          ? "Session Locked (Memory Purged) — Sign In"
          : "Authenticate to Orchestration Server",
      ),
    );

    if (sess?.status === "locked") {
      card.appendChild(
        el(
          "div",
          "wb-locked-callout",
          "All RAM session tokens, workspace metadata, live sync watchers, and decrypted document buffers were purged. Re-authenticate to unlock.",
        ),
      );
    }

    const form = el("form", "form-stack");
    const emailField = createField(
      "Account Email",
      "email",
      "email",
      "alice@example.com",
      sess?.username ?? "",
    );
    const passwordField = createField(
      "Password",
      "password",
      "password",
      "Cleared immediately after IPC dispatch",
    );
    const totpField = createField(
      "TOTP Code (optional if step-up prompted next)",
      "text",
      "totp_code",
      "6-digit authenticator code",
    );
    totpField.input.inputMode = "numeric";
    totpField.input.maxLength = 8;

    activePasswordInput = passwordField.input;
    activeTotpInput = totpField.input;

    form.appendChild(emailField.wrapper);
    form.appendChild(passwordField.wrapper);
    form.appendChild(totpField.wrapper);

    const submit = el("button", "btn btn-primary", "Sign In");
    submit.type = "submit";
    submit.disabled = state.busy;
    form.appendChild(submit);

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const email = emailField.input.value.trim();
      const password = passwordField.input.value;
      const totp = totpField.input.value.trim();
      // Immediately clear secret DOM inputs before awaiting IPC.
      passwordField.input.value = "";
      totpField.input.value = "";
      void handleLogin(email, password, totp.length > 0 ? totp : undefined);
    });

    card.appendChild(form);
    return card;
  }

  activePasswordInput = null;

  card.appendChild(
    el(
      "h2",
      "card-title",
      sess.status === "pending_totp"
        ? "Mandatory TOTP MFA Challenge"
        : "Authenticated Session (RAM-Only Tokens)",
    ),
  );

  if (sess.status === "pending_totp") {
    card.appendChild(
      el(
        "div",
        "wb-mfa-callout",
        "Password verified. Enter your current 6-digit RFC 6238 authenticator code to complete login and unlock workspace decryption.",
      ),
    );
  }

  const info = el("dl", "meta-grid");
  const details: Array<[string, string]> = [
    ["User", `${sess.username ?? "-"} (${sess.user_id ?? "-"})`],
    ["Role", sess.role ?? "-"],
    [
      "TOTP MFA",
      sess.totp_enrolled
        ? sess.totp_verified
          ? "Verified"
          : "Pending Challenge"
        : "Not enrolled",
    ],
    ["Step-Up Assertion", sess.step_up_valid ? "Valid" : "Refresh required"],
    ["Active Device", sess.active_device_id ?? "<specify per request>"],
  ];
  for (const [k, v] of details) {
    const item = el("div", "meta-item");
    item.appendChild(el("dt", "meta-key", k));
    item.appendChild(el("dd", "meta-val", v));
    info.appendChild(item);
  }
  card.appendChild(info);

  const totpForm = el("form", "form-inline");
  const codeField = createField(
    sess.status === "pending_totp"
      ? "Enter 6-digit TOTP Code to Complete Login"
      : "Refresh TOTP Step-Up Assertion",
    "text",
    "code",
    "123456",
  );
  codeField.input.inputMode = "numeric";
  codeField.input.maxLength = 8;
  activeTotpInput = codeField.input;

  totpForm.appendChild(codeField.wrapper);
  const verifyBtn = el("button", "btn btn-primary", "Verify TOTP");
  verifyBtn.type = "submit";
  verifyBtn.disabled = state.busy;
  totpForm.appendChild(verifyBtn);

  totpForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const code = codeField.input.value.trim();
    codeField.input.value = "";
    void handleVerifyTotp(code);
  });

  card.appendChild(totpForm);
  return card;
}

async function openDocumentInEditor(doc: OpenDocumentSessionDto): Promise<void> {
  const docId = doc.document_session_id;
  const prevEditorDocId =
    getActiveEditorDocumentId() ?? getBlockedEditorDocumentId();
  if (prevEditorDocId && prevEditorDocId !== docId) {
    destroyWatermarkForDocument(prevEditorDocId);
    await editorIoCloseDocument({
      document_session_id: prevEditorDocId,
      close_document_session: true,
    }).catch(() => undefined);
    await refreshSnapshot(new Set([docId]));
  }
  const isTamperLocked = watermarkTamperLocked.has(docId);
  await openInEmbeddedEditor(docId, state.session?.session_id, render, {
    watermarkRequired: doc.watermark_required,
    isTamperLocked,
    tamperReason: watermarkTamperLockedReasons.get(docId),
    onWatermarkSpecLoaded: (loadedSpec) => {
      watermarkSpecs.set(docId, loadedSpec);
      watermarkErrors.delete(docId);
    },
    onWatermarkError: (failedDocId, errorMessage) => {
      watermarkSpecs.delete(failedDocId);
      watermarkErrors.set(failedDocId, errorMessage);
    },
    onWatermarkFailClosed: (lockedDocId, reason) => {
      recordRuntimeFailClosed(lockedDocId, reason);
    },
  });
}

function renderActiveDocumentsCard(
  pendingMounts: PendingWatermarkMount[],
): HTMLElement {
  const card = el("section", "card");
  card.id = "veil-active-documents-panel";
  card.appendChild(
    el(
      "h2",
      "card-title",
      "Active Rust-Resident Document Sessions (Zeroized on Close)",
    ),
  );

  const docs = state.session?.open_document_sessions ?? [];
  if (docs.length === 0) {
    card.appendChild(
      el(
        "p",
        "empty-state",
        "No decrypted documents resident in Rust memory. All SecretBuffer pages clean.",
      ),
    );
    return card;
  }

  const list = el("div", "doc-list");
  for (const doc of docs) {
    const docId = doc.document_session_id;
    const spec = watermarkSpecs.get(docId);
    const wmError = watermarkErrors.get(docId);
    const isTamperLocked = watermarkTamperLocked.has(docId);

    const cardWrap = el("div", "veil-doc-viewport-card");
    const toolbar = el("div", "veil-doc-viewport-toolbar");

    const titleGroup = el("div", "veil-doc-viewport-title-group");
    titleGroup.appendChild(el("strong", "mono", doc.virtual_path));
    titleGroup.appendChild(
      el(
        "p",
        "doc-sub",
        `${doc.mime_hint} · ${doc.plaintext_bytes} B · mode: ${doc.access_mode}` +
          (doc.watermark_required
            ? ` · watermark: ${doc.watermark_label ?? "REQUIRED"}`
            : ""),
      ),
    );
    toolbar.appendChild(titleGroup);

    const actions = el("div", "veil-doc-viewport-actions");
    if (isTamperLocked) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-error",
          "Watermark Tamper Locked",
        ),
      );
    } else if (spec && spec.server_verified) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-verified",
          `Watermark Verified · ${spec.client_ip}`,
        ),
      );
    } else if (doc.watermark_required && wmError) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-error",
          "Watermark Fail-Closed",
        ),
      );
    } else if (doc.watermark_required) {
      actions.appendChild(
        el("span", "veil-doc-watermark-badge", "Verifying Watermark…"),
      );
    } else {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-optional",
          "Watermark Optional",
        ),
      );
    }

    const refreshWmBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      "Verify Watermark",
    );
    refreshWmBtn.type = "button";
    refreshWmBtn.disabled =
      state.busy || watermarkPending.has(docId) || isTamperLocked;
    refreshWmBtn.addEventListener("click", () => {
      void syncWatermarkForDocument(doc, true);
    });
    actions.appendChild(refreshWmBtn);

    if (isSupportedViewOnlyDocument(doc.original_filename, doc.mime_hint)) {
      const viewBtn = el(
        "button",
        "btn btn-primary btn-sm",
        viewerController.getActiveDocumentSessionId() === docId
          ? "Viewing (DLP Active)"
          : "Open in Secure Viewer",
      );
      viewBtn.type = "button";
      viewBtn.disabled = state.busy || isTamperLocked;
      viewBtn.addEventListener("click", () => {
        void handleOpenInSecureViewer(docId);
      });
      actions.appendChild(viewBtn);
    }

    if (
      doc.access_mode === "editable" &&
      isEditableDocumentFilename(doc.original_filename)
    ) {
      const editBtn = el("button", "btn btn-primary btn-sm", "Open in Editor");
      editBtn.type = "button";
      editBtn.disabled = state.busy || isTamperLocked;
      editBtn.addEventListener("click", () => {
        void openDocumentInEditor(doc);
      });
      actions.appendChild(editBtn);
    }

    const closeBtn = el(
      "button",
      "btn btn-danger btn-sm",
      "Close & Purge Memory",
    );
    closeBtn.type = "button";
    closeBtn.disabled = state.busy;
    closeBtn.addEventListener("click", () => {
      void handleCloseDocument(docId);
    });
    actions.appendChild(closeBtn);
    toolbar.appendChild(actions);
    cardWrap.appendChild(toolbar);

    const viewport = el("div", "veil-doc-viewport");
    const body = el("div", "veil-doc-viewport-body");
    body.appendChild(
      el(
        "p",
        "veil-doc-viewport-meta mono",
        `resource: ${doc.resource_id} · sha256: ${doc.plaintext_sha256.slice(0, 24)}…`,
      ),
    );
    body.appendChild(
      el(
        "p",
        "veil-doc-viewport-meta",
        `key_v${doc.key_version} · ${doc.cipher_suite} · capability: ${doc.server_key_id}`,
      ),
    );
    viewport.appendChild(body);

    if (isTamperLocked) {
      // Preserve fail-closed tamper lock across re-renders with an actively guarded
      // MutationObserver controller until document close or session lock/logout.
      const reason =
        watermarkTamperLockedReasons.get(docId) ??
        "Watermark integrity violation or claim expiration locked this viewport fail-closed. Close and reopen the document to re-verify access.";
      if (spec) {
        pendingMounts.push({
          kind: "overlay",
          docId,
          viewport,
          spec,
          initialFailClosedReason: reason,
        });
      } else {
        pendingMounts.push({
          kind: "fail_closed_guard",
          docId,
          viewport,
          reason,
          persistFailClosedOnRerender: true,
        });
      }
    } else if (spec) {
      pendingMounts.push({ kind: "overlay", docId, viewport, spec });
    } else if (doc.watermark_required) {
      // Fail-closed: actively guard document viewport content until Rust/server
      // watermark verification succeeds.
      const title = wmError
        ? "Document Viewport Blocked — Required Watermark Verification Failed"
        : "Verifying Server Watermark Specification…";
      const reason =
        wmError ??
        "Policy mandates a server-verified watermark before this document viewport can be displayed.";
      pendingMounts.push({
        kind: "fail_closed_guard",
        docId,
        viewport,
        reason,
        title,
        persistFailClosedOnRerender: false,
      });
    }

    cardWrap.appendChild(viewport);
    list.appendChild(cardWrap);
  }

  card.appendChild(list);
  return card;
}

/**
 * Dedicated viewport mount host containers hosting the integrated Phase 2 document viewports:
 * - `#veil-viewer-viewport-slot` (Story #40+#41 view-only PDF/image canvas renderer)
 * - `#veil-editor-viewport-slot` (Story #36 isolated embedded document editor)
 * Both slots host `#44`'s tamper-resistant dynamic watermark overlay without DOM collisions.
 */
function renderDocumentViewportHost(): HTMLElement {
  const host = el("section", "wb-viewport-host");
  host.id = "veil-document-viewport-host";

  const viewerSlot = el("div", "wb-viewport-slot");
  viewerSlot.id = "veil-viewer-viewport-slot";
  viewerSlot.appendChild(viewerController.getElement());
  host.appendChild(viewerSlot);

  const editorSlot = el("div", "wb-viewport-slot");
  editorSlot.id = "veil-editor-viewport-slot";
  if (state.session?.status === "authenticated") {
    editorSlot.appendChild(
      renderEditorViewportCard(state.busy, render, {
        expectedSessionId: state.session.session_id,
        onDocumentSaved: (res) => {
          setBanner(
            res.rotated
              ? `Saved & rotated key (key_v${res.previous_key_version} -> key_v${res.key_version}, rev #${res.document_version}, blob ${res.blob_version}).`
              : `Saved document atomically with fresh CSPRNG nonces (rev #${res.document_version}, blob ${res.blob_version}).`,
            null,
          );
          void refreshSnapshot();
        },
        onDocumentClosed: (docId, res) => {
          destroyWatermarkForDocument(docId);
          setBanner(
            res
              ? `Closed editor & zeroized ${res.purged_targets} Rust buffer/pipe target(s).`
              : "Closed editor viewport and wiped local buffers.",
            null,
          );
          void refreshSnapshot();
        },
      }),
    );
  }
  host.appendChild(editorSlot);

  return host;
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }
  const prevRendering = isRendering;
  isRendering = true;
  try {
    destroyAllWatermarks(false);
    root.replaceChildren();
    root.appendChild(renderTopBar());

    if (state.notice) {
      root.appendChild(el("div", "banner banner-notice", state.notice));
    }
    if (state.error) {
      root.appendChild(el("div", "banner banner-error", state.error));
    }

    const pendingMounts: PendingWatermarkMount[] = [];
    const main = el("main", "content-grid");
    main.appendChild(renderStatusCard());
    main.appendChild(renderAuthCard());
    main.appendChild(workspaceBrowser.renderCard());
    main.appendChild(renderActiveDocumentsCard(pendingMounts));
    main.appendChild(renderDocumentViewportHost());
    root.appendChild(main);

    // Mount overlays AFTER appending `main` so initial canvas draw executes synchronously
    // with real attached bounding-rect dimensions, and fail-closed guards remain actively
    // protected by MutationObserver across every re-render.
    for (const mount of pendingMounts) {
      if (mount.kind === "overlay") {
        const controller = attachWatermarkOverlay(
          mount.viewport,
          mount.spec,
          mount.initialFailClosedReason
            ? { initialFailClosedReason: mount.initialFailClosedReason }
            : {
                onFailClosed: (reason) =>
                  recordRuntimeFailClosed(mount.docId, reason),
              },
        );
        watermarkControllers.set(mount.docId, {
          controller,
          persistFailClosedOnRerender: true,
        });
        if (controller.isFailClosed()) {
          watermarkTamperLocked.add(mount.docId);
          const reason = controller.getFailClosedReason();
          if (reason) {
            watermarkTamperLockedReasons.set(mount.docId, reason);
          }
        }
      } else {
        const controller = attachFailClosedGuard(
          mount.viewport,
          mount.reason,
          mount.title,
        );
        watermarkControllers.set(mount.docId, {
          controller,
          persistFailClosedOnRerender: mount.persistFailClosedOnRerender,
        });
      }
    }

    const activeViewerDocId = viewerController.getDisplayedDocumentSessionId();
    if (activeViewerDocId) {
      mountViewerWatermarkForDocument(activeViewerDocId);
    }

    if (state.session?.status === "authenticated") {
      mountEditorViewportWatermark();
    }
  } finally {
    isRendering = prevRendering;
  }
}

async function runAction(fn: () => Promise<void>): Promise<void> {
  state.busy = true;
  render();
  try {
    await fn();
  } catch (err) {
    setBanner(null, formatIpcError(err));
  } finally {
    state.busy = false;
    render();
  }
}

async function handleLogin(
  email: string,
  password: string,
  totpCode?: string,
): Promise<void> {
  await runAction(async () => {
    clearAuthSecretInputs();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("unauthenticated");
    wipeEditorViewportForPurge("login");
    const viewerPurgePromise = viewerController.purgeLocalOnly("login");
    render();
    await viewerPurgePromise;
    await stopWorkspaceSyncWatch().catch(() => false);

    const sess = await login({ email, password, totp_code: totpCode });
    state.session = sess;
    state.status = await appStatus();
    if (sess.status === "authenticated") {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
    }
    setBanner(
      sess.status === "pending_totp"
        ? "Password accepted. Enter your 6-digit TOTP code to complete mandatory MFA."
        : `Authenticated as ${sess.username ?? email}.`,
      null,
    );
  });
}

async function handleVerifyTotp(code: string): Promise<void> {
  await runAction(async () => {
    clearAuthSecretInputs();
    const sess = await verifyTotp({ code });
    state.session = sess;
    if (sess.status === "authenticated") {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
    }
    setBanner(
      "TOTP MFA verification succeeded. Workspace browser unlocked.",
      null,
    );
  });
}

async function handleLock(): Promise<void> {
  await runAction(async () => {
    clearAuthSecretInputs();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("locked");
    wipeEditorViewportForPurge("lock_session");
    const viewerPurgePromise = viewerController.purgeLocalOnly("lock_session");
    render();
    await viewerPurgePromise;
    const res = await lockSession();
    await refreshSnapshot();
    setBanner(
      `Session locked. Purged ${res.purged_document_sessions} document session(s) and ${res.purged_secret_targets} secret target(s).`,
      null,
    );
  });
}

async function handleLogout(): Promise<void> {
  await runAction(async () => {
    clearAuthSecretInputs();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("unauthenticated");
    wipeEditorViewportForPurge("logout");
    const viewerPurgePromise = viewerController.purgeLocalOnly("logout");
    render();
    await viewerPurgePromise;
    const res = await logout();
    await refreshSnapshot();
    setBanner(
      `Logged out (revoked=${String(res.session_revoked)}). Purged ${res.purged_document_sessions} document session(s).`,
      null,
    );
  });
}

async function handleOpenDocument(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string,
  hint?: { effectivePermission: EffectivePermission; filename: string },
): Promise<void> {
  await runAction(async () => {
    // Route editable documents directly through #37 `editor_io_open_document`
    // (authenticated in-memory duplex pipe + deterministic previous-session purge),
    // while keeping view-only .pdf/image documents routed through #40+#41 untouched.
    if (
      hint?.effectivePermission === "edit" &&
      isEditableDocumentFilename(hint.filename)
    ) {
      // Capture ONLY the previously open editor document (never still-open #40+#41
      // view-only viewer sessions, which Rust `editor_io_open_document` leaves open).
      // Any other session that Rust actually closed is deterministically torn down by
      // `refreshSnapshot(new Set([docId]))` without stripping live view-only watermarks
      // or clearing `watermarkTamperLocked` state.
      const prevEditorDocId =
        getActiveEditorDocumentId() ??
        getBlockedEditorDocumentId() ??
        getPendingEditorDocumentId();
      const opened = await openEditableDocumentViaMemoryPipe(
        {
          workspace_id: workspaceId,
          resource_id: resourceId,
          device_id: deviceId,
          passphrase,
          expected_session_id: state.session?.session_id,
          close_previous_editor_sessions: true,
        },
        render,
        {
          watermarkRequired: true,
          onWatermarkSpecLoaded: (loadedSpec) => {
            watermarkSpecs.set(loadedSpec.document_session_id, loadedSpec);
            watermarkErrors.delete(loadedSpec.document_session_id);
          },
          onWatermarkError: (failedDocId, errorMessage) => {
            watermarkSpecs.delete(failedDocId);
            watermarkErrors.set(failedDocId, errorMessage);
          },
          onWatermarkFailClosed: (lockedDocId, reason) => {
            recordRuntimeFailClosed(lockedDocId, reason);
          },
        },
      );
      if (!opened) {
        return;
      }
      const doc = opened.document;
      const docId = doc.document_session_id;
      if (prevEditorDocId && prevEditorDocId !== docId) {
        destroyWatermarkForDocument(prevEditorDocId);
      }
      await refreshSnapshot(new Set([docId]));
      if (getActiveEditorDocumentId() === docId) {
        setBanner(
          `Opened "${doc.virtual_path}" via in-memory pipe (${opened.transport_kind}, ${opened.bytes_streamed} B; purged ${opened.purged_previous_sessions} prior session(s)).`,
          null,
        );
      } else if (getBlockedEditorDocumentId() === docId) {
        setBanner(
          null,
          `Opened "${doc.virtual_path}" in Rust memory, but embedded editor is blocked fail-closed pending watermark verification.`,
        );
      }
      return;
    }

    const doc = await openDocumentSession({
      workspace_id: workspaceId,
      resource_id: resourceId,
      device_id: deviceId,
      passphrase,
    });
    await refreshSnapshot(new Set([doc.document_session_id]));
    await syncWatermarkForDocument(doc);

    const stillActive =
      state.session?.status === "authenticated" &&
      state.session.open_document_sessions.some(
        (d) => d.document_session_id === doc.document_session_id,
      );
    if (!stillActive) {
      return;
    }

    const docId = doc.document_session_id;
    const isTamperLocked = watermarkTamperLocked.has(docId);

    if (
      doc.access_mode === "editable" &&
      isEditableDocumentFilename(doc.original_filename)
    ) {
      await openDocumentInEditor(doc);
      if (getActiveEditorDocumentId() === docId) {
        setBanner(
          `Opened "${doc.virtual_path}" in isolated Rust embedded editor (${doc.access_mode}).`,
          null,
        );
      } else if (getBlockedEditorDocumentId() === docId) {
        setBanner(
          null,
          `Opened "${doc.virtual_path}" in Rust memory, but embedded editor is blocked fail-closed pending watermark verification.`,
        );
      }
      return;
    }

    if (isSupportedViewOnlyDocument(doc.original_filename, doc.mime_hint)) {
      if (isTamperLocked) {
        setBanner(
          null,
          "Document is tamper-locked fail-closed. Close and reopen the document to re-verify access.",
        );
        return;
      }
      const descriptor = await viewerController.openDocument(
        docId,
        state.session?.session_id,
      );
      if (descriptor) {
        setBanner(
          `Opened "${doc.virtual_path}" in view-only DLP canvas viewer (${doc.access_mode}).`,
          null,
        );
      }
      return;
    }

    setBanner(
      `Opened "${doc.virtual_path}" strictly in Rust memory (${doc.access_mode}).`,
      null,
    );
  });
}

async function handleOpenInSecureViewer(
  documentSessionId: string,
): Promise<void> {
  await runAction(async () => {
    if (watermarkTamperLocked.has(documentSessionId)) {
      setBanner(
        null,
        "Document is tamper-locked fail-closed. Close and reopen the document to re-verify access.",
      );
      return;
    }
    const doc = state.session?.open_document_sessions.find(
      (d) => d.document_session_id === documentSessionId,
    );
    if (
      doc &&
      !watermarkSpecs.has(documentSessionId) &&
      !watermarkPending.has(documentSessionId)
    ) {
      void syncWatermarkForDocument(doc);
    }
    await viewerController.openDocument(
      documentSessionId,
      state.session?.session_id,
    );
  });
}

async function handleCloseDocument(documentSessionId: string): Promise<void> {
  await runAction(async () => {
    const wasActiveInViewer =
      viewerController.getDisplayedDocumentSessionId() === documentSessionId;
    const wasActiveInEditor =
      getActiveEditorDocumentId() === documentSessionId ||
      getPendingEditorDocumentId() === documentSessionId ||
      getBlockedEditorDocumentId() === documentSessionId;
    destroyWatermarkForDocument(documentSessionId);
    if (wasActiveInEditor) {
      wipeEditorViewportForPurge("document_closed");
    }
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: state.session.open_document_sessions.filter(
          (d) => d.document_session_id !== documentSessionId,
        ),
      };
    }
    if (wasActiveInViewer) {
      const closePromise = viewerController.closeActiveDocument({
        notifyRust: true,
        reason: "close_document",
      });
      render();
      await closePromise;
      return;
    }
    render();
    if (wasActiveInEditor) {
      const res = await editorIoCloseDocument({
        document_session_id: documentSessionId,
        close_document_session: true,
      });
      await refreshSnapshot();
      setBanner(
        `Closed editor & document session and scrubbed ${res.purged_targets} Rust buffer/pipe target(s).`,
        null,
      );
      return;
    }
    const res = await closeDocumentSession({
      document_session_id: documentSessionId,
    });
    await refreshSnapshot();
    setBanner(
      `Closed document session and scrubbed ${res.purged_targets} Rust secret buffer(s).`,
      null,
    );
  });
}

async function bootstrap(): Promise<void> {
  render();
  try {
    await onSessionLocked((evt) => {
      clearAuthSecretInputs();
      workspaceBrowser.purgeUiState(true);
      clearLocalActiveSessionState("locked");
      void viewerController.purgeLocalOnly(`session_locked:${evt.reason}`);
      wipeEditorViewportForPurge(evt.reason);
      setBanner(
        `Session locked (${evt.reason}): purged ${evt.purged_document_sessions} document session(s).`,
        null,
      );
      render();
      void refreshSnapshot();
    });
    await onSessionPurged((evt) => {
      clearAuthSecretInputs();
      workspaceBrowser.purgeUiState(true);
      clearLocalActiveSessionState("unauthenticated");
      void viewerController.purgeLocalOnly(`session_purged:${evt.reason}`);
      wipeEditorViewportForPurge(evt.reason);
      setBanner(
        `Memory purge complete (${evt.reason}): scrubbed ${evt.purged_secret_targets} target(s).`,
        null,
      );
      render();
      void refreshSnapshot();
    });
    await workspaceBrowser.attachSyncEventListener();
    await refreshSnapshot();
    if (state.session?.status === "authenticated") {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      render();
    }
  } catch (err) {
    setBanner(null, formatIpcError(err));
    render();
  }
}

void bootstrap();
