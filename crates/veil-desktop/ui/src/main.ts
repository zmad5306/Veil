import {
  appStatus,
  closeDocumentSession,
  formatIpcError,
  listWorkspaceEntries,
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
  type WorkspaceEntriesDto,
} from "./ipc";
import "./editorViewport.css";
import "./viewerPanel.css";
import "./watermarkOverlay.css";
import { isEditableDocumentFilename } from "./editorIpc";
import {
  destroyEditorViewportWatermark,
  getActiveEditorDocumentId,
  getBlockedEditorDocumentId,
  getPendingEditorDocumentId,
  lockEditorViewportFailClosed,
  mountEditorViewportWatermark,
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

interface UiState {
  status: AppStatusDto | null;
  session: SessionStateDto | null;
  workspaceListing: WorkspaceEntriesDto | null;
  lastWorkspaceId: string;
  lastDeviceId: string;
  notice: string | null;
  error: string | null;
  busy: boolean;
}

const state: UiState = {
  status: null,
  session: null,
  workspaceListing: null,
  lastWorkspaceId: "",
  lastDeviceId: "",
  notice: null,
  error: null,
  busy: false,
};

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

function clearLocalActiveSessionState(nextStatus: "locked" | "unauthenticated"): void {
  destroyAllWatermarks(true);
  state.workspaceListing = null;
  if (state.session) {
    state.session = {
      ...state.session,
      status: nextStatus,
      open_document_sessions: [],
    };
  }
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
      state.session.open_document_sessions.some((d) => d.document_session_id === docId);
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
      state.session.open_document_sessions.some((d) => d.document_session_id === docId);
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

async function refreshSnapshot(skipAutoWatermarkSync?: Set<string>): Promise<void> {
  const [status, session] = await Promise.all([appStatus(), sessionState()]);
  state.status = status;
  state.session = session;
  if (session.status !== "authenticated") {
    state.workspaceListing = null;
    destroyAllWatermarks(true);
    void viewerController.purgeLocalOnly("session_inactive");
    wipeEditorViewportForPurge("session_inactive");
  } else {
    const activeIds = new Set(session.open_document_sessions.map((d) => d.document_session_id));
    const displayedViewerDocId = viewerController.getDisplayedDocumentSessionId();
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
      "Zero-Knowledge Desktop Shell · Hardened Rust-to-WebView IPC",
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
        ["Desktop / Core", `v${state.status.desktop_version} / v${state.status.core_version}`],
        ["Platform", state.status.platform],
        ["Orchestration Server", state.status.server_url],
        ["Cipher Suites", state.status.cipher_suites.join(", ")],
        ["Sync Root", state.status.sync_root_configured ? "Configured" : "Not configured"],
        ["Open Rust Doc Sessions", String(state.status.open_document_sessions)],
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

  card.appendChild(
    el(
      "h2",
      "card-title",
      sess.status === "pending_totp"
        ? "TOTP Verification Required"
        : "Authenticated Session (Tokens Held Strictly in Rust)",
    ),
  );

  const info = el("dl", "meta-grid");
  const details: Array<[string, string]> = [
    ["User", `${sess.username ?? "-"} (${sess.user_id ?? "-"})`],
    ["Role", sess.role ?? "-"],
    ["TOTP MFA", sess.totp_enrolled ? (sess.totp_verified ? "Verified" : "Pending") : "Not enrolled"],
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

function renderWorkspaceCard(): HTMLElement {
  const card = el("section", "card");
  card.appendChild(el("h2", "card-title", "Zero-Knowledge Workspace Explorer"));

  const form = el("form", "form-grid");
  const wsField = createField(
    "Opaque Workspace ID",
    "text",
    "workspace_id",
    "ws_<uuid>",
    state.lastWorkspaceId,
  );
  const devField = createField(
    "Device ID (optional)",
    "text",
    "device_id",
    state.session?.active_device_id ?? "dev_laptop_01",
    state.lastDeviceId,
  );
  const passField = createField(
    "Device Keystore Passphrase",
    "password",
    "passphrase",
    "Used strictly inside Rust; never cached",
  );
  form.appendChild(wsField.wrapper);
  form.appendChild(devField.wrapper);
  form.appendChild(passField.wrapper);

  const listBtn = el("button", "btn btn-primary", "List Entries (Manifest-Only)");
  listBtn.type = "submit";
  listBtn.disabled = state.busy || state.session?.status !== "authenticated";
  form.appendChild(listBtn);

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const workspaceId = wsField.input.value.trim();
    const deviceId = devField.input.value.trim();
    const passphrase = passField.input.value;
    passField.input.value = "";
    state.lastWorkspaceId = workspaceId;
    state.lastDeviceId = deviceId;
    void handleListWorkspace(workspaceId, deviceId || undefined, passphrase);
  });

  card.appendChild(form);

  if (state.session?.status === "authenticated" && state.workspaceListing) {
    const listing = state.workspaceListing;
    const header = el(
      "p",
      "section-meta",
      `Workspace "${listing.display_name}" · rev ${listing.manifest_revision} · mode: ${listing.access_mode}`,
    );
    card.appendChild(header);

    if (listing.entries.length === 0) {
      card.appendChild(el("p", "empty-state", "No encrypted documents indexed in manifest."));
    } else {
      const table = el("table", "data-table");
      const thead = el("thead");
      const headRow = el("tr");
      for (const h of ["Virtual Path", "Resource ID", "Size", "Hydration", "Sync", "Action"]) {
        headRow.appendChild(el("th", undefined, h));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = el("tbody");
      for (const entry of listing.entries) {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", entry.virtual_path));
        tr.appendChild(el("td", "mono", entry.resource_id ?? "-"));
        tr.appendChild(el("td", undefined, `${entry.size_bytes} B`));
        tr.appendChild(el("td", undefined, entry.hydration));
        tr.appendChild(el("td", undefined, entry.sync_status));

        const actionTd = el("td");
        if (entry.resource_id) {
          const openBtn = el("button", "btn btn-secondary btn-sm", "Open In-Memory");
          openBtn.type = "button";
          openBtn.disabled = state.busy;
          const resId = entry.resource_id;
          openBtn.addEventListener("click", () => {
            const pass = passField.input.value;
            passField.input.value = "";
            if (!pass) {
              setBanner(
                null,
                "Enter your device keystore passphrase above before opening a document session.",
              );
              render();
              return;
            }
            const currentDeviceId = devField.input.value.trim();
            state.lastDeviceId = currentDeviceId;
            void handleOpenDocument(
              listing.workspace_id,
              resId,
              currentDeviceId || state.lastDeviceId || undefined,
              pass,
            );
          });
          actionTd.appendChild(openBtn);
        }
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      card.appendChild(table);
    }
  }

  return card;
}

function renderActiveDocumentsCard(pendingMounts: PendingWatermarkMount[]): HTMLElement {
  const card = el("section", "card");
  card.appendChild(
    el("h2", "card-title", "Active Rust-Resident Document Sessions (Zeroized on Close)"),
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

    const refreshWmBtn = el("button", "btn btn-secondary btn-sm", "Verify Watermark");
    refreshWmBtn.type = "button";
    refreshWmBtn.disabled = state.busy || watermarkPending.has(docId) || isTamperLocked;
    refreshWmBtn.addEventListener("click", () => {
      void syncWatermarkForDocument(doc, true);
    });
    actions.appendChild(refreshWmBtn);

    if (isSupportedViewOnlyDocument(doc.original_filename, doc.mime_hint)) {
      const viewBtn = el(
        "button",
        "btn btn-primary btn-sm",
        viewerController.getActiveDocumentSessionId() === doc.document_session_id
          ? "Viewing (DLP Active)"
          : "Open in Secure Viewer",
      );
      viewBtn.type = "button";
      viewBtn.disabled = state.busy || isTamperLocked;
      viewBtn.addEventListener("click", () => {
        void handleOpenInSecureViewer(doc.document_session_id);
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
        void openInEmbeddedEditor(
          doc.document_session_id,
          state.session?.session_id,
          render,
          {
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
          },
        );
      });
      actions.appendChild(editBtn);
    }

    const closeBtn = el("button", "btn btn-danger btn-sm", "Close & Purge Memory");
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
    main.appendChild(renderWorkspaceCard());
    main.appendChild(renderActiveDocumentsCard(pendingMounts));
    main.appendChild(viewerController.getElement());
    if (state.session?.status === "authenticated") {
      main.appendChild(renderEditorViewportCard(state.busy, render));
    }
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
    clearLocalActiveSessionState("unauthenticated");
    wipeEditorViewportForPurge("login");
    const viewerPurgePromise = viewerController.purgeLocalOnly("login");
    render();
    await viewerPurgePromise;
    const sess = await login({ email, password, totp_code: totpCode });
    state.session = sess;
    state.status = await appStatus();
    setBanner(
      sess.status === "pending_totp"
        ? "Password accepted. Enter your 6-digit TOTP code to unlock workspace access."
        : `Authenticated as ${sess.username ?? email}.`,
      null,
    );
  });
}

async function handleVerifyTotp(code: string): Promise<void> {
  await runAction(async () => {
    const sess = await verifyTotp({ code });
    state.session = sess;
    setBanner("TOTP step-up verification succeeded.", null);
  });
}

async function handleLock(): Promise<void> {
  await runAction(async () => {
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
    clearLocalActiveSessionState("unauthenticated");
    wipeEditorViewportForPurge("logout");
    state.lastWorkspaceId = "";
    state.lastDeviceId = "";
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

async function handleListWorkspace(
  workspaceId: string,
  deviceId: string | undefined,
  passphrase: string,
): Promise<void> {
  await runAction(async () => {
    if (
      state.workspaceListing &&
      state.workspaceListing.workspace_id !== workspaceId
    ) {
      await viewerController.purgeLocalOnly("workspace_switch");
    }
    const expectedSessionId = state.session?.session_id;
    const listing = await listWorkspaceEntries({
      workspace_id: workspaceId,
      device_id: deviceId,
      passphrase,
    });
    if (
      state.session?.status !== "authenticated" ||
      state.session.session_id !== expectedSessionId
    ) {
      state.workspaceListing = null;
      return;
    }
    state.workspaceListing = listing;
    setBanner(
      `Loaded ${listing.entries.length} encrypted workspace entry(s) via verified manifest.`,
      null,
    );
  });
}

async function handleOpenDocument(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string,
): Promise<void> {
  await runAction(async () => {
    const doc = await openDocumentSession({
      workspace_id: workspaceId,
      resource_id: resourceId,
      device_id: deviceId,
      passphrase,
    });
    await refreshSnapshot(new Set([doc.document_session_id]));
    await syncWatermarkForDocument(doc);
    setBanner(
      `Opened "${doc.virtual_path}" strictly in Rust memory (${doc.access_mode}).`,
      null,
    );
  });
}

async function handleOpenInSecureViewer(documentSessionId: string): Promise<void> {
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
    destroyWatermarkForDocument(documentSessionId);
    if (
      getActiveEditorDocumentId() === documentSessionId ||
      getPendingEditorDocumentId() === documentSessionId ||
      getBlockedEditorDocumentId() === documentSessionId
    ) {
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
      clearLocalActiveSessionState("unauthenticated");
      void viewerController.purgeLocalOnly(`session_purged:${evt.reason}`);
      state.lastWorkspaceId = "";
      state.lastDeviceId = "";
      wipeEditorViewportForPurge(evt.reason);
      setBanner(
        `Memory purge complete (${evt.reason}): scrubbed ${evt.purged_secret_targets} target(s).`,
        null,
      );
      render();
      void refreshSnapshot();
    });
    await refreshSnapshot();
  } catch (err) {
    setBanner(null, formatIpcError(err));
    render();
  }
}

void bootstrap();
