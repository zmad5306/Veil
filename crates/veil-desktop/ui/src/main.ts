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
  type SessionStateDto,
  type WorkspaceEntriesDto,
} from "./ipc";
import "./viewerPanel.css";
import { isSupportedViewOnlyDocument } from "./viewerIpc";
import { SecureViewerController } from "./viewerPanel";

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
    void refreshSnapshot();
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

async function refreshSnapshot(): Promise<void> {
  const [status, session] = await Promise.all([appStatus(), sessionState()]);
  state.status = status;
  state.session = session;
  if (session.status !== "authenticated") {
    state.workspaceListing = null;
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

function renderActiveDocumentsCard(): HTMLElement {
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
    const row = el("div", "doc-row");
    const meta = el("div", "doc-meta");
    meta.appendChild(el("strong", "mono", doc.virtual_path));
    meta.appendChild(
      el(
        "p",
        "doc-sub",
        `${doc.mime_hint} · ${doc.plaintext_bytes} B · mode: ${doc.access_mode}` +
          (doc.watermark_required
            ? ` · watermark: ${doc.watermark_label ?? "REQUIRED"}`
            : ""),
      ),
    );
    meta.appendChild(
      el(
        "p",
        "doc-sub mono",
        `sha256: ${doc.plaintext_sha256.slice(0, 24)}… · key_v${doc.key_version} · cap: ${doc.server_key_id}`,
      ),
    );
    row.appendChild(meta);

    const actions = el("div", "doc-actions");
    if (isSupportedViewOnlyDocument(doc.original_filename, doc.mime_hint)) {
      const viewBtn = el(
        "button",
        "btn btn-primary btn-sm",
        viewerController.getActiveDocumentSessionId() === doc.document_session_id
          ? "Viewing (DLP Active)"
          : "Open in Secure Viewer",
      );
      viewBtn.type = "button";
      viewBtn.disabled = state.busy;
      viewBtn.addEventListener("click", () => {
        void handleOpenInSecureViewer(doc.document_session_id);
      });
      actions.appendChild(viewBtn);
    }

    const closeBtn = el("button", "btn btn-danger btn-sm", "Close & Purge Memory");
    closeBtn.type = "button";
    closeBtn.disabled = state.busy;
    closeBtn.addEventListener("click", () => {
      void handleCloseDocument(doc.document_session_id);
    });
    actions.appendChild(closeBtn);
    row.appendChild(actions);
    list.appendChild(row);
  }

  card.appendChild(list);
  return card;
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }
  root.replaceChildren();
  root.appendChild(renderTopBar());

  if (state.notice) {
    root.appendChild(el("div", "banner banner-notice", state.notice));
  }
  if (state.error) {
    root.appendChild(el("div", "banner banner-error", state.error));
  }

  const main = el("main", "content-grid");
  main.appendChild(renderStatusCard());
  main.appendChild(renderAuthCard());
  main.appendChild(renderWorkspaceCard());
  main.appendChild(renderActiveDocumentsCard());
  main.appendChild(viewerController.getElement());
  root.appendChild(main);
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
    await viewerController.purgeLocalOnly("login");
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
    await viewerController.purgeLocalOnly("lock_session");
    const res = await lockSession();
    state.workspaceListing = null;
    await refreshSnapshot();
    setBanner(
      `Session locked. Purged ${res.purged_document_sessions} document session(s) and ${res.purged_secret_targets} secret target(s).`,
      null,
    );
  });
}

async function handleLogout(): Promise<void> {
  await runAction(async () => {
    await viewerController.purgeLocalOnly("logout");
    const res = await logout();
    state.workspaceListing = null;
    state.lastWorkspaceId = "";
    state.lastDeviceId = "";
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
    await refreshSnapshot();
    setBanner(
      `Opened "${doc.virtual_path}" strictly in Rust memory (${doc.access_mode}).`,
      null,
    );
  });
}

async function handleOpenInSecureViewer(documentSessionId: string): Promise<void> {
  await runAction(async () => {
    await viewerController.openDocument(
      documentSessionId,
      state.session?.session_id,
    );
  });
}

async function handleCloseDocument(documentSessionId: string): Promise<void> {
  await runAction(async () => {
    if (viewerController.getActiveDocumentSessionId() === documentSessionId) {
      await viewerController.closeActiveDocument({
        notifyRust: true,
        reason: "close_document",
      });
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
      void viewerController.purgeLocalOnly(`session_locked:${evt.reason}`);
      state.workspaceListing = null;
      setBanner(
        `Session locked (${evt.reason}): purged ${evt.purged_document_sessions} document session(s).`,
        null,
      );
      void refreshSnapshot();
    });
    await onSessionPurged((evt) => {
      void viewerController.purgeLocalOnly(`session_purged:${evt.reason}`);
      state.workspaceListing = null;
      state.lastWorkspaceId = "";
      state.lastDeviceId = "";
      setBanner(
        `Memory purge complete (${evt.reason}): scrubbed ${evt.purged_secret_targets} target(s).`,
        null,
      );
      void refreshSnapshot();
    });
    await refreshSnapshot();
  } catch (err) {
    setBanner(null, formatIpcError(err));
    render();
  }
}

void bootstrap();
