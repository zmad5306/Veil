import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ContextualModalController,
  JitAuthCancelledError,
} from "../src/jitAuth.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");
const DESKTOP_DIR = path.resolve(__dirname, "../..");

class MockDomNode {
  constructor(tagName) {
    this.tagName = String(tagName).toUpperCase();
    this.className = "";
    this.id = "";
    this.type = "";
    this.name = "";
    this.value = "";
    this.placeholder = "";
    this.title = "";
    this.disabled = false;
    this.autocomplete = "";
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this._textContent = "";
    this.focused = false;
  }

  get textContent() {
    if (this.children.length === 0) {
      return this._textContent;
    }
    return this._textContent + this.children.map((c) => c.textContent).join("");
  }

  set textContent(v) {
    this._textContent = String(v ?? "");
    this.children = [];
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  replaceChildren(...nodes) {
    this.children = [];
    this._textContent = "";
    for (const node of nodes) {
      this.appendChild(node);
    }
  }

  setAttribute(k, v) {
    this.attributes.set(String(k), String(v));
  }

  getAttribute(k) {
    return this.attributes.has(String(k)) ? this.attributes.get(String(k)) : null;
  }

  addEventListener(type, fn) {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }

  focus() {
    this.focused = true;
  }

  dispatch(type, extra = {}) {
    const event = {
      type,
      target: this,
      preventDefault() {},
      stopPropagation() {},
      ...extra,
    };
    const list = this.listeners.get(type) ?? [];
    for (const fn of list) {
      fn(event);
    }
  }
}

function installMockDocument() {
  const prevDoc = globalThis.document;
  globalThis.document = {
    createElement: (tag) => new MockDomNode(tag),
    createElementNS: (_ns, tag) => new MockDomNode(tag),
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  return () => {
    globalThis.document = prevDoc;
  };
}

function findAll(root, predicate, out = []) {
  if (!root || typeof root !== "object") {
    return out;
  }
  if (predicate(root)) {
    out.push(root);
  }
  if (Array.isArray(root.children)) {
    for (const child of root.children) {
      findAll(child, predicate, out);
    }
  }
  return out;
}

function collectText(node) {
  if (!node) {
    return "";
  }
  const own = typeof node._textContent === "string" ? node._textContent : "";
  const kids = Array.isArray(node.children)
    ? node.children.map((c) => collectText(c)).join(" ")
    : "";
  return `${own} ${kids}`.trim();
}

function makeSession(overrides = {}) {
  return {
    status: "authenticated",
    server_url: "https://veil.example.test",
    user_id: "usr_alice",
    username: "alice@veil.test",
    session_id: "sess_176_001",
    role: "member",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev_alice_1",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeTree(accessMode = "editable") {
  const fileEntry = {
    virtual_path: "/Q4 Board Packet/Readme.md",
    filename: "Readme.md",
    folder_path: "/Q4 Board Packet",
    resource_id: "res_readme_1",
    opaque_blob_id: "blob_readme_1.vblob",
    size_bytes: 256,
    mime_hint: "text/markdown",
    effective_permission: accessMode === "editable" ? "edit" : "view_only",
    permission_reason:
      accessMode === "editable" ? "capability_editable" : "capability_view_only",
    hydration: "hydrated",
    sync_status: "synced",
    conflict_blobs: [],
  };
  return {
    workspace_id: "ws_board_176",
    display_name: "Board Room",
    manifest_revision: 4,
    manifest_blob_id: "manifest_v4.vblob",
    access_mode: accessMode,
    purged_previous_document_sessions: 0,
    total_files: 1,
    editable_files: accessMode === "editable" ? 1 : 0,
    view_only_files: accessMode === "editable" ? 0 : 1,
    entries: [fileEntry],
    nodes: [
      {
        kind: "folder",
        name: "Q4 Board Packet",
        path: "/Q4 Board Packet",
        file_count: 1,
        conflict_count: 0,
        children: [
          {
            kind: "file",
            name: "Readme.md",
            virtual_path: "/Q4 Board Packet/Readme.md",
            resource_id: "res_readme_1",
            opaque_blob_id: "blob_readme_1.vblob",
            size_bytes: 256,
            mime_hint: "text/markdown",
            effective_permission:
              accessMode === "editable" ? "edit" : "view_only",
            permission_reason:
              accessMode === "editable"
                ? "capability_editable"
                : "capability_view_only",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          },
        ],
      },
    ],
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: "ws_board_176",
      watching: true,
      state: "synced",
      blob_states: {},
      active_conflicts: {},
    },
  };
}

async function flushMicrotasks() {
  await new Promise((resolve) => setTimeout(resolve, 15));
}

function createHarness({
  tree = makeTree("editable"),
  session = makeSession(),
  invokeHandler,
  jitHandler,
  displayBlocked = () => false,
} = {}) {
  const toasts = [];
  const banners = [];
  const jitCalls = [];
  const openDocCalls = [];
  const ipcCalls = [];
  let activeSession = session;
  let busy = false;
  let modalController = null;
  let lastModalConfig = null;

  modalController = new ContextualModalController(() => {});

  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      ipcCalls.push({ cmd, payload });
      if (invokeHandler) {
        return invokeHandler(cmd, payload);
      }
      if (cmd === "browse_workspace_tree") {
        return tree;
      }
      if (cmd === "discover_workspaces") {
        return { workspaces: [{ workspace_id: tree.workspace_id, source: "local" }] };
      }
      if (cmd === "get_workspace_sync_state") {
        return tree.sync_snapshot;
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };

  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  const controller = new WorkspaceBrowserController({
    getSession: () => activeSession,
    isBusy: () => busy,
    runAction: async (fn) => {
      try {
        await fn();
      } catch (err) {
        banners.push({ notice: null, error: String(err?.message ?? err) });
      }
    },
    setBanner: (notice, error) => {
      banners.push({ notice, error });
    },
    showToast: (message, tone) => {
      toasts.push({ message, tone });
    },
    openContextualModal: (cfg) => {
      lastModalConfig = cfg;
      modalController.open(cfg);
    },
    runWithJitAuth: async (options, actionFn) => {
      jitCalls.push(options);
      if (jitHandler) {
        return jitHandler(options, actionFn);
      }
      return actionFn();
    },
    refreshSnapshot: async () => {},
    onOpenDocument: async (...args) => {
      openDocCalls.push(args);
    },
    onCloseDocument: async () => {},
    isDisplayProtectionBlocked: () => displayBlocked(),
    requestRender: () => {},
  });

  const cleanup = () => {
    globalThis.window = prevWindow;
    globalThis.__TAURI_INTERNALS__ = prevTauri;
  };

  return {
    controller,
    modalController,
    toasts,
    banners,
    jitCalls,
    openDocCalls,
    ipcCalls,
    getLastModalConfig: () => lastModalConfig,
    setSession: (next) => {
      activeSession = next;
    },
    setBusy: (next) => {
      busy = Boolean(next);
    },
    cleanup,
  };
}

async function openWorkspaceViaForm(controller, workspaceId) {
  const root = controller.renderHubWorkspace();
  const form = findAll(root, (n) => n.tagName === "FORM")[0];
  const input = findAll(form, (n) => n.name === "workspace_id")[0];
  input.value = workspaceId;
  form.dispatch("submit");
  await flushMicrotasks();
}

test("[#176] Upload button gates on open editable workspace, runs JIT auth (vault + step-up), reloads tree preserving folder, and handles cancel & partial failures", async () => {
  const restoreDoc = installMockDocument();
  try {
    // 1. No workspace open -> warning toast, zero IPC or JIT auth.
    {
      const h = createHarness();
      try {
        const root = h.controller.renderHubWorkspace();
        const uploadBtn = findAll(
          root,
          (n) => n.getAttribute("data-hub-upload") === "true",
        )[0];
        assert.ok(uploadBtn, "Upload button should render in command bar");
        uploadBtn.dispatch("click");
        await flushMicrotasks();
        assert.equal(h.ipcCalls.length, 0);
        assert.equal(h.jitCalls.length, 0);
        assert.equal(h.toasts.length, 1);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("Open a workspace first"));
      } finally {
        h.cleanup();
      }
    }

    // 2. View-only workspace -> warning toast, zero upload IPC.
    {
      const viewTree = makeTree("view_only");
      const h = createHarness({ tree: viewTree });
      try {
        await openWorkspaceViaForm(h.controller, viewTree.workspace_id);
        h.toasts.length = 0;
        h.ipcCalls.length = 0;
        h.jitCalls.length = 0;

        const root = h.controller.renderHubWorkspace();
        const uploadBtn = findAll(
          root,
          (n) => n.getAttribute("data-hub-upload") === "true",
        )[0];
        uploadBtn.dispatch("click");
        await flushMicrotasks();

        assert.equal(h.ipcCalls.length, 0);
        assert.equal(h.jitCalls.length, 0);
        assert.equal(h.toasts.length, 1);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("view only"));
      } finally {
        h.cleanup();
      }
    }

    // 3. Editable workspace inside subfolder: multi-file happy path preserves folder & reloads tree.
    {
      const editableTree = makeTree("editable");
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd, payload) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            assert.deepEqual(payload, {
              request: {
                workspace_id: "ws_board_176",
                folder_path: "/Q4 Board Packet",
                device_id: undefined,
                expected_session_id: "sess_176_001",
              },
            });
            return {
              workspace_id: "ws_board_176",
              folder_path: "/Q4 Board Packet",
              cancelled: false,
              uploaded: [
                {
                  workspace_id: "ws_board_176",
                  resource_id: "res_up_1",
                  virtual_path: "/Q4 Board Packet/Brief.pdf",
                  filename: "Brief.pdf",
                  opaque_blob_id: "blob_up_1.vblob",
                  mime_type: "application/pdf",
                  plaintext_bytes: 1024,
                  ciphertext_bytes: 1500,
                  manifest_revision: 5,
                },
                {
                  workspace_id: "ws_board_176",
                  resource_id: "res_up_2",
                  virtual_path: "/Q4 Board Packet/Chart.png",
                  filename: "Chart.png",
                  opaque_blob_id: "blob_up_2.vblob",
                  mime_type: "image/png",
                  plaintext_bytes: 2048,
                  ciphertext_bytes: 2600,
                  manifest_revision: 6,
                },
              ],
              failed: [],
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.controller.navigateToFolder("/Q4 Board Packet");
        h.toasts.length = 0;
        h.jitCalls.length = 0;
        browseCount = 0;

        const root = h.controller.renderHubWorkspace();
        const uploadBtn = findAll(
          root,
          (n) => n.getAttribute("data-hub-upload") === "true",
        )[0];
        uploadBtn.dispatch("click");
        await flushMicrotasks();

        assert.equal(h.jitCalls[0].actionContext, "upload files");
        assert.equal(h.jitCalls[0].requiresVault, true);
        assert.equal(h.jitCalls[0].requiresStepUp, true);
        assert.equal(browseCount, 1, "workspace tree should reload after upload");
        assert.equal(
          h.controller.getCurrentFolderPath(),
          "/Q4 Board Packet",
          "current folder path must be preserved after reload",
        );
        assert.equal(h.toasts.length, 1);
        assert.equal(h.toasts[0].tone, "success");
        assert.equal(h.toasts[0].message, "Uploaded and encrypted 2 files.");
      } finally {
        h.cleanup();
      }
    }

    // 4. Picker cancelled -> quiet no-op (zero toasts, zero errors, zero reload).
    {
      const editableTree = makeTree("editable");
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            return {
              workspace_id: "ws_board_176",
              folder_path: "/",
              cancelled: true,
              uploaded: [],
              failed: [],
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.toasts.length = 0;
        h.banners.length = 0;
        browseCount = 0;

        await h.controller.handleUploadFiles();
        assert.equal(browseCount, 0);
        assert.equal(h.toasts.length, 0);
        assert.equal(h.banners.length, 0);
      } finally {
        h.cleanup();
      }
    }

    // 5. Partial failure -> warning toast + reload; total failure -> error toast + no reload.
    {
      const editableTree = makeTree("editable");
      let mode = "partial";
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            if (mode === "partial") {
              return {
                workspace_id: "ws_board_176",
                folder_path: "/",
                cancelled: false,
                uploaded: [
                  {
                    workspace_id: "ws_board_176",
                    resource_id: "res_ok",
                    virtual_path: "/Good.txt",
                    filename: "Good.txt",
                    opaque_blob_id: "blob_ok.vblob",
                    mime_type: "text/plain",
                    plaintext_bytes: 10,
                    ciphertext_bytes: 200,
                    manifest_revision: 5,
                  },
                ],
                failed: [
                  {
                    filename: "huge.bin",
                    code: "file_too_large",
                    reason: "File exceeds the maximum allowed size.",
                  },
                ],
              };
            }
            return {
              workspace_id: "ws_board_176",
              folder_path: "/",
              cancelled: false,
              uploaded: [],
              failed: [
                {
                  filename: "link.txt",
                  code: "unsupported_file_type",
                  reason: "Symbolic links and special files cannot be uploaded.",
                },
              ],
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.toasts.length = 0;
        browseCount = 0;

        await h.controller.handleUploadFiles();
        assert.equal(browseCount, 1);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("Uploaded and encrypted 1 file"));
        assert.ok(h.toasts[0].message.includes("1 failed"));
        assert.ok(h.toasts[0].message.includes("huge.bin"));

        mode = "all_failed";
        h.toasts.length = 0;
        browseCount = 0;
        await h.controller.handleUploadFiles();
        assert.equal(browseCount, 0);
        assert.equal(h.toasts[0].tone, "error");
        assert.ok(h.toasts[0].message.includes("link.txt"));
      } finally {
        h.cleanup();
      }
    }

    // 6. JIT auth cancel -> quiet exit with zero IPC calls and zero toasts.
    {
      const editableTree = makeTree("editable");
      let uploadInvoked = false;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            uploadInvoked = true;
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
        jitHandler: async (opts, actionFn) => {
          if (opts.actionContext === "upload files") {
            throw new JitAuthCancelledError();
          }
          return actionFn();
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.toasts.length = 0;
        h.banners.length = 0;
        await h.controller.handleUploadFiles();
        assert.equal(uploadInvoked, false);
        assert.equal(h.toasts.length, 0);
        assert.equal(h.banners.length, 0);
      } finally {
        h.cleanup();
      }
    }
  } finally {
    restoreDoc();
  }
});

test("[#176] + New Office document modal (.docx, .xlsx, .pptx) validates input, calls create_office_document via JIT auth, reloads tree, and opens in a new editor tab", async () => {
  const restoreDoc = installMockDocument();
  try {
    // 1. Gating: no workspace open & view-only workspace show warning toast without opening modal.
    {
      const h = createHarness();
      try {
        const root = h.controller.renderHubWorkspace();
        const newBtn = findAll(root, (n) => n.className.includes("hub-new-btn"))[0];
        newBtn.dispatch("click");
        const docxItem = findAll(root, (n) => n.getAttribute("data-new-item") === "docx")[0];
        docxItem.dispatch("click");
        assert.equal(h.modalController.isOpen(), false);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("Open a workspace first"));
      } finally {
        h.cleanup();
      }
    }

    {
      const viewTree = makeTree("view_only");
      const h = createHarness({ tree: viewTree });
      try {
        await openWorkspaceViaForm(h.controller, viewTree.workspace_id);
        h.toasts.length = 0;
        const root = h.controller.renderHubWorkspace();
        const newBtn = findAll(root, (n) => n.className.includes("hub-new-btn"))[0];
        newBtn.dispatch("click");
        const xlsxItem = findAll(root, (n) => n.getAttribute("data-new-item") === "xlsx")[0];
        xlsxItem.dispatch("click");
        assert.equal(h.modalController.isOpen(), false);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("view only"));
      } finally {
        h.cleanup();
      }
    }

    // 2. Editable workspace: exercise docx, xlsx, and pptx end-to-end via + New -> modal -> submit -> open tab.
    const cases = [
      {
        format: "docx",
        title: "Q4 Memo",
        expectedFilename: "Q4 Memo.docx",
        expectedMime:
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        expectedModalTitle: "New Document",
      },
      {
        format: "xlsx",
        title: "Budget 2026",
        expectedFilename: "Budget 2026.xlsx",
        expectedMime:
          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        expectedModalTitle: "New Spreadsheet",
      },
      {
        format: "pptx",
        title: "Board Review",
        expectedFilename: "Board Review.pptx",
        expectedMime:
          "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        expectedModalTitle: "New Presentation",
      },
    ];

    for (const tc of cases) {
      const editableTree = makeTree("editable");
      let createPayload = null;
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd, payload) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "create_office_document") {
            createPayload = payload;
            return {
              workspace_id: "ws_board_176",
              resource_id: `res_new_${tc.format}`,
              virtual_path: `/Q4 Board Packet/${tc.expectedFilename}`,
              filename: tc.expectedFilename,
              opaque_blob_id: `blob_${tc.format}.vblob`,
              mime_type: tc.expectedMime,
              ciphertext_bytes: 1400,
              manifest_revision: 5,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.controller.navigateToFolder("/Q4 Board Packet");
        h.toasts.length = 0;
        h.jitCalls.length = 0;
        browseCount = 0;

        const root = h.controller.renderHubWorkspace();
        const newBtn = findAll(root, (n) => n.className.includes("hub-new-btn"))[0];
        newBtn.dispatch("click");
        const itemBtn = findAll(
          root,
          (n) => n.getAttribute("data-new-item") === tc.format,
        )[0];
        assert.ok(itemBtn, `expected menu item for ${tc.format}`);
        itemBtn.dispatch("click");

        assert.equal(h.modalController.isOpen(), true);
        assert.equal(h.modalController.getActiveKind(), "new_office_document");
        let modal = h.modalController.renderModal();
        assert.ok(collectText(modal).includes(tc.expectedModalTitle));
        assert.ok(collectText(modal).includes("/Q4 Board Packet"));
        assert.equal(
          findAll(modal, (n) => n.tagName === "INPUT" && n.type === "password").length,
          0,
          "Contextual modal must NEVER render password inputs",
        );

        // Blank submit produces inline validation error without closing modal.
        findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
        assert.equal(h.modalController.isOpen(), true);
        modal = h.modalController.renderModal();
        const alertEl = findAll(modal, (n) => n.getAttribute("role") === "alert")[0];
        assert.ok(alertEl, "blank submit should display inline validation error");

        // Valid submit closes modal synchronously, runs JIT auth, creates doc, reloads tree, and opens tab.
        const input = findAll(
          modal,
          (n) => n.name === "office_document_title",
        )[0];
        input.value = tc.title;
        findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
        assert.equal(h.modalController.isOpen(), false);
        await flushMicrotasks();

        assert.equal(h.jitCalls[0].requiresVault, true);
        assert.equal(h.jitCalls[0].requiresStepUp, true);
        assert.deepEqual(createPayload, {
          request: {
            workspace_id: "ws_board_176",
            folder_path: "/Q4 Board Packet",
            title: tc.title,
            format: tc.format,
            device_id: undefined,
            expected_session_id: "sess_176_001",
          },
        });
        assert.equal(browseCount, 1);
        assert.equal(h.controller.getCurrentFolderPath(), "/Q4 Board Packet");
        assert.equal(h.toasts[0].tone, "success");
        assert.equal(h.toasts[0].message, `Created ‘${tc.expectedFilename}’.`);
        assert.equal(h.openDocCalls.length, 1);
        assert.deepEqual(h.openDocCalls[0], [
          "ws_board_176",
          `res_new_${tc.format}`,
          undefined,
          undefined,
          {
            effectivePermission: "edit",
            filename: tc.expectedFilename,
          },
        ]);
      } finally {
        h.cleanup();
      }
    }

    // 3. Reload failure after Office creation aborts onOpenDocument and preserves error banner.
    {
      const editableTree = makeTree("editable");
      let failBrowse = false;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            if (failBrowse) {
              throw new Error("network disconnected");
            }
            return editableTree;
          }
          if (cmd === "create_office_document") {
            return {
              workspace_id: "ws_board_176",
              resource_id: "res_new_docx",
              virtual_path: "/Draft.docx",
              filename: "Draft.docx",
              opaque_blob_id: "blob_draft.vblob",
              mime_type:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              ciphertext_bytes: 1200,
              manifest_revision: 5,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        failBrowse = true;
        await h.controller.createOfficeDocumentInCurrentFolder("docx", "Draft");
        assert.equal(h.openDocCalls.length, 0);
        assert.ok(h.banners.some((b) => b.error && b.error.includes("network disconnected")));
      } finally {
        h.cleanup();
      }
    }
  } finally {
    restoreDoc();
  }
});

test("[#176] Static security, CSP, stub-removal, zero-jargon, and capability-freeze audits pass", () => {
  const browserSrc = fs.readFileSync(
    path.join(UI_SRC_DIR, "workspaceBrowser.ts"),
    "utf8",
  );
  const jitSrc = fs.readFileSync(path.join(UI_SRC_DIR, "jitAuth.ts"), "utf8");
  const ipcSrc = fs.readFileSync(path.join(UI_SRC_DIR, "ipc.ts"), "utf8");

  // 1. Misleading Upload & Office "coming soon" stubs completely removed.
  assert.ok(
    !browserSrc.includes("Add files to your connected sync folder"),
    "Upload stub toast must be completely removed",
  );
  assert.ok(
    !browserSrc.includes("Creating blank"),
    "Office creation 'coming soon' stub must be completely removed",
  );

  // 2. Strict offline CSP invariants across modified UI files (code, excluding doc comments).
  for (const [name, rawSrc] of [
    ["workspaceBrowser.ts", browserSrc],
    ["jitAuth.ts", jitSrc],
    ["ipc.ts", ipcSrc],
  ]) {
    const src = rawSrc
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.ok(!src.includes("innerHTML"), `${name} must not use innerHTML`);
    assert.ok(!src.includes("outerHTML"), `${name} must not use outerHTML`);
    assert.ok(
      !src.includes("insertAdjacentHTML"),
      `${name} must not use insertAdjacentHTML`,
    );
    assert.ok(!src.includes(".style."), `${name} must not mutate .style.*`);
    assert.ok(
      !src.includes('setAttribute("style"'),
      `${name} must not set inline style attribute`,
    );
    assert.ok(
      !src.includes("window.prompt("),
      `${name} must not call window.prompt`,
    );
  }

  // 3. No crypto jargon in Story #176 user-facing strings (toast/modal copy).
  const storyCopyMatches = [
    ...browserSrc.matchAll(/notifyToast\(\s*(`[^`]+`|"[^"]+")/g),
    ...jitSrc.matchAll(/officeDocumentModalCopy[\s\S]*?^\}/gm),
  ].map((m) => m[0]);
  const combinedCopy = storyCopyMatches.join("\n");
  for (const jargon of ["AEAD", "DEK", "WKEK", "X25519", "ML-KEM", ".vblob"]) {
    assert.ok(
      !combinedCopy.includes(jargon),
      `User-facing copy must not contain crypto jargon: ${jargon}`,
    );
  }

  // 4. Frozen Tauri capabilities & CSP check: ZERO dialog:* or fs:* WebView permissions.
  const capJson = JSON.parse(
    fs.readFileSync(
      path.join(DESKTOP_DIR, "capabilities/desktop-core.json"),
      "utf8",
    ),
  );
  assert.deepEqual(capJson.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);
  for (const perm of capJson.permissions) {
    assert.ok(!String(perm).startsWith("dialog:"));
    assert.ok(!String(perm).startsWith("fs:"));
  }

  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_DIR, "tauri.conf.json"), "utf8"),
  );
  assert.equal(tauriConf.app.withGlobalTauri, false);
  assert.ok(String(tauriConf.app.security.csp).includes("default-src 'none'"));
  assert.ok(String(tauriConf.app.security.csp).includes("style-src 'self'"));
});

test("[#176] Regression: isBusy() guards, modal workspace pinning & access_mode re-check, and post-await session continuity", async () => {
  const restoreDoc = installMockDocument();
  try {
    // 1. isBusy() === true disables + New dropdown items, blocks already-open dropdown clicks,
    //    and blocks direct createOfficeDocumentInCurrentFolder calls with zero IPC/JIT calls.
    {
      const editableTree = makeTree("editable");
      let createCalls = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            return editableTree;
          }
          if (cmd === "create_office_document") {
            createCalls += 1;
            throw new Error("must not invoke create_office_document while busy");
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.jitCalls.length = 0;
        h.toasts.length = 0;

        // Open + New dropdown while idle, then flip busy = true before clicking item.
        const root = h.controller.renderHubWorkspace();
        const newBtn = findAll(root, (n) => n.className.includes("hub-new-btn"))[0];
        newBtn.dispatch("click");
        const docxItem = findAll(
          root,
          (n) => n.getAttribute("data-new-item") === "docx",
        )[0];
        assert.ok(docxItem);
        assert.equal(docxItem.disabled, false);

        h.setBusy(true);
        // Clicking the already-open dropdown item while busy must NOT open modal.
        docxItem.dispatch("click");
        assert.equal(h.modalController.isOpen(), false);

        // Rendering while busy sets disabled=true on + New button and menu items.
        h.setBusy(false);
        newBtn.dispatch("click"); // re-open dropdown
        h.setBusy(true);
        const busyRoot = h.controller.renderHubWorkspace();
        const busyItems = findAll(
          busyRoot,
          (n) => n.getAttribute("role") === "menuitem",
        );
        assert.ok(busyItems.length > 0);
        for (const item of busyItems) {
          assert.equal(item.disabled, true);
        }

        // Direct createOfficeDocumentInCurrentFolder call while busy makes zero IPC/JIT calls.
        await h.controller.createOfficeDocumentInCurrentFolder("docx", "RaceDoc");
        assert.equal(createCalls, 0);
        assert.equal(h.jitCalls.length, 0);
      } finally {
        h.cleanup();
      }
    }

    // 2. Switching workspace (to view_only or another editable workspace) while the "New Document"
    //    modal is open aborts creation on submit with zero IPC/JIT calls; direct call on view_only
    //    workspace warns and makes zero IPC calls.
    {
      const wsEditableA = makeTree("editable");
      const wsViewOnlyB = {
        ...makeTree("view_only"),
        workspace_id: "ws_viewonly_B",
        display_name: "Audit Archive",
      };
      const wsEditableC = {
        ...makeTree("editable"),
        workspace_id: "ws_editable_C",
        display_name: "Other Editable Room",
      };
      let createCalls = 0;
      const treesById = new Map([
        [wsEditableA.workspace_id, wsEditableA],
        [wsViewOnlyB.workspace_id, wsViewOnlyB],
        [wsEditableC.workspace_id, wsEditableC],
      ]);
      const h = createHarness({
        tree: wsEditableA,
        invokeHandler: async (cmd, payload) => {
          if (cmd === "browse_workspace_tree") {
            return treesById.get(payload.request.workspace_id);
          }
          if (cmd === "create_office_document") {
            createCalls += 1;
            throw new Error("must not create document after workspace switch");
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        for (const switchedTree of [wsViewOnlyB, wsEditableC]) {
          await h.controller.handleBrowseWorkspace(wsEditableA.workspace_id);
          const root = h.controller.renderHubWorkspace();
          const newBtn = findAll(root, (n) => n.className.includes("hub-new-btn"))[0];
          newBtn.dispatch("click");
          const docxItem = findAll(
            root,
            (n) => n.getAttribute("data-new-item") === "docx",
          )[0];
          docxItem.dispatch("click");
          assert.equal(h.modalController.isOpen(), true);

          // Switch active workspace while modal remains open.
          await h.controller.handleBrowseWorkspace(switchedTree.workspace_id);
          assert.equal(h.controller.getActiveTree().workspace_id, switchedTree.workspace_id);
          h.jitCalls.length = 0;
          h.toasts.length = 0;

          const modal = h.modalController.renderModal();
          const input = findAll(
            modal,
            (n) => n.name === "office_document_title",
          )[0];
          input.value = "StaleModalDoc";
          findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
          await flushMicrotasks();

          assert.equal(createCalls, 0);
          assert.equal(h.jitCalls.length, 0);
          assert.equal(h.openDocCalls.length, 0);
        }

        // Direct createOfficeDocumentInCurrentFolder on view_only workspace warns and aborts.
        await h.controller.handleBrowseWorkspace(wsViewOnlyB.workspace_id);
        assert.equal(h.controller.getActiveTree().access_mode, "view_only");
        h.toasts.length = 0;
        h.jitCalls.length = 0;
        await h.controller.createOfficeDocumentInCurrentFolder("xlsx", "Blocked");
        assert.equal(createCalls, 0);
        assert.equal(h.jitCalls.length, 0);
        assert.equal(h.toasts[0].tone, "warning");
        assert.ok(h.toasts[0].message.includes("view only"));
      } finally {
        h.cleanup();
      }
    }

    // 3a. Session locks mid-upload -> purges UI state with 0 toasts and 0 tree reloads.
    {
      const editableTree = makeTree("editable");
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            // Simulate session locking while upload IPC is in flight.
            h.setSession(makeSession({ status: "locked" }));
            return {
              workspace_id: editableTree.workspace_id,
              folder_path: "/",
              cancelled: false,
              uploaded: [
                {
                  workspace_id: editableTree.workspace_id,
                  resource_id: "res_secret",
                  virtual_path: "/Secret.pdf",
                  filename: "Secret.pdf",
                  opaque_blob_id: "blob_secret.vblob",
                  mime_type: "application/pdf",
                  plaintext_bytes: 100,
                  ciphertext_bytes: 256,
                  manifest_revision: 5,
                },
              ],
              failed: [],
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.toasts.length = 0;
        browseCount = 0;

        await h.controller.handleUploadFiles();
        assert.equal(h.controller.getActiveTree(), null);
        assert.equal(h.toasts.length, 0);
        assert.equal(browseCount, 0);
      } finally {
        h.cleanup();
      }
    }

    // 3b. Session ID switches mid-Office-create -> purges UI state with 0 toasts and 0 onOpenDocument.
    {
      const editableTree = makeTree("editable");
      let browseCount = 0;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            browseCount += 1;
            return editableTree;
          }
          if (cmd === "create_office_document") {
            // Simulate session switch while create_office_document IPC is in flight.
            h.setSession(makeSession({ session_id: "sess_176_002" }));
            return {
              workspace_id: editableTree.workspace_id,
              resource_id: "res_top_secret",
              virtual_path: "/TopSecret.docx",
              filename: "TopSecret.docx",
              opaque_blob_id: "blob_top_secret.vblob",
              mime_type:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              ciphertext_bytes: 1200,
              manifest_revision: 5,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        h.toasts.length = 0;
        browseCount = 0;

        await h.controller.createOfficeDocumentInCurrentFolder("docx", "TopSecret");
        assert.equal(h.controller.getActiveTree(), null);
        assert.equal(h.toasts.length, 0);
        assert.equal(browseCount, 0);
        assert.equal(h.openDocCalls.length, 0);
      } finally {
        h.cleanup();
      }
    }

    // 3c. Session ID switches during post-create tree reload -> purges UI state with 0 onOpenDocument.
    {
      const editableTree = makeTree("editable");
      let createdOnce = false;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            if (createdOnce) {
              h.setSession(makeSession({ session_id: "sess_176_003" }));
            }
            return editableTree;
          }
          if (cmd === "create_office_document") {
            createdOnce = true;
            return {
              workspace_id: editableTree.workspace_id,
              resource_id: "res_post_reload_switch",
              virtual_path: "/BoardMemo.docx",
              filename: "BoardMemo.docx",
              opaque_blob_id: "blob_memo.vblob",
              mime_type:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              ciphertext_bytes: 1200,
              manifest_revision: 5,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        await h.controller.createOfficeDocumentInCurrentFolder("docx", "BoardMemo");
        assert.equal(h.controller.getActiveTree(), null);
        assert.equal(h.openDocCalls.length, 0);
      } finally {
        h.cleanup();
      }
    }

    // 4a. Pinned initialSessionId is passed to expected_session_id even if session changes during JIT auth.
    {
      const editableTree = makeTree("editable");
      let capturedUploadExpectedSessionId = null;
      let capturedCreateExpectedSessionId = null;
      const h = createHarness({
        tree: editableTree,
        runWithJitAuth: async (_opts, action) => {
          // Simulate session switch occurring while JIT auth modal is active.
          h.setSession(makeSession({ session_id: "sess_switched_during_jit" }));
          return action();
        },
        invokeHandler: async (cmd, args) => {
          if (cmd === "browse_workspace_tree") {
            return editableTree;
          }
          if (cmd === "upload_workspace_files") {
            capturedUploadExpectedSessionId = args?.request?.expected_session_id ?? null;
            return {
              workspace_id: editableTree.workspace_id,
              folder_path: "/",
              cancelled: true,
              uploaded: [],
              failed: [],
            };
          }
          if (cmd === "create_office_document") {
            capturedCreateExpectedSessionId = args?.request?.expected_session_id ?? null;
            return {
              workspace_id: editableTree.workspace_id,
              resource_id: "res_pinned_check",
              virtual_path: "/Pinned.docx",
              filename: "Pinned.docx",
              opaque_blob_id: "blob_pinned.vblob",
              mime_type:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              ciphertext_bytes: 512,
              manifest_revision: 5,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        await h.controller.handleUploadFiles();
        assert.equal(
          capturedUploadExpectedSessionId,
          "sess_176_001",
          "upload must pass pinned initialSessionId instead of re-reading switched session",
        );

        // Reset session back to initial and verify Office create also passes pinned initialSessionId.
        h.setSession(makeSession({ session_id: "sess_176_001" }));
        await h.controller.handleBrowseWorkspace(editableTree.workspace_id);
        await h.controller.createOfficeDocumentInCurrentFolder("docx", "Pinned");
        assert.equal(
          capturedCreateExpectedSessionId,
          "sess_176_001",
          "createOfficeDocument must pass pinned initialSessionId instead of re-reading switched session",
        );
      } finally {
        h.cleanup();
      }
    }

    // 4b. Post-create effectivePermission derives from reloaded tree.access_mode ("view_only" if downgraded).
    {
      const editableTree = makeTree("editable");
      const downgradedTree = makeTree("view_only");
      let createdOnce = false;
      const h = createHarness({
        tree: editableTree,
        invokeHandler: async (cmd) => {
          if (cmd === "browse_workspace_tree") {
            return createdOnce ? downgradedTree : editableTree;
          }
          if (cmd === "create_office_document") {
            createdOnce = true;
            return {
              workspace_id: editableTree.workspace_id,
              resource_id: "res_downgraded",
              virtual_path: "/Downgraded.docx",
              filename: "Downgraded.docx",
              opaque_blob_id: "blob_downgraded.vblob",
              mime_type:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
              ciphertext_bytes: 900,
              manifest_revision: 6,
            };
          }
          throw new Error(`Unexpected cmd: ${cmd}`);
        },
      });
      try {
        await openWorkspaceViaForm(h.controller, editableTree.workspace_id);
        await h.controller.createOfficeDocumentInCurrentFolder("docx", "Downgraded");
        assert.equal(h.openDocCalls.length, 1);
        assert.equal(
          h.openDocCalls[0][4].effectivePermission,
          "view_only",
          "post-create open must derive effectivePermission from reloaded tree.access_mode",
        );
      } finally {
        h.cleanup();
      }
    }

    // 4c. ContextualModalController ignores submit on a closed/superseded modal form (this.active !== cfg).
    {
      const modalCtrl = new ContextualModalController(() => {});
      let firstConfirmCalls = 0;
      let secondConfirmCalls = 0;
      modalCtrl.open({
        kind: "new_office_document",
        format: "docx",
        folderLabel: "Workspace Root",
        onConfirm: () => {
          firstConfirmCalls += 1;
        },
      });
      const firstModal = modalCtrl.renderModal();
      assert.ok(firstModal);
      const firstInput = findAll(
        firstModal,
        (n) => n.name === "office_document_title",
      )[0];
      const firstForm = findAll(firstModal, (n) => n.tagName === "FORM")[0];
      firstInput.value = "StaleDoc";

      // Supersede with a second modal (so this.active !== firstCfg).
      modalCtrl.open({
        kind: "new_office_document",
        format: "xlsx",
        folderLabel: "Workspace Root",
        onConfirm: () => {
          secondConfirmCalls += 1;
        },
      });
      firstForm.dispatch("submit");
      await flushMicrotasks();
      assert.equal(firstConfirmCalls, 0);
      assert.equal(secondConfirmCalls, 0);
    }
  } finally {
    restoreDoc();
  }
});
