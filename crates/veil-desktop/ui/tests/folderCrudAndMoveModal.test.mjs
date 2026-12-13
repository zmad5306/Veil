import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  createWorkspaceFolder,
  deleteWorkspaceItem,
  formatIpcError,
  isFolderNotEmptyError,
  moveWorkspaceItem,
  parseIpcError,
  renameWorkspaceItem,
} from "../src/ipc.ts";
import {
  ContextualModalController,
  JitAuthCancelledError,
} from "../src/jitAuth.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import {
  formatFriendlyMoveError,
  MoveModalController,
} from "../src/moveModal.ts";
import {
  deriveTabIconKind,
  TabWorkspaceManager,
} from "../src/tabWorkspace.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";
import {
  buildDetailsInspectorModel,
  classifyMoveDestination,
  collectFolderHierarchy,
  countFolderSubtreeItems,
  filterWorkspaceHubItems,
  resolveSurvivingFolderPath,
  rewritePathAfterRenameOrMove,
} from "../src/workspaceHubModel.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

class MockClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  syncFromString(str) {
    this.set = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  add(...tokens) {
    for (const token of tokens) {
      if (token) this.set.add(token);
    }
    this.owner._className = Array.from(this.set).join(" ");
  }
  remove(...tokens) {
    for (const token of tokens) {
      this.set.delete(token);
    }
    this.owner._className = Array.from(this.set).join(" ");
  }
  toggle(token, force) {
    if (force === true) {
      this.add(token);
      return true;
    }
    if (force === false) {
      this.remove(token);
      return false;
    }
    if (this.set.has(token)) {
      this.remove(token);
      return false;
    }
    this.add(token);
    return true;
  }
  contains(token) {
    return this.set.has(token);
  }
}

class MockNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentElement = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this._textContent = "";
    this._className = "";
    this.classList = new MockClassList(this);
    this.value = "";
    this.type = "";
    this.name = "";
    this.title = "";
    this.disabled = false;
    this.tabIndex = 0;
    this.isConnected = true;
    this.focusedCount = 0;
  }
  get className() {
    return this._className;
  }
  set className(val) {
    this._className = String(val ?? "");
    this.classList.syncFromString(this._className);
  }
  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this._textContent + this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this._textContent = String(val ?? "");
    this.children = [];
  }
  get childNodes() {
    return this.children;
  }
  appendChild(child) {
    if (child && child.tagName === "#DOCUMENT-FRAGMENT") {
      for (const grandChild of [...child.children]) {
        this.appendChild(grandChild);
      }
      child.children = [];
      return child;
    }
    child.parentElement = this;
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
  remove() {
    if (!this.parentElement) return;
    const idx = this.parentElement.children.indexOf(this);
    if (idx >= 0) {
      this.parentElement.children.splice(idx, 1);
    }
    this.parentElement = null;
  }
  setAttribute(key, value) {
    this.attributes.set(key, String(value));
    if (key === "class") this.className = String(value);
    if (key === "id") this.id = String(value);
  }
  getAttribute(key) {
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }
  removeAttribute(key) {
    this.attributes.delete(key);
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, []);
    }
    this.listeners.get(type).push(fn);
  }
  focus() {
    this.focusedCount += 1;
    if (globalThis.document) {
      globalThis.document.activeElement = this;
    }
  }
  dispatch(type, extra = {}) {
    const evt = {
      type,
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      ...extra,
    };
    const handlers = this.listeners.get(type) ?? [];
    for (const handler of handlers) {
      handler(evt);
    }
    return evt;
  }
}

function installMockDocument() {
  const prevDoc = globalThis.document;
  const body = new MockNode("body");
  const mockDoc = {
    body,
    activeElement: body,
    createElement: (tag) => new MockNode(tag),
    createElementNS: (_ns, tag) => new MockNode(tag),
    createTextNode: (text) => {
      const n = new MockNode("#text");
      n._textContent = String(text ?? "");
      return n;
    },
    createDocumentFragment: () => new MockNode("#document-fragment"),
  };
  globalThis.document = mockDoc;
  return () => {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
    }
  };
}

function findAll(root, predicate, out = []) {
  if (!root) return out;
  if (predicate(root)) out.push(root);
  for (const child of root.children ?? []) {
    findAll(child, predicate, out);
  }
  return out;
}

function collectText(node) {
  return node ? node.textContent : "";
}

function createNestedTree(accessMode = "editable") {
  return {
    workspace_id: "ws_story181",
    display_name: "Finance Vault",
    manifest_revision: 5,
    manifest_blob_id: "blob_manifest_5",
    access_mode: accessMode,
    total_files: 4,
    total_folders: 5,
    editable_file_count: accessMode === "editable" ? 3 : 0,
    view_only_file_count: accessMode === "editable" ? 1 : 4,
    conflict_file_count: 0,
    nodes: [
      {
        kind: "folder",
        name: "Alpha",
        path: "/Alpha",
        file_count: 2,
        conflict_count: 0,
        children: [
          {
            kind: "folder",
            name: "Sub",
            path: "/Alpha/Sub",
            file_count: 1,
            conflict_count: 0,
            children: [
              {
                kind: "file",
                name: "Deep.docx",
                virtual_path: "/Alpha/Sub/Deep.docx",
                resource_id: "res_deep_1",
                opaque_blob_id: "blob_deep_1",
                size_bytes: 2048,
                mime_hint:
                  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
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
          {
            kind: "folder",
            name: "EmptyLeaf",
            path: "/Alpha/EmptyLeaf",
            file_count: 0,
            conflict_count: 0,
            children: [],
          },
          {
            kind: "file",
            name: "Plan.md",
            virtual_path: "/Alpha/Plan.md",
            resource_id: "res_plan_1",
            opaque_blob_id: "blob_plan_1",
            size_bytes: 1024,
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
      {
        kind: "folder",
        name: "Alpha2",
        path: "/Alpha2",
        file_count: 0,
        conflict_count: 0,
        children: [
          {
            kind: "folder",
            name: "NestedEmpty",
            path: "/Alpha2/NestedEmpty",
            file_count: 0,
            conflict_count: 0,
            children: [],
          },
        ],
      },
      {
        kind: "file",
        name: "Audit.pdf",
        virtual_path: "/Audit.pdf",
        resource_id: "res_pdf_1",
        opaque_blob_id: "blob_pdf_1",
        size_bytes: 4096,
        mime_hint: "application/pdf",
        effective_permission: "view_only",
        permission_reason:
          accessMode === "editable"
            ? "format_view_only"
            : "capability_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        kind: "file",
        name: "Notes.md",
        virtual_path: "/Notes.md",
        resource_id: "res_notes_1",
        opaque_blob_id: "blob_notes_1",
        size_bytes: 512,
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
    entries: [
      {
        name: "Deep.docx",
        folder_path: "/Alpha/Sub",
        virtual_path: "/Alpha/Sub/Deep.docx",
        resource_id: "res_deep_1",
        opaque_blob_id: "blob_deep_1",
        size_bytes: 2048,
        mime_hint:
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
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
      {
        name: "Plan.md",
        folder_path: "/Alpha",
        virtual_path: "/Alpha/Plan.md",
        resource_id: "res_plan_1",
        opaque_blob_id: "blob_plan_1",
        size_bytes: 1024,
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
      {
        name: "Audit.pdf",
        folder_path: "/",
        virtual_path: "/Audit.pdf",
        resource_id: "res_pdf_1",
        opaque_blob_id: "blob_pdf_1",
        size_bytes: 4096,
        mime_hint: "application/pdf",
        effective_permission: "view_only",
        permission_reason:
          accessMode === "editable"
            ? "format_view_only"
            : "capability_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Notes.md",
        folder_path: "/",
        virtual_path: "/Notes.md",
        resource_id: "res_notes_1",
        opaque_blob_id: "blob_notes_1",
        size_bytes: 512,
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
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: "ws_story181",
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };
}

function createSampleSession() {
  return {
    status: "authenticated",
    server_url: "https://veil.local",
    user_id: "usr_alice",
    username: "alice@veil.local",
    session_id: "sess_181",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev_181",
    open_document_sessions: [],
  };
}

test("Typed IPC wrappers and structured folder_not_empty error parsing follow Interface Contract #2", async () => {
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevWindow = globalThis.window;
  const calls = [];
  const mockInternals = {
    invoke: async (cmd, payload) => {
      calls.push({ cmd, payload });
      if (cmd === "create_workspace_folder") {
        return {
          workspace_id: payload.request.workspace_id,
          folder_path: "/Finance/2026/Q4",
          created_folders: ["/Finance", "/Finance/2026", "/Finance/2026/Q4"],
          manifest_revision: 6,
        };
      }
      if (cmd === "rename_workspace_item") {
        return {
          workspace_id: payload.request.workspace_id,
          item_kind: payload.request.item_kind,
          old_path: payload.request.current_path,
          new_path: "/Beta",
          updated_file_count: 2,
          updated_folder_count: 3,
          manifest_revision: 7,
        };
      }
      if (cmd === "move_workspace_item") {
        return {
          workspace_id: payload.request.workspace_id,
          item_kind: payload.request.item_kind,
          source_path: payload.request.source_path,
          destination_path: "/Alpha2/Notes.md",
          moved_file_count: 1,
          moved_folder_count: 0,
          manifest_revision: 8,
        };
      }
      if (cmd === "delete_workspace_item") {
        return {
          workspace_id: payload.request.workspace_id,
          item_kind: payload.request.item_kind,
          deleted_path: payload.request.target_path,
          deleted_file_count: 2,
          deleted_folder_count: 3,
          deleted_blob_count: 2,
          deleted_paths: ["/Alpha/Sub/Deep.docx", "/Alpha/Plan.md"],
          manifest_revision: 9,
        };
      }
      throw new Error(`Unexpected cmd ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockInternals };

  try {
    const created = await createWorkspaceFolder({
      workspace_id: "ws_1",
      parent_folder_path: "/",
      folder_name: "Finance/2026/Q4",
      expected_session_id: "sess_1",
    });
    assert.equal(created.folder_path, "/Finance/2026/Q4");
    assert.equal(created.created_folders.length, 3);

    const renamed = await renameWorkspaceItem({
      workspace_id: "ws_1",
      item_kind: "folder",
      current_path: "/Alpha",
      new_name: "Beta",
    });
    assert.equal(renamed.new_path, "/Beta");
    assert.equal(renamed.updated_folder_count, 3);

    const moved = await moveWorkspaceItem({
      workspace_id: "ws_1",
      item_kind: "file",
      source_path: "/Notes.md",
      destination_folder_path: "/Alpha2",
    });
    assert.equal(moved.destination_path, "/Alpha2/Notes.md");

    const deleted = await deleteWorkspaceItem({
      workspace_id: "ws_1",
      item_kind: "folder",
      target_path: "/Alpha",
      recursive: true,
    });
    assert.equal(deleted.deleted_blob_count, 2);

    assert.deepEqual(
      calls.map((c) => c.cmd),
      [
        "create_workspace_folder",
        "rename_workspace_item",
        "move_workspace_item",
        "delete_workspace_item",
      ],
    );

    // Structured folder_not_empty parsing + invalid count rejection
    const parsedValid = parseIpcError({
      code: "folder_not_empty",
      message: "Folder is not empty",
      child_file_count: 3,
      child_folder_count: 2,
      child_count: 5,
    });
    assert.equal(parsedValid.child_file_count, 3);
    assert.equal(parsedValid.child_folder_count, 2);
    assert.equal(parsedValid.child_count, 5);
    assert.equal(isFolderNotEmptyError(parsedValid), true);
    assert.equal(isFolderNotEmptyError({ code: "invalid_input", message: "x" }), false);

    const parsedInvalid = parseIpcError({
      code: "folder_not_empty",
      message: "bad counts",
      child_file_count: -1,
      child_folder_count: Number.NaN,
      child_count: Number.POSITIVE_INFINITY,
    });
    assert.equal(parsedInvalid.child_file_count, undefined);
    assert.equal(parsedInvalid.child_folder_count, undefined);
    assert.equal(parsedInvalid.child_count, undefined);

    const formattedWithCount = formatIpcError({
      code: "folder_not_empty",
      message: "raw",
      child_file_count: 2,
      child_folder_count: 1,
      child_count: 3,
    });
    assert.ok(formattedWithCount.includes("3 items"));
    assert.doesNotMatch(formattedWithCount, /manifest|blob|AEAD|WKEK/i);

    const formattedGeneric = formatIpcError({
      code: "folder_not_empty",
      message: "raw",
    });
    assert.ok(formattedGeneric.includes("not empty"));
  } finally {
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test("Pure workspaceHubModel helpers enforce strict slash boundaries, subtree counts, and empty-folder copy", () => {
  const tree = createNestedTree("editable");

  // 1. collectFolderHierarchy
  const hierarchy = collectFolderHierarchy(tree);
  assert.equal(hierarchy.path, "/");
  assert.equal(hierarchy.label, "Finance Vault");
  assert.equal(hierarchy.depth, 0);
  assert.deepEqual(
    hierarchy.children.map((c) => c.path),
    ["/Alpha", "/Alpha2"],
  );
  assert.deepEqual(
    hierarchy.children[0].children.map((c) => c.path),
    ["/Alpha/EmptyLeaf", "/Alpha/Sub"],
  );
  assert.deepEqual(
    hierarchy.children[1].children.map((c) => c.path),
    ["/Alpha2/NestedEmpty"],
  );

  // 2. classifyMoveDestination — strict trailing "/" boundary so /Alpha2 is NOT a descendant of /Alpha!
  assert.deepEqual(
    classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/"),
    { allowed: false, reason: "same_parent" },
  );
  assert.deepEqual(
    classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/Alpha"),
    { allowed: false, reason: "self" },
  );
  assert.deepEqual(
    classifyMoveDestination(
      { kind: "folder", virtualPath: "/Alpha" },
      "/Alpha/Sub",
    ),
    { allowed: false, reason: "descendant" },
  );
  assert.deepEqual(
    classifyMoveDestination(
      { kind: "folder", virtualPath: "/Alpha" },
      "/Alpha2",
    ),
    { allowed: true },
  );
  assert.deepEqual(
    classifyMoveDestination(
      { kind: "folder", virtualPath: "/Alpha" },
      "/Alpha2/NestedEmpty",
    ),
    { allowed: true },
  );
  assert.deepEqual(
    classifyMoveDestination({ kind: "file", virtualPath: "/Notes.md" }, "/"),
    { allowed: false, reason: "same_parent" },
  );
  assert.deepEqual(
    classifyMoveDestination(
      { kind: "file", virtualPath: "/Notes.md" },
      "/Alpha",
    ),
    { allowed: true },
  );

  // 3. countFolderSubtreeItems
  assert.deepEqual(countFolderSubtreeItems(tree, "/Alpha"), {
    fileCount: 2,
    folderCount: 2,
    totalCount: 4,
  });
  assert.deepEqual(countFolderSubtreeItems(tree, "/Alpha/EmptyLeaf"), {
    fileCount: 0,
    folderCount: 0,
    totalCount: 0,
  });
  assert.deepEqual(countFolderSubtreeItems(tree, "/Alpha2"), {
    fileCount: 0,
    folderCount: 1,
    totalCount: 1,
  });

  // 4. rewritePathAfterRenameOrMove — strict boundary check
  assert.equal(
    rewritePathAfterRenameOrMove("/Alpha/Sub/Deep.docx", "/Alpha", "/Beta", "folder"),
    "/Beta/Sub/Deep.docx",
  );
  assert.equal(
    rewritePathAfterRenameOrMove("/Alpha2/Doc.docx", "/Alpha", "/Beta", "folder"),
    null,
    "sibling folder /Alpha2 must NOT match prefix /Alpha",
  );
  assert.equal(
    rewritePathAfterRenameOrMove("/Notes.md", "/Notes.md", "/Archive/Notes.md", "file"),
    "/Archive/Notes.md",
  );
  assert.equal(
    rewritePathAfterRenameOrMove("/Notes.md/extra", "/Notes.md", "/X.md", "file"),
    null,
  );

  // 5. resolveSurvivingFolderPath
  assert.equal(resolveSurvivingFolderPath(tree, "/Alpha/Sub"), "/Alpha/Sub");
  assert.equal(resolveSurvivingFolderPath(tree, "/Alpha/Sub/Deleted"), "/Alpha/Sub");
  assert.equal(resolveSurvivingFolderPath(tree, "/Alpha/Deleted/Deep"), "/Alpha");
  assert.equal(resolveSurvivingFolderPath(tree, "/NonExistent/Child"), "/");

  // 6. Empty folder & subfolder-only folder copy
  const rootItems = filterWorkspaceHubItems(tree, {
    navSection: "my_files",
    currentFolderPath: "/",
    searchQuery: "",
    conflictsOnly: false,
    openDocs: [],
    recentEntries: [],
    syncSnapshot: tree.sync_snapshot,
  });
  const alpha2Item = rootItems.find((i) => i.virtualPath === "/Alpha2");
  assert.ok(alpha2Item);
  assert.equal(
    alpha2Item.sizeText,
    "1 folder",
    "folder containing only an empty subfolder must reflect subfolder count, not Empty folder",
  );

  const alphaChildren = filterWorkspaceHubItems(tree, {
    navSection: "my_files",
    currentFolderPath: "/Alpha",
    searchQuery: "",
    conflictsOnly: false,
    openDocs: [],
    recentEntries: [],
    syncSnapshot: tree.sync_snapshot,
  });
  const emptyLeaf = alphaChildren.find(
    (i) => i.virtualPath === "/Alpha/EmptyLeaf",
  );
  assert.ok(emptyLeaf);
  assert.ok(emptyLeaf.sizeText.includes("Empty folder"));
  assert.ok(emptyLeaf.sizeText.includes("0 items"));

  const details = buildDetailsInspectorModel(
    emptyLeaf,
    tree,
    undefined,
    createSampleSession(),
  );
  assert.ok(details.sizeText.includes("Empty folder"));
  assert.ok(details.sizeText.includes("0 items"));
});

test("WorkspaceBrowserController creates nested folders via create_workspace_folder with JIT auth, renders empty folders, renames, and deletes (proactive & reactive folder_not_empty)", async () => {
  const restoreDoc = installMockDocument();
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevWindow = globalThis.window;

  let activeTree = createNestedTree("editable");
  const session = createSampleSession();
  const ipcCalls = [];
  const jitCalls = [];
  const renamedEvents = [];
  const deletedEvents = [];
  const toasts = [];
  let failFirstEmptyDeleteWithNotEmpty = true;

  const mockInternals = {
    invoke: async (cmd, payload) => {
      ipcCalls.push({ cmd, request: payload?.request });
      if (cmd === "browse_workspace_tree") {
        return activeTree;
      }
      if (cmd === "get_workspace_sync_state") {
        return activeTree.sync_snapshot;
      }
      if (cmd === "wiki_create_page") {
        throw new Error("wiki_create_page must never be used for folder creation");
      }
      if (cmd === "create_workspace_folder") {
        const req = payload.request;
        const base = req.parent_folder_path === "/" ? "" : req.parent_folder_path;
        return {
          workspace_id: req.workspace_id,
          folder_path: `${base}/${req.folder_name}`,
          created_folders: [
            `${base}/Finance`,
            `${base}/Finance/2026`,
            `${base}/Finance/2026/Q4`,
          ],
          manifest_revision: activeTree.manifest_revision + 1,
        };
      }
      if (cmd === "rename_workspace_item") {
        const req = payload.request;
        const parent =
          req.current_path.lastIndexOf("/") <= 0
            ? ""
            : req.current_path.slice(0, req.current_path.lastIndexOf("/"));
        const newPath = `${parent}/${req.new_name}`;
        if (req.current_path === "/Alpha" && req.new_name === "Gamma") {
          activeTree = createNestedTree("editable");
          activeTree.nodes[0].name = "Gamma";
          activeTree.nodes[0].path = "/Gamma";
          activeTree.nodes[0].children[0].path = "/Gamma/Sub";
        }
        return {
          workspace_id: req.workspace_id,
          item_kind: req.item_kind,
          old_path: req.current_path,
          new_path: newPath,
          updated_file_count: 2,
          updated_folder_count: 3,
          manifest_revision: activeTree.manifest_revision + 1,
        };
      }
      if (cmd === "delete_workspace_item") {
        const req = payload.request;
        if (
          req.target_path === "/Alpha/EmptyLeaf" &&
          !req.recursive &&
          failFirstEmptyDeleteWithNotEmpty
        ) {
          failFirstEmptyDeleteWithNotEmpty = false;
          throw {
            code: "folder_not_empty",
            message: "Folder is not empty",
            child_file_count: 2,
            child_folder_count: 1,
            child_count: 3,
          };
        }
        if (req.target_path === "/Gamma") {
          activeTree = createNestedTree("editable");
          activeTree.nodes = activeTree.nodes.filter((n) => n.path !== "/Alpha");
        }
        return {
          workspace_id: req.workspace_id,
          item_kind: req.item_kind,
          deleted_path: req.target_path,
          deleted_file_count: req.recursive ? 2 : req.item_kind === "file" ? 1 : 0,
          deleted_folder_count: req.item_kind === "folder" ? (req.recursive ? 3 : 1) : 0,
          deleted_blob_count: 1,
          deleted_paths: [req.target_path],
          manifest_revision: activeTree.manifest_revision + 1,
        };
      }
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC cmd: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockInternals };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: (msg, tone) => {
        toasts.push({ msg, tone });
      },
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      runWithJitAuth: async (opts, fn) => {
        jitCalls.push(opts);
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onItemsRenamedOrMoved: (ws, kind, oldPath, newPath) => {
        renamedEvents.push({ ws, kind, oldPath, newPath });
      },
      onItemsDeleted: (ws, targetPath, kind) => {
        deletedEvents.push({ ws, targetPath, kind });
      },
      requestRender: () => {},
    });

    await controller.openWorkspaceById(activeTree.workspace_id, "dev_181");

    // 1. Empty nested folder empty-state renders "Empty folder"
    controller.navigateToFolder("/Alpha/EmptyLeaf");
    let root = controller.renderHubWorkspace();
    assert.ok(
      collectText(root).includes("Empty folder"),
      "browsing an empty folder must display Empty folder state",
    );

    // 2. Multi-segment nested folder creation inside /Alpha/EmptyLeaf preserves currentFolderPath & uses vault + step-up
    await controller.createFolderInCurrentFolder("Finance/2026/Q4");
    const createCall = ipcCalls.find((c) => c.cmd === "create_workspace_folder");
    assert.ok(createCall, "expected create_workspace_folder IPC call");
    assert.equal(createCall.request.parent_folder_path, "/Alpha/EmptyLeaf");
    assert.equal(createCall.request.folder_name, "Finance/2026/Q4");
    assert.equal(createCall.request.expected_session_id, "sess_181");
    assert.equal(controller.getCurrentFolderPath(), "/Alpha/EmptyLeaf");
    const createJit = jitCalls.find((j) =>
      j.actionContext.includes("Finance/2026/Q4"),
    );
    assert.ok(createJit);
    assert.equal(createJit.requiresVault, true);
    assert.equal(createJit.requiresStepUp, true);

    // 3. Reactive folder_not_empty fallback prompts confirmation with server counts and retries with recursive: true
    controller.navigateToFolder("/Alpha");
    root = controller.renderHubWorkspace();
    const emptyLeafRow = findAll(
      root,
      (n) =>
        n.tagName === "TR" &&
        n.getAttribute("data-item-key") === "folder:/Alpha/EmptyLeaf",
    )[0];
    assert.ok(emptyLeafRow);
    emptyLeafRow.dispatch("contextmenu");
    const delBtn = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "delete",
    )[0];
    assert.ok(delBtn);
    delBtn.dispatch("click");
    // First confirm (proactively thought empty -> sends without recursive: true)
    let deleteModal = modalCtrl.renderModal();
    assert.ok(deleteModal);
    findAll(deleteModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    // Reactive fallback should now have opened a second delete_confirm modal with server counts!
    assert.equal(modalCtrl.isOpen(), true);
    deleteModal = modalCtrl.renderModal();
    const warningText = collectText(deleteModal);
    assert.ok(
      warningText.includes("2 files") && warningText.includes("1 subfolder"),
      `reactive folder_not_empty modal must show server item counts, got: ${warningText}`,
    );
    // Confirm recursive delete
    findAll(deleteModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    const deleteCallsForLeaf = ipcCalls.filter(
      (c) =>
        c.cmd === "delete_workspace_item" &&
        c.request.target_path === "/Alpha/EmptyLeaf",
    );
    assert.equal(deleteCallsForLeaf.length, 2);
    assert.equal(deleteCallsForLeaf[0].request.recursive, undefined);
    assert.equal(deleteCallsForLeaf[1].request.recursive, true);
    assert.ok(
      deletedEvents.some(
        (e) => e.targetPath === "/Alpha/EmptyLeaf" && e.kind === "folder",
      ),
    );

    // 4. Rename folder while browsing descendant syncs currentFolderPath & notifies host
    controller.navigateToFolder("/Alpha/Sub");
    const alphaItem = {
      key: "folder:/Alpha",
      kind: "folder",
      iconKind: "folder",
      name: "Alpha",
      virtualPath: "/Alpha",
      folderPath: "/",
      sizeBytes: 0,
      fileCount: 2,
      conflictCount: 0,
      mimeHint: "inode/directory",
      effectivePermission: "edit",
      permissionReason: "capability_editable",
      syncStatus: "synced",
      hasConflict: false,
      isOpen: false,
      modifiedText: "—",
      sizeText: "2 items",
      accessLabel: "Editable",
      accessTooltip: "",
    };
    await controller.handleRenameItem(alphaItem, "Gamma");
    assert.equal(
      controller.getCurrentFolderPath(),
      "/Gamma/Sub",
      "renaming ancestor folder must rewrite currentFolderPath",
    );
    assert.ok(
      renamedEvents.some(
        (e) =>
          e.oldPath === "/Alpha" &&
          e.newPath === "/Gamma" &&
          e.kind === "folder",
      ),
    );

    // 5. Proactive non-empty folder delete confirmation & surviving ancestor fallback
    controller.navigateToFolder("/");
    root = controller.renderHubWorkspace();
    const gammaRow = findAll(
      root,
      (n) =>
        n.tagName === "TR" &&
        n.getAttribute("data-item-key") === "folder:/Gamma",
    )[0];
    assert.ok(gammaRow);
    gammaRow.dispatch("contextmenu");
    const gammaDelBtn = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "delete",
    )[0];
    gammaDelBtn.dispatch("click");
    const proactiveModal = modalCtrl.renderModal();
    const proactiveText = collectText(proactiveModal);
    assert.ok(
      proactiveText.includes("2 files") && proactiveText.includes("2 subfolders"),
      `proactive non-empty folder delete modal must show subtree counts, got: ${proactiveText}`,
    );
    // Navigate inside /Gamma/Sub before confirming to verify surviving ancestor fallback!
    controller.navigateToFolder("/Gamma/Sub");
    findAll(proactiveModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(
      controller.getCurrentFolderPath(),
      "/",
      "deleting currently browsed ancestor folder must step up to nearest surviving ancestor",
    );
  } finally {
    restoreDoc();
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test("MoveModalController renders nested hierarchy, disables invalid destinations (preserving /Alpha2), traps Tab focus, handles Escape/focus restoration, and guards JIT cancellation", async () => {
  const restoreDoc = installMockDocument();
  try {
    const tree = createNestedTree("editable");
    const triggerBtn = document.createElement("button");
    triggerBtn.focus();

    let stateChangeCount = 0;
    const toasts = [];
    const moveRequests = [];
    const completedMoves = [];
    const cancelledReasons = [];
    let deferMoveResolve = null;

    const modal = new MoveModalController({
      moveWorkspaceItem: (req) => {
        moveRequests.push(req);
        if (deferMoveResolve) {
          return new Promise((resolve) => {
            deferMoveResolve = resolve;
          });
        }
        return Promise.resolve({
          workspace_id: req.workspace_id,
          item_kind: req.item_kind,
          source_path: req.source_path,
          destination_path:
            req.destination_folder_path === "/"
              ? "/Alpha"
              : `${req.destination_folder_path}/Alpha`,
          moved_file_count: 2,
          moved_folder_count: 3,
          manifest_revision: 12,
        });
      },
      runWithJitAuth: async (opts, fn) => {
        assert.equal(opts.requiresVault, true);
        assert.equal(opts.requiresStepUp, true);
        return fn();
      },
      getDeviceId: () => "dev_181",
      getExpectedSessionId: () => "sess_181",
      onStateChanged: () => {
        stateChangeCount += 1;
      },
      onToast: (msg, tone) => {
        toasts.push({ msg, tone });
      },
      onMoveCompleted: (res) => {
        completedMoves.push(res);
      },
      cancelJitPrompt: (reason) => {
        cancelledReasons.push(reason);
      },
    });

    modal.open({
      workspaceId: tree.workspace_id,
      itemKind: "folder",
      itemName: "Alpha",
      sourcePath: "/Alpha",
      tree,
    });
    assert.equal(modal.isOpen(), true);
    assert.ok(stateChangeCount > 0);

    const rendered = modal.renderModal();
    assert.ok(rendered);
    const dialog = findAll(
      rendered,
      (n) => n.getAttribute("role") === "dialog",
    )[0];
    assert.ok(dialog);
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.equal(dialog.getAttribute("aria-labelledby"), "move-modal-title");
    assert.equal(dialog.tabIndex, -1);

    // Verify nested <ul> structure
    const nestedLists = findAll(rendered, (n) =>
      n.classList.contains("move-tree-children"),
    );
    assert.ok(nestedLists.length >= 2, "expected nested <ul> hierarchy");

    // Verify destination button states
    const destButtons = findAll(
      rendered,
      (n) => n.getAttribute("data-move-destination") !== null,
    );
    const byPath = new Map(
      destButtons.map((b) => [b.getAttribute("data-move-destination"), b]),
    );

    // Root "/" is current parent of "/Alpha" -> disabled with "Current location"
    assert.equal(byPath.get("/").disabled, true);
    assert.equal(byPath.get("/").getAttribute("aria-disabled"), "true");
    assert.ok(collectText(byPath.get("/")).includes("Current location"));

    // "/Alpha" is self -> disabled with "Current folder"
    assert.equal(byPath.get("/Alpha").disabled, true);
    assert.equal(byPath.get("/Alpha").getAttribute("aria-disabled"), "true");
    assert.ok(collectText(byPath.get("/Alpha")).includes("Current folder"));

    // "/Alpha/Sub" and "/Alpha/EmptyLeaf" are descendants -> disabled with "Inside folder"
    assert.equal(byPath.get("/Alpha/Sub").disabled, true);
    assert.ok(collectText(byPath.get("/Alpha/Sub")).includes("Inside folder"));
    assert.equal(byPath.get("/Alpha/EmptyLeaf").disabled, true);

    // "/Alpha2" and "/Alpha2/NestedEmpty" MUST be enabled!
    assert.equal(byPath.get("/Alpha2").disabled, false);
    assert.equal(byPath.get("/Alpha2/NestedEmpty").disabled, false);

    // Focus trap: Tab from last focusable wraps to first; Shift+Tab from first wraps to last
    const closeBtn = findAll(
      rendered,
      (n) => n.getAttribute("data-move-action") === "close",
    )[0];
    const cancelBtn = findAll(
      rendered,
      (n) => n.getAttribute("data-move-action") === "cancel",
    )[0];
    cancelBtn.focus();
    const tabEvt = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabEvt.defaultPrevented, true);
    assert.strictEqual(document.activeElement, closeBtn);

    closeBtn.focus();
    const shiftTabEvt = dialog.dispatch("keydown", {
      key: "Tab",
      shiftKey: true,
    });
    assert.equal(shiftTabEvt.defaultPrevented, true);
    assert.strictEqual(document.activeElement, cancelBtn);

    // Escape closes and restores focus to triggerBtn
    const focusBeforeClose = triggerBtn.focusedCount;
    dialog.dispatch("keydown", { key: "Escape" });
    assert.equal(modal.isOpen(), false);
    assert.equal(triggerBtn.focusedCount, focusBeforeClose + 1);

    // Re-open, select "/Alpha2", submit move
    modal.open({
      workspaceId: tree.workspace_id,
      itemKind: "folder",
      itemName: "Alpha",
      sourcePath: "/Alpha",
      tree,
    });
    assert.equal(modal.selectDestination("/Alpha/Sub"), false);
    assert.equal(modal.selectDestination("/Alpha2"), true);
    const renderedSelected = modal.renderModal();
    const confirmBtn = findAll(
      renderedSelected,
      (n) => n.getAttribute("data-move-action") === "confirm",
    )[0];
    assert.equal(confirmBtn.disabled, false);

    // Verify busy guard blocks Escape while submitting, then completes cleanly
    deferMoveResolve = () => {};
    const pendingSubmit = modal.submitMove();
    assert.equal(modal.isBusy(), true);
    const busyRender = modal.renderModal();
    const busyDialog = findAll(
      busyRender,
      (n) => n.getAttribute("role") === "dialog",
    )[0];
    busyDialog.dispatch("keydown", { key: "Escape" });
    assert.equal(modal.isOpen(), true, "Escape must be blocked while submitting");

    deferMoveResolve({
      workspace_id: tree.workspace_id,
      item_kind: "folder",
      source_path: "/Alpha",
      destination_path: "/Alpha2/Alpha",
      moved_file_count: 2,
      moved_folder_count: 3,
      manifest_revision: 12,
    });
    const ok = await pendingSubmit;
    assert.equal(ok, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(moveRequests.length, 1);
    assert.equal(moveRequests[0].destination_folder_path, "/Alpha2");
    assert.equal(completedMoves.length, 1);
    assert.ok(toasts.some((t) => t.msg.includes("Moved ‘Alpha’ to /Alpha2")));

    // Verify stale generation + JIT cancellation guard
    let jitAbortReject = null;
    const modalWithSlowJit = new MoveModalController({
      moveWorkspaceItem: async () => {
        throw new Error("should not run after close");
      },
      runWithJitAuth: (_opts, _fn) =>
        new Promise((_resolve, reject) => {
          jitAbortReject = reject;
        }),
      getDeviceId: () => "dev_181",
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (reason) => {
        cancelledReasons.push(reason);
        jitAbortReject?.(new JitAuthCancelledError(reason));
      },
    });
    modalWithSlowJit.open({
      workspaceId: tree.workspace_id,
      itemKind: "file",
      itemName: "Notes.md",
      sourcePath: "/Notes.md",
      tree,
    });
    modalWithSlowJit.selectDestination("/Alpha");
    const abortedSubmit = modalWithSlowJit.submitMove();
    modalWithSlowJit.close("session_locked");
    assert.equal(await abortedSubmit, false);
    assert.ok(cancelledReasons.includes("session_locked"));

    // Friendly error formatting has zero crypto jargon
    const errMsg = formatFriendlyMoveError(
      { code: "storage_conflict", message: "etag conflict" },
      "folder",
    );
    assert.doesNotMatch(errMsg, /AEAD|HKDF|WKEK|DEK|manifest|blob/i);
  } finally {
    restoreDoc();
  }
});

test("ContextualModalController traps Tab focus, restores focus on close, and renders recursive delete counts", () => {
  const restoreDoc = installMockDocument();
  try {
    const trigger = document.createElement("button");
    trigger.focus();

    const ctrl = new ContextualModalController(() => {});
    ctrl.open({
      kind: "delete_confirm",
      itemName: "Alpha",
      itemKind: "folder",
      childFileCount: 3,
      childFolderCount: 2,
      confirmLabel: "Delete Folder & Contents",
      onConfirm: () => {},
    });

    const backdrop = ctrl.renderModal();
    const dialog = findAll(
      backdrop,
      (n) => n.getAttribute("role") === "dialog",
    )[0];
    assert.ok(dialog);
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.ok(collectText(dialog).includes("3 files and 2 subfolders"));
    assert.ok(collectText(dialog).includes("Delete Folder & Contents"));

    const confirmBtn = findAll(
      backdrop,
      (n) => n.getAttribute("data-crud-confirm") === "true",
    )[0];
    const closeBtn = findAll(
      backdrop,
      (n) => n.getAttribute("aria-label") === "Close Delete Folder",
    )[0];
    confirmBtn.focus();
    const tabEvt = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabEvt.defaultPrevented, true);
    assert.strictEqual(document.activeElement, closeBtn);

    const beforeFocus = trigger.focusedCount;
    ctrl.close();
    assert.equal(trigger.focusedCount, beforeFocus + 1);
  } finally {
    restoreDoc();
  }
});

test("TabWorkspaceManager.updateTabMeta updates filename, virtualPath, iconKind, header chrome, search aria-label, and share button title", () => {
  const restoreDoc = installMockDocument();
  try {
    let stateChanges = 0;
    const manager = new TabWorkspaceManager({
      onStateChanged: () => {
        stateChanges += 1;
      },
      onCloseTabConfirmed: () => {},
    });
    const desc = {
      tabId: "doc_sess_1",
      documentSessionId: "doc_sess_1",
      workspaceId: "ws_1",
      resourceId: "res_1",
      filename: "Plan.md",
      virtualPath: "/Alpha/Plan.md",
      mimeHint: "text/markdown",
      iconKind: "md",
      kind: "wiki",
      accessMode: "editable",
      dirty: false,
      zoom: 1,
      statusSummary: "Saved",
      watermarkVerified: true,
      tamperLocked: false,
    };
    const bodyEl = document.createElement("div");
    const refs = manager.createDocumentTabPane(desc, bodyEl);
    manager.openOrFocusTab(desc, refs.paneEl);

    const updated = manager.updateTabMeta("doc_sess_1", {
      filename: "Summary.docx",
      virtualPath: "/Archive/Summary.docx",
      iconKind: "docx",
    });
    assert.equal(updated, true);
    assert.ok(stateChanges >= 2);
    const tab = manager.getTab("doc_sess_1");
    assert.equal(tab.filename, "Summary.docx");
    assert.equal(tab.virtualPath, "/Archive/Summary.docx");
    assert.equal(tab.iconKind, "docx");
    assert.equal(refs.titleEl.textContent, "Summary.docx");
    assert.equal(refs.titleEl.title, "/Archive/Summary.docx");
    assert.equal(
      refs.searchInputEl.getAttribute("aria-label"),
      "Find in Summary.docx",
    );
    assert.equal(refs.shareBtn.title, "Share Summary.docx");
    assert.equal(refs.iconWrapEl.getAttribute("data-icon-kind"), "docx");
  } finally {
    restoreDoc();
  }
});

test("Empty nested folders render in List & Grid views and breadcrumbs; read-only workspace blocks CRUD; move completion syncs currentFolderPath", async () => {
  const restoreDoc = installMockDocument();
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevWindow = globalThis.window;

  const editableTree = createNestedTree("editable");
  const movedTree = createNestedTree("editable");
  // Simulate /Alpha moved into /Alpha2/Alpha
  const movedAlpha = movedTree.nodes.shift();
  movedAlpha.path = "/Alpha2/Alpha";
  movedAlpha.children[0].path = "/Alpha2/Alpha/Sub";
  movedTree.nodes[0].children.push(movedAlpha);

  const readOnlyTree = createNestedTree("view_only");
  let activeTree = editableTree;
  const session = createSampleSession();
  const ipcCalls = [];
  const movedEvents = [];

  const mockInternals = {
    invoke: async (cmd, payload) => {
      ipcCalls.push({ cmd, request: payload?.request });
      if (cmd === "browse_workspace_tree") return activeTree;
      if (cmd === "get_workspace_sync_state") return activeTree.sync_snapshot;
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC cmd: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockInternals };

  try {
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onItemsRenamedOrMoved: (ws, kind, oldPath, newPath) => {
        movedEvents.push({ ws, kind, oldPath, newPath });
      },
      requestRender: () => {},
    });

    await controller.openWorkspaceById(editableTree.workspace_id, "dev_181");
    controller.navigateToFolder("/Alpha");
    let root = controller.renderHubWorkspace();
    assert.ok(collectText(root).includes("EmptyLeaf"));
    assert.ok(collectText(root).includes("Empty folder (0 items)"));

    // Grid view also renders EmptyLeaf cleanly
    controller.setViewMode("grid");
    root = controller.renderHubWorkspace();
    assert.ok(collectText(root).includes("EmptyLeaf"));
    assert.ok(collectText(root).includes("Empty folder (0 items)"));

    // Breadcrumbs reflect nested path
    controller.navigateToFolder("/Alpha/Sub");
    root = controller.renderHubWorkspace();
    const breadcrumbText = collectText(root);
    assert.ok(breadcrumbText.includes("Alpha") && breadcrumbText.includes("Sub"));

    // Moving ancestor /Alpha -> /Alpha2/Alpha rewrites currentFolderPath to /Alpha2/Alpha/Sub
    activeTree = movedTree;
    await controller.handleMoveCompleted({
      workspace_id: editableTree.workspace_id,
      item_kind: "folder",
      source_path: "/Alpha",
      destination_path: "/Alpha2/Alpha",
      moved_file_count: 2,
      moved_folder_count: 3,
      manifest_revision: 10,
    });
    assert.equal(controller.getCurrentFolderPath(), "/Alpha2/Alpha/Sub");
    assert.deepEqual(movedEvents, [
      {
        ws: editableTree.workspace_id,
        kind: "folder",
        oldPath: "/Alpha",
        newPath: "/Alpha2/Alpha",
      },
    ]);

    // Read-only workspace disables Rename, Move, and Delete and rejects programmatic calls without IPC
    activeTree = readOnlyTree;
    await controller.openWorkspaceById(readOnlyTree.workspace_id, "dev_181");
    controller.setViewMode("list");
    root = controller.renderHubWorkspace();
    const notesRow = findAll(
      root,
      (n) => n.tagName === "TR" && collectText(n).includes("Notes.md"),
    )[0];
    assert.ok(notesRow);
    notesRow.dispatch("contextmenu");
    for (const action of ["rename", "move", "delete"]) {
      const btn = findAll(
        root,
        (n) => n.getAttribute("data-context-action") === action,
      )[0];
      assert.ok(btn, `expected ${action} menu button`);
      assert.equal(btn.disabled, true, `${action} must be disabled in view_only workspace`);
    }
    const callsBefore = ipcCalls.length;
    await controller.createFolderInCurrentFolder("Blocked");
    assert.equal(ipcCalls.length, callsBefore);
  } finally {
    restoreDoc();
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test("Static security, CSP, CSS token, zero-stub, open-tab hygiene, and branding audits pass for Story #181", () => {
  const srcFiles = fs
    .readdirSync(UI_SRC_DIR)
    .filter((f) => f.endsWith(".ts"));

  for (const file of srcFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
    assert.doesNotMatch(
      codeOnly,
      /not yet enabled|coming soon/i,
      `${file} must contain zero legacy "not yet enabled" or "coming soon" stubs`,
    );
    assert.doesNotMatch(
      raw,
      /Veil Office Suite/i,
      `${file} must preserve "Veil" branding`,
    );
  }

  // Strict moveModal.ts CSP / security / zero-jargon audit
  const moveModalSrc = fs.readFileSync(
    path.join(UI_SRC_DIR, "moveModal.ts"),
    "utf8",
  );
  const moveModalCode = moveModalSrc
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
  assert.doesNotMatch(moveModalCode, /import\s+["'][^"']+\.css["']/);
  assert.doesNotMatch(
    moveModalCode,
    /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB|fetch\s*\(|Date\.now)\b/,
  );
  assert.doesNotMatch(moveModalCode, /window\.prompt\b/);
  assert.doesNotMatch(
    moveModalCode,
    /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']/,
  );
  assert.doesNotMatch(moveModalCode, /type\s*=\s*["']password["']/);
  assert.doesNotMatch(
    moveModalCode,
    /\b(AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|\.vblob)\b/,
  );

  // Strict moveModal.css token & @media print audit
  const moveModalCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "moveModal.css"),
    "utf8",
  );
  const cssNoComments = moveModalCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(
    cssNoComments,
    /#[0-9a-fA-F]{3,8}\b|rgba?\(/,
    "moveModal.css must use semantic CSS tokens only (zero bare hex/rgb/rgba)",
  );
  assert.match(
    cssNoComments,
    /@media\s+print[\s\S]*\.move-modal-backdrop[\s\S]*\.move-modal[\s\S]*display:\s*none\s*!important/,
    "moveModal.css must suppress modal in @media print",
  );

  // Verify zero Readme.md hack remains in workspaceBrowser.ts
  const browserSrc = fs.readFileSync(
    path.join(UI_SRC_DIR, "workspaceBrowser.ts"),
    "utf8",
  );
  assert.doesNotMatch(
    browserSrc,
    /Readme\.md/,
    "workspaceBrowser.ts must not contain legacy Readme.md folder creation hack",
  );

  // Verify main.ts wires moveModal.css, MoveModalController, teardown hooks, and open-tab delete/rename hygiene
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(mainSrc, /import\s+["']\.\/moveModal\.css["']/);
  assert.match(mainSrc, /new MoveModalController\(/);
  assert.match(mainSrc, /moveModal\.renderModal\(\)/);
  assert.match(mainSrc, /moveModal\.isOpen\(\)/);
  assert.match(mainSrc, /moveModal\.close\(/);
  assert.match(mainSrc, /closeDocumentTabsForDeletedPaths/);
  assert.match(mainSrc, /syncOpenTabsAfterRenameOrMove/);
  assert.match(mainSrc, /closeDocumentSession\(/);

  // Iteration 2 static audit checks on main.ts:
  // 1. closeDocumentTabsForDeletedPaths uses direct per-kind close IPC + closeDocumentSession fallback
  //    (never controller.closeActiveDocument({ notifyRust: true }) which swallows errors & leaks banners)
  const deleteFnStart = mainSrc.indexOf(
    "async function closeDocumentTabsForDeletedPaths(",
  );
  const renameFnStart = mainSrc.indexOf(
    "async function syncOpenTabsAfterRenameOrMove(",
  );
  assert.ok(deleteFnStart >= 0 && renameFnStart > deleteFnStart);
  const deleteFnBody = mainSrc.slice(deleteFnStart, renameFnStart);
  const deleteFnCode = deleteFnBody
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
  assert.doesNotMatch(
    deleteFnCode,
    /closeActiveDocument\s*\(/,
    "closeDocumentTabsForDeletedPaths must not call controller.closeActiveDocument (swallows errors & leaks error banners)",
  );
  assert.match(deleteFnBody, /purgeLocalOnly\("item_deleted"/);
  assert.match(deleteFnBody, /finally\s*\{[\s\S]*entry\.controller\.dispose\(\)/);
  assert.match(deleteFnBody, /lokCloseDocument\(/);
  assert.match(deleteFnBody, /editorIoCloseDocument\(/);
  assert.match(deleteFnBody, /closeViewOnlyDocument\(/);
  assert.match(deleteFnBody, /closeDocumentSession\(\{\s*document_session_id:\s*docId\s*\}\)/);

  // 2. syncOpenTabsAfterRenameOrMove syncs wiki activeVirtualPath and avoids stale mimeHint on extension changes
  const escapeFnStart = mainSrc.indexOf("function handleGlobalEscapeKey(");
  assert.ok(escapeFnStart > renameFnStart);
  const renameFnBody = mainSrc.slice(renameFnStart, escapeFnStart);
  assert.match(
    renameFnBody,
    /syncActiveVirtualPath\(/,
    "syncOpenTabsAfterRenameOrMove must call entry.controller.syncActiveVirtualPath",
  );
  assert.match(
    renameFnBody,
    /effectiveMimeHint[\s\S]*deriveTabIconKind\(/,
    "syncOpenTabsAfterRenameOrMove must avoid passing stale mimeHint when extension changes",
  );

  assert.match(
    renameFnBody,
    /tabWorkspace\.updateTabMeta\([\s\S]*mimeHint:\s*effectiveMimeHint/,
    "syncOpenTabsAfterRenameOrMove must persist mimeHint: effectiveMimeHint via tabWorkspace.updateTabMeta",
  );

  // 3. contextualModal.close() is invoked in handleWorkspacePurge (full & partial),
  //    refreshSnapshot (session_inactive & session_changed),
  //    displayProtectionUiDeps.clearOpenDocumentSessions, and openSettingsModal
  const purgeFnStart = mainSrc.indexOf("async function handleWorkspacePurge(");
  const refreshFnStart = mainSrc.indexOf("async function refreshSnapshot(");
  assert.ok(purgeFnStart >= 0 && refreshFnStart > purgeFnStart);
  const purgeFnBody = mainSrc.slice(purgeFnStart, refreshFnStart);
  assert.ok(
    (purgeFnBody.match(/contextualModal\.close\(\)/g) ?? []).length >= 2,
    "handleWorkspacePurge must close contextualModal on both full and partial purge",
  );
  const refreshHead = mainSrc.slice(refreshFnStart, refreshFnStart + 1200);
  assert.ok(
    (refreshHead.match(/contextualModal\.close\(\)/g) ?? []).length >= 2,
    "refreshSnapshot must close contextualModal on both session_inactive and session_changed",
  );

  const dpClearStart = mainSrc.indexOf("clearOpenDocumentSessions: () => {");
  assert.ok(dpClearStart >= 0);
  const dpClearSnippet = mainSrc.slice(dpClearStart, dpClearStart + 450);
  assert.match(
    dpClearSnippet,
    /contextualModal\.close\(\)/,
    "displayProtectionUiDeps.clearOpenDocumentSessions must close contextualModal on display_protection_failed",
  );

  const openSettingsStart = mainSrc.indexOf("function openSettingsModal(");
  assert.ok(openSettingsStart >= 0);
  const openSettingsSnippet = mainSrc.slice(
    openSettingsStart,
    openSettingsStart + 250,
  );
  assert.match(
    openSettingsSnippet,
    /contextualModal\.close\(\)/,
    "openSettingsModal must close contextualModal so it never masks Settings",
  );

  // 4. onTreeUpdated does not call setWorkspaceTree twice on the same wiki controller
  const onTreeIdx = mainSrc.indexOf("onTreeUpdated:");
  assert.ok(onTreeIdx >= 0);
  const onTreeSnippet = mainSrc.slice(onTreeIdx, onTreeIdx + 220);
  assert.equal(
    (onTreeSnippet.match(/setWorkspaceTree\(/g) ?? []).length,
    1,
    "onTreeUpdated must invoke setWorkspaceTree once via wikiController facade",
  );
});

test("Regression: ipc.ts handles code-only errors, inconsistent child_count: 0, and -0 counts", () => {
  // Code-only folder_not_empty object never returns "[object Object]"
  const codeOnlyFolderErr = formatIpcError({
    code: "folder_not_empty",
    child_file_count: 2,
    child_folder_count: 1,
  });
  assert.notEqual(codeOnlyFolderErr, "[object Object]");
  assert.ok(
    codeOnlyFolderErr.includes("3 items"),
    `expected friendly 3-item copy, got: ${codeOnlyFolderErr}`,
  );

  const codeOnlyVaultLocked = formatIpcError({ code: "vault_locked" });
  assert.notEqual(codeOnlyVaultLocked, "[object Object]");
  assert.ok(codeOnlyVaultLocked.includes("locked"));

  // Inconsistent child_count: 0 does not mask real file/folder counts
  const inconsistentCountErr = formatIpcError({
    code: "folder_not_empty",
    message: "Folder is not empty",
    child_file_count: 2,
    child_folder_count: 1,
    child_count: 0,
  });
  assert.ok(
    inconsistentCountErr.includes("3 items"),
    `child_count: 0 must not mask real counts, got: ${inconsistentCountErr}`,
  );

  // -0 is normalized to +0
  const negZeroParsed = parseIpcError({
    code: "folder_not_empty",
    child_file_count: -0,
    child_folder_count: -0,
    child_count: -0,
  });
  assert.ok(negZeroParsed);
  assert.equal(Object.is(negZeroParsed.child_file_count, 0), true);
  assert.equal(Object.is(negZeroParsed.child_folder_count, 0), true);
  assert.equal(Object.is(negZeroParsed.child_count, 0), true);

  // Extension-change iconKind check (matching main.ts effectiveMimeHint logic)
  assert.equal(deriveTabIconKind("Notes.txt", ""), "generic");
  assert.equal(deriveTabIconKind("Report.txt", ""), "generic");
  assert.equal(deriveTabIconKind("Photo.bin", ""), "generic");
  assert.equal(deriveTabIconKind("Notes", "text/markdown"), "md");
});

test("Regression: MoveModalController preserves focus across destination selection, error, and JIT-cancel re-renders and blocks nonexistent destinations", async () => {
  const restoreDoc = installMockDocument();
  try {
    const tree = createNestedTree("editable");
    let modalHost = new MockNode("div");
    let currentModalNode = null;
    let ipcCalls = 0;
    let mode = "error";
    let rejectSlowMove = null;

    const modal = new MoveModalController({
      moveWorkspaceItem: async () => {
        ipcCalls += 1;
        if (mode === "slow") {
          return new Promise((_resolve, reject) => {
            rejectSlowMove = () =>
              reject({ code: "storage_conflict", message: "conflict" });
          });
        }
        throw { code: "storage_conflict", message: "conflict" };
      },
      runWithJitAuth: async (_opts, fn) => {
        if (mode === "jit_cancel") {
          throw new JitAuthCancelledError("user_cancelled");
        }
        return fn();
      },
      getDeviceId: () => "dev_181",
      getExpectedSessionId: () => "sess_181",
      onStateChanged: () => {
        // Simulate main.ts populateModalHost(): replaceChildren() detaches old button -> resets activeElement to body
        document.activeElement = document.body;
        currentModalNode = modal.renderModal();
        if (currentModalNode) {
          modalHost.replaceChildren(currentModalNode);
        } else {
          modalHost.replaceChildren();
        }
      },
      onToast: () => {},
    });

    modal.open({
      workspaceId: tree.workspace_id,
      itemKind: "folder",
      itemName: "Alpha",
      sourcePath: "/Alpha",
      tree,
    });
    await Promise.resolve();

    // Nonexistent destination is rejected and blocks IPC
    assert.equal(modal.selectDestination("/DoesNotExist"), false);
    assert.equal(modal.getSelectedDestinationPath(), null);
    assert.equal(await modal.submitMove(), false);
    assert.equal(ipcCalls, 0);

    // Selecting /Alpha2 + re-rendering keeps focus inside the newly rendered dialog on /Alpha2
    assert.equal(modal.selectDestination("/Alpha2"), true);
    await Promise.resolve();
    assert.ok(currentModalNode);
    const alpha2Btn = findAll(
      currentModalNode,
      (n) => n.getAttribute("data-move-destination") === "/Alpha2",
    )[0];
    assert.ok(alpha2Btn);
    assert.strictEqual(
      document.activeElement,
      alpha2Btn,
      "focus must stay on newly rendered /Alpha2 button instead of dropping to document.body",
    );

    // Tab stays trapped inside the newly rendered dialog
    const dialog = findAll(
      currentModalNode,
      (n) => n.getAttribute("role") === "dialog",
    )[0];
    const confirmBtn = findAll(
      currentModalNode,
      (n) => n.getAttribute("data-move-action") === "confirm",
    )[0];
    const closeBtn = findAll(
      currentModalNode,
      (n) => n.getAttribute("data-move-action") === "close",
    )[0];
    confirmBtn.focus();
    const tabEvt = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabEvt.defaultPrevented, true);
    assert.strictEqual(document.activeElement, closeBtn);

    // Server error re-render keeps focus inside dialog (not document.body)
    mode = "error";
    assert.equal(await modal.submitMove(), false);
    await Promise.resolve();
    const afterErrorBtn = findAll(
      currentModalNode,
      (n) => n.getAttribute("data-move-destination") === "/Alpha2",
    )[0];
    assert.strictEqual(
      document.activeElement,
      afterErrorBtn,
      "focus must remain inside dialog after move error re-render",
    );

    // JIT cancel re-render keeps focus inside dialog (not document.body)
    mode = "jit_cancel";
    assert.equal(await modal.submitMove(), false);
    await Promise.resolve();
    const afterCancelBtn = findAll(
      currentModalNode,
      (n) => n.getAttribute("data-move-destination") === "/Alpha2",
    )[0];
    assert.strictEqual(
      document.activeElement,
      afterCancelBtn,
      "focus must remain inside dialog after JIT-cancel re-render",
    );

    // During submitting === true re-render, focus stays on dialog (tabIndex=-1) rather than document.body
    mode = "slow";
    const slowPromise = modal.submitMove();
    await Promise.resolve();
    const busyDialog = findAll(
      currentModalNode,
      (n) => n.getAttribute("role") === "dialog",
    )[0];
    assert.ok(busyDialog);
    assert.strictEqual(
      document.activeElement,
      busyDialog,
      "focus must stay on dialog (not document.body) while submitting === true",
    );
    const busyTabEvt = busyDialog.dispatch("keydown", {
      key: "Tab",
      shiftKey: false,
    });
    assert.equal(busyTabEvt.defaultPrevented, true);
    assert.strictEqual(document.activeElement, busyDialog);
    rejectSlowMove?.();
    assert.equal(await slowPromise, false);
  } finally {
    restoreDoc();
  }
});

test("Regression: WorkspaceBrowserController blocks cross-workspace stale modals, mid-await move switch, missing-count reactive warning, and slash-wrapped whitespace names", async () => {
  const restoreDoc = installMockDocument();
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevWindow = globalThis.window;

  const treeA = createNestedTree("editable");
  treeA.workspace_id = "ws_A";
  treeA.display_name = "Workspace A";
  treeA.sync_snapshot.workspace_id = "ws_A";

  const treeB = createNestedTree("editable");
  treeB.workspace_id = "ws_B";
  treeB.display_name = "Workspace B";
  treeB.sync_snapshot.workspace_id = "ws_B";

  let activeTree = treeA;
  const session = createSampleSession();
  const ipcCalls = [];
  const toasts = [];
  let jitAuthCalls = 0;
  let deleteMode = "missing_counts";
  let resolveSlowMove = null;

  const mockInternals = {
    invoke: async (cmd, payload) => {
      ipcCalls.push({ cmd, request: payload?.request });
      if (cmd === "browse_workspace_tree") {
        return payload.request.workspace_id === "ws_B" ? treeB : treeA;
      }
      if (cmd === "get_workspace_sync_state") {
        return payload.request.workspace_id === "ws_B"
          ? treeB.sync_snapshot
          : treeA.sync_snapshot;
      }
      if (cmd === "create_workspace_folder") {
        const req = payload.request;
        const base = req.parent_folder_path === "/" ? "" : req.parent_folder_path;
        return {
          workspace_id: req.workspace_id,
          folder_path: `${base}/${req.folder_name}`,
          created_folders: [`${base}/${req.folder_name}`],
          manifest_revision: 12,
        };
      }
      if (cmd === "delete_workspace_item") {
        if (deleteMode === "missing_counts" && !payload.request.recursive) {
          throw {
            code: "folder_not_empty",
            message: "Folder is not empty",
          };
        }
        return {
          workspace_id: payload.request.workspace_id,
          item_kind: payload.request.item_kind,
          deleted_path: payload.request.target_path,
          deleted_file_count: 1,
          deleted_folder_count: 1,
          deleted_blob_count: 0,
          deleted_paths: [payload.request.target_path],
          manifest_revision: 10,
        };
      }
      if (cmd === "move_workspace_item") {
        return new Promise((resolve) => {
          resolveSlowMove = () =>
            resolve({
              workspace_id: payload.request.workspace_id,
              item_kind: payload.request.item_kind,
              source_path: payload.request.source_path,
              destination_path: "/Alpha2/Alpha",
              moved_file_count: 1,
              moved_folder_count: 1,
              manifest_revision: 11,
            });
        });
      }
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC cmd: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockInternals };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: (msg, tone) => {
        toasts.push({ msg, tone });
      },
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      runWithJitAuth: async (_opts, fn) => {
        jitAuthCalls += 1;
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await controller.openWorkspaceById("ws_A", "dev_181");

    const submitViaNewFolderModal = async (rootEl, rawValue) => {
      const newMenuBtn = findAll(
        rootEl,
        (n) => n.tagName === "BUTTON" && n.classList.contains("hub-new-btn"),
      )[0];
      assert.ok(newMenuBtn, "expected + New button in editable workspace");
      newMenuBtn.dispatch("click");
      const folderMenuItem = findAll(
        rootEl,
        (n) => n.getAttribute("data-new-item") === "folder",
      )[0];
      assert.ok(
        folderMenuItem,
        "expected Folder menu item inside + New dropdown",
      );
      folderMenuItem.dispatch("click");
      assert.equal(modalCtrl.isOpen(), true);
      const newFolderModal = modalCtrl.renderModal();
      const input = findAll(newFolderModal, (n) => n.tagName === "INPUT")[0];
      input.value = rawValue;
      findAll(newFolderModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
      await new Promise((r) => setTimeout(r, 10));
    };

    // 1. Slash-wrapped, interleaved slash-whitespace, and interior empty segment folder names rejected before JIT auth / IPC (both direct & modal)
    const invalidFolderNames = [
      "/   /",
      "/ / /",
      " /  /  / ",
      "/\t/\n/",
      "///",
    ];
    const invalidInteriorSlashNames = ["Finance//2026", "Finance /  / 2026"];
    const callsBeforeSlash = ipcCalls.length;
    const jitBeforeSlash = jitAuthCalls;
    for (const badName of invalidFolderNames) {
      await controller.createFolderInCurrentFolder(badName);
    }
    const toastCountBeforeInteriorDirect = toasts.length;
    for (const badInterior of invalidInteriorSlashNames) {
      await controller.createFolderInCurrentFolder(badInterior);
    }
    assert.equal(
      ipcCalls.length,
      callsBeforeSlash,
      "createFolderInCurrentFolder must reject all slash/whitespace-only and interior-empty-segment names with 0 IPC",
    );
    assert.equal(
      jitAuthCalls,
      jitBeforeSlash,
      "createFolderInCurrentFolder must reject invalid folder names before prompting JIT auth",
    );
    assert.ok(
      toasts
        .slice(toastCountBeforeInteriorDirect)
        .every(
          (t) =>
            t.tone === "warning" &&
            t.msg === "Folder paths cannot contain empty segments.",
        ),
      "interior empty segments must emit clear warning toast",
    );

    let root = controller.renderHubWorkspace();
    for (const badName of invalidFolderNames) {
      await submitViaNewFolderModal(root, badName);
    }
    const toastCountBeforeInteriorModal = toasts.length;
    for (const badInterior of invalidInteriorSlashNames) {
      await submitViaNewFolderModal(root, badInterior);
    }
    assert.equal(
      ipcCalls.filter((c) => c.cmd === "create_workspace_folder").length,
      0,
      "openNewFolderModal must reject all slash-whitespace and interior-empty-segment names with 0 IPC",
    );
    assert.equal(
      jitAuthCalls,
      jitBeforeSlash,
      "openNewFolderModal must reject invalid folder names before prompting JIT auth",
    );
    assert.ok(
      toasts
        .slice(toastCountBeforeInteriorModal)
        .every(
          (t) =>
            t.tone === "warning" &&
            t.msg === "Folder paths cannot contain empty segments.",
        ),
      "openNewFolderModal must emit clear warning toast for interior empty segments",
    );

    // 1b. Valid nested paths with whitespace around internal '/' normalize to Rust-valid trimmed segments in BOTH flows
    await controller.createFolderInCurrentFolder("  / Finance / 2026 / Q4 /  ");
    await controller.createFolderInCurrentFolder("Q4 Budget / 2026 Report");
    root = controller.renderHubWorkspace();
    await submitViaNewFolderModal(root, "  / Finance / 2026 / Q4 /  ");
    root = controller.renderHubWorkspace();
    await submitViaNewFolderModal(root, "Q4 Budget / 2026 Report");
    assert.deepEqual(
      ipcCalls
        .filter((c) => c.cmd === "create_workspace_folder")
        .map((c) => c.request.folder_name),
      [
        "Finance/2026/Q4",
        "Q4 Budget/2026 Report",
        "Finance/2026/Q4",
        "Q4 Budget/2026 Report",
      ],
      "both createFolderInCurrentFolder and openNewFolderModal must trim per-segment whitespace around '/' while preserving spaces within segments",
    );

    // 2. Stale Rename modal from ws_A blocked after switching to ws_B
    root = controller.renderHubWorkspace();
    const alphaRow = findAll(
      root,
      (n) => n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Alpha",
    )[0];
    assert.ok(alphaRow);
    alphaRow.dispatch("contextmenu");
    findAll(root, (n) => n.getAttribute("data-context-action") === "rename")[0].dispatch(
      "click",
    );
    const renameModal = modalCtrl.renderModal();
    assert.ok(renameModal);
    // Switch workspace to ws_B while modal is still open
    await controller.openWorkspaceById("ws_B", "dev_181");
    findAll(renameModal, (n) => n.tagName === "INPUT")[0].value = "Hijacked";
    findAll(renameModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      ipcCalls.filter((c) => c.cmd === "rename_workspace_item").length,
      0,
      "stale Rename modal from ws_A must not mutate ws_B",
    );

    // 3. Stale Delete modal from ws_A blocked after switching to ws_B
    await controller.openWorkspaceById("ws_A", "dev_181");
    root = controller.renderHubWorkspace();
    const alphaRow2 = findAll(
      root,
      (n) => n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Alpha",
    )[0];
    alphaRow2.dispatch("contextmenu");
    findAll(root, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    const staleDeleteModal = modalCtrl.renderModal();
    await controller.openWorkspaceById("ws_B", "dev_181");
    findAll(staleDeleteModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      ipcCalls.filter((c) => c.cmd === "delete_workspace_item").length,
      0,
      "stale Delete modal from ws_A must not delete from ws_B",
    );

    // 4. Reactive folder_not_empty with missing/zero counts still renders data-delete-warning alert,
    //    AND confirming it after switching to ws_B is blocked!
    await controller.openWorkspaceById("ws_A", "dev_181");
    controller.navigateToFolder("/Alpha");
    root = controller.renderHubWorkspace();
    const emptyLeafRow = findAll(
      root,
      (n) =>
        n.tagName === "TR" &&
        n.getAttribute("data-item-key") === "folder:/Alpha/EmptyLeaf",
    )[0];
    emptyLeafRow.dispatch("contextmenu");
    findAll(root, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    const firstDeleteModal = modalCtrl.renderModal();
    findAll(firstDeleteModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(modalCtrl.isOpen(), true);
    const reactiveModal = modalCtrl.renderModal();
    const warningAlert = findAll(
      reactiveModal,
      (n) => n.getAttribute("data-delete-warning") === "true",
    )[0];
    assert.ok(
      warningAlert,
      "reactive folder_not_empty with missing counts MUST still render data-delete-warning alert",
    );
    assert.equal(warningAlert.getAttribute("role"), "alert");
    assert.ok(collectText(warningAlert).includes("not empty"));

    const deleteCallsBeforeReactiveConfirm = ipcCalls.filter(
      (c) => c.cmd === "delete_workspace_item",
    ).length;
    await controller.openWorkspaceById("ws_B", "dev_181");
    findAll(reactiveModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      ipcCalls.filter((c) => c.cmd === "delete_workspace_item").length,
      deleteCallsBeforeReactiveConfirm,
      "reactive folder_not_empty modal from ws_A must not delete from ws_B",
    );

    // 5. handleMoveItem suppresses stale toast and returns false when workspace switches mid-await
    await controller.openWorkspaceById("ws_A", "dev_181");
    const toastCountBeforeMove = toasts.length;
    const movePromise = controller.handleMoveItem(
      {
        key: "folder:/Alpha",
        kind: "folder",
        iconKind: "folder",
        name: "Alpha",
        virtualPath: "/Alpha",
        folderPath: "/",
        sizeBytes: 0,
        fileCount: 2,
        conflictCount: 0,
        mimeHint: "inode/directory",
        effectivePermission: "edit",
        permissionReason: "capability_editable",
        syncStatus: "synced",
        hasConflict: false,
        isOpen: false,
        modifiedText: "—",
        sizeText: "2 items",
        accessLabel: "Editable",
        accessTooltip: "",
      },
      "/Alpha2",
    );
    await new Promise((r) => setTimeout(r, 10));
    await controller.openWorkspaceById("ws_B", "dev_181");
    resolveSlowMove?.();
    const moveOk = await movePromise;
    assert.equal(moveOk, false);
    assert.equal(
      toasts.slice(toastCountBeforeMove).some((t) => t.msg.includes("Moved ‘Alpha’")),
      false,
      "handleMoveItem must suppress stale success toast after mid-await workspace switch",
    );
  } finally {
    restoreDoc();
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test("Regression: MarkdownWikiController.syncActiveVirtualPath keeps breadcrumbs, active sidebar item, subpages, and + New Subpage synced after rename/move", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  globalThis.window = {
    addEventListener: () => {},
    removeEventListener: () => {},
    print: () => {},
  };

  try {
    const makeWikiTree = (rootFolder) => ({
      workspace_id: "ws_wiki",
      display_name: "Wiki WS",
      manifest_revision: 1,
      manifest_blob_id: "blob_m1",
      access_mode: "editable",
      total_files: 2,
      total_folders: 2,
      editable_file_count: 2,
      view_only_file_count: 0,
      conflict_file_count: 0,
      nodes: [
        {
          kind: "folder",
          name: rootFolder,
          path: `/${rootFolder}`,
          file_count: 3,
          conflict_count: 0,
          children: [
            {
              kind: "file",
              name: "Notes.md",
              virtual_path: `/${rootFolder}/Notes.md`,
              resource_id: "res_notes",
              opaque_blob_id: "blob_notes",
              size_bytes: 64,
              mime_hint: "text/markdown",
              effective_permission: "edit",
              permission_reason: "capability_editable",
              hydration: "hydrated",
              sync_status: "synced",
              conflict_blobs: [],
            },
            {
              kind: "folder",
              name: "Handbook",
              path: `/${rootFolder}/Handbook`,
              file_count: 2,
              conflict_count: 0,
              children: [
                {
                  kind: "file",
                  name: "index.md",
                  virtual_path: `/${rootFolder}/Handbook/index.md`,
                  resource_id: "res_handbook",
                  opaque_blob_id: "blob_handbook",
                  size_bytes: 64,
                  mime_hint: "text/markdown",
                  effective_permission: "edit",
                  permission_reason: "capability_editable",
                  hydration: "hydrated",
                  sync_status: "synced",
                  conflict_blobs: [],
                },
                {
                  kind: "file",
                  name: "Child.md",
                  virtual_path: `/${rootFolder}/Handbook/Child.md`,
                  resource_id: "res_child",
                  opaque_blob_id: "blob_child",
                  size_bytes: 32,
                  mime_hint: "text/markdown",
                  effective_permission: "edit",
                  permission_reason: "capability_editable",
                  hydration: "hydrated",
                  sync_status: "synced",
                  conflict_blobs: [],
                },
              ],
            },
          ],
        },
      ],
      entries: [
        {
          name: "Notes.md",
          folder_path: `/${rootFolder}`,
          virtual_path: `/${rootFolder}/Notes.md`,
          resource_id: "res_notes",
          opaque_blob_id: "blob_notes",
          size_bytes: 64,
          mime_hint: "text/markdown",
          effective_permission: "edit",
          permission_reason: "capability_editable",
          hydration: "hydrated",
          sync_status: "synced",
          conflict_blobs: [],
        },
        {
          name: "index.md",
          folder_path: `/${rootFolder}/Handbook`,
          virtual_path: `/${rootFolder}/Handbook/index.md`,
          resource_id: "res_handbook",
          opaque_blob_id: "blob_handbook",
          size_bytes: 64,
          mime_hint: "text/markdown",
          effective_permission: "edit",
          permission_reason: "capability_editable",
          hydration: "hydrated",
          sync_status: "synced",
          conflict_blobs: [],
        },
        {
          name: "Child.md",
          folder_path: `/${rootFolder}/Handbook`,
          virtual_path: `/${rootFolder}/Handbook/Child.md`,
          resource_id: "res_child",
          opaque_blob_id: "blob_child",
          size_bytes: 32,
          mime_hint: "text/markdown",
          effective_permission: "edit",
          permission_reason: "capability_editable",
          hydration: "hydrated",
          sync_status: "synced",
          conflict_blobs: [],
        },
      ],
      unindexed_blobs: [],
      sync_snapshot: {
        workspace_id: "ws_wiki",
        watching: true,
        state: "synced",
        last_sequence: 1,
        blob_states: {},
        active_conflicts: {},
      },
      purged_previous_document_sessions: 0,
    });

    const createdSubpages = [];
    const wiki = new MarkdownWikiController({
      ipc: {
        wikiCreateSubpage: async (req) => {
          createdSubpages.push(req);
          return {
            workspace_id: req.workspace_id,
            resource_id: "res_new_sub",
            virtual_path: "/Beta/Notes/NewSub.md",
            filename: "NewSub.md",
            opaque_blob_id: "blob_new_sub",
            manifest_revision: 2,
          };
        },
      },
    });

    const makeBuffer = (docId, resourceId, virtualPath, filename, text) => ({
      document: {
        document_session_id: docId,
        workspace_id: "ws_wiki",
        resource_id: resourceId,
        virtual_path: virtualPath,
        original_filename: filename,
        mime_hint: "text/markdown",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        opened_at: "2026-12-10T00:00:00Z",
      },
      buffer: {
        document_session_id: docId,
        workspace_id: "ws_wiki",
        resource_id: resourceId,
        original_filename: filename,
        virtual_path: virtualPath,
        format: "markdown",
        revision: 1,
        dirty: false,
        plaintext_bytes: text.length,
        plaintext_sha256: "abc",
        opened_at: "2026-12-10T00:00:00Z",
        modified_at: "2026-12-10T00:00:00Z",
        runtime: {
          backend_kind: "in_memory",
          health: "healthy",
          external_network_disabled: true,
          disk_persistence_disabled: true,
          restart_count: 0,
          max_restarts: 3,
          active_editor_sessions: 1,
          detail: "ok",
        },
        content: { format: "markdown", text },
      },
      watermark_spec: null,
    });

    const alphaTree = makeWikiTree("Alpha");
    const betaTree = makeWikiTree("Beta");

    // 1. Leaf page /Alpha/Notes.md -> /Beta/Notes.md after renaming /Alpha -> /Beta
    wiki.openEditableBuffer(
      makeBuffer("doc_wiki_1", "res_notes", "/Alpha/Notes.md", "Notes.md", "# Notes\n\nBody"),
      alphaTree,
      "sess_181",
    );
    wiki.syncActiveVirtualPath("/Beta/Notes.md", "Notes.md");
    wiki.setWorkspaceTree(betaTree);

    const elRoot = wiki.getElement();
    const breadcrumbs = findAll(elRoot, (n) =>
      n.classList.contains("wiki-breadcrumbs"),
    )[0];
    const breadcrumbText = collectText(breadcrumbs);
    assert.ok(
      breadcrumbText.includes("Beta") &&
        breadcrumbText.includes("Notes") &&
        !breadcrumbText.includes("Alpha"),
      `breadcrumbs must reflect /Beta/Notes, got: ${breadcrumbText}`,
    );

    const activeSidebarRows = findAll(elRoot, (n) =>
      n.classList.contains("wiki-tree-item-active"),
    );
    assert.equal(
      activeSidebarRows.length,
      1,
      "active sidebar row must highlight renamed /Beta/Notes.md",
    );
    const activeBtn = findAll(
      activeSidebarRows[0],
      (n) => n.getAttribute("data-wiki-page-path") === "/Beta/Notes.md",
    )[0];
    assert.ok(activeBtn, "active sidebar button must point to /Beta/Notes.md");

    // Clicking "+ New Subpage" and submitting must send parent_virtual_path = "/Beta/Notes.md"
    const newSubBtn = findAll(elRoot, (n) =>
      n.classList.contains("wiki-new-subpage-btn"),
    )[0];
    assert.ok(newSubBtn);
    newSubBtn.dispatch("click");
    const promptInput = findAll(
      elRoot,
      (n) => n.tagName === "INPUT" && n.classList.contains("wiki-prompt-input"),
    )[0];
    const promptForm = findAll(
      elRoot,
      (n) => n.tagName === "FORM" && n.classList.contains("wiki-prompt-box"),
    )[0];
    assert.ok(promptInput && promptForm);
    promptInput.value = "NewSub";
    promptForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(createdSubpages.length, 1);
    assert.equal(
      createdSubpages[0].parent_virtual_path,
      "/Beta/Notes.md",
      "+ New Subpage must use updated /Beta/Notes.md parent_virtual_path",
    );

    // 2. Folder-landing page /Alpha/Handbook/index.md -> /Beta/Handbook/index.md keeps subpages visible
    wiki.openEditableBuffer(
      makeBuffer(
        "doc_wiki_2",
        "res_handbook",
        "/Alpha/Handbook/index.md",
        "index.md",
        "# Handbook\n\nOverview",
      ),
      alphaTree,
      "sess_181",
    );
    wiki.syncActiveVirtualPath("/Beta/Handbook/index.md", "index.md");
    wiki.setWorkspaceTree(betaTree);

    const subpageCards = findAll(elRoot, (n) =>
      n.classList.contains("wiki-subpage-card"),
    );
    assert.equal(
      subpageCards.length,
      1,
      "subpages section must remain visible after parent folder rename",
    );
    assert.ok(collectText(subpageCards[0]).includes("Child"));

    // 3. Stale open inline "+ New Subpage" prompt is cleared when syncActiveVirtualPath changes the active path
    wiki.openEditableBuffer(
      makeBuffer(
        "doc_wiki_3",
        "res_notes",
        "/Alpha/Notes.md",
        "Notes.md",
        "# Notes\n\nBody",
      ),
      alphaTree,
      "sess_181",
    );
    const subBtnBeforeRename = findAll(elRoot, (n) =>
      n.classList.contains("wiki-new-subpage-btn"),
    )[0];
    assert.ok(subBtnBeforeRename);
    subBtnBeforeRename.dispatch("click");
    assert.equal(
      findAll(
        elRoot,
        (n) => n.tagName === "FORM" && n.classList.contains("wiki-prompt-box"),
      ).length,
      1,
      "inline prompt bar should open before ancestor rename",
    );

    wiki.syncActiveVirtualPath("/Beta/Notes.md", "Notes.md");
    assert.equal(
      findAll(
        elRoot,
        (n) => n.tagName === "FORM" && n.classList.contains("wiki-prompt-box"),
      ).length,
      0,
      "syncActiveVirtualPath must clear stale open inline prompt bar when path changes",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test("Regression: TabWorkspaceManager.updateTabMeta persists cleared mimeHint across two-step rename + move", () => {
  const restoreDoc = installMockDocument();
  try {
    const manager = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const openTab = (tabId, filename, virtualPath, mimeHint, iconKind) => {
      const desc = {
        tabId,
        documentSessionId: tabId,
        workspaceId: "ws_1",
        resourceId: `res_${tabId}`,
        filename,
        virtualPath,
        mimeHint,
        iconKind,
        kind: "wiki",
        accessMode: "editable",
        dirty: false,
        zoom: 1,
        statusSummary: "Saved",
        watermarkVerified: true,
        tamperLocked: false,
      };
      const refs = manager.createDocumentTabPane(
        desc,
        document.createElement("div"),
      );
      manager.openOrFocusTab(desc, refs.paneEl);
      return refs;
    };

    const applyMainRenameOrMoveSync = (tabId, rewrittenPath) => {
      const tab = manager.getTab(tabId);
      assert.ok(tab);
      const filename =
        rewrittenPath.split("/").filter(Boolean).pop() ?? tab.filename;
      const effectiveMimeHint =
        filename !== tab.filename && filename.includes(".") ? "" : tab.mimeHint;
      const iconKind = deriveTabIconKind(filename, effectiveMimeHint);
      manager.updateTabMeta(tabId, {
        filename,
        virtualPath: rewrittenPath,
        iconKind,
        mimeHint: effectiveMimeHint,
      });
    };

    // Step 1: Rename /Alpha/Notes.md -> /Alpha/Notes.txt clears mimeHint and sets iconKind="generic"
    const refs1 = openTab(
      "doc_twostep_1",
      "Notes.md",
      "/Alpha/Notes.md",
      "text/markdown",
      "md",
    );
    applyMainRenameOrMoveSync("doc_twostep_1", "/Alpha/Notes.txt");
    let tab1 = manager.getTab("doc_twostep_1");
    assert.equal(tab1.mimeHint, "");
    assert.equal(tab1.iconKind, "generic");
    assert.equal(refs1.iconWrapEl.getAttribute("data-icon-kind"), "generic");

    // Step 2: Subsequent folder move /Alpha/Notes.txt -> /Beta/Notes.txt keeps mimeHint="" and iconKind="generic"
    applyMainRenameOrMoveSync("doc_twostep_1", "/Beta/Notes.txt");
    tab1 = manager.getTab("doc_twostep_1");
    assert.equal(tab1.virtualPath, "/Beta/Notes.txt");
    assert.equal(tab1.filename, "Notes.txt");
    assert.equal(tab1.mimeHint, "");
    assert.equal(
      tab1.iconKind,
      "generic",
      "two-step rename+move must not revert Notes.txt iconKind back to md",
    );
    assert.equal(refs1.iconWrapEl.getAttribute("data-icon-kind"), "generic");

    // Extensionless rename /Alpha/Notes -> /Alpha/Notes_v2 preserves mimeHint and iconKind="md"
    openTab("doc_extless", "Notes", "/Alpha/Notes", "text/markdown", "md");
    applyMainRenameOrMoveSync("doc_extless", "/Alpha/Notes_v2");
    const extlessTab = manager.getTab("doc_extless");
    assert.equal(extlessTab.mimeHint, "text/markdown");
    assert.equal(extlessTab.iconKind, "md");
  } finally {
    restoreDoc();
  }
});

test("[PR #186 Review] M-2 restricted_file_count warning, M-6 friendly formatIpcError, M-7 pre-JIT validation, M-5 post-await continuity, and MoveModal permissionDenied", async () => {
  const restoreDoc = installMockDocument();
  try {
    // 1. [M-6] Plain-English formatIpcError mappings (zero raw [storage_conflict] or "manifest" jargon)
    const conflictMsg = formatIpcError({
      code: "storage_conflict",
      message: "workspace manifest etag conflict",
    });
    assert.ok(!conflictMsg.includes("[storage_conflict]"));
    assert.doesNotMatch(conflictMsg, /\bmanifest\b/i);
    assert.match(conflictMsg, /already exists|changed elsewhere/i);

    const forbiddenMsg = formatIpcError({
      code: "capability_denied",
      status: 403,
      message: "editable workspace capability denied by server",
    });
    assert.ok(!forbiddenMsg.includes("[capability_denied]"));
    assert.match(forbiddenMsg, /permission/i);

    const notFoundMsg = formatIpcError({
      code: "not_found",
      status: 404,
      message: "manifest entry not found",
    });
    assert.ok(!notFoundMsg.includes("[not_found]"));
    assert.doesNotMatch(notFoundMsg, /\bmanifest\b/i);

    const policyMsg = formatIpcError({
      code: "security_policy_violation",
      message: "policy check failed",
    });
    assert.ok(!policyMsg.includes("[security_policy_violation]"));
    assert.match(policyMsg, /security policy/i);

    const invalidMsg = formatIpcError({
      code: "invalid_input",
      message: "workspace manifest validation failed",
    });
    assert.ok(!invalidMsg.includes("[invalid_input]"));
    assert.doesNotMatch(invalidMsg, /\bmanifest\b/i);

    // 2. [M-2] restricted_file_count parsed & surfaced in jargon-free confirmation + formatIpcError
    const parsedNotEmpty = parseIpcError({
      code: "folder_not_empty",
      message: "Folder is not empty",
      child_file_count: 3,
      child_folder_count: 1,
      child_count: 4,
      restricted_file_count: 2,
    });
    assert.equal(parsedNotEmpty.restricted_file_count, 2);
    const notEmptyMsg = formatIpcError(parsedNotEmpty);
    assert.match(notEmptyMsg, /2 shared files/i);
    assert.doesNotMatch(notEmptyMsg, /shares:|manifest|WKEK|DEK/i);

    const modalCtrl = new ContextualModalController(() => {});
    modalCtrl.open({
      kind: "delete_confirm",
      itemName: "Finance",
      itemKind: "folder",
      childFileCount: 3,
      childFolderCount: 1,
      restrictedFileCount: 2,
      confirmLabel: "Delete Folder & Contents",
      onConfirm: () => {},
    });
    const delText = collectText(modalCtrl.renderModal());
    assert.match(delText, /3 files and 1 subfolder/i);
    assert.match(delText, /2 shared files with individual access permissions/i);
    assert.doesNotMatch(delText, /shares:|manifest|WKEK|DEK/i);

    // 3. [M-7] Pre-JIT validation rejects invalid names & move targets WITHOUT calling runWithJitAuth
    const tree = createNestedTree();
    let jitCalls = 0;
    let currentSession = { ...createSampleSession(), session_id: "sess_pr186_1" };
    let displayBlocked = false;
    const toasts = [];
    let browseCalls = 0;

    const makeBrowser = (overrides = {}) => {
      const browser = new WorkspaceBrowserController({
        getSession: () => currentSession,
        isBusy: () => false,
        isDisplayProtectionBlocked: () => displayBlocked,
        requestRender: () => {},
        runAction: async (fn) => {
          await fn();
        },
        runWithJitAuth: async (_opts, fn) => {
          jitCalls += 1;
          return await fn();
        },
        onOpenDocument: async () => true,
        setBanner: () => {},
        showToast: (msg, tone) => toasts.push({ msg, tone }),
        ...overrides,
      });
      browser.tree = tree;
      browser.handleBrowseWorkspace = async () => {
        browseCalls += 1;
      };
      return browser;
    };

    const browserPreJit = makeBrowser();
    for (const badFolder of [
      "..",
      ".",
      "Safe/../Evil",
      "Bad\\Slash",
      "Bad:Colon",
      "CON:ads",
      "Report.",
      ".hidden",
      "Bad\u202Ebidi",
    ]) {
      await browserPreJit.createFolderInCurrentFolder(badFolder);
    }
    const alphaItem = {
      kind: "folder",
      name: "Alpha",
      virtualPath: "/Alpha",
      permissionReason: "capability_editable",
    };
    for (const badRename of [
      "..",
      ".",
      "A/B",
      "A\\B",
      "A:B",
      "CON",
      "Report.",
      ".hidden",
      "Name\u200E",
    ]) {
      assert.equal(await browserPreJit.handleRenameItem(alphaItem, badRename), false);
    }
    // Invalid move targets: nonexistent destination, current parent "/", self "/Alpha", descendant "/Alpha/Sub"
    assert.equal(await browserPreJit.handleMoveItem(alphaItem, "/DoesNotExist"), false);
    assert.equal(await browserPreJit.handleMoveItem(alphaItem, "/"), false);
    assert.equal(await browserPreJit.handleMoveItem(alphaItem, "/Alpha"), false);
    assert.equal(await browserPreJit.handleMoveItem(alphaItem, "/Alpha/Sub"), false);
    assert.equal(jitCalls, 0, "pre-JIT validation must reject all invalid inputs before runWithJitAuth");

    // 4. [M-5] Post-await continuity checks after onItemsRenamedOrMoved / onItemsDeleted
    const prevTauri = globalThis.__TAURI_INTERNALS__;
    const prevWindow = globalThis.window;
    const mockInternals = {
      invoke: async (cmd) => {
        if (cmd === "rename_workspace_item") {
          return {
            workspace_id: tree.workspace_id,
            item_kind: "folder",
            old_path: "/Alpha",
            new_path: "/AlphaRenamed",
            updated_file_count: 1,
            updated_folder_count: 1,
            manifest_revision: 5,
          };
        }
        if (cmd === "delete_workspace_item") {
          return {
            workspace_id: tree.workspace_id,
            item_kind: "folder",
            deleted_path: "/Alpha",
            deleted_file_count: 0,
            deleted_folder_count: 1,
            deleted_blob_count: 0,
            deleted_paths: ["/Alpha"],
            manifest_revision: 6,
          };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    };
    globalThis.__TAURI_INTERNALS__ = mockInternals;
    globalThis.window = { ...(prevWindow ?? {}), __TAURI_INTERNALS__: mockInternals };
    try {
      // Session changes mid-hook on handleRenameItem -> zero toast, zero handleBrowseWorkspace
      toasts.length = 0;
      browseCalls = 0;
      currentSession = { ...createSampleSession(), session_id: "sess_rename_A" };
      const browserRenameRace = makeBrowser({
        onItemsRenamedOrMoved: async () => {
          currentSession = { ...createSampleSession(), session_id: "sess_rename_B" };
        },
      });
      assert.equal(
        await browserRenameRace.handleRenameItem(alphaItem, "AlphaRenamed"),
        false,
      );
      assert.equal(toasts.length, 0);
      assert.equal(browseCalls, 0);

      // Session changes mid-hook on handleMoveCompleted -> zero handleBrowseWorkspace
      browseCalls = 0;
      currentSession = { ...createSampleSession(), session_id: "sess_move_A" };
      const browserMoveRace = makeBrowser({
        onItemsRenamedOrMoved: async () => {
          currentSession = { ...createSampleSession(), session_id: "sess_move_B" };
        },
      });
      await browserMoveRace.handleMoveCompleted({
        workspace_id: tree.workspace_id,
        item_kind: "folder",
        source_path: "/Alpha",
        destination_path: "/Alpha2/Alpha",
        moved_file_count: 1,
        moved_folder_count: 1,
        manifest_revision: 7,
      });
      assert.equal(browseCalls, 0);

      // Display protection trips mid-hook on handleDeleteItem -> zero toast, zero handleBrowseWorkspace
      toasts.length = 0;
      browseCalls = 0;
      displayBlocked = false;
      currentSession = { ...createSampleSession(), session_id: "sess_del_A" };
      const browserDeleteRace = makeBrowser({
        onItemsDeleted: async () => {
          displayBlocked = true;
        },
      });
      assert.equal(await browserDeleteRace.handleDeleteItem(alphaItem), false);
      assert.equal(toasts.length, 0);
      assert.equal(browseCalls, 0);
      displayBlocked = false;
    } finally {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
      globalThis.window = prevWindow;
    }

    // 5. Low: MoveModalController disables folder selection & submit on isForbiddenError
    const forbiddenModal = new MoveModalController({
      moveWorkspaceItem: async () => {
        throw { code: "capability_denied", status: 403, message: "view only" };
      },
      runWithJitAuth: async (_opts, fn) => await fn(),
      getDeviceId: () => "dev_181",
      onStateChanged: () => {},
      onToast: () => {},
    });
    forbiddenModal.open({
      workspaceId: tree.workspace_id,
      itemKind: "folder",
      itemName: "Alpha",
      sourcePath: "/Alpha",
      tree,
    });
    assert.equal(forbiddenModal.selectDestination("/Alpha2"), true);
    assert.equal(await forbiddenModal.submitMove(), false);
    assert.equal(
      forbiddenModal.selectDestination("/Alpha2/NestedEmpty"),
      false,
      "permissionDenied must block further folder selection",
    );
    const forbiddenDom = forbiddenModal.renderModal();
    const confirmAfterForbidden = findAll(
      forbiddenDom,
      (n) => n.getAttribute("data-move-action") === "confirm",
    )[0];
    assert.equal(confirmAfterForbidden.disabled, true);
    const allDestBtns = findAll(
      forbiddenDom,
      (n) => n.getAttribute("data-move-destination") !== null,
    );
    assert.ok(allDestBtns.every((b) => b.disabled === true));
  } finally {
    restoreDoc();
  }
});
