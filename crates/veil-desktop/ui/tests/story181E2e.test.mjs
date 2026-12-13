import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  closeDocumentSession,
  formatIpcError,
  isFolderNotEmptyError,
  moveWorkspaceItem,
  parseIpcError,
} from "../src/ipc.ts";
import {
  ContextualModalController,
  JitAuthCancelledError,
} from "../src/jitAuth.ts";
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
  rewritePathAfterRenameOrMove,
} from "../src/workspaceHubModel.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

// ============================================================================
// Lightweight Node DOM & Stateful Story #181 Mock Tauri IPC Harness
// ============================================================================

class E2eClassList {
  constructor(owner) {
    this.owner = owner;
    this.tokens = new Set();
  }
  syncFromString(str) {
    this.tokens = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  add(...names) {
    for (const n of names) {
      if (n) this.tokens.add(n);
    }
    this.owner._className = Array.from(this.tokens).join(" ");
  }
  remove(...names) {
    for (const n of names) {
      this.tokens.delete(n);
    }
    this.owner._className = Array.from(this.tokens).join(" ");
  }
  toggle(name, force) {
    if (force === true) {
      this.add(name);
      return true;
    }
    if (force === false) {
      this.remove(name);
      return false;
    }
    if (this.tokens.has(name)) {
      this.remove(name);
      return false;
    }
    this.add(name);
    return true;
  }
  contains(name) {
    return this.tokens.has(name);
  }
}

class E2eDomNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentElement = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this._textContent = "";
    this._className = "";
    this.classList = new E2eClassList(this);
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
      for (const grand of [...child.children]) {
        this.appendChild(grand);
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
    if (idx >= 0) this.parentElement.children.splice(idx, 1);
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
    if (!this.listeners.has(type)) this.listeners.set(type, []);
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
    for (const handler of this.listeners.get(type) ?? []) {
      handler(evt);
    }
    return evt;
  }
}

function installDomEnv() {
  const prevDoc = globalThis.document;
  const body = new E2eDomNode("body");
  globalThis.document = {
    body,
    activeElement: body,
    createElement: (tag) => new E2eDomNode(tag),
    createElementNS: (_ns, tag) => new E2eDomNode(tag),
    createTextNode: (text) => {
      const n = new E2eDomNode("#text");
      n._textContent = String(text ?? "");
      return n;
    },
    createDocumentFragment: () => new E2eDomNode("#document-fragment"),
  };
  return () => {
    if (prevDoc === undefined) delete globalThis.document;
    else globalThis.document = prevDoc;
  };
}

function queryAll(root, predicate, out = []) {
  if (!root) return out;
  if (predicate(root)) out.push(root);
  for (const child of root.children ?? []) {
    queryAll(child, predicate, out);
  }
  return out;
}

function textOf(node) {
  return node ? node.textContent : "";
}

function parentDirOf(p) {
  const idx = p.lastIndexOf("/");
  return idx <= 0 ? "/" : p.slice(0, idx);
}

function leafNameOf(p) {
  const idx = p.lastIndexOf("/");
  return idx < 0 ? p : p.slice(idx + 1);
}

function ancestorsOf(folderPath) {
  const segs = folderPath.split("/").filter(Boolean);
  const out = [];
  let acc = "";
  for (const s of segs) {
    acc += `/${s}`;
    out.push(acc);
  }
  return out;
}

/**
 * Stateful in-memory Story #181 backend mirroring Interface Contract #2 so UI E2E
 * tests exercise real multi-step create -> browse -> rename -> move -> delete chains
 * against genuine live state.
 */
class StatefulStory181Backend {
  constructor({
    workspaceId = "ws_e2e_181",
    displayName = "Board Room",
    accessMode = "editable",
    folders = [],
    files = [],
  } = {}) {
    this.workspaceId = workspaceId;
    this.displayName = displayName;
    this.accessMode = accessMode;
    this.revision = 1;
    this.folders = new Set();
    for (const f of folders) {
      for (const anc of ancestorsOf(f)) this.folders.add(anc);
    }
    this.files = new Map();
    for (const f of files) {
      this.files.set(f.virtual_path, { ...f });
    }
    this.calls = [];
    this.closedSessions = [];
    this.injectNextDeleteNotEmpty = null;
  }

  buildTree() {
    const dirMap = new Map();
    const ensureDir = (dirPath) => {
      if (dirPath === "/") return null;
      if (dirMap.has(dirPath)) return dirMap.get(dirPath);
      const node = {
        kind: "folder",
        name: leafNameOf(dirPath),
        path: dirPath,
        file_count: 0,
        conflict_count: 0,
        children: [],
      };
      dirMap.set(dirPath, node);
      const parent = parentDirOf(dirPath);
      if (parent !== "/") {
        const parentNode = ensureDir(parent);
        if (!parentNode.children.some((c) => c.kind === "folder" && c.path === dirPath)) {
          parentNode.children.push(node);
        }
      }
      return node;
    };

    for (const folderPath of Array.from(this.folders).sort()) {
      ensureDir(folderPath);
    }

    const rootFiles = [];
    const entries = [];
    for (const file of Array.from(this.files.values()).sort((a, b) =>
      a.virtual_path.localeCompare(b.virtual_path),
    )) {
      const folderPath = parentDirOf(file.virtual_path);
      const isPdf = file.mime_hint === "application/pdf";
      const effectivePermission =
        this.accessMode === "editable" && !isPdf ? "edit" : "view_only";
      const permissionReason =
        this.accessMode !== "editable"
          ? "capability_view_only"
          : isPdf
            ? "format_view_only"
            : "capability_editable";
      const entry = {
        name: leafNameOf(file.virtual_path),
        folder_path: folderPath,
        virtual_path: file.virtual_path,
        resource_id: file.resource_id,
        opaque_blob_id: file.opaque_blob_id,
        size_bytes: file.size_bytes ?? 1024,
        mime_hint: file.mime_hint ?? "text/markdown",
        effective_permission: effectivePermission,
        permission_reason: permissionReason,
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      };
      entries.push(entry);
      const fileNode = { kind: "file", ...entry };
      if (folderPath === "/") {
        rootFiles.push(fileNode);
      } else {
        const dirNode = ensureDir(folderPath);
        dirNode.children.push(fileNode);
      }
    }

    const sortAndCount = (node) => {
      node.children.sort((a, b) => {
        if (a.kind !== b.kind) return a.kind === "folder" ? -1 : 1;
        return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      });
      let count = 0;
      for (const child of node.children) {
        if (child.kind === "folder") count += sortAndCount(child);
        else count += 1;
      }
      node.file_count = count;
      return count;
    };

    const topFolders = Array.from(dirMap.values())
      .filter((n) => parentDirOf(n.path) === "/")
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    for (const folder of topFolders) sortAndCount(folder);
    rootFiles.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));

    const editableCount = entries.filter((e) => e.effective_permission === "edit").length;
    return {
      workspace_id: this.workspaceId,
      display_name: this.displayName,
      manifest_revision: this.revision,
      manifest_blob_id: `blob_manifest_${this.revision}`,
      access_mode: this.accessMode,
      total_files: entries.length,
      total_folders: dirMap.size,
      editable_file_count: editableCount,
      view_only_file_count: entries.length - editableCount,
      conflict_file_count: 0,
      nodes: [...topFolders, ...rootFiles],
      entries,
      unindexed_blobs: [],
      sync_snapshot: {
        workspace_id: this.workspaceId,
        watching: true,
        state: "synced",
        last_sequence: this.revision,
        blob_states: {},
        active_conflicts: {},
      },
      purged_previous_document_sessions: 0,
    };
  }

  invoke(cmd, payload = {}) {
    this.calls.push({ cmd, request: payload?.request ?? payload });
    if (cmd === "plugin:event|listen") return 1;
    if (cmd === "browse_workspace_tree") return this.buildTree();
    if (cmd === "get_workspace_sync_state") return this.buildTree().sync_snapshot;
    if (cmd === "close_document_session") {
      this.closedSessions.push(payload.request.document_session_id);
      return { closed: true, purged_secrets: 1 };
    }
    if (cmd === "create_workspace_folder") {
      if (this.accessMode !== "editable") {
        throw { code: "capability_denied", message: "Workspace is read only." };
      }
      const req = payload.request;
      const base =
        !req.parent_folder_path || req.parent_folder_path === "/"
          ? ""
          : req.parent_folder_path.replace(/\/+$/, "");
      const fullPath = `${base}/${req.folder_name.replace(/^\/+|\/+$/g, "")}`;
      const created = [];
      for (const anc of ancestorsOf(fullPath)) {
        if (!this.folders.has(anc)) {
          this.folders.add(anc);
          created.push(anc);
        }
      }
      this.revision += 1;
      return {
        workspace_id: req.workspace_id,
        folder_path: fullPath,
        created_folders: created,
        manifest_revision: this.revision,
      };
    }
    if (cmd === "rename_workspace_item") {
      if (this.accessMode !== "editable") {
        throw { code: "capability_denied", message: "Workspace is read only." };
      }
      const req = payload.request;
      const parent = parentDirOf(req.current_path);
      const newPath = parent === "/" ? `/${req.new_name}` : `${parent}/${req.new_name}`;
      let updatedFiles = 0;
      let updatedFolders = 0;
      if (req.item_kind === "file") {
        const f = this.files.get(req.current_path);
        this.files.delete(req.current_path);
        this.files.set(newPath, { ...f, virtual_path: newPath });
        updatedFiles = 1;
      } else {
        const prefix = `${req.current_path}/`;
        const nextFolders = new Set();
        for (const f of this.folders) {
          if (f === req.current_path) {
            nextFolders.add(newPath);
            updatedFolders += 1;
          } else if (f.startsWith(prefix)) {
            nextFolders.add(`${newPath}/${f.slice(prefix.length)}`);
            updatedFolders += 1;
          } else {
            nextFolders.add(f);
          }
        }
        this.folders = nextFolders;
        const nextFiles = new Map();
        for (const [p, f] of this.files.entries()) {
          if (p.startsWith(prefix)) {
            const np = `${newPath}/${p.slice(prefix.length)}`;
            nextFiles.set(np, { ...f, virtual_path: np });
            updatedFiles += 1;
          } else {
            nextFiles.set(p, f);
          }
        }
        this.files = nextFiles;
      }
      this.revision += 1;
      return {
        workspace_id: req.workspace_id,
        item_kind: req.item_kind,
        old_path: req.current_path,
        new_path: newPath,
        updated_file_count: updatedFiles,
        updated_folder_count: updatedFolders,
        manifest_revision: this.revision,
      };
    }
    if (cmd === "move_workspace_item") {
      if (this.accessMode !== "editable") {
        throw { code: "capability_denied", message: "Workspace is read only." };
      }
      const req = payload.request;
      const leaf = leafNameOf(req.source_path);
      const destPath =
        req.destination_folder_path === "/"
          ? `/${leaf}`
          : `${req.destination_folder_path}/${leaf}`;
      const oldParent = parentDirOf(req.source_path);
      if (oldParent !== "/") this.folders.add(oldParent);
      let movedFiles = 0;
      let movedFolders = 0;
      if (req.item_kind === "file") {
        const f = this.files.get(req.source_path);
        this.files.delete(req.source_path);
        this.files.set(destPath, { ...f, virtual_path: destPath });
        movedFiles = 1;
      } else {
        const prefix = `${req.source_path}/`;
        const nextFolders = new Set();
        for (const f of this.folders) {
          if (f === req.source_path) {
            nextFolders.add(destPath);
            movedFolders += 1;
          } else if (f.startsWith(prefix)) {
            nextFolders.add(`${destPath}/${f.slice(prefix.length)}`);
            movedFolders += 1;
          } else {
            nextFolders.add(f);
          }
        }
        this.folders = nextFolders;
        const nextFiles = new Map();
        for (const [p, f] of this.files.entries()) {
          if (p.startsWith(prefix)) {
            const np = `${destPath}/${p.slice(prefix.length)}`;
            nextFiles.set(np, { ...f, virtual_path: np });
            movedFiles += 1;
          } else {
            nextFiles.set(p, f);
          }
        }
        this.files = nextFiles;
      }
      this.revision += 1;
      return {
        workspace_id: req.workspace_id,
        item_kind: req.item_kind,
        source_path: req.source_path,
        destination_path: destPath,
        moved_file_count: movedFiles,
        moved_folder_count: movedFolders,
        manifest_revision: this.revision,
      };
    }
    if (cmd === "delete_workspace_item") {
      if (this.accessMode !== "editable") {
        throw { code: "capability_denied", message: "Workspace is read only." };
      }
      const req = payload.request;
      if (req.item_kind === "folder" && !req.recursive && this.injectNextDeleteNotEmpty) {
        const injected = this.injectNextDeleteNotEmpty;
        this.injectNextDeleteNotEmpty = null;
        throw injected;
      }
      const deletedPaths = [];
      let deletedFiles = 0;
      let deletedFolders = 0;
      if (req.item_kind === "file") {
        const parent = parentDirOf(req.target_path);
        if (parent !== "/") this.folders.add(parent);
        this.files.delete(req.target_path);
        deletedFiles = 1;
        deletedPaths.push(req.target_path);
      } else {
        const prefix = `${req.target_path}/`;
        const childFiles = Array.from(this.files.keys()).filter((p) => p.startsWith(prefix));
        const childFolders = Array.from(this.folders).filter((f) => f.startsWith(prefix));
        if ((childFiles.length > 0 || childFolders.length > 0) && !req.recursive) {
          throw {
            code: "folder_not_empty",
            message: "Folder is not empty; confirm deletion to remove all items inside.",
            child_file_count: childFiles.length,
            child_folder_count: childFolders.length,
            child_count: childFiles.length + childFolders.length,
          };
        }
        const parent = parentDirOf(req.target_path);
        if (parent !== "/") this.folders.add(parent);
        for (const f of [req.target_path, ...childFolders]) {
          if (this.folders.delete(f)) {
            deletedFolders += 1;
            deletedPaths.push(f);
          }
        }
        for (const p of childFiles) {
          this.files.delete(p);
          deletedFiles += 1;
          deletedPaths.push(p);
        }
      }
      this.revision += 1;
      return {
        workspace_id: req.workspace_id,
        item_kind: req.item_kind,
        deleted_path: req.target_path,
        deleted_file_count: deletedFiles,
        deleted_folder_count: deletedFolders,
        deleted_blob_count: deletedFiles,
        deleted_paths: deletedPaths.sort(),
        manifest_revision: this.revision,
      };
    }
    throw new Error(`Unexpected IPC command: ${cmd}`);
  }
}

function installMockTauri(backend) {
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const prevWindow = globalThis.window;
  const internals = {
    invoke: async (cmd, payload) => backend.invoke(cmd, payload),
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = internals;
  globalThis.window = { __TAURI_INTERNALS__: internals };
  return () => {
    if (prevTauri === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevTauri;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  };
}

function makeSession(sessionId = "sess_e2e_181") {
  return {
    status: "authenticated",
    server_url: "https://veil.local",
    user_id: "usr_e2e",
    username: "cfo@veil.local",
    session_id: sessionId,
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    vault_unlocked: true,
    active_device_id: "dev_e2e_1",
    open_document_sessions: [],
  };
}

function makeTabDescriptor(id, workspaceId, resourceId, virtualPath, mimeHint = "text/markdown") {
  const filename = leafNameOf(virtualPath);
  return {
    tabId: id,
    documentSessionId: id,
    workspaceId,
    resourceId,
    filename,
    virtualPath,
    mimeHint,
    iconKind: deriveTabIconKind(filename, mimeHint),
    kind: mimeHint === "text/markdown" ? "wiki" : "editor",
    accessMode: "editable",
    dirty: false,
    zoom: 1.0,
    statusSummary: "Saved",
    watermarkVerified: true,
    tamperLocked: false,
  };
}

// ============================================================================
// TIER 1 — FEATURE COVERAGE (HAPPY PATH)
// ============================================================================

test("t1_ui_create_single_and_nested_folders_no_readme", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Existing"],
    files: [
      {
        virtual_path: "/Existing/Notes.md",
        resource_id: "res_1",
        opaque_blob_id: "blob_1",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  const jitCalls = [];
  const toasts = [];

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      runWithJitAuth: async (opts, fn) => {
        jitCalls.push(opts);
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    jitCalls.length = 0;
    await controller.createFolderInCurrentFolder("Reports");

    // Navigate into `/Existing` and drive ContextualModalController (`kind: "new_folder"`)
    // via the real `+ New` -> `Folder` toolbar menu, verifying nested-path hint copy,
    // empty-input rejection, keyboard a11y (Tab/Shift+Tab trap, Escape + focus restore),
    // and DOM form submission!
    controller.navigateToFolder("/Existing");
    const root = controller.renderHubWorkspace();
    const newBtn = queryAll(root, (n) => n.classList.contains("hub-new-btn"))[0];
    assert.ok(newBtn, "expected rendered + New button");
    newBtn.focus();
    newBtn.dispatch("click");
    const newFolderMenuItem = queryAll(
      root,
      (n) => n.getAttribute("data-new-item") === "folder",
    )[0];
    assert.ok(newFolderMenuItem, "expected Folder menu item inside + New dropdown");
    newFolderMenuItem.dispatch("click");
    assert.equal(modalCtrl.isOpen(), true);
    assert.equal(modalCtrl.getActiveKind(), "new_folder");

    // Verify nested-path hint copy (`Finance/2026/Q4`).
    let modalEl = modalCtrl.renderModal();
    assert.ok(modalEl);
    assert.ok(
      textOf(modalEl).includes("Finance/2026/Q4"),
      `expected nested-path hint copy in new_folder modal, got: ${textOf(modalEl)}`,
    );

    // Empty-input submission MUST fail client-side validation with zero IPC call.
    const callsBeforeBlank = backend.calls.length;
    queryAll(modalEl, (n) => n.tagName === "FORM")[0].dispatch("submit");
    assert.equal(modalCtrl.isOpen(), true);
    assert.equal(backend.calls.length, callsBeforeBlank);
    modalEl = modalCtrl.renderModal();
    assert.ok(textOf(modalEl).includes("Enter a folder name."));

    // ContextualModalController keyboard a11y: Tab / Shift+Tab focus trap + Escape focus restore.
    const dialogEl = queryAll(modalEl, (n) => n.getAttribute("role") === "dialog")[0];
    assert.ok(dialogEl);
    const focusables = queryAll(
      dialogEl,
      (n) => (n.tagName === "BUTTON" || n.tagName === "INPUT") && !n.disabled,
    );
    assert.ok(focusables.length >= 2);
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    last.focus();
    const tabFwd = dialogEl.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabFwd.defaultPrevented, true);
    assert.equal(document.activeElement, first);
    first.focus();
    const tabBack = dialogEl.dispatch("keydown", { key: "Tab", shiftKey: true });
    assert.equal(tabBack.defaultPrevented, true);
    assert.equal(document.activeElement, last);

    const focusBeforeEsc = newBtn.focusedCount;
    dialogEl.dispatch("keydown", { key: "Escape" });
    assert.equal(modalCtrl.isOpen(), false);
    assert.equal(document.activeElement, newBtn);
    assert.equal(newBtn.focusedCount, focusBeforeEsc + 1);

    // Re-open `+ New` -> `Folder` and submit nested path `"Finance/2026/Q4"` via DOM form!
    newBtn.dispatch("click");
    queryAll(root, (n) => n.getAttribute("data-new-item") === "folder")[0].dispatch(
      "click",
    );
    const submitModal = modalCtrl.renderModal();
    const folderInput = queryAll(submitModal, (n) => n.tagName === "INPUT")[0];
    folderInput.value = "Finance/2026/Q4";
    folderInput.dispatch("input");
    queryAll(submitModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    const createCalls = backend.calls.filter((c) => c.cmd === "create_workspace_folder");
    assert.equal(createCalls.length, 2);
    assert.equal(createCalls[0].request.workspace_id, backend.workspaceId);
    assert.equal(createCalls[0].request.parent_folder_path, "/");
    assert.equal(createCalls[0].request.folder_name, "Reports");
    assert.equal(createCalls[0].request.expected_session_id, "sess_e2e_181");
    assert.equal(createCalls[1].request.workspace_id, backend.workspaceId);
    assert.equal(createCalls[1].request.parent_folder_path, "/Existing");
    assert.equal(createCalls[1].request.folder_name, "Finance/2026/Q4");
    assert.equal(createCalls[1].request.expected_session_id, "sess_e2e_181");

    // Both folder creations require BOTH unlocked vault and fresh TOTP step-up.
    const createJits = jitCalls.filter(
      (j) =>
        j.actionContext.includes("Reports") ||
        j.actionContext.includes("Finance/2026/Q4"),
    );
    assert.equal(createJits.length, 2);
    for (const jit of createJits) {
      assert.equal(jit.requiresVault, true);
      assert.equal(jit.requiresStepUp, true);
    }
    // Preserves currentFolderPath and creates ZERO Readme.md files!
    assert.equal(controller.getCurrentFolderPath(), "/Existing");
    assert.equal(
      backend.calls.some((c) => c.cmd === "wiki_create_page"),
      false,
    );
    assert.equal(
      Array.from(backend.files.keys()).some((p) => p.toLowerCase().includes("readme")),
      false,
    );
    assert.ok(backend.folders.has("/Reports"));
    assert.ok(backend.folders.has("/Existing/Finance/2026/Q4"));
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_ui_empty_nested_folder_views_breadcrumbs_details_and_actions", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Finance/2026/Q4"],
    files: [],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const session = makeSession();
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    controller.navigateToFolder("/Finance/2026");

    // List view shows empty child folder Q4 with "Empty folder" / "0 items" copy.
    controller.setViewMode("list");
    let root = controller.renderHubWorkspace();
    let rendered = textOf(root);
    assert.ok(rendered.includes("Q4"));
    assert.ok(rendered.includes("Empty folder") && rendered.includes("0 items"));

    // Select the rendered Q4 row and inspect the real Details drawer DOM!
    if (queryAll(root, (n) => n.classList.contains("hub-details-drawer")).length === 0) {
      controller.toggleDetailsDrawer();
    }
    const q4Row = queryAll(
      root,
      (n) => n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Finance/2026/Q4",
    )[0];
    assert.ok(q4Row, "expected rendered Q4 table row");
    q4Row.dispatch("click");
    const detailsDrawer = queryAll(
      root,
      (n) => n.classList.contains("hub-details-drawer"),
    )[0];
    assert.ok(detailsDrawer, "expected rendered Details drawer DOM");
    const drawerText = textOf(detailsDrawer);
    assert.ok(drawerText.includes("Q4"), `Details drawer must show Q4: ${drawerText}`);
    assert.ok(
      drawerText.includes("Empty folder") && drawerText.includes("0 items"),
      `Details drawer DOM must show Empty folder & 0 items, got: ${drawerText}`,
    );
    assert.ok(
      drawerText.includes(`Workspace rev. ${backend.revision}`),
      `Details drawer DOM must show Workspace rev. ${backend.revision}, got: ${drawerText}`,
    );
    assert.ok(
      drawerText.includes(backend.displayName),
      `Details drawer DOM must show workspace name, got: ${drawerText}`,
    );
    assert.ok(!drawerText.includes("undefined"), `Details drawer leaked undefined: ${drawerText}`);

    // Also verify real `filterWorkspaceHubItems` -> `buildDetailsInspectorModel` 4-arg contract
    // (NEVER hardcoding `sizeText`).
    const tree = backend.buildTree();
    const hubItems = filterWorkspaceHubItems(tree, {
      navSection: "my_files",
      currentFolderPath: "/Finance/2026",
      searchQuery: "",
      conflictsOnly: false,
      openDocs: [],
      syncSnapshot: tree.sync_snapshot,
    });
    const q4Item = hubItems.find((i) => i.virtualPath === "/Finance/2026/Q4");
    assert.ok(q4Item, "expected filterWorkspaceHubItems to produce Q4 HubListItem");
    const details = buildDetailsInspectorModel(q4Item, tree, undefined, session);
    assert.equal(details.isFolder, true);
    assert.equal(details.versionText, `Workspace rev. ${tree.manifest_revision}`);
    assert.ok(
      typeof details.ownerWorkspaceText === "string" &&
        details.ownerWorkspaceText.includes(tree.display_name) &&
        !details.ownerWorkspaceText.includes("undefined"),
      `expected valid ownerWorkspaceText, got ${details.ownerWorkspaceText}`,
    );
    assert.ok(
      details.sizeText.includes("Empty folder") && details.sizeText.includes("0 items"),
      `expected real HubListItem sizeText to include Empty folder & 0 items, got ${details.sizeText}`,
    );

    // Grid view also renders empty child folder cleanly.
    controller.setViewMode("grid");
    root = controller.renderHubWorkspace();
    rendered = textOf(root);
    assert.ok(rendered.includes("Q4"));
    assert.ok(rendered.includes("Empty folder") && rendered.includes("0 items"));

    // Navigating into `/Finance/2026/Q4` shows breadcrumbs ("Finance", "2026", "Q4"),
    // "Empty folder" empty state, AND renders enabled `+ New` and `Upload` toolbar controls!
    controller.navigateToFolder("/Finance/2026/Q4");
    root = controller.renderHubWorkspace();
    const insideText = textOf(root);
    assert.ok(
      insideText.includes("Finance") &&
        insideText.includes("2026") &&
        insideText.includes("Q4"),
    );
    assert.ok(insideText.includes("Empty folder"));

    const newBtn = queryAll(root, (n) => n.classList.contains("hub-new-btn"))[0];
    const uploadBtn = queryAll(root, (n) => n.getAttribute("data-hub-upload") === "true")[0];
    assert.ok(newBtn, "expected + New toolbar button inside empty folder");
    assert.equal(newBtn.disabled, false, "+ New button must be enabled inside empty folder");
    assert.ok(uploadBtn, "expected Upload toolbar button inside empty folder");
    assert.equal(uploadBtn.disabled, false, "Upload button must be enabled inside empty folder");
    newBtn.dispatch("click");
    for (const kind of ["folder", "docx", "wiki"]) {
      const itemBtn = queryAll(root, (n) => n.getAttribute("data-new-item") === kind)[0];
      assert.ok(itemBtn, `expected + New -> ${kind} option inside empty folder`);
      assert.equal(itemBtn.disabled, false);
    }

    // Create subfolder directly inside the empty folder.
    await controller.createFolderInCurrentFolder("Appendix");
    assert.ok(backend.folders.has("/Finance/2026/Q4/Appendix"));
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_ui_rename_and_delete_context_menu_and_recursive_confirm", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Deals/Sub", "/Deals/Empty"],
    files: [
      {
        virtual_path: "/Deals/Sub/TermSheet.md",
        resource_id: "res_ts",
        opaque_blob_id: "blob_ts",
      },
      {
        virtual_path: "/SignedContract.pdf",
        resource_id: "res_pdf",
        opaque_blob_id: "blob_pdf",
        mime_hint: "application/pdf",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  const toasts = [];
  const jitCalls = [];

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      runWithJitAuth: async (opts, fn) => {
        jitCalls.push(opts);
        return fn();
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    jitCalls.length = 0;
    controller.setViewMode("list");
    let root = controller.renderHubWorkspace();

    // 1. `format_view_only` PDF in an editable workspace MUST allow Rename, Move, and Delete!
    const pdfRow = queryAll(
      root,
      (n) => n.tagName === "TR" && textOf(n).includes("SignedContract.pdf"),
    )[0];
    assert.ok(pdfRow);
    pdfRow.dispatch("contextmenu");
    for (const action of ["rename", "move", "delete"]) {
      const btn = queryAll(
        root,
        (n) => n.getAttribute("data-context-action") === action,
      )[0];
      assert.ok(btn, `expected ${action} menu button for PDF in editable workspace`);
      assert.equal(btn.disabled, false, `${action} must be enabled on format_view_only PDF`);
    }

    // Rename PDF via context menu modal -> calls `rename_workspace_item` with JIT auth.
    queryAll(root, (n) => n.getAttribute("data-context-action") === "rename")[0].dispatch(
      "click",
    );
    assert.equal(modalCtrl.isOpen(), true);
    const renameModal = modalCtrl.renderModal();
    const renameInput = queryAll(renameModal, (n) => n.tagName === "INPUT")[0];
    renameInput.value = "ExecutedContract.pdf";
    renameInput.dispatch("input");
    queryAll(renameModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(backend.files.has("/ExecutedContract.pdf"));
    assert.ok(!backend.files.has("/SignedContract.pdf"));

    // 2. Delete non-empty folder `/Deals` via context menu -> displays recursive item counts
    //    and sends `recursive: true` on confirm!
    root = controller.renderHubWorkspace();
    const dealsRow = queryAll(
      root,
      (n) =>
        n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Deals",
    )[0];
    assert.ok(dealsRow);
    dealsRow.dispatch("contextmenu");
    queryAll(root, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    assert.equal(modalCtrl.isOpen(), true);
    const delModal = modalCtrl.renderModal();
    const delText = textOf(delModal);
    assert.ok(
      delText.includes("1 file") && delText.includes("2 subfolders"),
      `non-empty folder delete confirmation must show subtree counts, got: ${delText}`,
    );
    queryAll(delModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    const delCall = backend.calls.find(
      (c) => c.cmd === "delete_workspace_item" && c.request.target_path === "/Deals",
    );
    assert.ok(delCall);
    assert.equal(delCall.request.recursive, true);
    assert.equal(backend.folders.has("/Deals"), false);
    assert.equal(backend.files.has("/Deals/Sub/TermSheet.md"), false);

    // Zero legacy stub toasts ever emitted, and both rename + delete used vault + step-up.
    for (const t of toasts) {
      assert.doesNotMatch(t.msg, /not yet enabled|coming soon/i);
    }
    const mutationJits = jitCalls.filter(
      (j) =>
        j.actionContext.includes("SignedContract.pdf") ||
        j.actionContext.includes("Deals"),
    );
    assert.equal(mutationJits.length, 2);
    assert.ok(
      mutationJits.every((j) => j.requiresVault === true && j.requiresStepUp === true),
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_ui_move_modal_hierarchy_and_keyboard_a11y", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Alpha/Sub/Deep", "/Alpha2", "/Archive"],
    files: [
      {
        virtual_path: "/Alpha/Sub/Brief.md",
        resource_id: "res_b",
        opaque_blob_id: "blob_b",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const completed = [];
    let controller = null;
    const modal = new MoveModalController({
      moveWorkspaceItem: (req) => moveWorkspaceItem(req),
      runWithJitAuth: async (opts, fn) => {
        assert.equal(opts.requiresVault, true);
        assert.equal(opts.requiresStepUp, true);
        return fn();
      },
      getDeviceId: () => "dev_e2e_1",
      getExpectedSessionId: () => "sess_e2e_181",
      onStateChanged: () => {},
      onToast: () => {},
      onMoveCompleted: async (res) => {
        completed.push(res);
        await controller.handleMoveCompleted(res);
      },
    });

    // Wire `onOpenMoveModal` on WorkspaceBrowserController so context-menu `"move"` opens
    // the MoveModalController directly!
    controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onOpenMoveModal: (item, tree) => {
        modal.open({
          workspaceId: tree.workspace_id,
          itemKind: item.kind,
          itemName: item.name,
          sourcePath: item.virtualPath,
          tree,
        });
      },
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    controller.setViewMode("list");
    const hubRoot = controller.renderHubWorkspace();
    const alphaRow = queryAll(
      hubRoot,
      (n) => n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Alpha",
    )[0];
    assert.ok(alphaRow, "expected /Alpha row in hub list view");

    // Open Move modal via real contextmenu -> `data-context-action="move"` click!
    alphaRow.dispatch("contextmenu");
    const moveMenuBtn = queryAll(
      hubRoot,
      (n) => n.getAttribute("data-context-action") === "move",
    )[0];
    assert.ok(moveMenuBtn, "expected context-menu Move button");
    moveMenuBtn.focus();
    moveMenuBtn.dispatch("click");
    assert.equal(modal.isOpen(), true);

    let modalEl = modal.renderModal();
    assert.ok(modalEl);

    // Confirm button MUST start disabled before a destination is chosen.
    const confirmBtnInitial = queryAll(
      modalEl,
      (n) => n.getAttribute("data-move-action") === "confirm",
    )[0];
    assert.ok(confirmBtnInitial);
    assert.equal(confirmBtnInitial.disabled, true);

    // Nested hierarchy includes Root (`/`) and disables current parent (`/`), self (`/Alpha`),
    // and descendants (`/Alpha/Sub`, `/Alpha/Sub/Deep`), while enabling `/Alpha2` & `/Archive`.
    const optionFor = (elRoot, p) =>
      queryAll(elRoot, (n) => n.getAttribute("data-move-destination") === p)[0];
    assert.equal(optionFor(modalEl, "/").disabled, true);
    assert.equal(optionFor(modalEl, "/Alpha").disabled, true);
    assert.equal(optionFor(modalEl, "/Alpha/Sub").disabled, true);
    assert.equal(optionFor(modalEl, "/Alpha/Sub/Deep").disabled, true);
    assert.equal(optionFor(modalEl, "/Alpha2").disabled, false);
    assert.equal(optionFor(modalEl, "/Archive").disabled, false);

    // Clicking a disabled destination folder button MUST NOT select it or enable submit!
    optionFor(modalEl, "/Alpha/Sub").dispatch("click");
    assert.equal(modal.getSelectedDestinationPath(), null);
    modalEl = modal.renderModal();
    assert.equal(
      queryAll(modalEl, (n) => n.getAttribute("data-move-action") === "confirm")[0].disabled,
      true,
    );

    // Tab / Shift+Tab focus trap wraps within dialog focusables.
    const dialogEl = queryAll(modalEl, (n) => n.getAttribute("role") === "dialog")[0];
    assert.ok(dialogEl);
    const focusables = queryAll(
      dialogEl,
      (n) => (n.tagName === "BUTTON" || n.tagName === "INPUT") && !n.disabled,
    );
    assert.ok(focusables.length >= 2);
    const first = focusables[0];
    const last = focusables[focusables.length - 1];

    last.focus();
    const tabFwd = dialogEl.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabFwd.defaultPrevented, true);
    assert.equal(document.activeElement, first);

    first.focus();
    const tabBack = dialogEl.dispatch("keydown", { key: "Tab", shiftKey: true });
    assert.equal(tabBack.defaultPrevented, true);
    assert.equal(document.activeElement, last);

    // Escape closes modal and restores focus to trigger element (`moveMenuBtn`)!
    const focusBefore = moveMenuBtn.focusedCount;
    dialogEl.dispatch("keydown", { key: "Escape" });
    assert.equal(modal.isOpen(), false);
    assert.equal(document.activeElement, moveMenuBtn);
    assert.equal(moveMenuBtn.focusedCount, focusBefore + 1);

    // Re-open via context-menu `"move"`, select `/Archive` via DOM click, verify confirm
    // button becomes enabled, and submit via DOM `<form>` submit!
    alphaRow.dispatch("contextmenu");
    queryAll(hubRoot, (n) => n.getAttribute("data-context-action") === "move")[0].dispatch(
      "click",
    );
    assert.equal(modal.isOpen(), true);
    modalEl = modal.renderModal();
    optionFor(modalEl, "/Archive").dispatch("click");
    assert.equal(modal.getSelectedDestinationPath(), "/Archive");
    modalEl = modal.renderModal();
    const confirmBtnEnabled = queryAll(
      modalEl,
      (n) => n.getAttribute("data-move-action") === "confirm",
    )[0];
    assert.equal(confirmBtnEnabled.disabled, false);

    queryAll(modalEl, (n) => n.getAttribute("data-move-form") === "true")[0].dispatch(
      "submit",
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(modal.isOpen(), false);
    assert.equal(completed.length, 1);
    assert.equal(completed[0].destination_path, "/Archive/Alpha");
    assert.ok(backend.files.has("/Archive/Alpha/Sub/Brief.md"));
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_ui_open_tab_and_current_folder_hygiene", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Team/Specs", "/Archive"],
    files: [
      {
        virtual_path: "/Team/Specs/Architecture.md",
        resource_id: "res_arch",
        opaque_blob_id: "blob_arch",
      },
      {
        virtual_path: "/Team/Specs/Notes.md",
        resource_id: "res_notes",
        opaque_blob_id: "blob_notes",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: async () => {},
    });
    const tab1 = makeTabDescriptor(
      "doc_sess_1",
      backend.workspaceId,
      "res_arch",
      "/Team/Specs/Architecture.md",
    );
    const tab2 = makeTabDescriptor(
      "doc_sess_2",
      backend.workspaceId,
      "res_notes",
      "/Team/Specs/Notes.md",
    );
    tabMgr.openOrFocusTab(tab1, document.createElement("div"));
    tabMgr.openOrFocusTab(tab2, document.createElement("div"));
    assert.equal(tabMgr.getTab("doc_sess_1").iconKind, "md");

    let onItemsDeletedCalls = 0;
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onItemsRenamedOrMoved: (_ws, kind, oldPath, newPath) => {
        for (const tab of tabMgr.getTabs()) {
          const rewritten = rewritePathAfterRenameOrMove(
            tab.virtualPath,
            oldPath,
            newPath,
            kind,
          );
          if (rewritten) {
            const name = leafNameOf(rewritten);
            tabMgr.updateTabMeta(tab.tabId, {
              virtualPath: rewritten,
              filename: name,
              iconKind: deriveTabIconKind(name, tab.mimeHint),
            });
          }
        }
      },
      onItemsDeleted: async (_ws, targetPath, kind) => {
        onItemsDeletedCalls += 1;
        const prefix = `${targetPath}/`;
        const affected = tabMgr
          .getTabs()
          .filter(
            (t) =>
              t.virtualPath === targetPath ||
              (kind === "folder" && t.virtualPath.startsWith(prefix)),
          );
        for (const tab of affected) {
          tabMgr.removeTabImmediately(tab.tabId);
          await closeDocumentSession({ document_session_id: tab.documentSessionId });
        }
      },
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    controller.navigateToFolder("/Team/Specs");

    // 1. Rename ancestor folder `/Team` -> `/Engineering` updates BOTH open tabs AND `currentFolderPath`!
    const rootItems = filterWorkspaceHubItems(backend.buildTree(), {
      navSection: "my_files",
      currentFolderPath: "/",
      searchQuery: "",
      conflictsOnly: false,
      openDocs: [],
      syncSnapshot: backend.buildTree().sync_snapshot,
    });
    const teamItem = rootItems.find((i) => i.virtualPath === "/Team");
    assert.ok(teamItem);
    await controller.handleRenameItem(teamItem, "Engineering");
    assert.equal(controller.getCurrentFolderPath(), "/Engineering/Specs");
    assert.equal(
      tabMgr.getTab("doc_sess_1").virtualPath,
      "/Engineering/Specs/Architecture.md",
    );
    assert.equal(
      tabMgr.getTab("doc_sess_2").virtualPath,
      "/Engineering/Specs/Notes.md",
    );

    // 1b. Rename open file `/Engineering/Specs/Architecture.md` -> `Architecture.docx` ->
    //     updates `tab.filename`, `tab.virtualPath`, AND `tab.iconKind` ("md" -> "docx")!
    const specsItems = filterWorkspaceHubItems(backend.buildTree(), {
      navSection: "my_files",
      currentFolderPath: "/Engineering/Specs",
      searchQuery: "",
      conflictsOnly: false,
      openDocs: [],
      syncSnapshot: backend.buildTree().sync_snapshot,
    });
    const archFileItem = specsItems.find(
      (i) => i.virtualPath === "/Engineering/Specs/Architecture.md",
    );
    assert.ok(archFileItem);
    await controller.handleRenameItem(archFileItem, "Architecture.docx");
    assert.equal(tabMgr.getTab("doc_sess_1").filename, "Architecture.docx");
    assert.equal(
      tabMgr.getTab("doc_sess_1").virtualPath,
      "/Engineering/Specs/Architecture.docx",
    );
    assert.equal(tabMgr.getTab("doc_sess_1").iconKind, "docx");

    // 1c. Move `/Engineering` into `/Archive` via MoveModalController -> controller.handleMoveCompleted
    //     updates BOTH open tabs AND `currentFolderPath` to `/Archive/Engineering/Specs`!
    const moveModal = new MoveModalController({
      moveWorkspaceItem: (req) => moveWorkspaceItem(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_e2e_1",
      getExpectedSessionId: () => "sess_e2e_181",
      onStateChanged: () => {},
      onToast: () => {},
      onMoveCompleted: async (res) => {
        await controller.handleMoveCompleted(res);
      },
    });
    moveModal.open({
      workspaceId: backend.workspaceId,
      itemKind: "folder",
      itemName: "Engineering",
      sourcePath: "/Engineering",
      tree: backend.buildTree(),
    });
    assert.equal(moveModal.selectDestination("/Archive"), true);
    assert.equal(await moveModal.submitMove(), true);
    assert.equal(controller.getCurrentFolderPath(), "/Archive/Engineering/Specs");
    assert.equal(
      tabMgr.getTab("doc_sess_1").virtualPath,
      "/Archive/Engineering/Specs/Architecture.docx",
    );
    assert.equal(
      tabMgr.getTab("doc_sess_2").virtualPath,
      "/Archive/Engineering/Specs/Notes.md",
    );

    // 2. Delete `/Archive` recursively through the REAL `controller.handleDeleteItem(...)` ->
    //    controller itself fires `onItemsDeleted` (closing BOTH open tabs & calling
    //    `closeDocumentSession` for both) AND steps `controller.getCurrentFolderPath()` to `/`!
    const postMoveRootItems = filterWorkspaceHubItems(backend.buildTree(), {
      navSection: "my_files",
      currentFolderPath: "/",
      searchQuery: "",
      conflictsOnly: false,
      openDocs: [],
      syncSnapshot: backend.buildTree().sync_snapshot,
    });
    const archiveItem = postMoveRootItems.find((i) => i.virtualPath === "/Archive");
    assert.ok(archiveItem);
    await controller.handleDeleteItem(archiveItem, { recursive: true });

    assert.equal(
      onItemsDeletedCalls,
      1,
      "controller.handleDeleteItem must fire onItemsDeleted callback directly",
    );
    assert.equal(controller.getCurrentFolderPath(), "/");
    assert.equal(tabMgr.getTabs().length, 0);
    assert.deepEqual(backend.closedSessions.sort(), ["doc_sess_1", "doc_sess_2"]);
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_ui_csp_branding_and_copy_audit", () => {
  const tsFiles = fs.readdirSync(UI_SRC_DIR).filter((f) => f.endsWith(".ts"));
  assert.ok(tsFiles.length > 0);

  const stripComments = (src) =>
    src
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");

  // 1. Scan ALL `.ts` files in `crates/veil-desktop/ui/src/` for CSP, WebView storage,
  //    inline styles, legacy stubs, branding, and `Readme.md` regressions!
  for (const file of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const codeOnly = stripComments(raw);
    assert.doesNotMatch(
      codeOnly,
      /not yet enabled|coming soon/i,
      `${file} must contain zero legacy "not yet enabled" or "coming soon" stubs`,
    );
    assert.doesNotMatch(
      raw,
      /Veil Office Suite/i,
      `${file} must use "Veil" branding consistently`,
    );
    assert.doesNotMatch(
      codeOnly,
      /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB)\b/,
      `${file} violates offline CSP / zero-WebView-storage policy`,
    );
    assert.doesNotMatch(
      codeOnly,
      /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/,
      `${file} must not apply inline styles`,
    );
    if (file !== "markdownWikiTree.ts") {
      assert.doesNotMatch(
        codeOnly,
        /Readme\.md/,
        `${file} must not reintroduce the legacy Readme.md folder hack`,
      );
    }
  }

  // 2. Scan `crates/veil-desktop/ui/index.html` for CSP & inline-style violations and branding.
  const indexHtml = fs.readFileSync(path.join(UI_ROOT, "index.html"), "utf8");
  assert.doesNotMatch(
    indexHtml,
    /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB)\b|\bstyle\s*=\s*["']|<style\b/i,
    "index.html must contain zero inline styles or WebView storage calls",
  );
  assert.doesNotMatch(indexHtml, /Veil Office Suite/i);

  // 3. Scan ALL Story #181 user-facing UI modules for crypto jargon.
  for (const file of [
    "moveModal.ts",
    "workspaceBrowser.ts",
    "jitAuth.ts",
    "workspaceHubModel.ts",
    "tabWorkspace.ts",
    "main.ts",
  ]) {
    const codeOnly = stripComments(
      fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"),
    );
    assert.doesNotMatch(
      codeOnly,
      /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i,
      `${file} must not leak raw cryptographic jargon in UI copy/code`,
    );
  }

  // 4. Confirm `moveModal.css` uses semantic CSS tokens only and suppresses modal in `@media print`.
  const moveCss = fs
    .readFileSync(path.join(UI_SRC_DIR, "moveModal.css"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(
    moveCss,
    /#[0-9a-fA-F]{3,8}\b|rgba?\(/,
    "moveModal.css must use semantic CSS tokens only",
  );
  assert.match(
    moveCss,
    /@media\s+print[\s\S]*\.move-modal-backdrop[\s\S]*display:\s*none\s*!important/,
    "moveModal.css must suppress modal under @media print",
  );
});

// ============================================================================
// TIER 2 — BOUNDARY & CORNER CASES
// ============================================================================

test("t2_ui_move_modal_disabled_destinations_edge_cases", () => {
  const restoreDom = installDomEnv();
  try {
    const backend = new StatefulStory181Backend({
      folders: [
        "/Alpha/Sub/Deep/Leaf",
        "/Alpha2/Nested",
        "/Beta",
      ],
      files: [
        {
          virtual_path: "/RootFile.md",
          resource_id: "res_rf",
          opaque_blob_id: "blob_rf",
        },
        {
          virtual_path: "/Alpha/Sub/Deep/Leaf/Doc.md",
          resource_id: "res_leaf",
          opaque_blob_id: "blob_leaf",
        },
      ],
    });
    const tree = backend.buildTree();

    // 1. Moving `/Alpha` (at root): root `/` is current parent (disabled), `/Alpha` is self
    //    (disabled), all multi-level descendants disabled, `/Alpha2` & `/Alpha2/Nested` & `/Beta` enabled!
    assert.deepEqual(
      classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/"),
      { allowed: false, reason: "same_parent" },
    );
    assert.deepEqual(
      classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/Alpha"),
      { allowed: false, reason: "self" },
    );
    assert.deepEqual(
      classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/Alpha/Sub/Deep/Leaf"),
      { allowed: false, reason: "descendant" },
    );
    assert.deepEqual(
      classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/Alpha2"),
      { allowed: true },
    );
    assert.deepEqual(
      classifyMoveDestination({ kind: "folder", virtualPath: "/Alpha" }, "/Alpha2/Nested"),
      { allowed: true },
    );

    // 2. Moving root file `/RootFile.md`: root `/` is disabled (same parent); `/Alpha` & `/Beta` enabled.
    assert.deepEqual(
      classifyMoveDestination({ kind: "file", virtualPath: "/RootFile.md" }, "/"),
      { allowed: false, reason: "same_parent" },
    );
    assert.deepEqual(
      classifyMoveDestination({ kind: "file", virtualPath: "/RootFile.md" }, "/Alpha"),
      { allowed: true },
    );

    // 3. Verify rendered MoveModalController rejects selecting disabled or nonexistent destinations.
    const modal = new MoveModalController({
      moveWorkspaceItem: async () => {
        throw new Error("should not be called");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_e2e_1",
      onStateChanged: () => {},
      onToast: () => {},
    });
    modal.open({
      workspaceId: backend.workspaceId,
      itemKind: "folder",
      itemName: "Alpha",
      sourcePath: "/Alpha",
      tree,
    });
    assert.equal(modal.selectDestination("/"), false);
    assert.equal(modal.selectDestination("/Alpha"), false);
    assert.equal(modal.selectDestination("/Alpha/Sub/Deep/Leaf"), false);
    assert.equal(modal.selectDestination("/Nonexistent"), false);
    assert.equal(modal.selectDestination("/Alpha2/Nested"), true);
    assert.equal(modal.getSelectedDestinationPath(), "/Alpha2/Nested");

    // Hierarchy collector includes Root `/` plus all nested empty & populated folders.
    const hierarchy = collectFolderHierarchy(tree);
    assert.equal(hierarchy.path, "/");
    assert.equal(countFolderSubtreeItems(tree, "/Alpha").fileCount, 1);
    assert.equal(countFolderSubtreeItems(tree, "/Alpha").folderCount, 3);
  } finally {
    restoreDom();
  }
});

test("t2_ui_reactive_folder_not_empty_fallback_and_read_only_lockout", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/StaleEmpty"],
    files: [
      {
        virtual_path: "/Summary.md",
        resource_id: "res_sum",
        opaque_blob_id: "blob_sum",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");

    // 1. Reactive `folder_not_empty` fallback: tree thinks `/StaleEmpty` is empty, but server
    //    returns structured `folder_not_empty` (3 files, 2 subfolders). UI MUST open structured
    //    item-count confirmation modal and retry with `recursive: true` on confirm!
    backend.injectNextDeleteNotEmpty = {
      code: "folder_not_empty",
      message: "Folder is not empty; confirm deletion to remove all items inside.",
      child_file_count: 3,
      child_folder_count: 2,
      child_count: 5,
    };
    assert.equal(isFolderNotEmptyError(backend.injectNextDeleteNotEmpty), true);
    const parsed = parseIpcError(backend.injectNextDeleteNotEmpty);
    assert.equal(parsed.child_file_count, 3);
    assert.equal(parsed.child_folder_count, 2);
    assert.equal(parsed.child_count, 5);
    const friendly = formatIpcError(backend.injectNextDeleteNotEmpty);
    assert.ok(friendly.includes("5 items"));
    assert.doesNotMatch(friendly, /\b(AEAD|WKEK|DEK|manifest|opaque blob)\b/i);

    let root = controller.renderHubWorkspace();
    const row = queryAll(
      root,
      (n) =>
        n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/StaleEmpty",
    )[0];
    row.dispatch("contextmenu");
    queryAll(root, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    // Initial empty confirm
    queryAll(modalCtrl.renderModal(), (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    // Reactive second modal shows server counts!
    assert.equal(modalCtrl.isOpen(), true);
    const reactiveModal = modalCtrl.renderModal();
    const reactiveText = textOf(reactiveModal);
    assert.ok(reactiveText.includes("3 files") && reactiveText.includes("2 subfolders"));
    queryAll(reactiveModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    const deleteCalls = backend.calls.filter(
      (c) => c.cmd === "delete_workspace_item" && c.request.target_path === "/StaleEmpty",
    );
    assert.equal(deleteCalls.length, 2);
    assert.equal(deleteCalls[0].request.recursive, undefined);
    assert.equal(deleteCalls[1].request.recursive, true);
    assert.equal(
      backend.folders.has("/StaleEmpty"),
      false,
      "/StaleEmpty must be removed after reactive recursive delete succeeds",
    );

    // 2. Read-only (`view_only`) workspace locks out all CRUD controls & rejects programmatic calls.
    let viewOnlyMoveModalOpened = 0;
    backend.accessMode = "view_only";
    const viewOnlyController = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      onOpenMoveModal: () => {
        viewOnlyMoveModalOpened += 1;
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    await viewOnlyController.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    root = viewOnlyController.renderHubWorkspace();
    const fileRow = queryAll(
      root,
      (n) => n.tagName === "TR" && textOf(n).includes("Summary.md"),
    )[0];
    fileRow.dispatch("contextmenu");
    for (const action of ["rename", "move", "delete"]) {
      const btn = queryAll(
        root,
        (n) => n.getAttribute("data-context-action") === action,
      )[0];
      assert.equal(btn.disabled, true, `${action} must be disabled in view_only workspace`);
    }
    const callsBefore = backend.calls.length;
    const summaryItem = filterWorkspaceHubItems(backend.buildTree(), {
      navSection: "my_files",
      currentFolderPath: "/",
      searchQuery: "",
      conflictsOnly: false,
      openDocs: [],
      syncSnapshot: backend.buildTree().sync_snapshot,
    }).find((i) => i.virtualPath === "/Summary.md");
    assert.ok(summaryItem);

    await viewOnlyController.createFolderInCurrentFolder("ForbiddenDir");
    await viewOnlyController.handleRenameItem(summaryItem, "Renamed.md");
    await viewOnlyController.handleMoveItem(summaryItem, "/");
    await viewOnlyController.handleDeleteItem(summaryItem);
    assert.equal(viewOnlyMoveModalOpened, 0);
    assert.equal(
      backend.calls.length,
      callsBefore,
      "all CRUD methods must fail closed with zero IPC calls in view_only workspace",
    );

    // Jargon-free friendly move error for view_only.
    const moveErrText = formatFriendlyMoveError(
      { code: "capability_denied", message: "forbidden" },
      "folder",
    );
    assert.ok(moveErrText.toLowerCase().includes("view only"));
    assert.doesNotMatch(moveErrText, /\b(AEAD|HKDF|WKEK|DEK|manifest)\b/i);
  } finally {
    restoreTauri();
    restoreDom();
  }
});

// ============================================================================
// TIER 3 — CROSS-FEATURE PAIRWISE INTERACTIONS
// ============================================================================

test("t3_ui_open_tabs_and_breadcrumbs_across_full_crud_chain", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Work/Drafts", "/Published"],
    files: [
      {
        virtual_path: "/Work/Drafts/Spec.md",
        resource_id: "res_spec",
        opaque_blob_id: "blob_spec",
      },
      {
        virtual_path: "/Work/Drafts/Budget.xlsx",
        resource_id: "res_budget",
        opaque_blob_id: "blob_budget",
        mime_hint:
          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: async () => {},
    });
    tabMgr.openOrFocusTab(
      makeTabDescriptor("sess_spec", backend.workspaceId, "res_spec", "/Work/Drafts/Spec.md"),
      document.createElement("div"),
    );
    tabMgr.openOrFocusTab(
      makeTabDescriptor(
        "sess_budget",
        backend.workspaceId,
        "res_budget",
        "/Work/Drafts/Budget.xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      ),
      document.createElement("div"),
    );

    const syncTabsOnRewrite = (kind, oldPath, newPath) => {
      for (const tab of tabMgr.getTabs()) {
        const next = rewritePathAfterRenameOrMove(tab.virtualPath, oldPath, newPath, kind);
        if (next) {
          const name = leafNameOf(next);
          tabMgr.updateTabMeta(tab.tabId, {
            virtualPath: next,
            filename: name,
            iconKind: deriveTabIconKind(name, tab.mimeHint),
          });
        }
      }
    };

    const closeTabsOnDelete = async (kind, targetPath) => {
      const prefix = `${targetPath}/`;
      for (const tab of [...tabMgr.getTabs()]) {
        if (
          tab.virtualPath === targetPath ||
          (kind === "folder" && tab.virtualPath.startsWith(prefix))
        ) {
          tabMgr.removeTabImmediately(tab.tabId);
          await closeDocumentSession({ document_session_id: tab.documentSessionId });
        }
      }
    };

    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: () => {},
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onItemsRenamedOrMoved: (_ws, kind, oldPath, newPath) =>
        syncTabsOnRewrite(kind, oldPath, newPath),
      onItemsDeleted: (_ws, targetPath, kind) => closeTabsOnDelete(kind, targetPath),
      requestRender: () => {},
    });

    await controller.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    controller.navigateToFolder("/Work/Drafts");

    // Step 1: Create nested empty subfolder `/Work/Drafts/Appendix/Charts`.
    await controller.createFolderInCurrentFolder("Appendix/Charts");
    assert.equal(controller.getCurrentFolderPath(), "/Work/Drafts");

    // Step 2: Rename ancestor `/Work` -> `/Initiative` -> syncs currentFolderPath & BOTH tabs.
    await controller.handleRenameItem(
      {
        key: "folder:/Work",
        kind: "folder",
        iconKind: "folder",
        name: "Work",
        virtualPath: "/Work",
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
      "Initiative",
    );
    assert.equal(controller.getCurrentFolderPath(), "/Initiative/Drafts");
    assert.equal(
      tabMgr.getTab("sess_spec").virtualPath,
      "/Initiative/Drafts/Spec.md",
    );
    assert.equal(
      tabMgr.getTab("sess_budget").virtualPath,
      "/Initiative/Drafts/Budget.xlsx",
    );

    // Step 3: Move subtree `/Initiative` into `/Published` via MoveModalController -> syncs
    //         currentFolderPath to `/Published/Initiative/Drafts` & BOTH tabs!
    const moveModal = new MoveModalController({
      moveWorkspaceItem: (req) => moveWorkspaceItem(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_e2e_1",
      getExpectedSessionId: () => "sess_e2e_181",
      onStateChanged: () => {},
      onToast: () => {},
      onMoveCompleted: async (res) => {
        await controller.handleMoveCompleted(res);
      },
    });
    moveModal.open({
      workspaceId: backend.workspaceId,
      itemKind: "folder",
      itemName: "Initiative",
      sourcePath: "/Initiative",
      tree: backend.buildTree(),
    });
    assert.equal(moveModal.selectDestination("/Published"), true);
    assert.equal(await moveModal.submitMove(), true);
    assert.equal(controller.getCurrentFolderPath(), "/Published/Initiative/Drafts");
    assert.equal(
      tabMgr.getTab("sess_spec").virtualPath,
      "/Published/Initiative/Drafts/Spec.md",
    );
    assert.equal(
      tabMgr.getTab("sess_budget").virtualPath,
      "/Published/Initiative/Drafts/Budget.xlsx",
    );

    // Step 4: Recursively delete `/Published/Initiative` -> closes both tabs via
    //         `closeDocumentSession` and steps `currentFolderPath` up to surviving `/Published`!
    controller.navigateToFolder("/Published");
    const root = controller.renderHubWorkspace();
    const initRow = queryAll(
      root,
      (n) =>
        n.tagName === "TR" &&
        n.getAttribute("data-item-key") === "folder:/Published/Initiative",
    )[0];
    initRow.dispatch("contextmenu");
    queryAll(root, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    // Navigate inside the folder being deleted right before confirming to verify ancestor fallback.
    controller.navigateToFolder("/Published/Initiative/Drafts");
    queryAll(modalCtrl.renderModal(), (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(controller.getCurrentFolderPath(), "/Published");
    assert.equal(tabMgr.getTabs().length, 0);
    assert.deepEqual(backend.closedSessions.sort(), ["sess_budget", "sess_spec"]);
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t3_ui_move_modal_jit_auth_cancel_and_session_lock_interaction", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    folders: ["/Source", "/Dest"],
    files: [
      {
        virtual_path: "/Source/Secret.md",
        resource_id: "res_s",
        opaque_blob_id: "blob_s",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const triggerBtn = document.createElement("button");
    triggerBtn.focus();
    const cancelledReasons = [];
    const sessionEndedEvents = [];
    let jitMode = "cancel";
    let releaseDeferredJit = null;
    let ipcCalls = 0;

    let failNextMoveWithSessionLocked = false;
    const modal = new MoveModalController({
      moveWorkspaceItem: async (req) => {
        ipcCalls += 1;
        if (failNextMoveWithSessionLocked) {
          failNextMoveWithSessionLocked = false;
          throw { code: "session_locked", message: "Session is locked." };
        }
        return moveWorkspaceItem(req);
      },
      runWithJitAuth: async (_opts, fn) => {
        if (jitMode === "cancel") {
          throw new JitAuthCancelledError("user_cancelled");
        }
        if (jitMode === "defer_then_run") {
          await new Promise((resolve) => {
            releaseDeferredJit = resolve;
          });
          return fn();
        }
        return fn();
      },
      getDeviceId: () => "dev_e2e_1",
      getExpectedSessionId: () => "sess_e2e_181",
      onStateChanged: () => {},
      onToast: () => {},
      onSessionEnded: () => sessionEndedEvents.push(true),
      cancelJitPrompt: (reason) => cancelledReasons.push(reason),
    });

    // 1. JIT auth cancelled by user -> modal stays open, zero IPC call, selected destination preserved.
    modal.open({
      workspaceId: backend.workspaceId,
      itemKind: "file",
      itemName: "Secret.md",
      sourcePath: "/Source/Secret.md",
      tree: backend.buildTree(),
    });
    assert.equal(modal.selectDestination("/Dest"), true);
    const cancelOk = await modal.submitMove();
    assert.equal(cancelOk, false);
    assert.equal(ipcCalls, 0);
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.getSelectedDestinationPath(), "/Dest");

    // 2. Session lock / workspace switch closes modal while JIT prompt is pending:
    //    `cancelJitPrompt` is invoked, focus restores, and stale `modalGeneration` prevents
    //    ANY late IPC call even if the deferred promise later resolves!
    jitMode = "defer_then_run";
    const pendingSubmit = modal.submitMove();
    await new Promise((r) => setTimeout(r, 10));
    const focusBeforeClose = triggerBtn.focusedCount;
    modal.close("session_locked");
    assert.equal(modal.isOpen(), false);
    assert.equal(document.activeElement, triggerBtn);
    assert.equal(triggerBtn.focusedCount, focusBeforeClose + 1);
    assert.ok(cancelledReasons.includes("session_locked"));

    // Now resolve the deferred JIT promise — stale generation MUST NOT invoke `moveWorkspaceItem`!
    releaseDeferredJit();
    const lateResult = await pendingSubmit;
    assert.equal(lateResult, false);
    assert.equal(ipcCalls, 0);
    assert.equal(sessionEndedEvents.length, 0);

    // 3. Backend `session_locked` error during submit closes modal and triggers `onSessionEnded`!
    jitMode = "run";
    failNextMoveWithSessionLocked = true;
    modal.open({
      workspaceId: backend.workspaceId,
      itemKind: "file",
      itemName: "Secret.md",
      sourcePath: "/Source/Secret.md",
      tree: backend.buildTree(),
    });
    assert.equal(modal.selectDestination("/Dest"), true);
    const lockedOk = await modal.submitMove();
    assert.equal(lockedOk, false);
    assert.equal(ipcCalls, 1);
    assert.equal(modal.isOpen(), false);
    assert.equal(
      sessionEndedEvents.length,
      1,
      "session_locked IPC error during move submit must fire onSessionEnded",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

// ============================================================================
// TIER 4 — REAL-WORLD APPLICATION SCENARIO
// ============================================================================

test("t4_ui_workspace_reorg_end_to_end_user_journey", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory181Backend({
    workspaceId: "ws_q4_board",
    displayName: "Executive Vault",
    folders: ["/Inbox"],
    files: [
      {
        virtual_path: "/Inbox/BoardDeck.pptx",
        resource_id: "res_deck",
        opaque_blob_id: "blob_deck",
        mime_hint:
          "application/vnd.openxmlformats-officedocument.presentationml.presentation",
      },
      {
        virtual_path: "/Inbox/AuditReport.pdf",
        resource_id: "res_audit",
        opaque_blob_id: "blob_audit",
        mime_hint: "application/pdf",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);

  try {
    const toasts = [];
    const modalCtrl = new ContextualModalController(() => {});
    const tabMgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: async () => {},
    });
    tabMgr.openOrFocusTab(
      makeTabDescriptor(
        "tab_deck",
        backend.workspaceId,
        "res_deck",
        "/Inbox/BoardDeck.pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
      ),
      document.createElement("div"),
    );

    let moveModal = null;
    const browser = new WorkspaceBrowserController({
      getSession: () => makeSession(),
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      showToast: (msg, tone) => toasts.push({ msg, tone }),
      openContextualModal: (cfg) => modalCtrl.open(cfg),
      onOpenMoveModal: (item, tree) => {
        moveModal.open({
          workspaceId: tree.workspace_id,
          itemKind: item.kind,
          itemName: item.name,
          sourcePath: item.virtualPath,
          tree,
        });
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onItemsRenamedOrMoved: (_ws, kind, oldPath, newPath) => {
        for (const tab of tabMgr.getTabs()) {
          const next = rewritePathAfterRenameOrMove(tab.virtualPath, oldPath, newPath, kind);
          if (next) {
            const name = leafNameOf(next);
            tabMgr.updateTabMeta(tab.tabId, {
              virtualPath: next,
              filename: name,
              iconKind: deriveTabIconKind(name, tab.mimeHint),
            });
          }
        }
      },
      onItemsDeleted: async (_ws, targetPath, kind) => {
        const prefix = `${targetPath}/`;
        for (const tab of [...tabMgr.getTabs()]) {
          if (
            tab.virtualPath === targetPath ||
            (kind === "folder" && tab.virtualPath.startsWith(prefix))
          ) {
            tabMgr.removeTabImmediately(tab.tabId);
            await closeDocumentSession({ document_session_id: tab.documentSessionId });
          }
        }
      },
      requestRender: () => {},
    });

    moveModal = new MoveModalController({
      moveWorkspaceItem: (req) => moveWorkspaceItem(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_e2e_1",
      getExpectedSessionId: () => "sess_e2e_181",
      onStateChanged: () => {},
      onToast: (msg, tone) => toasts.push({ msg, tone }),
      onMoveCompleted: async (res) => {
        await browser.handleMoveCompleted(res);
      },
    });

    // 1. Open workspace and scaffold `/Finance/2026/Q4/Archive` in a single nested create.
    await browser.openWorkspaceById(backend.workspaceId, "dev_e2e_1");
    await browser.createFolderInCurrentFolder("Finance/2026/Q4/Archive");
    assert.ok(backend.folders.has("/Finance/2026/Q4/Archive"));

    // 2. Inspect empty `/Finance/2026/Q4/Archive` in Grid view & verify "Empty folder" state.
    browser.navigateToFolder("/Finance/2026/Q4/Archive");
    browser.setViewMode("grid");
    assert.ok(textOf(browser.renderHubWorkspace()).includes("Empty folder"));

    // 3. Move `/Inbox/BoardDeck.pptx` into `/Finance/2026/Q4` via real context-menu "Move"
    //    -> `onOpenMoveModal` -> DOM destination selection & form submit!
    browser.navigateToFolder("/Inbox");
    browser.setViewMode("list");
    const inboxView = browser.renderHubWorkspace();
    const deckRow = queryAll(
      inboxView,
      (n) => n.tagName === "TR" && textOf(n).includes("BoardDeck.pptx"),
    )[0];
    assert.ok(deckRow);
    deckRow.dispatch("contextmenu");
    queryAll(inboxView, (n) => n.getAttribute("data-context-action") === "move")[0].dispatch(
      "click",
    );
    assert.equal(moveModal.isOpen(), true);
    let moveModalEl = moveModal.renderModal();
    queryAll(
      moveModalEl,
      (n) => n.getAttribute("data-move-destination") === "/Finance/2026/Q4",
    )[0].dispatch("click");
    moveModalEl = moveModal.renderModal();
    queryAll(moveModalEl, (n) => n.getAttribute("data-move-form") === "true")[0].dispatch(
      "submit",
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(moveModal.isOpen(), false);
    assert.equal(
      tabMgr.getTab("tab_deck").virtualPath,
      "/Finance/2026/Q4/BoardDeck.pptx",
    );

    // 4. Rename `/Finance/2026/Q4` -> `/Finance/2026/Q4-Final` -> updates open tab & breadcrumb!
    browser.navigateToFolder("/Finance/2026/Q4/Archive");
    await browser.handleRenameItem(
      {
        key: "folder:/Finance/2026/Q4",
        kind: "folder",
        iconKind: "folder",
        name: "Q4",
        virtualPath: "/Finance/2026/Q4",
        folderPath: "/Finance/2026",
        sizeBytes: 0,
        fileCount: 1,
        conflictCount: 0,
        mimeHint: "inode/directory",
        effectivePermission: "edit",
        permissionReason: "capability_editable",
        syncStatus: "synced",
        hasConflict: false,
        isOpen: false,
        modifiedText: "—",
        sizeText: "1 item",
        accessLabel: "Editable",
        accessTooltip: "",
      },
      "Q4-Final",
    );
    assert.equal(browser.getCurrentFolderPath(), "/Finance/2026/Q4-Final/Archive");
    assert.equal(
      tabMgr.getTab("tab_deck").virtualPath,
      "/Finance/2026/Q4-Final/BoardDeck.pptx",
    );

    // 5. Delete `/Inbox` recursively (contains `AuditReport.pdf`) via context menu confirmation.
    browser.navigateToFolder("/");
    browser.setViewMode("list");
    const rootEl = browser.renderHubWorkspace();
    const inboxRow = queryAll(
      rootEl,
      (n) =>
        n.tagName === "TR" && n.getAttribute("data-item-key") === "folder:/Inbox",
    )[0];
    inboxRow.dispatch("contextmenu");
    queryAll(rootEl, (n) => n.getAttribute("data-context-action") === "delete")[0].dispatch(
      "click",
    );
    const delModal = modalCtrl.renderModal();
    assert.ok(textOf(delModal).includes("1 file"));
    queryAll(delModal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(backend.folders.has("/Inbox"), false);
    assert.equal(backend.files.has("/Inbox/AuditReport.pdf"), false);
    // Open BoardDeck tab in `/Finance/2026/Q4-Final` remains open and healthy!
    assert.equal(tabMgr.getTabs().length, 1);
    assert.equal(
      tabMgr.getTab("tab_deck").virtualPath,
      "/Finance/2026/Q4-Final/BoardDeck.pptx",
    );
    // Zero crypto jargon or legacy stub copy in any emitted toast.
    for (const t of toasts) {
      assert.doesNotMatch(t.msg, /not yet enabled|coming soon|AEAD|WKEK|DEK|manifest/i);
    }
  } finally {
    restoreTauri();
    restoreDom();
  }
});
