/**
 * Native Node 22 verification suite for Wave 1 Workspace Hub Redesign (Story #148).
 * Covers pure-DOM SVG icons, Workspace Hub domain model, WorkspaceBrowserController
 * DOM interactions, branding/jargon guards, and strict CSP/palette invariants.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  createFileTypeIcon,
  createNavIcon,
  createVeilLogoMark,
} from "../src/icons.ts";
import { ContextualModalController } from "../src/jitAuth.ts";
import {
  buildWikiPageVirtualPath,
  WorkspaceBrowserController,
} from "../src/workspaceBrowser.ts";
import {
  buildDetailsInspectorModel,
  buildFolderBreadcrumbs,
  classifyFileIconKind,
  evaluateProtectionHealth,
  filterWorkspaceHubItems,
  formatAccessLabel,
  formatFriendlySyncStatus,
  getFolderChildrenAtPath,
  shouldTriggerHubSearchShortcut,
  switchSettingsModalTab,
} from "../src/workspaceHubModel.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");

class MockDomNode {
  constructor(tagName, namespaceURI = null) {
    this.tagName = tagName.toUpperCase();
    this.namespaceURI = namespaceURI;
    this.id = "";
    this.className = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.selected = false;
    this.type = "";
    this.name = "";
    this.title = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.focused = false;
    this.isConnected = true;
    this.classList = {
      contains: (cls) => this.className.split(/\s+/).includes(cls),
    };
  }

  setAttribute(name, value) {
    if (name === "class") {
      this.className = String(value);
    }
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    if (name === "class") {
      return this.className || this.attributes.get("class") || null;
    }
    return this.attributes.get(name) ?? null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  appendChild(child) {
    child.isConnected = true;
    this.children.push(child);
    return child;
  }

  replaceChildren(...nodes) {
    for (const prev of this.children) {
      prev.isConnected = false;
    }
    for (const next of nodes) {
      next.isConnected = true;
    }
    this.children = [...nodes];
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, []);
    }
    this.listeners.get(type).push(fn);
  }

  dispatch(type, extra = {}) {
    const fns = this.listeners.get(type) ?? [];
    let prevented = false;
    let stopped = false;
    const event = {
      type,
      target: this,
      preventDefault() {
        prevented = true;
      },
      stopPropagation() {
        stopped = true;
      },
      ...extra,
    };
    for (const fn of fns) {
      fn(event);
    }
    return { prevented, stopped };
  }

  focus() {
    this.focused = true;
  }

  select() {}
}

function installMockDocument() {
  const prevDocument = globalThis.document;
  const docElement = new MockDomNode("html");
  globalThis.document = {
    documentElement: docElement,
    createElement: (tag) => new MockDomNode(tag),
    createElementNS: (ns, tag) => new MockDomNode(tag, ns),
  };
  return () => {
    if (prevDocument === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDocument;
    }
  };
}

function findAll(root, predicate, out = []) {
  if (!root) {
    return out;
  }
  if (predicate(root)) {
    out.push(root);
  }
  for (const child of root.children ?? []) {
    findAll(child, predicate, out);
  }
  return out;
}

function collectText(node) {
  if (!node) {
    return "";
  }
  const parts = [];
  if (node.textContent) {
    parts.push(node.textContent);
  }
  for (const child of node.children ?? []) {
    parts.push(collectText(child));
  }
  return parts.join(" ").replace(/\s+/g, " ").trim();
}

function createSampleTree() {
  return {
    workspace_id: "ws_acme_finance_01",
    display_name: "Acme Finance",
    manifest_revision: 12,
    manifest_blob_id: "blob_manifest_12",
    access_mode: "editable",
    total_files: 6,
    total_folders: 1,
    editable_file_count: 4,
    view_only_file_count: 2,
    conflict_file_count: 0,
    nodes: [
      {
        kind: "folder",
        name: "Q4 Board Packet",
        path: "/Q4 Board Packet",
        file_count: 2,
        conflict_count: 0,
        children: [
          {
            kind: "file",
            name: "Revenue_Model.xlsx",
            virtual_path: "/Q4 Board Packet/Revenue_Model.xlsx",
            resource_id: "res_xlsx_1",
            opaque_blob_id: "blob_xlsx_1",
            size_bytes: 24576,
            mime_hint:
              "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            effective_permission: "edit",
            permission_reason: "capability_editable",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          },
          {
            kind: "file",
            name: "Board_Deck.pptx",
            virtual_path: "/Q4 Board Packet/Board_Deck.pptx",
            resource_id: "res_pptx_1",
            opaque_blob_id: "blob_pptx_1",
            size_bytes: 512000,
            mime_hint:
              "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            effective_permission: "view_only",
            permission_reason: "capability_view_only",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          },
        ],
      },
      {
        kind: "file",
        name: "Executive_Summary.docx",
        virtual_path: "/Executive_Summary.docx",
        resource_id: "res_docx_1",
        opaque_blob_id: "blob_docx_1",
        size_bytes: 16384,
        mime_hint:
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        kind: "file",
        name: "Audit_Report.pdf",
        virtual_path: "/Audit_Report.pdf",
        resource_id: "res_pdf_1",
        opaque_blob_id: "blob_pdf_1",
        size_bytes: 204800,
        mime_hint: "application/pdf",
        effective_permission: "view_only",
        permission_reason: "format_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        kind: "file",
        name: "Handbook.md",
        virtual_path: "/Handbook.md",
        resource_id: "res_md_1",
        opaque_blob_id: "blob_md_1",
        size_bytes: 4096,
        mime_hint: "text/markdown",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        kind: "file",
        name: "Architecture.png",
        virtual_path: "/Architecture.png",
        resource_id: "res_img_1",
        opaque_blob_id: "blob_img_1",
        size_bytes: 81920,
        mime_hint: "image/png",
        effective_permission: "view_only",
        permission_reason: "format_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
    ],
    entries: [
      {
        name: "Revenue_Model.xlsx",
        folder_path: "/Q4 Board Packet",
        virtual_path: "/Q4 Board Packet/Revenue_Model.xlsx",
        resource_id: "res_xlsx_1",
        opaque_blob_id: "blob_xlsx_1",
        size_bytes: 24576,
        mime_hint:
          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Board_Deck.pptx",
        folder_path: "/Q4 Board Packet",
        virtual_path: "/Q4 Board Packet/Board_Deck.pptx",
        resource_id: "res_pptx_1",
        opaque_blob_id: "blob_pptx_1",
        size_bytes: 512000,
        mime_hint:
          "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        effective_permission: "view_only",
        permission_reason: "capability_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Executive_Summary.docx",
        folder_path: "/",
        virtual_path: "/Executive_Summary.docx",
        resource_id: "res_docx_1",
        opaque_blob_id: "blob_docx_1",
        size_bytes: 16384,
        mime_hint:
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Audit_Report.pdf",
        folder_path: "/",
        virtual_path: "/Audit_Report.pdf",
        resource_id: "res_pdf_1",
        opaque_blob_id: "blob_pdf_1",
        size_bytes: 204800,
        mime_hint: "application/pdf",
        effective_permission: "view_only",
        permission_reason: "format_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Handbook.md",
        folder_path: "/",
        virtual_path: "/Handbook.md",
        resource_id: "res_md_1",
        opaque_blob_id: "blob_md_1",
        size_bytes: 4096,
        mime_hint: "text/markdown",
        effective_permission: "edit",
        permission_reason: "capability_editable",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
      {
        name: "Architecture.png",
        folder_path: "/",
        virtual_path: "/Architecture.png",
        resource_id: "res_img_1",
        opaque_blob_id: "blob_img_1",
        size_bytes: 81920,
        mime_hint: "image/png",
        effective_permission: "view_only",
        permission_reason: "format_view_only",
        hydration: "hydrated",
        sync_status: "synced",
        conflict_blobs: [],
      },
    ],
    unindexed_blobs: [],
    sync_snapshot: {
      workspace_id: "ws_acme_finance_01",
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };
}

function createSampleSession(openDocs = []) {
  return {
    status: "authenticated",
    server_url: "https://vault.example.internal",
    user_id: "user_1",
    username: "alex@acme.example",
    session_id: "sess_1",
    role: "member",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    access_expires_at: "2026-12-09T01:00:00.000Z",
    active_device_id: "dev_secret_12345",
    crypto_posture: "pq_hybrid_x25519_mlkem768",
    device_key_algorithm: "x25519-mlkem768",
    open_document_sessions: openDocs,
  };
}

test("icons.ts builds pure-DOM geometric V logo, nav icons, and all 8 color-coded file-type icons via createElementNS", () => {
  const restore = installMockDocument();
  try {
    const logo = createVeilLogoMark("veil-logo-lg");
    assert.equal(logo.tagName, "SVG");
    assert.equal(logo.namespaceURI, "http://www.w3.org/2000/svg");
    assert.equal(logo.getAttribute("aria-label"), "Veil");
    assert.ok(logo.className.includes("veil-logo-mark"));
    assert.ok(logo.children.length >= 3);

    const fileKinds = [
      "folder",
      "docx",
      "xlsx",
      "pptx",
      "pdf",
      "md",
      "image",
      "generic",
    ];
    for (const kind of fileKinds) {
      const icon = createFileTypeIcon(kind);
      assert.equal(icon.tagName, "SVG");
      assert.equal(icon.namespaceURI, "http://www.w3.org/2000/svg");
      assert.ok(
        icon.className.includes(`veil-icon-${kind}`),
        `expected .veil-icon-${kind} class`,
      );
      assert.equal(icon.getAttribute("style"), null);
    }

    const navKinds = [
      "my_files",
      "recent",
      "wiki",
      "shared",
      "shield",
      "lock",
      "search",
      "plus",
      "upload",
      "list",
      "grid",
      "info",
      "more",
      "close",
      "chevron_right",
      "sun",
      "moon",
      "alert",
      "settings",
    ];
    for (const kind of navKinds) {
      const icon = createNavIcon(kind);
      assert.equal(icon.tagName, "SVG");
      assert.equal(icon.namespaceURI, "http://www.w3.org/2000/svg");
      assert.ok(icon.children.length >= 1);
    }
  } finally {
    restore();
  }
});

test("workspaceHubModel classifies all 8 file types, builds breadcrumbs, and navigates folder children safely", () => {
  assert.equal(classifyFileIconKind("Q4", undefined, true), "folder");
  assert.equal(classifyFileIconKind("Memo.docx"), "docx");
  assert.equal(classifyFileIconKind("Budget.xlsx"), "xlsx");
  assert.equal(classifyFileIconKind("Pitch.pptx"), "pptx");
  assert.equal(classifyFileIconKind("Signed.pdf"), "pdf");
  assert.equal(classifyFileIconKind("Runbook.md"), "md");
  assert.equal(classifyFileIconKind("Notes.markdown"), "md");
  assert.equal(classifyFileIconKind("Diagram.webp"), "image");
  assert.equal(classifyFileIconKind("Export.csv", "text/csv"), "generic");

  const crumbs = buildFolderBreadcrumbs(
    "Acme Finance",
    "/Q4 Board Packet/Drafts",
  );
  assert.deepEqual(crumbs, [
    { label: "Acme Finance", path: "/", isCurrent: false },
    { label: "Q4 Board Packet", path: "/Q4 Board Packet", isCurrent: false },
    { label: "Drafts", path: "/Q4 Board Packet/Drafts", isCurrent: true },
  ]);

  const tree = createSampleTree();
  const rootChildren = getFolderChildrenAtPath(tree, "/");
  assert.equal(rootChildren.folders.length, 1);
  assert.equal(rootChildren.files.length, 4);

  const q4Children = getFolderChildrenAtPath(tree, "/Q4 Board Packet");
  assert.equal(q4Children.resolvedPath, "/Q4 Board Packet");
  assert.equal(q4Children.folders.length, 0);
  assert.deepEqual(
    q4Children.files.map((f) => f.name),
    ["Board_Deck.pptx", "Revenue_Model.xlsx"],
  );

  // Unknown path safely falls back to root
  const fallback = getFolderChildrenAtPath(tree, "/DoesNotExist");
  assert.equal(fallback.resolvedPath, "/");
  assert.equal(fallback.folders.length, 1);
});

test("workspaceHubModel filters My Files, Recent, Wiki, Shared with me, and recursive search across files & wiki", () => {
  const tree = createSampleTree();
  const openDoc = {
    document_session_id: "doc_sess_1",
    workspace_id: tree.workspace_id,
    resource_id: "res_docx_1",
    virtual_path: "/Executive_Summary.docx",
    original_filename: "Executive_Summary.docx",
    mime_hint:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    access_mode: "editable",
    watermark_required: false,
    document_version: 5,
    plaintext_bytes: 18000,
    cipher_suite: "xchacha20-poly1305",
    key_version: 2,
    created_at: "2026-12-01T10:00:00Z",
    modified_at: "2026-12-08T18:30:00Z",
    opened_at: "2026-12-08T22:00:00Z",
    claim_expires_at: "2026-12-08T23:00:00Z",
  };

  const baseOpts = {
    currentFolderPath: "/",
    searchQuery: "",
    conflictsOnly: false,
    openDocs: [openDoc],
    recentEntries: [
      {
        workspaceId: tree.workspace_id,
        resourceId: "res_md_1",
        virtualPath: "/Handbook.md",
        name: "Handbook.md",
        openedAtMs: Date.parse("2026-12-08T22:30:00Z"),
      },
    ],
    syncSnapshot: tree.sync_snapshot,
  };

  // My Files at root shows 1 folder + 4 root files
  const myFiles = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "my_files",
  });
  assert.equal(myFiles.length, 5);
  assert.equal(myFiles[0].kind, "folder");
  assert.equal(myFiles[0].name, "Q4 Board Packet");

  // Search filters recursively across nested files and Wiki pages
  const searchNested = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "my_files",
    searchQuery: "revenue",
  });
  assert.deepEqual(
    searchNested.map((i) => i.name),
    ["Revenue_Model.xlsx"],
  );

  const searchWiki = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "my_files",
    searchQuery: "handbook",
  });
  assert.deepEqual(
    searchWiki.map((i) => i.name),
    ["Handbook.md"],
  );

  // Wiki section lists only Markdown pages
  const wikiItems = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "wiki",
  });
  assert.deepEqual(
    wikiItems.map((i) => i.name),
    ["Handbook.md"],
  );

  // Shared with me lists capability_view_only entries
  const sharedItems = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "shared",
  });
  assert.deepEqual(
    sharedItems.map((i) => i.name),
    ["Board_Deck.pptx"],
  );

  // Recent lists newest first (Handbook.md opened at 22:30 before Executive_Summary.docx at 22:00)
  const recentItems = filterWorkspaceHubItems(tree, {
    ...baseOpts,
    navSection: "recent",
  });
  assert.deepEqual(
    recentItems.map((i) => i.name),
    ["Handbook.md", "Executive_Summary.docx"],
  );

  // Details inspector enriches open docs with honest version/date and never fakes unopened dates
  const session = createSampleSession([openDoc]);
  const openItem = myFiles.find((i) => i.name === "Executive_Summary.docx");
  const openDetails = buildDetailsInspectorModel(openItem, tree, openDoc, session);
  assert.equal(openDetails.isEncrypted, true);
  assert.equal(openDetails.versionText, "Version 5");
  assert.equal(openDetails.accessLabel, "Editable");
  assert.match(openDetails.lastEditedText, /Dec 8, 2026/);

  const closedItem = myFiles.find((i) => i.name === "Audit_Report.pdf");
  const closedDetails = buildDetailsInspectorModel(
    closedItem,
    tree,
    undefined,
    session,
  );
  assert.equal(closedDetails.isEncrypted, true);
  assert.equal(closedDetails.versionText, "Workspace rev. 12");
  assert.equal(closedDetails.accessLabel, "View only");
  assert.equal(closedDetails.lastEditedText, "Synced");
});

test("evaluateProtectionHealth produces calm healthy state with zero alerts and surfaces alerts only when degraded", () => {
  const nowMs = Date.parse("2026-12-09T00:00:00.000Z");
  const healthyInputs = {
    session: createSampleSession(),
    status: {
      desktop_version: "0.9.0",
      core_version: "0.9.0",
      envelope_format_version: 2,
      cipher_suites: ["xchacha20-poly1305"],
      key_wrap_algorithms: ["x25519-mlkem768"],
      server_url: "https://vault.example.internal",
      nextcloud_url: "https://files.example.internal",
      storage_backend: "nextcloud",
      sync_root_configured: true,
      platform: "linux",
      csp_enforced: true,
      open_document_sessions: 0,
    },
    displayProtection: {
      configured_mode: "strict",
      enforcement: "enforced",
      host_platform: "linux",
      sensitive_documents_allowed: true,
      windows: [],
    },
    securityPosture: {
      platform: "linux",
      enforcement_mode: "strict",
      os_sandbox_available: true,
      active_confinement_tier: "linux_namespaces",
      active_executor_name: "sandbox",
      sandbox_capabilities: {},
      hardware_attestation: {
        posture: "verified",
        verified: true,
        platform: "linux",
        key_algorithm: "ed25519",
        details: "",
      },
      sandbox_compliant: true,
      csp_enforced: true,
      details: "",
    },
    syncSnapshot: {
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    nowMs,
  };

  const healthy = evaluateProtectionHealth(healthyInputs);
  assert.equal(healthy.tone, "healthy");
  assert.equal(healthy.label, "Protected");
  assert.equal(healthy.alerts.length, 0);

  // Screen capture protection blocked -> danger + display_protection banner
  const captureLost = evaluateProtectionHealth({
    ...healthyInputs,
    displayProtection: {
      ...healthyInputs.displayProtection,
      sensitive_documents_allowed: false,
      denial_reason: "Screen capture detected.",
    },
  });
  assert.equal(captureLost.tone, "danger");
  assert.equal(captureLost.alerts[0].id, "display_protection");
  assert.equal(captureLost.alerts[0].isDisplayProtectionBlocked, true);

  // Sync conflict -> warning + View conflicts action
  const conflict = evaluateProtectionHealth({
    ...healthyInputs,
    syncSnapshot: {
      ...healthyInputs.syncSnapshot,
      state: "conflict",
      active_conflicts: { blob_1: { local_version: "1", remote_version: "2" } },
    },
  });
  assert.equal(conflict.tone, "warning");
  assert.equal(conflict.alerts[0].id, "sync_conflict");
  assert.equal(conflict.alerts[0].actionKind, "view_conflicts");

  // Session expiring within 10 minutes -> warning + session_expiring alert
  const expiring = evaluateProtectionHealth({
    ...healthyInputs,
    session: {
      ...healthyInputs.session,
      access_expires_at: "2026-12-09T00:05:00.000Z",
    },
  });
  assert.equal(expiring.tone, "warning");
  assert.ok(expiring.alerts.some((a) => a.id === "session_expiring"));

  // Exact expiry boundary (remainingMs === 0) must stay warning with expired message
  const expiredAtBoundary = evaluateProtectionHealth({
    ...healthyInputs,
    session: {
      ...healthyInputs.session,
      access_expires_at: "2026-12-09T00:00:00.000Z",
    },
  });
  assert.equal(expiredAtBoundary.tone, "warning");
  assert.equal(expiredAtBoundary.label, "Attention");
  assert.equal(expiredAtBoundary.alerts.length, 1);
  assert.equal(expiredAtBoundary.alerts[0].id, "session_expiring");
  assert.match(expiredAtBoundary.alerts[0].message, /Your session has expired/i);
  assert.doesNotMatch(expiredAtBoundary.alerts[0].message, /\b0 minutes\b|-/);

  // Already-expired authenticated session (remainingMs < 0) must NOT revert to Protected
  const expiredPast = evaluateProtectionHealth({
    ...healthyInputs,
    session: {
      ...healthyInputs.session,
      access_expires_at: "2026-12-08T23:55:00.000Z",
    },
  });
  assert.equal(expiredPast.tone, "warning");
  assert.equal(expiredPast.label, "Attention");
  assert.equal(expiredPast.alerts.length, 1);
  assert.equal(expiredPast.alerts[0].id, "session_expiring");
  assert.match(expiredPast.alerts[0].message, /Your session has expired/i);

  // Friendly formatters
  assert.equal(formatAccessLabel("edit"), "Editable");
  assert.equal(formatAccessLabel("view_only"), "View only");
  assert.equal(formatFriendlySyncStatus("missing_on_storage"), "Unavailable");
});

test("WorkspaceBrowserController supports List/Grid toggle, breadcrumbs, search, + New 5 items, CSP-safe context menu, Details drawer, and purge scrubbing", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  let session = createSampleSession();
  const banners = [];
  let renderCount = 0;
  let syncCallback = null;
  let syncChanges = 0;

  const mockTauriInternals = {
    invoke: async (cmd) => {
      if (cmd === "browse_workspace_tree") {
        return tree;
      }
      if (cmd === "discover_workspaces") {
        return { workspaces: [{ workspace_id: tree.workspace_id, source: "local" }] };
      }
      if (cmd === "plugin:event|listen") {
        return 1;
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: (cb) => {
      syncCallback = cb;
      return 1;
    },
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = {
    __TAURI_INTERNALS__: mockTauriInternals,
  };

  try {
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: (notice, error) => {
        banners.push({ notice, error });
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => {},
      onCloseDocument: async () => {},
      onSyncSnapshotChanged: () => {
        syncChanges += 1;
      },
      requestRender: () => {
        renderCount += 1;
      },
    });
    await controller.attachSyncEventListener();

    // Open workspace without any persistent passphrase box (Wave 2)
    let root = controller.renderHubWorkspace();
    const openForm = findAll(root, (n) => n.tagName === "FORM")[0];
    assert.ok(openForm, "expected open workspace form when tree is null");
    assert.equal(
      findAll(openForm, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
      "Wave 2 open workspace card must contain ZERO password inputs",
    );
    const wsInput = findAll(openForm, (n) => n.name === "workspace_id")[0];
    wsInput.value = tree.workspace_id;
    openForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(controller.getActiveWorkspaceId(), tree.workspace_id);

    // Re-render open Workspace Hub and verify ZERO persistent password/passphrase inputs
    root = controller.renderHubWorkspace();
    assert.equal(
      findAll(root, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
      "Wave 2 unlocked Workspace Hub must contain ZERO persistent password/passphrase inputs",
    );

    // Details drawer is collapsed by default
    assert.equal(controller.isDetailsOpen(), false);
    assert.equal(
      findAll(root, (n) => n.classList.contains("hub-details-drawer")).length,
      0,
    );

    // Default List view renders table with Editable & View only pills (zero "View-Only (Format)")
    const table = findAll(root, (n) => n.classList.contains("hub-file-table"))[0];
    assert.ok(table, "expected list view table by default");
    const tableText = collectText(table);
    assert.ok(tableText.includes("Editable"));
    assert.ok(tableText.includes("View only"));
    assert.ok(!tableText.includes("View-Only (Format)"));

    // + New dropdown shows all 5 required items
    const newBtn = findAll(root, (n) => n.classList.contains("hub-new-btn"))[0];
    newBtn.dispatch("click");
    const newItems = findAll(root, (n) => n.getAttribute("data-new-item") !== null);
    assert.deepEqual(
      newItems.map((n) => n.getAttribute("data-new-item")),
      ["folder", "docx", "xlsx", "pptx", "wiki"],
    );

    // Clicking folder navigates into Q4 Board Packet & updates breadcrumbs
    const folderBtn = findAll(
      root,
      (n) =>
        n.classList.contains("hub-item-name-btn") &&
        n.textContent === "Q4 Board Packet",
    )[0];
    folderBtn.dispatch("click");
    assert.equal(controller.getCurrentFolderPath(), "/Q4 Board Packet");
    const crumbsText = collectText(
      findAll(root, (n) => n.classList.contains("hub-breadcrumbs"))[0],
    );
    assert.ok(crumbsText.includes("Acme Finance"));
    assert.ok(crumbsText.includes("Q4 Board Packet"));

    // Clicking root breadcrumb returns to "/"
    const rootCrumb = findAll(
      root,
      (n) =>
        n.classList.contains("hub-breadcrumb-link") &&
        n.textContent === "Acme Finance",
    )[0];
    rootCrumb.dispatch("click");
    assert.equal(controller.getCurrentFolderPath(), "/");

    // Live search filters across files and Wiki pages
    const searchInput = findAll(
      root,
      (n) => n.classList.contains("hub-search-input"),
    )[0];
    searchInput.value = "handbook";
    searchInput.dispatch("input");
    const searchRows = findAll(root, (n) => n.classList.contains("hub-file-row"));
    assert.equal(searchRows.length, 1);
    assert.ok(collectText(searchRows[0]).includes("Handbook.md"));

    // Clear search, test right-click contextmenu -> Details opens drawer with zero .style.*
    searchInput.value = "";
    searchInput.dispatch("input");
    const pdfRow = findAll(
      root,
      (n) =>
        n.classList.contains("hub-file-row") &&
        collectText(n).includes("Audit_Report.pdf"),
    )[0];
    const ctxResult = pdfRow.dispatch("contextmenu");
    assert.equal(ctxResult.prevented, true);
    const contextMenu = findAll(
      root,
      (n) => n.classList.contains("hub-context-menu"),
    )[0];
    assert.ok(contextMenu, "right-click must open row-anchored context menu");
    assert.equal(contextMenu.getAttribute("style"), null);

    const detailsAction = findAll(
      contextMenu,
      (n) => n.getAttribute("data-context-action") === "details",
    )[0];
    detailsAction.dispatch("click");
    assert.equal(controller.isDetailsOpen(), true);
    const drawer = findAll(
      root,
      (n) => n.classList.contains("hub-details-drawer"),
    )[0];
    assert.ok(drawer, "Details drawer must open from context menu");
    const drawerText = collectText(drawer);
    assert.ok(drawerText.includes("Audit_Report.pdf"));
    assert.ok(drawerText.includes("End-to-end encrypted"));
    assert.ok(drawerText.includes("Acme Finance"));

    // Toggle to Grid view
    const gridBtn = findAll(
      root,
      (n) => n.getAttribute("aria-label") === "Grid view",
    )[0];
    gridBtn.dispatch("click");
    assert.equal(controller.getViewMode(), "grid");
    assert.ok(
      findAll(root, (n) => n.classList.contains("hub-file-grid")).length === 1,
    );

    // Live sync conflict event updates conflict banner & health callback surgically without wiping search input
    searchInput.value = "Executive";
    const prevSyncChanges = syncChanges;
    if (syncCallback) {
      syncCallback({
        event: "veil://workspace-sync",
        payload: {
          workspace_id: tree.workspace_id,
          blob_id: "blob_docx_1",
          state: "conflict",
          watching: true,
          conflict: { local_version: "2", remote_version: "3" },
          sequence: 2,
          timestamp_ms: 1700000000000,
        },
      });
    }
    assert.equal(searchInput.value, "Executive");
    assert.ok(syncChanges > prevSyncChanges);
    const conflictBanner = findAll(
      root,
      (n) => n.classList.contains("wb-conflict-banner"),
    )[0];
    assert.ok(conflictBanner);
    assert.ok(
      collectText(conflictBanner).includes("Executive_Summary.docx"),
      "conflict banner should resolve opaque blob ID to decrypted filename",
    );

    // Purge scrubs tree, search input, and recent state immediately
    controller.purgeUiState(true);
    assert.equal(controller.getActiveTree(), null);
    assert.equal(searchInput.value, "");
    assert.equal(controller.isDetailsOpen(), false);
    assert.ok(renderCount >= 0);
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("Wave 1 branding, CSP, storage, and light-first CSS token static audits pass", () => {
  const indexHtml = fs.readFileSync(path.join(UI_ROOT, "index.html"), "utf8");
  assert.match(indexHtml, /<title>Veil<\/title>/);

  const tsFiles = fs
    .readdirSync(UI_SRC_DIR)
    .filter((f) => f.endsWith(".ts"));
  for (const file of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
    assert.doesNotMatch(
      raw,
      /Veil Office Suite/i,
      `${file} must never brand the product as "Veil Office Suite"`,
    );
    assert.doesNotMatch(
      codeOnly,
      /\b(localStorage|sessionStorage)\b/,
      `${file} must never use localStorage or sessionStorage`,
    );
  }

  // Node-testable Wave 1 modules must NOT import .css files
  for (const mod of ["icons.ts", "workspaceHubModel.ts", "workspaceBrowser.ts"]) {
    const src = fs.readFileSync(path.join(UI_SRC_DIR, mod), "utf8");
    assert.doesNotMatch(
      src,
      /import\s+["'][^"']+\.css["']/,
      `${mod} must not import .css files directly`,
    );
  }

  // Zero bare hardcoded hex/rgba literals in component CSS files outside styles.css token blocks & watermarkOverlay.css fallbacks
  const componentCssFiles = [
    "workspaceBrowser.css",
    "editorViewport.css",
    "editorSaveControls.css",
    "viewerPanel.css",
    "markdownWiki.css",
    "lokEditor.css",
  ];
  for (const cssFile of componentCssFiles) {
    const rawCss = fs.readFileSync(path.join(UI_SRC_DIR, cssFile), "utf8");
    const cssWithoutComments = rawCss.replace(/\/\*[\s\S]*?\*\//g, "");
    assert.doesNotMatch(
      cssWithoutComments,
      /#[0-9a-fA-F]{3,8}\b|rgba?\(/,
      `${cssFile} must use semantic CSS variables from styles.css instead of hardcoded colors`,
    );
  }
});

test("Iteration 2 regressions: Wiki composer survival/Escape/error preservation, in-place dblclick selection, purge DOM scrubbing, nav/search sync, and disabled menu guard", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  const session = createSampleSession();
  const banners = [];
  let renderCount = 0;
  let busyDepth = 0;
  let maxConcurrentRunAction = 0;
  const openedDocs = [];
  let failNextOpenDocument = false;

  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      if (cmd === "browse_workspace_tree") {
        return tree;
      }
      if (cmd === "wiki_create_page") {
        return {
          resource_id: "res_md_new",
          virtual_path: payload?.request?.virtual_path ?? "/New_Notes.md",
        };
      }
      if (cmd === "plugin:event|listen") {
        return 1;
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = {
    __TAURI_INTERNALS__: mockTauriInternals,
  };

  try {
    const modalCtrl = new ContextualModalController(() => {
      renderCount += 1;
    });
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => busyDepth > 0,
      runAction: async (fn) => {
        busyDepth += 1;
        maxConcurrentRunAction = Math.max(maxConcurrentRunAction, busyDepth);
        try {
          await fn();
        } catch (err) {
          banners.push({
            notice: null,
            error: err instanceof Error ? err.message : String(err),
          });
        } finally {
          busyDepth -= 1;
        }
      },
      setBanner: (notice, error) => {
        banners.push({ notice, error });
      },
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async (wsId, resId, _dev, _pass, opts) => {
        openedDocs.push({ wsId, resId, opts });
        if (failNextOpenDocument) {
          banners.push({
            notice: null,
            error: "Display protection blocked opening document.",
          });
        }
      },
      onCloseDocument: async () => {},
      requestRender: () => {
        renderCount += 1;
      },
    });

    // Before opening workspace, search input is disabled and focusSearchInput() returns false
    let root = controller.renderHubWorkspace();
    assert.equal(controller.focusSearchInput(), false);

    // Open workspace (zero passphrase box)
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 10));
    root = controller.renderHubWorkspace();

    // 1. + New -> Wiki Page (.md) stops propagation, opens contextual modal with ZERO password inputs
    const newBtn = findAll(root, (n) => n.classList.contains("hub-new-btn"))[0];
    newBtn.dispatch("click");
    const wikiNewBtn = findAll(
      root,
      (n) => n.getAttribute("data-new-item") === "wiki",
    )[0];
    assert.ok(wikiNewBtn, "expected Wiki Page (.md) menu item");
    const wikiNewClick = wikiNewBtn.dispatch("click");
    assert.equal(
      wikiNewClick.stopped,
      true,
      "+ New menu item click must stopPropagation",
    );
    assert.equal(modalCtrl.getActiveKind(), "new_wiki_page");
    let modal = modalCtrl.renderModal();
    assert.ok(modal, "expected contextual New Wiki Page modal to open");
    assert.equal(
      findAll(modal, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
      "contextual New Wiki Page modal must contain ZERO password inputs",
    );

    // Outside click calls closeTransientMenus() -> MUST NOT close contextual modal
    assert.equal(controller.closeTransientMenus(), false);
    assert.equal(modalCtrl.isOpen(), true);

    // Escape closes contextual modal cleanly
    assert.equal(modalCtrl.close(), true);
    assert.equal(modalCtrl.isOpen(), false);

    // Re-open contextual modal and submit -> sequential runAction (no nesting) and downstream open error is NOT masked
    findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch("click");
    findAll(
      root,
      (n) => n.getAttribute("data-new-item") === "wiki",
    )[0].dispatch("click");
    modal = modalCtrl.renderModal();
    findAll(modal, (n) => n.name === "wiki_page_title")[0].value =
      "Q4 Security Runbook";
    const modalForm = findAll(modal, (n) => n.tagName === "FORM")[0];
    maxConcurrentRunAction = 0;
    failNextOpenDocument = true;
    banners.length = 0;
    modalForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(
      maxConcurrentRunAction,
      1,
      "handleCreateWikiPage must run actions sequentially without nested runAction",
    );
    assert.equal(openedDocs.length, 1);
    assert.equal(
      banners[banners.length - 1]?.error,
      "Display protection blocked opening document.",
      "downstream onOpenDocument error must NOT be masked by a trailing success banner",
    );
    failNextOpenDocument = false;
    assert.equal(modalCtrl.isOpen(), false);

    // 2. Empty-state "New Wiki Page" button stops propagation and opens contextual modal
    const noWikiTree = {
      ...createSampleTree(),
      nodes: createSampleTree().nodes.filter((n) => n.name !== "Handbook.md"),
      entries: createSampleTree().entries.filter((e) => e.name !== "Handbook.md"),
    };
    const prevInvoke = mockTauriInternals.invoke;
    mockTauriInternals.invoke = async (cmd) =>
      cmd === "browse_workspace_tree" ? noWikiTree : prevInvoke(cmd);
    await controller.reloadActiveWorkspaceTree();
    mockTauriInternals.invoke = prevInvoke;
    controller.setNavSection("wiki");
    root = controller.renderHubWorkspace();
    const emptyWikiBtn = findAll(
      root,
      (n) => n.tagName === "BUTTON" && n.textContent === "New Wiki Page",
    )[0];
    assert.ok(emptyWikiBtn, "expected empty-state New Wiki Page button");
    const emptyWikiClick = emptyWikiBtn.dispatch("click");
    assert.equal(
      emptyWikiClick.stopped,
      true,
      "empty-state New Wiki Page click must stopPropagation",
    );
    assert.equal(modalCtrl.getActiveKind(), "new_wiki_page");
    modalCtrl.close();

    // 3. setConflictsOnly(true) from "wiki" transitions navSection to "my_files" & invokes requestRender()
    controller.setNavSection("wiki");
    const rendersBeforeConflicts = renderCount;
    controller.setConflictsOnly(true);
    assert.equal(controller.getNavSection(), "my_files");
    assert.ok(
      renderCount > rendersBeforeConflicts,
      "setConflictsOnly(true) from wiki must call requestRender() to sync sidebar active state",
    );
    controller.setConflictsOnly(false);

    // Reload full tree for List/Grid dblclick, search breadcrumb reset, disabled menu, and purge checks
    await controller.reloadActiveWorkspaceTree();
    root = controller.renderHubWorkspace();

    // 4. Single-clicking a List row & file name button updates .is-selected IN PLACE (no DOM replacement) so dblclick works
    const rowBefore = findAll(
      root,
      (n) =>
        n.classList.contains("hub-file-row") &&
        collectText(n).includes("Executive_Summary.docx"),
    )[0];
    assert.ok(rowBefore);
    rowBefore.dispatch("click");
    const rowAfter = findAll(
      root,
      (n) =>
        n.classList.contains("hub-file-row") &&
        collectText(n).includes("Executive_Summary.docx"),
    )[0];
    assert.strictEqual(
      rowBefore,
      rowAfter,
      "single-clicking List row must preserve DOM node identity for dblclick",
    );
    assert.equal(rowAfter.classList.contains("is-selected"), true);

    const pdfNameBtn = findAll(
      root,
      (n) =>
        n.classList.contains("hub-item-name-btn") &&
        n.textContent === "Audit_Report.pdf",
    )[0];
    const pdfRowBefore = findAll(
      root,
      (n) =>
        n.classList.contains("hub-file-row") &&
        collectText(n).includes("Audit_Report.pdf"),
    )[0];
    // Single-clicking the document name link selects AND opens the document immediately
    assert.equal(
      findAll(root, (n) => n.tagName === "INPUT" && n.type === "password").length,
      0,
    );
    const openedBeforeNameClick = openedDocs.length;
    pdfNameBtn.dispatch("click");
    const pdfRowAfter = findAll(
      root,
      (n) =>
        n.classList.contains("hub-file-row") &&
        collectText(n).includes("Audit_Report.pdf"),
    )[0];
    assert.strictEqual(pdfRowBefore, pdfRowAfter);
    assert.equal(pdfRowAfter.classList.contains("is-selected"), true);
    assert.equal(rowAfter.classList.contains("is-selected"), false);
    assert.equal(
      openedDocs.length,
      openedBeforeNameClick + 1,
      "single-clicking a document name link must open it immediately",
    );

    // dblclick on the surrounding row still triggers open directly as well
    const openedBeforeDbl = openedDocs.length;
    pdfRowAfter.dispatch("dblclick");
    assert.equal(openedDocs.length, openedBeforeDbl + 1);

    // 5. Disabled View-only context menu buttons ignore synthetic click dispatch
    pdfRowAfter.dispatch("contextmenu");
    const renameBtn = findAll(
      root,
      (n) => n.getAttribute("data-context-action") === "rename",
    )[0];
    assert.ok(renameBtn);
    assert.equal(renameBtn.disabled, true);
    const bannersBeforeDisabledClick = banners.length;
    renameBtn.dispatch("click");
    assert.equal(
      banners.length,
      bannersBeforeDisabledClick,
      "disabled Rename context action must ignore synthetic clicks",
    );
    controller.closeTransientMenus();

    // 6. Single-clicking a Grid card updates .is-selected IN PLACE so dblclick works
    controller.setViewMode("grid");
    const cardBefore = findAll(
      root,
      (n) =>
        n.classList.contains("hub-grid-card") &&
        collectText(n).includes("Q4 Board Packet"),
    )[0];
    assert.ok(cardBefore);
    cardBefore.dispatch("click");
    const cardAfter = findAll(
      root,
      (n) =>
        n.classList.contains("hub-grid-card") &&
        collectText(n).includes("Q4 Board Packet"),
    )[0];
    assert.strictEqual(
      cardBefore,
      cardAfter,
      "single-clicking Grid card must preserve DOM node identity for dblclick",
    );
    assert.equal(cardAfter.classList.contains("is-selected"), true);
    cardAfter.dispatch("dblclick");
    assert.equal(controller.getCurrentFolderPath(), "/Q4 Board Packet");

    const gridDocNameBtn = findAll(
      root,
      (n) => n.classList.contains("hub-grid-card-name") && n.tagName === "BUTTON",
    )[0];
    assert.ok(gridDocNameBtn, "Grid card name must render as a clickable button");
    const openedBeforeGridNameClick = openedDocs.length;
    gridDocNameBtn.dispatch("click");
    assert.equal(
      openedDocs.length,
      openedBeforeGridNameClick + 1,
      "single-clicking a Grid card document name must open it immediately",
    );

    // 7. navigateToFolder clears active searchQuery & activeSearchInput.value
    const searchInput = findAll(
      root,
      (n) => n.classList.contains("hub-search-input"),
    )[0];
    searchInput.value = "handbook";
    searchInput.dispatch("input");
    assert.equal(controller.focusSearchInput(), true);
    controller.navigateToFolder("/");
    assert.equal(
      searchInput.value,
      "",
      "navigateToFolder must clear activeSearchInput.value",
    );
    assert.ok(
      findAll(root, (n) => n.classList.contains("hub-grid-card")).length > 1,
      "navigateToFolder must restore full folder items after clearing search",
    );

    // 8. purgeUiState(true) scrubs live breadcrumbsHostEl, removes .hub-dropdown-menu, resets infoToggleBtnEl aria-pressed, and disables focusSearchInput()
    controller.navigateToFolder("/Q4 Board Packet");
    controller.setDetailsOpen(true);
    findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch("click");
    assert.equal(
      findAll(root, (n) => n.classList.contains("hub-dropdown-menu")).length,
      1,
    );
    const infoBtn = findAll(
      root,
      (n) => n.classList.contains("hub-info-toggle"),
    )[0];
    assert.equal(infoBtn.getAttribute("aria-pressed"), "true");

    controller.purgeUiState(true);
    const scrubbedBreadcrumbs = collectText(
      findAll(root, (n) => n.classList.contains("hub-breadcrumbs"))[0],
    );
    assert.ok(
      !scrubbedBreadcrumbs.includes("Acme Finance"),
      "purgeUiState must scrub decrypted workspace name from breadcrumbsHostEl",
    );
    assert.ok(
      !scrubbedBreadcrumbs.includes("Q4 Board Packet"),
      "purgeUiState must scrub decrypted folder path from breadcrumbsHostEl",
    );
    assert.equal(
      findAll(root, (n) => n.classList.contains("hub-dropdown-menu")).length,
      0,
      "purgeUiState must remove open + New dropdown menu from newMenuHostEl",
    );
    assert.equal(
      infoBtn.getAttribute("aria-pressed"),
      "false",
      "purgeUiState must reset infoToggleBtnEl aria-pressed to false",
    );
    assert.equal(
      controller.focusSearchInput(),
      false,
      "focusSearchInput() must return false after purgeUiState(true)",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("Iteration 3 regressions: handleCreateWikiPage aborts onOpenDocument on reload failure or display-protection purge, and navigateToFolder syncs conflict banner label", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const baseTree = createSampleTree();
  const conflictTree = {
    ...baseTree,
    sync_snapshot: {
      ...baseTree.sync_snapshot,
      state: "conflict",
      active_conflicts: {
        blob_docx_1: { local_version: "2", remote_version: "3" },
      },
    },
  };
  const session = createSampleSession();
  const banners = [];
  const openedDocs = [];
  let displayProtectionBlocked = false;
  let browseBehavior = "ok"; // "ok" | "reject" | "block_midflight"
  let blockAfterCreate = false;

  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      if (cmd === "browse_workspace_tree") {
        if (browseBehavior === "reject") {
          throw new Error("Manifest verification failed during reload");
        }
        if (browseBehavior === "block_midflight") {
          displayProtectionBlocked = true;
        }
        return conflictTree;
      }
      if (cmd === "get_workspace_sync_state") {
        return conflictTree.sync_snapshot;
      }
      if (cmd === "wiki_create_page") {
        if (blockAfterCreate) {
          displayProtectionBlocked = true;
        }
        return {
          resource_id: "res_md_iter3",
          virtual_path: payload?.request?.virtual_path ?? "/Incident_Report.md",
        };
      }
      if (cmd === "plugin:event|listen") {
        return 1;
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = {
    __TAURI_INTERNALS__: mockTauriInternals,
  };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => displayProtectionBlocked,
      runAction: async (fn) => {
        try {
          await fn();
        } catch (err) {
          banners.push({
            notice: null,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      },
      setBanner: (notice, error) => {
        banners.push({ notice, error });
      },
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async (wsId, resId, _dev, _pass, opts) => {
        openedDocs.push({ wsId, resId, opts });
        banners.push({
          notice: `Opened "${opts?.filename ?? resId}" in the wiki.`,
          error: null,
        });
      },
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    // Helper to open workspace cleanly
    const unlockWorkspace = async () => {
      displayProtectionBlocked = false;
      browseBehavior = "ok";
      blockAfterCreate = false;
      const root = controller.renderHubWorkspace();
      const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
      findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
        conflictTree.workspace_id;
      unlockForm.dispatch("submit");
      await new Promise((r) => setTimeout(r, 15));
      return controller.renderHubWorkspace();
    };

    const submitNewWikiPage = async (title) => {
      let root = controller.renderHubWorkspace();
      findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch(
        "click",
      );
      findAll(
        root,
        (n) => n.getAttribute("data-new-item") === "wiki",
      )[0].dispatch("click");
      const modal = modalCtrl.renderModal();
      findAll(modal, (n) => n.name === "wiki_page_title")[0].value = title;
      findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
      await new Promise((r) => setTimeout(r, 20));
    };

    let root = await unlockWorkspace();

    // 1. navigateToFolder updates conflict banner toggle button from "Show all files" back to "View conflicts"
    const conflictBtnBefore = findAll(
      root,
      (n) =>
        n.tagName === "BUTTON" &&
        (n.textContent === "View conflicts" ||
          n.textContent === "Show all files"),
    )[0];
    assert.ok(conflictBtnBefore, "expected conflict banner toggle button");
    assert.equal(conflictBtnBefore.textContent, "View conflicts");
    conflictBtnBefore.dispatch("click");
    const conflictBtnActive = findAll(
      root,
      (n) => n.tagName === "BUTTON" && n.textContent === "Show all files",
    )[0];
    assert.ok(
      conflictBtnActive,
      "clicking View conflicts must flip button label to Show all files",
    );
    assert.equal(controller.getConflictsOnly(), true);

    controller.navigateToFolder("/Q4 Board Packet");
    assert.equal(controller.getConflictsOnly(), false);
    const conflictBtnReset = findAll(
      root,
      (n) => n.tagName === "BUTTON" && n.textContent === "View conflicts",
    )[0];
    assert.ok(
      conflictBtnReset,
      "navigateToFolder must reset conflict banner button label back to View conflicts",
    );
    assert.equal(
      findAll(
        root,
        (n) => n.tagName === "BUTTON" && n.textContent === "Show all files",
      ).length,
      0,
    );

    // 2. handleCreateWikiPage aborts onOpenDocument & preserves error banner when browse_workspace_tree rejects during reload
    banners.length = 0;
    openedDocs.length = 0;
    browseBehavior = "reject";
    await submitNewWikiPage("Incident Report");
    assert.equal(
      openedDocs.length,
      0,
      "onOpenDocument must NOT be called when browse_workspace_tree rejects during reload",
    );
    assert.equal(
      banners[banners.length - 1]?.error,
      "Manifest verification failed during reload",
      "browse_workspace_tree reload error banner must be preserved",
    );

    // 3A. handleCreateWikiPage aborts onOpenDocument when display protection becomes blocked right as wiki_create_page finishes
    banners.length = 0;
    openedDocs.length = 0;
    browseBehavior = "ok";
    blockAfterCreate = true;
    await submitNewWikiPage("Blocked After Create");
    assert.equal(
      openedDocs.length,
      0,
      "onOpenDocument must NOT be called when display protection blocks before reload",
    );
    assert.equal(
      controller.getActiveTree(),
      null,
      "workspace tree must be purged when display protection blocks reload",
    );

    // 3B. handleCreateWikiPage aborts onOpenDocument when display protection becomes blocked mid-flight during browse_workspace_tree
    await unlockWorkspace();
    banners.length = 0;
    openedDocs.length = 0;
    blockAfterCreate = false;
    browseBehavior = "block_midflight";
    await submitNewWikiPage("Blocked Midflight");
    assert.equal(
      openedDocs.length,
      0,
      "onOpenDocument must NOT be called when display protection blocks mid-flight during reload",
    );
    assert.equal(
      controller.getActiveTree(),
      null,
      "workspace tree must be purged when display protection blocks mid-flight",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("PR #155 review Fix 2: global Cmd/Ctrl+K search shortcut does not hijack LOK canvas focus", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  const session = createSampleSession();
  const mockTauriInternals = {
    invoke: async (cmd) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "get_workspace_sync_state") return tree.sync_snapshot;
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  try {
    // 1. When LOK canvas has focus, neither Cmd+K nor Ctrl+K may hijack focus to search
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: true,
        ctrlKey: false,
        settingsModalOpen: false,
        lokCanvasHasFocus: true,
        targetTagName: "DIV",
      }),
      false,
      "Cmd+K must NOT trigger hub search when LOK canvas has focus",
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "K",
        metaKey: false,
        ctrlKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: true,
        targetTagName: "CANVAS",
      }),
      false,
      "Ctrl+K must NOT trigger hub search when LOK canvas has focus",
    );

    // 2. When outside LOK canvas (and outside Settings modal / editable inputs), Cmd/Ctrl+K focuses search
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    let root = controller.renderHubWorkspace();
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));
    root = controller.renderHubWorkspace();

    const searchInput = findAll(root, (n) =>
      n.classList.contains("hub-search-input"),
    )[0];
    assert.ok(searchInput, "expected hub search input to be rendered");
    assert.equal(searchInput.focused, false);

    // Simulate blocked shortcut while LOK canvas has focus -> search remains unfocused
    if (
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: false,
        ctrlKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: true,
        targetTagName: "DIV",
      })
    ) {
      controller.focusSearchInput();
    }
    assert.equal(
      searchInput.focused,
      false,
      "search input must stay unfocused when LOK canvas has focus",
    );

    // Simulate allowed shortcut outside LOK canvas -> search gains focus
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: false,
        ctrlKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: false,
        targetTagName: "DIV",
      }),
      true,
    );
    assert.equal(controller.focusSearchInput(), true);
    assert.equal(
      searchInput.focused,
      true,
      "search input must be focused when Cmd/Ctrl+K fires outside LOK canvas",
    );

    // Editable inputs and Settings modal still suppress Cmd/Ctrl+K
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: true,
        ctrlKey: false,
        settingsModalOpen: true,
        lokCanvasHasFocus: false,
        targetTagName: "BODY",
      }),
      false,
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: false,
        ctrlKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: false,
        targetTagName: "TEXTAREA",
      }),
      false,
    );
    assert.equal(
      shouldTriggerHubSearchShortcut({
        key: "k",
        metaKey: false,
        ctrlKey: true,
        settingsModalOpen: false,
        lokCanvasHasFocus: false,
        targetTagName: "INPUT",
        targetIsHubSearchInput: false,
      }),
      false,
    );

    // 3. Verify main.ts wires lokController.hasCanvasFocus() guard before focusSearchInput()
    const mainSrc = fs
      .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    const listenerStart = mainSrc.indexOf("function attachGlobalHubListeners(");
    assert.notEqual(listenerStart, -1);
    const nextTopLevelFnMatch = /\n(?:async\s+)?function\s+/.exec(
      mainSrc.slice(listenerStart + 1),
    );
    const listenerEnd = nextTopLevelFnMatch
      ? listenerStart + 1 + nextTopLevelFnMatch.index
      : mainSrc.length;
    const listenerBody = mainSrc.slice(listenerStart, listenerEnd);
    const lokGuardIdx = listenerBody.indexOf("lokController.hasCanvasFocus()");
    const focusSearchIdx = listenerBody.indexOf(
      "workspaceBrowser.focusSearchInput()",
    );
    assert.notEqual(
      lokGuardIdx,
      -1,
      "attachGlobalHubListeners must guard Cmd/Ctrl+K with lokController.hasCanvasFocus()",
    );
    assert.notEqual(
      focusSearchIdx,
      -1,
      "attachGlobalHubListeners must invoke workspaceBrowser.focusSearchInput()",
    );
    assert.ok(
      lokGuardIdx < focusSearchIdx,
      "lokController.hasCanvasFocus() check must precede workspaceBrowser.focusSearchInput()",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("PR #155 review Fix 3: handleCreateWikiPage blocks wiki_create_page IPC when display protection is blocked", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  const session = createSampleSession();
  let displayProtectionBlocked = false;
  let wikiCreateCalls = 0;
  let openDocCalls = 0;

  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "get_workspace_sync_state") return tree.sync_snapshot;
      if (cmd === "wiki_create_page") {
        wikiCreateCalls += 1;
        return {
          resource_id: "res_md_should_not_run",
          virtual_path: payload?.request?.virtual_path ?? "/Blocked.md",
        };
      }
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => displayProtectionBlocked,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => {
        openDocCalls += 1;
        return true;
      },
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    // Open workspace while display protection is healthy
    let root = controller.renderHubWorkspace();
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    // Open contextual New Wiki Page modal, fill title, then degrade display protection BEFORE submit
    root = controller.renderHubWorkspace();
    findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch(
      "click",
    );
    findAll(
      root,
      (n) => n.getAttribute("data-new-item") === "wiki",
    )[0].dispatch("click");
    const modal = modalCtrl.renderModal();
    const titleInput = findAll(modal, (n) => n.name === "wiki_page_title")[0];
    titleInput.value = "Sensitive Page";

    displayProtectionBlocked = true;
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(
      wikiCreateCalls,
      0,
      "wiki_create_page IPC must NOT be invoked when display protection is blocked",
    );
    assert.equal(
      openDocCalls,
      0,
      "onOpenDocument must NOT be invoked when display protection is blocked",
    );
    assert.equal(
      controller.getActiveTree(),
      null,
      "workspace UI state must be purged when display protection is blocked",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("PR #155 review Fix 4: recordRecentOpen populates Recent only after onOpenDocument resolves successfully", async () => {
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  const session = createSampleSession();
  let openMode = "reject"; // "reject" | "false" | "true" | "void"
  let displayProtectionBlocked = false;
  let openCalls = 0;

  const mockTauriInternals = {
    invoke: async (cmd) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "get_workspace_sync_state") return tree.sync_snapshot;
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  try {
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      isDisplayProtectionBlocked: () => displayProtectionBlocked,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      refreshSnapshot: async () => {},
      onOpenDocument: async () => {
        openCalls += 1;
        if (openMode === "reject") {
          throw new Error("Decryption failed");
        }
        if (openMode === "false") {
          return false;
        }
        if (openMode === "true") {
          return true;
        }
        return undefined;
      },
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    // Open workspace
    let root = controller.renderHubWorkspace();
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    const clickOpenOnFile = async (filename) => {
      controller.setNavSection("my_files");
      root = controller.renderHubWorkspace();
      const rows = findAll(root, (n) => n.tagName === "TR" && n.getAttribute("data-item-key"));
      const targetRow = rows.find((r) =>
        findAll(r, (n) => n.classList.contains("hub-item-name-btn")).some(
          (btn) => btn.textContent === filename,
        ),
      );
      assert.ok(targetRow, `expected file row for ${filename}`);
      const openBtn = findAll(
        targetRow,
        (n) => n.tagName === "BUTTON" && n.textContent === "Open",
      )[0];
      assert.ok(openBtn, `expected Open button for ${filename}`);
      openBtn.dispatch("click");
      await new Promise((r) => setTimeout(r, 20));
    };

    const getRecentRowNames = () => {
      controller.setNavSection("recent");
      const recentRoot = controller.renderHubWorkspace();
      return findAll(recentRoot, (n) =>
        n.classList.contains("hub-item-name-btn"),
      ).map((n) => n.textContent);
    };

    // 1. Rejected onOpenDocument must NOT populate Recent
    openMode = "reject";
    await clickOpenOnFile("Executive_Summary.docx");
    assert.equal(openCalls, 1);
    assert.deepEqual(
      getRecentRowNames(),
      [],
      "rejected onOpenDocument must NOT populate Recent",
    );

    // 2. Blocked/failed onOpenDocument returning false must NOT populate Recent
    openMode = "false";
    await clickOpenOnFile("Executive_Summary.docx");
    assert.equal(openCalls, 2);
    assert.deepEqual(
      getRecentRowNames(),
      [],
      "onOpenDocument returning false must NOT populate Recent",
    );

    // 3. Successful onOpenDocument returning true DOES populate Recent
    openMode = "true";
    await clickOpenOnFile("Executive_Summary.docx");
    assert.equal(openCalls, 3);
    assert.deepEqual(
      getRecentRowNames(),
      ["Executive_Summary.docx"],
      "successful onOpenDocument returning true must populate Recent",
    );

    // 4. Backward-compatible void-resolving onOpenDocument also populates Recent
    openMode = "void";
    await clickOpenOnFile("Audit_Report.pdf");
    assert.equal(openCalls, 4);
    assert.deepEqual(
      getRecentRowNames(),
      ["Audit_Report.pdf", "Executive_Summary.docx"],
      "successful void-resolving onOpenDocument must populate Recent in recency order",
    );

    // 5. Display-protection block before open suppresses both onOpenDocument and Recent
    displayProtectionBlocked = true;
    await clickOpenOnFile("Handbook.md");
    assert.equal(
      openCalls,
      4,
      "onOpenDocument must NOT be called when display protection is blocked",
    );
    assert.equal(
      controller.getActiveTree(),
      null,
      "workspace UI must be purged when display protection blocks open",
    );
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("PR #155 review Fix 5: switching Settings modal tabs clears auth secret inputs before re-render", () => {
  let activeTab = "security";
  const secretInputs = { password: "pw-secret", totp: "123456" };
  const callOrder = [];

  const deps = {
    getCurrentTab: () => activeTab,
    setCurrentTab: (next) => {
      callOrder.push(`setTab:${next}`);
      activeTab = next;
    },
    clearAuthSecretInputs: () => {
      callOrder.push("clearAuthSecretInputs");
      secretInputs.password = "";
      secretInputs.totp = "";
    },
    render: () => {
      callOrder.push("render");
    },
  };

  // Switching from security -> devices must clear secrets before updating tab & rendering
  const switched = switchSettingsModalTab("devices", deps);
  assert.equal(switched, true);
  assert.equal(activeTab, "devices");
  assert.equal(secretInputs.password, "");
  assert.equal(secretInputs.totp, "");
  assert.deepEqual(callOrder, [
    "clearAuthSecretInputs",
    "setTab:devices",
    "render",
  ]);

  // Clicking the already-active tab is a no-op
  callOrder.length = 0;
  secretInputs.totp = "654321";
  const sameTab = switchSettingsModalTab("devices", deps);
  assert.equal(sameTab, false);
  assert.deepEqual(callOrder, []);
  assert.equal(secretInputs.totp, "654321");

  // Switching to storage clears secrets again
  const toStorage = switchSettingsModalTab("storage", deps);
  assert.equal(toStorage, true);
  assert.equal(activeTab, "storage");
  assert.equal(secretInputs.totp, "");
  assert.deepEqual(callOrder, [
    "clearAuthSecretInputs",
    "setTab:storage",
    "render",
  ]);

  // Verify main.ts wires clearAuthSecretInputs into Settings modal tab click handler
  const mainSrc = fs
    .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
    .replace(/\r\n/g, "\n");
  const tabAttrIdx = mainSrc.indexOf('setAttribute("data-settings-tab"');
  assert.notEqual(tabAttrIdx, -1);
  const tabBarEndIdx = mainSrc.indexOf(
    "dialog.appendChild(tabBar)",
    tabAttrIdx,
  );
  const tabHandlerSlice = mainSrc.slice(
    tabAttrIdx,
    tabBarEndIdx !== -1 ? tabBarEndIdx : tabAttrIdx + 600,
  );
  assert.ok(
    tabHandlerSlice.includes("switchSettingsModalTab(") &&
      tabHandlerSlice.includes("clearAuthSecretInputs"),
    "Settings modal tab click handler in main.ts must clear auth secret inputs via switchSettingsModalTab",
  );
});

test("PR #155 review Fix 6: buildWikiPageVirtualPath strips '..' before collapsing repeated slashes", async () => {
  assert.equal(
    buildWikiPageVirtualPath("/", "foo/../bar"),
    "/foo/bar.md",
    "foo/../bar must normalize to /foo/bar.md without double slashes",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "foo/../bar"),
    "/foo/bar.md",
    "nested foo/../bar must normalize to /foo/bar.md without double slashes",
  );
  assert.equal(
    buildWikiPageVirtualPath("/", "../.."),
    "/Untitled Page.md",
    "../.. at root must normalize cleanly to /Untitled Page.md",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "../.."),
    "/Docs/Untitled Page.md",
    "../.. in subfolder must normalize cleanly to /Docs/Untitled Page.md",
  );
  assert.equal(
    buildWikiPageVirtualPath("/", "a/../../b"),
    "/a/b.md",
    "a/../../b must collapse all intermediate slashes cleanly",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "foo/.."),
    "/Docs/foo.md",
    "trailing /.. must not leave a trailing slash before .md",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "../bar"),
    "/Docs/bar.md",
    "leading ../ must not produce a leading double slash",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "  ///foo///..///bar///  "),
    "/foo/bar.md",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "Team/Runbook.md"),
    "/Team/Runbook.md",
  );
  assert.equal(
    buildWikiPageVirtualPath("/Docs", "Architecture"),
    "/Docs/Architecture.md",
  );

  // End-to-end check through WorkspaceBrowserController Wiki composer submit
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  const session = createSampleSession();
  const createdPaths = [];
  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "get_workspace_sync_state") return tree.sync_snapshot;
      if (cmd === "wiki_create_page") {
        createdPaths.push(payload?.request?.virtual_path);
        return {
          resource_id: "res_md_norm",
          virtual_path: payload?.request?.virtual_path,
        };
      }
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    let root = controller.renderHubWorkspace();
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    root = controller.renderHubWorkspace();
    findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch(
      "click",
    );
    findAll(
      root,
      (n) => n.getAttribute("data-new-item") === "wiki",
    )[0].dispatch("click");
    const modal = modalCtrl.renderModal();
    findAll(modal, (n) => n.name === "wiki_page_title")[0].value =
      "foo/../bar";
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    assert.deepEqual(createdPaths, ["/foo/bar.md"]);
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});

test("[#149] createFolderInCurrentFolder preserves currentFolderPath for nested folders and buildWikiPageVirtualPath normalizes backslashes and '.' segments", async () => {
  // Pure normalization cases (backslash, single-dot, and existing PR #155 invariants)
  assert.equal(buildWikiPageVirtualPath("/", "a\\b"), "/a/b.md");
  assert.equal(buildWikiPageVirtualPath("/", "foo/./bar"), "/foo/bar.md");
  assert.equal(buildWikiPageVirtualPath("/Docs", "a\\./b\\..\\c"), "/a/b/c.md");
  assert.equal(buildWikiPageVirtualPath("/", "foo/../bar"), "/foo/bar.md");
  assert.equal(buildWikiPageVirtualPath("/", "../escape"), "/escape.md");
  assert.equal(buildWikiPageVirtualPath("/", "/a//b"), "/a/b.md");
  assert.equal(buildWikiPageVirtualPath("/", ".hidden"), "/.hidden.md");
  assert.equal(buildWikiPageVirtualPath("/Projects", "."), "/Projects/Untitled Page.md");

  // End-to-end nested folder creation via WorkspaceBrowserController
  const restoreDoc = installMockDocument();
  const prevWindow = globalThis.window;
  const prevTauri = globalThis.__TAURI_INTERNALS__;
  const tree = createSampleTree();
  tree.nodes.unshift({
    kind: "folder",
    name: "Projects",
    path: "/Projects",
    file_count: 0,
    conflict_count: 0,
    children: [],
  });
  const session = createSampleSession();
  const createdPaths = [];
  const mockTauriInternals = {
    invoke: async (cmd, payload) => {
      if (cmd === "browse_workspace_tree") return tree;
      if (cmd === "get_workspace_sync_state") return tree.sync_snapshot;
      if (cmd === "wiki_create_page") {
        createdPaths.push(payload?.request?.virtual_path);
        return {
          resource_id: `res_folder_${createdPaths.length}`,
          virtual_path: payload?.request?.virtual_path,
        };
      }
      if (cmd === "plugin:event|listen") return 1;
      throw new Error(`Unexpected IPC command: ${cmd}`);
    },
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = mockTauriInternals;
  globalThis.window = { __TAURI_INTERNALS__: mockTauriInternals };

  try {
    const modalCtrl = new ContextualModalController(() => {});
    const controller = new WorkspaceBrowserController({
      getSession: () => session,
      isBusy: () => false,
      runAction: async (fn) => {
        await fn();
      },
      setBanner: () => {},
      openContextualModal: (cfg) => {
        modalCtrl.open(cfg);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    // Open workspace
    let root = controller.renderHubWorkspace();
    const unlockForm = findAll(root, (n) => n.tagName === "FORM")[0];
    findAll(unlockForm, (n) => n.name === "workspace_id")[0].value =
      tree.workspace_id;
    unlockForm.dispatch("submit");
    await new Promise((r) => setTimeout(r, 15));

    // Navigate into "/Projects" folder
    root = controller.renderHubWorkspace();
    const projectsBtn = findAll(
      root,
      (n) =>
        n.classList.contains("hub-item-name-btn") &&
        n.textContent === "Projects",
    )[0];
    assert.ok(projectsBtn, "expected Projects folder row");
    projectsBtn.dispatch("click");

    // Create folder "Board Materials" via contextual New Folder modal while inside "/Projects"
    root = controller.renderHubWorkspace();
    const rootCrumb = findAll(root, (n) =>
      n.classList.contains("hub-breadcrumb-link"),
    )[0];
    assert.ok(rootCrumb, "expected root breadcrumb link while inside /Projects");
    findAll(root, (n) => n.classList.contains("hub-new-btn"))[0].dispatch(
      "click",
    );
    findAll(
      root,
      (n) => n.getAttribute("data-new-item") === "folder",
    )[0].dispatch("click");
    const modal = modalCtrl.renderModal();
    assert.ok(
      collectText(modal).includes("/Projects"),
      "New Folder modal should display current folder /Projects",
    );
    findAll(modal, (n) => n.name === "folder_name")[0].value = "Board Materials";
    findAll(modal, (n) => n.tagName === "FORM")[0].dispatch("submit");
    await new Promise((r) => setTimeout(r, 20));

    assert.deepEqual(
      createdPaths,
      ["/Projects/Board Materials/Readme.md"],
      "creating a folder inside /Projects must produce /Projects/Board Materials/Readme.md",
    );

    // At root folder "/", creating folder "Archive" produces "/Archive/Readme.md"
    await controller.createFolderInCurrentFolder("Archive");
    assert.deepEqual(createdPaths, [
      "/Projects/Board Materials/Readme.md",
      "/Archive/Readme.md",
    ]);
  } finally {
    restoreDoc();
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevTauri === undefined) {
      delete globalThis.__TAURI_INTERNALS__;
    } else {
      globalThis.__TAURI_INTERNALS__ = prevTauri;
    }
  }
});


