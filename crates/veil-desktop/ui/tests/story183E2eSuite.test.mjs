import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DevicesSettingsPanelController,
  formatFriendlyDeviceError,
} from "../src/devicesSettingsPanel.ts";
import { EditorSaveControlsController } from "../src/editorSaveControls.ts";
import {
  formatIpcError,
  isWorkspaceKeysStaleError,
  listAccountDevices,
  parseIpcError,
  revokeAccountDevice,
  rotateWorkspaceWkek,
  shareDocumentWithUser,
  unlockVault,
  verifyTotp,
} from "../src/ipc.ts";
import { JitAuthCancelledError, JitAuthCoordinator } from "../src/jitAuth.ts";
import { formatFriendlyMoveError } from "../src/moveModal.ts";
import {
  formatFriendlyShareError,
  ShareModalController,
} from "../src/shareModal.ts";
import { WorkspaceBrowserController } from "../src/workspaceBrowser.ts";
import {
  evaluateProtectionHealth,
  SESSION_EXPIRY_WARNING_MS,
} from "../src/workspaceHubModel.ts";
import {
  formatFriendlyKeyRefreshError,
  WorkspaceKeyRefreshModalController,
} from "../src/workspaceKeyRefreshModal.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.join(UI_ROOT, "src");
const DESKTOP_ROOT = path.resolve(UI_ROOT, "..");
const REPO_ROOT = path.resolve(DESKTOP_ROOT, "..", "..");

const EXACT_OWNER_STALE_BANNER =
  "A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits.";
const EXACT_EDITOR_STALE_BANNER =
  "New uploads and shared edits are paused while a workspace admin refreshes encryption keys after a recent security change. You can still view existing files.";
const EXACT_STALE_ERROR_COPY =
  "Uploads and shared edits are paused in this workspace until a workspace admin refreshes encryption keys.";
const EXACT_ROSTER_OR_PQ_BLOCKED_COPY =
  "One or more team members have an outdated Veil app or changed device list. Update or remove legacy devices and try refreshing keys again.";

const CORE_CRYPTO_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|opaque blob)\b/i;
const EXTENDED_USER_COPY_JARGON_RE =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|FIPS 203|KEM|keystore|DPoP|manifest|epoch|envelope|opaque blob|\.vblob)\b/i;
const PATH_LEAK_RE =
  /(\/home\/|\/var\/|\/tmp\/|\/etc\/|C:\\Users\\|keystore\.json|\.vblob|at\s+[A-Za-z0-9_$.]+\s+\()/i;

// ============================================================================
// Lightweight Node 22 DOM & Stateful Story #183 Mock Tauri IPC Harness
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

function kebabToCamel(str) {
  return str.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function camelToKebab(str) {
  return str.replace(/[A-Z]/g, (ch) => `-${ch.toLowerCase()}`);
}

class E2eDomNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.id = "";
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
    this.checked = false;
    this.disabled = false;
    this.tabIndex = 0;
    this.isConnected = true;
    this.focusedCount = 0;
    this.inputMode = "";
    this.maxLength = -1;
    this.autocomplete = "";
    this.placeholder = "";
    this.open = false;

    this.dataset = new Proxy(
      {},
      {
        get: (_target, prop) => {
          if (typeof prop !== "string") return undefined;
          const attr = `data-${camelToKebab(prop)}`;
          return this.attributes.has(attr) ? this.attributes.get(attr) : undefined;
        },
        set: (_target, prop, value) => {
          if (typeof prop !== "string") return false;
          this.attributes.set(`data-${camelToKebab(prop)}`, String(value));
          return true;
        },
        deleteProperty: (_target, prop) => {
          if (typeof prop !== "string") return false;
          this.attributes.delete(`data-${camelToKebab(prop)}`);
          return true;
        },
        ownKeys: () =>
          Array.from(this.attributes.keys())
            .filter((k) => k.startsWith("data-"))
            .map((k) => kebabToCamel(k.slice(5))),
        getOwnPropertyDescriptor: (_target, prop) => {
          if (typeof prop !== "string") return undefined;
          const attr = `data-${camelToKebab(prop)}`;
          if (!this.attributes.has(attr)) return undefined;
          return {
            enumerable: true,
            configurable: true,
            value: this.attributes.get(attr),
          };
        },
      },
    );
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
    const str = String(value);
    this.attributes.set(key, str);
    if (key === "class") this.className = str;
    if (key === "id") this.id = str;
    if (key === "tabindex") {
      const parsed = Number.parseInt(str, 10);
      if (!Number.isNaN(parsed)) this.tabIndex = parsed;
    }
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
  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  focus() {
    this.focusedCount += 1;
    if (globalThis.document) {
      globalThis.document.activeElement = this;
    }
  }
  dispatch(type, extra = {}) {
    if (type === "click" && this.disabled) {
      return {
        type,
        target: this,
        currentTarget: this,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {
          this.propagationStopped = true;
        },
      };
    }
    const evt = {
      type,
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      propagationStopped: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        this.propagationStopped = true;
      },
      ...extra,
    };
    for (const handler of [...(this.listeners.get(type) ?? [])]) {
      handler(evt);
    }
    // Realistic browser submit-button behavior: clicking a non-disabled
    // <button type="submit"> triggers "submit" on its enclosing <form>.
    if (
      type === "click" &&
      !evt.defaultPrevented &&
      this.tagName === "BUTTON" &&
      this.type === "submit"
    ) {
      let ancestor = this.parentElement;
      while (ancestor) {
        if (ancestor.tagName === "FORM") {
          ancestor.dispatch("submit");
          break;
        }
        ancestor = ancestor.parentElement;
      }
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

function installMockTauri(backend) {
  const prevWindow = globalThis.window;
  const prevInternals = globalThis.__TAURI_INTERNALS__;
  const internals = {
    invoke: async (cmd, payload) => backend.invoke(cmd, payload),
    transformCallback: () => 1,
    unregisterCallback: () => {},
  };
  globalThis.__TAURI_INTERNALS__ = internals;
  globalThis.window = {
    ...(typeof prevWindow === "object" && prevWindow !== null ? prevWindow : {}),
    __TAURI_INTERNALS__: internals,
  };
  return () => {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevInternals === undefined) delete globalThis.__TAURI_INTERNALS__;
    else globalThis.__TAURI_INTERNALS__ = prevInternals;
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

function queryOne(root, predicate) {
  return queryAll(root, predicate)[0] ?? null;
}

function textOf(node) {
  return node ? node.textContent : "";
}

function collectFocusable(dialog) {
  return queryAll(dialog, (node) => {
    if (node === dialog) return false;
    if (node.disabled === true) return false;
    const tag = (node.tagName ?? "").toUpperCase();
    if (
      tag === "BUTTON" ||
      tag === "INPUT" ||
      tag === "SELECT" ||
      tag === "TEXTAREA" ||
      tag === "SUMMARY"
    ) {
      return true;
    }
    if (tag === "A" && node.getAttribute("href") !== null) return true;
    const ti = node.getAttribute("tabindex");
    if (ti !== null) {
      const parsed = Number.parseInt(ti, 10);
      return !Number.isNaN(parsed) && parsed >= 0;
    }
    return false;
  });
}

function flushMicrotasks(ms = 20) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function assertZeroCryptoJargon(text, context) {
  assert.doesNotMatch(
    text,
    EXTENDED_USER_COPY_JARGON_RE,
    `${context} must not leak crypto jargon: ${JSON.stringify(text)}`,
  );
}

// ============================================================================
// Fixture Factories & Stateful Multi-Workspace / Multi-Device Mock Backend
// ============================================================================

const FIXED_NOW_MS = Date.parse("2026-12-13T17:00:00Z");

function makeSession(overrides = {}) {
  return {
    status: "authenticated",
    server_url: "https://veil.example.test",
    user_id: "usr_alice",
    username: "alice@veil.test",
    session_id: "sess_story183_001",
    role: "owner",
    totp_enrolled: true,
    totp_verified: true,
    step_up_valid: true,
    step_up_expires_at: new Date(FIXED_NOW_MS + 5 * 60_000).toISOString(),
    vault_unlocked: true,
    access_expires_at: new Date(FIXED_NOW_MS + 30 * 60_000).toISOString(),
    refresh_expires_at: new Date(FIXED_NOW_MS + 24 * 60 * 60_000).toISOString(),
    active_device_id: "dev_laptop",
    crypto_posture: "pq_hybrid_x25519_mlkem768",
    device_key_algorithm: "x25519-mlkem768",
    open_document_sessions: [],
    ...overrides,
  };
}

function makeAppStatus(overrides = {}) {
  return {
    desktop_version: "0.1.0",
    core_version: "0.1.0",
    envelope_format_version: 2,
    cipher_suites: ["aes-256-gcm"],
    key_wrap_algorithms: ["x25519-mlkem768"],
    server_url: "https://veil.example.test",
    nextcloud_url: "https://cloud.example.test",
    storage_backend: "nextcloud",
    storage_configured: true,
    sync_root_configured: true,
    platform: "linux",
    csp_enforced: true,
    open_document_sessions: 0,
    ...overrides,
  };
}

function makeDisplayProtection(overrides = {}) {
  return {
    configured_mode: "exclude_from_capture",
    enforcement: "strict_fail_closed",
    host_platform: "linux",
    sensitive_documents_allowed: true,
    windows: [],
    ...overrides,
  };
}

function makeSecurityPosture(overrides = {}) {
  return {
    platform: "linux",
    enforcement_mode: "strict_fail_closed",
    os_sandbox_available: true,
    active_confinement_tier: "linux_namespaces",
    active_executor_name: "veil-sandbox",
    sandbox_capabilities: {
      network_isolation: true,
      filesystem_isolation: true,
      pid_isolation: true,
      memory_limit: true,
      cpu_quota: true,
      syscall_filtering: true,
      hardware_key_isolation: false,
      anonymous_memory_pipe: true,
    },
    hardware_attestation: {
      posture: "linux_kernel_hardened",
      verified: true,
      platform: "linux",
      key_algorithm: "ed25519",
      details: "Hardened",
    },
    sandbox_compliant: true,
    csp_enforced: true,
    details: "Healthy",
    ...overrides,
  };
}

function makeSyncSnapshot(overrides = {}) {
  return {
    workspace_id: "ws_exec",
    watching: true,
    state: "synced",
    last_sequence: 1,
    blob_states: {},
    active_conflicts: {},
    ...overrides,
  };
}

function makeWorkspaceTree(overrides = {}) {
  const entries = overrides.entries ?? [
    {
      name: "AuditReport.pdf",
      folder_path: "/",
      virtual_path: "/AuditReport.pdf",
      resource_id: "res_audit_pdf",
      opaque_blob_id: "blob_audit_pdf",
      size_bytes: 128000,
      mime_hint: "application/pdf",
      effective_permission: "view_only",
      permission_reason: "format_view_only",
      hydration: "hydrated",
      sync_status: "synced",
      conflict_blobs: [],
    },
    {
      name: "Q4_Plan.md",
      folder_path: "/",
      virtual_path: "/Q4_Plan.md",
      resource_id: "res_q4_plan",
      opaque_blob_id: "blob_q4_plan",
      size_bytes: 4096,
      mime_hint: "text/markdown",
      effective_permission: "edit",
      permission_reason: "capability_editable",
      hydration: "hydrated",
      sync_status: "synced",
      conflict_blobs: [],
    },
  ];
  const nodes =
    overrides.nodes ??
    entries.map((entry) => ({
      kind: "file",
      name: entry.name,
      virtual_path: entry.virtual_path,
      resource_id: entry.resource_id,
      opaque_blob_id: entry.opaque_blob_id,
      size_bytes: entry.size_bytes,
      mime_hint: entry.mime_hint,
      effective_permission: entry.effective_permission,
      permission_reason: entry.permission_reason,
      hydration: entry.hydration,
      sync_status: entry.sync_status,
      conflict_blobs: entry.conflict_blobs,
    }));

  return {
    workspace_id: "ws_exec",
    display_name: "Executive Vault",
    manifest_revision: 5,
    manifest_blob_id: "blob_manifest_ws_exec",
    access_mode: "editable",
    total_files: entries.length,
    total_folders: 0,
    editable_file_count: entries.filter((e) => e.effective_permission === "edit")
      .length,
    view_only_file_count: entries.filter(
      (e) => e.effective_permission === "view_only",
    ).length,
    conflict_file_count: 0,
    nodes,
    entries,
    unindexed_blobs: [],
    sync_snapshot: makeSyncSnapshot({
      workspace_id: overrides.workspace_id ?? "ws_exec",
    }),
    purged_previous_document_sessions: 0,
    wk_version: 2,
    wkek_stale: false,
    wkek_stale_reason: null,
    wkek_stale_since: null,
    caller_can_rotate_wkek: true,
    ...overrides,
  };
}

function makeEditorBuffer(overrides = {}) {
  return {
    document_session_id: "doc_sess_q4",
    workspace_id: "ws_exec",
    resource_id: "res_q4_plan",
    original_filename: "Q4_Plan.md",
    virtual_path: "/Q4_Plan.md",
    mime_hint: "text/markdown",
    content: "# Q4 Plan\nInitial draft.",
    dirty: true,
    document_version: 1,
    access_mode: "editable",
    ...overrides,
  };
}

class StatefulStory183Backend {
  constructor(options = {}) {
    this.session = makeSession(options.session);
    this.workspaces = new Map();
    for (const ws of options.workspaces ?? [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 1,
        wkek_stale: false,
        wkek_stale_reason: null,
        wkek_stale_since: null,
        caller_can_rotate_wkek: true,
        access_mode: "editable",
        strict_pq_required: false,
        recipient_user_count: 3,
      },
    ]) {
      this.workspaces.set(ws.workspace_id, {
        manifest_revision: 3,
        files: [
          {
            name: "AuditReport.pdf",
            folder_path: "/",
            virtual_path: "/AuditReport.pdf",
            resource_id: `res_audit_${ws.workspace_id}`,
            opaque_blob_id: `blob_audit_${ws.workspace_id}`,
            size_bytes: 98304,
            mime_hint: "application/pdf",
            effective_permission: "view_only",
            permission_reason: "format_view_only",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          },
          {
            name: "Q4_Plan.md",
            folder_path: "/",
            virtual_path: "/Q4_Plan.md",
            resource_id: `res_plan_${ws.workspace_id}`,
            opaque_blob_id: `blob_plan_${ws.workspace_id}`,
            size_bytes: 2048,
            mime_hint: "text/markdown",
            effective_permission:
              ws.access_mode === "view_only" ? "view_only" : "edit",
            permission_reason:
              ws.access_mode === "view_only"
                ? "capability_view_only"
                : "capability_editable",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          },
        ],
        ...ws,
      });
    }

    this.devices = (
      options.devices ?? [
        {
          device_id: "dev_laptop",
          label: "Work Laptop",
          algorithm: "x25519-mlkem768",
          is_post_quantum: true,
          status: "active",
          is_current_device: true,
          enrolled_at: "2026-10-01T10:00:00Z",
          revoked_at: null,
        },
        {
          device_id: "dev_tablet",
          label: "Field Tablet",
          algorithm: "x25519",
          is_post_quantum: false,
          status: "active",
          is_current_device: false,
          enrolled_at: "2026-10-15T12:00:00Z",
          revoked_at: null,
        },
        {
          device_id: "dev_old_phone",
          label: "Old Phone",
          algorithm: "x25519",
          is_post_quantum: false,
          status: "revoked",
          is_current_device: false,
          enrolled_at: "2026-08-01T08:00:00Z",
          revoked_at: "2026-09-20T15:30:00Z",
        },
      ]
    ).map((d) => ({ ...d }));

    // Map<deviceId, string[]> of workspaces affected when that device is revoked
    this.deviceAffectedWorkspaces = new Map(
      Object.entries(
        options.deviceAffectedWorkspaces ?? {
          dev_tablet: ["ws_finance"],
          dev_laptop: ["ws_finance"],
        },
      ),
    );

    this.calls = [];
    this.errorOverrides = new Map();
    this.uploadSeq = 0;
  }

  setNextError(cmd, err) {
    const queue = this.errorOverrides.get(cmd) ?? [];
    queue.push(err);
    this.errorOverrides.set(cmd, queue);
  }

  consumeOverride(cmd) {
    const queue = this.errorOverrides.get(cmd);
    if (!queue || queue.length === 0) return null;
    return queue.shift();
  }

  buildTree(workspaceId) {
    const ws = this.workspaces.get(workspaceId);
    if (!ws) {
      throw { code: "not_found", status: 404, message: "Workspace not found" };
    }
    return makeWorkspaceTree({
      workspace_id: ws.workspace_id,
      display_name: ws.display_name,
      manifest_revision: ws.manifest_revision,
      access_mode: ws.access_mode ?? "editable",
      entries: ws.files.map((f) => ({ ...f })),
      wk_version: ws.wk_version,
      wkek_stale: ws.wkek_stale,
      wkek_stale_reason: ws.wkek_stale_reason,
      wkek_stale_since: ws.wkek_stale_since,
      caller_can_rotate_wkek: ws.caller_can_rotate_wkek,
    });
  }

  async invoke(cmd, payload = {}) {
    const request =
      payload && typeof payload === "object" && "request" in payload
        ? payload.request
        : payload;
    this.calls.push({ cmd, request });

    const overrideErr = this.consumeOverride(cmd);
    if (overrideErr) {
      throw overrideErr;
    }

    switch (cmd) {
      case "unlock_vault": {
        if (!request?.passphrase) {
          throw {
            code: "invalid_input",
            status: 400,
            message: "Passphrase required",
          };
        }
        this.session = { ...this.session, vault_unlocked: true };
        return { ...this.session };
      }
      case "verify_totp": {
        if (!request?.code || String(request.code).length !== 6) {
          throw {
            code: "TOTP_INVALID_CODE",
            status: 401,
            message: "Invalid TOTP",
          };
        }
        this.session = {
          ...this.session,
          step_up_valid: true,
          step_up_expires_at: new Date(FIXED_NOW_MS + 5 * 60_000).toISOString(),
        };
        return { ...this.session };
      }
      case "list_account_devices": {
        return {
          current_device_id: this.session.active_device_id ?? null,
          devices: this.devices.map((d) => ({ ...d })),
        };
      }
      case "revoke_account_device": {
        if (!this.session.vault_unlocked) {
          throw { code: "vault_locked", status: 423, message: "Vault locked" };
        }
        if (!this.session.step_up_valid) {
          throw {
            code: "TOTP_STEP_UP_REQUIRED",
            status: 403,
            message: "Step-up required",
          };
        }
        const target = this.devices.find(
          (d) => d.device_id === request.device_id,
        );
        if (!target) {
          throw { code: "not_found", status: 404, message: "Device not found" };
        }
        target.status = "revoked";
        target.revoked_at = "2026-12-13T17:05:00Z";
        const affected = [
          ...(this.deviceAffectedWorkspaces.get(target.device_id) ?? []),
        ].sort();
        for (const wsId of affected) {
          const ws = this.workspaces.get(wsId);
          if (ws) {
            ws.wkek_stale = true;
            ws.wkek_stale_reason = ws.wkek_stale_reason ?? "DEVICE_REVOKED";
            ws.wkek_stale_since =
              ws.wkek_stale_since ?? "2026-12-13T17:05:00Z";
          }
        }
        const revokedCurrent = Boolean(target.is_current_device);
        if (revokedCurrent) {
          this.session = {
            ...this.session,
            status: "locked",
            vault_unlocked: false,
            step_up_valid: false,
            step_up_expires_at: undefined,
          };
        }
        return {
          device_id: target.device_id,
          status: "revoked",
          revoked_at: target.revoked_at,
          revoked_envelopes: affected.length,
          affected_stale_workspace_ids: affected,
          revoked_current_device: revokedCurrent,
        };
      }
      case "rotate_workspace_wkek": {
        if (!this.session.vault_unlocked) {
          throw { code: "vault_locked", status: 423, message: "Vault locked" };
        }
        if (!this.session.step_up_valid) {
          throw {
            code: "TOTP_STEP_UP_REQUIRED",
            status: 403,
            message: "Step-up required",
          };
        }
        const ws = this.workspaces.get(request.workspace_id);
        if (!ws) {
          throw {
            code: "not_found",
            status: 404,
            message: "Workspace not found",
          };
        }
        if (!ws.caller_can_rotate_wkek) {
          throw {
            code: "FORBIDDEN",
            status: 403,
            message: "Only owner/admin can rotate WKEK",
          };
        }
        const activeDevices = this.devices.filter(
          (d) => d.status === "active",
        );
        const hasClassicalActive = activeDevices.some(
          (d) => !d.is_post_quantum,
        );
        if (
          (request.require_pq === true || ws.strict_pq_required === true) &&
          hasClassicalActive
        ) {
          throw {
            code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
            status: 409,
            message:
              "Active classical x25519 device dev_legacy blocks strict PQ WKEK rotation for usr_carol",
          };
        }
        const prev = ws.wk_version;
        ws.wk_version = prev + 1;
        ws.wkek_stale = false;
        ws.wkek_stale_reason = null;
        ws.wkek_stale_since = null;
        ws.manifest_revision += 1;
        return {
          workspace_id: ws.workspace_id,
          previous_wk_version: prev,
          new_wk_version: ws.wk_version,
          wrapped_device_count: Math.max(1, activeDevices.length),
          recipient_user_count: ws.recipient_user_count ?? 2,
          all_pq_hybrid: !hasClassicalActive,
          wkek_stale: false,
        };
      }
      case "browse_workspace_tree": {
        return this.buildTree(request.workspace_id);
      }
      case "discover_workspaces": {
        return {
          workspaces: Array.from(this.workspaces.values()).map((ws) => ({
            workspace_id: ws.workspace_id,
            source: "mounted",
          })),
        };
      }
      case "upload_workspace_files": {
        const ws = this.workspaces.get(request.workspace_id);
        if (ws?.wkek_stale) {
          throw {
            code: "WKEK_EPOCH_STALE",
            status: 409,
            message:
              "Workspace WKEK epoch stale on res_workspace_manifest; rotate WKEK first",
          };
        }
        this.uploadSeq += 1;
        const filename = `BoardMemo_${this.uploadSeq}.md`;
        const uploaded = {
          workspace_id: request.workspace_id,
          resource_id: `res_upload_${this.uploadSeq}`,
          virtual_path: `/${filename}`,
          filename,
          opaque_blob_id: `blob_upload_${this.uploadSeq}`,
          mime_type: "text/markdown",
          plaintext_bytes: 512,
          ciphertext_bytes: 768,
          manifest_revision: (ws?.manifest_revision ?? 1) + 1,
          wk_version: ws?.wk_version ?? 1,
        };
        if (ws) {
          ws.manifest_revision = uploaded.manifest_revision;
          ws.files.push({
            name: filename,
            folder_path: "/",
            virtual_path: uploaded.virtual_path,
            resource_id: uploaded.resource_id,
            opaque_blob_id: uploaded.opaque_blob_id,
            size_bytes: uploaded.plaintext_bytes,
            mime_hint: "text/markdown",
            effective_permission: "edit",
            permission_reason: "capability_editable",
            hydration: "hydrated",
            sync_status: "synced",
            conflict_blobs: [],
          });
        }
        return {
          workspace_id: request.workspace_id,
          folder_path: request.folder_path ?? "/",
          cancelled: false,
          uploaded: [uploaded],
          failed: [],
        };
      }
      case "list_document_access": {
        return {
          workspace_id: request.workspace_id,
          resource_id: request.resource_id,
          document_grants: [],
          workspace_members: [
            {
              user_id: "usr_alice",
              role: "owner",
              granted_by: "usr_alice",
              granted_at: "2026-10-01T10:00:00Z",
            },
          ],
        };
      }
      case "share_document_with_user": {
        const ws = this.workspaces.get(request.workspace_id);
        if (ws?.wkek_stale) {
          throw {
            code: "WKEK_EPOCH_STALE",
            status: 409,
            message: "Workspace WKEK epoch stale on manifest share",
          };
        }
        return {
          workspace_id: request.workspace_id,
          resource_id: request.resource_id,
          recipient_user_id: request.recipient_user_id,
          role: request.role,
          key_version: 2,
          shared_envelopes: 2,
          pq_protected_devices: 2,
          classical_devices: 0,
        };
      }
      case "editor_io_save_document": {
        const ws =
          Array.from(this.workspaces.values()).find((w) =>
            w.files.some((f) => f.resource_id === request.resource_id),
          ) ?? Array.from(this.workspaces.values())[0];
        if (ws?.wkek_stale) {
          throw {
            code: "WKEK_EPOCH_STALE",
            status: 409,
            message: "Workspace WKEK epoch stale on team-pool save",
          };
        }
        return {
          document_session_id: request.document_session_id,
          workspace_id: ws?.workspace_id ?? "ws_exec",
          resource_id: "res_q4_plan",
          previous_opaque_blob_id: "blob_prev",
          opaque_blob_id: "blob_next",
          blob_version: "v2",
          previous_key_version: 1,
          key_version: 1,
          rotated: false,
          nonce_refreshed: true,
          cipher_suite: "aes-256-gcm",
          document_version: 2,
          plaintext_bytes: 2048,
          ciphertext_bytes: 2304,
          plaintext_sha256: "abc",
          modified_at: "2026-12-13T17:10:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 0,
          closed_after_save: false,
          purged_targets: 0,
        };
      }
      default:
        throw {
          code: "unhandled_mock_command",
          message: `Unhandled mock command: ${cmd}`,
        };
    }
  }
}

async function driveRealJitPrompts(
  jitAuth,
  { passphrase = "correct-horse-battery-staple", totpCode = "654321" } = {},
) {
  for (let step = 0; step < 6; step += 1) {
    await flushMicrotasks(15);
    const kind = jitAuth.getActivePromptKind();
    if (!kind) {
      return;
    }
    const modal = jitAuth.renderActiveModal();
    assert.ok(modal, `Expected rendered JIT modal for kind=${kind}`);
    if (kind === "vault") {
      const passInput = queryOne(
        modal,
        (n) => n.tagName === "INPUT" && n.type === "password",
      );
      const form = queryOne(modal, (n) => n.tagName === "FORM");
      assert.ok(passInput && form, "Expected vault passphrase input and form");
      passInput.value = passphrase;
      form.dispatch("submit");
      // Verify synchronous scrubbing BEFORE async IPC finishes
      assert.equal(
        passInput.value,
        "",
        "Vault passphrase input must be scrubbed synchronously on submit",
      );
    } else if (kind === "totp") {
      const otpInputs = queryAll(
        modal,
        (n) => n.tagName === "INPUT" && n.getAttribute("data-otp-digit-index") !== null,
      );
      assert.equal(otpInputs.length, 6, "Expected 6 OTP digit inputs");
      for (let i = 0; i < 6; i += 1) {
        otpInputs[i].value = totpCode[i];
        otpInputs[i].dispatch("input");
      }
      // Verify all 6 OTP boxes scrubbed synchronously on 6th digit
      for (const box of otpInputs) {
        assert.equal(
          box.value,
          "",
          "All 6 OTP digit inputs must be scrubbed synchronously on auto-submit",
        );
      }
    }
    await flushMicrotasks(20);
  }
}

function createRealJitCoordinator(backend, hooks = {}) {
  const toasts = [];
  const jit = new JitAuthCoordinator({
    getSession: () => backend.session,
    setSession: (next) => {
      backend.session = next;
    },
    verifyTotp: (req) => verifyTotp(req),
    unlockVault: (req) => unlockVault(req),
    getDeviceId: () => backend.session?.active_device_id,
    onStateChanged: () => hooks.onStateChanged?.(),
    onSessionInvalidated: () => hooks.onSessionInvalidated?.(),
    onToast: (msg, tone) => {
      toasts.push({ msg, tone });
      hooks.onToast?.(msg, tone);
    },
    nowMs: () => FIXED_NOW_MS,
  });
  return { jit, toasts };
}

// ============================================================================
// TIER 1 — FEATURE COVERAGE (20 Isolated Happy-Path Tests; 5 per Area A–D)
// ============================================================================

// --- Area A: HubAlertBanner & evaluateProtectionHealth (F17) — 5 Tests ---

test("t1_areaA_stale_banner_owner_admin_renders_exact_copy_and_refresh_cta", () => {
  const summary = evaluateProtectionHealth({
    session: makeSession(),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection(),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot(),
    nowMs: FIXED_NOW_MS,
    activeTree: makeWorkspaceTree({
      wkek_stale: true,
      wkek_stale_reason: "DEVICE_REVOKED",
      wkek_stale_since: "2026-12-13T16:50:00Z",
      caller_can_rotate_wkek: true,
    }),
  });

  const staleBanner = summary.alerts.find(
    (a) => a.id === "workspace_keys_stale",
  );
  assert.ok(staleBanner, "Expected workspace_keys_stale banner for Owner/Admin");
  assert.equal(staleBanner.severity, "warning");
  assert.equal(staleBanner.message, EXACT_OWNER_STALE_BANNER);
  assert.equal(staleBanner.actionLabel, "Refresh Workspace Keys");
  assert.equal(staleBanner.actionKind, "refresh_workspace_keys");
  assert.equal(summary.tone, "warning");
  assertZeroCryptoJargon(staleBanner.message, "Owner stale banner");
});

test("t1_areaA_stale_banner_editor_viewer_renders_calm_readonly_copy_without_cta", () => {
  const summary = evaluateProtectionHealth({
    session: makeSession({ role: "editor" }),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection(),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot(),
    nowMs: FIXED_NOW_MS,
    activeTree: makeWorkspaceTree({
      wkek_stale: true,
      wkek_stale_reason: "MEMBER_ROLE_REVOKED",
      wkek_stale_since: "2026-12-13T16:55:00Z",
      caller_can_rotate_wkek: false,
    }),
  });

  const staleBanner = summary.alerts.find(
    (a) => a.id === "workspace_keys_stale",
  );
  assert.ok(staleBanner, "Expected workspace_keys_stale banner for Editor/Viewer");
  assert.equal(staleBanner.severity, "warning");
  assert.equal(staleBanner.message, EXACT_EDITOR_STALE_BANNER);
  assert.equal(staleBanner.actionLabel, undefined);
  assert.equal(staleBanner.actionKind, undefined);
  assert.equal(summary.tone, "warning");
  assertZeroCryptoJargon(staleBanner.message, "Editor stale banner");
});

test("t1_areaA_active_workspace_or_null_tree_clears_stale_banner", () => {
  const base = {
    session: makeSession(),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection(),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot(),
    nowMs: FIXED_NOW_MS,
  };

  const activeHealth = evaluateProtectionHealth({
    ...base,
    activeTree: makeWorkspaceTree({ wkek_stale: false }),
  });
  assert.equal(
    activeHealth.alerts.some((a) => a.id === "workspace_keys_stale"),
    false,
  );
  assert.equal(activeHealth.tone, "healthy");
  assert.equal(activeHealth.label, "Protected");

  const nullTreeHealth = evaluateProtectionHealth({
    ...base,
    activeTree: null,
  });
  assert.equal(
    nullTreeHealth.alerts.some((a) => a.id === "workspace_keys_stale"),
    false,
  );
  assert.equal(nullTreeHealth.tone, "healthy");
  assert.equal(nullTreeHealth.label, "Protected");
});

test("t1_areaA_stale_banner_coexists_with_sync_conflict_and_session_expiring_alerts", () => {
  const summary = evaluateProtectionHealth({
    session: makeSession({
      access_expires_at: new Date(
        FIXED_NOW_MS + SESSION_EXPIRY_WARNING_MS - 30_000,
      ).toISOString(),
    }),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection(),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot({
      state: "conflict",
      active_conflicts: { blob_q4: { conflicting_blob_id: "blob_q4_dup" } },
    }),
    nowMs: FIXED_NOW_MS,
    activeTree: makeWorkspaceTree({
      wkek_stale: true,
      caller_can_rotate_wkek: true,
    }),
  });

  const ids = summary.alerts.map((a) => a.id);
  assert.ok(ids.includes("sync_conflict"), "Expected sync_conflict banner");
  assert.ok(
    ids.includes("workspace_keys_stale"),
    "Expected workspace_keys_stale banner",
  );
  assert.ok(ids.includes("session_expiring"), "Expected session_expiring banner");
  assert.equal(summary.tone, "warning");
});

test("t1_areaA_stale_banner_coexists_with_danger_alerts_preserving_danger_tone", () => {
  const summary = evaluateProtectionHealth({
    session: makeSession(),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection({
      sensitive_documents_allowed: false,
      denial_reason: "Screen capture protection is unavailable.",
    }),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot(),
    nowMs: FIXED_NOW_MS,
    activeTree: makeWorkspaceTree({
      wkek_stale: true,
      caller_can_rotate_wkek: true,
    }),
  });

  const displayBanner = summary.alerts.find(
    (a) => a.id === "display_protection",
  );
  const staleBanner = summary.alerts.find(
    (a) => a.id === "workspace_keys_stale",
  );
  assert.ok(displayBanner);
  assert.equal(displayBanner.severity, "error");
  assert.ok(staleBanner);
  assert.equal(staleBanner.severity, "warning");
  assert.equal(summary.tone, "danger");
});

// --- Area B: Guided "Refresh Workspace Keys" Modal (F18) — 5 Tests ---

test("t1_areaB_key_refresh_modal_opens_with_plain_english_explanation_and_preflight_summary", () => {
  const restoreDom = installDomEnv();
  try {
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw new Error("should not run");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      getExpectedSessionId: () => "sess_story183_001",
      isStepUpValid: () => false,
      onStateChanged: () => {},
      onToast: () => {},
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
      activeMemberCount: 4,
      staleReason: "DEVICE_REVOKED",
    });

    const root = modal.renderModal();
    assert.ok(root, "Expected rendered modal DOM");
    const renderedText = textOf(root);

    assert.ok(renderedText.includes("Refresh Workspace Keys"));
    assert.match(
      renderedText,
      /Refreshing keys for [‘']Executive Vault[’'] secures future uploads against recently removed devices\. Existing documents stay readable for current team members without re-uploading\./,
    );
    assert.ok(renderedText.includes("Team members included"));
    assert.ok(renderedText.includes("4 active team members"));
    assert.ok(renderedText.includes("Protection level"));
    assert.ok(renderedText.includes("Post-Quantum Protected"));
    assert.ok(renderedText.includes("Two-factor code required"));
    assert.ok(renderedText.includes("6-digit authenticator code"));

    assertZeroCryptoJargon(renderedText, "Key refresh modal rendered DOM");
    const passwordInputs = queryAll(
      root,
      (n) => n.tagName === "INPUT" && n.type === "password",
    );
    assert.equal(
      passwordInputs.length,
      0,
      "Guided key refresh modal must never render an inline password/passphrase input",
    );
  } finally {
    restoreDom();
  }
});

test("t1_areaB_key_refresh_modal_enforces_dialog_aria_attributes", () => {
  const restoreDom = installDomEnv();
  try {
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw new Error("should not run");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });

    const root = modal.renderModal();
    assert.ok(root);
    const dialog = queryOne(root, (n) => n.getAttribute("role") === "dialog");
    assert.ok(dialog, "Dialog element must have role=dialog");
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    const labelledBy = dialog.getAttribute("aria-labelledby");
    assert.ok(labelledBy && labelledBy.length > 0, "Expected aria-labelledby");
    const heading = queryOne(dialog, (n) => n.id === labelledBy);
    assert.ok(heading, "aria-labelledby must resolve to an in-dialog heading");
    assert.equal(textOf(heading), "Refresh Workspace Keys");
  } finally {
    restoreDom();
  }
});

test("t1_areaB_key_refresh_modal_executes_via_jit_auth_vault_and_step_up", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_exec",
        display_name: "Executive Vault",
        wk_version: 2,
        wkek_stale: true,
        wkek_stale_reason: "DEVICE_REVOKED",
        caller_can_rotate_wkek: true,
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const recordedJitOptions = [];

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => {
        recordedJitOptions.push(opts);
        return jit.runWithJitAuth(opts, fn);
      },
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (reason) => jit.cancelActivePrompt(reason),
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const root = modal.renderModal();
    const confirmBtn = queryOne(
      root,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    );
    assert.ok(confirmBtn);
    confirmBtn.dispatch("click");

    await driveRealJitPrompts(jit, {
      passphrase: "owner-ram-vault-passphrase",
      totpCode: "123456",
    });
    await flushMicrotasks(25);

    assert.equal(recordedJitOptions.length, 1);
    assert.equal(recordedJitOptions[0].requiresVault, true);
    assert.equal(recordedJitOptions[0].requiresStepUp, true);

    const rotateCall = backend.calls.find(
      (c) => c.cmd === "rotate_workspace_wkek",
    );
    assert.ok(rotateCall, "Expected rotate_workspace_wkek IPC call");
    assert.equal(rotateCall.request.workspace_id, "ws_exec");
    assert.equal(
      rotateCall.request.expected_session_id,
      backend.session.session_id,
    );
    assert.equal(
      "passphrase" in rotateCall.request,
      false,
      "rotate_workspace_wkek request MUST NEVER include passphrase",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_areaB_key_refresh_modal_success_closes_modal_and_invokes_refresh_callback", async () => {
  const restoreDom = installDomEnv();
  try {
    const completed = [];
    const toasts = [];
    const expectedResp = {
      workspace_id: "ws_exec",
      previous_wk_version: 2,
      new_wk_version: 3,
      wrapped_device_count: 4,
      recipient_user_count: 2,
      all_pq_hybrid: true,
      wkek_stale: false,
    };

    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => expectedResp,
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      getExpectedSessionId: () => "sess_story183_001",
      onStateChanged: () => {},
      onToast: (message, tone) => toasts.push({ message, tone }),
      onRefreshCompleted: (res) => {
        completed.push(res);
      },
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const ok = await modal.submitRefresh();
    assert.equal(ok, true);
    assert.equal(modal.isOpen(), false);
    assert.equal(completed.length, 1);
    assert.deepEqual(completed[0], expectedResp);
    assert.equal(toasts.length, 1);
    assert.equal(toasts[0].tone, "success");
    assertZeroCryptoJargon(toasts[0].message, "Key refresh success toast");
  } finally {
    restoreDom();
  }
});

test("t1_areaB_key_refresh_modal_passes_strict_pq_option_when_selected_or_configured", async () => {
  const restoreDom = installDomEnv();
  try {
    const requests = [];
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async (req) => {
        requests.push(req);
        return {
          workspace_id: req.workspace_id,
          previous_wk_version: 1,
          new_wk_version: 2,
          wrapped_device_count: 2,
          recipient_user_count: 1,
          all_pq_hybrid: true,
          wkek_stale: false,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      getExpectedSessionId: () => "sess_story183_001",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // Pass 1: default (not selected) -> require_pq: false
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    await modal.submitRefresh();
    assert.equal(requests.length, 1);
    assert.equal(requests[0].require_pq, false);

    // Pass 2: toggle strict PQ checkbox on -> require_pq: true
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const root = modal.renderModal();
    const checkbox = queryOne(
      root,
      (n) => n.getAttribute("data-key-refresh-require-pq") === "true",
    );
    assert.ok(checkbox, "Expected strict PQ checkbox");
    assert.equal(checkbox.checked, false);
    checkbox.checked = true;
    checkbox.dispatch("change");
    assert.equal(modal.isStrictPostQuantumRequired(), true);

    await modal.submitRefresh();
    assert.equal(requests.length, 2);
    assert.equal(requests[1].workspace_id, "ws_exec");
    assert.equal(requests[1].expected_session_id, "sess_story183_001");
    assert.equal(requests[1].require_pq, true);
  } finally {
    restoreDom();
  }
});

// --- Area C: Interactive Settings -> Devices Tab (F19) — 5 Tests ---

test("t1_areaC_devices_panel_loads_and_renders_all_enrolled_devices_via_ipc", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend();
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const listCall = backend.calls.find((c) => c.cmd === "list_account_devices");
    assert.ok(listCall, "Expected list_account_devices IPC call");
    assert.equal(
      listCall.request.expected_session_id,
      backend.session.session_id,
    );

    const root = panel.renderPanel();
    const text = textOf(root);
    assert.ok(text.includes("Work Laptop"));
    assert.ok(text.includes("Field Tablet"));
    assert.ok(text.includes("Old Phone"));
    assert.doesNotMatch(
      text,
      /x25519|mlkem768|public_key/i,
      "Device panel must never expose raw crypto algorithm identifiers or public key fields",
    );
    assertZeroCryptoJargon(text, "Devices panel rendered DOM");
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_areaC_devices_panel_renders_pq_legacy_this_device_and_status_badges", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend();
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const root = panel.renderPanel();

    const laptopRow = queryOne(
      root,
      (n) => n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_laptop",
    );
    const tabletRow = queryOne(
      root,
      (n) => n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_tablet",
    );
    const phoneRow = queryOne(
      root,
      (n) =>
        n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_old_phone",
    );
    assert.ok(laptopRow && tabletRow && phoneRow);

    const laptopText = textOf(laptopRow);
    assert.ok(laptopText.includes("Post-Quantum Protected"));
    assert.ok(laptopText.includes("This Device"));
    assert.ok(laptopText.includes("Active"));

    const tabletText = textOf(tabletRow);
    assert.ok(tabletText.includes("Legacy"));
    assert.equal(tabletText.includes("This Device"), false);
    assert.ok(tabletText.includes("Active"));
    assert.ok(
      queryOne(tabletRow, (n) => n.getAttribute("data-devices-action") === "remove"),
      "Active secondary device must expose Remove Device button",
    );

    const phoneText = textOf(phoneRow);
    assert.ok(phoneText.includes("Removed"));
    assert.equal(
      queryOne(phoneRow, (n) => n.getAttribute("data-devices-action") === "remove"),
      null,
      "Revoked device must not expose an active Remove Device button",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_areaC_devices_panel_remove_device_opens_confirmation_warning_before_ipc", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend();
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const initialDom = panel.renderPanel();
    const removeTabletBtn = queryOne(
      initialDom,
      (n) =>
        n.getAttribute("data-devices-action") === "remove" &&
        n.getAttribute("data-device-id") === "dev_tablet",
    );
    assert.ok(removeTabletBtn);
    removeTabletBtn.dispatch("click");

    assert.equal(panel.isConfirmingRemoval(), true);
    const confirmDom = panel.renderPanel();
    const confirmBox = queryOne(
      confirmDom,
      (n) => n.getAttribute("data-devices-confirm") === "dev_tablet",
    );
    assert.ok(confirmBox, "Expected confirmation warning box");
    const confirmText = textOf(confirmBox);
    assert.match(
      confirmText,
      /pause new uploads and shared edits.*refresh(es)? encryption keys/i,
    );
    assertZeroCryptoJargon(confirmText, "Device removal confirmation warning");

    assert.equal(
      backend.calls.filter((c) => c.cmd === "revoke_account_device").length,
      0,
      "Zero revoke_account_device IPC calls must fire prior to confirmation",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_areaC_devices_panel_confirm_revoke_runs_jit_auth_and_updates_device_list", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const recordedJitOpts = [];
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: (opts, fn) => {
        recordedJitOpts.push(opts);
        return jit.runWithJitAuth(opts, fn);
      },
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_tablet");
    const confirmDom = panel.renderPanel();
    const confirmBtn = queryOne(
      confirmDom,
      (n) =>
        n.getAttribute("data-devices-action") === "confirm-remove" &&
        n.getAttribute("data-device-id") === "dev_tablet",
    );
    assert.ok(confirmBtn);
    confirmBtn.dispatch("click");

    await driveRealJitPrompts(jit, {
      passphrase: "my-ram-vault-passphrase",
      totpCode: "246810",
    });
    await flushMicrotasks(25);

    assert.equal(recordedJitOpts.length, 1);
    assert.equal(recordedJitOpts[0].requiresVault, true);
    assert.equal(recordedJitOpts[0].requiresStepUp, true);

    const revokeCall = backend.calls.find(
      (c) => c.cmd === "revoke_account_device",
    );
    assert.ok(revokeCall, "Expected revoke_account_device IPC call");
    assert.equal(revokeCall.request.device_id, "dev_tablet");
    assert.equal(
      revokeCall.request.expected_session_id,
      backend.session.session_id,
    );
    assert.equal(
      "passphrase" in revokeCall.request,
      false,
      "revoke_account_device request MUST NEVER contain passphrase",
    );

    const updatedDom = panel.renderPanel();
    const tabletRow = queryOne(
      updatedDom,
      (n) => n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_tablet",
    );
    assert.ok(tabletRow);
    assert.equal(tabletRow.getAttribute("data-device-status"), "removed");
    assert.ok(textOf(tabletRow).includes("Removed"));
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t1_areaC_devices_panel_shows_refresh_affected_workspaces_cta_when_stale_workspaces_returned", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    workspaces: [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 1,
        wkek_stale: false,
        caller_can_rotate_wkek: true,
      },
      {
        workspace_id: "ws_legal",
        display_name: "Legal Vault",
        wk_version: 1,
        wkek_stale: false,
        caller_can_rotate_wkek: true,
      },
    ],
    deviceAffectedWorkspaces: {
      dev_tablet: ["ws_finance", "ws_legal"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const refreshClicks = [];
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) =>
        backend.workspaces.get(id)?.display_name ?? id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: (ids, focusId) => {
        refreshClicks.push({ ids, focusId });
      },
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_tablet");
    const ok = await panel.confirmRemoveDevice("dev_tablet");
    assert.equal(ok, true);

    const dom = panel.renderPanel();
    const ctaBtn = queryOne(
      dom,
      (n) =>
        n.getAttribute("data-devices-action") === "refresh-affected-workspaces",
    );
    assert.ok(ctaBtn, "Expected Refresh Affected Workspaces CTA button");
    assert.equal(textOf(ctaBtn), "Refresh Affected Workspaces");

    ctaBtn.dispatch("click");
    assert.equal(refreshClicks.length, 1);
    assert.deepEqual(refreshClicks[0].ids, ["ws_finance", "ws_legal"]);
    assert.equal(refreshClicks[0].focusId, "ws_finance");
  } finally {
    restoreTauri();
    restoreDom();
  }
});

// --- Area D: Plain-English Error Formatting & Inline CTA (F20) — 5 Tests ---

test("t1_areaD_format_ipc_error_maps_wkek_epoch_stale_verbatim", () => {
  const err = {
    code: "WKEK_EPOCH_STALE",
    status: 409,
    message: "Workspace WKEK epoch stale on res_workspace_manifest",
  };
  assert.equal(isWorkspaceKeysStaleError(err), true);
  assert.equal(formatIpcError(err), EXACT_STALE_ERROR_COPY);
  assertZeroCryptoJargon(formatIpcError(err), "WKEK_EPOCH_STALE formatted error");
});

test("t1_areaD_format_ipc_error_maps_roster_incomplete_and_classical_blocker_verbatim", () => {
  const rosterErr = {
    code: "ROTATION_ROSTER_INCOMPLETE",
    status: 409,
    message: "Missing active device dev_bob_2 for usr_bob on WKEK rotation",
  };
  const classicalErr = {
    code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
    status: 409,
    message: "usr_bob/dev_legacy x25519 blocks strict ML-KEM-768 rotation",
  };

  const rosterMsg = formatIpcError(rosterErr);
  const classicalMsg = formatIpcError(classicalErr);
  assert.equal(rosterMsg, EXACT_ROSTER_OR_PQ_BLOCKED_COPY);
  assert.equal(classicalMsg, EXACT_ROSTER_OR_PQ_BLOCKED_COPY);
  assert.doesNotMatch(classicalMsg, /x25519|usr_bob|dev_legacy/i);
  assertZeroCryptoJargon(rosterMsg, "ROTATION_ROSTER_INCOMPLETE");
  assertZeroCryptoJargon(classicalMsg, "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION");
});

test("t1_areaD_format_ipc_error_maps_recipient_not_in_workspace_plain_english", () => {
  const err = {
    code: "RECIPIENT_NOT_IN_WORKSPACE",
    status: 409,
    message: "recipient dev_outsider not active workspace member in manifest",
  };
  const formatted = formatIpcError(err);
  assert.match(formatted, /not active members of this workspace/i);
  assert.doesNotMatch(formatted, /dev_outsider/i);
  assertZeroCryptoJargon(formatted, "RECIPIENT_NOT_IN_WORKSPACE");
});

test("t1_areaD_share_modal_and_move_modal_map_wkek_epoch_stale_without_jargon", () => {
  const err = {
    code: "WKEK_EPOCH_STALE",
    status: 409,
    message: "stale WKEK epoch on res_workspace_manifest",
  };
  const shareMsg = formatFriendlyShareError(err, "share");
  const moveMsg = formatFriendlyMoveError(err, "file");
  assert.equal(shareMsg, EXACT_STALE_ERROR_COPY);
  assert.equal(moveMsg, EXACT_STALE_ERROR_COPY);
  assertZeroCryptoJargon(shareMsg, "Share modal stale error");
  assertZeroCryptoJargon(moveMsg, "Move modal stale error");
});

test("t1_areaD_editor_save_controls_and_inline_refresh_cta_on_stale_error", async () => {
  const restoreDom = installDomEnv();
  try {
    const staleErr = {
      code: "WKEK_EPOCH_STALE",
      status: 409,
      message: "WKEK epoch is stale",
    };

    // Case 1: Owner/Admin (canRefreshWorkspaceKeys -> true) sees inline CTA
    const adminCtrl = new EditorSaveControlsController();
    let refreshClicks = 0;
    const adminCallbacks = {
      expectedSessionId: "sess_story183_001",
      onRender: () => {},
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        refreshClicks += 1;
      },
      ipc: {
        editorIoSaveDocument: async () => {
          throw staleErr;
        },
        editorIoCloseDocument: async () => {
          throw new Error("unused");
        },
      },
    };
    const res1 = await adminCtrl.executeSave(
      "doc_sess_q4",
      undefined,
      false,
      adminCallbacks,
    );
    assert.equal(res1, null);
    const adminBar = adminCtrl.renderBar(
      makeEditorBuffer(),
      false,
      adminCallbacks,
    );
    const adminErr = queryOne(
      adminBar,
      (n) => n.getAttribute("data-editor-save-error") === "true",
    );
    assert.ok(adminErr);
    assert.ok(textOf(adminErr).includes(EXACT_STALE_ERROR_COPY));
    const ctaBtn = queryOne(
      adminErr,
      (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys",
    );
    assert.ok(ctaBtn, "Admin must see inline Refresh Workspace Keys CTA");
    assert.equal(textOf(ctaBtn), "Refresh Workspace Keys");
    ctaBtn.dispatch("click");
    assert.equal(refreshClicks, 1);

    // Case 2: Editor/Viewer (canRefreshWorkspaceKeys -> false) does NOT see inline CTA
    const editorCtrl = new EditorSaveControlsController();
    const editorCallbacks = {
      expectedSessionId: "sess_story183_001",
      onRender: () => {},
      canRefreshWorkspaceKeys: () => false,
      onRefreshWorkspaceKeys: () => {
        refreshClicks += 100;
      },
      ipc: {
        editorIoSaveDocument: async () => {
          throw staleErr;
        },
        editorIoCloseDocument: async () => {
          throw new Error("unused");
        },
      },
    };
    await editorCtrl.executeSave("doc_sess_q4", undefined, false, editorCallbacks);
    const editorBar = editorCtrl.renderBar(
      makeEditorBuffer(),
      false,
      editorCallbacks,
    );
    const editorErr = queryOne(
      editorBar,
      (n) => n.getAttribute("data-editor-save-error") === "true",
    );
    assert.ok(editorErr);
    assert.equal(textOf(editorErr), EXACT_STALE_ERROR_COPY);
    assert.equal(
      queryOne(
        editorErr,
        (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys",
      ),
      null,
      "Non-admin must NOT be offered inline Refresh Workspace Keys CTA",
    );
  } finally {
    restoreDom();
  }
});

// ============================================================================
// TIER 2 — BOUNDARY & CORNER CASES (20 Negative/Edge Tests; 5 per Category)
// ============================================================================

// --- Category 1: Keyboard, Focus Trap & Lifecycle Teardown Edges (F18) ---

test("t2_key_refresh_escape_closes_when_idle_and_is_blocked_while_busy", async () => {
  const restoreDom = installDomEnv();
  try {
    const deferred = createDeferred();
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: () => deferred.promise,
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // 1. Escape while idle closes modal
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const idleRoot = modal.renderModal();
    const idleDialog = queryOne(
      idleRoot,
      (n) => n.getAttribute("role") === "dialog",
    );
    const escEvt = idleDialog.dispatch("keydown", { key: "Escape" });
    assert.equal(escEvt.defaultPrevented, true);
    assert.equal(modal.isOpen(), false);

    // 2. Escape, backdrop click, and close button while busy are all blocked
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const submitPromise = modal.submitRefresh();
    assert.equal(modal.isBusy(), true);

    const busyRoot = modal.renderModal();
    const busyDialog = queryOne(
      busyRoot,
      (n) => n.getAttribute("role") === "dialog",
    );
    const closeBtn = queryOne(
      busyRoot,
      (n) => n.getAttribute("data-key-refresh-action") === "close",
    );
    assert.equal(closeBtn.disabled, true);

    busyDialog.dispatch("keydown", { key: "Escape" });
    busyRoot.dispatch("click");
    closeBtn.dispatch("click");
    assert.equal(modal.isOpen(), true, "Modal must remain open while busy");

    deferred.resolve({
      workspace_id: "ws_exec",
      previous_wk_version: 2,
      new_wk_version: 3,
      wrapped_device_count: 2,
      recipient_user_count: 1,
      all_pq_hybrid: true,
      wkek_stale: false,
    });
    await submitPromise;
    assert.equal(modal.isOpen(), false);
  } finally {
    restoreDom();
  }
});

test("t2_key_refresh_tab_and_shift_tab_focus_trap_wraps_cyclically", () => {
  const restoreDom = installDomEnv();
  try {
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const root = modal.renderModal();
    const dialog = queryOne(root, (n) => n.getAttribute("role") === "dialog");
    const focusable = collectFocusable(dialog);
    assert.ok(
      focusable.length >= 3,
      `Expected >=3 focusable elements, got ${focusable.length}`,
    );
    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    // Tab on last -> wraps to first
    last.focus();
    assert.equal(globalThis.document.activeElement, last);
    const tabEvt = dialog.dispatch("keydown", { key: "Tab", shiftKey: false });
    assert.equal(tabEvt.defaultPrevented, true);
    assert.equal(globalThis.document.activeElement, first);

    // Shift+Tab on first -> wraps to last
    first.focus();
    assert.equal(globalThis.document.activeElement, first);
    const shiftTabEvt = dialog.dispatch("keydown", {
      key: "Tab",
      shiftKey: true,
    });
    assert.equal(shiftTabEvt.defaultPrevented, true);
    assert.equal(globalThis.document.activeElement, last);
  } finally {
    restoreDom();
  }
});

test("t2_key_refresh_focus_restores_to_exact_trigger_button_on_close", () => {
  const restoreDom = installDomEnv();
  try {
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    // Pass 1: Close via Escape restores exact trigger button
    const triggerBtn = globalThis.document.createElement("button");
    triggerBtn.textContent = "Refresh Workspace Keys";
    triggerBtn.focus();
    const baseline = triggerBtn.focusedCount;

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const root1 = modal.renderModal();
    const dialog1 = queryOne(root1, (n) => n.getAttribute("role") === "dialog");
    dialog1.dispatch("keydown", { key: "Escape" });
    assert.equal(globalThis.document.activeElement, triggerBtn);
    assert.equal(triggerBtn.focusedCount, baseline + 1);

    // Pass 2: Close via Cancel button restores exact trigger button
    const baseline2 = triggerBtn.focusedCount;
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const root2 = modal.renderModal();
    const cancelBtn = queryOne(
      root2,
      (n) => n.getAttribute("data-key-refresh-action") === "cancel",
    );
    cancelBtn.dispatch("click");
    assert.equal(globalThis.document.activeElement, triggerBtn);
    assert.equal(triggerBtn.focusedCount, baseline2 + 1);

    // Pass 3: Disconnected trigger does not throw or steal focus
    const detachedTrigger = globalThis.document.createElement("button");
    detachedTrigger.focus();
    const detachedBaseline = detachedTrigger.focusedCount;
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    detachedTrigger.isConnected = false;
    assert.doesNotThrow(() => modal.close("escape"));
    assert.equal(detachedTrigger.focusedCount, detachedBaseline);
  } finally {
    restoreDom();
  }
});

test("t2_key_refresh_teardown_on_lock_logout_workspace_switch_display_block_cancels_jit", async () => {
  const restoreDom = installDomEnv();
  try {
    const reasons = [
      "session_locked",
      "logout",
      "workspace_switch",
      "display_protection_blocked",
      "session_changed",
      "window_close",
    ];
    for (const reason of reasons) {
      const jitDeferred = createDeferred();
      const cancelledReasons = [];
      let rotateCalls = 0;

      const modal = new WorkspaceKeyRefreshModalController({
        rotateWorkspaceWkek: async () => {
          rotateCalls += 1;
          return {
            workspace_id: "ws_exec",
            previous_wk_version: 1,
            new_wk_version: 2,
            wrapped_device_count: 1,
            recipient_user_count: 1,
            all_pq_hybrid: true,
            wkek_stale: false,
          };
        },
        runWithJitAuth: async (_opts, actionFn) => {
          await jitDeferred.promise;
          return actionFn();
        },
        getDeviceId: () => "dev_laptop",
        getExpectedSessionId: () => "sess_story183_001",
        onStateChanged: () => {},
        onToast: () => {},
        cancelJitPrompt: (r) => cancelledReasons.push(r),
      });

      modal.open({
        workspaceId: "ws_exec",
        workspaceDisplayName: "Executive Vault",
      });
      const submitPromise = modal.submitRefresh();
      modal.close(reason);

      assert.equal(modal.isOpen(), false, `Modal must close on ${reason}`);
      assert.deepEqual(
        cancelledReasons,
        [reason],
        `cancelJitPrompt must receive reason=${reason}`,
      );

      // Late-resolving JIT promise MUST NOT invoke rotate_workspace_wkek
      jitDeferred.resolve();
      const ok = await submitPromise;
      assert.equal(ok, false);
      assert.equal(
        rotateCalls,
        0,
        `Late-resolving promise after ${reason} must make ZERO rotate IPC calls`,
      );
    }
  } finally {
    restoreDom();
  }
});

test("t2_key_refresh_jit_cancel_keeps_modal_open_without_ipc_or_error_leak", async () => {
  const restoreDom = installDomEnv();
  try {
    let rotateCalls = 0;
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        rotateCalls += 1;
        throw new Error("should not be called");
      },
      runWithJitAuth: async () => {
        throw new JitAuthCancelledError("user_cancelled");
      },
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const ok = await modal.submitRefresh();
    assert.equal(ok, false);
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.isBusy(), false);
    assert.equal(rotateCalls, 0);

    const root = modal.renderModal();
    assert.equal(
      queryOne(root, (n) => n.getAttribute("data-key-refresh-error") === "true"),
      null,
      "User cancelling JIT auth must not show a spurious error banner",
    );
  } finally {
    restoreDom();
  }
});

// --- Category 2: Settings -> Devices Panel Edge Cases (F19) ---

test("t2_devices_panel_self_revocation_triggers_clean_session_teardown", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    deviceAffectedWorkspaces: {
      dev_laptop: ["ws_1"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const selfRevokedResults = [];
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: (res) => {
        selfRevokedResults.push(res);
      },
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_laptop");
    const confirmDom = panel.renderPanel();
    const selfWarn = queryOne(
      confirmDom,
      (n) => n.getAttribute("data-devices-self-warning") === "true",
    );
    assert.ok(selfWarn, "Expected explicit current-device sign-out warning");
    assert.match(textOf(selfWarn), /immediately sign you out|lock Veil/i);

    const ok = await panel.confirmRemoveDevice("dev_laptop");
    assert.equal(ok, true);
    assert.equal(selfRevokedResults.length, 1);
    assert.equal(selfRevokedResults[0].revoked_current_device, true);
    assert.equal(panel.getDevices(), null, "Device list must be purged on self-revoke");
    assert.deepEqual(panel.getAffectedStaleWorkspaceIds(), []);

    const postDom = panel.renderPanel();
    assert.equal(
      queryOne(
        postDom,
        (n) =>
          n.getAttribute("data-devices-action") ===
          "refresh-affected-workspaces",
      ),
      null,
      "Must not leave dangling Refresh Affected Workspaces CTA in a dead session",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t2_devices_panel_zero_affected_workspaces_omits_refresh_cta", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    deviceAffectedWorkspaces: {
      dev_tablet: [],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_tablet");
    const ok = await panel.confirmRemoveDevice("dev_tablet");
    assert.equal(ok, true);

    const dom = panel.renderPanel();
    assert.equal(
      queryOne(
        dom,
        (n) =>
          n.getAttribute("data-devices-action") ===
          "refresh-affected-workspaces",
      ),
      null,
      "Must omit Refresh Affected Workspaces CTA when 0 workspaces are affected",
    );
    const tabletRow = queryOne(
      dom,
      (n) => n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_tablet",
    );
    assert.equal(tabletRow.getAttribute("data-device-status"), "removed");
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t2_devices_panel_cancel_confirmation_makes_zero_ipc_calls", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend();
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const dom1 = panel.renderPanel();
    const removeBtn = queryOne(
      dom1,
      (n) =>
        n.getAttribute("data-devices-action") === "remove" &&
        n.getAttribute("data-device-id") === "dev_tablet",
    );
    removeBtn.dispatch("click");
    assert.equal(panel.isConfirmingRemoval(), true);

    const dom2 = panel.renderPanel();
    const cancelBtn = queryOne(
      dom2,
      (n) => n.getAttribute("data-devices-action") === "cancel-remove",
    );
    assert.ok(cancelBtn);
    cancelBtn.dispatch("click");

    assert.equal(panel.isConfirmingRemoval(), false);
    assert.equal(
      backend.calls.filter((c) => c.cmd === "revoke_account_device").length,
      0,
    );
    const tablet = panel.getDevices().find((d) => d.device_id === "dev_tablet");
    assert.equal(tablet.status, "active");
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t2_devices_panel_load_failure_displays_plain_english_non_secret_error", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend();
  backend.setNextError("list_account_devices", {
    code: "transport_error",
    message:
      "TCP failure /home/alice/.config/veil/keystore.json WKEK at connect (net.js:42)",
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    const errDom = panel.renderPanel();
    const errBox = queryOne(
      errDom,
      (n) => n.getAttribute("data-devices-load-error") === "true",
    );
    assert.ok(errBox, "Expected load error box");
    const errText = textOf(errBox);
    assert.match(errText, /Unable to reach the Veil server/i);
    assert.doesNotMatch(errText, /\/home\/alice|keystore\.json|net\.js/i);
    assertZeroCryptoJargon(errText, "Devices load error");

    // Clicking Try again retries cleanly and loads devices
    const retryBtn = queryOne(
      errBox,
      (n) => n.getAttribute("data-devices-action") === "retry",
    );
    assert.ok(retryBtn);
    retryBtn.dispatch("click");
    await flushMicrotasks(25);

    const recoveredDom = panel.renderPanel();
    assert.ok(textOf(recoveredDom).includes("Work Laptop"));
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t2_devices_panel_teardown_on_session_lock_or_display_block_scrubs_state_and_cancels_jit", async () => {
  const restoreDom = installDomEnv();
  try {
    const jitDeferred = createDeferred();
    const cancelledReasons = [];
    let revokeCalls = 0;

    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_laptop",
        devices: [
          {
            device_id: "dev_tablet",
            label: "Field Tablet",
            algorithm: "x25519",
            is_post_quantum: false,
            status: "active",
            is_current_device: false,
            enrolled_at: "2026-10-15T12:00:00Z",
            revoked_at: null,
          },
        ],
      }),
      revokeAccountDevice: async () => {
        revokeCalls += 1;
        throw new Error("should not be called");
      },
      runWithJitAuth: async (_opts, actionFn) => {
        await jitDeferred.promise;
        return actionFn();
      },
      getSession: () => makeSession(),
      getDeviceId: () => "dev_laptop",
      getExpectedSessionId: () => "sess_story183_001",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
      cancelJitPrompt: (reason) => cancelledReasons.push(reason),
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_tablet");
    const revokePromise = panel.confirmRemoveDevice("dev_tablet");

    panel.teardown("display_protection_blocked");
    assert.deepEqual(cancelledReasons, ["display_protection_blocked"]);
    assert.equal(panel.isConfirmingRemoval(), false);
    assert.equal(panel.getDevices(), null);

    jitDeferred.resolve();
    const ok = await revokePromise;
    assert.equal(ok, false);
    assert.equal(
      revokeCalls,
      0,
      "Late-resolving JIT promise after teardown must make ZERO revoke IPC calls",
    );
  } finally {
    restoreDom();
  }
});

// --- Category 3: Error Formatting, Malformed Inputs & Copy Hygiene Edges (F20) ---

test("t2_error_formatting_malformed_and_code_only_story183_errors_never_stringify_object", () => {
  // Code-only Story #183 errors (no message field) resolve to exact plain-English strings
  assert.equal(
    formatIpcError({ code: "WKEK_EPOCH_STALE" }),
    EXACT_STALE_ERROR_COPY,
  );
  assert.equal(
    formatIpcError({ code: "ROTATION_ROSTER_INCOMPLETE" }),
    EXACT_ROSTER_OR_PQ_BLOCKED_COPY,
  );
  assert.equal(
    formatIpcError({ code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION" }),
    EXACT_ROSTER_OR_PQ_BLOCKED_COPY,
  );
  assert.match(
    formatIpcError({ code: "RECIPIENT_NOT_IN_WORKSPACE" }),
    /not active members of this workspace/i,
  );

  // Malformed error values must NEVER produce "[object Object]" across formatters
  const malformedInputs = [null, undefined, { code: 123 }];
  const formatters = [
    ["formatIpcError", (e) => formatIpcError(e)],
    ["formatFriendlyKeyRefreshError", (e) => formatFriendlyKeyRefreshError(e)],
    ["formatFriendlyDeviceError(list)", (e) => formatFriendlyDeviceError(e, "list")],
    ["formatFriendlyDeviceError(revoke)", (e) => formatFriendlyDeviceError(e, "revoke")],
    ["formatFriendlyShareError", (e) => formatFriendlyShareError(e, "share")],
    ["formatFriendlyMoveError", (e) => formatFriendlyMoveError(e, "file")],
  ];

  for (const input of malformedInputs) {
    assert.equal(parseIpcError(input), null);
    for (const [name, fn] of formatters) {
      const out = fn(input);
      assert.equal(typeof out, "string", `${name} must return a string`);
      assert.ok(out.length > 0, `${name} must return a non-empty string`);
      assert.equal(
        out.includes("[object Object]"),
        false,
        `${name}(${JSON.stringify(input)}) must never stringify to "[object Object]" (got ${JSON.stringify(out)})`,
      );
    }
  }
});

test("t2_error_formatting_never_leaks_paths_stack_traces_or_crypto_jargon", () => {
  const toxicMessage =
    "Error at rotate (/var/lib/veil/keys.json) C:\\Users\\bob\\secret usr_bob dev_legacy WKEK DEK X25519 ML-KEM-768 HKDF AEAD AES-GCM manifest envelope opaque blob";
  const payloads = [
    { code: "WKEK_EPOCH_STALE", status: 409, message: toxicMessage },
    { code: "ROTATION_ROSTER_INCOMPLETE", status: 409, message: toxicMessage },
    {
      code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
      status: 409,
      message: toxicMessage,
    },
    { code: "RECIPIENT_NOT_IN_WORKSPACE", status: 409, message: toxicMessage },
    { code: "DPOP_DEVICE_REVOKED", status: 401, message: toxicMessage },
    { code: "transport_error", message: toxicMessage },
  ];

  for (const payload of payloads) {
    const outputs = [
      ["formatIpcError", formatIpcError(payload)],
      ["formatFriendlyShareError", formatFriendlyShareError(payload, "share")],
      ["formatFriendlyMoveError", formatFriendlyMoveError(payload, "file")],
      ["formatFriendlyKeyRefreshError", formatFriendlyKeyRefreshError(payload)],
      ["formatFriendlyDeviceError", formatFriendlyDeviceError(payload, "revoke")],
    ];
    for (const [name, out] of outputs) {
      assert.doesNotMatch(
        out,
        CORE_CRYPTO_JARGON_RE,
        `${name} leaked core crypto jargon for ${payload.code}: ${out}`,
      );
      assert.doesNotMatch(
        out,
        /\b(manifest|envelope)\b/i,
        `${name} leaked manifest/envelope jargon for ${payload.code}: ${out}`,
      );
      assert.doesNotMatch(
        out,
        PATH_LEAK_RE,
        `${name} leaked filesystem path or stack trace for ${payload.code}: ${out}`,
      );
      assert.doesNotMatch(
        out,
        /usr_bob|dev_legacy/i,
        `${name} leaked opaque IDs for ${payload.code}: ${out}`,
      );
    }
  }
});

test("t2_hub_alert_banner_handles_missing_or_partial_tree_fields_gracefully", () => {
  const base = {
    session: makeSession(),
    status: makeAppStatus(),
    displayProtection: makeDisplayProtection(),
    securityPosture: makeSecurityPosture(),
    syncSnapshot: makeSyncSnapshot(),
    nowMs: FIXED_NOW_MS,
  };

  // Legacy pre-Story-2 fixture omitting all Story #183 fields
  const legacyTree = makeWorkspaceTree();
  delete legacyTree.wk_version;
  delete legacyTree.wkek_stale;
  delete legacyTree.wkek_stale_reason;
  delete legacyTree.wkek_stale_since;
  delete legacyTree.caller_can_rotate_wkek;

  const legacyHealth = evaluateProtectionHealth({
    ...base,
    activeTree: legacyTree,
  });
  assert.equal(
    legacyHealth.alerts.some((a) => a.id === "workspace_keys_stale"),
    false,
    "Omitted wkek_stale must behave identically to false",
  );
  assert.equal(legacyHealth.tone, "healthy");

  // Stale tree with null optional reason/since renders clean copy without "null"/"undefined"
  const partialStale = evaluateProtectionHealth({
    ...base,
    activeTree: makeWorkspaceTree({
      wkek_stale: true,
      wkek_stale_reason: null,
      wkek_stale_since: undefined,
      caller_can_rotate_wkek: true,
    }),
  });
  const banner = partialStale.alerts.find(
    (a) => a.id === "workspace_keys_stale",
  );
  assert.ok(banner);
  assert.equal(banner.message, EXACT_OWNER_STALE_BANNER);
  assert.doesNotMatch(banner.message, /\b(null|undefined)\b/i);
});

test("t2_key_refresh_modal_renders_inline_error_on_409_roster_or_pq_failure_and_allows_retry", async () => {
  const restoreDom = installDomEnv();
  try {
    let attempt = 0;
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: async () => {
        attempt += 1;
        if (attempt === 1) {
          throw {
            code: "ROTATION_ROSTER_INCOMPLETE",
            status: 409,
            message: "Missing device dev_bob_new",
          };
        }
        if (attempt === 2) {
          throw {
            code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
            status: 409,
            message: "x25519 device dev_legacy blocks ML-KEM-768",
          };
        }
        return {
          workspace_id: "ws_exec",
          previous_wk_version: 2,
          new_wk_version: 3,
          wrapped_device_count: 3,
          recipient_user_count: 2,
          all_pq_hybrid: true,
          wkek_stale: false,
        };
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });

    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });

    // Attempt 1: ROTATION_ROSTER_INCOMPLETE
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.isBusy(), false);
    const err1 = queryOne(
      modal.renderModal(),
      (n) => n.getAttribute("data-key-refresh-error") === "true",
    );
    assert.ok(err1);
    assert.equal(textOf(err1), EXACT_ROSTER_OR_PQ_BLOCKED_COPY);

    // Attempt 2: CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION
    assert.equal(await modal.submitRefresh(), false);
    assert.equal(modal.isOpen(), true);
    assert.equal(modal.isBusy(), false);
    const err2 = queryOne(
      modal.renderModal(),
      (n) => n.getAttribute("data-key-refresh-error") === "true",
    );
    assert.ok(err2);
    assert.equal(textOf(err2), EXACT_ROSTER_OR_PQ_BLOCKED_COPY);

    // Attempt 3: Retry succeeds cleanly
    assert.equal(await modal.submitRefresh(), true);
    assert.equal(modal.isOpen(), false);
    assert.equal(attempt, 3);
  } finally {
    restoreDom();
  }
});

test("t2_key_refresh_modal_and_devices_panel_guard_double_submit_while_busy", async () => {
  const restoreDom = installDomEnv();
  try {
    // 1. Key Refresh Modal single-flight guard
    const rotateDeferred = createDeferred();
    let rotateCalls = 0;
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: () => {
        rotateCalls += 1;
        return rotateDeferred.promise;
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => "dev_laptop",
      onStateChanged: () => {},
      onToast: () => {},
    });
    modal.open({
      workspaceId: "ws_exec",
      workspaceDisplayName: "Executive Vault",
    });
    const p1 = modal.submitRefresh();
    const busyModalDom = modal.renderModal();
    const confirmRefreshBtn = queryOne(
      busyModalDom,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    );
    assert.equal(confirmRefreshBtn.disabled, true);
    const p2 = modal.submitRefresh();
    assert.equal(await p2, false);
    assert.equal(rotateCalls, 1);
    rotateDeferred.resolve({
      workspace_id: "ws_exec",
      previous_wk_version: 1,
      new_wk_version: 2,
      wrapped_device_count: 1,
      recipient_user_count: 1,
      all_pq_hybrid: true,
      wkek_stale: false,
    });
    assert.equal(await p1, true);

    // 2. Devices Settings Panel single-flight guard
    const revokeDeferred = createDeferred();
    let revokeCalls = 0;
    const panel = new DevicesSettingsPanelController({
      listAccountDevices: async () => ({
        current_device_id: "dev_laptop",
        devices: [
          {
            device_id: "dev_tablet",
            label: "Field Tablet",
            algorithm: "x25519",
            is_post_quantum: false,
            status: "active",
            is_current_device: false,
            enrolled_at: "2026-10-15T12:00:00Z",
            revoked_at: null,
          },
        ],
      }),
      revokeAccountDevice: () => {
        revokeCalls += 1;
        return revokeDeferred.promise;
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getSession: () => makeSession(),
      getDeviceId: () => "dev_laptop",
      getExpectedSessionId: () => "sess_story183_001",
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: () => {},
    });

    await panel.activate();
    panel.requestRemoveConfirmation("dev_tablet");
    const r1 = panel.confirmRemoveDevice("dev_tablet");
    const busyPanelDom = panel.renderPanel();
    const confirmRevokeBtn = queryOne(
      busyPanelDom,
      (n) => n.getAttribute("data-devices-action") === "confirm-remove",
    );
    assert.equal(confirmRevokeBtn.disabled, true);
    const r2 = panel.confirmRemoveDevice("dev_tablet");
    assert.equal(await r2, false);
    assert.equal(revokeCalls, 1);

    revokeDeferred.resolve({
      device_id: "dev_tablet",
      status: "revoked",
      revoked_at: "2026-12-13T17:10:00Z",
      revoked_envelopes: 0,
      affected_stale_workspace_ids: [],
      revoked_current_device: false,
    });
    assert.equal(await r1, true);
  } finally {
    restoreDom();
  }
});

// --- Category 4: Static CSP, CSS Token, Copy Jargon & Frozen-File Audits ---

function stripJsComments(src) {
  return src
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}

test("t2_audit_all_ui_ts_files_strict_csp_zero_innerhtml_zero_inline_style_zero_storage", () => {
  const tsFiles = fs.readdirSync(UI_SRC_DIR).filter((f) => f.endsWith(".ts"));
  assert.ok(tsFiles.length > 0);

  for (const file of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const codeOnly = stripJsComments(raw);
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
    assert.doesNotMatch(
      codeOnly,
      /not yet enabled|coming soon/i,
      `${file} must not contain legacy stubs`,
    );
    assert.doesNotMatch(
      raw,
      /Veil Office Suite/i,
      `${file} must use "Veil" branding consistently`,
    );
  }

  const indexHtml = fs.readFileSync(path.join(UI_ROOT, "index.html"), "utf8");
  assert.doesNotMatch(
    indexHtml,
    /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB)\b|\bstyle\s*=\s*["']|<style\b/i,
    "index.html must contain zero inline styles or WebView storage calls",
  );
  assert.doesNotMatch(indexHtml, /Veil Office Suite/i);
  assert.match(indexHtml, /<title>Veil<\/title>/);
});

test("t2_audit_story183_ts_modules_no_css_import_no_password_input_no_prompt_no_fetch", () => {
  const nodeTestableFiles = [
    "workspaceKeyRefreshModal.ts",
    "devicesSettingsPanel.ts",
    "workspaceHubModel.ts",
    "moveModal.ts",
    "workspaceBrowser.ts",
  ];
  for (const file of nodeTestableFiles) {
    const codeOnly = stripJsComments(
      fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"),
    );
    assert.doesNotMatch(
      codeOnly,
      /import\s+["'][^"']+\.css["']/,
      `${file} must not import .css directly (breaks Node 22 strip-types tests)`,
    );
  }

  for (const file of [
    "workspaceKeyRefreshModal.ts",
    "devicesSettingsPanel.ts",
  ]) {
    const codeOnly = stripJsComments(
      fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"),
    );
    assert.doesNotMatch(
      codeOnly,
      /type\s*=\s*["']password["']/,
      `${file} must never render inline password inputs (use JitAuthCoordinator)`,
    );
    assert.doesNotMatch(
      codeOnly,
      /\b(eval|Function)\s*\(|window\.prompt\s*\(|\bfetch\s*\(/,
      `${file} must never call eval/Function/window.prompt/fetch`,
    );
  }
});

test("t2_audit_story183_css_semantic_tokens_only_and_media_print_suppression", () => {
  const cssFiles = [
    "workspaceKeyRefreshModal.css",
    "devicesSettingsPanel.css",
    "moveModal.css",
    "workspaceBrowser.css",
  ];
  for (const file of cssFiles) {
    const css = fs
      .readFileSync(path.join(UI_SRC_DIR, file), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "");
    assert.doesNotMatch(
      css,
      /#[0-9a-fA-F]{3,8}\b|rgba?\(/,
      `${file} must use semantic CSS tokens only (zero bare hex or rgb/rgba)`,
    );
  }

  const refreshCss = fs
    .readFileSync(path.join(UI_SRC_DIR, "workspaceKeyRefreshModal.css"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  assert.match(
    refreshCss,
    /@media\s+print[\s\S]*display:\s*none\s*!important/,
    "workspaceKeyRefreshModal.css must suppress modal under @media print",
  );
});

test("t2_audit_zero_crypto_jargon_across_story183_modules_and_main_wiring", () => {
  const auditedFiles = [
    "workspaceKeyRefreshModal.ts",
    "devicesSettingsPanel.ts",
    "workspaceHubModel.ts",
    "workspaceBrowser.ts",
    "jitAuth.ts",
    "moveModal.ts",
    "shareModal.ts",
    "main.ts",
  ];
  for (const file of auditedFiles) {
    const codeOnly = stripJsComments(
      fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8"),
    );
    assert.doesNotMatch(
      codeOnly,
      CORE_CRYPTO_JARGON_RE,
      `${file} must not contain raw crypto jargon`,
    );
  }

  // Verify main.ts wires Story #183 CSS, controllers, alert action, Settings tab, and teardown hooks
  const mainSrc = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  for (const requiredToken of [
    'import "./workspaceKeyRefreshModal.css";',
    'import "./devicesSettingsPanel.css";',
    "WorkspaceKeyRefreshModalController",
    "DevicesSettingsPanelController",
    "refresh_workspace_keys",
    "devicesSettingsPanel.activate()",
    "devicesSettingsPanel.renderPanel()",
    'keyRefreshModal.close("lock_session")',
    'keyRefreshModal.close("logout")',
    'keyRefreshModal.close("display_protection_blocked")',
    'keyRefreshModal.close("window_close")',
    'devicesSettingsPanel.teardown("lock_session")',
    'devicesSettingsPanel.teardown("logout")',
    'devicesSettingsPanel.teardown("display_protection_blocked")',
    'devicesSettingsPanel.teardown("window_close")',
  ]) {
    assert.ok(
      mainSrc.includes(requiredToken),
      `main.ts missing expected Story #183 wiring: ${requiredToken}`,
    );
  }
});

test("t2_audit_frozen_security_and_policy_files_intact", () => {
  const expectedCsp =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'";

  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  assert.equal(tauriConf.app.security.csp, expectedCsp);
  assert.equal(tauriConf.app.withGlobalTauri, false);
  assert.equal(tauriConf.app.security.freezePrototype, true);

  const capability = JSON.parse(
    fs.readFileSync(
      path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"),
      "utf8",
    ),
  );
  assert.deepEqual(capability.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);

  const securityRs = fs.readFileSync(
    path.join(DESKTOP_ROOT, "src", "security.rs"),
    "utf8",
  );
  assert.ok(securityRs.includes("ALLOWED_CAPABILITY_PERMISSIONS"));
  assert.ok(securityRs.includes("'unsafe-eval'"));
  assert.ok(securityRs.includes("'unsafe-inline'"));

  for (const relPath of [
    "scripts/audit-unsafe.sh",
    "deny.toml",
    ".cargo/audit.toml",
  ]) {
    const abs = path.join(REPO_ROOT, relPath);
    assert.ok(fs.existsSync(abs), `Frozen policy file must exist: ${relPath}`);
    assert.ok(
      fs.readFileSync(abs, "utf8").trim().length > 0,
      `Frozen policy file must be non-empty: ${relPath}`,
    );
  }

  const storageCargo = fs.readFileSync(
    path.join(REPO_ROOT, "crates", "veil-storage", "Cargo.toml"),
    "utf8",
  );
  assert.doesNotMatch(
    storageCargo,
    /^\s*veil-crypto\s*=/m,
    "crates/veil-storage/Cargo.toml must have zero dependency on veil-crypto",
  );
});

// ============================================================================
// TIER 3 — CROSS-FEATURE COMBINATIONS (4 Multi-Component Integration Tests)
// ============================================================================

test("t3_devices_revoke_to_refresh_affected_workspaces_to_banner_clear_and_upload_resume", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      vault_unlocked: true,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 1,
        wkek_stale: false,
        caller_can_rotate_wkek: true,
        access_mode: "editable",
      },
    ],
    deviceAffectedWorkspaces: {
      dev_tablet: ["ws_finance"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const staleErrorNotices = [];
    const banners = [];
    let browserBusy = false;

    const browser = new WorkspaceBrowserController({
      getSession: () => backend.session,
      isBusy: () => browserBusy,
      runAction: async (fn) => {
        browserBusy = true;
        try {
          await fn();
        } catch (err) {
          banners.push(formatIpcError(err));
          if (isWorkspaceKeysStaleError(err)) {
            staleErrorNotices.push(browser.getActiveWorkspaceId());
          }
        } finally {
          browserBusy = false;
        }
      },
      setBanner: (_n, err) => {
        if (err) banners.push(err);
      },
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      onWorkspaceKeysStaleError: (wsId) => staleErrorNotices.push(wsId),
      requestRender: () => {},
    });

    await browser.openWorkspaceById("ws_finance", "dev_laptop");
    assert.equal(browser.getActiveTree()?.wkek_stale, false);
    // Lock RAM vault before Settings -> Devices revocation so real JitAuthCoordinator runs both prompts
    backend.session = {
      ...backend.session,
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    };

    let keyRefreshModal;
    const devicesPanel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) =>
        backend.workspaces.get(id)?.display_name ?? id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onDeviceRevoked: async () => {
        await browser.refreshWorkspaceTreeAfterKeyRefresh("ws_finance");
      },
      onRefreshAffectedWorkspaces: (_ids, focusId) => {
        const wsId = focusId ?? "ws_finance";
        keyRefreshModal.open({
          workspaceId: wsId,
          workspaceDisplayName:
            backend.workspaces.get(wsId)?.display_name ?? wsId,
          activeMemberCount: 3,
        });
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      isStepUpValid: () => jit.isStepUpValid(),
      onStateChanged: () => {},
      onToast: () => {},
      onRefreshCompleted: async (res) => {
        devicesPanel.markWorkspaceKeysRefreshed(res.workspace_id);
        await browser.refreshWorkspaceTreeAfterKeyRefresh(res.workspace_id);
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    // 1. Owner opens Settings -> Devices and revokes Field Tablet via real JitAuthCoordinator
    await devicesPanel.activate();
    devicesPanel.requestRemoveConfirmation("dev_tablet");
    const revokeDone = devicesPanel.confirmRemoveDevice("dev_tablet");
    await driveRealJitPrompts(jit, {
      passphrase: "alice-vault-passphrase",
      totpCode: "112233",
    });
    assert.equal(await revokeDone, true);

    // 2. Active workspace is now stale -> HubAlertBanner shows warning + CTA
    const staleTree = browser.getActiveTree();
    assert.equal(staleTree?.wkek_stale, true);
    const staleHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: staleTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: staleTree,
    });
    const staleAlert = staleHealth.alerts.find(
      (a) => a.id === "workspace_keys_stale",
    );
    assert.ok(staleAlert);
    assert.equal(staleAlert.actionLabel, "Refresh Workspace Keys");

    // 3. Attempted upload fails closed with 409 WKEK_EPOCH_STALE
    await browser.handleUploadFiles();
    assert.ok(
      banners.includes(EXACT_STALE_ERROR_COPY),
      "Stale upload must display plain-English WKEK_EPOCH_STALE copy",
    );

    // 4. Owner clicks "Refresh Affected Workspaces" -> opens guided modal -> completes rotation
    const devicesDom = devicesPanel.renderPanel();
    const refreshAffectedBtn = queryOne(
      devicesDom,
      (n) =>
        n.getAttribute("data-devices-action") === "refresh-affected-workspaces",
    );
    assert.ok(refreshAffectedBtn);
    refreshAffectedBtn.dispatch("click");
    assert.equal(keyRefreshModal.isOpen(), true);
    assert.equal(keyRefreshModal.getActiveWorkspaceId(), "ws_finance");

    const rotated = await keyRefreshModal.submitRefresh();
    assert.equal(rotated, true);
    assert.equal(keyRefreshModal.isOpen(), false);

    // 5. Banner clears and subsequent upload succeeds!
    const freshTree = browser.getActiveTree();
    assert.equal(freshTree?.wkek_stale, false);
    assert.equal(freshTree?.wk_version, 2);
    const freshHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: freshTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: freshTree,
    });
    assert.equal(
      freshHealth.alerts.some((a) => a.id === "workspace_keys_stale"),
      false,
    );
    assert.equal(freshHealth.tone, "healthy");

    const uploadsBefore = backend.calls.filter(
      (c) => c.cmd === "upload_workspace_files",
    ).length;
    await browser.handleUploadFiles();
    const uploadsAfter = backend.calls.filter(
      (c) => c.cmd === "upload_workspace_files",
    ).length;
    assert.equal(uploadsAfter, uploadsBefore + 1);
    assert.ok(
      backend.workspaces
        .get("ws_finance")
        .files.some((f) => f.name.startsWith("BoardMemo_")),
      "Upload must succeed cleanly after key refresh",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t3_stale_error_during_share_upload_save_triggers_inline_cta_recovery_and_retry", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    workspaces: [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 2,
        wkek_stale: true,
        wkek_stale_reason: "MEMBER_ROLE_REVOKED",
        caller_can_rotate_wkek: true,
        access_mode: "editable",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      onStateChanged: () => {},
      onToast: () => {},
    });

    // 1. Share modal hits 409 WKEK_EPOCH_STALE and surfaces inline Refresh Workspace Keys CTA
    const shareModal = new ShareModalController({
      listDocumentAccess: (req) =>
        backend.invoke("list_document_access", { request: req }),
      shareDocumentWithUser: (req) => shareDocumentWithUser(req),
      revokeDocumentAccess: async () => {
        throw new Error("unused");
      },
      runWithJitAuth: async (_opts, fn) => fn(),
      getDeviceId: () => backend.session.active_device_id,
      getCurrentUserId: () => backend.session.user_id,
      onStateChanged: () => {},
      onToast: () => {},
      canRotateWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: (wsId) => {
        keyRefreshModal.open({
          workspaceId: wsId,
          workspaceDisplayName: "Finance Vault",
        });
      },
    });

    await shareModal.open({
      workspaceId: "ws_finance",
      resourceId: "res_plan_ws_finance",
      filename: "Q4_Plan.md",
    });
    const shareDom1 = shareModal.renderModal();
    const recipientInput = queryOne(
      shareDom1,
      (n) => n.tagName === "INPUT" && n.getAttribute("data-share-input") === "recipient",
    );
    const shareForm = queryOne(
      shareDom1,
      (n) => n.getAttribute("data-share-form") === "true",
    );
    assert.ok(recipientInput && shareForm);
    recipientInput.value = "usr_bob";
    recipientInput.dispatch("input");
    shareForm.dispatch("submit");
    await flushMicrotasks(25);

    const shareDomErr = shareModal.renderModal();
    const shareRefreshCta = queryOne(
      shareDomErr,
      (n) => n.getAttribute("data-share-action") === "refresh-workspace-keys",
    );
    assert.ok(shareRefreshCta, "Share modal must render inline Refresh CTA");
    assert.ok(textOf(shareDomErr).includes(EXACT_STALE_ERROR_COPY));

    // Also verify EditorSaveControlsController hits stale error and exposes inline CTA
    const saveCtrl = new EditorSaveControlsController();
    let saveCtaOpened = false;
    const saveCallbacks = {
      expectedSessionId: backend.session.session_id,
      onRender: () => {},
      canRefreshWorkspaceKeys: () => true,
      onRefreshWorkspaceKeys: () => {
        saveCtaOpened = true;
      },
      ipc: {
        editorIoSaveDocument: (req) =>
          backend.invoke("editor_io_save_document", { request: req }),
        editorIoCloseDocument: async () => {
          throw new Error("unused");
        },
      },
    };
    assert.equal(
      await saveCtrl.executeSave("doc_sess_q4", undefined, false, saveCallbacks),
      null,
    );
    const saveBarErr = saveCtrl.renderBar(
      makeEditorBuffer({ workspace_id: "ws_finance" }),
      false,
      saveCallbacks,
    );
    const saveCtaBtn = queryOne(
      saveBarErr,
      (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys",
    );
    assert.ok(saveCtaBtn);
    saveCtaBtn.dispatch("click");
    assert.equal(saveCtaOpened, true);

    // 2. Clicking Share modal inline CTA opens guided Refresh Workspace Keys modal -> rotates
    shareRefreshCta.dispatch("click");
    assert.equal(shareModal.isOpen(), false);
    assert.equal(keyRefreshModal.isOpen(), true);
    assert.equal(await keyRefreshModal.submitRefresh(), true);
    assert.equal(backend.workspaces.get("ws_finance").wkek_stale, false);

    // 3. Retrying both share and save now succeeds cleanly!
    const retrySave = await saveCtrl.executeSave(
      "doc_sess_q4",
      undefined,
      false,
      saveCallbacks,
    );
    assert.ok(retrySave, "Retried editor save must succeed after rotation");
    assert.equal(retrySave.document_version, 2);

    const retryShare = await shareDocumentWithUser({
      workspace_id: "ws_finance",
      resource_id: "res_plan_ws_finance",
      recipient_user_id: "usr_bob",
      role: "editor",
    });
    assert.equal(retryShare.recipient_user_id, "usr_bob");
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t3_mid_rotation_display_protection_block_or_workspace_switch_tears_down_modal_and_scrubs_jit_dom", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 2,
        wkek_stale: true,
        caller_can_rotate_wkek: true,
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const modal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (reason) => jit.cancelActivePrompt(reason),
    });

    // Pass 1: Display-protection block mid-vault-passphrase prompt scrubs passphrase <input>
    modal.open({
      workspaceId: "ws_finance",
      workspaceDisplayName: "Finance Vault",
    });
    const p1 = modal.submitRefresh();
    await flushMicrotasks(15);
    assert.equal(jit.getActivePromptKind(), "vault");
    const vaultModalDom = jit.renderActiveModal();
    const passInput = queryOne(
      vaultModalDom,
      (n) => n.tagName === "INPUT" && n.type === "password",
    );
    assert.ok(passInput);
    passInput.value = "top-secret-unsaved-passphrase";

    modal.close("display_protection_blocked");
    assert.equal(
      passInput.value,
      "",
      "Passphrase <input> MUST be scrubbed synchronously on display-protection teardown",
    );
    assert.equal(jit.isPromptOpen(), false);
    assert.equal(modal.isOpen(), false);
    assert.equal(await p1, false);
    assert.equal(
      backend.calls.filter((c) => c.cmd === "rotate_workspace_wkek").length,
      0,
    );

    // Pass 2: Workspace switch mid-6-digit OTP prompt scrubs ALL 6 OTP <input> boxes
    backend.session = { ...backend.session, vault_unlocked: true, step_up_valid: false };
    modal.open({
      workspaceId: "ws_finance",
      workspaceDisplayName: "Finance Vault",
    });
    const p2 = modal.submitRefresh();
    await flushMicrotasks(15);
    assert.equal(jit.getActivePromptKind(), "totp");
    const otpModalDom = jit.renderActiveModal();
    const otpInputs = queryAll(
      otpModalDom,
      (n) =>
        n.tagName === "INPUT" &&
        n.getAttribute("data-otp-digit-index") !== null,
    );
    assert.equal(otpInputs.length, 6);
    // Enter partial 4 digits
    for (let i = 0; i < 4; i += 1) {
      otpInputs[i].value = String(i + 1);
      otpInputs[i].dispatch("input");
    }
    assert.equal(otpInputs[0].value, "1");
    assert.equal(otpInputs[3].value, "4");

    modal.close("workspace_switch");
    for (let i = 0; i < 6; i += 1) {
      assert.equal(
        otpInputs[i].value,
        "",
        `OTP digit box #${i} MUST be scrubbed synchronously on workspace_switch teardown`,
      );
    }
    assert.equal(jit.isPromptOpen(), false);
    assert.equal(modal.isOpen(), false);
    assert.equal(await p2, false);
    assert.equal(
      backend.calls.filter((c) => c.cmd === "rotate_workspace_wkek").length,
      0,
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t3_settings_devices_self_revoke_tears_down_open_modals_and_locks_workspace_hub", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      vault_unlocked: true,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_finance",
        display_name: "Finance Vault",
        wk_version: 2,
        wkek_stale: false,
        caller_can_rotate_wkek: true,
      },
    ],
    deviceAffectedWorkspaces: {
      dev_laptop: ["ws_finance"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const browser = new WorkspaceBrowserController({
      getSession: () => backend.session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    await browser.openWorkspaceById("ws_finance", "dev_laptop");
    assert.ok(browser.getActiveTree(), "Workspace should be open before self-revoke");
    backend.session = {
      ...backend.session,
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    };

    const keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => backend.session.active_device_id,
      onStateChanged: () => {},
      onToast: () => {},
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });
    keyRefreshModal.open({
      workspaceId: "ws_finance",
      workspaceDisplayName: "Finance Vault",
    });

    let settingsClosed = false;
    const devicesPanel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) => id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {
        settingsClosed = true;
        keyRefreshModal.close("self_device_revoked");
        jit.cancelActivePrompt("self_device_revoked");
        browser.purgeUiState(true);
      },
      onRefreshAffectedWorkspaces: () => {},
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    await devicesPanel.activate();
    devicesPanel.requestRemoveConfirmation("dev_laptop");
    const revokePromise = devicesPanel.confirmRemoveDevice("dev_laptop");
    await driveRealJitPrompts(jit, {
      passphrase: "alice-vault-passphrase",
      totpCode: "778899",
    });
    assert.equal(await revokePromise, true);

    assert.equal(settingsClosed, true);
    assert.equal(backend.session.status, "locked");
    assert.equal(keyRefreshModal.isOpen(), false);
    assert.equal(jit.isPromptOpen(), false);
    assert.equal(browser.getActiveTree(), null);
    assert.equal(devicesPanel.getDevices(), null);
    const hubDom = browser.renderHubWorkspace();
    assert.equal(
      textOf(hubDom).includes("AuditReport.pdf"),
      false,
      "Zero stale workspace files may remain rendered after self-revoke",
    );
  } finally {
    restoreTauri();
    restoreDom();
  }
});

// ============================================================================
// TIER 4 — REAL-WORLD MULTI-ACTOR UI SCENARIOS (3 End-to-End Journeys)
// ============================================================================

test("t4_journey_owner_revokes_lost_tablet_and_refreshes_workspace_keys", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      username: "alice@veil.test",
      vault_unlocked: true,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_boardroom",
        display_name: "Board Room",
        wk_version: 3,
        wkek_stale: false,
        caller_can_rotate_wkek: true,
        access_mode: "editable",
        recipient_user_count: 4,
      },
    ],
    devices: [
      {
        device_id: "dev_laptop",
        label: "Work Laptop",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "active",
        is_current_device: true,
        enrolled_at: "2026-09-01T10:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_tablet",
        label: "Field Tablet",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "active",
        is_current_device: false,
        enrolled_at: "2026-10-01T10:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_retired_phone",
        label: "Retired Phone",
        algorithm: "x25519",
        is_post_quantum: false,
        status: "revoked",
        is_current_device: false,
        enrolled_at: "2026-05-01T10:00:00Z",
        revoked_at: "2026-08-01T10:00:00Z",
      },
    ],
    deviceAffectedWorkspaces: {
      dev_tablet: ["ws_boardroom"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const allToasts = [];
    const { jit } = createRealJitCoordinator(backend, {
      onToast: (msg, tone) => allToasts.push({ msg, tone }),
    });

    const browser = new WorkspaceBrowserController({
      getSession: () => backend.session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      showToast: (msg, tone) => allToasts.push({ msg, tone }),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    await browser.openWorkspaceById("ws_boardroom", "dev_laptop");
    backend.session = {
      ...backend.session,
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    };

    let settingsOpen = true;
    let keyRefreshModal;
    const devicesPanel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) =>
        backend.workspaces.get(id)?.display_name ?? id,
      onStateChanged: () => {},
      onToast: (msg, tone) => allToasts.push({ msg, tone }),
      onSelfDeviceRevoked: () => {},
      onDeviceRevoked: async () => {
        await browser.refreshWorkspaceTreeAfterKeyRefresh("ws_boardroom");
      },
      onRefreshAffectedWorkspaces: (_ids, focusId) => {
        settingsOpen = false;
        const wsId = focusId ?? "ws_boardroom";
        keyRefreshModal.open({
          workspaceId: wsId,
          workspaceDisplayName:
            backend.workspaces.get(wsId)?.display_name ?? wsId,
          activeMemberCount: 4,
        });
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      isStepUpValid: () => jit.isStepUpValid(),
      onStateChanged: () => {},
      onToast: (msg, tone) => allToasts.push({ msg, tone }),
      onRefreshCompleted: async (res) => {
        devicesPanel.markWorkspaceKeysRefreshed(res.workspace_id);
        await browser.refreshWorkspaceTreeAfterKeyRefresh(res.workspace_id);
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    // 1. Alice inspects her enrolled devices in Settings -> Devices
    await devicesPanel.activate();
    const devicesDom = devicesPanel.renderPanel();
    const devicesText = textOf(devicesDom);
    assert.ok(devicesText.includes("Work Laptop"));
    assert.ok(devicesText.includes("Field Tablet"));
    assert.ok(devicesText.includes("Retired Phone"));
    assertZeroCryptoJargon(devicesText, "Alice Devices screen");

    // 2. Clicks Remove Device on Field Tablet -> confirms -> completes JIT unlock + TOTP
    const removeTabletBtn = queryOne(
      devicesDom,
      (n) =>
        n.getAttribute("data-devices-action") === "remove" &&
        n.getAttribute("data-device-id") === "dev_tablet",
    );
    removeTabletBtn.dispatch("click");
    const confirmDom = devicesPanel.renderPanel();
    assertZeroCryptoJargon(textOf(confirmDom), "Alice confirm warning");
    const confirmBtn = queryOne(
      confirmDom,
      (n) => n.getAttribute("data-devices-action") === "confirm-remove",
    );
    confirmBtn.dispatch("click");
    await driveRealJitPrompts(jit, {
      passphrase: "alice-travel-passphrase",
      totpCode: "314159",
    });
    await flushMicrotasks(30);

    // 3. Sees Refresh Affected Workspaces CTA -> clicks -> opens guided modal for Board Room
    const postRevokeDom = devicesPanel.renderPanel();
    const ctaBtn = queryOne(
      postRevokeDom,
      (n) =>
        n.getAttribute("data-devices-action") === "refresh-affected-workspaces",
    );
    assert.ok(ctaBtn);
    ctaBtn.dispatch("click");
    assert.equal(settingsOpen, false);
    assert.equal(keyRefreshModal.isOpen(), true);

    // 4. Inspects pre-flight summary (reusing active 5-min step-up & unlocked RAM vault!)
    const modalDom = keyRefreshModal.renderModal();
    const modalText = textOf(modalDom);
    assert.ok(modalText.includes("Board Room"));
    assert.ok(modalText.includes("4 active team members"));
    assert.ok(modalText.includes("Post-Quantum Protected"));
    assert.ok(modalText.includes("Verified recently"));
    assertZeroCryptoJargon(modalText, "Alice key refresh modal");

    const unlockCallsBeforeRotate = backend.calls.filter(
      (c) => c.cmd === "unlock_vault",
    ).length;
    const totpCallsBeforeRotate = backend.calls.filter(
      (c) => c.cmd === "verify_totp",
    ).length;

    // 5. Confirms key refresh -> ZERO extra passphrase or TOTP prompt needed!
    const confirmRotateBtn = queryOne(
      modalDom,
      (n) => n.getAttribute("data-key-refresh-action") === "confirm",
    );
    confirmRotateBtn.dispatch("click");
    await flushMicrotasks(30);

    assert.equal(
      backend.calls.filter((c) => c.cmd === "unlock_vault").length,
      unlockCallsBeforeRotate,
      "Must reuse unlocked RAM vault with zero extra passphrase prompt",
    );
    assert.equal(
      backend.calls.filter((c) => c.cmd === "verify_totp").length,
      totpCallsBeforeRotate,
      "Must reuse active 5-min step-up window with zero extra TOTP prompt",
    );

    // 6. wk_version advanced 3 -> 4, stale banner cleared, upload succeeds, zero jargon anywhere
    const refreshedTree = browser.getActiveTree();
    assert.equal(refreshedTree?.wk_version, 4);
    assert.equal(refreshedTree?.wkek_stale, false);
    const health = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: refreshedTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: refreshedTree,
    });
    assert.equal(health.tone, "healthy");
    assert.equal(health.alerts.length, 0);

    await browser.handleUploadFiles();
    assert.ok(
      backend.workspaces
        .get("ws_boardroom")
        .files.some((f) => f.name.startsWith("BoardMemo_")),
    );
    for (const toast of allToasts) {
      assertZeroCryptoJargon(toast.msg, "Owner workflow toast");
    }
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t4_journey_editor_blocked_on_upload_sees_calm_guidance_while_continuing_to_view_files", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      user_id: "usr_bob",
      username: "bob@veil.test",
      role: "editor",
    },
    workspaces: [
      {
        workspace_id: "ws_boardroom",
        display_name: "Board Room",
        wk_version: 3,
        wkek_stale: true,
        wkek_stale_reason: "MEMBER_ROLE_REVOKED",
        caller_can_rotate_wkek: false,
        access_mode: "editable",
      },
    ],
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const openedDocs = [];
    const uploadErrors = [];
    const browser = new WorkspaceBrowserController({
      getSession: () => backend.session,
      isBusy: () => false,
      runAction: async (fn) => {
        try {
          await fn();
        } catch (err) {
          uploadErrors.push(formatIpcError(err));
        }
      },
      setBanner: (_n, err) => {
        if (err) uploadErrors.push(err);
      },
      refreshSnapshot: async () => {},
      onOpenDocument: async (wsId, resId) => {
        openedDocs.push({ wsId, resId });
        return true;
      },
      onCloseDocument: async () => {},
      requestRender: () => {},
    });

    // 1. Bob opens Board Room (stale, caller_can_rotate_wkek: false)
    await browser.openWorkspaceById("ws_boardroom", "dev_laptop");
    const staleTree = browser.getActiveTree();
    assert.equal(staleTree?.wkek_stale, true);
    assert.equal(staleTree?.caller_can_rotate_wkek, false);

    // 2. Calm warning banner WITHOUT Refresh Workspace Keys CTA
    const staleHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: staleTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: staleTree,
    });
    const staleBanner = staleHealth.alerts.find(
      (a) => a.id === "workspace_keys_stale",
    );
    assert.ok(staleBanner);
    assert.equal(staleBanner.message, EXACT_EDITOR_STALE_BANNER);
    assert.equal(staleBanner.actionLabel, undefined);
    assert.equal(staleBanner.actionKind, undefined);

    // 3. Bob can still browse & view existing files cleanly
    const hubDom = browser.renderHubWorkspace();
    const hubText = textOf(hubDom);
    assert.ok(hubText.includes("AuditReport.pdf"));
    assert.ok(hubText.includes("Q4_Plan.md"));

    // 4. Bob's upload and editor save fail with 409 WKEK_EPOCH_STALE — no unauthorized admin CTA
    await browser.handleUploadFiles();
    assert.ok(uploadErrors.includes(EXACT_STALE_ERROR_COPY));

    const saveCtrl = new EditorSaveControlsController();
    const saveCallbacks = {
      expectedSessionId: backend.session.session_id,
      onRender: () => {},
      canRefreshWorkspaceKeys: () =>
        browser.getActiveTree()?.caller_can_rotate_wkek === true,
      onRefreshWorkspaceKeys: () => {
        throw new Error("Editor must never receive Refresh Workspace Keys CTA");
      },
      ipc: {
        editorIoSaveDocument: (req) =>
          backend.invoke("editor_io_save_document", { request: req }),
        editorIoCloseDocument: async () => {
          throw new Error("unused");
        },
      },
    };
    assert.equal(
      await saveCtrl.executeSave("doc_sess_q4", undefined, false, saveCallbacks),
      null,
    );
    const saveBar = saveCtrl.renderBar(
      makeEditorBuffer({ workspace_id: "ws_boardroom" }),
      false,
      saveCallbacks,
    );
    assert.ok(textOf(saveBar).includes(EXACT_STALE_ERROR_COPY));
    assert.equal(
      queryOne(
        saveBar,
        (n) => n.getAttribute("data-editor-action") === "refresh-workspace-keys",
      ),
      null,
    );

    // 5. Owner completes rotation externally -> Bob refreshes tree -> banner clears & save succeeds
    const ws = backend.workspaces.get("ws_boardroom");
    ws.wk_version = 4;
    ws.wkek_stale = false;
    ws.wkek_stale_reason = null;
    await browser.refreshWorkspaceTreeAfterKeyRefresh("ws_boardroom");

    const activeTree = browser.getActiveTree();
    assert.equal(activeTree?.wkek_stale, false);
    const activeHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: activeTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree,
    });
    assert.equal(activeHealth.tone, "healthy");
    assert.equal(activeHealth.alerts.length, 0);

    const saved = await saveCtrl.executeSave(
      "doc_sess_q4",
      undefined,
      false,
      saveCallbacks,
    );
    assert.ok(saved, "Bob's save must succeed once Owner finishes key refresh");
    assert.equal(saved.document_version, 2);
  } finally {
    restoreTauri();
    restoreDom();
  }
});

test("t4_journey_admin_resolves_legacy_device_pq_blocker_via_settings_devices_then_rotates", async () => {
  const restoreDom = installDomEnv();
  const backend = new StatefulStory183Backend({
    session: {
      user_id: "usr_carol",
      username: "carol@veil.test",
      role: "admin",
      vault_unlocked: true,
      step_up_valid: false,
      step_up_expires_at: undefined,
    },
    workspaces: [
      {
        workspace_id: "ws_legal",
        display_name: "Legal Vault",
        wk_version: 2,
        wkek_stale: true,
        wkek_stale_reason: "DEVICE_REVOKED",
        caller_can_rotate_wkek: true,
        access_mode: "editable",
        strict_pq_required: true,
        recipient_user_count: 3,
      },
    ],
    devices: [
      {
        device_id: "dev_laptop",
        label: "Admin MacBook",
        algorithm: "x25519-mlkem768",
        is_post_quantum: true,
        status: "active",
        is_current_device: true,
        enrolled_at: "2026-10-01T10:00:00Z",
        revoked_at: null,
      },
      {
        device_id: "dev_legacy",
        label: "Old Desktop",
        algorithm: "x25519",
        is_post_quantum: false,
        status: "active",
        is_current_device: false,
        enrolled_at: "2025-06-01T10:00:00Z",
        revoked_at: null,
      },
    ],
    deviceAffectedWorkspaces: {
      dev_legacy: ["ws_legal"],
    },
  });
  const restoreTauri = installMockTauri(backend);
  try {
    const { jit } = createRealJitCoordinator(backend);
    const browser = new WorkspaceBrowserController({
      getSession: () => backend.session,
      isBusy: () => false,
      runAction: async (fn) => fn(),
      setBanner: () => {},
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      refreshSnapshot: async () => {},
      onOpenDocument: async () => true,
      onCloseDocument: async () => {},
      requestRender: () => {},
    });
    await browser.openWorkspaceById("ws_legal", "dev_laptop");
    backend.session = {
      ...backend.session,
      vault_unlocked: false,
      step_up_valid: false,
      step_up_expires_at: undefined,
    };

    // 1. Carol sees workspace_keys_stale banner in Legal Vault & clicks Refresh Workspace Keys
    const initialHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: browser.getActiveTree().sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: browser.getActiveTree(),
    });
    assert.ok(
      initialHealth.alerts.some(
        (a) =>
          a.id === "workspace_keys_stale" &&
          a.actionKind === "refresh_workspace_keys",
      ),
    );

    let lastRotateResponse = null;
    let devicesPanel;
    const keyRefreshModal = new WorkspaceKeyRefreshModalController({
      rotateWorkspaceWkek: (req) => rotateWorkspaceWkek(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      isStepUpValid: () => jit.isStepUpValid(),
      onStateChanged: () => {},
      onToast: () => {},
      onRefreshCompleted: async (res) => {
        lastRotateResponse = res;
        devicesPanel?.markWorkspaceKeysRefreshed(res.workspace_id);
        await browser.refreshWorkspaceTreeAfterKeyRefresh(res.workspace_id);
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    devicesPanel = new DevicesSettingsPanelController({
      listAccountDevices: (req) => listAccountDevices(req),
      revokeAccountDevice: (req) => revokeAccountDevice(req),
      runWithJitAuth: (opts, fn) => jit.runWithJitAuth(opts, fn),
      getSession: () => backend.session,
      getDeviceId: () => backend.session.active_device_id,
      getExpectedSessionId: () => backend.session.session_id,
      resolveWorkspaceLabel: (id) =>
        backend.workspaces.get(id)?.display_name ?? id,
      onStateChanged: () => {},
      onToast: () => {},
      onSelfDeviceRevoked: () => {},
      onRefreshAffectedWorkspaces: (_ids, focusId) => {
        keyRefreshModal.open({
          workspaceId: focusId ?? "ws_legal",
          workspaceDisplayName: "Legal Vault",
          activeMemberCount: 3,
        });
      },
      cancelJitPrompt: (r) => jit.cancelActivePrompt(r),
    });

    const bannerTriggerBtn = globalThis.document.createElement("button");
    bannerTriggerBtn.focus();
    keyRefreshModal.open({
      workspaceId: "ws_legal",
      workspaceDisplayName: "Legal Vault",
      activeMemberCount: 3,
    });

    // 2. Carol toggles strict PQ and submits -> backend rejects 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION
    keyRefreshModal.setStrictPostQuantumRequired(true);
    const blockedAttempt = keyRefreshModal.submitRefresh();
    await driveRealJitPrompts(jit, {
      passphrase: "carol-admin-passphrase",
      totpCode: "271828",
    });
    assert.equal(await blockedAttempt, false);

    // 3. Modal stays open with exact ADR-005 §3.4.3 guidance and zero crypto jargon
    assert.equal(keyRefreshModal.isOpen(), true);
    const blockedDom = keyRefreshModal.renderModal();
    const errEl = queryOne(
      blockedDom,
      (n) => n.getAttribute("data-key-refresh-error") === "true",
    );
    assert.ok(errEl);
    assert.equal(textOf(errEl), EXACT_ROSTER_OR_PQ_BLOCKED_COPY);
    assertZeroCryptoJargon(textOf(errEl), "Strict PQ blocker modal error");

    // 4. Carol closes modal (restoring focus), opens Settings -> Devices, removes Legacy "Old Desktop"
    keyRefreshModal.close("cancel_button");
    assert.equal(globalThis.document.activeElement, bannerTriggerBtn);

    await devicesPanel.activate();
    const devicesDom = devicesPanel.renderPanel();
    const legacyRow = queryOne(
      devicesDom,
      (n) => n.tagName === "LI" && n.getAttribute("data-device-id") === "dev_legacy",
    );
    assert.ok(legacyRow);
    assert.ok(textOf(legacyRow).includes("Old Desktop"));
    assert.ok(textOf(legacyRow).includes("Legacy"));

    const removeLegacyBtn = queryOne(
      legacyRow,
      (n) => n.getAttribute("data-devices-action") === "remove",
    );
    removeLegacyBtn.dispatch("click");
    const confirmDom = devicesPanel.renderPanel();
    const confirmBtn = queryOne(
      confirmDom,
      (n) => n.getAttribute("data-devices-action") === "confirm-remove",
    );
    confirmBtn.dispatch("click");
    await flushMicrotasks(30);

    // 5. Clicks Refresh Affected Workspaces -> strict-PQ rotation succeeds -> Legal Vault returns to Protected!
    const afterRemoveDom = devicesPanel.renderPanel();
    const refreshAffectedBtn = queryOne(
      afterRemoveDom,
      (n) =>
        n.getAttribute("data-devices-action") === "refresh-affected-workspaces",
    );
    assert.ok(refreshAffectedBtn);
    refreshAffectedBtn.dispatch("click");
    assert.equal(keyRefreshModal.isOpen(), true);
    keyRefreshModal.setStrictPostQuantumRequired(true);

    const rotated = await keyRefreshModal.submitRefresh();
    assert.equal(rotated, true);
    assert.ok(lastRotateResponse);
    assert.equal(lastRotateResponse.all_pq_hybrid, true);
    assert.equal(lastRotateResponse.wkek_stale, false);

    const finalTree = browser.getActiveTree();
    assert.equal(finalTree?.wkek_stale, false);
    const finalHealth = evaluateProtectionHealth({
      session: backend.session,
      status: makeAppStatus(),
      displayProtection: makeDisplayProtection(),
      securityPosture: makeSecurityPosture(),
      syncSnapshot: finalTree.sync_snapshot,
      nowMs: FIXED_NOW_MS,
      activeTree: finalTree,
    });
    assert.equal(finalHealth.tone, "healthy");
    assert.equal(finalHealth.label, "Protected");
    assert.equal(finalHealth.alerts.length, 0);
  } finally {
    restoreTauri();
    restoreDom();
  }
});
