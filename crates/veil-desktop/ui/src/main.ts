import {
  appStatus,
  closeDocumentSession,
  formatIpcError,
  getDisplayProtectionStatus,
  getSecurityPosture,
  lockSession,
  login,
  logout,
  onDisplayProtectionStatus,
  onSessionLocked,
  onSessionPurged,
  openDocumentSession,
  sessionState,
  verifyTotp,
  type AppStatusDto,
  type DesktopSecurityPostureDto,
  type DisplayProtectionSnapshotDto,
  type OpenDocumentSessionDto,
  type SessionStateDto,
} from "./ipc";
import "./editorSaveControls.css";
import "./editorViewport.css";
import "./lokEditor.css";
import "./markdownWiki.css";
import "./viewerPanel.css";
import "./watermarkOverlay.css";
import {
  applyDisplayProtectionPolicySnapshot,
  describeCryptoPosture,
  DesktopWatermarkCoordinator,
  formatDisplayProtectionSummary,
  formatSecurityPostureSummary,
  handleSessionPurgedPolicyEvent,
  type DisplayProtectionUiDeps,
} from "./desktopSecurityGuards";
import { editorOpenSession, isEditableDocumentFilename } from "./editorIpc";
import {
  editorIoCloseDocument,
  editorIoOpenDocument,
} from "./editorSaveControls";
import { LokEditorController } from "./lokCanvas";
import {
  isOfficeLokFilename,
  lokCloseDocument,
  lokOpenDocument,
  lokRuntimeStatus,
  type LokRuntimeStatusDto,
} from "./lokIpc";
import { MarkdownWikiController } from "./markdownWiki";
import {
  isMarkdownFilename,
  isSupportedMarkdownDocument,
} from "./markdownWikiTree";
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
import {
  closeViewOnlyDocument,
  isSupportedViewOnlyDocument,
} from "./viewerIpc";
import { SecureViewerController } from "./viewerPanel";
import {
  getDocumentWatermarkSpec,
  reportWatermarkFailClosed,
  type WatermarkSpecDto,
} from "./watermarkIpc";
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
  displayProtection: DisplayProtectionSnapshotDto | null;
  securityPosture: DesktopSecurityPostureDto | null;
  lokRuntime: LokRuntimeStatusDto | null;
  notice: string | null;
  error: string | null;
  busy: boolean;
}

const state: UiState = {
  status: null,
  session: null,
  displayProtection: null,
  securityPosture: null,
  lokRuntime: null,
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

const wikiController = new MarkdownWikiController({
  onStatusNotice: (message) => {
    setBanner(message, null);
    render();
  },
  onError: (message) => {
    setBanner(null, message);
    render();
  },
  onDocumentClosed: (docId) => {
    destroyWatermarkForDocument(docId);
    void refreshSnapshot();
  },
  onViewportOpen: (documentSessionId) => {
    mountWikiWatermarkForDocument(documentSessionId);
  },
  onViewportPurged: () => {
    destroyWikiWatermark(false);
  },
  onDocumentSaved: (res) => {
    setBanner(
      res.rotated
        ? `Saved & rotated wiki page key (key_v${res.previous_key_version} -> key_v${res.key_version}, rev #${res.document_version}, blob ${res.blob_version}).`
        : `Saved wiki page atomically with fresh CSPRNG nonces (rev #${res.document_version}, blob ${res.blob_version}).`,
      null,
    );
    void refreshSnapshot();
  },
  onNavigateToPage: async (workspaceId, resourceId, virtualPath, passphrase) => {
    const activeTree = workspaceBrowser.getActiveTree();
    const entry = activeTree?.entries.find(
      (e) => e.resource_id === resourceId || e.virtual_path === virtualPath,
    );
    await handleOpenDocument(
      workspaceId,
      resourceId,
      workspaceBrowser.getActiveDeviceId(),
      passphrase,
      {
        effectivePermission:
          entry?.effective_permission ??
          (activeTree?.access_mode === "editable" ? "edit" : "view_only"),
        filename: entry?.name ?? virtualPath.split("/").pop() ?? "Page.md",
      },
    );
  },
  onPageCreated: async (resp, passphrase) => {
    const promoNote =
      resp.promoted_from && resp.promoted_to
        ? ` (promoted "${resp.promoted_from}" -> "${resp.promoted_to}")`
        : "";
    await workspaceBrowser.reloadActiveWorkspaceTree(passphrase);
    setBanner(
      `Created encrypted wiki page "${resp.virtual_path}"${promoNote} (manifest rev #${resp.manifest_revision}).`,
      null,
    );
    await handleOpenDocument(
      resp.workspace_id,
      resp.resource_id,
      workspaceBrowser.getActiveDeviceId(),
      passphrase,
      {
        effectivePermission: "edit",
        filename: resp.virtual_path.split("/").pop() ?? "Page.md",
      },
    );
  },
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
});

const lokController = new LokEditorController({
  onStatusNotice: (message) => {
    setBanner(message, null);
    render();
  },
  onError: (message) => {
    setBanner(null, message);
    render();
  },
  onDocumentClosed: (docId) => {
    destroyWatermarkForDocument(docId);
    void refreshSnapshot();
  },
  onViewportOpen: (documentSessionId) => {
    mountLokWatermarkForDocument(documentSessionId);
  },
  onViewportPurged: () => {
    destroyLokWatermark(false);
  },
  onDocumentSaved: (res) => {
    setBanner(
      res.rotated
        ? `Saved & rotated Office document key (key_v${res.previous_key_version} -> key_v${res.key_version}, rev #${res.document_version}, blob ${res.blob_version}).`
        : `Saved Office document atomically with fresh CSPRNG nonces (rev #${res.document_version}, blob ${res.blob_version}).`,
      null,
    );
    void refreshSnapshot();
  },
  onRequestFallbackEditor: (doc) => {
    if (doc) {
      void openDocumentInEditor(doc);
    } else {
      setBanner(
        "Re-open the document from the Workspace Browser to launch the pure-Rust OOXML fallback editor.",
        null,
      );
      render();
    }
  },
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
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
  onTreeUpdated: (tree) => {
    wikiController.setWorkspaceTree(tree);
  },
  isDisplayProtectionBlocked: () => isDisplayProtectionBlocked(),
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
let wikiWatermark: MountedViewerWatermarkEntry | null = null;
let lokWatermark: MountedViewerWatermarkEntry | null = null;
let isRendering = false;

const watermarkCoordinator = new DesktopWatermarkCoordinator({
  getActiveSessionId: () =>
    state.session?.status === "authenticated"
      ? (state.session.session_id ?? null)
      : null,
  isDocumentActive: (docId, expectedSessionId) =>
    state.session?.status === "authenticated" &&
    (expectedSessionId === undefined ||
      state.session.session_id === expectedSessionId) &&
    state.session.open_document_sessions.some(
      (d) => d.document_session_id === docId,
    ),
  getDocumentWatermarkSpec,
  reportWatermarkFailClosed,
  syncEditorWatermarkSpec,
  syncEditorWatermarkError,
  lockEditorViewportFailClosed,
  getDisplayedViewerDocId: () => viewerController.getDisplayedDocumentSessionId(),
  purgeViewerLocalOnly: (reason) => viewerController.purgeLocalOnly(reason),
  getDisplayedWikiDocId: () => wikiController.getDisplayedDocumentSessionId(),
  purgeWikiLocalOnly: (reason) => wikiController.purgeLocalOnly(reason, false),
  syncWikiWatermarkSpec: (docId, spec) => {
    wikiController.syncWatermarkSpec(docId, spec);
  },
  syncWikiWatermarkError: (docId, errMsg) => {
    wikiController.syncWatermarkError(docId, errMsg);
  },
  lockWikiViewportFailClosed: (docId, reason) => {
    wikiController.lockFailClosed(docId, reason);
  },
  getDisplayedLokDocId: () => lokController.getDisplayedDocumentSessionId(),
  purgeLokLocalOnly: (reason) => lokController.purgeLocalOnly(reason),
  syncLokWatermarkSpec: (docId, spec) => {
    lokController.syncWatermarkSpec(docId, spec);
  },
  syncLokWatermarkError: (docId, errMsg) => {
    lokController.syncWatermarkError(docId, errMsg);
  },
  lockLokViewportFailClosed: (docId, reason) => {
    lokController.lockViewportFailClosed(docId, reason);
  },
  onStateChanged: () => {
    render();
  },
  onRuntimeFailClosed: (docId, wasAlreadyLocked) => {
    if (!wasAlreadyLocked && !isRendering) {
      queueMicrotask(() => {
        if (
          watermarkCoordinator.isTamperLocked(docId) &&
          state.session?.status === "authenticated" &&
          state.session.open_document_sessions.some(
            (d) => d.document_session_id === docId,
          )
        ) {
          render();
        }
      });
    }
  },
});

function isDisplayProtectionBlocked(): boolean {
  return state.displayProtection?.sensitive_documents_allowed === false;
}

function getDisplayProtectionBlockedMessage(): string {
  return state.displayProtection?.denial_reason
    ? `OS display-capture protection failed (${state.displayProtection.denial_reason}). Sensitive document access is blocked fail-closed.`
    : "OS display-capture protection failed. Sensitive document access is blocked fail-closed.";
}

const displayProtectionUiDeps: DisplayProtectionUiDeps = {
  setDisplayProtection: (snapshot) => {
    state.displayProtection = snapshot;
    lokController.setDisplayProtectionBlocked(
      !snapshot.sensitive_documents_allowed,
    );
  },
  purgeWorkspaceBrowser: (clearDiscovered) => {
    workspaceBrowser.purgeUiState(clearDiscovered);
  },
  destroyAllWatermarks: (clearMetadata) => {
    destroyAllWatermarks(clearMetadata);
  },
  wipeEditorViewport: (reason) => {
    wipeEditorViewportForPurge(reason);
  },
  purgeViewerLocalOnly: (reason) => viewerController.purgeLocalOnly(reason),
  purgeWikiLocalOnly: (reason) => wikiController.purgeLocalOnly(reason, true),
  purgeLokLocalOnly: (reason) => lokController.purgeLocalOnly(reason),
  clearOpenDocumentSessions: () => {
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: [],
      };
    }
  },
  setErrorBanner: (message) => {
    setBanner(null, message);
  },
  setNoticeBanner: (message) => {
    setBanner(message, null);
  },
  clearAuthSecretInputs,
  clearLocalActiveSessionState,
  render,
  refreshSnapshot: () => refreshSnapshot(),
  refreshDisplayProtectionStatus: async () => {
    try {
      const dp = await getDisplayProtectionStatus();
      applyDisplayProtectionSnapshot(dp, false);
    } catch {
      // Best-effort refresh if status query races with teardown.
    }
  },
};

function applyDisplayProtectionSnapshot(
  snapshot: DisplayProtectionSnapshotDto,
  fromEvent: boolean,
): void {
  applyDisplayProtectionPolicySnapshot(
    snapshot,
    fromEvent,
    displayProtectionUiDeps,
  );
}

function recordRuntimeFailClosed(docId: string, reason: string): void {
  watermarkCoordinator.recordRuntimeFailClosed(docId, reason);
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
    watermarkCoordinator.markTamperLockedLocally(
      entry.docId,
      entry.controller.getFailClosedReason(),
    );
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

  const spec = watermarkCoordinator.getSpec(docId);
  const wmError = watermarkCoordinator.getError(docId);
  const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);

  if (isTamperLocked) {
    const reason =
      watermarkCoordinator.getTamperLockedReason(docId) ??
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
      const reason =
        controller.getFailClosedReason() ??
        "Unable to initialize view-only watermark overlay. Viewport purged fail-closed.";
      recordRuntimeFailClosed(docId, reason);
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

function destroyWikiWatermark(clearMetadata: boolean): void {
  if (!wikiWatermark) {
    return;
  }
  const entry = wikiWatermark;
  wikiWatermark = null;
  if (
    !clearMetadata &&
    entry.persistFailClosedOnRerender &&
    entry.controller.isFailClosed()
  ) {
    watermarkCoordinator.markTamperLockedLocally(
      entry.docId,
      entry.controller.getFailClosedReason(),
    );
  }
  entry.controller.destroy();
}

function isWikiDocumentStillEligibleForDisplay(
  doc: OpenDocumentSessionDto,
): boolean {
  if (isDisplayProtectionBlocked()) {
    return false;
  }
  if (state.session?.status !== "authenticated") {
    return false;
  }
  const stillOpen = state.session.open_document_sessions.some(
    (d) => d.document_session_id === doc.document_session_id,
  );
  if (!stillOpen) {
    return false;
  }
  if (watermarkCoordinator.isTamperLocked(doc.document_session_id)) {
    return false;
  }
  if (
    doc.watermark_required &&
    (!watermarkCoordinator.getSpec(doc.document_session_id) ||
      Boolean(watermarkCoordinator.getError(doc.document_session_id)))
  ) {
    return false;
  }
  if (!watermarkCoordinator.isDocumentWatermarkEligibleForDisplay(doc)) {
    return false;
  }
  return true;
}

function mountWikiWatermarkForDocument(docId: string): void {
  destroyWikiWatermark(false);
  if (
    state.session?.status !== "authenticated" ||
    isDisplayProtectionBlocked()
  ) {
    wikiController.purgeLocalOnly("session_inactive", true);
    return;
  }
  const hostEl = wikiController.getWatermarkHostElement();
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "Document session is no longer active. Wiki viewport blocked fail-closed.",
    );
    wikiWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
    return;
  }

  const spec = watermarkCoordinator.getSpec(docId);
  const wmError = watermarkCoordinator.getError(docId);
  const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);

  if (isTamperLocked) {
    const reason =
      watermarkCoordinator.getTamperLockedReason(docId) ??
      "Watermark integrity violation or claim expiration locked this wiki viewport fail-closed. Close and reopen the page to re-verify access.";
    const controller = spec
      ? attachWatermarkOverlay(hostEl, spec, {
          initialFailClosedReason: reason,
        })
      : attachFailClosedGuard(hostEl, reason);
    wikiWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    };
    return;
  }

  if (spec) {
    wikiController.syncWatermarkSpec(docId, spec);
    const controller = attachWatermarkOverlay(hostEl, spec, {
      onFailClosed: (reason) => recordRuntimeFailClosed(docId, reason),
    });
    wikiWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    };
    if (controller.isFailClosed()) {
      const reason =
        controller.getFailClosedReason() ??
        "Unable to initialize wiki watermark overlay. Viewport purged fail-closed.";
      recordRuntimeFailClosed(docId, reason);
    }
    return;
  }

  if (doc.watermark_required || wmError) {
    const title = wmError
      ? "Wiki Viewport Blocked — Required Watermark Verification Failed"
      : "Verifying Server Watermark Specification…";
    const reason =
      wmError ??
      "Policy mandates a server-verified watermark before this wiki page can be displayed.";
    const controller = attachFailClosedGuard(hostEl, reason, title);
    wikiWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
  }
}

function destroyLokWatermark(clearMetadata: boolean): void {
  if (!lokWatermark) {
    return;
  }
  const entry = lokWatermark;
  lokWatermark = null;
  if (
    !clearMetadata &&
    entry.persistFailClosedOnRerender &&
    entry.controller.isFailClosed()
  ) {
    watermarkCoordinator.markTamperLockedLocally(
      entry.docId,
      entry.controller.getFailClosedReason(),
    );
  }
  entry.controller.destroy();
}

function mountLokWatermarkForDocument(docId: string): void {
  destroyLokWatermark(false);
  if (
    state.session?.status !== "authenticated" ||
    isDisplayProtectionBlocked()
  ) {
    lokController.purgeLocalOnly("session_inactive");
    return;
  }
  const hostEl = lokController.getWatermarkHostElement();
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "Document session is no longer active. WYSIWYG Office viewport blocked fail-closed.",
    );
    lokWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
    return;
  }

  const spec = watermarkCoordinator.getSpec(docId);
  const wmError = watermarkCoordinator.getError(docId);
  const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);

  if (isTamperLocked) {
    const reason =
      watermarkCoordinator.getTamperLockedReason(docId) ??
      "Watermark integrity violation or claim expiration locked this Office canvas fail-closed.";
    const controller = spec
      ? attachWatermarkOverlay(hostEl, spec, {
          initialFailClosedReason: reason,
        })
      : attachFailClosedGuard(hostEl, reason);
    lokWatermark = {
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
    lokWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    };
    if (controller.isFailClosed()) {
      const reason =
        controller.getFailClosedReason() ??
        "Unable to initialize Office canvas watermark overlay. Viewport purged fail-closed.";
      recordRuntimeFailClosed(docId, reason);
      return;
    }
    lokController.syncWatermarkSpec(docId, spec);
    return;
  }

  if (doc.watermark_required || wmError) {
    const title = wmError
      ? "Office Viewport Blocked — Required Watermark Verification Failed"
      : "Verifying Server Watermark Specification…";
    const reason =
      wmError ??
      "Policy mandates a server-verified watermark before this Office document can be rendered.";
    const controller = attachFailClosedGuard(hostEl, reason, title);
    lokWatermark = {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    };
  }
}

function destroyAllWatermarks(clearMetadata: boolean): void {
  destroyViewerWatermark(clearMetadata);
  destroyWikiWatermark(clearMetadata);
  destroyLokWatermark(clearMetadata);
  destroyEditorViewportWatermark(clearMetadata);
  if (!clearMetadata) {
    for (const [docId, entry] of watermarkControllers.entries()) {
      if (entry.persistFailClosedOnRerender && entry.controller.isFailClosed()) {
        watermarkCoordinator.markTamperLockedLocally(
          docId,
          entry.controller.getFailClosedReason(),
        );
      }
    }
  }
  for (const entry of watermarkControllers.values()) {
    entry.controller.destroy();
  }
  watermarkControllers.clear();
  if (clearMetadata) {
    watermarkCoordinator.clearAll();
  }
}

function destroyWatermarkForDocument(documentSessionId: string): void {
  if (viewerWatermark?.docId === documentSessionId) {
    destroyViewerWatermark(true);
  }
  if (wikiWatermark?.docId === documentSessionId) {
    destroyWikiWatermark(true);
  }
  if (lokWatermark?.docId === documentSessionId) {
    destroyLokWatermark(true);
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
  watermarkCoordinator.clearDocument(documentSessionId);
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
    wikiController.purgeLocalOnly(reason, true);
    lokController.purgeLocalOnly(reason);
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

  const trackedIds = watermarkCoordinator.getTrackedDocumentIds(
    watermarkControllers.keys(),
  );
  for (const id of trackedIds) {
    if (!preservedDocIds.has(id)) {
      destroyWatermarkForDocument(id);
    }
  }
  if (viewerWatermark && !preservedDocIds.has(viewerWatermark.docId)) {
    destroyViewerWatermark(true);
  }
  if (wikiWatermark && !preservedDocIds.has(wikiWatermark.docId)) {
    destroyWikiWatermark(true);
  }
  if (lokWatermark && !preservedDocIds.has(lokWatermark.docId)) {
    destroyLokWatermark(true);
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

  const displayedWikiDocId = wikiController.getDisplayedDocumentSessionId();
  if (displayedWikiDocId && !preservedDocIds.has(displayedWikiDocId)) {
    wikiController.purgeLocalOnly(reason, true);
  }

  const displayedLokDocId = lokController.getDisplayedDocumentSessionId();
  if (displayedLokDocId && !preservedDocIds.has(displayedLokDocId)) {
    lokController.purgeLocalOnly(reason);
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

function syncWatermarkForDocument(
  doc: OpenDocumentSessionDto,
  forceRefresh = false,
): Promise<WatermarkSpecDto | null> {
  return watermarkCoordinator.syncWatermarkForDocument(doc, forceRefresh);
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
    wikiController.purgeLocalOnly("session_inactive", true);
    lokController.purgeLocalOnly("session_inactive");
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
    const displayedWikiDocId = wikiController.getDisplayedDocumentSessionId();
    if (displayedWikiDocId && !activeIds.has(displayedWikiDocId)) {
      wikiController.purgeLocalOnly("document_closed", false);
    }
    const displayedLokDocId = lokController.getDisplayedDocumentSessionId();
    if (displayedLokDocId && !activeIds.has(displayedLokDocId)) {
      lokController.purgeLocalOnly("document_closed");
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
    const trackedIds = watermarkCoordinator.getTrackedDocumentIds(
      watermarkControllers.keys(),
    );
    for (const id of trackedIds) {
      if (!activeIds.has(id)) {
        destroyWatermarkForDocument(id);
      }
    }
    for (const doc of session.open_document_sessions) {
      const docId = doc.document_session_id;
      if (
        !skipAutoWatermarkSync?.has(docId) &&
        !watermarkCoordinator.getSpec(docId) &&
        !watermarkCoordinator.getError(docId) &&
        !watermarkCoordinator.isTamperLocked(docId)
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
        [
          "Display Protection",
          formatDisplayProtectionSummary(state.displayProtection),
        ],
        [
          "OS Sandbox Posture",
          formatSecurityPostureSummary(state.securityPosture),
        ],
        [
          "Office WYSIWYG (LOK)",
          state.lokRuntime === null
            ? "Probing runtime…"
            : state.lokRuntime.available
              ? `Ready (${state.lokRuntime.discovery_source}, ${state.lokRuntime.sandbox_tier})`
              : `Fallback Only (${state.lokRuntime.discovery_source})`,
        ],
      ]
    : [
        ["Runtime", "Connecting to Tauri Rust core..."],
        [
          "Display Protection",
          formatDisplayProtectionSummary(state.displayProtection),
        ],
        [
          "OS Sandbox Posture",
          formatSecurityPostureSummary(state.securityPosture),
        ],
      ];

  for (const [k, v] of rows) {
    const item = el("div", "meta-item");
    item.appendChild(el("dt", "meta-key", k));
    item.appendChild(el("dd", "meta-val", v));
    grid.appendChild(item);
  }

  const cryptoPosture = describeCryptoPosture(state.session, state.status);
  const cryptoItem = el("div", "meta-item");
  cryptoItem.appendChild(el("dt", "meta-key", "Cryptographic Posture"));
  const cryptoVal = el("dd", "meta-val crypto-posture-wrap");
  cryptoVal.appendChild(
    el(
      "span",
      `crypto-posture-badge crypto-posture-${cryptoPosture.tone}`,
      cryptoPosture.badgeLabel,
    ),
  );
  cryptoVal.appendChild(el("span", "crypto-posture-detail", cryptoPosture.detail));
  cryptoItem.appendChild(cryptoVal);
  grid.appendChild(cryptoItem);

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
  if (isDisplayProtectionBlocked()) {
    setBanner(null, getDisplayProtectionBlockedMessage());
    render();
    return;
  }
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
  const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);
  await openInEmbeddedEditor(docId, state.session?.session_id, render, {
    watermarkRequired: doc.watermark_required,
    isTamperLocked,
    tamperReason: watermarkCoordinator.getTamperLockedReason(docId),
    onWatermarkSpecLoaded: (loadedSpec) => {
      watermarkCoordinator.setVerifiedSpec(docId, loadedSpec);
    },
    onWatermarkError: (failedDocId, errorMessage) => {
      watermarkCoordinator.setError(failedDocId, errorMessage);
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
  const dpBlocked = isDisplayProtectionBlocked();
  for (const doc of docs) {
    const docId = doc.document_session_id;
    const spec = watermarkCoordinator.getSpec(docId);
    const wmError = watermarkCoordinator.getError(docId);
    const wmInFlight = watermarkCoordinator.isInFlight(docId);
    const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);
    const mandatoryWmNotReady =
      Boolean(wmError) ||
      (doc.watermark_required && (!spec || !spec.server_verified));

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
    } else if (wmError) {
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
      state.busy || wmInFlight || isTamperLocked || dpBlocked;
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
      viewBtn.disabled =
        state.busy ||
        isTamperLocked ||
        dpBlocked ||
        wmInFlight ||
        mandatoryWmNotReady;
      viewBtn.addEventListener("click", () => {
        void handleOpenInSecureViewer(docId);
      });
      actions.appendChild(viewBtn);
    }

    if (isSupportedMarkdownDocument(doc.original_filename, doc.mime_hint)) {
      const wikiBtn = el(
        "button",
        "btn btn-primary btn-sm",
        wikiController.getActiveDocumentSessionId() === docId
          ? "Wiki Active"
          : "Open in Markdown Wiki",
      );
      wikiBtn.type = "button";
      wikiBtn.disabled =
        state.busy ||
        isTamperLocked ||
        dpBlocked ||
        wmInFlight ||
        mandatoryWmNotReady;
      wikiBtn.addEventListener("click", () => {
        void handleOpenInMarkdownWiki(doc);
      });
      actions.appendChild(wikiBtn);
    } else if (
      doc.access_mode === "editable" &&
      isOfficeLokFilename(doc.original_filename)
    ) {
      if (state.lokRuntime?.available) {
        const lokBtn = el(
          "button",
          "btn btn-primary btn-sm",
          lokController.getActiveDocumentSessionId() === docId
            ? "Office Canvas Active"
            : "Open in WYSIWYG Office",
        );
        lokBtn.type = "button";
        lokBtn.disabled =
          state.busy ||
          isTamperLocked ||
          dpBlocked ||
          wmInFlight ||
          mandatoryWmNotReady;
        lokBtn.addEventListener("click", () => {
          void handleOpenExistingInLok(doc);
        });
        actions.appendChild(lokBtn);
      }
      const editBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        state.lokRuntime?.available ? "Fallback Editor" : "Open in Editor",
      );
      editBtn.type = "button";
      editBtn.disabled =
        state.busy ||
        isTamperLocked ||
        dpBlocked ||
        wmInFlight ||
        mandatoryWmNotReady;
      editBtn.addEventListener("click", () => {
        void openDocumentInEditor(doc);
      });
      actions.appendChild(editBtn);
    } else if (
      doc.access_mode === "editable" &&
      isEditableDocumentFilename(doc.original_filename)
    ) {
      const editBtn = el("button", "btn btn-primary btn-sm", "Open in Editor");
      editBtn.type = "button";
      editBtn.disabled =
        state.busy ||
        isTamperLocked ||
        dpBlocked ||
        wmInFlight ||
        mandatoryWmNotReady;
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
        watermarkCoordinator.getTamperLockedReason(docId) ??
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
    } else if (doc.watermark_required || wmError) {
      // Fail-closed: actively guard document viewport content until Rust/server
      // watermark verification succeeds.
      const title = wmError
        ? "Document Viewport Blocked — Watermark Verification Failed"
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

  const wikiSlot = el("div", "wb-viewport-slot");
  wikiSlot.id = "veil-wiki-viewport-slot";
  wikiSlot.appendChild(wikiController.getElement());
  host.appendChild(wikiSlot);

  const lokSlot = el("div", "wb-viewport-slot");
  lokSlot.id = "veil-lok-viewport-slot";
  lokSlot.appendChild(lokController.getElement());
  host.appendChild(lokSlot);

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
  const hadLokCanvasFocus = lokController.hasCanvasFocus();
  isRendering = true;
  try {
    destroyAllWatermarks(false);
    root.replaceChildren();
    root.appendChild(renderTopBar());

    if (isDisplayProtectionBlocked()) {
      const dpBanner = el(
        "div",
        "banner banner-error",
        getDisplayProtectionBlockedMessage(),
      );
      dpBanner.setAttribute("data-veil-display-protection-banner", "blocked");
      root.appendChild(dpBanner);
    }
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
          const reason =
            controller.getFailClosedReason() ??
            "Watermark integrity violation locked this viewport fail-closed.";
          recordRuntimeFailClosed(mount.docId, reason);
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

    const activeWikiDocId = wikiController.getDisplayedDocumentSessionId();
    if (activeWikiDocId) {
      mountWikiWatermarkForDocument(activeWikiDocId);
    }

    const activeLokDocId = lokController.getDisplayedDocumentSessionId();
    if (activeLokDocId) {
      mountLokWatermarkForDocument(activeLokDocId);
      if (hadLokCanvasFocus) {
        lokController.focusCanvas();
      }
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
    wikiController.purgeLocalOnly("login", true);
    lokController.purgeLocalOnly("login");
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
    wikiController.purgeLocalOnly("lock_session", true);
    lokController.purgeLocalOnly("lock_session");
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
    wikiController.purgeLocalOnly("logout", true);
    lokController.purgeLocalOnly("logout");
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

async function closePreviousWikiSessionIfDifferent(
  prevDocId: string | null,
  prevMode: "editable" | "view_only" | null,
  nextDocId: string,
  editorSessionsAlreadyClosed: boolean,
): Promise<void> {
  if (!prevDocId || prevDocId === nextDocId) {
    return;
  }
  destroyWatermarkForDocument(prevDocId);
  try {
    if (prevMode === "view_only") {
      await closeViewOnlyDocument({
        document_session_id: prevDocId,
        expected_session_id: state.session?.session_id,
      });
    } else if (prevMode === "editable" && !editorSessionsAlreadyClosed) {
      await editorIoCloseDocument({
        document_session_id: prevDocId,
        close_document_session: true,
      });
    }
  } catch {
    // Best-effort cleanup if the prior Rust session was already closed/purged.
  }
}

async function openExistingEditableMarkdownInWiki(
  doc: OpenDocumentSessionDto,
): Promise<boolean> {
  const docId = doc.document_session_id;
  if (
    wikiController.getActiveDocumentSessionId() === docId &&
    wikiController.getMode() === "editable"
  ) {
    return true;
  }
  const buffer = await editorOpenSession({
    document_session_id: docId,
  });
  if (!isWikiDocumentStillEligibleForDisplay(doc)) {
    wikiController.purgeLocalOnly("session_inactive", false);
    return false;
  }
  wikiController.openEditableBuffer(
    {
      document: doc,
      buffer,
      watermark_spec: watermarkCoordinator.getSpec(docId),
    },
    workspaceBrowser.getActiveTree(),
    state.session?.session_id,
  );
  return true;
}

async function handleOpenDocument(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string,
  hint?: { effectivePermission: EffectivePermission; filename: string },
): Promise<void> {
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }

    // Route Editable `.md`/`.markdown` directly into Collectives Markdown Wiki via
    // #37 `editor_io_open_document` (OS memory pipe + mandatory #44 watermark enforcement).
    if (
      hint?.effectivePermission === "edit" &&
      isMarkdownFilename(hint.filename)
    ) {
      const prevWikiDocId = wikiController.getDisplayedDocumentSessionId();
      const prevWikiMode = wikiController.getMode();
      const opened = await editorIoOpenDocument({
        workspace_id: workspaceId,
        resource_id: resourceId,
        device_id: deviceId,
        passphrase,
        expected_session_id: state.session?.session_id,
        close_previous_editor_sessions: true,
      });
      const doc = opened.document;
      const docId = doc.document_session_id;
      if (opened.watermark_spec) {
        watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
      }
      await refreshSnapshot(new Set([docId]));
      const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
      if (!wmGate.ok) {
        // Fail closed: close newly opened Rust session without exposing any unwatermarked page.
        try {
          await editorIoCloseDocument({
            document_session_id: docId,
            close_document_session: true,
          });
        } catch {
          // Best-effort close on watermark gate failure.
        }
        destroyWatermarkForDocument(docId);
        if (
          prevWikiDocId &&
          prevWikiDocId !== docId &&
          prevWikiMode === "editable"
        ) {
          wikiController.purgeLocalOnly("watermark_gate_failed", false);
          destroyWatermarkForDocument(prevWikiDocId);
        }
        await refreshSnapshot();
        setBanner(null, wmGate.reason);
        return;
      }
      if (prevWikiDocId && prevWikiDocId !== docId) {
        // Synchronously scrub previous page DOM BEFORE destroying its watermark and closing Rust state.
        wikiController.purgeLocalOnly("switch_document", false);
        await closePreviousWikiSessionIfDifferent(
          prevWikiDocId,
          prevWikiMode,
          docId,
          true,
        );
        await refreshSnapshot(new Set([docId]));
      }
      if (!isWikiDocumentStillEligibleForDisplay(doc)) {
        wikiController.purgeLocalOnly("session_inactive", false);
        return;
      }
      wikiController.openEditableBuffer(
        opened,
        workspaceBrowser.getActiveTree(),
        state.session?.session_id,
      );
      setBanner(
        `Opened "${doc.virtual_path}" in Collectives Markdown Wiki (${opened.transport_kind}, ${opened.bytes_streamed} B).`,
        null,
      );
      return;
    }

    // Route Editable `.docx`/`.xlsx`/`.pptx` into sandboxed LibreOfficeKit WYSIWYG
    // tiled canvas when LibreOffice is installed; otherwise show clear setup guidance
    // and fall through cleanly to the pure-Rust OOXML fallback editor below.
    if (
      hint?.effectivePermission === "edit" &&
      isOfficeLokFilename(hint.filename)
    ) {
      const lokStatus = await ensureLokRuntimeStatusLoaded();
      if (lokStatus?.available) {
        await openOfficeDocumentInLok(
          workspaceId,
          resourceId,
          deviceId,
          passphrase,
        );
        return;
      }
      if (lokStatus) {
        lokController.showRuntimeUnavailableNotice(lokStatus, {
          workspaceId,
          resourceId,
          filename: hint.filename,
        });
      }
    }

    // Route other editable documents directly through #37 `editor_io_open_document`
    // (authenticated in-memory duplex pipe + deterministic previous-session purge),
    // while keeping view-only .pdf/image documents routed through #40+#41 untouched.
    if (
      hint?.effectivePermission === "edit" &&
      isEditableDocumentFilename(hint.filename)
    ) {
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
            watermarkCoordinator.setVerifiedSpec(
              loadedSpec.document_session_id,
              loadedSpec,
            );
          },
          onWatermarkError: (failedDocId, errorMessage) => {
            watermarkCoordinator.setError(failedDocId, errorMessage);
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

    const prevWikiDocId = wikiController.getDisplayedDocumentSessionId();
    const prevWikiMode = wikiController.getMode();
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

    if (isSupportedMarkdownDocument(doc.original_filename, doc.mime_hint)) {
      const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
      if (!wmGate.ok) {
        try {
          await closeDocumentSession({ document_session_id: docId });
        } catch {
          // Best-effort close on watermark gate failure.
        }
        destroyWatermarkForDocument(docId);
        await refreshSnapshot();
        setBanner(null, wmGate.reason);
        return;
      }
      if (prevWikiDocId && prevWikiDocId !== docId) {
        wikiController.purgeLocalOnly("switch_document", false);
        await closePreviousWikiSessionIfDifferent(
          prevWikiDocId,
          prevWikiMode,
          docId,
          false,
        );
        await refreshSnapshot(new Set([docId]));
      }
      if (!isWikiDocumentStillEligibleForDisplay(doc)) {
        wikiController.purgeLocalOnly("session_inactive", false);
        return;
      }
      if (doc.access_mode === "editable") {
        const openedEditable = await openExistingEditableMarkdownInWiki(doc);
        if (openedEditable) {
          setBanner(
            `Opened "${doc.virtual_path}" in editable Collectives Markdown Wiki (${doc.access_mode}).`,
            null,
          );
        }
      } else {
        const descriptor = await wikiController.openViewOnlyDocument(
          docId,
          state.session?.session_id,
          workspaceBrowser.getActiveTree(),
        );
        if (descriptor && !isWikiDocumentStillEligibleForDisplay(doc)) {
          wikiController.purgeLocalOnly("session_inactive", false);
          return;
        }
        if (descriptor) {
          setBanner(
            `Opened "${doc.virtual_path}" in read-only Collectives Markdown Wiki (${doc.access_mode}).`,
            null,
          );
        }
      }
      return;
    }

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
      const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
      if (!wmGate.ok) {
        setBanner(null, wmGate.reason);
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

async function handleOpenInMarkdownWiki(
  doc: OpenDocumentSessionDto,
): Promise<void> {
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    const docId = doc.document_session_id;
    // Preserve active Editable or ViewOnly session if already open in the matching mode.
    if (
      wikiController.getActiveDocumentSessionId() === docId &&
      ((doc.access_mode === "editable" &&
        wikiController.getMode() === "editable") ||
        (doc.access_mode === "view_only" &&
          wikiController.getMode() === "view_only"))
    ) {
      return;
    }
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      return;
    }
    const prevWikiDocId = wikiController.getDisplayedDocumentSessionId();
    const prevWikiMode = wikiController.getMode();
    if (prevWikiDocId && prevWikiDocId !== docId) {
      wikiController.purgeLocalOnly("switch_document", false);
      await closePreviousWikiSessionIfDifferent(
        prevWikiDocId,
        prevWikiMode,
        docId,
        false,
      );
      await refreshSnapshot(new Set([docId]));
    }
    if (!isWikiDocumentStillEligibleForDisplay(doc)) {
      wikiController.purgeLocalOnly("session_inactive", false);
      return;
    }
    if (doc.access_mode === "editable") {
      await openExistingEditableMarkdownInWiki(doc);
    } else {
      const descriptor = await wikiController.openViewOnlyDocument(
        docId,
        state.session?.session_id,
        workspaceBrowser.getActiveTree(),
      );
      if (descriptor && !isWikiDocumentStillEligibleForDisplay(doc)) {
        wikiController.purgeLocalOnly("session_inactive", false);
        return;
      }
    }
  });
}

async function handleOpenInSecureViewer(
  documentSessionId: string,
): Promise<void> {
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    const doc = state.session?.open_document_sessions.find(
      (d) => d.document_session_id === documentSessionId,
    );
    if (!doc) {
      setBanner(
        null,
        "Document session is no longer active. View-only viewer open aborted fail-closed.",
      );
      return;
    }
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      return;
    }
    await viewerController.openDocument(
      documentSessionId,
      state.session?.session_id,
    );
  });
}

async function ensureSecurityPostureLoaded(): Promise<DesktopSecurityPostureDto | null> {
  try {
    state.securityPosture = await getSecurityPosture();
    return state.securityPosture;
  } catch {
    return state.securityPosture;
  }
}

async function ensureLokRuntimeStatusLoaded(): Promise<LokRuntimeStatusDto | null> {
  if (state.lokRuntime !== null) {
    return state.lokRuntime;
  }
  try {
    state.lokRuntime = await lokRuntimeStatus();
    return state.lokRuntime;
  } catch {
    return null;
  }
}

async function closeOrphanedLokOnFailure(
  docId: string,
  closeDocumentSession: boolean,
): Promise<void> {
  try {
    await lokCloseDocument({
      document_session_id: docId,
      close_document_session: closeDocumentSession,
    });
  } catch {
    // Best-effort cleanup so an IPC failure never masks the original open failure.
  }
  destroyWatermarkForDocument(docId);
  lokController.purgeLocalOnly("open_ui_failed");
  try {
    await refreshSnapshot();
  } catch {
    // Preserve original open error if snapshot refresh also fails during cleanup.
  }
}

async function openOfficeDocumentInLok(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string,
): Promise<void> {
  const prevLokDocId = lokController.getDisplayedDocumentSessionId();
  const opened = await lokOpenDocument({
    workspace_id: workspaceId,
    resource_id: resourceId,
    device_id: deviceId,
    passphrase,
    expected_session_id: state.session?.session_id,
    close_previous_sessions: true,
  });
  const doc = opened.document;
  const docId = doc.document_session_id;
  try {
    watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
    await refreshSnapshot(new Set([docId]));
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      await closeOrphanedLokOnFailure(docId, true);
      setBanner(null, wmGate.reason);
      return;
    }
    if (prevLokDocId && prevLokDocId !== docId) {
      destroyWatermarkForDocument(prevLokDocId);
    }
    const openedInUi = await lokController.openOpenedDocument(
      opened,
      state.session?.session_id,
      { closeDocumentSessionOnFailure: true },
    );
    if (!openedInUi) {
      destroyWatermarkForDocument(docId);
      await refreshSnapshot();
      return;
    }
  } catch (err) {
    await closeOrphanedLokOnFailure(docId, true);
    throw err;
  }
  setBanner(
    `Opened "${doc.virtual_path}" in sandboxed LibreOfficeKit WYSIWYG canvas (${opened.format.toUpperCase()}, ${opened.sandbox_tier}).`,
    null,
  );
}

async function handleOpenExistingInLok(
  doc: OpenDocumentSessionDto,
): Promise<void> {
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    const docId = doc.document_session_id;
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      return;
    }
    const opened = await lokOpenDocument({
      document_session_id: docId,
      expected_session_id: state.session?.session_id,
      close_previous_sessions: false,
    });
    try {
      watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
      const openedInUi = await lokController.openOpenedDocument(
        opened,
        state.session?.session_id,
        { closeDocumentSessionOnFailure: false },
      );
      if (!openedInUi) {
        destroyWatermarkForDocument(docId);
        await refreshSnapshot();
        return;
      }
    } catch (err) {
      await closeOrphanedLokOnFailure(docId, false);
      throw err;
    }
    setBanner(
      `Opened "${doc.virtual_path}" in sandboxed LibreOfficeKit WYSIWYG canvas (${opened.format.toUpperCase()}, ${opened.sandbox_tier}).`,
      null,
    );
  });
}

async function handleCloseDocument(documentSessionId: string): Promise<void> {
  await runAction(async () => {
    const wasActiveInViewer =
      viewerController.getDisplayedDocumentSessionId() === documentSessionId;
    const wasActiveInWiki =
      wikiController.getDisplayedDocumentSessionId() === documentSessionId;
    const wasActiveInLok =
      lokController.getDisplayedDocumentSessionId() === documentSessionId;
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
    if (wasActiveInLok) {
      const closePromise = lokController.closeActiveDocument({
        notifyRust: true,
        reason: "close_document",
      });
      render();
      await closePromise;
      return;
    }
    if (wasActiveInWiki) {
      const closePromise = wikiController.closeActiveDocument({
        notifyRust: true,
        reason: "close_document",
      });
      render();
      await closePromise;
      return;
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
    // Subscribe to display-protection transitions BEFORE querying startup status
    // so no startup degradation event can be missed.
    await onDisplayProtectionStatus((snapshot) => {
      applyDisplayProtectionSnapshot(snapshot, true);
    });
    await onSessionLocked((evt) => {
      clearAuthSecretInputs();
      workspaceBrowser.purgeUiState(true);
      clearLocalActiveSessionState("locked");
      void viewerController.purgeLocalOnly(`session_locked:${evt.reason}`);
      wikiController.purgeLocalOnly(`session_locked:${evt.reason}`, true);
      lokController.purgeLocalOnly(`session_locked:${evt.reason}`);
      wipeEditorViewportForPurge(evt.reason);
      setBanner(
        `Session locked (${evt.reason}): purged ${evt.purged_document_sessions} document session(s).`,
        null,
      );
      render();
      void refreshSnapshot();
    });
    await onSessionPurged((evt) => {
      handleSessionPurgedPolicyEvent(evt, displayProtectionUiDeps);
    });
    await workspaceBrowser.attachSyncEventListener();
    const initialDisplayProtection = await getDisplayProtectionStatus();
    applyDisplayProtectionSnapshot(initialDisplayProtection, false);
    void ensureSecurityPostureLoaded().then(() => {
      render();
    });
    void ensureLokRuntimeStatusLoaded().then(() => {
      render();
    });
    await refreshSnapshot();
    if (
      state.session?.status === "authenticated" &&
      !isDisplayProtectionBlocked()
    ) {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      render();
    }
  } catch (err) {
    setBanner(null, formatIpcError(err));
    render();
  }
}

void bootstrap();
