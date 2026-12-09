import {
  appStatus,
  closeDocumentSession,
  formatFriendlyAuthError,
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
  unlockVault,
  verifyDisplayProtection,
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
import "./workspaceBrowser.css";
import {
  applyDisplayProtectionPolicySnapshot,
  describeCryptoPosture,
  DesktopWatermarkCoordinator,
  formatDisplayProtectionSummary,
  formatSecurityPostureSummary,
  formatStorageStatusSummary,
  handleSessionPurgedPolicyEvent,
  type DisplayProtectionUiDeps,
} from "./desktopSecurityGuards";
import { editorOpenSession, isEditableDocumentFilename } from "./editorIpc";
import {
  editorIoCloseDocument,
  editorIoOpenDocument,
} from "./editorSaveControls";
import { createNavIcon, createVeilLogoMark } from "./icons";
import {
  ContextualModalController,
  isJitAuthCancelledError,
  JitAuthCoordinator,
  renderAuthWizardCard,
  resolveAuthWizardView,
  resolvePostClearAuthStatus,
  shouldRenderWorkspaceShell,
  ToastManager,
  type AuthWizardRefs,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth";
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
  triggerActiveEditorSave,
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
import {
  evaluateProtectionHealth,
  formatFriendlySyncStatus,
  formatWorkspaceShortLabel,
  shouldTriggerHubSearchShortcut,
  switchSettingsModalTab,
  type HubNavSection,
  type HubThemeMode,
  type ProtectionHealthSummary,
  type SettingsTabId,
} from "./workspaceHubModel";

interface UiState {
  status: AppStatusDto | null;
  session: SessionStateDto | null;
  displayProtection: DisplayProtectionSnapshotDto | null;
  securityPosture: DesktopSecurityPostureDto | null;
  lokRuntime: LokRuntimeStatusDto | null;
  lastEmail: string;
  authInlineError: string | null;
  notice: string | null;
  error: string | null;
  busy: boolean;
  theme: HubThemeMode;
  settingsModalOpen: boolean;
  activeSettingsTab: SettingsTabId;
}

const state: UiState = {
  status: null,
  session: null,
  displayProtection: null,
  securityPosture: null,
  lokRuntime: null,
  lastEmail: "",
  authInlineError: null,
  notice: null,
  error: null,
  busy: false,
  theme: "light",
  settingsModalOpen: false,
  activeSettingsTab: "security",
};

let activeAuthWizardRefs: AuthWizardRefs | null = null;
let activeAlertHostEl: HTMLElement | null = null;
let activeProtectedPillEl: HTMLButtonElement | null = null;
let globalHubListenersAttached = false;

const toastManager = new ToastManager(3500);

function showToast(message: string, tone: ToastTone = "info"): void {
  toastManager.show(message, tone);
}

const jitAuth = new JitAuthCoordinator({
  getSession: () => state.session,
  setSession: (next) => {
    state.session = next;
    if (next.username) {
      state.lastEmail = next.username;
    }
  },
  verifyTotp: (req) => verifyTotp(req),
  unlockVault: (req) => unlockVault(req),
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
  onStateChanged: () => {
    render();
  },
  onSessionInvalidated: () => {
    void refreshSnapshot();
  },
  onToast: showToast,
});

const contextualModal = new ContextualModalController(() => {
  render();
});

function runWithJitAuth<T>(
  options: JitAuthActionOptions,
  actionFn: () => Promise<T>,
): Promise<T> {
  return jitAuth.runWithJitAuth(options, actionFn);
}

const viewerController = new SecureViewerController({
  onStatusNotice: (message) => {
    showToast(message, "info");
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
    showToast(message, "info");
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
    showToast(res.rotated ? "Saved & key rotated" : "Saved", "success");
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
    await workspaceBrowser.reloadActiveWorkspaceTree(passphrase);
    showToast("Wiki page created", "success");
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
  runWithJitAuth,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
});

const lokController = new LokEditorController({
  onStatusNotice: (message) => {
    showToast(message, "info");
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
    showToast(res.rotated ? "Saved & key rotated" : "Saved", "success");
    void refreshSnapshot();
  },
  onRequestFallbackEditor: (doc) => {
    if (doc) {
      void openDocumentInEditor(doc);
    } else {
      showToast(
        "Reopen the document from your workspace to continue in the basic editor.",
        "info",
      );
    }
  },
  runWithJitAuth,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
});

const workspaceBrowser = new WorkspaceBrowserController({
  getSession: () => state.session,
  isBusy: () => state.busy,
  runAction,
  setBanner,
  showToast,
  openContextualModal: (cfg) => {
    contextualModal.open(cfg);
  },
  runWithJitAuth,
  refreshSnapshot,
  onWorkspacePurge: handleWorkspacePurge,
  onOpenDocument: handleOpenDocument,
  onCloseDocument: handleCloseDocument,
  onTreeUpdated: (tree) => {
    wikiController.setWorkspaceTree(tree);
  },
  onSyncSnapshotChanged: () => {
    updateAmbientHealthDom();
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
  activeAuthWizardRefs?.clearSecretInputs();
  jitAuth.scrubActiveInputs();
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
    ? `Screen capture protection is unavailable (${state.displayProtection.denial_reason}). Access to protected documents has been blocked.`
    : "Screen capture protection is unavailable. Access to protected documents has been blocked.";
}

const displayProtectionUiDeps: DisplayProtectionUiDeps = {
  setDisplayProtection: (snapshot) => {
    state.displayProtection = snapshot;
    lokController.setDisplayProtectionBlocked(
      !snapshot.sensitive_documents_allowed,
    );
    if (!snapshot.sensitive_documents_allowed) {
      jitAuth.cancelActivePrompt("display_protection_blocked");
      contextualModal.close();
      clearAuthSecretInputs();
    }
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
    jitAuth.cancelActivePrompt("display_protection_failed");
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: [],
        ...(state.session.status === "authenticated"
          ? { vault_unlocked: false }
          : {}),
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
      "This document is no longer open. Display has been blocked.",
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
      "Document display was locked for security. Close and reopen the document to continue.";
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
        "Unable to display the required security watermark. The document has been closed.";
      recordRuntimeFailClosed(docId, reason);
    }
    return;
  }

  if (doc.watermark_required) {
    const title = wmError
      ? "Document Blocked — Watermark Verification Failed"
      : "Verifying Document Watermark…";
    const reason =
      wmError ??
      "This document requires a verified watermark before it can be displayed.";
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
      "This page is no longer open. Display has been blocked.",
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
      "Page display was locked for security. Close and reopen the page to continue.";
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
        "Unable to display the required security watermark. The page has been closed.";
      recordRuntimeFailClosed(docId, reason);
    }
    return;
  }

  if (doc.watermark_required || wmError) {
    const title = wmError
      ? "Page Blocked — Watermark Verification Failed"
      : "Verifying Document Watermark…";
    const reason =
      wmError ??
      "This page requires a verified watermark before it can be displayed.";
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
      "This document is no longer open. Display has been blocked.",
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
      "Document display was locked for security. Close and reopen the document to continue.";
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
        "Unable to display the required security watermark. The document has been closed.";
      recordRuntimeFailClosed(docId, reason);
      return;
    }
    lokController.syncWatermarkSpec(docId, spec);
    return;
  }

  if (doc.watermark_required || wmError) {
    const title = wmError
      ? "Document Blocked — Watermark Verification Failed"
      : "Verifying Document Watermark…";
    const reason =
      wmError ??
      "This document requires a verified watermark before it can be displayed.";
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
      totp_verified: false,
      step_up_valid: false,
      vault_unlocked: false,
      access_expires_at: undefined,
      step_up_expires_at: undefined,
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

function applyThemeToDocument(theme: HubThemeMode): void {
  if (typeof document === "undefined" || !document.documentElement) {
    return;
  }
  if (theme === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
}

function setThemeMode(theme: HubThemeMode): void {
  state.theme = theme;
  applyThemeToDocument(theme);
  render();
}

function openSettingsModal(tab: SettingsTabId = "security"): void {
  state.activeSettingsTab = tab;
  state.settingsModalOpen = true;
  render();
}

function closeSettingsModal(): void {
  if (!state.settingsModalOpen) {
    return;
  }
  state.settingsModalOpen = false;
  clearAuthSecretInputs();
  render();
}

function computeProtectionHealth(): ProtectionHealthSummary {
  return evaluateProtectionHealth({
    session: state.session,
    status: state.status,
    displayProtection: state.displayProtection,
    securityPosture: state.securityPosture,
    syncSnapshot: workspaceBrowser.getSyncSnapshot(),
    nowMs: Date.now(),
  });
}

async function handleVerifyDisplayProtection(): Promise<void> {
  await runAction(async () => {
    const snapshot = await verifyDisplayProtection();
    applyDisplayProtectionSnapshot(snapshot, true);
    if (snapshot.sensitive_documents_allowed) {
      showToast("Screen protection verified", "success");
    }
  });
}

function populateProtectedPillButton(
  button: HTMLButtonElement,
  health: ProtectionHealthSummary,
): void {
  button.replaceChildren();
  button.className = `hub-protected-pill hub-protected-${health.tone}`;
  button.setAttribute("data-protection-tone", health.tone);
  button.setAttribute(
    "aria-label",
    `Security & Settings (${health.label})`,
  );
  button.title = "Open Security & Settings";
  button.appendChild(el("span", "hub-protected-dot"));
  button.appendChild(createNavIcon("shield", "hub-protected-icon"));
  button.appendChild(el("span", "hub-protected-label", health.label));
}

function populateAlertHost(
  host: HTMLElement,
  health: ProtectionHealthSummary,
): void {
  host.replaceChildren();

  for (const alert of health.alerts) {
    const banner = el(
      "div",
      alert.severity === "error"
        ? "hub-alert hub-alert-error"
        : "hub-alert hub-alert-warning",
    );
    banner.setAttribute("role", "alert");
    if (alert.isDisplayProtectionBlocked) {
      banner.setAttribute("data-veil-display-protection-banner", "blocked");
    }

    const left = el("div", "hub-alert-body");
    left.appendChild(createNavIcon("alert", "hub-alert-icon"));
    left.appendChild(el("span", "hub-alert-text", alert.message));
    banner.appendChild(left);

    if (alert.actionLabel && alert.actionKind) {
      const actionBtn = el("button", "btn btn-secondary btn-sm", alert.actionLabel);
      actionBtn.type = "button";
      actionBtn.disabled = state.busy;
      const actionKind = alert.actionKind;
      actionBtn.addEventListener("click", () => {
        if (actionKind === "reverify_display") {
          void handleVerifyDisplayProtection();
        } else if (actionKind === "open_settings") {
          openSettingsModal("security");
        } else if (actionKind === "view_conflicts") {
          workspaceBrowser.setConflictsOnly(true);
        }
      });
      banner.appendChild(actionBtn);
    }
    host.appendChild(banner);
  }

  if (state.notice) {
    const banner = el("div", "hub-alert hub-alert-notice");
    banner.setAttribute("role", "status");
    banner.appendChild(el("span", "hub-alert-text", state.notice));
    const dismiss = el("button", "hub-icon-btn hub-alert-dismiss");
    dismiss.type = "button";
    dismiss.setAttribute("aria-label", "Dismiss notice");
    dismiss.appendChild(createNavIcon("close", "hub-btn-icon"));
    dismiss.addEventListener("click", () => {
      setBanner(null, state.error);
      updateAmbientHealthDom();
    });
    banner.appendChild(dismiss);
    host.appendChild(banner);
  }

  if (state.error) {
    const banner = el("div", "hub-alert hub-alert-error");
    banner.setAttribute("role", "alert");
    banner.appendChild(el("span", "hub-alert-text", state.error));
    const dismiss = el("button", "hub-icon-btn hub-alert-dismiss");
    dismiss.type = "button";
    dismiss.setAttribute("aria-label", "Dismiss error");
    dismiss.appendChild(createNavIcon("close", "hub-btn-icon"));
    dismiss.addEventListener("click", () => {
      setBanner(state.notice, null);
      updateAmbientHealthDom();
    });
    banner.appendChild(dismiss);
    host.appendChild(banner);
  }
}

function updateAmbientHealthDom(): void {
  const health = computeProtectionHealth();
  if (activeProtectedPillEl) {
    populateProtectedPillButton(activeProtectedPillEl, health);
  }
  if (activeAlertHostEl) {
    populateAlertHost(activeAlertHostEl, health);
  }
}

function renderSidebar(health: ProtectionHealthSummary): HTMLElement {
  const sidebar = el("aside", "hub-sidebar");
  sidebar.setAttribute("aria-label", "Veil navigation");

  // Brand header: geometric V emblem + Veil wordmark
  const brand = el("div", "hub-brand");
  brand.appendChild(createVeilLogoMark("veil-logo-md"));
  brand.appendChild(el("span", "hub-brand-name", "Veil"));
  sidebar.appendChild(brand);

  // Workspace switcher dropdown directly underneath
  const switcherWrap = el("div", "hub-ws-switcher");
  const wsSelect = el("select", "hub-ws-select");
  wsSelect.setAttribute("aria-label", "Active workspace");
  wsSelect.disabled = state.busy;

  const activeTree = workspaceBrowser.getActiveTree();
  const discovered = workspaceBrowser.getDiscoveredWorkspaces();
  const seenIds = new Set<string>();

  if (activeTree) {
    const opt = el("option", undefined, activeTree.display_name);
    opt.value = activeTree.workspace_id;
    opt.selected = true;
    wsSelect.appendChild(opt);
    seenIds.add(activeTree.workspace_id);
  } else {
    const placeholder = el(
      "option",
      undefined,
      discovered.length > 0 ? "Select workspace…" : "Open workspace…",
    );
    placeholder.value = "";
    placeholder.selected = !workspaceBrowser.getSelectedWorkspaceInput();
    wsSelect.appendChild(placeholder);
  }

  for (const ws of discovered) {
    if (seenIds.has(ws.workspace_id)) {
      continue;
    }
    const opt = el(
      "option",
      undefined,
      formatWorkspaceShortLabel(ws.workspace_id),
    );
    opt.value = ws.workspace_id;
    if (!activeTree && workspaceBrowser.getSelectedWorkspaceInput() === ws.workspace_id) {
      opt.selected = true;
    }
    wsSelect.appendChild(opt);
    seenIds.add(ws.workspace_id);
  }

  if (activeTree) {
    const switchOther = el("option", undefined, "Switch workspace…");
    switchOther.value = "__switch__";
    wsSelect.appendChild(switchOther);
  }

  wsSelect.addEventListener("change", () => {
    const chosen = wsSelect.value;
    if (chosen === "__switch__") {
      void workspaceBrowser.closeActiveWorkspace();
    } else if (chosen) {
      void workspaceBrowser.selectWorkspaceFromSwitcher(chosen);
    }
  });
  switcherWrap.appendChild(wsSelect);
  sidebar.appendChild(switcherWrap);

  // Primary navigation items
  const nav = el("nav", "hub-nav");
  nav.setAttribute("aria-label", "Workspace views");
  const activeSection = workspaceBrowser.getNavSection();
  const navItems: Array<{
    id: HubNavSection;
    label: string;
    icon: "my_files" | "recent" | "wiki" | "shared";
  }> = [
    { id: "my_files", label: "My Files", icon: "my_files" },
    { id: "recent", label: "Recent", icon: "recent" },
    { id: "wiki", label: "Wiki", icon: "wiki" },
    { id: "shared", label: "Shared with me", icon: "shared" },
  ];

  for (const item of navItems) {
    const isActive = activeSection === item.id;
    const navBtn = el(
      "button",
      isActive ? "hub-nav-item is-active" : "hub-nav-item",
    );
    navBtn.type = "button";
    navBtn.setAttribute("data-nav-section", item.id);
    if (isActive) {
      navBtn.setAttribute("aria-current", "page");
    }
    navBtn.appendChild(createNavIcon(item.icon, "hub-nav-svg"));
    navBtn.appendChild(el("span", undefined, item.label));
    navBtn.addEventListener("click", () => {
      workspaceBrowser.setNavSection(item.id);
    });
    nav.appendChild(navBtn);
  }
  sidebar.appendChild(nav);

  // Pinned bottom footer: quiet Protected pill + Lock button
  const footer = el("div", "hub-sidebar-footer");
  const protectedBtn = el("button", "hub-protected-pill");
  protectedBtn.type = "button";
  protectedBtn.id = "veil-protected-pill";
  populateProtectedPillButton(protectedBtn, health);
  protectedBtn.addEventListener("click", () => {
    openSettingsModal("security");
  });
  activeProtectedPillEl = protectedBtn;
  footer.appendChild(protectedBtn);

  const lockBtn = el("button", "hub-lock-btn");
  lockBtn.type = "button";
  lockBtn.disabled = state.busy;
  lockBtn.setAttribute("aria-label", "Lock Veil");
  lockBtn.title = "Lock session and clear memory";
  lockBtn.appendChild(createNavIcon("lock", "hub-lock-icon"));
  lockBtn.appendChild(el("span", undefined, "Lock"));
  lockBtn.addEventListener("click", () => {
    void handleLock();
  });
  footer.appendChild(lockBtn);

  sidebar.appendChild(footer);
  return sidebar;
}

function renderSettingsModal(): HTMLElement {
  const backdrop = el("div", "hub-modal-backdrop");
  backdrop.addEventListener("click", (event) => {
    if (event.target === backdrop) {
      closeSettingsModal();
    }
  });

  const dialog = el("section", "hub-modal");
  dialog.id = "veil-settings-modal";
  dialog.setAttribute("role", "dialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-labelledby", "veil-settings-title");

  const header = el("div", "hub-modal-header");
  const titleGroup = el("div", "hub-modal-title-group");
  titleGroup.appendChild(createNavIcon("shield", "hub-modal-icon"));
  const title = el("h2", "hub-modal-title", "Security & Settings");
  title.id = "veil-settings-title";
  titleGroup.appendChild(title);
  header.appendChild(titleGroup);

  const closeBtn = el("button", "hub-icon-btn");
  closeBtn.type = "button";
  closeBtn.setAttribute("aria-label", "Close Security & Settings");
  closeBtn.appendChild(createNavIcon("close", "hub-btn-icon"));
  closeBtn.addEventListener("click", () => {
    closeSettingsModal();
  });
  header.appendChild(closeBtn);
  dialog.appendChild(header);

  // Tab bar
  const tabBar = el("div", "hub-modal-tabs");
  tabBar.setAttribute("role", "tablist");
  const tabs: Array<{ id: SettingsTabId; label: string }> = [
    { id: "security", label: "Security & Encryption" },
    { id: "devices", label: "Devices" },
    { id: "storage", label: "Storage" },
    { id: "appearance", label: "Appearance" },
  ];
  for (const tab of tabs) {
    const active = state.activeSettingsTab === tab.id;
    const tabBtn = el(
      "button",
      active ? "hub-modal-tab is-active" : "hub-modal-tab",
      tab.label,
    );
    tabBtn.type = "button";
    tabBtn.setAttribute("role", "tab");
    tabBtn.setAttribute("aria-selected", String(active));
    tabBtn.setAttribute("data-settings-tab", tab.id);
    tabBtn.addEventListener("click", () => {
      switchSettingsModalTab(tab.id, {
        getCurrentTab: () => state.activeSettingsTab,
        setCurrentTab: (next) => {
          state.activeSettingsTab = next;
        },
        clearAuthSecretInputs,
        render,
      });
    });
    tabBar.appendChild(tabBtn);
  }
  dialog.appendChild(tabBar);

  const body = el("div", "hub-modal-body");
  body.setAttribute("role", "tabpanel");

  if (state.activeSettingsTab === "security") {
    const grid = el("dl", "meta-grid");

    // Quantum Protection (preserves describeCryptoPosture + crypto-posture-badge contract)
    const cryptoPosture = describeCryptoPosture(state.session, state.status);
    const cryptoItem = el("div", "meta-item");
    cryptoItem.appendChild(el("dt", "meta-key", "Quantum Protection"));
    const cryptoVal = el("dd", "meta-val crypto-posture-wrap");
    cryptoVal.appendChild(
      el(
        "span",
        `crypto-posture-badge crypto-posture-${cryptoPosture.tone}`,
        cryptoPosture.badgeLabel,
      ),
    );
    cryptoVal.appendChild(
      el("span", "crypto-posture-detail", cryptoPosture.detail),
    );
    cryptoItem.appendChild(cryptoVal);
    grid.appendChild(cryptoItem);

    const securityRows: Array<[string, string]> = [
      [
        "Encryption",
        state.status?.cipher_suites?.length
          ? `End-to-end encrypted (${state.status.cipher_suites.join(", ")})`
          : "End-to-end encrypted",
      ],
      [
        "Screen Protection",
        formatDisplayProtectionSummary(state.displayProtection),
      ],
      [
        "Process Isolation",
        formatSecurityPostureSummary(state.securityPosture),
      ],
      [
        "Document Editor",
        state.lokRuntime === null
          ? "Checking availability…"
          : state.lokRuntime.available
            ? "Full Editor Ready"
            : "Basic Editor Only",
      ],
      [
        "Open Documents",
        String(state.status?.open_document_sessions ?? 0),
      ],
    ];

    for (const [k, v] of securityRows) {
      const item = el("div", "meta-item");
      item.appendChild(el("dt", "meta-key", k));
      item.appendChild(el("dd", "meta-val", v));
      grid.appendChild(item);
    }
    body.appendChild(grid);

    const actionsRow = el("div", "hub-modal-actions-row");
    const verifyDisplayBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      "Verify Screen Protection",
    );
    verifyDisplayBtn.type = "button";
    verifyDisplayBtn.disabled = state.busy;
    verifyDisplayBtn.addEventListener("click", () => {
      void handleVerifyDisplayProtection();
    });
    actionsRow.appendChild(verifyDisplayBtn);
    body.appendChild(actionsRow);

    if (state.session?.status === "authenticated") {
      const mfaSection = el("div", "hub-modal-section");
      mfaSection.appendChild(
        el("h3", "hub-modal-subtitle", "Two-Factor Verification"),
      );
      const stepUpActive = jitAuth.isStepUpValid();
      const mfaStatus = state.session.totp_enrolled
        ? stepUpActive
          ? "Active — elevated verification window is valid for 5 minutes."
          : "Enrolled — Veil will ask for a 6-digit code only when an elevated action requires it."
        : "Not enrolled on this account.";
      mfaSection.appendChild(el("p", "section-meta", mfaStatus));

      if (state.session.totp_enrolled) {
        const mfaActions = el("div", "hub-modal-actions-row");
        const verifyNowBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          stepUpActive ? "Refresh Verification" : "Verify Now",
        );
        verifyNowBtn.type = "button";
        verifyNowBtn.disabled = state.busy;
        verifyNowBtn.setAttribute("data-settings-verify-totp", "true");
        verifyNowBtn.addEventListener("click", () => {
          state.settingsModalOpen = false;
          void jitAuth
            .requestTotpStepUp("refresh your elevated security window", true)
            .catch(() => undefined);
        });
        mfaActions.appendChild(verifyNowBtn);
        mfaSection.appendChild(mfaActions);
      }
      body.appendChild(mfaSection);
    }
  } else if (state.activeSettingsTab === "devices") {
    const sess = state.session;
    const grid = el("dl", "meta-grid");
    const deviceRows: Array<[string, string]> = [
      ["Account", sess?.username ?? "Not signed in"],
      ["Role", sess?.role ?? "—"],
      [
        "Current Device",
        sess?.active_device_id ? "This device (Enrolled)" : "This device",
      ],
      ["Platform", state.status?.platform ?? "—"],
      [
        "Hardware Protection",
        state.securityPosture?.hardware_attestation?.verified
          ? "Hardware verified"
          : "Standard device protection",
      ],
      [
        "Two-Factor Auth",
        sess?.totp_enrolled
          ? sess.totp_verified
            ? "Verified"
            : "Pending"
          : "Not enrolled",
      ],
    ];
    for (const [k, v] of deviceRows) {
      const item = el("div", "meta-item");
      item.appendChild(el("dt", "meta-key", k));
      item.appendChild(el("dd", "meta-val", v));
      grid.appendChild(item);
    }
    body.appendChild(grid);

    if (
      sess &&
      (sess.status === "authenticated" || sess.status === "pending_totp")
    ) {
      const signOutRow = el("div", "hub-modal-actions-row");
      const logoutBtn = el("button", "btn btn-danger", "Sign Out");
      logoutBtn.type = "button";
      logoutBtn.disabled = state.busy;
      logoutBtn.addEventListener("click", () => {
        state.settingsModalOpen = false;
        void handleLogout();
      });
      signOutRow.appendChild(logoutBtn);
      body.appendChild(signOutRow);
    }
  } else if (state.activeSettingsTab === "storage") {
    const syncSnap = workspaceBrowser.getSyncSnapshot();
    const grid = el("dl", "meta-grid");
    const storageRows: Array<[string, string]> = [
      ["Server", state.status?.server_url ?? "—"],
      ["Storage", formatStorageStatusSummary(state.status)],
      ["Workspace Sync", formatFriendlySyncStatus(syncSnap.state)],
      [
        "Veil Version",
        state.status?.desktop_version ?? "—",
      ],
    ];
    for (const [k, v] of storageRows) {
      const item = el("div", "meta-item");
      item.appendChild(el("dt", "meta-key", k));
      item.appendChild(el("dd", "meta-val", v));
      grid.appendChild(item);
    }
    body.appendChild(grid);
  } else {
    // Appearance tab: Light / Dark theme toggle + List / Grid default view
    const themeSection = el("div", "hub-modal-section");
    themeSection.appendChild(el("h3", "hub-modal-subtitle", "Theme"));
    themeSection.appendChild(
      el(
        "p",
        "section-meta",
        "Choose a light or dark workspace appearance for this session.",
      ),
    );
    const themeToggle = el("div", "hub-segmented");
    themeToggle.setAttribute("role", "group");
    themeToggle.setAttribute("aria-label", "Theme preference");

    const lightBtn = el(
      "button",
      state.theme === "light" ? "hub-seg-btn is-active" : "hub-seg-btn",
    );
    lightBtn.type = "button";
    lightBtn.setAttribute("data-theme-choice", "light");
    lightBtn.setAttribute("aria-pressed", String(state.theme === "light"));
    lightBtn.appendChild(createNavIcon("sun", "hub-btn-icon"));
    lightBtn.appendChild(el("span", undefined, "Light"));
    lightBtn.addEventListener("click", () => {
      setThemeMode("light");
    });
    themeToggle.appendChild(lightBtn);

    const darkBtn = el(
      "button",
      state.theme === "dark" ? "hub-seg-btn is-active" : "hub-seg-btn",
    );
    darkBtn.type = "button";
    darkBtn.setAttribute("data-theme-choice", "dark");
    darkBtn.setAttribute("aria-pressed", String(state.theme === "dark"));
    darkBtn.appendChild(createNavIcon("moon", "hub-btn-icon"));
    darkBtn.appendChild(el("span", undefined, "Dark"));
    darkBtn.addEventListener("click", () => {
      setThemeMode("dark");
    });
    themeToggle.appendChild(darkBtn);
    themeSection.appendChild(themeToggle);
    body.appendChild(themeSection);

    const layoutSection = el("div", "hub-modal-section");
    layoutSection.appendChild(el("h3", "hub-modal-subtitle", "File Layout"));
    const layoutToggle = el("div", "hub-segmented");
    layoutToggle.setAttribute("role", "group");
    layoutToggle.setAttribute("aria-label", "File layout preference");

    const curView = workspaceBrowser.getViewMode();
    const listPrefBtn = el(
      "button",
      curView === "list" ? "hub-seg-btn is-active" : "hub-seg-btn",
    );
    listPrefBtn.type = "button";
    listPrefBtn.setAttribute("aria-pressed", String(curView === "list"));
    listPrefBtn.appendChild(createNavIcon("list", "hub-btn-icon"));
    listPrefBtn.appendChild(el("span", undefined, "List"));
    listPrefBtn.addEventListener("click", () => {
      workspaceBrowser.setViewMode("list");
      render();
    });
    layoutToggle.appendChild(listPrefBtn);

    const gridPrefBtn = el(
      "button",
      curView === "grid" ? "hub-seg-btn is-active" : "hub-seg-btn",
    );
    gridPrefBtn.type = "button";
    gridPrefBtn.setAttribute("aria-pressed", String(curView === "grid"));
    gridPrefBtn.appendChild(createNavIcon("grid", "hub-btn-icon"));
    gridPrefBtn.appendChild(el("span", undefined, "Grid"));
    gridPrefBtn.addEventListener("click", () => {
      workspaceBrowser.setViewMode("grid");
      render();
    });
    layoutToggle.appendChild(gridPrefBtn);
    layoutSection.appendChild(layoutToggle);
    body.appendChild(layoutSection);
  }

  dialog.appendChild(body);
  backdrop.appendChild(dialog);
  return backdrop;
}

function renderAuthShell(health: ProtectionHealthSummary): HTMLElement {
  const shell = el("div", "hub-auth-shell");
  shell.id = "veil-app-shell";

  const alertHost = el("div", "hub-alert-host hub-auth-alerts");
  activeAlertHostEl = alertHost;
  populateAlertHost(alertHost, health);
  shell.appendChild(alertHost);

  const { card, refs } = renderAuthWizardCard({
    session: state.session,
    status: state.status,
    lastEmail: state.lastEmail,
    busy: state.busy,
    inlineError: state.authInlineError,
    onLogin: (email, password) => handleLogin(email, password),
    onVerifyTotp: (code) => handleVerifyTotp(code),
    onUnlockVault: (passphrase, deviceId) =>
      handleUnlockVault(passphrase, deviceId),
    onSwitchAccount: () => handleSwitchAccount(),
    onSignOut: () => handleLogout(),
    onOpenSecuritySettings: () => openSettingsModal("security"),
    populateProtectedPill: (btn) => populateProtectedPillButton(btn, health),
    onRegisterProtectedPill: (btn) => {
      activeProtectedPillEl = btn;
    },
  });
  activeAuthWizardRefs = refs;
  shell.appendChild(card);
  return shell;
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

function renderActiveDocumentsStrip(
  pendingMounts: PendingWatermarkMount[],
): HTMLElement | null {
  const docs = state.session?.open_document_sessions ?? [];
  if (docs.length === 0) {
    return null;
  }

  const card = el("section", "card hub-open-docs-panel");
  card.id = "veil-active-documents-panel";
  card.appendChild(el("h2", "card-title", "Open Documents"));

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
    titleGroup.appendChild(el("strong", undefined, doc.original_filename));
    const accessLabel =
      doc.access_mode === "editable" ? "Editable" : "View only";
    titleGroup.appendChild(
      el(
        "p",
        "doc-sub",
        `${doc.virtual_path} · ${accessLabel}` +
          (doc.watermark_required ? " · Watermarked" : ""),
      ),
    );
    toolbar.appendChild(titleGroup);

    const actions = el("div", "veil-doc-viewport-actions");
    if (isTamperLocked) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-error",
          "Security Locked",
        ),
      );
    } else if (spec && spec.server_verified) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-verified",
          "Watermark Verified",
        ),
      );
    } else if (wmError) {
      actions.appendChild(
        el(
          "span",
          "veil-doc-watermark-badge veil-doc-watermark-badge-error",
          "Watermark Blocked",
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
          "Protected",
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
          ? "Viewing"
          : "Open Viewer",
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
          ? "Open in Wiki"
          : "Open Wiki",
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
            ? "Editing in Office"
            : "Open Office Editor",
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
        state.lokRuntime?.available ? "Basic Editor" : "Open Editor",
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
      const editBtn = el("button", "btn btn-primary btn-sm", "Open Editor");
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

    const closeBtn = el("button", "btn btn-danger btn-sm", "Close");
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
      el("p", "veil-doc-viewport-meta", "End-to-end encrypted document session"),
    );
    viewport.appendChild(body);

    if (isTamperLocked) {
      const reason =
        watermarkCoordinator.getTamperLockedReason(docId) ??
        "Document display was locked for security. Close and reopen the document to continue.";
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
      const title = wmError
        ? "Document Blocked — Watermark Verification Failed"
        : "Verifying Document Watermark…";
      const reason =
        wmError ??
        "This document requires a verified watermark before it can be displayed.";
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
 * Dedicated viewport mount host containers hosting the integrated document viewports:
 * - `#veil-viewer-viewport-slot` (view-only PDF/image canvas renderer)
 * - `#veil-wiki-viewport-slot` (Markdown Wiki reader/editor)
 * - `#veil-lok-viewport-slot` (WYSIWYG Office editor)
 * - `#veil-editor-viewport-slot` (embedded structured editor)
 * All slots host `#44`'s tamper-resistant dynamic watermark overlay without DOM collisions.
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
        runWithJitAuth,
        onDocumentSaved: (res) => {
          showToast(res.rotated ? "Saved & key rotated" : "Saved", "success");
          void refreshSnapshot();
        },
        onDocumentClosed: (docId) => {
          destroyWatermarkForDocument(docId);
          showToast("Document closed", "info");
          void refreshSnapshot();
        },
      }),
    );
  }
  host.appendChild(editorSlot);

  return host;
}

function isWorkspaceUnlocked(): boolean {
  return resolveAuthWizardView(state.session) === null;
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
    applyThemeToDocument(state.theme);
    destroyAllWatermarks(false);
    root.replaceChildren();
    activeAuthWizardRefs = null;
    activeAlertHostEl = null;
    activeProtectedPillEl = null;

    const health = computeProtectionHealth();
    const pendingMounts: PendingWatermarkMount[] = [];
    const workspaceUnlocked = isWorkspaceUnlocked();
    const showWorkspaceShell = shouldRenderWorkspaceShell(
      state.session,
      jitAuth.getActivePromptKind(),
    );

    if (!showWorkspaceShell) {
      root.appendChild(renderAuthShell(health));
    } else {
      const shell = el("div", "hub-shell");
      shell.id = "veil-app-shell";

      shell.appendChild(renderSidebar(health));

      const main = el("main", "hub-main");

      const alertHost = el("div", "hub-alert-host");
      activeAlertHostEl = alertHost;
      populateAlertHost(alertHost, health);
      main.appendChild(alertHost);

      main.appendChild(workspaceBrowser.renderHubWorkspace());

      const openDocsStrip = renderActiveDocumentsStrip(pendingMounts);
      if (openDocsStrip) {
        main.appendChild(openDocsStrip);
      }

      main.appendChild(renderDocumentViewportHost());
      shell.appendChild(main);
      root.appendChild(shell);
    }

    const modalHost = el("div", "hub-modal-host");
    modalHost.id = "veil-modal-host";
    const jitModal = showWorkspaceShell ? jitAuth.renderActiveModal() : null;
    if (jitModal) {
      modalHost.appendChild(jitModal);
    } else {
      const crudModal = workspaceUnlocked ? contextualModal.renderModal() : null;
      if (crudModal) {
        modalHost.appendChild(crudModal);
      } else if (state.settingsModalOpen) {
        modalHost.appendChild(renderSettingsModal());
      }
    }
    root.appendChild(modalHost);

    const toastHost = el("div", "hub-toast-host");
    toastHost.id = "veil-toast-host";
    root.appendChild(toastHost);
    toastManager.attachHost(toastHost);

    // Mount overlays AFTER appending shell so initial canvas draw executes synchronously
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
            "Document display was locked for security.";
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

    if (workspaceUnlocked) {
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
    if (!isJitAuthCancelledError(err)) {
      setBanner(null, formatIpcError(err));
    }
  } finally {
    state.busy = false;
    render();
  }
}

async function handleLogin(email: string, password: string): Promise<void> {
  if (state.busy) {
    return;
  }
  const priorStatus = resolvePostClearAuthStatus(state.session?.status);
  if (email) {
    state.lastEmail = email;
  }
  state.authInlineError = null;
  state.busy = true;
  render();
  try {
    clearAuthSecretInputs();
    jitAuth.cancelActivePrompt("login");
    contextualModal.close();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState(priorStatus);
    wipeEditorViewportForPurge("login");
    wikiController.purgeLocalOnly("login", true);
    lokController.purgeLocalOnly("login");
    const viewerPurgePromise = viewerController.purgeLocalOnly("login");
    render();
    await viewerPurgePromise;
    await stopWorkspaceSyncWatch().catch(() => false);

    const sess = await login({ email, password });
    state.session = sess;
    if (sess.username) {
      state.lastEmail = sess.username;
    }
    state.status = await appStatus();
    state.authInlineError = null;
    if (sess.status === "authenticated" && sess.vault_unlocked) {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      showToast("Signed in", "success");
    }
  } catch (err) {
    state.authInlineError = formatFriendlyAuthError(err, "login");
  } finally {
    clearAuthSecretInputs();
    state.busy = false;
    render();
  }
}

async function handleVerifyTotp(code: string): Promise<void> {
  if (state.busy) {
    return;
  }
  state.authInlineError = null;
  state.busy = true;
  render();
  try {
    clearAuthSecretInputs();
    const sess = await verifyTotp({ code });
    state.session = sess;
    state.authInlineError = null;
    if (sess.status === "authenticated" && sess.vault_unlocked) {
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      showToast("Verification complete", "success");
    }
  } catch (err) {
    state.authInlineError = formatFriendlyAuthError(err, "totp");
  } finally {
    clearAuthSecretInputs();
    state.busy = false;
    render();
  }
}

async function handleUnlockVault(
  passphrase: string,
  deviceId?: string,
): Promise<void> {
  if (state.busy) {
    return;
  }
  state.authInlineError = null;
  state.busy = true;
  render();
  try {
    clearAuthSecretInputs();
    const sess = await unlockVault({ passphrase, device_id: deviceId });
    state.session = sess;
    state.authInlineError = null;
    if (sess.status === "authenticated" && sess.vault_unlocked) {
      if (jitAuth.getActivePromptKind() === "vault") {
        jitAuth.cancelActivePrompt("vault_unlocked_directly");
      }
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      showToast("Vault unlocked", "success");
      const discovered = workspaceBrowser.getDiscoveredWorkspaces();
      const firstWs = discovered[0];
      if (discovered.length === 1 && firstWs && !isDisplayProtectionBlocked()) {
        state.busy = false;
        render();
        await workspaceBrowser.openWorkspaceById(
          firstWs.workspace_id,
          deviceId,
        );
        return;
      }
    }
  } catch (err) {
    state.authInlineError = formatFriendlyAuthError(err, "vault");
  } finally {
    clearAuthSecretInputs();
    state.busy = false;
    render();
  }
}

async function handleSwitchAccount(): Promise<void> {
  state.lastEmail = "";
  state.authInlineError = null;
  await handleLogout();
}

async function handleLock(): Promise<void> {
  await runAction(async () => {
    state.settingsModalOpen = false;
    state.authInlineError = null;
    clearAuthSecretInputs();
    jitAuth.cancelActivePrompt("lock_session");
    contextualModal.close();
    toastManager.clearAll();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("locked");
    wipeEditorViewportForPurge("lock_session");
    wikiController.purgeLocalOnly("lock_session", true);
    lokController.purgeLocalOnly("lock_session");
    const viewerPurgePromise = viewerController.purgeLocalOnly("lock_session");
    render();
    await viewerPurgePromise;
    await lockSession();
    await refreshSnapshot();
    showToast("Veil locked", "info");
  });
}

async function handleLogout(): Promise<void> {
  await runAction(async () => {
    state.settingsModalOpen = false;
    state.authInlineError = null;
    clearAuthSecretInputs();
    jitAuth.cancelActivePrompt("logout");
    contextualModal.close();
    toastManager.clearAll();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("unauthenticated");
    wipeEditorViewportForPurge("logout");
    wikiController.purgeLocalOnly("logout", true);
    lokController.purgeLocalOnly("logout");
    const viewerPurgePromise = viewerController.purgeLocalOnly("logout");
    render();
    await viewerPurgePromise;
    await logout();
    await refreshSnapshot();
    showToast("Signed out", "info");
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
  passphrase?: string,
  hint?: { effectivePermission: EffectivePermission; filename: string },
): Promise<boolean> {
  let openedSuccessfully = false;
  const openContext = hint?.filename
    ? `open ‘${hint.filename}’`
    : "open this document";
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
      const opened = await runWithJitAuth(
        {
          actionContext: openContext,
          requiresVault: passphrase === undefined,
          deviceId,
        },
        () =>
          editorIoOpenDocument({
            workspace_id: workspaceId,
            resource_id: resourceId,
            device_id: deviceId,
            ...(passphrase !== undefined ? { passphrase } : {}),
            expected_session_id: state.session?.session_id,
            close_previous_editor_sessions: true,
          }),
      );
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
      openedSuccessfully = true;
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
        openedSuccessfully = await openOfficeDocumentInLok(
          workspaceId,
          resourceId,
          deviceId,
          passphrase,
          openContext,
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
      const opened = await runWithJitAuth(
        {
          actionContext: openContext,
          requiresVault: passphrase === undefined,
          deviceId,
        },
        () =>
          openEditableDocumentViaMemoryPipe(
            {
              workspace_id: workspaceId,
              resource_id: resourceId,
              device_id: deviceId,
              ...(passphrase !== undefined ? { passphrase } : {}),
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
          ),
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
        openedSuccessfully = true;
      } else if (getBlockedEditorDocumentId() === docId) {
        setBanner(
          null,
          `Opened "${doc.virtual_path}", but editing is blocked until watermark verification completes.`,
        );
      }
      return;
    }

    const prevWikiDocId = wikiController.getDisplayedDocumentSessionId();
    const prevWikiMode = wikiController.getMode();
    const doc = await runWithJitAuth(
      {
        actionContext: openContext,
        requiresVault: passphrase === undefined,
        deviceId,
      },
      async () =>
        await openDocumentSession({
          workspace_id: workspaceId,
          resource_id: resourceId,
          device_id: deviceId,
          ...(passphrase !== undefined ? { passphrase } : {}),
        }),
    );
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
          openedSuccessfully = true;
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
          openedSuccessfully = true;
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
        openedSuccessfully = true;
      } else if (getBlockedEditorDocumentId() === docId) {
        setBanner(
          null,
          `Opened "${doc.virtual_path}", but editing is blocked until watermark verification completes.`,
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
        openedSuccessfully = true;
      }
      return;
    }

    openedSuccessfully = true;
  });
  return openedSuccessfully;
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
        "This document is no longer open. Reopen it from your workspace to view it.",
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
  passphrase?: string,
  actionContext = "open this document",
): Promise<boolean> {
  const prevLokDocId = lokController.getDisplayedDocumentSessionId();
  const opened = await runWithJitAuth(
    {
      actionContext,
      requiresVault: passphrase === undefined,
      deviceId,
    },
    () =>
      lokOpenDocument({
        workspace_id: workspaceId,
        resource_id: resourceId,
        device_id: deviceId,
        ...(passphrase !== undefined ? { passphrase } : {}),
        expected_session_id: state.session?.session_id,
        close_previous_sessions: true,
      }),
  );
  const doc = opened.document;
  const docId = doc.document_session_id;
  try {
    watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
    await refreshSnapshot(new Set([docId]));
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      await closeOrphanedLokOnFailure(docId, true);
      setBanner(null, wmGate.reason);
      return false;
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
      return false;
    }
  } catch (err) {
    await closeOrphanedLokOnFailure(docId, true);
    throw err;
  }
  return true;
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
      await editorIoCloseDocument({
        document_session_id: documentSessionId,
        close_document_session: true,
      });
      await refreshSnapshot();
      showToast("Document closed", "info");
      return;
    }
    await closeDocumentSession({
      document_session_id: documentSessionId,
    });
    await refreshSnapshot();
    showToast("Document closed", "info");
  });
}

function handleGlobalEscapeKey(): boolean {
  if (jitAuth.isPromptOpen()) {
    if (!jitAuth.isPromptBusy()) {
      jitAuth.cancelActivePrompt("escape");
    }
    return true;
  }
  if (contextualModal.isOpen()) {
    contextualModal.close();
    return true;
  }
  if (state.settingsModalOpen) {
    closeSettingsModal();
    return true;
  }
  return workspaceBrowser.closeTransientMenus();
}

function attachGlobalHubListeners(): void {
  if (globalHubListenersAttached || typeof document === "undefined") {
    return;
  }
  globalHubListenersAttached = true;

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (handleGlobalEscapeKey()) {
        event.preventDefault();
      }
      return;
    }

    if (!isWorkspaceUnlocked()) {
      return;
    }

    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      if (
        state.settingsModalOpen ||
        jitAuth.isPromptOpen() ||
        contextualModal.isOpen()
      ) {
        return;
      }
      if (lokController.hasCanvasFocus()) {
        return;
      }
      const target = event.target as HTMLElement | null;
      if (
        !shouldTriggerHubSearchShortcut({
          key: event.key,
          metaKey: event.metaKey,
          ctrlKey: event.ctrlKey,
          altKey: event.altKey,
          shiftKey: event.shiftKey,
          settingsModalOpen: state.settingsModalOpen,
          jitOrContextualModalOpen:
            jitAuth.isPromptOpen() || contextualModal.isOpen(),
          lokCanvasHasFocus: lokController.hasCanvasFocus(),
          targetTagName: target?.tagName,
          targetIsContentEditable: Boolean(
            target !== null && target.isContentEditable,
          ),
          targetIsHubSearchInput: Boolean(
            target !== null &&
              target.classList?.contains("hub-search-input"),
          ),
        })
      ) {
        return;
      }
      if (workspaceBrowser.focusSearchInput()) {
        event.preventDefault();
      }
      return;
    }

    if (
      (event.metaKey || event.ctrlKey) &&
      !event.altKey &&
      !event.shiftKey &&
      event.key.toLowerCase() === "s"
    ) {
      if (
        jitAuth.isPromptOpen() ||
        contextualModal.isOpen() ||
        state.settingsModalOpen ||
        isDisplayProtectionBlocked()
      ) {
        return;
      }
      if (lokController.getDisplayedDocumentSessionId()) {
        event.preventDefault();
        lokController.triggerSave(false);
        return;
      }
      if (
        wikiController.getDisplayedDocumentSessionId() &&
        wikiController.getMode() === "editable"
      ) {
        event.preventDefault();
        wikiController.triggerSave(false);
        return;
      }
      if (getActiveEditorDocumentId()) {
        event.preventDefault();
        triggerActiveEditorSave(render, {
          expectedSessionId: state.session?.session_id,
          runWithJitAuth,
          onDocumentSaved: (res) => {
            showToast(res.rotated ? "Saved & key rotated" : "Saved", "success");
            void refreshSnapshot();
          },
          onDocumentClosed: (docId) => {
            destroyWatermarkForDocument(docId);
            showToast("Document closed", "info");
            void refreshSnapshot();
          },
        });
      }
    }
  });

  document.addEventListener("click", (event) => {
    const target = event.target as HTMLElement | null;
    if (!target || typeof target.closest !== "function") {
      return;
    }
    if (
      target.closest(".hub-new-menu-wrap") ||
      target.closest(".hub-row-actions")
    ) {
      return;
    }
    workspaceBrowser.closeTransientMenus();
  });
}

async function bootstrap(): Promise<void> {
  attachGlobalHubListeners();
  render();
  try {
    // Subscribe to display-protection transitions BEFORE querying startup status
    // so no startup degradation event can be missed.
    await onDisplayProtectionStatus((snapshot) => {
      applyDisplayProtectionSnapshot(snapshot, true);
    });
    await onSessionLocked((evt) => {
      clearAuthSecretInputs();
      jitAuth.cancelActivePrompt(`session_locked:${evt.reason}`);
      contextualModal.close();
      toastManager.clearAll();
      state.settingsModalOpen = false;
      state.authInlineError = null;
      workspaceBrowser.purgeUiState(true);
      clearLocalActiveSessionState("locked");
      void viewerController.purgeLocalOnly(`session_locked:${evt.reason}`);
      wikiController.purgeLocalOnly(`session_locked:${evt.reason}`, true);
      lokController.purgeLocalOnly(`session_locked:${evt.reason}`);
      wipeEditorViewportForPurge(evt.reason);
      render();
      void refreshSnapshot();
    });
    await onSessionPurged((evt) => {
      clearAuthSecretInputs();
      jitAuth.cancelActivePrompt(`session_purged:${evt.reason}`);
      contextualModal.close();
      toastManager.clearAll();
      state.settingsModalOpen = false;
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
      state.session.vault_unlocked &&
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
